"""Telegram: alerts to the owner and each client, and commands to run the service from a phone.

Who can do what:
  * owner chats (settings.json `owner_chats`): every site, every command;
  * a client's chats (site `chats`): only their own sites — status, report, pause/resume, unban;
  * anyone else: /start and /id answer with the chat id, nothing more.

Commands: /status [site]  /sites  /report <site> [YYYY-MM]  /pause <site>  /resume <site>
          /unban <ip> [site]  /cabinet [site]  /id  /help
Owner only: /approve <site>  /reject <site>  /paid <site> [months]  /signups
A client joins their sites' alerts by opening the cabinet's Telegram link (/start c_<code>).

Alerts never wait on Telegram: they go through a queue on a background thread, and repeats of the
same kind of attack on the same site are folded into one message per cooldown.
"""
from __future__ import annotations

import html
import ipaddress
import json
import queue
import threading
import time
import urllib.request
import uuid
from datetime import date, datetime
from typing import TYPE_CHECKING

from ..shield.core import REASONS_RU

if TYPE_CHECKING:
    from .server import Edge

HELP = """<b>{brand}</b>

/status — что с сайтами сейчас
/report <i>сайт</i> [ГГГГ-ММ] — отчёт за месяц (PDF)
/pause <i>сайт</i> — выключить блокировки (атаки продолжат записываться)
/resume <i>сайт</i> — включить блокировки сейчас (и закончить обучение)
/unban <i>IP</i> [сайт] — снять блокировку с адреса
/siege <i>сайт</i> [off] — режим осады: посетители проходят быструю проверку браузера, боты нет
/cabinet [сайт] — ссылка на кабинет: все сайты, события, отчёты и оплата
/badge [сайт] — знак «Сайт под защитой» для подвала сайта
/gate <i>сайт</i> on|off — второй замок на админку: вход с нового устройства подтверждается здесь (/allow, /deny)
/scripts [сайт] — внешние скрипты на страницах; /trust <i>сайт</i> <i>домен</i> — отметить скрипт своим
/code [сайт] — что нашёл агент на сервере сайта: дыры в коде, исправления, подозрительные файлы
/fix <i>сайт</i> <i>id</i> · /unfix <i>сайт</i> <i>id</i> — применить исправление кода или вернуть оригинал
/id — номер этого чата"""

OWNER_HELP = """

<b>Для администратора</b>
/signups — заявки на подключение
/approve <i>сайт</i> · /reject <i>сайт</i> — подключить или отказать
/paid <i>сайт</i> [месяцев] — отметить оплату клиента"""


def esc(value) -> str:
    return html.escape(str(value), quote=False)


class Bot:
    def __init__(self, edge: "Edge", api: str = "https://api.telegram.org", poll_timeout: int = 25):
        self.edge = edge
        self.base = f"{api.rstrip('/')}/bot{edge.settings.telegram_token}"
        self.poll_timeout = poll_timeout
        self.outbox: queue.Queue = queue.Queue(maxsize=1000)
        self._offset = 0
        self._stop = threading.Event()
        self._last: dict[tuple[str, str], float] = {}
        self._folded: dict[tuple[str, str], int] = {}
        self._lock = threading.Lock()
        self.sent = 0

    # -------------------------------------------------------------- API --
    def call(self, method: str, payload: dict | None = None, timeout: float = 30) -> dict:
        data = json.dumps(payload or {}).encode("utf-8")
        req = urllib.request.Request(f"{self.base}/{method}", data=data, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def send(self, chat: int, text: str) -> None:
        self.outbox.put_nowait(("sendMessage", {"chat_id": chat, "text": text[:4000], "parse_mode": "HTML",
                                                "disable_web_page_preview": True}))

    def send_document(self, chat: int, filename: str, data: bytes, caption: str = "") -> None:
        self.outbox.put_nowait(("sendDocument", {"chat_id": chat, "filename": filename, "data": data,
                                                 "caption": caption[:1000]}))

    def _post_document(self, payload: dict) -> None:
        boundary = uuid.uuid4().hex
        parts = []
        for name in ("chat_id", "caption"):
            parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{payload[name]}\r\n'.encode())
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="document"; filename="{payload["filename"]}"\r\n'
                     f'Content-Type: application/pdf\r\n\r\n'.encode() + payload["data"] + b"\r\n")
        parts.append(f"--{boundary}--\r\n".encode())
        req = urllib.request.Request(f"{self.base}/sendDocument", data=b"".join(parts),
                                     headers={"Content-Type": f"multipart/form-data; boundary={boundary}"})
        urllib.request.urlopen(req, timeout=60).read()

    def _deliver(self) -> None:
        while not self._stop.is_set():
            try:
                method, payload = self.outbox.get(timeout=1)
            except queue.Empty:
                continue
            for attempt in range(3):
                try:
                    if method == "sendDocument":
                        self._post_document(payload)
                    else:
                        self.call(method, payload)
                    self.sent += 1
                    break
                except Exception:
                    time.sleep(1 + attempt * 2)

    # ----------------------------------------------------------- alerts --
    def alert(self, spec, inc) -> None:
        site = self.edge.site(spec.name)
        if site is None:
            return
        chats = sorted(set(self.edge.settings.owner_chats) | set(site.chats))
        if not chats:
            return
        key = (site.domain, inc.attack_type)
        now = time.time()
        with self._lock:
            if now - self._last.get(key, 0) < self.edge.settings.alert_cooldown:
                self._folded[key] = self._folded.get(key, 0) + 1
                return
            self._last[key] = now
            folded = self._folded.pop(key, 0)
        text = self.format_alert(site.domain, inc, folded)
        for chat in chats:
            try:
                self.send(chat, text)
            except queue.Full:
                return

    @staticmethod
    def format_alert(domain: str, inc, folded: int = 0) -> str:
        when = datetime.fromtimestamp(inc.timestamp).strftime("%d.%m %H:%M")
        what = REASONS_RU.get(inc.attack_type, "подозрительный запрос")
        if inc.attack_type == "virtual_patch" and inc.signals[1:]:
            what = inc.signals[1]
        if inc.attack_type in ("trap", "canary"):
            trap = inc.attack_type == "trap"
            head = f"<b>{esc(domain)}</b>: " + ("сканер попал в ловушку" if trap else "кто-то попробовал пароль из ловушки")
            sure = ("Обычный посетитель туда не попадает." if trap else
                    "Этот пароль есть только в файле-приманке: его украли и пробуют.")
            body = (f"Адрес {esc(inc.client)}: {esc(inc.signals[0] if inc.signals else '')}. {sure} "
                    "Адрес закрыт на 6 часов на всех сайтах под защитой."
                    if inc.blocked else f"Адрес {esc(inc.client)}: {esc(inc.signals[0] if inc.signals else '')}. "
                    "Сайт в обучении, поэтому адрес только записан.")
            head = "🪤 " + head
        elif inc.attack_type == "brute_force":
            head = f"<b>{esc(domain)}</b>: подбор пароля остановлен"
            body = (f"С адреса {esc(inc.client)} — больше попыток входа, чем разрешено. Вход для этого адреса "
                    f"закрыт на время, остальной сайт работает.")
        elif inc.attack_type == "rate_limit":
            head = f"<b>{esc(domain)}</b>: слишком частые запросы"
            body = f"Адрес {esc(inc.client)} притормозили на минуту."
        elif inc.attack_type == "injection_point" and inc.location == "response":
            head = f"🛠 <b>{esc(domain)}</b>: найдена и закрыта уязвимость"
            body = (f"Поле «{esc(inc.param)}» на странице <code>{esc(inc.path[:120])}</code> выдало ошибку базы данных "
                    f"на запрос с кавычкой: через него можно добраться до базы. Aegis закрыл это поле, обычные "
                    f"запросы к странице работают.\nРазработчику: передавать «{esc(inc.param)}» в SQL только через "
                    f"подготовленные запросы (prepared statements) или приводить к числу.\nОткуда: {esc(inc.client)}")
        elif inc.attack_type == "exploit_confirmed":
            shell = "web_shell" in inc.signals
            what_leaked = "веб-шелл (бэкдор)" if shell else "системный файл сервера"
            if inc.blocked:
                head = f"🚨 <b>{esc(domain)}</b>: атака удалась бы — ответ сайта перехвачен"
                done = f"Сайт попытался отдать {what_leaked}. Aegis заменил ответ."
            elif shell:
                head = f"🚨 <b>{esc(domain)}</b>: на сайте работает веб-шелл (бэкдор)"
                done = "Кто-то открыл на сайте страницу управления сервером, какие оставляют взломщики."
            else:
                head = f"🚨 <b>{esc(domain)}</b>: сайт отдал {what_leaked}"
                done = "Ответ уже ушёл (страница без параметров или большая)."
            who = (f" Адрес {esc(inc.client)} заблокирован на всех сайтах." if "banned" in inc.signals else
                   f" Запрос {esc(inc.client)} сам по себе не похож на атаку, поэтому адрес не блокировали.")
            body = (f"{done}{who} Страница: <code>{esc(inc.path[:120])}</code>"
                    f"\nСрочно: проверьте этот файл на сервере и смените пароли хостинга и админки.")
        elif inc.attack_type == "data_leak":
            head = f"<b>{esc(domain)}</b>: сайт показывает посетителям технические ошибки"
            detail = inc.signals[1] if len(inc.signals) > 1 else ""
            body = (f"Страница <code>{esc(inc.path[:120])}</code>: {esc(detail[:160])}\nОшибки подсказывают "
                    f"взломщику пути и устройство сайта. Выключите их вывод (PHP: display_errors = Off; Битрикс: "
                    f"exception_handling debug = false в /bitrix/.settings.php).")
        else:
            verb = "атака заблокирована" if inc.blocked else "атака записана (режим обучения, не блокировалась)"
            head = f"<b>{esc(domain)}</b>: {verb}"
            body = f"{esc(what[:1].upper() + what[1:])}\nАдрес: <code>{esc(inc.path[:120])}</code>\nОткуда: {esc(inc.client)}"
        extra = f"\nИ ещё похожих с прошлого сообщения: {folded}" if folded else ""
        return f"{head}\n{body}\nВремя: {when} · код {esc(inc.id)}{extra}"

    # --------------------------------------------------------- commands --
    def _sites_for(self, chat: int) -> list:
        if chat in self.edge.settings.owner_chats:
            return list(self.edge.sites.values())
        return [s for s in self.edge.sites.values() if chat in s.chats]

    def _pick(self, chat: int, arg: str | None):
        """The site a command is about: named, or the only site this chat has."""
        mine = self._sites_for(chat)
        if arg:
            site = self.edge.site(arg.strip().lower())
            return site if site and site in mine else None
        return mine[0] if len(mine) == 1 else None

    def handle(self, chat: int, text: str) -> str | None:
        parts = text.strip().split()
        if not parts or not parts[0].startswith("/"):
            return None
        cmd, args = parts[0].split("@")[0].lower(), parts[1:]
        brand = esc(self.edge.settings.brand)
        mine = self._sites_for(chat)
        if cmd == "/start" and args and args[0].startswith("c_"):
            return self._join(chat, args[0][2:])
        if cmd in ("/start", "/id"):
            if not mine and chat not in self.edge.settings.owner_chats:
                return (f"{brand}\nНомер этого чата: <code>{chat}</code>\n"
                        "Отправьте его администратору защиты, чтобы получать уведомления о вашем сайте.")
            return HELP.format(brand=brand) + f"\n\nНомер чата: <code>{chat}</code>"
        if not mine and chat not in self.edge.settings.owner_chats:
            return None
        owner = chat in self.edge.settings.owner_chats
        if cmd == "/help":
            return HELP.format(brand=brand) + (OWNER_HELP if owner else "")
        if cmd == "/cabinet":
            from .clients import client_name
            sites = [self._pick(chat, args[0])] if args else mine
            names = sorted({client_name(s) for s in sites if s})
            if not names:
                return "Укажите сайт: /cabinet shop.kz"
            lines = []
            for name in names[:10]:
                client = self.edge.clients.ensure(name)
                lines.append(f"<b>{esc(name)}</b>\n{esc(self.edge.panel.cabinet_url(client))}")
            return ("Кабинет — все сайты, события, отчёты и оплата. Ссылка — это ключ: не пересылайте её "
                    "посторонним.\n\n" + "\n\n".join(lines))
        if cmd == "/badge":
            from .badge import SNIPPET
            site = self._pick(chat, args[0] if args else None)
            if site is None:
                return "Укажите сайт: /badge shop.kz"
            return (f"Вставьте в подвал {esc(site.domain)} (например, в виджет «HTML»):\n<code>{esc(SNIPPET)}</code>\n"
                    f"Посмотреть: https://{esc(site.domain)}/_aegis/verify — знак работает только на защищённом домене.")
        if cmd in ("/allow", "/deny"):
            if not args:
                return f"Укажите код из сообщения: {cmd} K7P2QM"
            mine = {s.domain for s in self._sites_for(chat)}
            return self.edge.gate.decide(chat, args[0], cmd == "/allow", mine)
        if cmd == "/gate":
            site = self._pick(chat, args[0] if args and "." in args[0] else None)
            rest = [a.lower() for a in args if "." not in a]
            if site is None:
                return "Укажите сайт: /gate shop.kz on"
            if rest[:1] == ["on"] or rest[:1] == ["off"]:
                return self.edge.gate.switch(site.domain, rest[0] == "on")
            if rest[:1] == ["forget"]:
                return f"Забыли устройств: {self.edge.gate.forget(site.domain)}. Каждое снова попросит подтверждения."
            devices = self.edge.gate.devices(site.domain)
            state = "включён" if self.edge.gate.enabled(site.domain) else "выключен"
            lines = [f"Второй замок на админку {esc(site.domain)} {state}. Устройств с доступом: {len(devices)}"]
            lines += [f"• {esc(d['name'])}, {esc(d['ip'])}" for d in list(devices.values())[:15]]
            lines.append(f"/gate {esc(site.domain)} on|off · /gate {esc(site.domain)} forget — забыть все устройства")
            return "\n".join(lines)
        if cmd in ("/scripts", "/trust"):
            site = self._pick(chat, args[0] if args else None)
            if site is None:
                return f"Укажите сайт: {cmd} shop.kz" + (" домен-скрипта" if cmd == "/trust" else "")
            if cmd == "/scripts":
                return self.edge.scripts.summary(site.domain)
            if len(args) < 2:
                return f"Укажите домен скрипта: /trust {esc(site.domain)} cdn.example.com (список: /scripts {esc(site.domain)})"
            return (f"Готово: {esc(args[1])} отмечен как ваш скрипт на {esc(site.domain)}." if
                    self.edge.scripts.trust(site.domain, args[1]) else f"Такого скрипта на {esc(site.domain)} не видели.")
        if cmd in ("/code", "/fix", "/unfix"):
            site = self._pick(chat, args[0] if args else None)
            if site is None:
                return f"Укажите сайт: {cmd} shop.kz" + (" <id>" if cmd != "/code" else "")
            if cmd == "/code":
                return self.edge.agents.summary(site.domain)
            if len(args) < 2:
                return f"Укажите исправление: {cmd} {esc(site.domain)} <id> (список: /code {esc(site.domain)})"
            return self.edge.agents.decide(site.domain, args[1].strip().lower(), undo=cmd == "/unfix")
        if cmd in ("/approve", "/reject", "/signups", "/paid") and not owner:
            return None
        if cmd == "/signups":
            waiting = self.edge.panel.pending()
            if not waiting:
                return "Новых заявок нет."
            return "<b>Заявки</b>\n" + "\n".join(
                f"{esc(r['domain'])} — {esc(r['name'])}, {esc(r['contact'])}: /approve {esc(r['domain'])}"
                for r in waiting[:20])
        if cmd in ("/approve", "/reject"):
            if not args:
                return f"Укажите сайт: {cmd} shop.kz"
            return (self.edge.panel.approve if cmd == "/approve" else self.edge.panel.reject)(args[0])
        if cmd == "/paid":
            from .clients import client_name
            site = self._pick(chat, args[0] if args else None)
            if site is None:
                return "Укажите сайт: /paid shop.kz [месяцев]"
            try:
                months = int(args[1]) if len(args) > 1 else 1
                client = self.edge.clients.ensure(client_name(site), plan=site.plan)
                client = self.edge.clients.pay(client.name, months)
            except (ValueError, KeyError) as exc:
                return esc(str(exc))
            from .clients import billing_ru
            return f"<b>{esc(client.name)}</b>: {esc(billing_ru(client))}."
        if cmd == "/sites":
            if chat not in self.edge.settings.owner_chats:
                return None
            lines = [f"{esc(s.domain)} — {esc(s.status_ru())} ({esc(s.cms)})" for s in mine]
            return "<b>Сайты</b>\n" + ("\n".join(lines) if lines else "пока ни одного: aegis edge add")
        if cmd == "/status":
            sites = [self._pick(chat, args[0])] if args else mine
            sites = [s for s in sites if s]
            if not sites:
                return "Такого сайта нет среди ваших."
            return "\n\n".join(self.status_text(s) for s in sites[:10])
        if cmd in ("/pause", "/resume"):
            site = self._pick(chat, args[0] if args else None)
            if site is None:
                return "Укажите сайт: " + cmd + " shop.kz"
            mode = "monitor" if cmd == "/pause" else "block"
            changes = {"mode": mode} if mode == "monitor" else {"mode": mode, "learn_until": ""}
            updated = self.edge.registry.update(site.domain, **changes)
            self.edge.reload(force=True)
            if mode == "monitor":
                return (f"<b>{esc(site.domain)}</b>: блокировки выключены. Атаки продолжают записываться.\n"
                        f"Включить обратно: /resume {esc(site.domain)}")
            return f"<b>{esc(site.domain)}</b>: {esc(updated.status_ru())}."
        if cmd == "/siege":
            site = self._pick(chat, args[0] if args else None)
            if site is None:
                return "Укажите сайт: /siege shop.kz (выключить: /siege shop.kz off)"
            if len(args) > 1 and args[1].lower() in ("off", "выкл", "stop"):
                lifted = self.edge.gateway.lift_siege(site.domain)
                return (f"<b>{esc(site.domain)}</b>: режим осады выключен." if lifted
                        else f"<b>{esc(site.domain)}</b>: режим осады и так выключен.")
            self.edge.gateway.siege(site.domain, 60, "включён вручную")
            return (f"<b>{esc(site.domain)}</b>: режим осады на час. Люди проходят проверку браузера за пару "
                    f"секунд, боты без браузера — нет. Платёжные уведомления и обмен с 1С идут без проверки.\n"
                    f"Выключить: /siege {esc(site.domain)} off")
        if cmd == "/unban":
            if not args:
                return "Укажите адрес: /unban 203.0.113.7"
            try:
                ip = str(ipaddress.ip_address(args[0]))
            except ValueError:
                return "Это не IP-адрес."
            targets = [self._pick(chat, args[1])] if len(args) > 1 else mine
            freed = []
            for site in [s for s in targets if s]:
                shield = self.edge.shield(site.domain)
                if shield is not None and shield.core.unlock(ip):
                    freed.append(site.domain)
            shared = getattr(self.edge.gateway, "shared_bans", None)
            if shared is not None and len(args) == 1 and chat in self.edge.settings.owner_chats and shared.lift(ip):
                freed.append("общий бан всех сайтов")
            return (f"Адрес {esc(ip)} разблокирован: {esc(', '.join(freed))}." if freed
                    else f"Адрес {esc(ip)} сейчас нигде не заблокирован.")
        if cmd == "/report":
            site = self._pick(chat, args[0] if args else None)
            if site is None:
                return "Укажите сайт: /report shop.kz 2026-11"
            month = args[1] if len(args) > 1 else date.today().strftime("%Y-%m")
            try:
                from .report import build_report
                pdf = build_report(self.edge, site, month)
            except ValueError as exc:
                return esc(str(exc))
            except ImportError:
                return "Для отчётов на сервере нужен пакет reportlab: pip install 'aegis-selfheal[edge]'"
            self.send_document(chat, f"aegis-{site.domain}-{month}.pdf", pdf, f"Отчёт о защите {site.domain} за {month}")
            return None
        return "Не знаю такой команды. /help"

    def _join(self, chat: int, code: str) -> str:
        """The cabinet's "get alerts in Telegram" link: this chat starts getting the client's alerts."""
        from .clients import sites_of
        client = self.edge.clients.by_link_code(code) if len(code) == 20 else None
        if client is None:
            return "Ссылка не подошла. Откройте её ещё раз из кабинета."
        mine = sites_of(self.edge.sites.values(), client.name)
        for site in mine:
            if chat not in site.chats:
                self.edge.registry.update(site.domain, chats=sorted({*site.chats, chat}))
        self.edge.reload(force=True)
        names = ", ".join(s.domain for s in mine) or "—"
        return (f"Готово: этот чат получает тревоги о сайтах {esc(names)}.\n"
                "Команды: /status, /report, /pause, /cabinet. Всё: /help")

    def siege_alert(self, spec, on: bool, reason: str) -> None:
        site = self.edge.site(spec.name)
        if site is None:
            return
        if on:
            text = (f"<b>{esc(site.domain)}</b>: включён режим осады ({esc(reason)}). Посетители проходят быструю "
                    f"проверку браузера, боты без браузера отсекаются. Выключить: /siege {esc(site.domain)} off")
        else:
            text = f"<b>{esc(site.domain)}</b>: режим осады закончился, сайт работает как обычно."
        for chat in {*self.edge.settings.owner_chats, *site.chats}:
            self.send(chat, text)

    def status_text(self, site) -> str:
        today = self.edge.stats.day(site.domain, date.today().isoformat())
        top = sorted(today["by_type"].items(), key=lambda kv: -kv[1])[:3]
        kinds = ", ".join(f"{REASONS_RU.get(k, k)} — {v}" for k, v in top) or "атак не было"
        siege = "\nРежим осады включён" if self.edge.gateway.siege_active(site.domain) else ""
        return (f"<b>{esc(site.domain)}</b>: {esc(site.status_ru())}{siege}\n"
                f"Сегодня: {today['requests']} запросов, остановлено {today['blocked']} из {today['attacks']} атак\n"
                f"{esc(kinds)}")

    # ------------------------------------------------------------ polling --
    def poll_once(self) -> int:
        result = self.call("getUpdates", {"offset": self._offset, "timeout": self.poll_timeout,
                                          "allowed_updates": ["message"]}, timeout=self.poll_timeout + 10)
        handled = 0
        for update in result.get("result", []):
            self._offset = max(self._offset, update["update_id"] + 1)
            message = update.get("message") or {}
            chat = (message.get("chat") or {}).get("id")
            text = message.get("text") or ""
            if chat is None:
                continue
            try:
                reply = self.handle(int(chat), text)
            except Exception:
                reply = "Что-то пошло не так. Попробуйте ещё раз через минуту."
            if reply:
                self.send(int(chat), reply)
            handled += 1
        return handled

    def _poll(self) -> None:
        while not self._stop.is_set():
            try:
                self.poll_once()
            except Exception:
                self._stop.wait(5)

    def start(self) -> None:
        threading.Thread(target=self._deliver, daemon=True, name="aegis-telegram-send").start()
        threading.Thread(target=self._poll, daemon=True, name="aegis-telegram-poll").start()

    def stop(self) -> None:
        self._stop.set()
