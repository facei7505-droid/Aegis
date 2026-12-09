"""The client's side of the service, served by the edge itself: a cabinet and self-service connection.

Cabinet: `https://<any protected domain or panel_host>/_aegis/c/<token>` — every site of one client on one
page (a studio sees all ten): protection mode, whether the site answers, attacks today and over 30 days,
the latest stopped requests, monthly reports, the invoice and what is paid. Read-only; the secret link is
the key (`aegis edge client link`, /cabinet in Telegram), and a new link cancels the old one.

Connection: `https://<panel_host>/_aegis/connect` (settings `signup`: off | approve | auto). The visitor
names a domain; the address it points to now becomes the origin, the owner approves in Telegram (or it is
approved at once), the site starts in learning mode and the page tells the client which DNS record to
change. Nothing is proxied until the client moves DNS, and moving DNS is what proves the domain is theirs.
"""
from __future__ import annotations

import html
import ipaddress
import json
import os
import re
import secrets
import socket
import tempfile
import threading
import time
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import parse_qs, quote

from ..shield.core import REASONS_RU
from .clients import (Client, billing_ru, billing_state, client_name, invoice_html, monthly_price, money,
                      sites_of)
from .sites import PLANS, Site, normalize_domain

if TYPE_CHECKING:
    from .server import Edge

CMS = {"generic": "Другая / самописный", "wordpress": "WordPress", "bitrix": "1С-Битрикс", "opencart": "OpenCart"}
MAX_PENDING = 50
SIGNUPS_PER_HOUR = 5
_TOKEN = r"[A-Za-z0-9_-]{16,64}"
_SOC = re.compile(rf"^/_aegis/c/({_TOKEN})/(soc|api)/?$")
_ROUTE = re.compile(rf"^/_aegis/c/({_TOKEN})(?:/(invoice)(?:/(\d{{4}}-\d{{2}}))?|/report/([a-z0-9.-]+)/(\d{{4}}-\d{{2}}))?/?$")
_CONNECT = re.compile(rf"^/_aegis/connect(?:/({_TOKEN}))?/?$")
_dns_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="aegis-dns")
e = html.escape


def resolve(domain: str, timeout: float = 3.0) -> list[str]:
    """IPv4 addresses the domain points to now ([] if none or too slow)."""
    def look():
        return sorted({ai[4][0] for ai in socket.getaddrinfo(domain, 443, socket.AF_INET, socket.SOCK_STREAM)})
    try:
        return _dns_pool.submit(look).result(timeout=timeout)
    except (FutureTimeout, OSError, UnicodeError):
        return []


def ru_date(ts: float) -> str:
    return datetime.fromtimestamp(ts).strftime("%d.%m %H:%M")


def recent_incidents(log: Path, limit: int = 15, tail_bytes: int = 96_000) -> list[dict]:
    """The last incidents of one site, newest first, from the end of its log only."""
    try:
        with log.open("rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - tail_bytes))
            chunk = fh.read().decode("utf-8", "replace")
    except FileNotFoundError:
        return []
    out = []
    for line in reversed(chunk.splitlines()[1 if size > tail_bytes else 0:]):
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
        if len(out) >= limit:
            break
    return out


class Panel:
    def __init__(self, edge: "Edge"):
        self.edge = edge
        self.signups_path = Path(edge.home) / "signups.json"
        self._lock = threading.Lock()
        self._recent: dict[str, deque] = {}

    # ---------------------------------------------------------------- links --
    def cabinet_url(self, client: Client) -> str:
        host = self.edge.settings.panel_host
        if not host:
            mine = sites_of(self.edge.sites.values(), client.name)
            host = mine[0].domain if mine else "<домен>"
        return f"https://{host}/_aegis/c/{client.token}"

    def client_of(self, site: Site) -> Client:
        return self.edge.clients.ensure(client_name(site), plan=site.plan)

    # ----------------------------------------------------------------- WSGI --
    def __call__(self, environ, start_response):
        """A response for the panel's own addresses, or None to let the request go on to the site."""
        path = environ.get("PATH_INFO", "/")
        host = environ.get("HTTP_HOST", "").split(":")[0].lower()
        method = environ.get("REQUEST_METHOD", "GET").upper()
        panel_host = self.edge.settings.panel_host
        if panel_host and host == panel_host and path in ("", "/"):
            if self.edge.settings.signup == "off":
                return self._page(start_response, "404 Not Found", "Не найдено", "<p>Здесь ничего нет.</p>")
            return self._redirect(start_response, "/_aegis/connect")
        m = _SOC.match(path)
        if m:
            if method not in ("GET", "HEAD"):
                return self._text(start_response, "405 Method Not Allowed", "")
            return self._soc_route(m.group(1), m.group(2), start_response)
        m = _ROUTE.match(path)
        if m:
            if method not in ("GET", "HEAD"):
                return self._text(start_response, "405 Method Not Allowed", "")
            return self._cabinet_route(m, start_response)
        m = _CONNECT.match(path)
        if m:
            own_host = host == panel_host or (not panel_host and host not in self._site_hosts())
            if self.edge.settings.signup == "off" or not own_host:
                return self._page(start_response, "404 Not Found", "Не найдено", "<p>Здесь ничего нет.</p>")
            if m.group(1):
                return self._signup_status(m.group(1), start_response)
            if method == "POST":
                return self._signup_post(environ, start_response)
            return self._signup_form(start_response)
        return None

    def _site_hosts(self) -> set[str]:
        return {h for s in self.edge.sites.values() for h in s.hosts()}

    # -------------------------------------------------------------- cabinet --
    def _cabinet_route(self, m, start_response):
        client = self.edge.clients.by_token(m.group(1))
        if client is None:
            time.sleep(0.2)   # guessing is pointless (24 random bytes) and now also slow
            return self._page(start_response, "404 Not Found", "Ссылка не работает",
                              "<p>Эта ссылка на кабинет больше не действует. Попросите новую у поддержки.</p>")
        mine = sites_of(self.edge.sites.values(), client.name)
        if m.group(2) == "invoice":
            month = m.group(3) or date.today().strftime("%Y-%m")
            body = invoice_html(client, mine, month, self.edge.settings.seller, self.edge.settings.payment_note)
            return self._html(start_response, "200 OK", body, script=True)
        if m.group(4):
            site = next((s for s in mine if s.domain == m.group(4)), None)
            if site is None:
                return self._page(start_response, "404 Not Found", "Не найдено", "<p>Такого сайта нет в кабинете.</p>")
            try:
                from .report import build_report
                pdf = build_report(self.edge, site, m.group(5))
            except ImportError:
                return self._page(start_response, "503 Service Unavailable", "Отчёт недоступен",
                                  "<p>Отчёты в PDF на этом сервере не включены.</p>")
            except ValueError as exc:
                return self._page(start_response, "400 Bad Request", "Отчёт", f"<p>{e(str(exc))}</p>")
            start_response("200 OK", [("Content-Type", "application/pdf"), ("Content-Length", str(len(pdf))),
                                      ("Content-Disposition", f'inline; filename="aegis-{site.domain}-{m.group(5)}.pdf"'),
                                      *self._security_headers()])
            return [pdf]
        return self._html(start_response, "200 OK", self.cabinet_html(client, mine))

    def _soc_route(self, token: str, what: str, start_response):
        from .soc import soc_data, soc_html
        client = self.edge.clients.by_token(token)
        if client is None:
            time.sleep(0.2)
            return self._page(start_response, "404 Not Found", "Ссылка не работает",
                              "<p>Эта ссылка на кабинет больше не действует. Попросите новую у поддержки.</p>")
        mine = sites_of(self.edge.sites.values(), client.name)
        if what == "api":
            body = json.dumps(soc_data(self.edge, client, mine), ensure_ascii=False, default=str).encode("utf-8")
            kind = "application/json; charset=utf-8"
        else:
            body, kind = soc_html().encode("utf-8"), "text/html; charset=utf-8"
        csp = ("default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; "
               "img-src data: blob:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        start_response("200 OK", [("Content-Type", kind), ("Content-Length", str(len(body))),
                                  ("Content-Security-Policy", csp), ("Cache-Control", "no-store"),
                                  ("Referrer-Policy", "no-referrer"), ("X-Content-Type-Options", "nosniff"),
                                  ("X-Frame-Options", "DENY"), ("X-Robots-Tag", "noindex")])
        return [body]

    def site_summary(self, site: Site, today: date) -> dict:
        stats = self.edge.stats
        now = stats.day(site.domain, today.isoformat())
        month = stats.period(site.domain, today - timedelta(days=29), today)
        guard = {}
        try:
            guard = json.loads((Path(self.edge.home) / "guard" / f"{site.domain}.json").read_text(encoding="utf-8"))
        except (FileNotFoundError, ValueError):
            pass
        return {"site": site, "today": now, "month": month, "down_since": guard.get("down_since") or 0,
                "guarded": bool(guard), "siege": self.edge.gateway.siege_active(site.domain)}

    def cabinet_html(self, client: Client, mine: list[Site], today: date | None = None) -> str:
        today = today or date.today()
        settings = self.edge.settings
        summaries = sorted((self.site_summary(s, today) for s in mine),   # trouble first
                           key=lambda x: (not x["down_since"], x["site"].effective_mode(today) == "block", x["site"].domain))
        blocked = sum(x["month"]["blocked"] for x in summaries)
        requests = sum(x["month"]["requests"] for x in summaries)
        kinds = Counter()
        for x in summaries:
            kinds.update(x["month"]["by_type"])
        state, _ = billing_state(client, today)
        cards = "".join(self._site_card(x, client, today) for x in summaries) or \
            "<p class=muted>Сайты ещё не подключены.</p>"
        events = []
        for site in mine:
            for inc in recent_incidents(Path(self.edge.home) / "logs" / f"{site.domain}.incidents.jsonl"):
                events.append((inc.get("timestamp", 0), site.domain, inc))
        events.sort(key=lambda x: -x[0])
        rows = "".join(
            f"<tr><td class=t>{e(ru_date(ts))}</td><td>{e(domain)}</td>"
            f"<td>{e(_cap(REASONS_RU.get(inc.get('attack_type', ''), 'подозрительный запрос')))}</td>"
            f"<td>{'<b class=stop>остановлено</b>' if inc.get('blocked') else 'записано'}</td>"
            f"<td class=path><code>{e(str(inc.get('method', '')))} {e(str(inc.get('path', ''))[:80])}</code></td>"
            f"<td class=t>{e(str(inc.get('client', '')))}</td></tr>" for ts, domain, inc in events[:15])
        journal = (f"<table class=log><tr><th>Когда</th><th>Сайт</th><th>Что было</th><th>Итог</th><th>Адрес</th>"
                   f"<th>Откуда</th></tr>{rows}</table>") if rows else "<p class=muted>За последнее время атак не было.</p>"
        top = "".join(f"{_cap(REASONS_RU.get(k, k))} — {_n(v)}" for k, v in kinds.most_common(1)) or "атак не было"
        bot = settings.bot_username.lstrip("@")
        alerts = (f'<a class=btn href="https://t.me/{e(bot)}?start=c_{client.link_code}">Получать тревоги в Telegram</a>'
                  if bot else f"<span class=muted>Тревоги в Telegram: напишите боту <code>/start c_{client.link_code}</code></span>")
        price = monthly_price(client, len(mine))
        contact = f" · Поддержка: {e(settings.contact)}" if settings.contact else ""
        return _layout(f"Кабинет — {client.name}", self._cabinet_body(
            client, mine, blocked, requests, top, cards, journal, alerts, price, contact, state, today))

    def _cabinet_body(self, client, mine, blocked, requests, top, cards, journal, alerts, price,
                      contact, state, today) -> str:
        settings = self.edge.settings
        return f"""
<header class=top><span class=brand>{_SHIELD}{e(settings.brand)}</span><span class=muted>{e(client.name)}</span></header>
<section class=hero>
  <p><a class=btn href="/_aegis/c/{e(client.token)}/soc">Центр наблюдения: всё в реальном времени</a></p>
  <h1>{e(_sites_word(len(mine)))} под охраной</h1>
  <div class=kpis>
    <div><b>{_n(blocked)}</b><span>атак остановлено за 30 дней</span></div>
    <div><b>{_n(requests)}</b><span>запросов проверено за 30 дней</span></div>
    <div><b class=small>{e(top)}</b><span>чаще всего пытались</span></div>
  </div>
</section>
<section><h2>Сайты</h2><div class=cards>{cards}</div></section>
<section><h2>Последние события</h2>{journal}</section>
<section class=pay><h2>Оплата</h2>
  <p class="bill {state}">{e(_cap(billing_ru(client, today)))}</p>
  <p>Тариф «{e(PLANS[client.plan])}», {money(price)} в месяц. <a href="/_aegis/c/{client.token}/invoice">Счёт на оплату</a></p>
  <p>{alerts}</p>
</section>
<footer class=muted>Данные обновляются каждые 10 секунд. Пароли, карты и телефоны в журнале замаскированы.{contact}</footer>
"""

    def _site_card(self, x: dict, client: Client, today: date) -> str:
        site, now, month = x["site"], x["today"], x["month"]
        mode = "on" if site.effective_mode(today) == "block" else "learn" if site.mode == "block" else "pause"
        if x["down_since"]:
            alive = f"<span class=bad>не отвечает с {e(ru_date(x['down_since']))}</span>"
        elif x["guarded"]:
            alive = "<span class=ok>сайт отвечает</span>"
        else:
            alive = "<span class=muted>проверка ещё не проходила</span>"
        series = month.get("series", [])
        peak = max([d[2] for d in series] + [1])
        bars = "".join(f'<rect x="{i * 6}" y="{36 - max(1, round(34 * d[2] / peak))}" width="4" '
                       f'height="{max(1, round(34 * d[2] / peak))}" rx="1"><title>{e(d[0])}: {d[2]}</title></rect>'
                       for i, d in enumerate(series))
        top = ", ".join(f"{_cap(REASONS_RU.get(k, k))} — {v}" for k, v in
                        sorted(month["by_type"].items(), key=lambda kv: -kv[1])[:3]) or "атак не было"
        this_month, last_month = today.strftime("%Y-%m"), (today.replace(day=1) - timedelta(days=1)).strftime("%Y-%m")
        reports = " · ".join(f'<a href="/_aegis/c/{client.token}/report/{e(site.domain)}/{m}">{label}</a>'
                             for m, label in ((this_month, "этот месяц"), (last_month, "прошлый месяц")))
        siege = "<p class=warn>Включён режим осады: посетители проходят быструю проверку браузера.</p>" if x["siege"] else ""
        return f"""<article class="card {mode}">
  <div class=row><h3>{e(site.domain)}</h3>{alive}</div>
  <p class=mode>{e(_cap(site.status_ru(today)))}</p>{siege}
  <div class=nums><div><b>{_n(now['blocked'])}</b><span>остановлено сегодня</span></div>
    <div><b>{_n(month['blocked'])}</b><span>за 30 дней</span></div>
    <div><b>{_n(now['requests'])}</b><span>запросов сегодня</span></div></div>
  <svg class=spark viewBox="0 0 180 36" preserveAspectRatio="none" role="img" aria-label="Остановленные атаки по дням">{bars}</svg>
  <p class=muted>{e(top)}</p>
  <p class=muted>Отчёт PDF: {reports}</p>
</article>"""

    # -------------------------------------------------------------- signup --
    def _load_signups(self) -> dict:
        try:
            return json.loads(self.signups_path.read_text(encoding="utf-8") or "{}")
        except (FileNotFoundError, ValueError):
            return {}

    def _save_signups(self, data: dict) -> None:
        self.signups_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.signups_path.parent, prefix=".signups.", suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(data, ensure_ascii=False, indent=1) + "\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.signups_path)

    def _visitor(self, environ) -> str:
        remote = environ.get("REMOTE_ADDR", "")
        forwarded = [a.strip() for a in environ.get("HTTP_X_FORWARDED_FOR", "").split(",") if a.strip()]
        try:
            private = not ipaddress.ip_address(remote).is_global
        except ValueError:
            private = True
        return forwarded[-1] if private and forwarded else remote   # Caddy appends the visitor last

    def check_origin(self, domain: str) -> tuple[str | None, str]:
        """The address the domain points to now, if it can be a client's server; else None and why not."""
        found = resolve(domain)
        if not found:
            return None, "Домен не найден в DNS. Проверьте написание: например, shop.kz"
        ip = found[0]
        if ip == self.edge.settings.server_ip:
            return None, "Домен уже указывает на сервер защиты. Напишите в поддержку — подключим вручную."
        if not ipaddress.ip_address(ip).is_global:
            return None, "Домен указывает на внутренний адрес. Такой сайт подключить нельзя."
        return ip, ""

    def submit(self, domain: str, cms: str, plan: str, contact: str, name: str, visitor: str = "",
               source: str = "") -> tuple[dict | None, str]:
        """A new connection request (the form, or a test). Returns (request, "") or (None, why not)."""
        try:
            domain = normalize_domain(domain)
        except ValueError:
            return None, "Это не похоже на адрес сайта. Пример: shop.kz"
        if cms not in CMS or plan not in PLANS:
            return None, "Выберите CMS и тариф из списка."
        contact, name = contact.strip()[:80], name.strip()[:120]
        if not contact:
            return None, "Оставьте Telegram или телефон, чтобы мы могли связаться."
        if domain in self._site_hosts():
            return None, "Этот сайт уже под защитой."
        now = time.time()
        with self._lock:
            hits = self._recent.setdefault(visitor, deque())
            while hits and now - hits[0] > 3600:
                hits.popleft()
            if len(hits) >= SIGNUPS_PER_HOUR:
                return None, "Слишком много заявок с вашего адреса. Попробуйте через час или напишите в Telegram."
            signups = self._load_signups()
            if any(r["domain"] == domain and r["state"] == "pending" for r in signups.values()):
                return None, "Заявка на этот сайт уже есть, мы её рассматриваем."
            if sum(r["state"] == "pending" for r in signups.values()) >= MAX_PENDING:
                return None, "Сейчас слишком много заявок. Напишите нам в Telegram."
            hits.append(now)
        origin, why = self.check_origin(domain)
        if origin is None:
            return None, why
        token = secrets.token_urlsafe(18)
        request = {"domain": domain, "origin": origin, "cms": cms, "plan": plan, "contact": contact,
                   "name": name or domain, "created": now, "state": "pending", "visitor": visitor}
        with self._lock:
            signups = self._load_signups()
            signups[token] = request
            self._save_signups(signups)
        if self.edge.settings.signup == "auto":
            self.approve(domain)
        else:
            self._tell_owner(f"Новая заявка на защиту: <b>{e(domain)}</b> ({e(CMS[cms])}, тариф «{e(PLANS[plan])}»)\n"
                             + (f"Откуда: {e(source)}\n" if source else "")
                             + f"Сервер сайта сейчас: {e(origin)}\nКлиент: {e(request['name'])}, {e(contact)}\n"
                             f"Подключить: /approve {e(domain)}\nОтказать: /reject {e(domain)}")
        return {**request, "token": token}, ""

    def _find(self, domain: str) -> tuple[str, dict] | tuple[None, None]:
        try:
            domain = normalize_domain(domain)
        except ValueError:
            return None, None
        for token, r in sorted(self._load_signups().items(), key=lambda kv: -kv[1]["created"]):
            if r["domain"] == domain:
                return token, r
        return None, None

    def approve(self, domain: str) -> str:
        token, r = self._find(domain)
        if r is None:
            return "Заявки на этот сайт нет."
        if r["state"] != "pending":
            return f"Заявка уже {'одобрена' if r['state'] == 'approved' else 'отклонена'}."
        origin, why = self.check_origin(r["domain"])   # DNS may have changed since the form
        if origin is None:
            return f"Не подключено: {why}"
        aliases = [r["domain"][4:]] if r["domain"].startswith("www.") else [f"www.{r['domain']}"]
        site = Site(r["domain"], origin, cms=r["cms"], aliases=aliases, client=r["name"], plan=r["plan"])
        try:
            self.edge.registry.add(site, learn_days=7)
        except ValueError as exc:
            return f"Не подключено: {exc}"
        self.edge.clients.ensure(r["name"], plan=r["plan"], contact=r["contact"])
        self._set_state(token, "approved")
        self.edge.reload(force=True)
        return (f"<b>{e(r['domain'])}</b> добавлен: 7 дней обучения, сервер {e(origin)}. "
                f"Клиент увидит инструкцию по DNS на странице заявки.")

    def reject(self, domain: str) -> str:
        token, r = self._find(domain)
        if r is None or r["state"] != "pending":
            return "Заявки на этот сайт нет."
        self._set_state(token, "rejected")
        return f"Заявка {e(r['domain'])} отклонена."

    def pending(self) -> list[dict]:
        return [r for r in self._load_signups().values() if r["state"] == "pending"]

    def _set_state(self, token: str, state: str) -> None:
        with self._lock:
            signups = self._load_signups()
            if token in signups:
                signups[token]["state"] = state
                self._save_signups(signups)

    def _tell_owner(self, text: str) -> None:
        bot = self.edge.bot
        if bot is not None:
            for chat in self.edge.settings.owner_chats:
                bot.send(chat, text)

    def _signup_form(self, start_response, error: str = "", values: dict | None = None):
        v = values or {}
        options = lambda items, chosen: "".join(  # noqa: E731
            f'<option value="{k}"{" selected" if k == chosen else ""}>{e(label)}</option>' for k, label in items)
        prices = {"start": "9 900 ₸/мес", "business": "19 900 ₸/мес", "studio": "79 000 ₸/мес за 10 сайтов"}
        body = f"""
<header class=top><span class=brand>{_SHIELD}{e(self.edge.settings.brand)}</span></header>
<section class=narrow>
<h1>Подключить защиту</h1>
<p class=muted>Первые 7 дней защита только наблюдает и ничего не блокирует. Код сайта и хостинг не трогаем.</p>
{f'<p class=err role=alert>{e(error)}</p>' if error else ''}
<form method=post action="/_aegis/connect" class=form>
  <label>Адрес сайта<input name=domain required placeholder="shop.kz" value="{e(v.get('domain', ''))}" autocomplete=url inputmode=url></label>
  <label>На чём сделан сайт<select name=cms>{options(CMS.items(), v.get('cms', 'wordpress'))}</select></label>
  <label>Тариф<select name=plan>{options(((k, f'{PLANS[k]} — {prices[k]}') for k in PLANS), v.get('plan', 'start'))}</select></label>
  <label>Компания или ваше имя<input name=name maxlength=120 value="{e(v.get('name', ''))}" placeholder="ИП Ромашка"></label>
  <label>Telegram или телефон<input name=contact required maxlength=80 value="{e(v.get('contact', ''))}" placeholder="@romashka"></label>
  <button class=btn type=submit>Отправить заявку</button>
</form>
</section>"""
        return self._html(start_response, "200 OK", _layout("Подключить защиту", body))

    def _signup_post(self, environ, start_response):
        try:
            size = min(int(environ.get("CONTENT_LENGTH") or 0), 4096)
        except ValueError:
            size = 0
        form = {k: v[0] for k, v in parse_qs(environ["wsgi.input"].read(size).decode("utf-8", "replace")).items()}
        request, why = self.submit(form.get("domain", ""), form.get("cms", ""), form.get("plan", ""),
                                   form.get("contact", ""), form.get("name", ""), self._visitor(environ))
        if request is None:
            return self._signup_form(start_response, why, form)
        return self._redirect(start_response, f"/_aegis/connect/{quote(request['token'])}")

    def _signup_status(self, token: str, start_response):
        r = self._load_signups().get(token)
        if r is None:
            return self._page(start_response, "404 Not Found", "Заявка не найдена", "<p>Такой заявки нет.</p>")
        server = self.edge.settings.server_ip or "адрес сервера защиты"
        steps = []
        if r["state"] == "rejected":
            steps.append("<p class=err>Заявка отклонена. Напишите нам, если это ошибка.</p>")
        elif r["state"] == "pending":
            steps.append("<li class=now><b>Заявка у нас.</b> Проверяем сайт и подключаем — обычно в течение рабочего "
                         "дня. Эта страница обновится сама.</li>")
        else:
            pointed = server in resolve(r["domain"]) if self.edge.settings.server_ip else False
            site = self.edge.site(r["domain"])
            client = self.edge.clients.get(client_name(site)) if site else None
            steps.append("<li class=done><b>Заявка одобрена.</b> Сайт добавлен в защиту.</li>")
            if pointed:
                steps.append("<li class=done><b>DNS настроен.</b> Трафик идёт через Щит. Первые 7 дней атаки "
                             "только записываются.</li>")
            else:
                hosts = ", ".join(e(h) for h in ([site.domain, *site.aliases] if site else [r["domain"]]))
                steps.append(f"""<li class=now><b>Поменяйте A-запись домена.</b> В панели регистратора или хостинга для
                    {hosts} укажите IP <code>{e(server)}</code> вместо <code>{e(r['origin'])}</code>.
                    Изменение расходится от нескольких минут до суток; эта страница проверяет его сама.</li>""")
            if client:
                steps.append(f'<li><a class=btn href="/_aegis/c/{client.token}">Открыть кабинет</a> '
                             f'<span class=muted>Сохраните ссылку: это ключ к кабинету.</span></li>')
        body = f"""
<header class=top><span class=brand>{_SHIELD}{e(self.edge.settings.brand)}</span></header>
<section class=narrow><h1>Подключение {e(r['domain'])}</h1><ol class=steps>{''.join(steps)}</ol></section>"""
        return self._html(start_response, "200 OK", _layout(f"Подключение {r['domain']}", body),
                          refresh=None if r["state"] == "rejected" else 60)

    # ------------------------------------------------------------ responses --
    @staticmethod
    def _security_headers(script: bool = False) -> list[tuple[str, str]]:
        csp = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; base-uri 'none'; " \
              "frame-ancestors 'none'" + ("; script-src 'unsafe-inline'" if script else "")
        return [("Content-Security-Policy", csp), ("Cache-Control", "no-store"), ("Referrer-Policy", "no-referrer"),
                ("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY"), ("X-Robots-Tag", "noindex")]

    def _html(self, start_response, status: str, body: str, script: bool = False, refresh: int | None = None):
        data = body.encode("utf-8")
        headers = [("Content-Type", "text/html; charset=utf-8"), ("Content-Length", str(len(data))),
                   *self._security_headers(script)]
        if refresh:
            headers.append(("Refresh", str(refresh)))
        start_response(status, headers)
        return [data]

    def _page(self, start_response, status: str, title: str, inner: str):
        return self._html(start_response, status, _layout(title, f"<section class=narrow><h1>{e(title)}</h1>{inner}</section>"))

    def _redirect(self, start_response, location: str):
        start_response("303 See Other", [("Location", location), ("Content-Length", "0"), *self._security_headers()])
        return [b""]

    @staticmethod
    def _text(start_response, status: str, text: str):
        data = text.encode()
        start_response(status, [("Content-Type", "text/plain; charset=utf-8"), ("Content-Length", str(len(data)))])
        return [data]


# -------------------------------------------------------------- billing --
def reminders(edge: "Edge", today: date | None = None) -> list[tuple[int, str]]:
    """(chat, text) to send today: clients before paid_until runs out, the owner when it is overdue."""
    today = today or date.today()
    out = []
    for client in edge.clients.load().values():
        state, days = billing_state(client, today)
        if state == "none":
            continue
        mine = sites_of(edge.sites.values(), client.name)
        if not mine:
            continue
        link = edge.panel.cabinet_url(client) + "/invoice"
        if state in ("paid", "due") and days in (7, 3, 1, 0):
            when = "сегодня последний оплаченный день" if days == 0 else f"оплачено до {client.paid_until[8:10]}." \
                f"{client.paid_until[5:7]} (осталось {days} дн.)"
            text = (f"Защита сайтов ({e(', '.join(s.domain for s in mine))}): {when}. "
                    f"Сумма: {money(monthly_price(client, len(mine)))}. Счёт: {e(link)}")
            for chat in sorted({c for s in mine for c in s.chats}):
                out.append((chat, text))
        if state == "overdue" and days in (1, 7, 14, 30):
            for chat in edge.settings.owner_chats:
                out.append((chat, f"Оплата просрочена на {days} дн.: <b>{e(client.name)}</b> "
                                  f"({e(', '.join(s.domain for s in mine))}). Отметить оплату: /paid {e(mine[0].domain)}"))
    return out


# ---------------------------------------------------------------- looks --
def _n(value: int) -> str:
    return f"{value:,}".replace(",", " ")


def _cap(text: str) -> str:
    return text[:1].upper() + text[1:]


def _sites_word(n: int) -> str:
    if n % 10 == 1 and n % 100 != 11:
        return f"{n} сайт"
    if 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14:
        return f"{n} сайта"
    return f"{n} сайтов"


_SHIELD = ('<svg viewBox="0 0 26 30" aria-hidden="true"><path d="M13 1.5 24 5.6v8.6c0 7-4.6 12.2-11 14.3C6.6 26.4 2 '
           '21.2 2 14.2V5.6L13 1.5Z" fill="#F2312B"/></svg>')

_CSS = """
:root{color-scheme:dark;--bg:#060607;--panel:#101012;--line:#222226;--red:#F2312B;--hi:#FF5A4C;--ink:#F5F5F7;--grey:#8E8E96}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif}
a{color:var(--ink);text-decoration-color:var(--red);text-underline-offset:3px}
main{max-width:1120px;margin:0 auto;padding:0 20px 64px}
.top{display:flex;justify-content:space-between;align-items:center;gap:16px;height:68px;border-bottom:1px solid var(--line)}
.brand{display:flex;align-items:center;gap:10px;font-weight:600}.brand svg{width:20px;height:24px}
h1{font-size:clamp(30px,5vw,48px);line-height:1.05;letter-spacing:-.03em;margin:40px 0 24px;font-weight:650}
h2{font-size:22px;margin:48px 0 16px;letter-spacing:-.01em}h3{margin:0;font-size:18px}
.muted{color:var(--grey)}.small{font-size:18px!important;line-height:1.3}
.kpis{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:16px}
.kpis div,.card{background:var(--panel);border-radius:16px;padding:20px;box-shadow:inset 0 0 0 1px var(--line)}
.kpis b{display:block;font-size:34px;line-height:1.1;font-weight:600;letter-spacing:-.02em}.kpis span,.nums span{color:var(--grey);font-size:14px}
.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(320px,1fr));gap:16px}
.card.on{box-shadow:inset 0 0 0 1px rgba(242,49,43,.55)}.card .row{display:flex;flex-wrap:wrap;justify-content:space-between;gap:4px 12px;align-items:baseline}
.card h3{overflow-wrap:anywhere}.card .row span{font-size:14.5px}
.mode{margin:6px 0 14px;color:#D0D0D6}.nums{display:grid;grid-template-columns:repeat(3,1fr);gap:8px}.nums b{display:block;font-size:24px}
.spark{width:100%;height:40px;margin:14px 0 6px}.spark rect{fill:var(--red)}
.ok{color:#3BD671}.bad{color:var(--hi);font-weight:600}.warn{color:#FFB3AC}.err{background:rgba(242,49,43,.15);padding:12px 14px;border-radius:10px}
.log{width:100%;border-collapse:collapse;font-size:14.5px}.log th,.log td{text-align:left;padding:9px 10px;border-bottom:1px solid var(--line);vertical-align:top}
.log th{color:var(--grey);font-weight:500}.log .t{white-space:nowrap;color:var(--grey)}.stop{color:var(--hi)}.path code{word-break:break-all}
.bill{font-size:20px;font-weight:600}.bill.overdue,.bill.due{color:var(--hi)}
.btn{display:inline-flex;align-items:center;min-height:46px;padding:0 22px;border-radius:999px;background:var(--red);color:#fff;
  text-decoration:none;font-weight:600;border:0;font-size:16px;cursor:pointer}
.narrow{max-width:560px}.form{display:grid;gap:14px;margin-top:24px}.form label{display:grid;gap:6px;color:#D0D0D6;font-size:15px}
.form input,.form select{height:50px;border-radius:12px;border:0;padding:0 14px;font:inherit;background:#17171A;color:var(--ink);
  box-shadow:inset 0 0 0 1px #2c2c31}.form input:focus,.form select:focus{outline:2px solid var(--red)}
.steps{padding-left:22px;display:grid;gap:18px}.steps .done::marker{color:#3BD671}.steps .now::marker{color:var(--red)}
footer{margin-top:56px;font-size:14px}
@media(max-width:700px){.kpis{grid-template-columns:1fr 1fr}.kpis div:last-child{grid-column:1/-1}.kpis b{font-size:28px}
  .log tr:first-child{display:none}.log tr{display:grid;grid-template-columns:auto 1fr auto;gap:2px 12px;padding:12px 0;border-bottom:1px solid var(--line)}
  .log td{border:0;padding:0}.log td:nth-child(3){grid-column:1/-1;order:3}.log td:nth-child(4){order:2}
  .log td:nth-child(5),.log td:nth-child(6){display:none}}
"""


def _layout(title: str, body: str) -> str:
    return (f'<!DOCTYPE html><html lang="ru"><head><meta charset="utf-8"><title>{e(title)}</title>'
            f'<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">'
            f"<style>{_CSS}</style></head><body><main>{body}</main></body></html>")
