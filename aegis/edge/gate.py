"""A second lock on the admin area: a new device gets in only after a yes in Telegram.

Most small sites are taken over through the admin panel: a password from a leak, guessed, or stolen from a
manager's laptop. With the gate on (`/gate shop.kz on`), the edge lets a browser into the admin area
(`/wp-admin/`, `/bitrix/admin/`, OpenCart's `/admin/`, Joomla's `/administrator/`) only when it carries a
device pass this server signed. A browser without one sees "confirm in Telegram" with a short code; the site's
chats and the owner get "sign-in from a new device: Chrome on Windows, 203.0.113.7 — /allow K7P2QM or
/deny K7P2QM". After /allow the waiting page opens by itself and the browser keeps its pass for 30 days.

A stolen password alone is no longer enough. Nothing changes on the site: WordPress's login page, its
admin-ajax.php and admin-post.php (used by public forms) and static files stay open; only the admin pages
wait. Requests expire in 10 minutes; one address can open at most five a quarter hour, so the gate cannot be
used to flood the chat. Turning it on needs a chat to approve in, so nobody is locked out by accident.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from html import escape as e
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import parse_qs

if TYPE_CHECKING:
    from .server import Edge

ADMIN = {"wordpress": ("/wp-admin",), "bitrix": ("/bitrix/admin",), "opencart": ("/admin",),
         "joomla": ("/administrator",), "generic": ("/admin", "/administrator")}
OPEN = re.compile(r"^/wp-admin/(?:admin-ajax|admin-post|load-styles|load-scripts)\.php$"
                  r"|\.(?:css|js|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|map)$", re.I)
COOKIE = "aegis_device"
DAYS = 30
WAIT_SECONDS = 600
ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def device_name(agent: str) -> str:
    browser = next((name for key, name in (("Edg/", "Edge"), ("YaBrowser", "Яндекс Браузер"), ("OPR/", "Opera"),
                                           ("Firefox/", "Firefox"), ("Chrome/", "Chrome"), ("Safari/", "Safari"))
                    if key in agent), "браузер")
    system = next((name for key, name in (("Windows", "Windows"), ("Android", "Android"), ("iPhone", "iPhone"),
                                          ("iPad", "iPad"), ("Mac OS", "macOS"), ("Linux", "Linux")) if key in agent), "")
    return f"{browser} на {system}" if system else browser


class AdminGate:
    def __init__(self, edge: "Edge"):
        self.edge = edge
        self.path = Path(edge.home) / "gate.json"
        key_path = Path(edge.home) / "gate.key"
        if not key_path.exists():
            key_path.write_text(secrets.token_hex(32), encoding="utf-8")
            try:
                key_path.chmod(0o600)
            except OSError:
                pass
        self.key = bytes.fromhex(key_path.read_text(encoding="utf-8").strip())
        self._lock = threading.Lock()
        self.pending: dict[str, dict] = {}        # code -> {site, device, ip, agent, until, state}
        self._opened: dict[str, list[float]] = {}
        try:
            self.state = json.loads(self.path.read_text(encoding="utf-8"))
        except (FileNotFoundError, ValueError):
            self.state = {}                        # {"sites": [domains with the gate on], "devices": {domain: {id: info}}}
        self.state.setdefault("sites", [])
        self.state.setdefault("devices", {})

    def _save(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.state, ensure_ascii=False, indent=1), encoding="utf-8")
        tmp.replace(self.path)

    # ---------------------------------------------------------------- passes --
    def _sign(self, domain: str, device: str, until: int) -> str:
        return hmac.new(self.key, f"{domain}\n{device}\n{until}".encode(), hashlib.sha256).hexdigest()[:32]

    def cookie(self, domain: str, device: str) -> str:
        until = int(time.time()) + DAYS * 86400
        return (f"{COOKIE}={device}.{until}.{self._sign(domain, device, until)}; Path=/; Max-Age={DAYS * 86400}; "
                "HttpOnly; Secure; SameSite=Lax")

    def valid(self, domain: str, environ) -> bool:
        m = re.search(rf"(?:^|;\s*){COOKIE}=([0-9a-f]{{32}})\.(\d+)\.([0-9a-f]{{32}})", environ.get("HTTP_COOKIE", ""))
        if not m:
            return False
        device, until, mac = m.group(1), int(m.group(2)), m.group(3)
        return (until > time.time() and hmac.compare_digest(mac, self._sign(domain, device, until))
                and device in self.state["devices"].get(domain, {}))

    # --------------------------------------------------------------- the gate --
    def enabled(self, domain: str) -> bool:
        return domain in self.state["sites"]

    def switch(self, domain: str, on: bool) -> str:
        site = self.edge.site(domain)
        if site is None:
            return "Нет такого сайта."
        if on and not (site.chats or self.edge.settings.owner_chats):
            return "Сначала подключите Telegram к сайту: подтверждать входы будет некуда."
        with self._lock:
            sites = set(self.state["sites"])
            sites = sites | {domain} if on else sites - {domain}
            self.state["sites"] = sorted(sites)
            self._save()
        return (f"Второй замок на админку {e(domain)} включён. Вход с нового устройства теперь подтверждается здесь."
                if on else f"Второй замок на админку {e(domain)} выключен.")

    def __call__(self, spec, client: str, environ, start_response):
        site = self.edge.site(spec.name)
        if site is None or not self.enabled(site.domain):
            return None
        path = environ.get("PATH_INFO", "/")
        prefixes = ADMIN.get(site.cms, ADMIN["generic"])
        if not any(path == p or path.startswith(p + "/") for p in prefixes) or OPEN.search(path):
            return None
        if self.valid(site.domain, environ):
            return None
        code = self._open(site.domain, client, environ.get("HTTP_USER_AGENT", ""))
        return self._waiting(site.domain, code, start_response)

    def _open(self, domain: str, client: str, agent: str) -> str | None:
        now = time.time()
        with self._lock:
            for code, item in list(self.pending.items()):
                if item["until"] < now:
                    del self.pending[code]
                elif item["site"] == domain and item["ip"] == client and item["agent"] == agent[:200] \
                        and item["state"] == "waiting":
                    return code                                         # the same browser reloading
            opened = [t for t in self._opened.get(client, []) if now - t < 900]
            if len(opened) >= 5:
                return None
            self._opened[client] = opened + [now]
            code = "".join(secrets.choice(ALPHABET) for _ in range(6))
            self.pending[code] = {"site": domain, "device": secrets.token_hex(16), "ip": client, "agent": agent[:200],
                                  "until": now + WAIT_SECONDS, "state": "waiting"}
        self._tell(domain, f"🔐 <b>{e(domain)}</b>: вход в админку с нового устройства\n"
                           f"{e(device_name(agent))}, адрес {e(client)}\n"
                           f"Это вы или ваш сотрудник? /allow {code} — пустить, /deny {code} — не пускать.\n"
                           "Если нет — смените пароль админки: он, скорее всего, украден.")
        return code

    def _waiting(self, domain: str, code: str | None, start_response):
        if code is None:
            text = "<p>Слишком много попыток входа с этого адреса. Попробуйте через 15 минут.</p>"
        else:
            text = (f"<p>Владельцу сайта отправлен запрос в Telegram. Код: <b class=code>{code}</b></p>"
                    "<p class=muted>Как только вход подтвердят, эта страница откроется сама. Устройство запомнится "
                    f"на {DAYS} дней.</p><script>(function(){{var n=0;function t(){{fetch('/_aegis/gate?c={code}',"
                    "{cache:'no-store'}).then(function(r){return r.json()}).then(function(d){if(d.ok)location.reload();"
                    "else if(d.state==='denied')document.querySelector('.muted').textContent='Вход отклонён.';"
                    "else if(++n<300)setTimeout(t,2000)}).catch(function(){if(++n<300)setTimeout(t,4000)})}t()})();"
                    "</script>")
        page = (f"<!doctype html><html lang=ru><meta charset=utf-8><meta name=viewport content='width=device-width,"
                f"initial-scale=1'><meta name=robots content=noindex><title>Подтвердите вход — {e(domain)}</title>"
                "<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#060607;color:#F5F5F7;"
                "font:17px/1.55 system-ui,sans-serif}main{max-width:440px;padding:32px}h1{font-size:24px;margin:0 0 12px}"
                ".code{font:600 28px ui-monospace,monospace;letter-spacing:.12em;color:#FF5A4C}.muted{color:#9A9AA2}"
                "</style><main><h1>Подтвердите вход в админку</h1>" + text + "</main></html>").encode()
        start_response("403 Forbidden", [("Content-Type", "text/html; charset=utf-8"), ("Content-Length", str(len(page))),
                                          ("Cache-Control", "no-store"), ("X-Robots-Tag", "noindex"),
                                          ("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; "
                                           "script-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'")])
        return [page]

    # ------------------------------------------------- the waiting page asks --
    def status(self, environ, start_response):
        """`/_aegis/gate?c=CODE` from the waiting page: approved -> the device pass is set."""
        if environ.get("PATH_INFO") != "/_aegis/gate":
            return None
        code = (parse_qs(environ.get("QUERY_STRING", "")).get("c") or [""])[0].upper()
        host = environ.get("HTTP_HOST", "").split(":")[0].lower()
        site = self.edge.site(host)
        with self._lock:
            item = self.pending.get(code)
            if item is not None and (site is None or item["site"] != site.domain):
                item = None
        headers = [("Content-Type", "application/json"), ("Cache-Control", "no-store")]
        if item is None or item["until"] < time.time():
            body = b'{"ok":false,"state":"expired"}'
        elif item["state"] == "approved":
            body = b'{"ok":true}'
            headers.append(("Set-Cookie", self.cookie(item["site"], item["device"])))
            with self._lock:
                self.pending.pop(code, None)
        else:
            body = json.dumps({"ok": False, "state": item["state"]}).encode()
        start_response("200 OK", headers + [("Content-Length", str(len(body)))])
        return [body]

    # ------------------------------------------------------------ Telegram --
    def decide(self, chat: int, code: str, allow: bool, allowed_sites: set[str]) -> str:
        code = code.strip().upper()
        with self._lock:
            item = self.pending.get(code)
            if item is None or item["until"] < time.time():
                return "Такого запроса нет или он устарел (запрос живёт 10 минут)."
            if item["site"] not in allowed_sites:
                return "Этот запрос не для ваших сайтов."
            if item["state"] != "waiting":
                return "По этому запросу уже решили."
            item["state"] = "approved" if allow else "denied"
            if allow:
                self.state["devices"].setdefault(item["site"], {})[item["device"]] = {
                    "name": device_name(item["agent"]), "ip": item["ip"], "by": chat, "at": int(time.time())}
                self._save()
        return (f"Пустили: {e(device_name(item['agent']))} теперь может входить в админку {e(item['site'])} {DAYS} дней."
                if allow else f"Не пустили. Если это были не вы — смените пароль админки {e(item['site'])}.")

    def devices(self, domain: str) -> dict:
        return dict(self.state["devices"].get(domain, {}))

    def forget(self, domain: str) -> int:
        with self._lock:
            n = len(self.state["devices"].pop(domain, {}))
            self._save()
        return n

    def _tell(self, domain: str, text: str) -> None:
        bot, site = self.edge.bot, self.edge.site(domain)
        if bot is None:
            return
        for chat in sorted(set(self.edge.settings.owner_chats) | set(site.chats if site else [])):
            bot.send(chat, text)
