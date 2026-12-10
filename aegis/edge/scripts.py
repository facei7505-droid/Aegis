"""Which outside scripts the pages of a site load, and an alarm when a new one appears.

Card skimmers (Magecart) do not attack the server's front door: they add one script to the checkout page,
from a domain that looks like a CDN, and copy every card typed there. The server's logs show nothing.

The visitor's own browser does see it. The edge adds a report-only Content-Security-Policy to the site's HTML
pages: `script-src 'self' 'unsafe-inline' 'unsafe-eval' blob: data:` with `report-uri /_aegis/csp`. It blocks
nothing; the browser only reports each script it loads from another domain, including scripts that other
scripts add at runtime, which no server-side scan can see. The edge keeps an inventory per site:

* the first 7 days are the baseline: every domain seen then is the site's usual set (analytics, chat, maps);
* after that, a new domain is announced in Telegram once browsers in two different networks (/24) have
  reported it, so a single forged report cannot raise an alarm;
* `/scripts shop.kz` lists them, `/trust shop.kz host` marks one as known; the monitoring room shows them.

Sites that send their own report-only policy keep it; a site can turn this off (`scripts = false`).
"""
from __future__ import annotations

import ipaddress
import json
import re
import threading
import time
from html import escape as e
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

if TYPE_CHECKING:
    from .server import Edge

POLICY = "script-src 'self' 'unsafe-inline' 'unsafe-eval' 'wasm-unsafe-eval' blob: data:; report-uri /_aegis/csp"
BASELINE_DAYS = 7
MAX_REPORT = 16 * 1024
HOST_RX = re.compile(r"^[a-z0-9.-]{1,253}$")


def network(address: str) -> str:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return address
    return str(ipaddress.ip_network(f"{ip}/{24 if ip.version == 4 else 48}", strict=False))


class ScriptWatch:
    def __init__(self, edge: "Edge"):
        self.edge = edge
        self.path = Path(edge.home) / "scripts.json"
        self._lock = threading.Lock()
        self._data = self._load()
        self._dirty_since = 0.0
        self._hits: dict[str, list[float]] = {}

    def _load(self) -> dict:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (FileNotFoundError, ValueError):
            return {}

    def _save(self, force: bool = False) -> None:
        now = time.time()
        if not force and now - self._dirty_since < 10:
            return
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._data, ensure_ascii=False), encoding="utf-8")
        tmp.replace(self.path)
        self._dirty_since = now

    # -------------------------------------------------------------- header --
    def headers(self, spec, environ, status: str, headers: list) -> list:
        if environ.get("REQUEST_METHOD", "GET").upper() != "GET" or not status.startswith("200"):
            return headers
        site = self.edge.site(spec.name)
        if site is None or not site.scripts:
            return headers
        names = {k.lower(): v for k, v in headers}
        if "text/html" not in names.get("content-type", "") or "content-security-policy-report-only" in names:
            return headers
        return [*headers, ("Content-Security-Policy-Report-Only", POLICY)]

    # -------------------------------------------------------------- report --
    def __call__(self, environ, start_response):
        if environ.get("PATH_INFO") != "/_aegis/csp":
            return None
        host = environ.get("HTTP_HOST", "").split(":")[0].lower()
        site = self.edge.site(host)
        if site is None or environ.get("REQUEST_METHOD", "").upper() != "POST":
            return self._answer(start_response, "404 Not Found")
        visitor = self.edge.panel._visitor(environ)
        if not self._allow(visitor):
            return self._answer(start_response, "429 Too Many Requests")
        try:
            size = min(int(environ.get("CONTENT_LENGTH") or 0), MAX_REPORT)
            raw = json.loads(environ["wsgi.input"].read(size).decode("utf-8") or "{}") if size else {}
        except (ValueError, UnicodeDecodeError, KeyError):
            return self._answer(start_response, "400 Bad Request")
        for report in self._reports(raw):
            self.record(site.domain, host, report, visitor)
        return self._answer(start_response, "204 No Content")

    @staticmethod
    def _reports(raw) -> list[dict]:
        """Legacy report-uri bodies and the Reporting API's lists, as {document, blocked, directive}."""
        items = raw if isinstance(raw, list) else [raw]
        out = []
        for item in items[:20]:
            if not isinstance(item, dict):
                continue
            body = item.get("csp-report") or item.get("body") or {}
            if not isinstance(body, dict):
                continue
            out.append({"document": str(body.get("document-uri") or body.get("documentURL") or ""),
                        "blocked": str(body.get("blocked-uri") or body.get("blockedURL") or ""),
                        "directive": str(body.get("effective-directive") or body.get("effectiveDirective")
                                         or body.get("violated-directive") or "")})
        return out

    def record(self, domain: str, host: str, report: dict, visitor: str, now: float | None = None) -> str | None:
        """Count one report. Returns the script's domain when it just became an alarm."""
        now = now or time.time()
        if not report["directive"].startswith("script-src"):
            return None
        doc = urlsplit(report["document"])
        source = (urlsplit(report["blocked"]).hostname or "").lower()
        site = self.edge.site(domain)
        if (doc.hostname or "").lower() not in ({domain, host} | set(site.aliases if site else [])) \
                or not source or not HOST_RX.match(source) or source in (domain, host):
            return None
        page = (doc.path or "/")[:120]
        alarm = None
        with self._lock:
            entry = self._data.setdefault(domain, {"since": now, "hosts": {}})
            hosts = entry["hosts"]
            item = hosts.get(source)
            if item is None:
                if len(hosts) >= 500:
                    return None
                baseline = now - entry["since"] < BASELINE_DAYS * 86400
                item = hosts[source] = {"first": now, "last": now, "count": 0, "pages": [], "nets": [],
                                        "state": "known" if baseline else "new"}
                self._dirty_since = 0
            item["last"], item["count"] = now, item["count"] + 1
            if page not in item["pages"] and len(item["pages"]) < 6:
                item["pages"].append(page)
            net = network(visitor)
            if net not in item["nets"] and len(item["nets"]) < 5:
                item["nets"].append(net)
            if item["state"] == "new" and len(item["nets"]) >= 2:
                item["state"], alarm = "alerted", source
                self._dirty_since = 0
            self._save()
        if alarm:
            self._tell(domain, f"🚨 <b>{e(domain)}</b>: на страницах появился новый внешний скрипт\n"
                               f"<code>{e(alarm)}</code> — загружается на {e(', '.join(item['pages'][:3]))}\n"
                               "Так работают скиммеры: чужой скрипт на странице оплаты копирует данные карт. Если вы "
                               f"или ваш разработчик его не добавляли — напишите нам. Если добавляли: "
                               f"/trust {e(domain)} {e(alarm)}")
        return alarm

    def _allow(self, visitor: str) -> bool:
        now = time.time()
        with self._lock:
            hits = [t for t in self._hits.get(visitor, []) if now - t < 60]
            if len(hits) >= 60:
                return False
            hits.append(now)
            self._hits[visitor] = hits
            if len(self._hits) > 20_000:
                self._hits = {k: v for k, v in self._hits.items() if v and now - v[-1] < 60}
        return True

    def _tell(self, domain: str, text: str) -> None:
        bot, site = self.edge.bot, self.edge.site(domain)
        if bot is None:
            return
        for chat in sorted(set(self.edge.settings.owner_chats) | set(site.chats if site else [])):
            bot.send(chat, text)

    @staticmethod
    def _answer(start_response, status: str):
        start_response(status, [("Content-Length", "0"), ("Cache-Control", "no-store")])
        return [b""]

    # ---------------------------------------------------------------- read --
    def inventory(self, domain: str) -> dict:
        with self._lock:
            entry = self._data.get(domain) or {}
            return {"since": entry.get("since"), "hosts": {h: dict(v) for h, v in (entry.get("hosts") or {}).items()}}

    def trust(self, domain: str, host: str) -> bool:
        with self._lock:
            item = (self._data.get(domain) or {}).get("hosts", {}).get(host.lower())
            if item is None:
                return False
            item["state"] = "trusted"
            self._save(force=True)
        return True

    def summary(self, domain: str) -> str:
        inv = self.inventory(domain)
        if not inv["hosts"]:
            return (f"<b>{e(domain)}</b>: браузеры посетителей ещё не сообщали о внешних скриптах. Отчёты приходят, "
                    "когда страницы открывают в браузере.")
        order = {"alerted": 0, "new": 1, "known": 2, "trusted": 3}
        label = {"alerted": "🚨 новый", "new": "🟡 новый, проверяем", "known": "обычный", "trusted": "✅ доверенный"}
        rows = sorted(inv["hosts"].items(), key=lambda kv: (order.get(kv[1]["state"], 9), -kv[1]["count"]))
        lines = [f"<b>{e(domain)}</b>: внешние скрипты на страницах"]
        for host, item in rows[:30]:
            lines.append(f"{label.get(item['state'], item['state'])} <code>{e(host)}</code> — "
                         f"{item['count']} раз, с {time.strftime('%d.%m', time.localtime(item['first']))}")
        return "\n".join(lines)

    def flush(self) -> None:
        with self._lock:
            self._save(force=True)
