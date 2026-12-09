"""The company website, served by the edge itself: the landing page and its two endpoints.

- `https://<landing_host>/` (and `www.`) serves the static landing (docs/shield; /app/site in the image).
- `POST /api/check {"domain": "shop.kz"}` on the landing host or the panel host runs the passive check
  (edge/check.py): ordinary GET requests any visitor makes, nothing else. Connections go only to public
  addresses, and to the address that was checked (no DNS rebinding, no redirect into a private network).
  Five checks a minute per visitor, four at a time on the whole server.
- `POST /api/lead {"domain", "contact", "grade", "cms"}` keeps the request in leads.jsonl and passes it on:
  with self-service connection on it becomes a connection request (the owner gets /approve in Telegram),
  otherwise a message to the owner.

Pages on other origins (the GitHub Pages copy of the landing) may call both when listed in `site_origins`.
"""
from __future__ import annotations

import ipaddress
import json
import mimetypes
import socket
import threading
import time
from collections import deque
from html import escape
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import unquote

from . import check as site_check
from .sites import normalize_domain

if TYPE_CHECKING:
    from .server import Edge

CHECK_TIMEOUT = 4.0
CHECKS_PER_MINUTE = 5
LEADS_PER_10_MIN = 3
CMS_KEYS = {"WordPress": "wordpress", "1С-Битрикс": "bitrix", "OpenCart": "opencart"}
TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8",
         ".json": "application/json", ".svg": "image/svg+xml", ".woff": "font/woff", ".woff2": "font/woff2",
         ".jpg": "image/jpeg", ".png": "image/png", ".ico": "image/x-icon", ".txt": "text/plain; charset=utf-8",
         ".xml": "application/xml"}


# ------------------------------------------------------------ public check --
def addresses(host: str, port: int) -> list:
    """Every address `host` resolves to; PermissionError when any of them is not in the open internet."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not infos or any(not ipaddress.ip_address(info[4][0].split("%")[0]).is_global for info in infos):
        raise PermissionError("not a public address")
    return infos


def public_connection(address, timeout=CHECK_TIMEOUT, source_address=None):
    """socket.create_connection for the check: ports 80/443 of public addresses only."""
    host, port = address
    if port not in (80, 443):
        raise PermissionError("only ports 80 and 443")
    last = None
    for family, kind, proto, _, sockaddr in addresses(host, port):
        sock = socket.socket(family, kind, proto)
        sock.settimeout(timeout)
        try:
            sock.connect(sockaddr)
            return sock
        except OSError as exc:
            sock.close()
            last = exc
    raise last or OSError("no address")


def public_check(domain: str, timeout: float = CHECK_TIMEOUT) -> tuple[int, dict]:
    """(HTTP status, answer) for one check from the website."""
    try:
        domain = normalize_domain(domain)
    except ValueError:
        return 400, {"ok": False, "error": "Это не похоже на адрес сайта. Пример: shop.kz"}
    try:
        addresses(domain, 443)
    except PermissionError:
        return 400, {"ok": False, "error": "Этот адрес нельзя проверить: он не в открытом интернете."}
    except OSError:
        return 200, {"ok": False, "error": f"Домен {domain} не найден. Проверьте, нет ли опечатки."}
    result = site_check.check(domain, timeout=timeout, connect=public_connection)
    data = result.to_dict()
    for finding in data["findings"]:
        finding["shield"] = "Aegis Щит" in finding.get("fix", "")
    return 200, {"ok": not result.error, "result": data, "error": result.error}


class Limiter:
    """At most `limit` hits per `window` seconds for one key."""

    def __init__(self, limit: int, window: float):
        self.limit, self.window = limit, window
        self._hits: dict[str, deque] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            hits = self._hits.setdefault(key, deque())
            while hits and now - hits[0] > self.window:
                hits.popleft()
            if len(hits) >= self.limit:
                return False
            hits.append(now)
            if len(self._hits) > 10_000:
                self._hits = {k: v for k, v in self._hits.items() if v and now - v[-1] <= self.window}
            return True


# ------------------------------------------------------------------- site --
def default_site_dir() -> str:
    for candidate in (Path("/app/site"), Path(__file__).resolve().parents[2] / "docs" / "shield"):
        if (candidate / "index.html").is_file():
            return str(candidate)
    return ""


class Website:
    """WSGI-like: an answer for the landing host and the website endpoints, or None to pass the request on."""

    def __init__(self, edge: "Edge"):
        self.edge = edge
        self.checks = Limiter(CHECKS_PER_MINUTE, 60)
        self.leads = Limiter(LEADS_PER_10_MIN, 600)
        self.running = threading.BoundedSemaphore(4)
        self.leads_path = Path(edge.home) / "leads.jsonl"
        self._write = threading.Lock()

    def hosts(self) -> set[str]:
        s = self.edge.settings
        return {h for h in (s.landing_host, f"www.{s.landing_host}" if s.landing_host else "", s.panel_host) if h}

    def __call__(self, environ, start_response):
        host = environ.get("HTTP_HOST", "").split(":")[0].lower()
        if host not in self.hosts():
            return None
        path = environ.get("PATH_INFO", "/")
        method = environ.get("REQUEST_METHOD", "GET").upper()
        if path in ("/api/check", "/api/lead"):
            if method == "OPTIONS":
                return self._json(environ, start_response, "204 No Content", None)
            if method != "POST":
                return self._json(environ, start_response, "405 Method Not Allowed", {"ok": False, "error": "POST"})
            data = self._body(environ)
            visitor = self.edge.panel._visitor(environ)
            status, answer = self.check(data, visitor) if path == "/api/check" else self.lead(data, visitor)
            return self._json(environ, start_response, _STATUS[status], answer)
        landing = self.edge.settings.landing_host
        if landing and host == f"www.{landing}":
            start_response("301 Moved Permanently", [("Location", f"https://{landing}{environ.get('PATH_INFO', '/')}"),
                                                     ("Content-Length", "0")])
            return [b""]
        if host == landing and method in ("GET", "HEAD") and not path.startswith("/_aegis/"):
            return self._static(path, method, start_response)
        return None

    # ---------------------------------------------------------------- API --
    def check(self, data: dict, visitor: str) -> tuple[int, dict]:
        if not self.checks.allow(visitor):
            return 429, {"ok": False, "error": "Слишком много проверок подряд. Подождите минуту."}
        if not self.running.acquire(blocking=False):
            return 503, {"ok": False, "error": "Сейчас идёт много проверок. Попробуйте через минуту."}
        try:
            return public_check(str(data.get("domain", "")))
        finally:
            self.running.release()

    def lead(self, data: dict, visitor: str) -> tuple[int, dict]:
        if data.get("website"):                    # a field people never see; bots fill it
            return 200, {"ok": True}
        domain = str(data.get("domain", "")).strip().lower()[:253]
        contact = str(data.get("contact", "")).strip()[:80]
        grade = str(data.get("grade", "")).strip()[:1]
        if not domain or not contact:
            return 400, {"ok": False, "error": "Укажите сайт и Telegram или телефон."}
        if not self.leads.allow(visitor):
            return 429, {"ok": False, "error": "Заявка уже отправлена. Мы скоро ответим."}
        record = {"time": int(time.time()), "domain": domain, "contact": contact, "grade": grade,
                  "cms": str(data.get("cms", ""))[:40], "visitor": visitor}
        with self._write:
            self.leads_path.parent.mkdir(parents=True, exist_ok=True)
            with self.leads_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=False) + "\n")
        source = "заявка после проверки на сайте" + (f", оценка {grade}" if grade else "")
        settings, why = self.edge.settings, ""
        if settings.signup != "off":
            request, why = self.edge.panel.submit(domain, CMS_KEYS.get(record["cms"], "generic"), "start", contact,
                                                  "", visitor, source=source)
            if request is not None:
                host = settings.panel_host or settings.landing_host
                return 200, {"ok": True, "status": f"https://{host}/_aegis/connect/{request['token']}" if host else ""}
        self.edge.panel._tell_owner(f"Новая {source}: <b>{escape(domain)}</b>\nКонтакт: {escape(contact)}"
                                    + (f"\nАвтоподключение не прошло: {escape(why)}" if why else ""))
        return 200, {"ok": True}

    # ------------------------------------------------------------ helpers --
    @staticmethod
    def _body(environ, limit: int = 4096) -> dict:
        try:
            size = min(int(environ.get("CONTENT_LENGTH") or 0), limit)
            data = json.loads(environ["wsgi.input"].read(size).decode("utf-8") or "{}") if size else {}
            return data if isinstance(data, dict) else {}
        except (ValueError, UnicodeDecodeError, KeyError):
            return {}

    def _cors(self, environ) -> list[tuple[str, str]]:
        origin = environ.get("HTTP_ORIGIN", "")
        s = self.edge.settings
        allowed = set(s.site_origins) | {f"https://{h}" for h in self.hosts()}
        if origin not in allowed:
            return []
        return [("Access-Control-Allow-Origin", origin), ("Vary", "Origin"),
                ("Access-Control-Allow-Methods", "POST, OPTIONS"), ("Access-Control-Allow-Headers", "Content-Type"),
                ("Access-Control-Max-Age", "600")]

    def _json(self, environ, start_response, status: str, data: dict | None):
        body = b"" if data is None else json.dumps(data, ensure_ascii=False).encode("utf-8")
        headers = [("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"), *self._cors(environ),
                   ("Content-Length", str(len(body)))]
        if data is not None:
            headers.insert(0, ("Content-Type", "application/json; charset=utf-8"))
        start_response(status, headers)
        return [body]

    def _static(self, path: str, method: str, start_response):
        root = self.edge.settings.landing_dir or default_site_dir()
        target = None
        if root:
            name = unquote(path).lstrip("/") or "index.html"
            candidate = (Path(root) / name).resolve()
            base = Path(root).resolve()
            if candidate.is_dir():
                candidate = candidate / "index.html"
            if candidate.is_relative_to(base) and candidate.is_file() and not any(
                    part.startswith(".") for part in candidate.relative_to(base).parts):
                target = candidate
        if target is None:
            body = b"Not found"
            start_response("404 Not Found", [("Content-Type", "text/plain; charset=utf-8"),
                                              ("Content-Length", str(len(body))), *_SITE_HEADERS])
            return [body if method == "GET" else b""]
        data = target.read_bytes()
        kind = TYPES.get(target.suffix.lower()) or mimetypes.guess_type(target.name)[0] or "application/octet-stream"
        cache = "no-cache" if target.suffix == ".html" else "public, max-age=86400"
        start_response("200 OK", [("Content-Type", kind), ("Content-Length", str(len(data))), ("Cache-Control", cache),
                                  *_SITE_HEADERS])
        return [data if method == "GET" else b""]


_STATUS = {200: "200 OK", 400: "400 Bad Request", 429: "429 Too Many Requests", 503: "503 Service Unavailable"}
_SITE_HEADERS = [("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "strict-origin-when-cross-origin"),
                 ("X-Frame-Options", "SAMEORIGIN"), ("Strict-Transport-Security", "max-age=31536000"),
                 ("Permissions-Policy", "camera=(), microphone=(), geolocation=()")]

