"""Reverse proxy to one origin, as a WSGI app. Standard library only.

Two ways to sit in front of a site:

* **Lab / local apps** (`preserve_host = false`, the default): the origin is a hidden local server
  (`http://127.0.0.1:5101`). The request goes there with the origin's own Host, and redirects that
  point at the hidden address are rewritten back to the public one.
* **Customer sites** (`preserve_host = true`): the origin is the site's real server, often shared
  hosting that picks the site by its Host header (`https://203.0.113.5` serving `shop.kz`). The
  public Host is kept, TLS to the origin uses the site's name for SNI and certificate checks, and
  the origin sees an ordinary HTTPS request, so the CMS needs no proxy settings.

Responses are streamed in 64 KB chunks, so large downloads do not sit in memory. When a recorder
is attached (the canary in `aegis range`), small responses are kept for replay.
"""
from __future__ import annotations

import http.client
import re
import socket
import ssl
import threading
import time
from dataclasses import dataclass
from typing import Callable, Iterator
from urllib.parse import urlsplit

from .cache import DEFAULT_SECONDS, Entry, StaticCache, encoding_key, freshness, not_modified, storable
from .shield.policy import is_static, normalize_path
from .shield.signing import ORIGIN_HEADER, origin_auth

HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection",
              "te", "trailer", "trailers", "transfer-encoding", "upgrade", "host"}
CHUNK = 64 * 1024
KEEP_FOR_REPLAY = 512 * 1024  # bodies above this are streamed and not recorded
TAP_BYTES = 256 * 1024        # start of a streamed answer the response guard reads
TEXT_TYPES = ("text/html", "text/plain", "application/json", "text/xml", "application/xml", "application/xhtml")


def _textual(content_type: str | None, encoding: str) -> bool:
    ctype = (content_type or "").lower()
    return ctype.startswith(TEXT_TYPES) and encoding.strip().lower() in ("", "identity", "gzip", "x-gzip", "deflate")

ERROR_PAGE = """<!DOCTYPE html><html lang="ru"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{title}</title>
<body style="font:16px/1.5 system-ui,sans-serif;max-width:34em;margin:12vh auto;padding:0 1.2em;color:#1d2b24">
<h1 style="font-size:26px;margin:0 0 .4em">{title}</h1><p>{text}</p>
<p style="color:#5b6b63;font-size:14px">{english}</p></body></html>"""


def error_page(status: str, title: str, text: str, english: str) -> tuple[str, list[tuple[str, str]], bytes]:
    body = ERROR_PAGE.format(title=title, text=text, english=english).encode("utf-8")
    return status, [("Content-Type", "text/html; charset=utf-8"), ("Content-Length", str(len(body))),
                    ("Cache-Control", "no-store")], body


@dataclass
class Origin:
    url: str                       # http://127.0.0.1:5001 or https://203.0.113.5
    preserve_host: bool = False    # send the public Host (customer sites) instead of the origin's
    tls_verify: bool = True        # check the origin's certificate against the site name
    sni: str | None = None         # name for SNI and the certificate check; default: the public Host
    connect_timeout: float = 10.0
    read_timeout: float = 60.0

    def __post_init__(self):
        u = urlsplit(self.url)
        self.scheme = (u.scheme or "http").lower()
        if self.scheme not in ("http", "https"):
            raise ValueError(f"origin must be http:// or https://, not {self.url!r}")
        self.host = u.hostname or "127.0.0.1"
        self.port = u.port or (443 if self.scheme == "https" else 80)


class _TLSConnection(http.client.HTTPSConnection):
    """HTTPS to an address with a separately chosen SNI name (connect to an IP, verify the domain)."""

    def __init__(self, host: str, port: int, server_name: str, context: ssl.SSLContext, timeout: float):
        super().__init__(host, port, timeout=timeout, context=context)
        self._server_name = server_name
        self._ctx = context

    def connect(self):
        sock = socket.create_connection((self.host, self.port), self.timeout)
        self.sock = self._ctx.wrap_socket(sock, server_hostname=self._server_name)


# Headers that only tell an attacker what to try: the PHP version, the CMS, the framework build.
LEAKY = {"x-powered-by", "x-powered-cms", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"}
TYPED = {"application/javascript", "text/javascript", "application/x-javascript", "text/css", "application/json"}


def harden(headers: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """What a site should send and often does not (the same list `aegis check` reports): no version banners;
    nosniff, a referrer policy and a clickjacking guard. Only adds what is missing, never overrides the site.

    nosniff goes only where the type is already right (pages, scripts and styles labelled as such), so an old
    site that serves a script as text/plain keeps working."""
    out, have, ctype, frame_rule = [], set(), "", False
    for name, value in headers:
        low = name.lower()
        if low in LEAKY:
            continue
        if low == "server":
            value = re.split(r"[/\s(]", value.strip(), maxsplit=1)[0] or value   # Apache/2.4.41 (Ubuntu) -> Apache
        elif low == "content-type":
            ctype = value.split(";")[0].strip().lower()
        elif low == "content-security-policy" and "frame-ancestors" in value.lower():
            frame_rule = True
        have.add(low)
        out.append((name, value))
    page = ctype in ("text/html", "application/xhtml+xml")
    if (page or ctype in TYPED) and "x-content-type-options" not in have:
        out.append(("X-Content-Type-Options", "nosniff"))
    if page and "referrer-policy" not in have:
        out.append(("Referrer-Policy", "strict-origin-when-cross-origin"))
    if page and "x-frame-options" not in have and not frame_rule:
        out.append(("X-Frame-Options", "SAMEORIGIN"))
    return out


class Proxy:
    """Forwards one request to the origin and streams the answer back."""

    def __init__(self, origin: Origin, name: str = "site",
                 on_response: Callable[[dict, str, dict, bytes | None, int, bytes | None], None] | None = None,
                 secret: str | None = None, guard: Callable | None = None,
                 cache: StaticCache | None = None, cache_seconds: int = DEFAULT_SECONDS, harden: bool = False):
        self.origin = origin
        self.harden = harden  # add the security headers the site leaves out, drop version banners (harden())
        self.cache, self.cache_seconds = cache, cache_seconds  # static files kept for a few minutes (cache.py)
        self.name = name
        self.secret = secret  # origin lock: sign every request so the site's connector can refuse the rest
        # guard(environ, target, request headers, request body, status, body or its start, content encoding,
        #       complete) -> replacement (status line, headers, body) or None. See shield/response.py.
        self.guard = guard
        self.on_response = on_response  # (environ, target, headers, body, status, small response body)
        self._verified = ssl.create_default_context()
        self._unverified = ssl.create_default_context()
        self._unverified.check_hostname = False
        self._unverified.verify_mode = ssl.CERT_NONE
        self._local = threading.local()
        self._idle: dict[str, list[tuple[float, http.client.HTTPConnection]]] = {}  # key -> (since, connection)
        self._idle_lock = threading.Lock()

    # ---------------------------------------------------------------- request --
    @staticmethod
    def target(environ) -> str:
        raw = environ.get("RAW_URI") or (environ.get("PATH_INFO", "/") +
                                         ("?" + environ["QUERY_STRING"] if environ.get("QUERY_STRING") else ""))
        if raw.startswith(("http://", "https://")):  # absolute-form request line
            parts = urlsplit(raw)
            raw = (parts.path or "/") + ("?" + parts.query if parts.query else "")
        return raw or "/"

    def request_headers(self, environ) -> dict[str, str]:
        listed = {h.strip().lower() for h in environ.get("HTTP_CONNECTION", "").split(",") if h.strip()}
        headers: dict[str, str] = {}
        for key, value in environ.items():
            if key.startswith("HTTP_"):
                name = key[5:].replace("_", "-").title()
                low = name.lower()
                if low in HOP_BY_HOP or low in listed or low in ("x-forwarded-for", "x-real-ip") \
                        or low.startswith("x-aegis-"):  # only Aegis itself may speak for Aegis
                    continue
                headers[name] = value
        if environ.get("CONTENT_TYPE"):
            headers["Content-Type"] = environ["CONTENT_TYPE"]
        public_host = environ.get("HTTP_HOST") or f"{environ.get('SERVER_NAME', 'localhost')}:{environ.get('SERVER_PORT', '')}"
        o = self.origin
        default_port = (o.scheme == "https" and o.port == 443) or (o.scheme == "http" and o.port == 80)
        headers["Host"] = public_host if o.preserve_host else (o.host if default_port else f"{o.host}:{o.port}")
        client = environ.get("aegis.client_ip") or environ.get("REMOTE_ADDR", "")
        chain = environ.get("HTTP_X_FORWARDED_FOR", "")
        headers["X-Forwarded-For"] = f"{chain}, {environ.get('REMOTE_ADDR', '')}" if chain else environ.get("REMOTE_ADDR", "")
        headers["X-Real-Ip"] = client
        headers["X-Forwarded-Host"] = public_host
        headers["X-Forwarded-Proto"] = environ.get("HTTP_X_FORWARDED_PROTO") or environ.get("wsgi.url_scheme", "http")
        if self.secret:
            headers[ORIGIN_HEADER] = origin_auth(self.secret, public_host, client,
                                                 environ.get("REQUEST_METHOD", "GET"), self.target(environ))
        if self.guard is not None and headers.get("Accept-Encoding"):
            # Answers are read for leaks: ask only for encodings Python can read (Caddy compresses for visitors).
            readable = [t for t in headers["Accept-Encoding"].split(",")
                        if t.split(";")[0].strip().lower() in ("gzip", "deflate", "identity")]
            headers["Accept-Encoding"] = ", ".join(t.strip() for t in readable) or "identity"
        return headers

    def _key(self, environ) -> str:
        o = self.origin
        if o.scheme == "http":
            return ""
        return o.sni or (environ.get("HTTP_HOST", "").split(":")[0] if o.preserve_host else o.host) or o.host

    def _connection(self, environ, key: str | None = None) -> http.client.HTTPConnection:
        o = self.origin
        if o.scheme == "http":
            return http.client.HTTPConnection(o.host, o.port, timeout=o.connect_timeout)
        name = key if key is not None else self._key(environ)
        ctx = self._verified if o.tls_verify else self._unverified
        return _TLSConnection(o.host, o.port, name, ctx, o.connect_timeout)

    # Keep-alive to the origin: no TCP and TLS handshake per request (one to three round trips to a site that
    # may sit in another city). A connection rests at most IDLE_SECONDS, below Apache's default KeepAliveTimeout
    # of 5 s, so the origin rarely closes one under us; when it does, only a request that is safe to repeat is
    # repeated on a fresh connection.
    IDLE_SECONDS = 4.0
    IDLE_MAX = 32

    def _take(self, key: str) -> http.client.HTTPConnection | None:
        now = time.monotonic()
        with self._idle_lock:
            pool = self._idle.get(key)
            while pool:
                since, conn = pool.pop()
                if now - since < self.IDLE_SECONDS:
                    return conn
                conn.close()
        return None

    def _give_back(self, key: str, conn: http.client.HTTPConnection, resp: http.client.HTTPResponse) -> None:
        if resp.will_close or conn.sock is None:
            conn.close()
            return
        if not resp.isclosed():
            # Python 3.10's read1() reaches the end of a Content-Length body without marking the answer
            # closed, and the connection then refuses the next request (ResponseNotReady). The body has
            # been read in full here, so closing the answer only releases the connection.
            if resp.length != 0:
                conn.close()
                return
            resp.close()
        with self._idle_lock:
            pool = self._idle.setdefault(key, [])
            if len(pool) < self.IDLE_MAX:
                pool.append((time.monotonic(), conn))
                return
        conn.close()

    def _send(self, environ, method: str, target: str, body, headers):
        """(connection, response, key). A reused connection that turns out dead is retried once, fresh, but
        only for methods that are safe to repeat: for a POST the origin may already have acted."""
        key = self._key(environ)
        conn = self._take(key) if method in IDEMPOTENT else None
        reused = conn is not None
        if conn is None:
            conn = self._connection(environ, key)
        try:
            conn.request(method, target, body=body, headers=headers)
            if conn.sock is not None:
                conn.sock.settimeout(self.origin.read_timeout)
            return conn, conn.getresponse(), key
        except (http.client.RemoteDisconnected, ConnectionResetError, BrokenPipeError,
                http.client.CannotSendRequest, http.client.BadStatusLine):
            conn.close()
            if not reused:
                raise
        conn = self._connection(environ, key)
        try:
            conn.request(method, target, body=body, headers=headers)
            if conn.sock is not None:
                conn.sock.settimeout(self.origin.read_timeout)
            return conn, conn.getresponse(), key
        except BaseException:
            conn.close()
            raise

    # --------------------------------------------------------------- response --
    def __call__(self, environ, start_response):
        method = environ.get("REQUEST_METHOD", "GET")
        target = self.target(environ)
        if environ.get("HTTP_UPGRADE"):
            if environ["HTTP_UPGRADE"].strip().lower() == "websocket" and method == "GET" \
                    and environ.get("aegis.connection") is not None:
                return self._websocket(environ, target, start_response)
            status, headers, body = error_page(
                "501 Not Implemented", "Протокол не поддерживается",
                "Этот адрес просит сменить протокол, а защита сайта пропускает HTTP и WebSocket.",
                "Only HTTP and WebSocket are proxied.")
            start_response(status, headers)
            return [body]
        headers = self.request_headers(environ)
        cache_key = self._cache_key(environ, method, target, headers)
        if cache_key is not None and not _wants_fresh(environ):
            entry = self.cache.get(cache_key)
            if entry is not None:
                return self._from_cache(entry, environ, method, start_response)
        try:
            length = int(environ.get("CONTENT_LENGTH") or 0)
        except ValueError:
            length = 0
        body = environ["wsgi.input"].read(length) if length > 0 else None
        if body is not None:
            headers["Content-Length"] = str(len(body))
        try:
            conn, resp, key = self._send(environ, method, target, body, headers)
        except (OSError, http.client.HTTPException) as exc:
            status, headers_out, page = error_page(
                "502 Bad Gateway", "Сайт временно недоступен",
                "Сервер сайта не ответил защите. Обычно это проходит за минуту: попробуйте обновить страницу.",
                f"The origin server did not answer ({exc.__class__.__name__}).")
            start_response(status, headers_out)
            return [page]

        listed = {h.strip().lower() for h in (resp.getheader("Connection") or "").split(",") if h.strip()}
        out: list[tuple[str, str]] = []
        public_host = headers.get("X-Forwarded-Host", "")
        for name, value in resp.getheaders():
            low = name.lower()
            if low in HOP_BY_HOP or low in listed or low == "content-length" or low.startswith("x-aegis-"):
                continue  # X-Aegis-Connector is for Aegis, not for visitors
            if low == "location" and not self.origin.preserve_host:
                value = self._public_location(value, public_host, environ)
            out.append((name, value))
        if self.harden:
            out = harden(out)
        size = resp.getheader("Content-Length")
        no_body = method == "HEAD" or resp.status in (204, 304) or 100 <= resp.status < 200
        if no_body:
            out.append(("Content-Length", "0") if size is None else ("Content-Length", size))
            start_response(f"{resp.status} {resp.reason}", out)
            resp.read()
            self._give_back(key, conn, resp)
            self._report(environ, target, headers, body, resp.status, b"")
            return [b""]

        known = size is not None and size.isdigit()
        encoding = resp.getheader("Content-Encoding") or ""
        textual = self.guard is not None and _textual(resp.getheader("Content-Type"), encoding)
        if cache_key is not None and known and not textual:
            answer = {k.lower(): v for k, v in resp.getheaders()}
            ttl = freshness(answer, time.time(), self.cache_seconds) if storable(resp.status, answer, int(size)) else 0
            if ttl > 0:
                data = resp.read()
                self._give_back(key, conn, resp)
                self._report(environ, target, headers, body, resp.status, data)
                if len(data) == int(size):  # complete: only then is it the file
                    now = time.time()
                    self.cache.put(cache_key, Entry(f"{resp.status} {resp.reason}", out, data, now, now + ttl,
                                                    answer.get("etag", ""), answer.get("last-modified", "")))
                start_response(f"{resp.status} {resp.reason}",
                               out + [("Content-Length", str(len(data))), ("X-Aegis-Cache", "MISS")])
                return [data]
        inline = textual and getattr(self.guard, "inline", lambda *a: True)(environ, target, body)
        if (self.on_response is not None or inline) and known and int(size) <= KEEP_FOR_REPLAY:
            data = resp.read()
            self._give_back(key, conn, resp)
            self._report(environ, target, headers, body, resp.status, data)
            if inline:
                replacement = self._guard(environ, target, headers, body, resp.status, data, encoding, True)
                if replacement is not None:
                    status_line, replaced_headers, page = replacement
                    start_response(status_line, replaced_headers)
                    return [page]
            elif textual:  # nothing to stop here: read it later, for alerts
                self._guard(environ, target, headers, body, resp.status, data, encoding, False)
            out.append(("Content-Length", str(len(data))))
            start_response(f"{resp.status} {resp.reason}", out)
            return [data]
        if known:
            out.append(("Content-Length", size))
        self._report(environ, target, headers, body, resp.status, None)
        start_response(f"{resp.status} {resp.reason}", out)
        tap = None
        if textual:  # too big or streamed: read its start on the way through (alerts only, it is already sent)
            def tap(prefix: bytes):
                self._guard(environ, target, headers, body, resp.status, prefix, encoding, False)
        return _Stream(resp, conn, tap, lambda: self._give_back(key, conn, resp))

    def _websocket(self, environ, target: str, start_response):
        """Open the WebSocket on the origin; the server relays the bytes once this request is answered.

        The handshake is an ordinary GET, so the shield has already judged its address, query and cookies
        (and the origin lock signs it). The messages that follow are passed through unread."""
        headers = self.request_headers(environ)
        headers["Connection"], headers["Upgrade"] = "Upgrade", "websocket"
        head = f"GET {target} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers.items()) + "\r\n"
        conn = self._connection(environ)
        try:
            conn.connect()
            sock = conn.sock
            sock.settimeout(self.origin.read_timeout)
            sock.sendall(head.encode("latin-1"))
            answer = b""
            while b"\r\n\r\n" not in answer:
                chunk = sock.recv(16384)
                if not chunk or len(answer) > 65536:
                    raise OSError("the origin did not answer the WebSocket handshake")
                answer += chunk
        except (OSError, ValueError, UnicodeError) as exc:
            conn.close()
            status, out, page = error_page(
                "502 Bad Gateway", "Сайт временно недоступен",
                "Сервер сайта не принял соединение. Попробуйте обновить страницу.",
                f"The origin did not accept the WebSocket ({exc.__class__.__name__}).")
            start_response(status, out)
            return [page]
        raw_head, rest = answer.split(b"\r\n\r\n", 1)
        lines = raw_head.decode("latin-1").split("\r\n")
        code = lines[0].split(" ", 2)[1] if len(lines[0].split(" ")) > 1 else ""
        if code != "101":
            sock.close()
            reason = lines[0].split(" ", 2)[2] if len(lines[0].split(" ", 2)) > 2 else "Refused"
            start_response(f"{code if code.isdigit() else '502'} {reason}", [("Content-Length", "0")])
            return [b""]
        kept = [line for line in lines[1:] if not line.lower().startswith("x-aegis-")]
        environ["aegis.upgrade"] = (sock, ("\r\n".join([lines[0], *kept]) + "\r\n\r\n").encode("latin-1"), rest)
        self._report(environ, target, headers, None, 101, None)
        start_response("101 Switching Protocols", [])
        return []

    def _cache_key(self, environ, method: str, target: str, headers: dict[str, str]) -> tuple | None:
        if self.cache is None or method not in ("GET", "HEAD"):
            return None
        if environ.get("HTTP_AUTHORIZATION") or environ.get("HTTP_RANGE"):
            return None
        if not is_static(normalize_path(target.split("?", 1)[0])):
            return None
        return (self.name, headers.get("X-Forwarded-Host", "").lower(), target,
                encoding_key(headers.get("Accept-Encoding")))

    def _from_cache(self, entry: Entry, environ, method: str, start_response):
        age = str(max(0, int(time.time() - entry.stored)))
        if not_modified(entry, environ):
            keep = {"cache-control", "etag", "last-modified", "expires", "vary", "date", "content-location"}
            start_response("304 Not Modified", [(k, v) for k, v in entry.headers if k.lower() in keep] +
                           [("Age", age), ("X-Aegis-Cache", "HIT")])
            return [b""]
        start_response(entry.status, entry.headers + [("Content-Length", str(len(entry.body))), ("Age", age),
                                                      ("X-Aegis-Cache", "HIT")])
        return [b""] if method == "HEAD" else [entry.body]

    def _guard(self, *args):
        try:
            return self.guard(*args)
        except Exception:  # inspection must never break the response
            return None

    def _report(self, environ, target, headers, body, status, data):
        if self.on_response is not None:
            try:
                self.on_response(environ, target, headers, body, status, data)
            except Exception:  # recording must never break the response
                pass

    def _public_location(self, value: str, public_host: str, environ) -> str:
        o = self.origin
        scheme = environ.get("HTTP_X_FORWARDED_PROTO") or environ.get("wsgi.url_scheme", "http")
        for hidden in (f"{o.scheme}://{o.host}:{o.port}", f"{o.scheme}://localhost:{o.port}",
                       f"{o.scheme}://{o.host}" if o.port in (80, 443) else None):
            if hidden and (value == hidden or value.startswith(hidden + "/") or value.startswith(hidden + "?")):
                return f"{scheme}://{public_host}" + value[len(hidden):]
        return value


IDEMPOTENT = {"GET", "HEAD", "OPTIONS"}


def _wants_fresh(environ) -> bool:
    """A visitor's reload asks past every cache; the fresh answer then refreshes the copy."""
    asked = (environ.get("HTTP_CACHE_CONTROL", "") + "," + environ.get("HTTP_PRAGMA", "")).lower()
    return "no-cache" in asked or "no-store" in asked or "max-age=0" in asked


class _Stream:
    """WSGI response iterable: chunks from the origin, connection closed when done or abandoned."""

    def __init__(self, resp: http.client.HTTPResponse, conn: http.client.HTTPConnection,
                 tap: Callable[[bytes], None] | None = None, give_back: Callable[[], None] | None = None):
        self.resp, self.conn, self.tap, self.give_back = resp, conn, tap, give_back
        self._done = False

    def __iter__(self) -> Iterator[bytes]:
        seen = bytearray()
        try:
            while True:
                chunk = self.resp.read1(CHUNK) if hasattr(self.resp, "read1") else self.resp.read(CHUNK)
                if not chunk:
                    break
                if self.tap is not None and len(seen) < TAP_BYTES:
                    seen += chunk[:TAP_BYTES - len(seen)]
                yield chunk
            if self.give_back is not None and not self._done:  # read to the end: the connection can rest
                self._done = True
                self.give_back()
        finally:
            self.close()
            if self.tap is not None and seen:
                tap, self.tap = self.tap, None
                tap(bytes(seen))

    def close(self):
        if self._done:
            return
        self._done = True
        try:
            self.conn.close()
        except Exception:
            pass
