"""The static-file cache: what it keeps, what it never keeps, and how long."""
from __future__ import annotations

import io
import threading
import time
from collections import Counter
from email.utils import formatdate
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from aegis.cache import Entry, StaticCache, encoding_key, freshness, storable
from aegis.gateway import AppSpec, Gateway
from aegis.proxy import Origin, Proxy

OLD = formatdate(time.time() - 30 * 86400, usegmt=True)
FILES = {  # path -> (content type, extra headers)
    "/app.css": ("text/css", [("Cache-Control", "public, max-age=600"), ("ETag", '"v1"')]),
    "/logo.png": ("image/png", [("Last-Modified", OLD)]),
    "/private.js": ("application/javascript", [("Cache-Control", "private, max-age=600")]),
    "/cookie.js": ("application/javascript", [("Cache-Control", "max-age=600"), ("Set-Cookie", "s=1")]),
    "/vary.js": ("application/javascript", [("Cache-Control", "max-age=600"), ("Vary", "Cookie")]),
    "/plain.js": ("application/javascript", []),
    "/short.css": ("text/css", [("Cache-Control", "max-age=1")]),
    "/index.php/x.css": ("text/css", [("Cache-Control", "max-age=600")]),
    "/data.json": ("application/json", [("Cache-Control", "max-age=600")]),
}
hits: Counter = Counter()


class Origin_(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_GET(self):
        path = self.path.split("?")[0]
        hits[self.path] += 1
        ctype, extra = FILES.get(path, ("text/plain", []))
        status = 200 if path in FILES else 404
        body = f"{self.path} #{hits[self.path]}".encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_HEAD = do_GET


@pytest.fixture(scope="module")
def upstream():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Origin_)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


@pytest.fixture
def proxy(upstream):
    hits.clear()
    return Proxy(Origin(upstream), "shop", cache=StaticCache())


def call(app, path, method="GET", **headers):
    path, _, query = path.partition("?")
    environ = {"REQUEST_METHOD": method, "PATH_INFO": path, "QUERY_STRING": query, "HTTP_HOST": "shop.kz",
               "REMOTE_ADDR": "203.0.113.5", "wsgi.input": io.BytesIO(b""), "wsgi.url_scheme": "https",
               "SERVER_NAME": "shop.kz", "SERVER_PORT": "443"}
    environ.update({"HTTP_" + k.upper(): v for k, v in headers.items()})
    got = {}

    def start_response(status, response_headers):
        got["status"], got["headers"] = status, dict(response_headers)
    body = b"".join(app(environ, start_response))
    return got["status"], got["headers"], body


def test_a_shareable_file_is_served_from_memory(proxy):
    first = call(proxy, "/app.css?ver=6.4")
    again = call(proxy, "/app.css?ver=6.4")
    assert first[2] == again[2] == b"/app.css?ver=6.4 #1"
    assert hits["/app.css?ver=6.4"] == 1
    assert first[1]["X-Aegis-Cache"] == "MISS" and again[1]["X-Aegis-Cache"] == "HIT" and "Age" in again[1]
    assert call(proxy, "/app.css?ver=6.5")[2].endswith(b"#1")  # another version is another file


def test_heuristic_freshness_from_last_modified(proxy):
    call(proxy, "/logo.png")
    assert call(proxy, "/logo.png")[1]["X-Aegis-Cache"] == "HIT"


@pytest.mark.parametrize("path", ["/private.js", "/cookie.js", "/vary.js", "/plain.js", "/index.php/x.css",
                                  "/missing.css"])
def test_never_kept(proxy, path):
    call(proxy, path)
    status, headers, body = call(proxy, path)
    assert hits[path] == 2 and "X-Aegis-Cache" not in headers


def test_answers_the_response_guard_reads_are_not_kept(upstream):
    hits.clear()
    guarded = Proxy(Origin(upstream), "shop", cache=StaticCache(), guard=lambda *a: None)
    for app in (guarded, guarded):
        call(app, "/data.json")
    assert hits["/data.json"] == 2  # JSON is read for leaks on every answer
    plain = Proxy(Origin(upstream), "shop", cache=StaticCache())
    call(plain, "/data.json")
    assert call(plain, "/data.json")[1]["X-Aegis-Cache"] == "HIT"


def test_kept_only_as_long_as_allowed(proxy):
    call(proxy, "/short.css")
    time.sleep(1.1)
    call(proxy, "/short.css")
    assert hits["/short.css"] == 2


def test_reload_asks_the_origin_and_refreshes(proxy):
    call(proxy, "/app.css")
    status, headers, body = call(proxy, "/app.css", cache_control="no-cache")
    assert body.endswith(b"#2") and headers["X-Aegis-Cache"] == "MISS"
    assert call(proxy, "/app.css")[2].endswith(b"#2")


def test_conditional_request_gets_304(proxy):
    call(proxy, "/app.css")
    status, headers, body = call(proxy, "/app.css", if_none_match='W/"v1"')
    assert status.startswith("304") and body == b"" and headers["ETag"] == '"v1"'
    assert call(proxy, "/app.css", if_none_match='"v0"')[0].startswith("200")
    assert hits["/app.css"] == 1


def test_head_and_ranges_and_credentials(proxy):
    call(proxy, "/app.css")
    status, headers, body = call(proxy, "/app.css", method="HEAD")
    assert body == b"" and headers["Content-Length"] == str(len(b"/app.css #1")) and headers["X-Aegis-Cache"] == "HIT"
    call(proxy, "/app.css", range="bytes=0-3")
    call(proxy, "/app.css", authorization="Basic YTpi")
    assert hits["/app.css"] == 3


def test_separate_copies_per_host_and_encoding(proxy):
    call(proxy, "/app.css")
    call(proxy, "/app.css", host="other.kz")
    call(proxy, "/app.css", accept_encoding="gzip")
    assert hits["/app.css"] == 3


def test_memory_is_bounded():
    cache = StaticCache(max_bytes=10_000)
    for i in range(50):
        cache.put(("s", "h", f"/{i}.js", "identity"), Entry("200 OK", [], b"x" * 1000, 0, 1e12))
    assert cache.size <= 10_000 and cache.get(("s", "h", "/49.js", "identity")) is not None
    assert cache.get(("s", "h", "/0.js", "identity")) is None
    assert cache.purge("s") > 0 and cache.size == 0 and cache.stats()["entries"] == 0


def test_rules():
    now = time.time()
    assert freshness({"cache-control": "max-age=99999"}, now, 300) == 300
    assert freshness({"cache-control": "no-cache, max-age=60"}, now, 300) == 0
    assert freshness({"expires": "Thu, 01 Jan 1970 00:00:00 GMT"}, now, 300) == 0
    assert freshness({}, now, 300) == 0
    assert not storable(200, {"content-type": "text/html"}, 10)
    assert not storable(206, {}, 10) and not storable(200, {}, None) and not storable(200, {}, 2 << 20)
    assert storable(200, {"vary": "Accept-Encoding"}, 10)
    assert encoding_key("gzip, deflate, br") == "br,deflate,gzip" and encoding_key(None) == "identity"


def test_gateway_caches_by_default_and_a_site_can_opt_out(upstream):
    hits.clear()
    on = Gateway([AppSpec("on", upstream, ["on.kz"], shield="block")], shared_bans=False)
    off = Gateway([AppSpec("off", upstream, ["off.kz"], shield="block", options={"cache": False})],
                  shared_bans=False)
    for gw, host in ((on, "on.kz"), (off, "off.kz")):
        for _ in range(2):
            call(gw, "/app.css", host=host)
    assert hits["/app.css"] == 3
    assert Gateway([], cache_bytes=0).cache is None
