"""Traps for scanners, canary passwords, and the watch over outside scripts on pages."""
from __future__ import annotations

import http.server
import io
import json
import threading
import time
from types import SimpleNamespace

import pytest

from aegis.edge.server import Edge, Settings
from aegis.edge.sites import Registry, Site


class Origin(http.server.BaseHTTPRequestHandler):
    robots = b"User-agent: *\nDisallow: /wp-admin/\n"

    def do_GET(self):
        if self.path == "/robots.txt" and self.robots is not None:
            body, status, ctype = self.robots, 200, "text/plain"
        elif self.path.startswith("/page"):
            body, status, ctype = b"<!doctype html><p>shop</p>", 200, "text/html; charset=utf-8"
        else:
            body, status, ctype = b"not found", 404, "text/plain"
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *a):
        pass


@pytest.fixture
def world(tmp_path):
    origin = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin)
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    Settings(owner_chats=[1]).save(tmp_path / "settings.json")
    reg = Registry(tmp_path / "sites.json")
    reg.add(Site("shop.test", f"http://127.0.0.1:{origin.server_port}", "wordpress", chats=[2]), learn_days=0)
    reg.add(Site("blog.test", f"http://127.0.0.1:{origin.server_port}", "wordpress"), learn_days=0)
    edge = Edge(tmp_path)
    sent = []
    edge.bot = SimpleNamespace(send=lambda chat, text: sent.append((chat, text)), alert=lambda *a: None,
                               stop=lambda: None)
    yield SimpleNamespace(edge=edge, sent=sent, origin=origin)
    origin.shutdown()


def call(edge, path, host="shop.test", method="GET", body=b"", ip="198.51.100.7", headers=None):
    raw_path, _, query = path.partition("?")
    environ = {"REQUEST_METHOD": method, "PATH_INFO": raw_path, "QUERY_STRING": query, "HTTP_HOST": host,
               "REMOTE_ADDR": ip, "SERVER_PORT": "8080", "wsgi.url_scheme": "http", "wsgi.input": io.BytesIO(body),
               "CONTENT_LENGTH": str(len(body)), "CONTENT_TYPE": "application/x-www-form-urlencoded",
               **(headers or {})}
    seen = {}
    data = b"".join(edge.gateway(environ, lambda status, hdrs, exc=None: seen.update(status=status, headers=hdrs)))
    return int(seen["status"][:3]), dict(seen["headers"]), data


def last_incident(edge, domain="shop.test"):
    lines = (edge.home / "logs" / f"{domain}.incidents.jsonl").read_text(encoding="utf-8").splitlines()
    return json.loads(lines[-1])


# ----------------------------------------------------------------- traps --
def test_decoy_serves_a_believable_fake_and_bans_everywhere(world):
    status, headers, body = call(world.edge, "/.env")
    canaries = world.edge.traps.canaries("shop.test")
    assert status == 200 and b"DB_PASSWORD=" + canaries["db"].encode() in body and b"APP_URL=https://shop.test" in body
    inc = last_incident(world.edge)
    assert inc["attack_type"] == "trap" and inc["blocked"] and inc["client"] == "198.51.100.7"
    assert call(world.edge, "/page")[0] == 403                                   # banned here
    assert call(world.edge, "/page", host="blog.test")[0] == 403                 # and on the other site
    assert call(world.edge, "/page", ip="198.51.100.8")[0] == 200                # nobody else
    status, _, body = call(world.edge, "/.git/config", ip="203.0.113.9")
    assert b"deploy:" + canaries["git"].encode() in body
    assert call(world.edge, "/.env", host="blog.test", ip="203.0.113.10")[2] != body   # each site its own values


def test_a_stolen_password_points_back_at_the_thief(world):
    call(world.edge, "/backup.sql", ip="198.51.100.20")
    admin = world.edge.traps.canaries("shop.test")["admin"]
    status, _, _ = call(world.edge, "/wp-login.php", method="POST", ip="203.0.113.50",
                        body=f"log=admin&pwd={admin}&wp-submit=1".encode())
    assert status == 403
    inc = last_incident(world.edge)
    assert inc["attack_type"] == "canary" and inc["client"] == "203.0.113.50"
    assert "198.51.100.20" in inc["signals"][0] and "/backup.sql" in inc["signals"][0]
    # the same password tried on the other site, as basic auth, is caught too
    import base64
    auth = "Basic " + base64.b64encode(f"admin:{admin}".encode()).decode()
    assert call(world.edge, "/admin", host="blog.test", ip="203.0.113.51", headers={"HTTP_AUTHORIZATION": auth})[0] == 403
    # an ordinary login still reaches the site, body intact
    assert call(world.edge, "/wp-login.php", method="POST", ip="203.0.113.52", body=b"log=a&pwd=hunter2")[2] == b"ok"


def test_robots_gets_a_private_decoy_folder(world):
    token = world.edge.traps.token("shop.test")
    status, _, body = call(world.edge, "/robots.txt")
    assert status == 200 and body.startswith(b"User-agent: *\nDisallow: /wp-admin/") \
        and f"Disallow: /backup-{token}/".encode() in body
    status, _, page = call(world.edge, f"/backup-{token}/", ip="203.0.113.77")
    assert status == 200 and b"Index of" in page and b"db.sql" in page
    assert last_incident(world.edge)["attack_type"] == "trap"
    Origin.robots = None                                                          # a site without robots.txt
    try:
        status, _, body = call(world.edge, "/robots.txt", ip="203.0.113.78")
        assert status == 200 and body.startswith(b"User-agent: *")
    finally:
        Origin.robots = b"User-agent: *\nDisallow: /wp-admin/\n"


def test_traps_can_be_turned_off_and_learning_sites_do_not_ban(world, tmp_path):
    site = world.edge.site("shop.test")
    site.traps = False
    status, _, body = call(world.edge, "/.env")
    assert status == 403 and b"DB_PASSWORD" not in body                         # the shield's usual refusal
    site.traps = True
    world.edge.gateway.shields["shop.test"].core.config.mode = "monitor"
    assert call(world.edge, "/.env", ip="203.0.113.90")[0] == 200
    assert not last_incident(world.edge)["blocked"]
    assert call(world.edge, "/page", ip="203.0.113.90")[0] == 200


# --------------------------------------------------------------- scripts --
def report(world, blocked, ip, page="/checkout", host="shop.test", directive="script-src-elem"):
    body = json.dumps({"csp-report": {"document-uri": f"https://{host}{page}", "blocked-uri": blocked,
                                      "effective-directive": directive}}).encode()
    return call(world.edge, "/_aegis/csp", host=host, method="POST", body=body, ip=ip)[0]


def test_pages_get_a_report_only_policy(world):
    status, headers, _ = call(world.edge, "/page")
    assert status == 200 and "report-uri /_aegis/csp" in headers["Content-Security-Policy-Report-Only"]
    assert "Content-Security-Policy-Report-Only" not in call(world.edge, "/robots.txt", ip="10.0.0.9")[1]


def test_new_script_alarm_needs_two_networks_after_the_baseline(world):
    watch = world.edge.scripts
    assert report(world, "https://www.googletagmanager.com/gtm.js", "198.51.100.1") == 204
    assert watch.inventory("shop.test")["hosts"]["www.googletagmanager.com"]["state"] == "known"   # baseline
    watch._data["shop.test"]["since"] = time.time() - 8 * 86400                    # the baseline is over
    report(world, "https://cdn-jquery.example/min.js", "198.51.100.1")
    report(world, "https://cdn-jquery.example/min.js", "198.51.100.2")              # same /24: still one network
    assert watch.inventory("shop.test")["hosts"]["cdn-jquery.example"]["state"] == "new" and not world.sent
    report(world, "https://cdn-jquery.example/min.js", "203.0.113.4")
    assert watch.inventory("shop.test")["hosts"]["cdn-jquery.example"]["state"] == "alerted"
    assert len(world.sent) == 2 and "cdn-jquery.example" in world.sent[0][1] and "/checkout" in world.sent[0][1]
    assert watch.trust("shop.test", "cdn-jquery.example")
    assert "доверенный" in watch.summary("shop.test")


def test_forged_and_foreign_reports_are_ignored(world):
    watch = world.edge.scripts
    report(world, "inline", "198.51.100.1")
    report(world, "https://evil.example/x.js", "198.51.100.1", directive="img-src")
    body = json.dumps({"csp-report": {"document-uri": "https://other.example/", "blocked-uri": "https://evil.example/x.js",
                                      "effective-directive": "script-src"}}).encode()
    call(world.edge, "/_aegis/csp", method="POST", body=body, ip="198.51.100.1")
    assert watch.inventory("shop.test")["hosts"] == {}
    assert call(world.edge, "/_aegis/csp", ip="198.51.100.1")[0] == 404              # GET
    for _ in range(60):
        report(world, "https://a.example/x.js", "192.0.2.1")
    assert report(world, "https://a.example/x.js", "192.0.2.1") == 429


def test_monitoring_room_shows_traps_and_scripts(world):
    from aegis.edge.soc import soc_data
    call(world.edge, "/.env", ip="203.0.113.31")
    world.edge.scripts._data["shop.test"] = {"since": time.time() - 9 * 86400, "hosts": {}}
    report(world, "https://skim.example/a.js", "198.51.100.1")
    client = world.edge.clients.ensure("ИП Тест")
    data = soc_data(world.edge, client, [world.edge.site("shop.test")])
    assert data["traps"] == 1 and data["events"][0]["type_ru"] == "Попался в ловушку"
    assert data["scripts"][0]["host"] == "skim.example" and any("skim.example" in i["text"] for i in data["issues"])


# ------------------------------------------------------ leaked passwords --
def test_successful_sign_in_with_a_leaked_password_is_reported_once(world, monkeypatch):
    import hashlib
    asked = []
    leaked = hashlib.sha1(b"qwerty123").hexdigest().upper()

    def fetch(prefix):
        asked.append(prefix)
        return f"{leaked[5:]}:52341\r\n0000000000000000000000000000000000A:0" if prefix == leaked[:5] else "FFFFF:1"
    watch = world.edge.passwords
    watch.fetch = fetch

    def sign_in(password, cookie="wordpress_logged_in_abc=1", ip="10.0.0.5"):
        environ = {"REQUEST_METHOD": "POST", "PATH_INFO": "/wp-login.php", "CONTENT_TYPE": "application/x-www-form-urlencoded"}
        body = f"log=admin&pwd={password}".encode()
        environ.update(CONTENT_LENGTH=str(len(body)), **{"wsgi.input": io.BytesIO(body)})
        spec = SimpleNamespace(name="shop.test")
        watch.capture(spec, environ)
        assert environ["wsgi.input"].read() == body                   # the site still gets the form
        assert "qwerty" not in repr(environ.get("aegis.login"))       # only the SHA-1 is kept
        watch.after(spec, environ, "302 Found", [("Set-Cookie", cookie), ("Location", "/wp-admin/")])

    sign_in("qwerty123")
    deadline = time.time() + 3
    while not world.sent and time.time() < deadline:
        time.sleep(0.02)
    assert asked == [leaked[:5]] and len(asked[0]) == 5
    assert "«admin»" in world.sent[0][1] and "52 341" in world.sent[0][1] and "qwerty" not in world.sent[0][1]
    sign_in("qwerty123")
    time.sleep(0.2)
    assert len(world.sent) == 2 and asked == [leaked[:5]]             # owner + client once; cached, not asked again
    sign_in("qwerty123", cookie="")                                    # a failed sign-in is not checked
    from aegis.edge.soc import soc_data
    data = soc_data(world.edge, world.edge.clients.ensure("ИП Тест"), [world.edge.site("shop.test")])
    assert any("паролем из утечек" in i["text"] for i in data["issues"])
    sign_in("N3w-uniq#Passw0rd")                                       # changed: the warning goes away
    deadline = time.time() + 3
    while watch.of("shop.test") and time.time() < deadline:
        time.sleep(0.02)
    assert watch.of("shop.test") == {}


# ------------------------------------------------------------- admin gate --
def test_admin_gate_needs_a_yes_in_telegram(world):
    import re as _re
    from aegis.edge.telegram import Bot
    bot = Bot(world.edge, api="http://127.0.0.1:9")
    gate = world.edge.gate
    ua = {"HTTP_USER_AGENT": "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0 Safari/537.36"}
    assert call(world.edge, "/wp-admin/", headers=ua)[0] != 403                # off: the origin answers
    assert "включён" in bot.handle(2, "/gate shop.test on")
    assert call(world.edge, "/wp-admin/admin-ajax.php", ip="10.0.0.2", headers=ua)[0] != 403   # public ajax stays open
    assert call(world.edge, "/wp-admin/css/login.min.css", ip="10.0.0.2", headers=ua)[0] != 403
    status, headers, page = call(world.edge, "/wp-admin/", ip="10.0.0.2", headers=ua)
    assert status == 403 and "Подтвердите вход".encode() in page
    code = _re.search(rb"class=code>([A-Z0-9]{6})<", page).group(1).decode()
    note = world.sent[-1][1]
    assert code in note and "Chrome на Windows" in note and "10.0.0.2" in note
    told = len(world.sent)
    assert code.encode() in call(world.edge, "/wp-admin/", ip="10.0.0.2", headers=ua)[2]    # a reload: same request
    assert len(world.sent) == told
    status, _, body = call(world.edge, f"/_aegis/gate?c={code}", ip="10.0.0.2")
    assert json.loads(body) == {"ok": False, "state": "waiting"}
    assert bot.handle(999, f"/allow {code}") is None                             # a stranger cannot approve
    assert "Пустили" in bot.handle(2, f"/allow {code}")
    status, headers, body = call(world.edge, f"/_aegis/gate?c={code}", ip="10.0.0.2")
    cookie = headers["Set-Cookie"].split(";")[0]
    assert json.loads(body)["ok"] and "HttpOnly" in headers["Set-Cookie"] and "Secure" in headers["Set-Cookie"]
    assert call(world.edge, "/wp-admin/", ip="10.0.0.2", headers={**ua, "HTTP_COOKIE": cookie})[0] != 403
    forged = cookie[:-4] + "0000"
    assert call(world.edge, "/wp-admin/", ip="10.0.0.3", headers={**ua, "HTTP_COOKIE": forged})[0] == 403
    assert call(world.edge, "/wp-admin/", host="blog.test", ip="10.0.0.2", headers={**ua, "HTTP_COOKIE": cookie})[0] != 403
    assert "устройств" in bot.handle(1, "/gate shop.test").lower()


def test_gate_denies_limits_and_cannot_lock_out(world):
    import re as _re
    from aegis.edge.telegram import Bot
    bot = Bot(world.edge, api="http://127.0.0.1:9")
    world.edge.gate.switch("shop.test", True)
    page = call(world.edge, "/wp-admin/", ip="10.0.0.9", headers={"HTTP_USER_AGENT": "a"})[2]
    code = _re.search(rb"class=code>([A-Z0-9]{6})<", page).group(1).decode()
    assert "Не пустили" in bot.handle(1, f"/deny {code}")
    assert json.loads(call(world.edge, f"/_aegis/gate?c={code}", ip="10.0.0.9")[2])["state"] == "denied"
    for n in range(5):
        call(world.edge, "/wp-admin/", ip="10.0.0.10", headers={"HTTP_USER_AGENT": f"ua{n}"})
    assert "Слишком много".encode() in call(world.edge, "/wp-admin/", ip="10.0.0.10", headers={"HTTP_USER_AGENT": "x"})[2]
    world.edge.site("blog.test").chats = []
    world.edge.settings.owner_chats = []
    assert "Сначала подключите Telegram" in world.edge.gate.switch("blog.test", True)


def test_protected_seal_only_on_protected_domains(world):
    from aegis.edge.telegram import Bot
    status, headers, svg = call(world.edge, "/_aegis/badge.svg")
    assert status == 200 and headers["Content-Type"] == "image/svg+xml" and b"<svg" in svg and b"<script" not in svg
    status, _, page = call(world.edge, "/_aegis/verify")
    assert status == 200 and "shop.test под защитой".encode() in page and "Остановлено атак".encode() in page
    assert b"198.51" not in page                                        # no addresses or payloads
    assert call(world.edge, "/_aegis/verify", host="not-protected.test")[0] == 404
    snippet = Bot(world.edge, api="http://127.0.0.1:9").handle(2, "/badge")
    assert "/_aegis/badge.svg" in snippet and "shop.test" in snippet
