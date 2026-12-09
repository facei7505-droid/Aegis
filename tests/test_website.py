"""The company website served by the edge: the landing, the public check and requests from it."""
from __future__ import annotations

import io
import json
import socket

import pytest

from aegis.edge import check as site_check
from aegis.edge import panel as panel_mod
from aegis.edge import webapi
from aegis.edge.server import Edge, Settings

GITHUB = "https://facei7505-droid.github.io"


@pytest.fixture
def edge(tmp_path):
    site = tmp_path / "site"
    (site / "fonts").mkdir(parents=True)
    (site / "index.html").write_text("<!doctype html><title>Aegis</title>", encoding="utf-8")
    (site / "fonts" / "a.woff").write_bytes(b"wOFF")
    (site / ".env").write_text("SECRET=1")
    (tmp_path / "outside.txt").write_text("private")
    Settings(landing_host="shield.test", panel_host="panel.shield.test", landing_dir=str(site)).save(
        tmp_path / "settings.json")
    return Edge(tmp_path)


def call(e, path, host="shield.test", method="GET", body=None, origin="", visitor="185.22.67.9"):
    raw = json.dumps(body).encode() if body is not None else b""
    environ = {"PATH_INFO": path, "HTTP_HOST": host, "REQUEST_METHOD": method, "REMOTE_ADDR": visitor,
               "CONTENT_LENGTH": str(len(raw)), "wsgi.input": io.BytesIO(raw), "SERVER_PORT": "8080"}
    if origin:
        environ["HTTP_ORIGIN"] = origin
    seen = {}
    out = e.gateway(environ, lambda status, headers: seen.update(status=status, headers=dict(headers)))
    data = b"".join(out)
    return int(seen["status"][:3]), seen["headers"], data


# ------------------------------------------------------------ the check --
def test_check_refuses_addresses_outside_the_internet():
    for target in ("127.0.0.1", "10.0.0.1", "169.254.169.254", "[::1]", "0.0.0.0"):
        status, data = webapi.public_check(target)
        assert status == 400 and not data["ok"], target
    status, data = webapi.public_check("not a domain")
    assert status == 400 and "адрес сайта" in data["error"]


def test_public_connection_allows_only_web_ports_of_public_addresses(monkeypatch):
    with pytest.raises(PermissionError):
        webapi.public_connection(("example.kz", 22))
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, port, **kw: [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.5", port))])
    with pytest.raises(PermissionError):           # a public name that resolves inside a network
        webapi.public_connection(("rebind.example.kz", 443))


def test_the_check_connects_through_the_guard_and_only_for_that_call(monkeypatch):
    used = []

    def guard(address, timeout=None, source_address=None):
        used.append(address)
        raise PermissionError("blocked")

    result = site_check.check("shop.kz", timeout=1, connect_to="127.0.0.1", connect=guard)
    assert used and all(a[0] == "127.0.0.1" for a in used)
    assert result.error                            # nothing reached the private address
    assert site_check._CONNECT.get() is socket.create_connection


# -------------------------------------------------------------- website --
def test_landing_files_and_nothing_else(edge):
    status, headers, body = call(edge, "/")
    assert status == 200 and b"<title>Aegis" in body and headers["Content-Type"].startswith("text/html")
    assert headers["Cache-Control"] == "no-cache" and headers["X-Content-Type-Options"] == "nosniff"
    status, headers, body = call(edge, "/fonts/a.woff")
    assert status == 200 and headers["Content-Type"] == "font/woff" and body == b"wOFF"
    for path in ("/../outside.txt", "/%2e%2e/outside.txt", "/.env", "/fonts/../../outside.txt", "/missing.js"):
        assert call(edge, path)[0] == 404, path
    status, headers, _ = call(edge, "/prices", host="www.shield.test")
    assert status == 301 and headers["Location"] == "https://shield.test/prices"
    assert edge.knows("shield.test") and edge.knows("www.shield.test") and edge.knows("panel.shield.test")
    assert not edge.knows("other.test")


def test_api_answers_on_website_hosts_only_with_cors_for_known_pages(edge):
    status, headers, body = call(edge, "/api/check", method="POST", body={"domain": "127.0.0.1"}, origin=GITHUB)
    assert status == 400 and headers["Access-Control-Allow-Origin"] == GITHUB
    assert "открытом интернете" in json.loads(body)["error"]
    status, headers, _ = call(edge, "/api/check", method="OPTIONS", origin=GITHUB)
    assert status == 204 and "POST" in headers["Access-Control-Allow-Methods"]
    status, headers, _ = call(edge, "/api/check", method="POST", body={"domain": "10.1.1.1"}, origin="https://evil.example")
    assert status == 400 and "Access-Control-Allow-Origin" not in headers
    assert call(edge, "/api/check", method="GET")[0] == 405
    status, _, _ = call(edge, "/api/check", host="panel.shield.test", method="POST", body={"domain": "10.0.0.1"})
    assert status == 400
    assert edge.website({"PATH_INFO": "/api/check", "HTTP_HOST": "client-shop.kz", "REQUEST_METHOD": "POST"},
                        lambda *a: None) is None   # a client's own /api/ is the client's


def test_checks_are_limited_per_visitor(edge):
    for _ in range(webapi.CHECKS_PER_MINUTE):
        assert call(edge, "/api/check", method="POST", body={"domain": "10.0.0.1"}, visitor="185.22.67.1")[0] == 400
    status, _, body = call(edge, "/api/check", method="POST", body={"domain": "10.0.0.1"}, visitor="185.22.67.1")
    assert status == 429 and "Подождите" in json.loads(body)["error"]
    assert call(edge, "/api/check", method="POST", body={"domain": "10.0.0.1"}, visitor="185.22.67.2")[0] == 400


# ---------------------------------------------------------------- leads --
def test_leads_are_kept_and_sent_to_the_owner(edge, monkeypatch):
    told = []
    monkeypatch.setattr(edge.panel, "_tell_owner", told.append)
    status, _, body = call(edge, "/api/lead", method="POST", body={"domain": "shop.kz", "contact": "@owner", "grade": "C"})
    assert status == 200 and json.loads(body)["ok"]
    saved = [json.loads(line) for line in (edge.home / "leads.jsonl").read_text(encoding="utf-8").splitlines()]
    assert saved[0]["domain"] == "shop.kz" and saved[0]["contact"] == "@owner" and saved[0]["grade"] == "C"
    assert "shop.kz" in told[0] and "@owner" in told[0] and "оценка C" in told[0]
    call(edge, "/api/lead", method="POST", body={"domain": "bot.kz", "contact": "x", "website": "spam"})
    assert len((edge.home / "leads.jsonl").read_text(encoding="utf-8").splitlines()) == 1   # the trap field
    assert call(edge, "/api/lead", method="POST", body={"domain": "shop.kz"})[0] == 400
    for _ in range(webapi.LEADS_PER_10_MIN - 1):
        call(edge, "/api/lead", method="POST", body={"domain": "a.kz", "contact": "@a"})
    assert call(edge, "/api/lead", method="POST", body={"domain": "a.kz", "contact": "@a"})[0] == 429


def test_with_self_service_a_lead_becomes_a_connection_request(tmp_path, monkeypatch):
    Settings(landing_host="shield.test", panel_host="panel.shield.test", signup="approve").save(
        tmp_path / "settings.json")
    e = Edge(tmp_path)
    told = []
    monkeypatch.setattr(e.panel, "_tell_owner", told.append)
    monkeypatch.setattr(panel_mod, "resolve", lambda d, timeout=3.0: ["185.22.67.40"])
    status, _, body = call(e, "/api/lead", method="POST",
                           body={"domain": "fresh.kz", "contact": "@f", "grade": "D", "cms": "WordPress"})
    answer = json.loads(body)
    assert status == 200 and answer["status"].startswith("https://panel.shield.test/_aegis/connect/")
    pending = e.panel.pending()
    assert pending[0]["domain"] == "fresh.kz" and pending[0]["cms"] == "wordpress"
    assert "/approve fresh.kz" in told[0] and "оценка D" in told[0]
    monkeypatch.setattr(panel_mod, "resolve", lambda d, timeout=3.0: [])
    status, _, body = call(e, "/api/lead", method="POST", body={"domain": "typo.kz", "contact": "@t"})
    assert status == 200 and "Автоподключение не прошло" in told[-1]   # the lead still reaches the owner


def test_the_image_ships_the_landing():
    root = webapi.default_site_dir()
    assert root and (webapi.Path(root) / "index.html").is_file()
