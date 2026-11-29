"""Public blocklists: parsed carefully, looked up fast, refreshed without ever losing protection."""
from __future__ import annotations

import http.server
import json
import threading

import pytest

from aegis.cli import main
from aegis.shield.intel import Blocklist, Feed, parse, refresh

SPAMHAUS = "\n".join([
    json.dumps({"cidr": "1.10.16.0/20", "sblid": "SBL256894", "rir": "apnic"}),
    json.dumps({"cidr": "2.56.192.0/22", "sblid": "SBL459831", "rir": "ripencc"}),
    json.dumps({"cidr": "2a06:e480::/29", "sblid": "SBL301771", "rir": "ripencc"}),
    "not json",
    json.dumps({"type": "metadata", "timestamp": 1764374400, "size": 3}),
])
FIREHOL = """# FireHOL level 1
0.0.0.0/8
10.0.0.0/8
127.0.0.0/8
192.168.0.0/16
1.10.16.0/20
5.188.10.0/23
185.220.101.4
garbage
"""


def test_spamhaus_json_lines():
    assert parse("spamhaus-json", SPAMHAUS) == ["1.10.16.0/20", "2.56.192.0/22", "2a06:e480::/29"]


def test_firehol_drops_private_and_reserved_ranges():
    """Level 1 lists bogons; refusing 10.0.0.0/8 or 127.0.0.0/8 would refuse Aegis's own proxies."""
    assert parse("netset", FIREHOL) == ["1.10.16.0/20", "5.188.10.0/23", "185.220.101.4/32"]
    assert parse("netset", "0.0.0.0/1\n100.0.0.0/6\n") == []   # wider than a /8: a broken feed, not a netblock


def test_lookup():
    bl = Blocklist(["1.10.16.0/20", "1.10.30.0/24", "5.188.10.0/23", "2a06:e480::/29", "185.220.101.4/32"])
    assert bl.listed("1.10.16.1") and bl.listed("1.10.31.255") and bl.listed("5.188.11.7")
    assert bl.listed("2a06:e481::1") and bl.listed("185.220.101.4")
    assert not bl.listed("1.10.32.0") and not bl.listed("185.220.101.5") and not bl.listed("8.8.8.8")
    assert not bl.listed("not an ip") and not bl.listed("2001:db8::1")
    assert len(bl) == 4  # 1.10.16.0/20 and 1.10.30.0/24 overlap: merged


@pytest.fixture
def feed_server():
    pages = {"/drop_v4.json": SPAMHAUS.encode(), "/level1.netset": FIREHOL.encode()}

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = pages.get(self.path)
            self.send_response(200 if body is not None else 404)
            self.end_headers()
            self.wfile.write(body or b"")

        def log_message(self, *a):
            pass
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}", pages
    srv.shutdown()


def test_refresh_saves_credit_and_keeps_old_lists_on_failure(tmp_path, feed_server):
    base, pages = feed_server
    feeds = {"spamhaus-drop": Feed("spamhaus-drop", (f"{base}/drop_v4.json",), "spamhaus-json", "Spamhaus DROP", True),
             "firehol-level1": Feed("firehol-level1", (f"{base}/level1.netset",), "netset", "FireHOL", False)}
    assert refresh(tmp_path, ["spamhaus-drop", "firehol-level1"], feeds=feeds) == {"spamhaus-drop": 3,
                                                                                      "firehol-level1": 3}
    saved = (tmp_path / "intel" / "spamhaus-drop.txt").read_text()
    assert saved.startswith("# Spamhaus DROP\n# fetched ")
    bl = Blocklist.load(tmp_path, ["spamhaus-drop", "firehol-level1"])
    assert bl.listed("2.56.193.1") and bl.listed("185.220.101.4") and bl.sources == {"spamhaus-drop": 3,
                                                                                    "firehol-level1": 3}
    pages["/drop_v4.json"] = b""                                 # the feed breaks: the old list stays
    outcome = refresh(tmp_path, ["spamhaus-drop"], feeds=feeds)
    assert isinstance(outcome["spamhaus-drop"], str)
    assert Blocklist.load(tmp_path, ["spamhaus-drop"]).listed("2.56.193.1")
    assert "unknown feed" in refresh(tmp_path, ["nope"], feeds=feeds)["nope"]


def test_gateway_refuses_listed_networks_without_inspecting():
    from aegis.gateway import AppSpec, Gateway
    gw = Gateway([AppSpec("shop", "http://127.0.0.1:9", ["shop.kz"], heal="off", preserve_host=True)],
                 shared_bans=False)
    gw.intel = Blocklist(["5.188.10.0/23"])
    seen = {}
    environ = {"HTTP_HOST": "shop.kz", "PATH_INFO": "/", "REQUEST_METHOD": "GET", "REMOTE_ADDR": "5.188.10.9",
               "wsgi.input": None}
    gw(environ, lambda status, headers: seen.setdefault("status", status))
    assert seen["status"].startswith("403") and gw.intel_blocked == {"shop": 1}


def test_intel_command(tmp_path, capsys):
    home = tmp_path / "edge"
    assert main(["edge", "--home", str(home), "init"]) == 0
    assert main(["edge", "--home", str(home), "intel", "status", "--enable", "firehol-level1"]) == 0
    out = capsys.readouterr().out
    assert "spamhaus-drop, firehol-level1" in out and "Spamhaus Project" in out
    assert main(["edge", "--home", str(home), "intel", "status", "--disable", "spamhaus-drop"]) == 0
    assert json.loads((home / "settings.json").read_text())["intel"] == ["firehol-level1"]
    assert main(["edge", "--home", str(home), "intel", "status", "--enable", "nope"]) == 2


def test_refresher_waits_for_fresh_lists(tmp_path):
    from aegis.shield.intel import Refresher
    r = Refresher(tmp_path, ["spamhaus-drop"], apply=lambda bl: None, interval=3600)
    assert r._due_in() == 60.0                                    # nothing yet: soon, but not at once
    (tmp_path / "intel").mkdir()
    (tmp_path / "intel" / "spamhaus-drop.txt").write_text("# x\n1.10.16.0/20\n")
    assert 3590 < r._due_in() <= 3600                             # just fetched: next one in an interval
