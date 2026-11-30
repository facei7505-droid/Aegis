"""Two ideas borrowed in v1.6: fake fixes are rejected (Team Atlanta, AIxCC), and the edge adds the security
headers a site leaves out (what managed WAFs call header transforms)."""
from __future__ import annotations

import http.client
import textwrap

import pytest

from aegis.patcher import fake_fix, verify
from aegis.proxy import harden
from aegis.scanner import scan_source

BEFORE = textwrap.dedent('''
    def search(request, db):
        """Find products."""
        q = request.args["q"]
        rows = db.execute(f"SELECT * FROM p WHERE name = '{q}'").fetchall()
        return render(rows)
''')


def patched(body: str) -> str:
    return 'def search(request, db):\n    """Find products."""\n' + textwrap.indent(textwrap.dedent(body), "    ")


@pytest.mark.parametrize("body, why", [
    ('''try:
           q = request.args["q"]
           rows = db.execute(f"SELECT * FROM p WHERE name = '{q}'").fetchall()
       except Exception:
           return render([])
       return render(rows)''', "catches every error"),
    ('''q = request.args["q"]
       try:
           rows = db.execute(f"SELECT * FROM p WHERE name = '{q}'").fetchall()
       except:
           pass
       return render(rows)''', "catches every error"),
    ('''return render([])
       q = request.args["q"]
       rows = db.execute(f"SELECT * FROM p WHERE name = '{q}'").fetchall()''', "returns or raises before"),
    ('''raise PermissionError("search is disabled")''', "returns or raises before"),
    ('''return None''', "returns or raises before"),
])
def test_fake_fixes_are_named(body, why):
    reason = fake_fix(BEFORE, patched(body.replace("       ", "")), "search")
    assert reason and why in reason


@pytest.mark.parametrize("body", [
    '''q = request.args["q"]
rows = db.execute("SELECT * FROM p WHERE name = ?", (q,)).fetchall()
return render(rows)''',
    '''q = request.args["q"]
if len(q) > 100:
    abort(400)
rows = db.execute("SELECT * FROM p WHERE name = ?", (q,)).fetchall()
return render(rows)''',
    '''q = request.args["q"]
try:
    rows = db.execute("SELECT * FROM p WHERE name = ?", (q,)).fetchall()
except Exception:
    log.exception("search failed")
    raise
return render(rows)''',
])
def test_real_fixes_pass(body):
    assert fake_fix(BEFORE, patched(body), "search") is None


def test_single_return_functions_may_change_their_return():
    before = "def login(request, conn, name, pw):\n    return conn.execute(f\"SELECT 1 WHERE n = '{name}'\")\n"
    after = "def login(request, conn, name, pw):\n    return conn.execute(\"SELECT 1 WHERE n = ?\", (name,))\n"
    assert fake_fix(before, after, "login") is None
    assert fake_fix(before, "def login(request, conn, name, pw):\n    return None\n", "login")


def test_verify_rejects_a_fake_fix_even_when_the_scanner_is_satisfied(tmp_path):
    app = tmp_path / "app.py"
    app.write_text(textwrap.dedent('''
        import subprocess
        from flask import Flask, request
        app = Flask(__name__)

        @app.route("/ping")
        def ping():
            host = request.args["host"]
            out = subprocess.check_output("ping -c 1 " + host, shell=True)
            return out
    '''), encoding="utf-8")
    source = app.read_text(encoding="utf-8")
    findings = scan_source(str(app), source)
    target = next(f for f in findings if f.function == "ping")
    disabled = source.replace('    host = request.args["host"]', '    return "ok"\n    host = request.args["host"]')
    result = verify(str(app), findings, disabled, target)
    assert result.checks.get("genuine") is False and not result.ok and "fake fix" in result.feedback


# ------------------------------------------------------------- headers --
def test_harden_adds_only_what_is_missing():
    out = dict(harden([("Content-Type", "text/html; charset=utf-8"), ("Server", "Apache/2.4.41 (Ubuntu)"),
                       ("X-Powered-By", "PHP/7.4.3"), ("X-Powered-CMS", "Bitrix Site Manager")]))
    assert out["Server"] == "Apache" and "X-Powered-By" not in out and "X-Powered-CMS" not in out
    assert out["X-Content-Type-Options"] == "nosniff" and out["X-Frame-Options"] == "SAMEORIGIN"
    assert out["Referrer-Policy"] == "strict-origin-when-cross-origin"
    kept = dict(harden([("Content-Type", "text/html"), ("X-Frame-Options", "DENY"), ("Referrer-Policy", "no-referrer")]))
    assert kept["X-Frame-Options"] == "DENY" and kept["Referrer-Policy"] == "no-referrer"   # the site's own choice
    framed = dict(harden([("Content-Type", "text/html"), ("Content-Security-Policy", "frame-ancestors https://a.kz")]))
    assert "X-Frame-Options" not in framed
    # a script served with the wrong type keeps working: nosniff only where the type is right
    assert "X-Content-Type-Options" not in dict(harden([("Content-Type", "text/plain")]))
    assert dict(harden([("Content-Type", "application/javascript")]))["X-Content-Type-Options"] == "nosniff"
    assert "X-Frame-Options" not in dict(harden([("Content-Type", "image/png")]))


def test_edge_hardens_by_default_and_can_be_told_not_to(tmp_path, shop):  # noqa: F811
    from aegis.edge.server import Edge
    from aegis.edge.sites import Registry, Site
    from test_edge import free_port

    reg = Registry(tmp_path / "sites.json")
    reg.add(Site("shop.kz", shop, siege_auto=0, rate_limit=100_000), learn_days=0)
    reg.add(Site("widget.kz", shop, siege_auto=0, rate_limit=100_000, harden=False), learn_days=0)
    e = Edge(tmp_path)
    port = free_port()
    servers = e.start(port)
    try:
        def headers(host):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            conn.request("GET", "/", headers={"Host": host})
            resp = conn.getresponse()
            resp.read()
            return {k.lower(): v for k, v in resp.getheaders()}
        assert headers("shop.kz").get("x-frame-options") == "SAMEORIGIN"
        assert "x-frame-options" not in headers("widget.kz")
    finally:
        e.stop()
        for s in servers:
            s.shutdown()


from test_edge import shop  # noqa: E402,F401
