"""Build the public demo of the monitoring room: docs/shield/soc/index.html.

The attacks are real: payloads from the repo's fresh benchmark sample, scanner paths, password guessing and
web-shell probes go through a real edge in front of a local stand-in site, and every event in the demo is
what the shield logged: its type, decision, score and signals. The agent's findings are real too: the agent
runs on a small WordPress-like tree with a vulnerable theme file and an uploaded web shell.

Two things are arranged for the picture and the page says so: the events are spread over the last 24 hours
(they all happen in a few seconds here), and the 30-day volumes are generated around the run's proportions.
Addresses come from the documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).

    python scripts/build_soc_demo.py            # writes docs/shield/soc/index.html
"""
from __future__ import annotations

import http.server
import io
import json
import math
import random
import sys
import tempfile
import threading
import time
from datetime import date, timedelta
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aegis.agent import Agent, AgentConfig  # noqa: E402
from aegis.edge.server import Edge, Settings  # noqa: E402
from aegis.edge.sites import Registry, Site  # noqa: E402
from aegis.edge.soc import soc_data, soc_html  # noqa: E402

SITES = ["shop-demo.kz", "clinic-demo.kz"]
IPS = [f"{net}.{n}" for net in ("192.0.2", "198.51.100", "203.0.113") for n in (14, 37, 52, 88, 121, 160, 203, 241)]
SCANNER_PATHS = ["/.env", "/.git/config", "/wp-config.php.bak", "/phpinfo.php", "/backup.sql", "/admin/config.php.old",
                 "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "/wp-content/plugins/wp-file-manager/lib/php/connector.minimal.php",
                 "/cgi-bin/luci/;stok=/locale", "/.aws/credentials", "/server-status", "/xmlrpc.php"]
FONTS = ('@font-face{font-family:"Geologica";src:url("../fonts/geologica.woff") format("woff");font-weight:100 900;'
         'font-display:swap}')


class Origin(http.server.BaseHTTPRequestHandler):
    def _ok(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        body = b"<!doctype html><title>shop</title><p>ok</p>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_HEAD = _ok

    def log_message(self, *a):
        pass


def payloads() -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for line in (ROOT / "benchmarks" / "data" / "fresh_studied_sample.tsv").read_text(encoding="utf-8").splitlines():
        if line.startswith("#") or not line.strip():
            continue
        kind, _, payload = line.split("\t", 2)
        out.setdefault(kind, []).append(payload)
    return out


def call(edge, host, ip, method="GET", path="/", body=b"", ctype="application/x-www-form-urlencoded"):
    raw_path, _, query = path.partition("?")
    environ = {"REQUEST_METHOD": method, "PATH_INFO": raw_path, "QUERY_STRING": query, "HTTP_HOST": host,
               "REMOTE_ADDR": ip, "SERVER_NAME": host, "SERVER_PORT": "8080", "wsgi.url_scheme": "http",
               "wsgi.input": io.BytesIO(body), "CONTENT_LENGTH": str(len(body)), "CONTENT_TYPE": ctype,
               "HTTP_USER_AGENT": "Mozilla/5.0 (demo)"}
    b"".join(edge.gateway(environ, lambda *a: None))


def run_traffic(edge, rng: random.Random) -> None:
    lists = payloads()
    params = {"sqli": ["id", "product_id", "cat", "orderby"], "xss": ["q", "s", "search", "name"],
              "path_traversal": ["file", "page", "template", "img"], "command_injection": ["host", "ip", "cmd"]}
    for host in SITES:
        for _ in range(220):                                   # ordinary visitors
            call(edge, host, f"10.{rng.randint(1, 200)}.{rng.randint(1, 250)}.{rng.randint(1, 250)}",
                 path=rng.choice(["/", "/catalog/", "/about/", "/?s=%D0%BA%D1%80%D0%BE%D1%81%D1%81%D0%BE%D0%B2%D0%BA%D0%B8", "/product/42/", "/contacts/"]))
    for kind, plist in lists.items():
        for payload in rng.sample(plist, min(len(plist), 40)):
            host, ip, param = rng.choice(SITES), rng.choice(IPS), rng.choice(params[kind])
            call(edge, host, ip, path=f"/{rng.choice(['', 'catalog/', 'search/', 'index.php'])}?{param}={quote(payload)}")
    for path in SCANNER_PATHS:
        for host in SITES:
            call(edge, host, rng.choice(IPS[:8]), path=path)
    for _ in range(40):                                         # password guessing
        call(edge, SITES[0], IPS[3], "POST", "/wp-login.php", b"log=admin&pwd=" + str(rng.randint(1, 10**6)).encode())
    call(edge, SITES[0], IPS[9], "POST", "/wp-content/uploads/2026/12/x.php", b"c=" + quote("system('id');").encode())
    # The scanners above opened decoys (/.env, /backup.sql...); later someone tries the stolen admin password.
    admin = edge.traps.canaries(SITES[0])["admin"]
    call(edge, SITES[0], IPS[20], "POST", "/wp-login.php", f"log=admin&pwd={admin}".encode())


def script_reports(edge, now: float) -> None:
    """What visitors' browsers report: the usual analytics since launch, and one new script on checkout."""
    from aegis.edge.scripts import ScriptWatch  # noqa: F401  (edge.scripts)
    for host in SITES:
        edge.scripts._data[host] = {"since": now - 26 * 86400, "hosts": {}}
    usual = {"www.googletagmanager.com": "/", "mc.yandex.ru": "/", "widget.example-chat.kz": "/contacts/"}
    for host, page in usual.items():
        for n, ip in enumerate(("10.1.1.5", "10.2.2.7")):
            edge.scripts.record(SITES[0], SITES[0], {"document": f"https://{SITES[0]}{page}",
                                                     "blocked": f"https://{host}/x.js", "directive": "script-src-elem"},
                                ip, now=now - (25 - n) * 86400)
    for ip in ("10.3.3.9", "10.4.4.2", "10.5.5.1"):
        edge.scripts.record(SITES[0], SITES[0], {"document": f"https://{SITES[0]}/checkout/",
                                                 "blocked": "https://static-cdn-js.example/lib.min.js",
                                                 "directive": "script-src-elem"}, ip, now=now - 3600)


def spread_over_day(home: Path, now: float, rng: random.Random) -> None:
    """All events happened in seconds; place them over the last 24 hours with a day-and-night rhythm."""
    weights = [0.5 + 0.5 * math.sin((h - 9) / 24 * 2 * math.pi) + (1.6 if h in (2, 3) else 0) for h in range(24)]
    for log in (home / "logs").glob("*.incidents.jsonl"):
        rows = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line.strip()]
        for row in rows:
            hour = rng.choices(range(24), weights)[0]
            row["timestamp"] = now - (23 - hour) * 3600 - rng.random() * 3600
        rows.sort(key=lambda r: r["timestamp"])
        log.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8")


def month_stats(edge, today: date, rng: random.Random) -> None:
    for host in SITES:
        base = edge.stats.day(host, today.isoformat())
        scale = 1.0 if host == SITES[0] else 0.45
        today_file = Path(edge.home) / "stats" / host / f"{today.isoformat()}.json"
        today_file.parent.mkdir(parents=True, exist_ok=True)
        today_file.write_text(json.dumps({**base, "requests": int(rng.uniform(11000, 17000) * scale)},
                                         ensure_ascii=False), encoding="utf-8")
        for back in range(1, 30):
            day = today - timedelta(days=back)
            attacks = int(rng.uniform(140, 520) * scale * (1.8 if back in (6, 7, 19) else 1))
            share = max(1, base["attacks"])
            by_type = {k: max(1, round(v / share * attacks)) for k, v in base["by_type"].items()}
            data = {"requests": int(rng.uniform(16000, 31000) * scale), "attacks": attacks,
                    "blocked": int(attacks * rng.uniform(0.93, 0.99)), "by_type": by_type,
                    "paths": {p: max(1, round(n / share * attacks)) for p, n in base["paths"].items()},
                    "clients": {}, "patches": {}, "brute_force": by_type.get("brute_force", 0), "rate_limited": 0}
            path = Path(edge.home) / "stats" / host / f"{day.isoformat()}.json"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")


def agent_findings(edge, tmp: Path) -> None:
    site = tmp / "www"
    theme = site / "wp-content" / "themes" / "shop"
    theme.mkdir(parents=True)
    (site / "wp-config.php").write_text("<?php define('DB_NAME', 'wp');\n")
    (theme / "search.php").write_text("<?php\n$q = $_GET['s'];\necho '<h1>Результаты: ' . $q . '</h1>';\n"
                                      "$id = $_GET['product_id'];\n"
                                      "$row = $wpdb->get_row(\"SELECT * FROM wp_posts WHERE ID = $id\");\n", encoding="utf-8")
    (theme / "export.php").write_text("<?php\ninclude __DIR__ . '/parts/' . $_GET['part'] . '.php';\n")
    uploads = site / "wp-content" / "uploads" / "2026" / "12"
    uploads.mkdir(parents=True)
    key = edge.agents.issue(SITES[0])

    def opener(url, body):
        environ = {"PATH_INFO": "/_aegis/agent/sync", "HTTP_HOST": SITES[0], "REQUEST_METHOD": "POST",
                   "REMOTE_ADDR": "10.0.0.5", "CONTENT_LENGTH": str(len(body)), "wsgi.input": io.BytesIO(body),
                   "HTTP_AUTHORIZATION": f"Bearer {key}", "SERVER_PORT": "8080"}
        return json.loads(b"".join(edge.gateway(environ, lambda *a: None)))

    agent = Agent(AgentConfig("https://edge", key, str(site), str(tmp / "agent")), opener=opener)
    agent.run_once()
    (uploads / "x.php").write_text("<?php @eval($_POST['c']);\n")
    agent.run_once()


def main() -> int:
    rng = random.Random(7)
    origin = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin)
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        home = tmp / "edge"
        (home / "logs").mkdir(parents=True)
        Settings(brand="Aegis Щит", contact="@aegis_shield").save(home / "settings.json")
        reg = Registry(home / "sites.json")
        for host, learn in zip(SITES, (0, 5)):    # the second site is still learning: attacks are only recorded
            reg.add(Site(host, f"http://127.0.0.1:{origin.server_port}", "wordpress", client="Студия «Демо»",
                         rate_limit=100_000, siege_auto=0), learn_days=learn)
        edge = Edge(home)
        edge.bot = SimpleNamespace(send=lambda chat, text: None, stop=lambda: None, alert=lambda *a: None, siege_alert=lambda *a: None)
        run_traffic(edge, rng)
        edge.stats.flush()
        now = time.time()
        spread_over_day(home, now, rng)
        month_stats(edge, date.today(), rng)
        agent_findings(edge, tmp)
        script_reports(edge, now)
        client = edge.clients.ensure("Студия «Демо»")
        data = soc_data(edge, client, list(edge.sites.values()), now=now)
        edge.stop()
    origin.shutdown()
    out = ROOT / "docs" / "shield" / "soc" / "index.html"
    out.parent.mkdir(parents=True, exist_ok=True)
    demo = json.dumps(data, ensure_ascii=False, default=str).replace("</", "<\\/")
    out.write_text(soc_html("Центр наблюдения: демо", demo, FONTS), encoding="utf-8")
    kinds = {}
    for ev in data["events"]:
        kinds[ev["type_ru"]] = kinds.get(ev["type_ru"], 0) + 1
    print(f"{out}: {len(data['events'])} events, {data['kpi']}, types {kinds}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
