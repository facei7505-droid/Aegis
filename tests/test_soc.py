"""The client's monitoring room: page, data, access."""
from __future__ import annotations

import io
import json
import time

import pytest

from aegis.edge.server import Edge, Settings
from aegis.edge.sites import Registry, Site
from aegis.edge.soc import soc_data, soc_html


@pytest.fixture
def edge(tmp_path):
    (tmp_path / "logs").mkdir()
    Settings().save(tmp_path / "settings.json")
    reg = Registry(tmp_path / "sites.json")
    reg.add(Site("shop.test", "185.22.67.10", "wordpress", client="ИП Ромашка"), learn_days=0)
    reg.add(Site("blog.test", "185.22.67.11", "wordpress", client="ИП Ромашка"), learn_days=5)
    reg.add(Site("other.test", "185.22.67.12", "wordpress", client="Чужой"), learn_days=0)
    now = time.time()
    rows = [{"timestamp": now - 60 * i, "client": f"203.0.113.{i % 3}", "method": "GET", "path": "/catalog/",
             "location": "query", "param": "id", "payload": "1 UNION SELECT password FROM users",
             "attack_type": "sqli", "score": 0.97, "blocked": i % 2 == 0, "signals": ["union select"]} for i in range(10)]
    (tmp_path / "logs" / "shop.test.incidents.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    (tmp_path / "logs" / "other.test.incidents.jsonl").write_text(json.dumps({**rows[0], "path": "/secret"}) + "\n")
    return Edge(tmp_path)


def get(e, path, method="GET"):
    environ = {"PATH_INFO": path, "HTTP_HOST": "shop.test", "REQUEST_METHOD": method, "REMOTE_ADDR": "185.22.67.9",
               "wsgi.input": io.BytesIO(b""), "CONTENT_LENGTH": "0", "SERVER_PORT": "8080"}
    seen = {}
    body = b"".join(e.gateway(environ, lambda status, headers: seen.update(status=status, headers=dict(headers))))
    return int(seen["status"][:3]), seen["headers"], body


def test_data_covers_only_the_clients_sites(edge):
    client = edge.clients.ensure("ИП Ромашка")
    mine = [s for s in edge.sites.values() if s.client == "ИП Ромашка"]
    data = soc_data(edge, client, mine)
    assert data["kpi"]["attacks_24h"] == 10 and data["kpi"]["blocked_24h"] == 5 and data["kpi"]["attackers_24h"] == 3
    assert sum(h["blocked"] + h["seen"] for h in data["hours"]) == 10
    assert {e["site"] for e in data["events"]} == {"shop.test"} and data["events"][0]["type_ru"] == "SQL-инъекции"
    assert not any(e["path"] == "/secret" for e in data["events"])            # another client's site
    modes = {s["domain"]: s["mode"] for s in data["sites"]}
    assert modes == {"shop.test": "block", "blog.test": "learning"}
    assert any("Обучение" in i["text"] for i in data["issues"])
    assert data["attackers"][0]["types"] == ["SQL-инъекции"] and len(data["days"]) == 30


def test_agent_findings_become_issues(edge):
    edge.agents.issue("shop.test")
    edge.agents.sync("shop.test", {"suspicious": [{"file": "upload/x.php", "sha": "1", "why": "веб-шелл"}],
                                   "proposals": [{"id": "ab12cd34", "file": "search.php", "findings": [],
                                                  "attacked": {"count": 3, "param": "id"}}]})
    client = edge.clients.ensure("ИП Ромашка")
    data = soc_data(edge, client, [edge.site("shop.test")])
    texts = [i["text"] for i in data["issues"] if i["level"] == "high"]
    assert any("upload/x.php" in t for t in texts) and any("атакуют прямо сейчас" in t for t in texts)
    assert any(i.get("command") == "/fix shop.test ab12cd34" for i in data["issues"])


def test_page_and_api_by_cabinet_link_only(edge):
    token = edge.clients.ensure("ИП Ромашка").token
    status, headers, body = get(edge, f"/_aegis/c/{token}/soc")
    assert status == 200 and b"<title>" in body and "connect-src 'self'" in headers["Content-Security-Policy"]
    assert headers["Cache-Control"] == "no-store" and headers["X-Frame-Options"] == "DENY"
    status, headers, body = get(edge, f"/_aegis/c/{token}/api")
    data = json.loads(body)
    assert status == 200 and headers["Content-Type"].startswith("application/json") and data["client"] == "ИП Ромашка"
    assert get(edge, "/_aegis/c/" + "x" * 32 + "/api")[0] == 404
    assert get(edge, f"/_aegis/c/{token}/api", method="POST")[0] == 405
    status, _, body = get(edge, f"/_aegis/c/{token}")
    assert f"/_aegis/c/{token}/soc".encode() in body                          # linked from the cabinet


def test_demo_page_embeds_its_data_safely():
    page = soc_html("Демо", json.dumps({"x": "</script><b>"}).replace("</", "<\\/"))
    assert "window.AEGIS_DEMO=" in page and "</script><b>" not in page
