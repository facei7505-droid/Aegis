"""The agent on a client's server and the edge's side of it: files, fixes, approvals, undo."""
from __future__ import annotations

import io
import json
import time
from types import SimpleNamespace

import pytest

from aegis.agent import Agent, AgentConfig, web_shell_signs
from aegis.edge.server import Edge, Settings
from aegis.edge.sites import Registry, Site
from aegis.scanner.php import php_binary

needs_php = pytest.mark.skipif(php_binary() is None, reason="php is not installed")

SEARCH = """<?php
$q = $_GET['q'];
echo "Вы искали: " . $q;
$id = $_GET['id'];
$rows = $wpdb->get_results("SELECT * FROM wp_posts WHERE ID = $id");
"""


def test_web_shell_signs():
    assert web_shell_signs(b"<?php @eval($_POST['c']);")
    assert web_shell_signs(b"<?php eval(base64_decode('ZWNobyAxOw=='));")
    assert web_shell_signs(b"<?php system($_GET['cmd']);")
    assert web_shell_signs(b"<?php $_REQUEST['f']($_REQUEST['a']);")
    assert web_shell_signs(b"<?php // FilesMan\n")
    assert not web_shell_signs(b"<?php $img = base64_decode($data); echo esc_html($_GET['q'] ?? '');")
    assert not web_shell_signs(b"<?php $x = json_decode(file_get_contents('php://input'));")


@pytest.fixture
def world(tmp_path):
    site_root = tmp_path / "www"
    (site_root / "wp-includes").mkdir(parents=True)
    (site_root / "wp-config.php").write_text("<?php define('DB_NAME', 'wp');\n")
    (site_root / "wp-includes" / "version.php").write_text("<?php $wp_version = '6.7';\n")
    theme = site_root / "wp-content" / "themes" / "shop"
    theme.mkdir(parents=True)
    (theme / "search.php").write_text(SEARCH, encoding="utf-8")
    (theme / "logo.php").write_text("<?php $img = base64_decode($data);\n")
    uploads = site_root / "wp-content" / "uploads" / "2026" / "12"
    uploads.mkdir(parents=True)
    home = tmp_path / "edge"
    (home / "logs").mkdir(parents=True)
    Settings(owner_chats=[1]).save(home / "settings.json")
    Registry(home / "sites.json").add(Site("shop.test", "185.22.67.10", "wordpress", chats=[2]), learn_days=0)
    edge = Edge(home)
    sent = []
    edge.bot = SimpleNamespace(send=lambda chat, text: sent.append((chat, text)))
    key = edge.agents.issue("shop.test")

    def opener(url, body, key=key):
        environ = {"PATH_INFO": "/_aegis/agent/sync", "HTTP_HOST": "shop.test", "REQUEST_METHOD": "POST",
                   "REMOTE_ADDR": "185.22.67.10", "CONTENT_LENGTH": str(len(body)), "wsgi.input": io.BytesIO(body),
                   "HTTP_AUTHORIZATION": f"Bearer {key}", "SERVER_PORT": "8080"}
        seen = {}
        out = b"".join(edge.gateway(environ, lambda status, headers: seen.update(status=status)))
        assert seen["status"].startswith("200"), (seen, out)
        return json.loads(out)

    agent = Agent(AgentConfig("https://edge.test", key, str(site_root), str(tmp_path / "state")), opener=opener)
    return SimpleNamespace(root=site_root, theme=theme, uploads=uploads, edge=edge, sent=sent, agent=agent,
                           home=home, opener=opener)


def attack(world, param="id", kind="sqli"):
    inc = {"id": "x", "timestamp": time.time(), "client": "5.6.7.8", "method": "GET", "path": "/", "location": "query",
           "param": param, "payload": "1 UNION SELECT password", "attack_type": kind, "blocked": True}
    with (world.home / "logs" / "shop.test.incidents.jsonl").open("a") as f:
        f.write(json.dumps(inc) + "\n")


@needs_php
def test_holes_are_found_fixed_on_approval_and_undone(world):
    first = world.agent.run_once()
    assert not first["errors"] and first["proposals"] == 1 and first["suspicious"] == 0
    prop = next(iter(world.agent.state["proposals"].values()))
    assert prop["file"] == "wp-content/themes/shop/search.php"
    assert {f["rule"] for f in prop["findings"]} >= {"PHP-XSS", "PHP-SQLI"}
    assert world.theme.joinpath("search.php").read_text(encoding="utf-8") == SEARCH   # nothing written yet
    told = "\n".join(t for _, t in world.sent)
    assert f"/fix shop.test {prop['id']}" in told and {c for c, _ in world.sent} == {1, 2}

    attack(world)                                   # the shield stops an attack on ?id=
    world.agent.run_once()
    assert world.agent.state["proposals"][prop["file"]]["attacked"]["param"] == "id"
    assert "атакуют прямо сейчас" in world.sent[-1][1]

    assert "Нет такого" in world.edge.agents.decide("shop.test", "deadbeef")
    world.edge.agents.decide("shop.test", prop["id"])
    out = world.agent.run_once()
    assert out["applied"] == [prop["id"]]
    fixed = world.theme.joinpath("search.php").read_text(encoding="utf-8")
    assert "htmlspecialchars" in fixed and "intval" in fixed
    assert "применено" in world.sent[-1][1]
    assert world.edge.agents.entry("shop.test")["approved"] == []          # done, not asked again

    world.edge.agents.decide("shop.test", prop["id"], undo=True)
    out = world.agent.run_once()
    assert out["restored"] == [prop["id"]]
    assert world.theme.joinpath("search.php").read_text(encoding="utf-8") == SEARCH
    assert "отменено" in world.sent[-1][1]


@needs_php
def test_a_fix_is_never_applied_to_a_file_that_changed(world):
    world.agent.run_once()
    prop = next(iter(world.agent.state["proposals"].values()))
    world.theme.joinpath("search.php").write_text(SEARCH + "// edited by the developer\n", encoding="utf-8")
    assert "изменился" in world.agent.apply(prop["id"])
    assert world.theme.joinpath("search.php").read_text(encoding="utf-8").endswith("developer\n")


def test_web_shell_in_uploads_is_reported_once(world):
    world.agent.config.apply = False
    world.agent.run_once()
    world.uploads.joinpath("x.php").write_text("<?php @eval($_POST['c']);")
    world.agent.run_once()
    sus = world.agent.state["suspicious"]["wp-content/uploads/2026/12/x.php"]
    assert "папке загрузок" in sus["why"] and "из запроса" in sus["why"]
    alerts = [t for _, t in world.sent if "подозрительный файл" in t]
    world.agent.run_once()
    assert len([t for _, t in world.sent if "подозрительный файл" in t]) == len(alerts) == 2   # owner + client, once


def test_unknown_key_and_telegram_commands(world):
    with pytest.raises(AssertionError):
        world.opener("u", b"{}", key="agk_wrong")
    world.agent.config.apply = False
    world.agent.run_once()
    reply = _bot(world.edge).handle(2, "/code")
    assert "shop.test" in reply and "агент" in reply
    assert _bot(world.edge).handle(999, "/code shop.test") is None            # a stranger's chat
    assert "Укажите исправление" in _bot(world.edge).handle(1, "/fix shop.test")


def _bot(edge):
    from aegis.edge.telegram import Bot
    return Bot(edge, api="http://127.0.0.1:9")


@pytest.mark.skipif(__import__("shutil").which("node") is None, reason="node is not installed")
def test_node_site_code_is_fixed_too(world):
    app = world.root / "server" / "app.js"
    app.parent.mkdir()
    app.write_text("const mysql = require('mysql2');\nconst db = mysql.createConnection({});\n"
                   "app.get('/u', (req, res) => db.query(`SELECT * FROM u WHERE id = ${req.query.uid}`));\n",
                   encoding="utf-8")
    world.agent.config.apply = True
    world.agent.run_once()
    prop = world.agent.state["proposals"]["server/app.js"]
    assert prop["findings"][0]["title"] == "SQL-инъекция" and "uid" in prop["reads"]
    attack(world, param="uid")
    world.agent.run_once()
    assert world.agent.state["proposals"]["server/app.js"]["attacked"]["param"] == "uid"
    world.edge.agents.decide("shop.test", prop["id"])
    assert world.agent.run_once()["applied"] == [prop["id"]]
    assert "'SELECT * FROM u WHERE id = ?', [req.query.uid]" in app.read_text(encoding="utf-8")
