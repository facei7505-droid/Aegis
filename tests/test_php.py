"""PHP: taint from request data to dangerous calls, and verified fixes (php -l, re-scan, and a replayed attack)."""
from __future__ import annotations

import subprocess
import textwrap

import pytest

from aegis.scanner.php import fix_php, php_binary, scan_php

pytestmark = pytest.mark.skipif(php_binary() is None, reason="php is not installed")


def write(tmp_path, code: str, name: str = "page.php", newline: str | None = None):
    path = tmp_path / name
    with open(path, "w", encoding="utf-8", newline=newline) as fh:   # the platform's own line endings, like a real file
        fh.write("<?php\n" + textwrap.dedent(code))
    return path


def rules(path) -> list[str]:
    return sorted(f.rule_id for f in scan_php(str(path)))


@pytest.mark.parametrize("code, expected", [
    ("echo $_GET['q'];", ["PHP-XSS"]),
    ("$q = trim($_POST['q']);\necho 'Найдено: ' . $q;", ["PHP-XSS"]),
    ("$id = $_GET['id'];\n$wpdb->get_row(\"SELECT * FROM t WHERE ID = $id\");", ["PHP-SQLI"]),
    ("$n = $request->getQuery('name');\n$DB->Query(\"SELECT * FROM b_user WHERE NAME = '\" . $n . \"'\");", ["PHP-SQLI"]),
    ("system('ping -c 1 ' . $_GET['host']);", ["PHP-CMDI"]),
    ("$x = `ls {$_GET['dir']}`;", ["PHP-CMDI"]),
    ("include $_GET['page'] . '.php';", ["PHP-LFI"]),
    ("readfile('/var/files/' . $_GET['f']);", ["PHP-PATH"]),
    ("$c = unserialize($_COOKIE['cart']);", ["PHP-DESER"]),
    ("foreach ($_POST as $k => $v) { echo $v; }", ["PHP-XSS"]),
    ("function f() { $a = $_GET['a']; }\nfunction g() { echo $a; }", []),             # another function's $a
])
def test_request_data_is_followed_to_the_sink(tmp_path, code, expected):
    assert rules(write(tmp_path, code)) == expected


@pytest.mark.parametrize("code", [
    "echo htmlspecialchars($_GET['q']);",
    "echo esc_html($_GET['q']);",
    "echo htmlspecialcharsbx($_REQUEST['q']);",
    "echo intval($_GET['id']);",
    "echo (int)$_GET['id'];",
    "$id = $_GET['id'];\n$id = absint($id);\n$wpdb->get_row(\"SELECT * FROM t WHERE ID = $id\");",
    "$n = $_GET['n'];\n$DB->Query(\"SELECT * FROM b_user WHERE NAME = '\" . $DB->ForSql($n) . \"'\");",
    "echo isset($_GET['x']) ? 'yes' : 'no';",
    "$t = $_GET['t'];\nif ($t === 'a') { echo 'A'; }\necho $t ? 'set' : 'empty';",
    "$slug = preg_replace('/[^a-z0-9_-]/i', '', $_GET['slug']);\necho $slug;",
    "$v = ['LABEL' => 'x'];\n$v['VALUE'] = $_GET['v'];\necho $v['LABEL'];",
    "$f = fopen($_FILES['upload']['tmp_name'], 'r');",
    "echo my_helper($_GET['x']);",                               # unknown helpers are not followed
    "$c = unserialize($_COOKIE['c'], ['allowed_classes' => false]);",
    "system('ls ' . escapeshellarg($_GET['d']));",
])
def test_sanitized_and_harmless_uses_stay_quiet(tmp_path, code):
    assert rules(write(tmp_path, code)) == []


def run_php(path, get: dict) -> str:
    """The page as a visitor would get it, with these query parameters (the replayed attack)."""
    setup = "$_GET = " + "[" + ", ".join(f"'{k}' => '{v}'" for k, v in get.items()) + "]; $_REQUEST = $_GET;"
    proc = subprocess.run([php_binary(), "-r", f"{setup} include '{path}';"], capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=30)
    return proc.stdout


def test_xss_fix_really_stops_the_payload(tmp_path):
    path = write(tmp_path, "$q = $_GET['q'];\necho \"<p>Вы искали: $q</p>\";\n?>\n<b><?= $_GET['name'] ?></b>\n")
    attack = {"q": "<script>alert(1)</script>", "name": "<img src=x onerror=alert(1)>"}
    assert "<script>" in run_php(path, attack)                       # the hole is real
    report = fix_php(str(path))
    assert len(report.patches) == 2 and not report.escalated
    assert all(p.checks == {"syntax": True, "fixed": True, "no_new": True} for p in report.patches)
    out = run_php(path, attack)
    assert "<script>" not in out and "<img" not in out and "&lt;script&gt;" in out
    assert "Вы искали: кофе" in run_php(path, {"q": "кофе", "name": "Аня"})   # ordinary use unchanged
    assert rules(path) == []


def test_command_fix_quotes_the_argument_once(tmp_path):
    path = write(tmp_path, "$host = $_POST['host'];\nsystem(\"ping -c 1 '$host'\");\n")
    report = fix_php(str(path))
    assert report.patches and "system(\"ping -c 1 \" . escapeshellarg($host));" in path.read_text(encoding="utf-8")


def test_sql_fixes_use_the_cms_own_escaping(tmp_path):
    path = write(tmp_path, '''
        function find() {
            global $wpdb, $DB;
            $q = $_GET['q'];
            $wpdb->get_results("SELECT * FROM wp_posts WHERE post_title = '$q'");
            $id = $_GET['id'];
            $wpdb->get_row("SELECT * FROM wp_posts WHERE ID = $id");
            $n = $_GET['n'];
            $DB->Query("SELECT * FROM b_user WHERE NAME = '" . $n . "'");
            $link = mysqli_connect();
            mysqli_query($link, "SELECT * FROM u WHERE name = '$q'");
        }
    ''')
    report = fix_php(str(path))
    src = path.read_text(encoding="utf-8")
    assert len(report.patches) == 4 and rules(path) == []
    assert "post_title = '\" . esc_sql($q) . \"'\"" in src
    assert "ID = \" . intval($id)" in src
    assert "NAME = '\" . $DB->ForSql($n) . \"'\"" in src
    assert "mysqli_real_escape_string($link, $q)" in src


def test_what_needs_an_author_is_escalated_not_guessed(tmp_path):
    path = write(tmp_path, "include $_GET['page'] . '.php';\n$t = $_GET['t'];\n$wpdb->query(\"SELECT * FROM $t\");\n")
    before = path.read_text(encoding="utf-8")
    report = fix_php(str(path))
    assert not report.patches and path.read_text(encoding="utf-8") == before
    assert {e.finding.rule_id for e in report.escalated} == {"PHP-LFI", "PHP-SQLI"}
    assert any("allow" in e.reason.lower() or "prepared" in e.reason.lower() for e in report.escalated)


def test_windows_line_endings_keep_offsets_right(tmp_path):
    path = write(tmp_path, "$q = $_GET['q'];\necho 'Найдено: ' . $q;\n$c = unserialize($_COOKIE['c']);\n", newline="\r\n")
    report = fix_php(str(path))
    src = open(path, encoding="utf-8", newline="").read()
    assert len(report.patches) == 2 and "\r\n" in src and rules(path) == []
    assert "echo 'Найдено: ' . htmlspecialchars((string)($q), ENT_QUOTES, 'UTF-8');\r\n" in src


def test_deserialization_fix(tmp_path):
    path = write(tmp_path, "$c = unserialize($_COOKIE['cart']);\n")
    report = fix_php(str(path))
    assert report.patches and "unserialize($_COOKIE['cart'], ['allowed_classes' => false])" in path.read_text("utf-8")
