"""JavaScript (Node.js) scanning and verified fixes."""
from __future__ import annotations

import shutil
import subprocess

import pytest

from aegis.scanner.js import LexError, fix_js, scan_js, tokenize

needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")

APP = """const express = require('express');
const mysql = require('mysql2');
const { exec } = require('child_process');
const fs = require('fs');
const path = require('path');
const User = require('./models/user');
const app = express();
const db = mysql.createConnection({});

app.get('/user', (req, res) => {
  const id = req.query.id;
  db.query(`SELECT * FROM users WHERE id = ${id}`, (err, rows) => res.json(rows));
});
app.get('/search', (req, res) => {
  const { q } = req.query;
  db.query("SELECT * FROM products WHERE name LIKE '%" + q + "%' LIMIT " + req.query.limit, (e, r) => res.json(r));
  res.send(`<h1>Results: ${q}</h1>`);
});
app.get('/sort', (req, res) => {
  db.query(`SELECT * FROM products ORDER BY ${req.query.col}`, (e, r) => res.json(r));
});
app.get('/ping', (req, res) => {
  exec(`ping -c 1 ${req.query.host}`, (err, out) => res.send(out));
});
app.get('/file', (req, res) => {
  res.sendFile(path.join(__dirname, 'files', req.params.name));
});
app.post('/login', async (req, res) => {
  const user = await User.findOne({ username: req.body.username, password: req.body.password });
  res.json({ ok: !!user });
});
app.post('/calc', (req, res) => { res.json(eval(req.body.expr)); });
app.get('/go', (req, res) => res.redirect(req.query.next));
app.get('/safe', (req, res) => {
  const n = parseInt(req.query.n, 10);
  db.query('SELECT * FROM t WHERE id = ?', [req.query.id]);
  res.send(`<p>${n}</p>`);
  const re = /\\/api\\/(\\d+)/g; const half = n / 2; res.json({ re, half });
});
module.exports = app;
"""


def test_lexer_handles_templates_regexes_and_division():
    toks = tokenize("const a = `x ${b + `y ${c}`} z`; const r = /[/]+\\//g; const d = a / 2 / 3; // c\n")
    kinds = [t.kind for t in toks]
    assert kinds.count("tpl") == 1 and kinds.count("re") == 1
    assert len(toks[3].parts) == 1 and toks[3].parts[0][2][2].kind == "tpl"
    with pytest.raises(LexError):
        tokenize("const s = 'open")


def test_findings_and_what_stays_quiet(tmp_path):
    f = tmp_path / "app.js"
    f.write_text(APP, encoding="utf-8")
    found = sorted((x.rule_id, x.line) for x in scan_js(str(f)))
    assert found == [("JS-CMDI", 23), ("JS-CODE", 32), ("JS-NOSQL", 29), ("JS-PATH", 26), ("JS-REDIRECT", 33),
                     ("JS-SQLI", 12), ("JS-SQLI", 16), ("JS-SQLI", 20), ("JS-XSS", 17)], found
    assert not any(x.line >= 34 for x in scan_js(str(f)))                   # the safe route


@needs_node
def test_fixes_are_verified_and_keep_the_app_valid(tmp_path):
    f = tmp_path / "app.js"
    f.write_text(APP, encoding="utf-8")
    report = fix_js(str(f))
    fixed = {p.finding.rule_id for p in report.patches}
    assert fixed == {"JS-SQLI", "JS-XSS", "JS-CMDI", "JS-PATH", "JS-NOSQL", "JS-CODE"}
    assert all(p.verified and all(p.checks.values()) for p in report.patches)
    out = f.read_text(encoding="utf-8")
    assert "db.query('SELECT * FROM users WHERE id = ?', [id], (err, rows)" in out
    assert "LIKE ? LIMIT ?', [`%${q}%`, Number(req.query.limit)]" in out
    assert "execFile('ping', ['-c', '1', req.query.host]" in out and "{ exec, execFile }" in out
    assert "path.basename(req.params.name)" in out and "__aegisEscapeHtml(q)" in out
    assert "__aegisNoOperators(req.body.password)" in out and "JSON.parse(req.body.expr)" in out
    reasons = {e.finding.rule_id: e.reason for e in report.escalated}
    assert "allow-list" in reasons["JS-SQLI"] and "JS-REDIRECT" in reasons      # ORDER BY column, redirect
    assert subprocess.run(["node", "--check", str(f)]).returncode == 0
    assert {x.rule_id for x in scan_js(str(f))} == {"JS-SQLI", "JS-REDIRECT"}


@needs_node
def test_helpers_behave(tmp_path):
    f = tmp_path / "x.js"
    f.write_text("const app = require('express')();\napp.get('/', (req, res) => {\n"
                 "  const q = req.query.q;\n  res.send('<b>' + q + '</b>');\n  User.find({ name: q });\n});\n"
                 "module.exports = { __aegisEscapeHtml: typeof __aegisEscapeHtml === 'function' ? __aegisEscapeHtml : null,"
                 " __aegisNoOperators: typeof __aegisNoOperators === 'function' ? __aegisNoOperators : null };\n",
                 encoding="utf-8")
    fix_js(str(f))
    (tmp_path / "node_modules" / "express").mkdir(parents=True)
    (tmp_path / "node_modules" / "express" / "index.js").write_text("module.exports = () => ({ get() {} });")
    probe = ("const m = require('./x.js'); console.log(m.__aegisEscapeHtml(`<img src=x onerror=\"a('1')\">&`));"
             "console.log(JSON.stringify([m.__aegisNoOperators({$ne: null}), m.__aegisNoOperators(5), m.__aegisNoOperators('a')]));")
    out = subprocess.run(["node", "-e", probe], cwd=tmp_path, capture_output=True, text=True).stdout.splitlines()
    assert out[0] == "&lt;img src=x onerror=&quot;a(&#39;1&#39;)&quot;&gt;&amp;"
    assert out[1] == '["[object Object]",5,"a"]'


@needs_node
def test_pg_and_esm_use_numbered_placeholders(tmp_path):
    f = tmp_path / "api.mjs"
    f.write_text("import pg from 'pg';\nimport express from 'express';\nconst pool = new pg.Pool();\n"
                 "const app = express();\napp.get('/u', async (req, res) => {\n"
                 "  const { rows } = await pool.query(`SELECT * FROM u WHERE a = ${req.query.a} AND b = '${req.query.b}'`);\n"
                 "  res.json(rows);\n});\nexport default app;\n", encoding="utf-8")
    report = fix_js(str(f))
    assert report.patches and "pool.query('SELECT * FROM u WHERE a = $1 AND b = $2', [req.query.a, req.query.b])" \
        in f.read_text(encoding="utf-8")


def test_unknown_driver_and_shell_features_go_to_a_human(tmp_path):
    f = tmp_path / "a.js"
    f.write_text("const { exec } = require('child_process');\napp.get('/', (req, res) => {\n"
                 "  db.query('SELECT * FROM t WHERE id = ' + req.query.id);\n"
                 "  exec('ls ' + req.query.dir + ' | wc -l');\n});\n", encoding="utf-8")
    report = fix_js(str(f), write=False)
    reasons = sorted(e.reason for e in report.escalated)
    assert any("driver" in r for r in reasons) and any("shell features" in r for r in reasons)
    assert not report.changed
