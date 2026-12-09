"""Aegis agent: a small program on the client's own server, next to the site's code.

Every few minutes (`aegis agent run`) it:

1. **Watches the files.** Every PHP file under the site's folder is remembered by size, time and SHA-256.
   New and changed files are checked for web-shell signs (code run straight from a request, eval of
   decoded text, known shell names), and a PHP file in an upload folder is always reported: those folders
   hold pictures and documents, not code.
2. **Reads the site's own code** (theme, modules, custom pages; not WordPress core, Bitrix's modules or
   vendor/) with the PHP scanner, and for each file with a hole prepares a fix the same way `aegis fix`
   does: `php -l`, a re-scan, and the hole is gone. Nothing is written yet.
3. **Talks to the edge** (outbound HTTPS only, nothing listens on the client's server): sends the report and
   gets back the attacks the shield stopped on this site. A fix whose file reads the attacked parameter is
   marked "attacked now".
4. **Applies what the owner approved** in Telegram (`/fix shop.kz <id>`): only its own proposal, only when the
   file is still exactly the one the fix was made for, with a copy of the original kept, and `php -l` after
   writing (the original comes back if it fails). `/unfix` or `aegis agent rollback <id>` returns the
   original.

The edge sends only ids, never code, so even a compromised edge cannot make the agent write anything it did
not compute and check itself. `--no-apply` makes the agent report only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path

from . import __version__

PHP_EXT = {".php", ".phtml", ".php3", ".php4", ".php5", ".php7", ".phar", ".inc"}
JS_EXT = {".js", ".mjs", ".cjs"}
UPLOAD_DIRS = ("wp-content/uploads/", "upload/", "uploads/")
VENDOR_DIRS = ("wp-content/plugins/", "bitrix/modules/", "vendor/", "wp-includes/", "wp-admin/")
WALK_SKIP = {".git", "node_modules", ".aegis-agent"}
RULE_RU = {"PHP-SQLI": "SQL-инъекция", "PHP-XSS": "Внедрение скриптов (XSS)", "PHP-CMDI": "Команды сервера из запроса",
           "PHP-LFI": "Подключение файла из запроса", "PHP-PATH": "Обход путей к файлам",
           "PHP-CODE": "Выполнение кода из запроса", "PHP-DESER": "Небезопасная десериализация"}
RULE_RU.update({"JS-SQLI": "SQL-инъекция", "JS-XSS": "Внедрение скриптов (XSS)", "JS-CMDI": "Команды сервера из запроса",
                "JS-PATH": "Обход путей к файлам", "JS-NOSQL": "Инъекция в MongoDB", "JS-CODE": "Выполнение кода из запроса",
                "JS-SSRF": "Запросы во внутреннюю сеть (SSRF)", "JS-REDIRECT": "Открытое перенаправление"})
READS = re.compile(r"""\[\s*['"]([A-Za-z0-9_\-]{1,64})['"]\s*\]|\b(?:query|body|params|cookies)\??\.([A-Za-z_$][\w$]{0,63})""")
ATTACK_RULES = {"sqli": {"PHP-SQLI", "JS-SQLI", "JS-NOSQL"}, "xss": {"PHP-XSS", "JS-XSS"},
                "command_injection": {"PHP-CMDI", "JS-CMDI"}, "path_traversal": {"PHP-PATH", "PHP-LFI", "JS-PATH"},
                "code_injection": {"PHP-CODE", "JS-CODE"}, "ssrf": {"JS-SSRF"}}
SIGNS = [
    (re.compile(rb"\b(?:eval|assert)\s*\(\s*(?:@\s*)?(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|"
                rb"strrev|hex2bin|convert_uudecode)\s*\(", re.I), "eval расшифровывает и запускает спрятанный код"),
    (re.compile(rb"\b(?:eval|assert|create_function)\s*\(\s*(?:@\s*)?(?:stripslashes\s*\(\s*)?"
                rb"\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\b", re.I), "запускает PHP-код прямо из запроса"),
    (re.compile(rb"\b(?:system|shell_exec|passthru|exec|popen|proc_open|pcntl_exec)\s*\(\s*(?:@\s*)?"
                rb"\$_(?:GET|POST|REQUEST|COOKIE)\b", re.I), "запускает команды сервера прямо из запроса"),
    (re.compile(rb"\$_(?:GET|POST|REQUEST|COOKIE)\s*\[[^\]\n]{1,40}\]\s*\("), "вызывает функцию, имя которой пришло в запросе"),
    (re.compile(rb"preg_replace\s*\(\s*(['\"])[^'\"\n]{0,200}/[a-zA-Z]*e[a-zA-Z]*\1\s*,"), "preg_replace с /e запускает код"),
    (re.compile(rb"FilesMan|WSO \d|c99shell|r57shell|b374k|IndoXploit|AnonymousFox|Mini Shell", re.I),
     "имя известного веб-шелла"),
]
BLOB = re.compile(rb"[A-Za-z0-9+/=]{4000,}")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def web_shell_signs(data: bytes) -> list[str]:
    found = [why for rx, why in SIGNS if rx.search(data)]
    if BLOB.search(data) and re.search(rb"\b(?:eval|assert|create_function)\s*\(", data):
        found.append("огромная зашифрованная строка рядом с eval")
    return found


def in_uploads(rel: str) -> bool:
    return any(rel.startswith(d) or f"/{d}" in rel for d in UPLOAD_DIRS)


def detect_cms(root: Path) -> str:
    if (root / "wp-config.php").exists() or (root / "wp-includes").is_dir():
        return "WordPress"
    if (root / "bitrix").is_dir():
        return "1С-Битрикс"
    if (root / "admin" / "config.php").exists() and (root / "catalog").is_dir():
        return "OpenCart"
    return "PHP"


# ---------------------------------------------------------------- settings --
@dataclass
class AgentConfig:
    edge: str
    key: str
    root: str
    state: str
    interval: int = 300
    apply: bool = True

    @staticmethod
    def default_path() -> Path:
        if os.environ.get("AEGIS_AGENT_CONFIG"):
            return Path(os.environ["AEGIS_AGENT_CONFIG"])
        return Path("/etc/aegis-agent.json") if hasattr(os, "geteuid") and os.geteuid() == 0 else \
            Path.home() / ".config" / "aegis-agent.json"

    @classmethod
    def load(cls, path: Path) -> "AgentConfig":
        data = json.loads(path.read_text(encoding="utf-8"))
        return cls(**{k: v for k, v in data.items() if k in cls.__dataclass_fields__})

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(asdict(self), indent=1), encoding="utf-8")
        try:
            os.chmod(path, 0o600)                     # the key is in it
        except OSError:
            pass


# ------------------------------------------------------------------- agent --
class Agent:
    def __init__(self, config: AgentConfig, opener=None):
        self.config = config
        self.root = Path(config.root).resolve()
        self.state_dir = Path(config.state)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.state_path = self.state_dir / "state.json"
        self.state = self._load_state()
        self.opener = opener or self._post

    def _load_state(self) -> dict:
        try:
            return json.loads(self.state_path.read_text(encoding="utf-8"))
        except (FileNotFoundError, ValueError):
            return {"files": {}, "scanned": {}, "proposals": {}, "advice": {}, "applied": [], "restored": [],
                    "events": [], "cursor": 0, "suspicious": {}}

    def _save_state(self) -> None:
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.state, ensure_ascii=False), encoding="utf-8")
        tmp.replace(self.state_path)

    def rel(self, path: Path) -> str:
        return path.relative_to(self.root).as_posix()

    # ---------------------------------------------------------- 1. files --
    def watch_files(self) -> dict:
        """Update the file list; return {"new": [...], "changed": [...], "suspicious": {...}}."""
        old = self.state["files"]
        first = not old
        files, new, changed = {}, [], []
        suspicious = {k: v for k, v in self.state["suspicious"].items()}
        for dirpath, dirnames, filenames in os.walk(self.root):
            dirnames[:] = sorted(d for d in dirnames if d not in WALK_SKIP)
            for name in filenames:
                path = Path(dirpath) / name
                if path.suffix.lower() not in PHP_EXT | JS_EXT or not path.is_file() or "node_modules" in path.parts:
                    continue
                rel = self.rel(path)
                st = path.stat()
                before = old.get(rel)
                if before and before[0] == st.st_size and before[1] == st.st_mtime_ns:
                    files[rel] = before
                    continue
                data = path.read_bytes()
                digest = sha256(data)
                files[rel] = [st.st_size, st.st_mtime_ns, digest]
                if before and before[2] == digest:
                    continue
                (changed if before else new).append(rel)
                php = path.suffix.lower() in PHP_EXT
                why = web_shell_signs(data) if php else []
                if php and in_uploads(rel):
                    why.insert(0, "PHP-файл в папке загрузок: туда загружают картинки и документы, не код")
                if why:
                    suspicious[rel] = {"file": rel, "sha": digest, "why": "; ".join(why), "since": int(time.time())}
                else:
                    suspicious.pop(rel, None)
        for rel in list(suspicious):
            if rel not in files:
                suspicious.pop(rel)
        self.state["files"], self.state["suspicious"] = files, suspicious
        return {"new": [] if first else new, "changed": changed, "first": first}

    # ----------------------------------------------------------- 2. code --
    def scan_code(self) -> None:
        """Find holes in files changed since the last scan and prepare fixes for them (nothing is written)."""
        from .scanner.php import fix_php, iter_php_files, php_binary, scan_php, tokenize_many
        scanned, files = self.state["scanned"], self.state["files"]
        if not php_binary():
            self.state.setdefault("errors", []).append("нет PHP на сервере: PHP-код не проверен")
        todo = [] if not php_binary() else [p for p in iter_php_files(self.root)       # a PHP file in uploads is an intrusion, reported above
                if not in_uploads(self.rel(p)) and scanned.get(self.rel(p)) != files.get(self.rel(p), [0, 0, ""])[2]]
        for start in range(0, len(todo), 200):
            batch = todo[start:start + 200]
            for path, toks in zip(batch, tokenize_many([str(p) for p in batch])):
                rel = self.rel(path)
                scanned[rel] = files.get(rel, [0, 0, ""])[2]
                self.state["proposals"].pop(rel, None)
                self.state["advice"].pop(rel, None)
                findings = scan_php(str(path), toks=toks) if toks is not None else []
                if not findings:
                    continue
                self._propose(rel, path, fix_php(str(path), write=False), findings)
        self._scan_js(scanned, files)
        for rel in list(scanned):
            if rel not in files:
                scanned.pop(rel)
                self.state["proposals"].pop(rel, None)
                self.state["advice"].pop(rel, None)

    def _propose(self, rel: str, path: Path, report, findings) -> None:
        """Keep a checked fix as a proposal (the patched file aside, nothing written) and the rest as advice."""
        fixed = {(p.finding.rule_id, p.finding.line) for p in report.patches if p.verified}
        if report.changed:
            original, patched = report.original.encode("utf-8"), report.patched.encode("utf-8")
            pid = sha256(f"{rel}\n{sha256(original)}\n{sha256(patched)}".encode())[:8]
            (self.state_dir / "proposals").mkdir(exist_ok=True)
            (self.state_dir / "proposals" / f"{pid}.fix").write_bytes(patched)
            self.state["proposals"][rel] = {
                "id": pid, "file": rel, "before": sha256(original), "after": sha256(patched),
                "diff": report.diff.replace(str(path), rel), "vendor": rel.startswith(VENDOR_DIRS),
                "findings": [{"rule": p.finding.rule_id, "title": RULE_RU.get(p.finding.rule_id, p.finding.title),
                              "line": p.finding.line} for p in report.patches if p.verified],
                "reads": sorted({x or y for x, y in READS.findall(report.original)})}
        rest = [f for f in findings if (f.rule_id, f.line) not in fixed]
        if rest:
            self.state["advice"][rel] = [{"file": rel, "line": f.line, "rule": f.rule_id,
                                          "title": RULE_RU.get(f.rule_id, f.title), "why": f.message[:300]} for f in rest]

    def _scan_js(self, scanned: dict, files: dict) -> None:
        """Node.js code of the site (Express, Koa, Fastify...): the same proposals, checked with node --check."""
        from .scanner.js import fix_js, iter_js_files, node_binary, scan_js
        if not node_binary():
            return
        for path in iter_js_files(self.root):
            rel = self.rel(path)
            digest = files.get(rel, [0, 0, ""])[2]
            if scanned.get(rel) == digest:
                continue
            scanned[rel] = digest
            self.state["proposals"].pop(rel, None)
            self.state["advice"].pop(rel, None)
            findings = scan_js(str(path))
            if not findings:
                continue
            report = fix_js(str(path), write=False)
            self._propose(rel, path, report, findings)

    # ------------------------------------------------------- 3. attacks --
    def mark_attacks(self, events: list[dict]) -> int:
        """Mark the fixes whose file reads an attacked parameter; return how many became attacked now."""
        week = time.time() - 7 * 86400
        kept = [ev for ev in self.state["events"] + events if float(ev.get("timestamp") or 0) > week]
        self.state["events"] = kept[-500:]
        newly = 0
        for prop in self.state["proposals"].values():
            was = bool(prop.get("attacked"))
            rules = {f["rule"] for f in prop["findings"]}
            hits = [ev for ev in self.state["events"]
                    if rules & ATTACK_RULES.get(str(ev.get("attack_type")), set())
                    and (ev.get("param") in prop["reads"]
                         or str(ev.get("path", "")).split("?")[0].lstrip("/") == prop["file"])]
            prop["attacked"] = ({"count": len(hits), "param": hits[-1].get("param") or hits[-1].get("path"),
                                 "last": hits[-1].get("timestamp")} if hits else None)
            newly += int(bool(hits) and not was)
        return newly

    # ------------------------------------------------- 4. apply / undo --
    def apply(self, pid: str) -> str:
        """Apply one of the agent's own proposals. Returns "" or why it was not applied."""
        prop = next((p for p in self.state["proposals"].values() if p["id"] == pid), None)
        if prop is None:
            return f"{pid}: такого исправления нет (файл уже изменился?)"
        if not self.config.apply:
            return f"{pid}: применение выключено (--no-apply), исправьте файл вручную"
        path = self.root / prop["file"]
        patched_path = self.state_dir / "proposals" / f"{pid}.fix"
        original = path.read_bytes()
        patched = patched_path.read_bytes() if patched_path.exists() else b""
        if sha256(original) != prop["before"] or sha256(patched) != prop["after"]:
            return f"{pid}: файл изменился после проверки, исправление будет подготовлено заново"
        backup = self.state_dir / "backups" / pid / prop["file"]
        backup.parent.mkdir(parents=True, exist_ok=True)
        backup.write_bytes(original)
        mode = path.stat().st_mode
        path.write_bytes(patched)
        os.chmod(path, mode)
        if not self._lint(path):
            path.write_bytes(original)
            return f"{pid}: после записи PHP не принял файл, оригинал возвращён"
        self.state["applied"] = [a for a in self.state["applied"] if a["id"] != pid][-49:] + [
            {"id": pid, "file": prop["file"], "at": int(time.time()), "after": prop["after"]}]
        self.state["proposals"].pop(prop["file"], None)
        self.state["scanned"].pop(prop["file"], None)
        return ""

    def rollback(self, pid: str) -> str:
        done = next((a for a in self.state["applied"] if a["id"] == pid), None)
        if done is None:
            return f"{pid}: такого применённого исправления нет"
        path, backup = self.root / done["file"], self.state_dir / "backups" / pid / done["file"]
        if not backup.exists():
            return f"{pid}: копии оригинала нет"
        if path.exists() and sha256(path.read_bytes()) != done["after"]:
            return f"{pid}: файл менялся после исправления, верните его вручную из {backup}"
        mode = path.stat().st_mode if path.exists() else 0o644
        path.write_bytes(backup.read_bytes())
        os.chmod(path, mode)
        self.state["applied"] = [a for a in self.state["applied"] if a["id"] != pid]
        self.state["restored"] = [*self.state["restored"], pid][-50:]
        self.state["scanned"].pop(done["file"], None)
        return ""

    @staticmethod
    def _lint(path: Path) -> bool:
        if path.suffix.lower() in JS_EXT:
            from .scanner.js import syntax_ok
            text = path.read_text(encoding="utf-8", errors="replace")
            return syntax_ok(text, bool(re.search(r"^\s*(?:import\s[^(]|export\s)", text, re.M)))
        from .scanner.php import php_binary
        php = php_binary()
        if not php:
            return True
        proc = subprocess.run([php, "-l", str(path)], capture_output=True, text=True, timeout=60)  # aegis: ignore[AEG002]
        return proc.returncode == 0

    # ----------------------------------------------------------- report --
    def report(self) -> dict:
        return {
            "version": __version__, "root": str(self.root), "cms": detect_cms(self.root), "cursor": self.state["cursor"],
            "proposals": sorted(self.state["proposals"].values(), key=lambda p: (not p.get("attacked"), p["file"]))[:50],
            "advice": [a for items in self.state["advice"].values() for a in items][:100],
            "suspicious": list(self.state["suspicious"].values())[:50],
            "changed": self.state.get("last_changed", [])[:50],
            "applied": self.state["applied"], "restored": self.state["restored"],
            "errors": self.state.get("errors", [])[-20:],
        }

    def _post(self, url: str, body: bytes) -> dict:
        req = urllib.request.Request(url, body, {"Content-Type": "application/json",
                                                 "Authorization": f"Bearer {self.config.key}",
                                                 "User-Agent": f"aegis-agent/{__version__}"})
        with urllib.request.urlopen(req, timeout=30, context=ssl.create_default_context()) as resp:  # aegis: ignore[AEG011] the configured edge
            return json.loads(resp.read().decode("utf-8"))

    def sync(self) -> dict:
        url = self.config.edge.rstrip("/") + "/_aegis/agent/sync"
        answer = self.opener(url, json.dumps(self.report(), ensure_ascii=False).encode("utf-8"))
        self.state["restored"] = []                  # the edge has them now
        return answer

    # -------------------------------------------------------------- cycle --
    def run_once(self) -> dict:
        self.state["errors"] = []
        watched = self.watch_files()
        self.state["last_changed"] = (watched["new"] + watched["changed"])[:50]
        self.scan_code()
        out = {"suspicious": len(self.state["suspicious"]), "proposals": len(self.state["proposals"]),
               "applied": [], "restored": [], "errors": []}
        try:
            answer = self.sync()
        except (OSError, ValueError, urllib.error.URLError) as exc:
            out["errors"].append(f"нет связи с {self.config.edge}: {exc}")
            self._save_state()
            return out
        self.state["cursor"] = answer.get("cursor", self.state["cursor"])
        changed = self.mark_attacks(answer.get("events") or []) > 0   # tell the owner now, not in 5 minutes
        for pid in answer.get("rollback") or []:
            why = self.rollback(str(pid))
            (out["errors"] if why else out["restored"]).append(why or pid)
            changed = changed or not why
        for pid in answer.get("approved") or []:
            if any(a["id"] == pid for a in self.state["applied"]):
                continue
            why = self.apply(str(pid))
            (out["errors"] if why else out["applied"]).append(why or pid)
            changed = changed or not why
        self.state["errors"] += out["errors"]
        if changed:
            self.watch_files()                       # our own writes are not news
            try:
                self.sync()
            except (OSError, ValueError, urllib.error.URLError):
                pass
        self._save_state()
        return out


# --------------------------------------------------------------------- CLI --
def register(sub) -> None:
    a = sub.add_parser("agent", help="run on the client's own server: watch files, prepare and apply fixes")
    a.add_argument("--config", default=None, help="settings file (default /etc/aegis-agent.json as root)")
    a.set_defaults(func=main)
    cmds = a.add_subparsers(dest="agent_command", required=True)
    i = cmds.add_parser("init", help="connect this server to the edge")
    i.add_argument("--edge", required=True, help="the edge's address, e.g. https://panel.shield.kz")
    i.add_argument("--key", default=os.environ.get("AEGIS_AGENT_KEY", ""),
                   help="from `aegis edge agent-key <site>` (or $AEGIS_AGENT_KEY)")
    i.add_argument("--root", required=True, help="the site's folder, e.g. /var/www/html")
    i.add_argument("--state", default="", help="where copies and state live (default next to the settings)")
    i.add_argument("--no-apply", action="store_true", help="report and propose only, never write the site's files")
    r = cmds.add_parser("run", help="one cycle, or keep running with --loop")
    r.add_argument("--loop", action="store_true")
    cmds.add_parser("status", help="what the agent found and applied")
    b = cmds.add_parser("rollback", help="return a file to its state before a fix")
    b.add_argument("id")


def main(args: argparse.Namespace) -> int:
    path = Path(args.config) if args.config else AgentConfig.default_path()
    if args.agent_command == "init":
        if not args.key:
            print("Нужен ключ: на сервере защиты выполните aegis edge agent-key <сайт>", file=sys.stderr)
            return 2
        root = Path(args.root).resolve()
        if not root.is_dir():
            print(f"Нет папки {root}", file=sys.stderr)
            return 2
        state = args.state or str(path.parent / "aegis-agent-state")
        AgentConfig(args.edge, args.key, str(root), state, apply=not args.no_apply).save(path)
        print(f"Настройки: {path}\nПапка сайта: {root} ({detect_cms(root)})\nДальше: aegis agent run")
        return 0
    try:
        config = AgentConfig.load(path)
    except FileNotFoundError:
        print(f"Нет настроек {path}: сначала aegis agent init", file=sys.stderr)
        return 2
    agent = Agent(config)
    if args.agent_command == "rollback":
        why = agent.rollback(args.id)
        agent._save_state()
        print(why or f"Готово: {args.id} отменено, файл возвращён.")
        return 1 if why else 0
    if args.agent_command == "status":
        rep = agent.report()
        print(f"{rep['cms']} в {rep['root']}")
        for p in rep["proposals"]:
            print(f"  исправление {p['id']}  {p['file']}" + ("  — атакуют" if p.get("attacked") else ""))
        for s in rep["suspicious"]:
            print(f"  подозрительно  {s['file']}: {s['why']}")
        for a in rep["applied"]:
            print(f"  применено {a['id']}  {a['file']}")
        return 0
    while True:
        out = agent.run_once()
        stamp = time.strftime("%H:%M:%S")
        print(f"{stamp} подозрительных файлов: {out['suspicious']}, исправлений готово: {out['proposals']}"
              + (f", применено: {', '.join(out['applied'])}" if out["applied"] else "")
              + (f", отменено: {', '.join(out['restored'])}" if out["restored"] else ""), flush=True)
        for err in out["errors"]:
            print(f"  {err}", file=sys.stderr, flush=True)
        if not args.loop:
            return 1 if out["errors"] else 0
        time.sleep(max(60, config.interval))


__all__ = ["Agent", "AgentConfig", "web_shell_signs", "register", "main"]
