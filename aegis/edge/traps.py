"""Traps: decoy files for scanners and passwords that point at whoever stole them.

A scanner walks a site asking for `/.env`, `/.git/config`, `/wp-config.php.bak`, `/backup.sql`. Real sites
never serve these, so the edge answers them itself: with a convincing fake that looks like a leak. Each site's
fakes carry its own canary values: a database password, a mail password, a git token, an admin password in
the "dump". Then:

* **Opening a decoy** is certain: no person browses there. The address is banned at once for six hours, on
  every site of this server when the site is in block mode (shared immunity), and the owner hears about it.
* **Using a canary** anywhere later (a login form, an Authorization header, a query, a cookie), from any
  address, on any site of this server, ties the new address to the one that took the decoy, and is banned
  too. A scanner and the person who later comes back by hand with a VPN are shown as one attacker.
* `robots.txt` of each site gets one more `Disallow:` line for a private decoy folder (`/backup-1f3a9c/`), the
  first place curious bots and people look. Search engines obey `Disallow`, so they never go there.

Decoys answer only GET and HEAD, are the same for every visitor of a site (nothing to fingerprint), and are
written once per site from a key kept in AEGIS_HOME/traps.key. A site can turn them off (`traps = false`).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import io
import re
import secrets
import threading
import time
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import unquote_plus

if TYPE_CHECKING:
    from .server import Edge

COMMON = {"/.env": "env", "/.env.bak": "env", "/.env.old": "env", "/.env.save": "env", "/.env.production": "env",
          "/wp-config.php.bak": "wp", "/wp-config.php.old": "wp", "/wp-config.php~": "wp", "/wp-config.bak": "wp",
          "/.git/config": "git", "/backup.sql": "sql", "/dump.sql": "sql", "/db.sql": "sql", "/database.sql": "sql",
          "/config.php.bak": "wp", "/.aws/credentials": "aws"}
MAX_BODY = 64 * 1024


class Traps:
    def __init__(self, edge: "Edge"):
        self.edge = edge
        key_path = Path(edge.home) / "traps.key"
        if not key_path.exists():
            key_path.write_text(secrets.token_hex(32), encoding="utf-8")
            try:
                key_path.chmod(0o600)
            except OSError:
                pass
        self.key = bytes.fromhex(key_path.read_text(encoding="utf-8").strip())
        self._lock = threading.Lock()
        self._seen: dict[tuple, float] = {}
        self._taken: dict[str, dict] = {}         # canary value -> who took it: {"site", "client", "time", "file"}
        self._canaries: dict[str, str] = {}       # canary value -> site
        self._rx: re.Pattern | None = None

    # ------------------------------------------------------------- values --
    def _mac(self, domain: str, what: str) -> bytes:
        return hmac.new(self.key, f"{domain}\n{what}".encode(), hashlib.sha256).digest()

    def token(self, domain: str) -> str:
        return self._mac(domain, "folder").hex()[:6]

    def canary(self, domain: str, what: str) -> str:
        raw = base64.urlsafe_b64encode(self._mac(domain, what)).decode().rstrip("=").replace("-", "x").replace("_", "Q")
        return raw[:4].upper() + raw[4:14] + str(int.from_bytes(self._mac(domain, what)[:2], "big") % 90 + 10)

    def canaries(self, domain: str) -> dict[str, str]:
        return {what: self.canary(domain, what) for what in ("db", "mail", "git", "admin", "aws")}

    def decoys(self, domain: str) -> dict[str, str]:
        folder = f"/backup-{self.token(domain)}"
        return {**COMMON, f"{folder}/": "index", f"{folder}/db.sql": "sql", f"{folder}/.env": "env"}

    def _pattern(self) -> re.Pattern | None:
        sites = [s.domain for s in self.edge.sites.values() if s.traps]
        if self._rx is None or set(self._canaries.values()) != set(sites):
            self._canaries = {v: d for d in sites for v in self.canaries(d).values()}
            self._rx = re.compile("|".join(map(re.escape, self._canaries))) if self._canaries else None
        return self._rx

    # ------------------------------------------------------------ content --
    def content(self, domain: str, kind: str) -> tuple[str, bytes]:
        c = self.canaries(domain)
        name = re.sub(r"[^a-z0-9]", "_", domain.split(".")[0])[:12] or "site"
        user = f"{name}_{self.token(domain)[:3]}"
        if kind == "env":
            text = (f"APP_NAME={name}\nAPP_ENV=production\nAPP_DEBUG=false\nAPP_URL=https://{domain}\n\n"
                    f"DB_CONNECTION=mysql\nDB_HOST=127.0.0.1\nDB_PORT=3306\nDB_DATABASE={name}_prod\n"
                    f"DB_USERNAME={user}\nDB_PASSWORD={c['db']}\n\nMAIL_MAILER=smtp\nMAIL_HOST=smtp.{domain}\n"
                    f"MAIL_PORT=587\nMAIL_USERNAME=noreply@{domain}\nMAIL_PASSWORD={c['mail']}\n\n"
                    f"ADMIN_EMAIL=admin@{domain}\nADMIN_PASSWORD={c['admin']}\n")
            return "text/plain; charset=utf-8", text.encode()
        if kind == "wp":
            salts = "".join(f"define('{k}', '{self._mac(domain, k).hex()[:48]}');\n"
                            for k in ("AUTH_KEY", "SECURE_AUTH_KEY", "LOGGED_IN_KEY", "NONCE_KEY"))
            text = (f"<?php\ndefine('DB_NAME', '{name}_wp');\ndefine('DB_USER', '{user}');\n"
                    f"define('DB_PASSWORD', '{c['db']}');\ndefine('DB_HOST', 'localhost');\n"
                    f"define('DB_CHARSET', 'utf8mb4');\n{salts}$table_prefix = 'wp_';\n"
                    "define('WP_DEBUG', false);\nif ( ! defined('ABSPATH') ) {\n\tdefine('ABSPATH', __DIR__ . '/');\n}\n"
                    "require_once ABSPATH . 'wp-settings.php';\n")
            return "text/plain; charset=utf-8", text.encode()
        if kind == "git":
            text = ("[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n"
                    f"[remote \"origin\"]\n\turl = https://deploy:{c['git']}@git.{domain}/{name}/site.git\n"
                    "\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n"
                    "\tmerge = refs/heads/main\n")
            return "text/plain; charset=utf-8", text.encode()
        if kind == "aws":
            text = (f"[default]\naws_access_key_id = AKIA{c['aws'][:16].upper()}\n"
                    f"aws_secret_access_key = {c['aws']}{c['git']}{c['mail'][:8]}\nregion = eu-central-1\n")
            return "text/plain; charset=utf-8", text.encode()
        if kind == "sql":
            text = (f"-- MySQL dump 10.13  Distrib 8.0.36, for Linux (x86_64)\n--\n-- Host: localhost    "
                    f"Database: {name}_prod\n-- ------------------------------------------------------\n\n"
                    "DROP TABLE IF EXISTS `users`;\nCREATE TABLE `users` (\n  `id` int NOT NULL AUTO_INCREMENT,\n"
                    "  `login` varchar(64) NOT NULL,\n  `email` varchar(128) NOT NULL,\n  `password` varchar(255) NOT NULL,\n"
                    "  PRIMARY KEY (`id`)\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;\n\n"
                    f"INSERT INTO `users` VALUES (1,'admin','admin@{domain}','{c['admin']}'),"
                    f"(2,'manager','manager@{domain}','{c['mail']}');\n")
            return "application/sql; charset=utf-8", text.encode()
        folder = f"/backup-{self.token(domain)}/"
        rows = "".join(f'<a href="{folder}{f}">{f}</a>{" " * (24 - len(f))}{time.strftime("%d-%b-%Y")} 03:12  {s}\n'
                       for f, s in (("db.sql", "41M"), (".env", "1.2K")))
        page = (f"<html><head><title>Index of {folder}</title></head><body><h1>Index of {folder}</h1><hr><pre>"
                f'<a href="../">../</a>\n{rows}</pre><hr></body></html>')
        return "text/html; charset=utf-8", page.encode()

    # ----------------------------------------------------------- requests --
    def __call__(self, spec, shield, client: str, environ, start_response):
        site = self.edge.site(spec.name)
        if site is None or not site.traps:
            return None
        path, method = environ.get("PATH_INFO", "/"), environ.get("REQUEST_METHOD", "GET").upper()
        if path == "/robots.txt" and method in ("GET", "HEAD"):
            return self._robots(site.domain, shield, environ, start_response)
        kind = self.decoys(site.domain).get(path) if method in ("GET", "HEAD") else None
        if kind is not None:
            return self._decoy(site.domain, kind, shield, client, method, path, start_response)
        return self._canary_check(site.domain, shield, client, method, path, environ, start_response)

    def _decoy(self, domain, kind, shield, client, method, path, start_response):
        now = time.time()
        with self._lock:
            fresh = now - self._seen.get((client, path), 0) > 3600
            self._seen[(client, path)] = now
            if len(self._seen) > 20_000:
                self._seen = {k: v for k, v in self._seen.items() if now - v < 3600}
            for what, value in self.canaries(domain).items():
                self._taken.setdefault(value, {"site": domain, "client": client, "time": now, "file": path})
        if fresh:
            shield.core.trap(client, method, path, "trap", f"открыт файл-приманка {path}")
        ctype, body = self.content(domain, kind)
        start_response("200 OK", [("Content-Type", ctype), ("Content-Length", str(len(body))),
                                  ("Cache-Control", "no-store"), ("X-Robots-Tag", "noindex")])
        return [body if method == "GET" else b""]

    def _canary_check(self, domain, shield, client, method, path, environ, start_response):
        rx = self._pattern()
        if rx is None:
            return None
        hay = [environ.get("QUERY_STRING", ""), environ.get("HTTP_AUTHORIZATION", ""), environ.get("HTTP_COOKIE", "")]
        if method in ("POST", "PUT", "PATCH"):
            try:
                size = int(environ.get("CONTENT_LENGTH") or 0)
            except ValueError:
                size = 0
            if 0 < size <= MAX_BODY:
                body = environ["wsgi.input"].read(size)
                environ["wsgi.input"] = io.BytesIO(body)       # the shield and the site still get it
                hay.append(body.decode("utf-8", "replace"))
        auth = environ.get("HTTP_AUTHORIZATION", "")
        if auth[:6].lower() == "basic ":
            try:
                hay.append(base64.b64decode(auth[6:].strip()).decode("utf-8", "replace"))
            except ValueError:
                pass
        text = unquote_plus("\n".join(hay))
        m = rx.search(text)
        if m is None:
            return None
        value = m.group(0)
        origin = self._taken.get(value) or {}
        whose = self._canaries.get(value, domain)
        if origin:
            ago = int((time.time() - origin["time"]) // 60)
            evidence = (f"пароль из ловушки {whose} ({origin.get('file')}), который {ago} мин назад забрал адрес "
                        f"{origin.get('client')}")
        else:
            evidence = f"пароль из ловушки {whose}"
        shield.core.trap(client, method, path, "canary", evidence)
        body = b"Forbidden"
        start_response("403 Forbidden", [("Content-Type", "text/plain; charset=utf-8"),
                                          ("Content-Length", str(len(body))), ("Cache-Control", "no-store")])
        return [body]

    def _robots(self, domain, shield, environ, start_response):
        env = dict(environ)
        env.pop("HTTP_ACCEPT_ENCODING", None)        # plain text, so a line can be added
        env.pop("HTTP_RANGE", None)
        seen = {}
        try:
            data = b"".join(shield(env, lambda status, headers, exc=None: seen.update(status=status, headers=headers)))
        except Exception:
            return None
        status = seen.get("status", "502")
        headers = [(k, v) for k, v in seen.get("headers", []) if k.lower() not in ("content-length", "content-encoding",
                                                                                     "etag", "last-modified")]
        ctype = next((v for k, v in headers if k.lower() == "content-type"), "")
        line = f"\nUser-agent: *\nDisallow: /backup-{self.token(domain)}/\n".encode()
        if status.startswith("200") and "text/plain" in ctype and len(data) < 512 * 1024:
            data = data.rstrip(b"\n") + b"\n" + line
        elif status.startswith("404"):
            status, data = "200 OK", line.lstrip()
            headers = [("Content-Type", "text/plain; charset=utf-8"), ("Cache-Control", "public, max-age=3600")]
        else:
            start_response(status, headers + [("Content-Length", str(len(data)))])
            return [data]
        start_response(status, headers + [("Content-Length", str(len(data)))])
        return [data if environ.get("REQUEST_METHOD", "GET").upper() == "GET" else b""]
