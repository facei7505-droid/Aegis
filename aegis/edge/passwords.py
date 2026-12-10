"""Leaked passwords at the door: an alarm when someone signs in to a protected site with a password that is
already in public breach lists.

Owners of small sites reuse passwords, and attackers try the most leaked ones first. The edge sees the
sign-in form on its way to the site, so when a sign-in succeeds it can ask whether that password is known
to Have I Been Pwned, without ever giving it away:

* the password never leaves this server and is never written anywhere: only its SHA-1 is computed, in
  memory, and only the first 5 of its 40 hex characters go to `api.pwnedpasswords.com/range/` (k-anonymity:
  the answer is ~800 suffixes the server compares locally), with padding so the answer size says nothing;
* only successful sign-ins are checked (a WordPress `wordpress_logged_in_` cookie, or a redirect that sets a
  cookie and does not lead back to a login page), so attackers' guesses cost nothing;
* the owner and the site's chat hear once a week per account: "admin signs in with a password seen 52 341
  times in leaks". The monitoring room lists it until the password changes.

Forms: WordPress (`log`/`pwd`), 1C-Bitrix (`USER_LOGIN`/`USER_PASSWORD`), OpenCart (`username`/`password`),
and any form on a sign-in-like path with a `password` field. Off: `breach_check = false` in settings.
"""
from __future__ import annotations

import hashlib
import io
import json
import re
import threading
import time
import urllib.request
from html import escape as e
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import parse_qs

if TYPE_CHECKING:
    from .server import Edge

FIELDS = [("pwd", "log"), ("USER_PASSWORD", "USER_LOGIN"), ("password", "username"), ("password", "email"),
          ("password", "login"), ("pass", "user")]
LOGIN_PATH = re.compile(r"login|signin|sign-in|auth|admin|account|wp-login", re.I)
API = "https://api.pwnedpasswords.com/range/"


def fetch_range(prefix: str, timeout: float = 6.0) -> str:
    req = urllib.request.Request(API + prefix, headers={"Add-Padding": "true", "User-Agent": "Aegis-Shield"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # aegis: ignore[AEG011] fixed public API
        return resp.read().decode("ascii", "replace")


class PasswordWatch:
    def __init__(self, edge: "Edge", fetch=fetch_range):
        self.edge = edge
        self.fetch = fetch
        self.path = Path(edge.home) / "breached.json"
        self._lock = threading.Lock()
        self._cache: dict[str, tuple[int, float]] = {}       # sha1 -> (times seen, when asked)
        try:
            self.found = json.loads(self.path.read_text(encoding="utf-8"))
        except (FileNotFoundError, ValueError):
            self.found = {}

    # -------------------------------------------------------- the request --
    def capture(self, spec, environ) -> None:
        """Before the site: remember who signs in and the password's SHA-1 (in this request only)."""
        if not getattr(self.edge.settings, "breach_check", True) or environ.get("REQUEST_METHOD", "").upper() != "POST":
            return
        if "x-www-form-urlencoded" not in environ.get("CONTENT_TYPE", ""):
            return
        try:
            size = int(environ.get("CONTENT_LENGTH") or 0)
        except ValueError:
            return
        if not 0 < size <= 16 * 1024:
            return
        body = environ["wsgi.input"].read(size)
        environ["wsgi.input"] = io.BytesIO(body)
        form = parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True)
        path = environ.get("PATH_INFO", "")
        for pw_field, user_field in FIELDS:
            if pw_field in form and (pw_field in ("pwd", "USER_PASSWORD") or LOGIN_PATH.search(path)):
                password = form[pw_field][0]
                if 4 <= len(password) <= 256:
                    user = (form.get(user_field) or [""])[0][:64]
                    environ["aegis.login"] = (user, hashlib.sha1(password.encode("utf-8"), usedforsecurity=False).hexdigest().upper())
                return

    # ------------------------------------------------------- the response --
    def after(self, spec, environ, status: str, headers: list) -> list:
        login = environ.pop("aegis.login", None)
        if login is None or not self._succeeded(status, headers):
            return headers
        threading.Thread(target=self._check, args=(spec.name, *login), daemon=True).start()
        return headers

    @staticmethod
    def _succeeded(status: str, headers: list) -> bool:
        cookies = [v for k, v in headers if k.lower() == "set-cookie"]
        if any(c.startswith("wordpress_logged_in_") for c in cookies):
            return True
        location = next((v for k, v in headers if k.lower() == "location"), "")
        return status[:3] in ("301", "302", "303") and bool(cookies) and not re.search(r"login|auth|error|fail", location, re.I)

    def _check(self, domain: str, user: str, sha1: str) -> None:
        count = self.times_seen(sha1)
        if count <= 0:
            with self._lock:
                if self.found.get(domain, {}).pop(user, None) is not None:
                    self._save()                       # the password was changed: the warning goes away
            return
        now = time.time()
        with self._lock:
            entry = self.found.setdefault(domain, {}).get(user)
            fresh = entry is None or now - entry.get("told", 0) > 7 * 86400
            self.found[domain][user] = {"count": count, "first": (entry or {}).get("first", now), "last": now,
                                        "told": now if fresh else entry.get("told", now)}
            self._save()
        if fresh:
            who = f"«{e(user)}»" if user else "Кто-то"
            times = f"{count:,}".replace(",", " ")
            self._tell(domain, f"🔑 <b>{e(domain)}</b>: {who} входит в админку с паролем из утечек\n"
                               f"Этот пароль встречался в слитых базах {times} раз. Его пробуют первым делом, поэтому "
                               "смените его на новый, нигде больше не используемый. Сам пароль Aegis не хранит и "
                               "никуда не отправляет: сверяется только начало его отпечатка.")

    def times_seen(self, sha1: str) -> int:
        now = time.time()
        with self._lock:
            cached = self._cache.get(sha1)
            if cached and now - cached[1] < 86400:
                return cached[0]
        try:
            text = self.fetch(sha1[:5])
        except (OSError, ValueError):
            return -1
        count = 0
        for line in text.splitlines():
            suffix, _, n = line.strip().partition(":")
            if suffix.upper() == sha1[5:]:
                count = int(n or 0)
                break
        with self._lock:
            self._cache[sha1] = (count, now)
            if len(self._cache) > 5000:
                self._cache.clear()
        return count

    def _save(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.found, ensure_ascii=False), encoding="utf-8")
        tmp.replace(self.path)

    def _tell(self, domain: str, text: str) -> None:
        bot, site = self.edge.bot, self.edge.site(domain)
        if bot is None:
            return
        for chat in sorted(set(self.edge.settings.owner_chats) | set(site.chats if site else [])):
            bot.send(chat, text)

    def of(self, domain: str) -> dict:
        with self._lock:
            return dict(self.found.get(domain, {}))
