"""A small shared cache for static files (CSS, JS, images, fonts) in front of the sites' own servers.

Most requests a shop's server answers are the same few hundred files. Kept here for a few minutes,
they no longer reach the origin at all: pages load faster and a flood of asset requests costs the
site nothing. Pages, anything personal and anything the origin did not mark as shareable are never
kept, so a cache hit can only ever be a file every visitor gets the same.

Rules (RFC 9111, conservatively):
- only GET/HEAD for a static path (shield.policy.is_static), without Authorization or Range;
- only a complete 200 answer of known size (at most ENTRY_MAX), without Set-Cookie, not HTML or another
  type the response guard reads, without Vary other than Accept-Encoding, and without
  private / no-store / no-cache;
- for as long as the origin allows (s-maxage, max-age, or 10% of the file's age when only Last-Modified
  is given), but never longer than the site's cap (default 5 minutes), so an edited file is live soon;
- a visitor's reload (Cache-Control: no-cache) goes to the origin and refreshes the copy;
- If-None-Match / If-Modified-Since are answered 304 from the copy.
"""
from __future__ import annotations

import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from email.utils import parsedate_to_datetime

DEFAULT_BYTES = 64 * 1024 * 1024
ENTRY_MAX = 1024 * 1024
DEFAULT_SECONDS = 300
ENCODINGS = ("br", "deflate", "gzip", "identity", "zstd")
NEVER = ("text/html", "application/xhtml")


@dataclass
class Entry:
    status: str
    headers: list[tuple[str, str]]
    body: bytes
    stored: float
    expires: float
    etag: str = ""
    last_modified: str = ""


def _directives(value: str | None) -> dict[str, str]:
    out = {}
    for part in (value or "").split(","):
        name, _, arg = part.strip().partition("=")
        if name:
            out[name.lower()] = arg.strip().strip('"')
    return out


def _seconds(value: str | None) -> int | None:
    try:
        n = int(value or "")
    except ValueError:
        return None
    return n if n >= 0 else None


def freshness(headers: dict[str, str], now: float, cap: int) -> int:
    """How many seconds an answer may be served from the cache (0: not at all)."""
    cc = _directives(headers.get("cache-control"))
    if {"private", "no-store", "no-cache"} & cc.keys():
        return 0
    for name in ("s-maxage", "max-age"):
        if name in cc:
            return min(_seconds(cc[name]) or 0, cap)
    if headers.get("expires") is not None or "public" in cc:
        try:
            left = parsedate_to_datetime(headers["expires"]).timestamp() - now
        except (KeyError, TypeError, ValueError, IndexError, OverflowError):
            left = 0
        if left > 0:
            return min(int(left), cap)
        if "expires" in headers:  # an Expires in the past (or unreadable) means "already stale"
            return 0
    if headers.get("last-modified"):  # heuristic freshness: a tenth of the file's age
        try:
            age = now - parsedate_to_datetime(headers["last-modified"]).timestamp()
        except (TypeError, ValueError, IndexError, OverflowError):
            return 0
        return min(int(age / 10), cap) if age > 0 else 0
    return 0


def storable(status: int, headers: dict[str, str], size: int | None) -> bool:
    if status != 200 or size is None or size > ENTRY_MAX:
        return False
    if "set-cookie" in headers or "authorization" in headers:
        return False
    ctype = headers.get("content-type", "").lower()
    if ctype.startswith(NEVER):
        return False
    vary = {v.strip().lower() for v in headers.get("vary", "").split(",") if v.strip()}
    return vary <= {"accept-encoding"}


def encoding_key(accept_encoding: str | None) -> str:
    """Visitors asking for the same encodings share a copy (a gzip answer never reaches a client that
    cannot read it)."""
    tokens = {t.split(";")[0].strip().lower() for t in (accept_encoding or "").split(",")}
    return ",".join(sorted(tokens & set(ENCODINGS))) or "identity"


class StaticCache:
    """Thread-safe LRU of complete answers, bounded in bytes; shared by every site of a gateway."""

    def __init__(self, max_bytes: int = DEFAULT_BYTES):
        self.max_bytes = max_bytes
        self._items: OrderedDict[tuple, Entry] = OrderedDict()
        self._lock = threading.Lock()
        self.size = 0
        self.hits = self.misses = self.stores = 0

    def get(self, key: tuple, now: float | None = None) -> Entry | None:
        now = time.time() if now is None else now
        with self._lock:
            entry = self._items.get(key)
            if entry is None:
                self.misses += 1
                return None
            if entry.expires <= now:
                self._drop(key)
                self.misses += 1
                return None
            self._items.move_to_end(key)
            self.hits += 1
            return entry

    def put(self, key: tuple, entry: Entry) -> None:
        cost = len(entry.body) + sum(len(k) + len(v) for k, v in entry.headers)
        if cost > self.max_bytes:
            return
        with self._lock:
            if key in self._items:
                self._drop(key)
            self._items[key] = entry
            self.size += cost
            self.stores += 1
            while self.size > self.max_bytes and self._items:
                self._drop(next(iter(self._items)))

    def purge(self, site: str | None = None) -> int:
        """Forget every copy (of one site): after a deploy, or when an owner asks."""
        with self._lock:
            keys = [k for k in self._items if site is None or k[0] == site]
            for k in keys:
                self._drop(k)
            return len(keys)

    def _drop(self, key: tuple) -> None:
        entry = self._items.pop(key)
        self.size -= len(entry.body) + sum(len(k) + len(v) for k, v in entry.headers)

    def stats(self) -> dict:
        with self._lock:
            return {"entries": len(self._items), "bytes": self.size, "hits": self.hits, "misses": self.misses,
                    "stores": self.stores}


def not_modified(entry: Entry, environ) -> bool:
    """True when the visitor's own copy is the cached one (answer 304 without asking the origin)."""
    inm = environ.get("HTTP_IF_NONE_MATCH")
    if inm is not None:
        if not entry.etag:
            return False
        tags = {t.strip().removeprefix("W/") for t in inm.split(",")}
        return "*" in tags or entry.etag.removeprefix("W/") in tags
    ims = environ.get("HTTP_IF_MODIFIED_SINCE")
    if ims and entry.last_modified:
        try:
            return parsedate_to_datetime(entry.last_modified) <= parsedate_to_datetime(ims)
        except (TypeError, ValueError, IndexError, OverflowError):
            return False
    return False
