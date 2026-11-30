"""Borrowed threat intelligence: public lists of networks no site wants to hear from.

Big services learn from millions of sites. Until Aegis has that, it uses what others publish for free:

  spamhaus-drop   Spamhaus DROP (IPv4 and IPv6): netblocks hijacked by or allocated to criminals. Free for
                  any use with credit to The Spamhaus Project; it never lists space of legitimate networks,
                  so it is safe to refuse outright. On by default.
  firehol-level1  FireHOL level 1: DROP plus abuse.ch, DShield and others, aggregated daily. Wider and more
                  churning, so off by default. Its private and reserved ranges are dropped on load (they
                  would block Aegis's own proxies and local traffic).

Lists are fetched by the edge server (`aegis edge intel refresh`, then every 12 hours) into
AEGIS_HOME/intel/<name>.txt with their source, time and credit, and looked up by binary search.
"""
from __future__ import annotations

import bisect
import ipaddress
import json
import threading
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Feed:
    name: str
    urls: tuple[str, ...]
    fmt: str            # "spamhaus-json" (JSON lines) or "netset" (one network per line, # comments)
    credit: str
    default: bool


FEEDS = {
    "spamhaus-drop": Feed("spamhaus-drop", ("https://www.spamhaus.org/drop/drop_v4.json",
                                            "https://www.spamhaus.org/drop/drop_v6.json"),
                          "spamhaus-json", "Spamhaus DROP, (c) The Spamhaus Project, https://www.spamhaus.org/drop/",
                          True),
    "firehol-level1": Feed("firehol-level1", ("https://iplists.firehol.org/files/firehol_level1.netset",),
                           "netset", "FireHOL level 1 (https://iplists.firehol.org/), includes GeoLite2 data "
                                     "created by MaxMind, available from https://www.maxmind.com", False),
}
NARROWEST_V4, NARROWEST_V6 = 8, 19  # a feed entry wider than this is a mistake, not a criminal netblock


def parse(fmt: str, text: str) -> list[str]:
    """Networks from a feed's text; private, reserved and absurdly wide ranges are left out."""
    raw: list[str] = []
    if fmt == "spamhaus-json":
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except ValueError:
                continue
            if isinstance(item, dict) and isinstance(item.get("cidr"), str):
                raw.append(item["cidr"])
    else:
        for line in text.splitlines():
            line = line.split("#", 1)[0].strip()
            if line:
                raw.append(line)
    out = []
    for entry in raw:
        try:
            net = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            continue
        if (net.is_private or net.is_reserved or net.is_loopback or net.is_link_local or net.is_multicast
                or net.is_unspecified or net.prefixlen < (NARROWEST_V4 if net.version == 4 else NARROWEST_V6)):
            continue
        out.append(str(net))
    return out


class Blocklist:
    """Sorted, merged ranges for fast lookups; swapped atomically on reload."""

    def __init__(self, networks: list[str] | None = None, sources: dict[str, int] | None = None):
        self._ranges = {4: ([], []), 6: ([], [])}
        self.sources = dict(sources or {})
        self.loaded_at = 0.0
        self.blocked = 0
        if networks:
            self._build(networks)

    def _build(self, networks: list[str]) -> None:
        spans = {4: [], 6: []}
        for n in networks:
            net = ipaddress.ip_network(n, strict=False)
            spans[net.version].append((int(net.network_address), int(net.broadcast_address)))
        built = {}
        for version, items in spans.items():
            items.sort()
            merged: list[list[int]] = []
            for start, end in items:
                if merged and start <= merged[-1][1] + 1:
                    merged[-1][1] = max(merged[-1][1], end)
                else:
                    merged.append([start, end])
            built[version] = ([s for s, _ in merged], [e for _, e in merged])
        self._ranges = built
        self.loaded_at = time.time()

    def __len__(self) -> int:
        return len(self._ranges[4][0]) + len(self._ranges[6][0])

    def listed(self, address: str) -> bool:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return False
        starts, ends = self._ranges[ip.version]
        value = int(ip)
        i = bisect.bisect_right(starts, value) - 1
        return i >= 0 and value <= ends[i]

    @classmethod
    def load(cls, home: str | Path, names: list[str] | tuple[str, ...]) -> "Blocklist":
        networks, sources = [], {}
        for name in names:
            path = Path(home) / "intel" / f"{name}.txt"
            if not path.exists():
                continue
            nets = [line.strip() for line in path.read_text(encoding="utf-8").splitlines()
                    if line.strip() and not line.startswith("#")]
            networks += nets
            sources[name] = len(nets)
        return cls(networks, sources)


def refresh(home: str | Path, names: list[str] | tuple[str, ...], timeout: float = 30.0,
            feeds: dict[str, Feed] | None = None) -> dict[str, int | str]:
    """Download the named feeds into AEGIS_HOME/intel. A failed or suspiciously small download keeps the old
    file. Returns name -> networks saved, or the error text."""
    feeds = feeds or FEEDS
    folder = Path(home) / "intel"
    folder.mkdir(parents=True, exist_ok=True)
    result: dict[str, int | str] = {}
    for name in names:
        feed = feeds.get(name)
        if feed is None:
            result[name] = "unknown feed"
            continue
        try:
            nets: list[str] = []
            for url in feed.urls:
                req = urllib.request.Request(url, headers={"User-Agent": "AegisEdge-intel/1.0"})
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    nets += parse(feed.fmt, resp.read(50_000_000).decode("utf-8", "replace"))
            old = folder / f"{name}.txt"
            before = sum(1 for line in old.read_text(encoding="utf-8").splitlines()
                         if line and not line.startswith("#")) if old.exists() else 0
            if not nets or (before and len(nets) < before // 2):
                raise RuntimeError(f"only {len(nets)} networks (had {before})")
            stamp = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())
            tmp = folder / f".{name}.tmp"
            tmp.write_text(f"# {feed.credit}\n# fetched {stamp} from {' '.join(feed.urls)}\n" + "\n".join(nets) + "\n",
                           encoding="utf-8")
            tmp.replace(old)
            result[name] = len(nets)
        except Exception as exc:  # network down, feed moved: keep protecting with what we have
            result[name] = f"{type(exc).__name__}: {exc}"
    return result


class Refresher:
    """Keeps the lists fresh on the edge server: fetch every `interval`, swap the blocklist in place."""

    def __init__(self, home: str | Path, names, apply, interval: float = 12 * 3600):
        self.home, self.names, self.apply, self.interval = Path(home), list(names), apply, interval
        self._stop = threading.Event()

    def start(self) -> None:
        threading.Thread(target=self._run, daemon=True, name="aegis-intel").start()

    def stop(self) -> None:
        self._stop.set()

    def _due_in(self) -> float:
        """Seconds until the next fetch: lists fetched recently (`aegis edge intel refresh`, a restart) are used
        as they are; otherwise the first fetch waits a little, so a server that starts and stops at once (tests,
        a crash loop) does not hammer the feeds."""
        files = [Path(self.home) / "intel" / f"{name}.txt" for name in self.names]
        # never negative: on Windows a just-written file's mtime can be a hair ahead of time.time()
        ages = [max(0.0, time.time() - f.stat().st_mtime) for f in files if f.exists()]
        if len(ages) == len(files) and ages:
            return max(0.0, self.interval - max(ages))
        return 60.0

    def _run(self) -> None:
        wait = self._due_in()
        while not self._stop.wait(wait):
            refresh(self.home, self.names)
            self.apply(Blocklist.load(self.home, self.names))
            wait = self.interval
