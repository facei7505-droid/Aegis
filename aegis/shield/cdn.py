"""CDNs in front of Aegis: whose addresses to look past when finding the visitor.

Cloudflare in front of Aegis gives what one server cannot: network-level DDoS absorption and a CDN. Then
every connection reaches Aegis from a Cloudflare edge, and the visitor is one entry further left in
X-Forwarded-For. Aegis steps left past an address only while that address belongs to the CDN, so a
visitor who connects directly cannot pose as someone else by writing a list of addresses.

The ranges below are Cloudflare's published lists (https://www.cloudflare.com/ips-v4 and /ips-v6) as of
November 2026. `aegis edge cloudflare-ips` refreshes them into AEGIS_HOME/cloudflare-ips.txt, which takes
precedence when present.
"""
from __future__ import annotations

import os
import urllib.request
from pathlib import Path

CLOUDFLARE = (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
    "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
    "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29",
    "2c0f:f248::/32",
)
SOURCES = ("https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6")


def cloudflare_ranges(home: str | Path | None = None) -> tuple[str, ...]:
    """The saved refresh if there is one, else the list shipped with Aegis."""
    home = home or os.environ.get("AEGIS_HOME")
    if home:
        saved = Path(home) / "cloudflare-ips.txt"
        if saved.exists():
            ranges = tuple(line.strip() for line in saved.read_text(encoding="utf-8").splitlines()
                           if line.strip() and not line.startswith("#"))
            if ranges:
                return ranges
    return CLOUDFLARE


def refresh_cloudflare(home: str | Path, timeout: float = 20.0) -> tuple[str, ...]:
    """Download Cloudflare's current lists and save them; raises on any failure (keeps the old file)."""
    import ipaddress

    ranges: list[str] = []
    for url in SOURCES:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            for line in resp.read().decode().split():
                ranges.append(str(ipaddress.ip_network(line.strip(), strict=False)))
    if len(ranges) < 10:  # a truncated or odd answer must not shrink the list
        raise RuntimeError(f"Cloudflare returned only {len(ranges)} ranges")
    target = Path(home) / "cloudflare-ips.txt"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("# " + " ".join(SOURCES) + "\n" + "\n".join(ranges) + "\n", encoding="utf-8")
    return tuple(ranges)
