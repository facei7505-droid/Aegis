"""Package the shield's attack detectors for the "try to break in" demo on the client landing page.

The page loads Pyodide (CPython compiled to WebAssembly) and this zip, and judges what a visitor types
with the same detector code the gateway runs. Nothing leaves the browser. The native libinjection
accelerator cannot load there, so a stub reports it unavailable: the demo matches the shield's
signatures-only mode, which CI also tests.

    python scripts/build_web_engine.py            # writes docs/shield/engine/shield.zip
    python scripts/build_web_engine.py --check    # exit 1 if the committed zip is stale

The zip is byte-for-byte reproducible (fixed timestamps, sorted entries), so --check can compare it.
"""
from __future__ import annotations

import argparse
import io
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "shield" / "engine" / "shield.zip"
STAMP = (2026, 1, 1, 0, 0, 0)

STUB_PACKAGE = '"""Aegis: only the shield detectors, packaged for the browser demo."""\n'
STUB_LIBINJECTION = '''"""Browser build: the native libinjection cannot load in WebAssembly, so the detectors run without it."""


def available() -> bool:
    return False


def is_sqli(value: str) -> tuple[bool, str]:
    return False, ""


def is_xss(value: str) -> bool:
    return False
'''
ENTRY = '''"""What the landing page calls: one value in, the shield's verdict out (JSON)."""
import json
import time

from aegis.shield.detectors import analyze, score_all


def judge(value: str) -> str:
    start = time.perf_counter()
    found = analyze([("query", "q", value)])
    attack, score, signals, _ = score_all(value)
    took = (time.perf_counter() - start) * 1000
    if found is not None:
        attack, score, signals = found.attack_type, found.score, found.signals
    return json.dumps({"blocked": found is not None, "attack": attack or "", "score": round(score, 2),
                       "signals": list(signals)[:4], "ms": round(took, 2)})
'''


def entries() -> list[tuple[str, bytes]]:
    shield = ROOT / "aegis" / "shield"
    files = [("aegis/__init__.py", STUB_PACKAGE.encode()),
             ("aegis/shield/__init__.py", STUB_PACKAGE.encode()),
             ("aegis/shield/libinjection.py", STUB_LIBINJECTION.encode()),
             ("aegis_web.py", ENTRY.encode())]
    # LF everywhere: a Windows checkout (core.autocrlf) must build the same bytes as Linux
    lf = lambda path: path.read_bytes().replace(b"\r\n", b"\n")  # noqa: E731
    for name in ("detectors.py", "crs.py"):
        files.append((f"aegis/shield/{name}", lf(shield / name)))
    for path in sorted((shield / "data" / "crs").iterdir()):
        files.append((f"aegis/shield/data/crs/{path.name}", lf(path)))
    return sorted(files)


def build() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for name, data in entries():
            info = zipfile.ZipInfo(name, STAMP)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            z.writestr(info, data)
    return buf.getvalue()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="fail if the committed zip differs from a fresh build")
    args = ap.parse_args()
    data = build()
    if args.check:
        if not OUT.exists() or OUT.read_bytes() != data:
            print(f"{OUT.relative_to(ROOT)} is stale: run python scripts/build_web_engine.py", file=sys.stderr)
            return 1
        return 0
    OUT.write_bytes(data)
    print(f"wrote {OUT.relative_to(ROOT)} ({len(data):,} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
