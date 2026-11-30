"""Package the shield's attack detectors for the "try to break in" demo on the client landing page.

The page loads Pyodide (CPython compiled to WebAssembly) and this bundle, writes its files into
Pyodide's file system and judges what a visitor types
with the same detector code the gateway runs. Nothing leaves the browser. The native libinjection
accelerator cannot load there, so a stub reports it unavailable: the demo matches the shield's
signatures-only mode, which CI also tests.

    python scripts/build_web_engine.py            # writes docs/shield/engine/shield.json
    python scripts/build_web_engine.py --check    # exit 1 if the committed bundle is stale

The bundle is JSON, {"files": {path: text}}, rather than a zip: every static host serves (and
compresses) JSON, while some refuse archives. Keys are sorted and line endings are LF, so the
bytes are reproducible and --check can compare them.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "shield" / "engine" / "shield.json"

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


def entries() -> list[tuple[str, str]]:
    shield = ROOT / "aegis" / "shield"
    files = [("aegis/__init__.py", STUB_PACKAGE),
             ("aegis/shield/__init__.py", STUB_PACKAGE),
             ("aegis/shield/libinjection.py", STUB_LIBINJECTION),
             ("aegis_web.py", ENTRY)]
    # LF everywhere: a Windows checkout (core.autocrlf) must build the same bytes as Linux
    lf = lambda path: path.read_bytes().decode("utf-8").replace("\r\n", "\n")  # noqa: E731
    for name in ("detectors.py", "crs.py"):
        files.append((f"aegis/shield/{name}", lf(shield / name)))
    for path in sorted((shield / "data" / "crs").iterdir()):
        files.append((f"aegis/shield/data/crs/{path.name}", lf(path)))
    return sorted(files)


def build() -> bytes:
    bundle = {"files": dict(entries())}
    return (json.dumps(bundle, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def unpack(data: bytes, target: Path) -> None:
    """Write a bundle's files under target, as the page does inside Pyodide."""
    for name, text in json.loads(data)["files"].items():
        path = target / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="fail if the committed bundle differs from a fresh build")
    args = ap.parse_args()
    data = build()
    if args.check:
        if not OUT.exists() or OUT.read_bytes() != data:
            print(f"{OUT.relative_to(ROOT)} is stale: run python scripts/build_web_engine.py", file=sys.stderr)
            return 1
        return 0
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_bytes(data)
    print(f"wrote {OUT.relative_to(ROOT)} ({len(data):,} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
