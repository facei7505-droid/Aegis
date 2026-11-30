"""Detection quality as a CI gate (Team Atlanta ran their internal benchmark daily to catch sudden changes).

The corpora live in benchmarks/data, so every push on every OS is held to the same floor: the frozen
attack and benign sets, and a sample of the studied half of the fresh PayloadsAllTheThings lists. Raise a
floor when detection improves; a drop below it fails the build instead of slipping out in a release."""
from __future__ import annotations

from collections import Counter
from pathlib import Path

import pytest

from aegis.shield import libinjection
from aegis.shield.detectors import analyze

DATA = Path(__file__).resolve().parent.parent / "benchmarks" / "data"


def caught(value: str) -> bool:
    return analyze([("query", "q", value)]) is not None


def rows(name: str) -> list[list[str]]:
    return [line.replace("\\n", "\n").split("\t", 2) for line in (DATA / name).read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith("#")]


def test_frozen_attack_sets_are_all_caught():
    attacks = [r[-1] for r in rows("attacks.tsv") + rows("heldout_attacks.tsv")]
    missed = [a for a in attacks if not caught(a)]
    if not libinjection.available():   # signatures only: the v1.0 miss libinjection closed in v1.4
        missed = [m for m in missed if m != "'||(SELECT version())||'"]
    assert not missed, missed


@pytest.mark.parametrize("name", ["benign.txt", "heldout_benign.txt"])
def test_benign_sets_raise_no_alarm(name):
    values = [v.replace("\\n", "\n") for v in (DATA / name).read_text(encoding="utf-8").splitlines() if v.strip()]
    flagged = [v for v in values if caught(v)]
    assert not flagged, flagged


FLOORS = {"path_traversal": 0.97, "sqli": 0.90, "xss": 0.95, "command_injection": 0.60}
SIGNATURES_ONLY = {**FLOORS, "sqli": 0.85}   # without the native libinjection (first CI pass, the browser demo)


def test_fresh_sample_floors():
    total, hits = Counter(), Counter()
    for kind, _, payload in rows("fresh_studied_sample.tsv"):
        total[kind] += 1
        hits[kind] += caught(payload)
    rates = {k: hits[k] / total[k] for k in total}
    floors = FLOORS if libinjection.available() else SIGNATURES_ONLY
    assert set(rates) == set(floors)
    low = {k: round(r, 3) for k, r in rates.items() if r < floors[k]}
    assert not low, f"detection fell below the floor: {low} (floors {floors})"
