"""The landing page's "try to break in" demo runs the shield's detectors in the browser from a zip."""
from __future__ import annotations

import json
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import build_web_engine  # noqa: E402


def test_committed_bundle_matches_the_detectors():
    # Change detectors.py or crs.py and forget to rebuild: the page would demo an older shield.
    assert build_web_engine.OUT.read_bytes() == build_web_engine.build(), \
        "run: python scripts/build_web_engine.py"


def test_bundle_runs_on_its_own(tmp_path):
    zipfile.ZipFile(build_web_engine.OUT).extractall(tmp_path)
    code = ("import json, sys, aegis_web as w; "
            "print(json.dumps([json.loads(w.judge(v)) for v in sys.argv[1:]]))")
    values = ["' OR 1=1 --", "<img src=x onerror=alert(1)>", "../../../../etc/passwd",
              "купить диван в Шымкенте", "Магазин O'Neill, скидки 20%"]
    # -I: only the bundle on the path, exactly as in the browser; no aegis from the repo
    out = subprocess.run([sys.executable, "-I", "-c", f"import sys; sys.path.insert(0, {str(tmp_path)!r}); {code}",
                          *values], capture_output=True, text=True, cwd=tmp_path, timeout=60)
    assert out.returncode == 0, out.stderr
    verdicts = json.loads(out.stdout)
    assert [v["blocked"] for v in verdicts] == [True, True, True, False, False]
    assert [v["attack"] for v in verdicts[:3]] == ["sqli", "xss", "path_traversal"]
    assert all(set(v) == {"blocked", "attack", "score", "signals", "ms"} for v in verdicts)
