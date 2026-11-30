"""Aegis next to the reference open-source WAF, on the same requests.

The reference is OWASP CRS (the rule set ModSecurity, Coraza, Cloudflare's "OWASP Core" ruleset and most
open-source WAFs ship) running in Coraza, at paranoia levels 1 and 2 and the default anomaly threshold.
Both see exactly the same requests: CSIC 2010 (72,000 normal, 25,065 anomalous) and the SecLists payload
lists of realdata.py, each payload sent as GET /search?q=<payload>.

    python benchmarks/compare_crs.py --csic .../csic_2010 --seclists .../SecLists \\
        --patt .../PayloadsAllTheThings --crseval /path/to/crseval --json out.json --markdown out.md

--patt adds a third, fresh set: the PayloadsAllTheThings intruder lists of FRESH, minus every payload that
any SecLists Fuzzing file already holds. Every list is split in two by a hash of the payload: misses in the
"studied" half were read for v1.6, the "blind" half never was. The halves come from the same generators, so
the blind half measures generalisation within those generators, not to attack families nobody has seen.

`crseval` is benchmarks/crseval/ built with Go (see its README): Coraza + coraza-coreruleset, one JSON
verdict per JSON request on stdin.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import realdata as R  # noqa: E402

from aegis.shield import detectors  # noqa: E402

BROWSER = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
                         "Chrome/131.0 Safari/537.36",
           "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
           "Accept-Language": "ru-RU,ru;q=0.9,en;q=0.8", "Host": "shop.kz"}


def requests_csic(root: Path):
    label = R.categorise(root)
    for name, kind in (("normalTrafficTraining.txt", "normal"), ("normalTrafficTest.txt", "normal"),
                       ("anomalousTrafficTest.txt", "anomalous")):
        for method, path, query, headers, body in R.parse_csic(root / name):
            group = "csic normal" if kind == "normal" else f"csic: {label(path, query, body)}"
            # CSIC's generator sends Accept-Charset, which no browser has sent for a decade; CRS PL2 refuses the
            # header itself (rule 920451) and would flag every CSIC request for that alone.
            headers = {k: v for k, v in headers.items() if k.lower() != "accept-charset"}
            yield group, method, path, query, headers, body


def requests_lists(root: Path, sets=None):
    for lists, tag in sets or ((R.SECLISTS, "tuning"), (R.HELDOUT, "held out")):
        for attack, files in lists.items():
            for rel in files:
                path = root / rel
                if not path.exists():
                    continue
                for payload in path.read_text(encoding="utf-8", errors="replace").splitlines():
                    if payload.strip():
                        yield (f"{rel.split('/')[-1]} ({tag})", "GET", "/search", urlencode({"q": payload}),
                               dict(BROWSER), b"")


# PayloadsAllTheThings, commit 08ea40e (2026-10-30). Lists of bare event-handler names, JSONP endpoint URLs and
# Flash parameters are left out: they are not requests an attacker sends on their own.
FRESH = {
    "sqli": ["SQL Injection/Intruder/FUZZDB_MSSQL-WHERE_Time.txt", "SQL Injection/Intruder/FUZZDB_MySQL-WHERE_Time.txt",
             "SQL Injection/Intruder/Generic_ErrorBased.txt", "SQL Injection/Intruder/Generic_TimeBased.txt",
             "SQL Injection/Intruder/Generic_UnionSelect.txt"],
    "xss": ["XSS Injection/Intruders/IntrudersXSS.txt", "XSS Injection/Intruders/XSSDetection.txt",
            "XSS Injection/Intruders/xss_alert_identifiable.txt", "XSS Injection/Intruders/xss_payloads_quick.txt"],
    "path_traversal": ["Directory Traversal/Intruder/deep_traversal.txt", "Directory Traversal/Intruder/directory_traversal.txt",
                       "Directory Traversal/Intruder/traversals-8-deep-exotic-encoding.txt",
                       "Directory Traversal/Intruder/dotdotpwn.txt"],
    "command_injection": ["Command Injection/Intruder/command-execution-unix.txt",
                          "Command Injection/Intruder/command_exec.txt"],
}


def fresh_payloads(patt: Path, seclists: Path) -> dict[str, list[str]]:
    """Each FRESH list's payloads that no SecLists Fuzzing file holds, in file order; {FILE} -> etc/passwd."""
    known = set()
    for path in (seclists / "Fuzzing").rglob("*.txt"):
        known.update(line.strip() for line in path.read_text(encoding="utf-8", errors="replace").splitlines())
    out = {}
    for files in FRESH.values():
        for rel in files:
            path = patt / rel
            if not path.exists():
                continue
            lines = (line.strip() for line in path.read_text(encoding="utf-8", errors="replace").splitlines())
            keep = [line for line in dict.fromkeys(lines) if line and not line.startswith("#") and line not in known]
            out[rel.split("/")[-1]] = [line.replace("{FILE}", "etc/passwd") for line in keep]
    return out


def fresh_half(payload: str) -> str:
    return "studied" if hashlib.sha256(payload.encode()).digest()[0] % 2 == 0 else "blind"


def requests_fresh(patt: Path, seclists: Path):
    for name, payloads in fresh_payloads(patt, seclists).items():
        for half in ("studied", "blind"):
            for payload in payloads:
                if fresh_half(payload) == half:
                    yield f"{name} (fresh, {half})", "GET", "/search", urlencode({"q": payload}), dict(BROWSER), b""


def aegis_verdicts(reqs) -> tuple[list[bool], float]:
    c, out, spent = R.core(), [], 0.0
    for i, (_, method, path, query, headers, body) in enumerate(reqs):
        t0 = time.perf_counter()
        verdict, _ = R.judge(c, method, path, query, {k.lower(): v for k, v in headers.items()}, body,
                             headers.get("Content-Type", ""), i)
        spent += time.perf_counter() - t0
        out.append(verdict.blocked)
    return out, spent


def crs_verdicts(binary: Path, level: int, reqs) -> tuple[list[bool], float]:
    lines = []
    for _, method, path, query, headers, body in reqs:
        lines.append(json.dumps({"method": method, "uri": path + ("?" + query if query else ""),
                                 "headers": headers, "body": base64.b64encode(body).decode() if body else ""}))
    t0 = time.perf_counter()
    done = subprocess.run([str(binary), str(level)], input="\n".join(lines) + "\n", capture_output=True, text=True,
                          check=True)
    spent = time.perf_counter() - t0
    verdicts = [json.loads(line)["blocked"] for line in done.stdout.splitlines()]
    assert len(verdicts) == len(reqs), (len(verdicts), len(reqs), done.stderr[-2000:])
    return verdicts, spent


def tally(reqs, verdicts):
    hits, totals = Counter(), Counter()
    for (group, *_), blocked in zip(reqs, verdicts):
        totals[group] += 1
        hits[group] += blocked
    return hits, totals


def _rate(groups: dict, name: str, pick) -> tuple[int, int]:
    rows = [v for g, v in groups.items() if pick(g)]
    return sum(v[name] for v in rows), sum(v["requests"] for v in rows)


def markdown(out: dict) -> str:
    groups, timing, overlap = out["groups"], out["us_per_request"], out["overlap"]
    names = [n for n in next(iter(groups.values())) if n != "requests"]
    normal = groups.get("csic normal")
    attacks = lambda g: g != "csic normal"  # noqa: E731
    sets = [("Attacks, every set", attacks),
            ("Attacks without the commix list", lambda g: attacks(g) and "commix" not in g),
            ("Held-out lists only (never tuned on)", lambda g: "(held out)" in g),
            ("Held-out XSS lists", lambda g: "(held out)" in g and "XSS" in g),
            ("Fresh lists, studied half", lambda g: "(fresh, studied)" in g),
            ("Fresh lists, blind half (never read)", lambda g: "(fresh, blind)" in g)]
    L = ["## 7. Aegis next to OWASP CRS on the same requests", "",
         "OWASP CRS 4.25 (the rules of ModSecurity, Coraza and most open-source WAFs) running in Coraza 3.8, at",
         "paranoia levels 1 (the recommended start) and 2, default anomaly threshold, no exclusions. Every request",
         "below went to both engines. Reproduce with `benchmarks/compare_crs.py` and `benchmarks/crseval/`.", "",
         "| | Count | " + " | ".join(names) + " |", "| --- | --- | " + " | ".join("---" for _ in names) + " |"]
    if normal:
        L.append(f"| **Normal CSIC requests flagged** (false alarms) | {normal['requests']:,} | " +
                 " | ".join(f"**{normal[n]:,}**" for n in names) + " |")
    for title, pick in sets:
        total = _rate(groups, names[0], pick)[1]
        if total:
            L.append(f"| {title} | {total:,} | " +
                     " | ".join(f"{a / b:.1%}" for a, b in (_rate(groups, n, pick) for n in names)) + " |")
    cells = []
    for n in names:
        cell = f"{timing[n] / 1000:.2f} ms"
        if n == "Aegis" and "Aegis without verdict cache" in timing:
            cell += f" ({timing['Aegis without verdict cache'] / 1000:.2f} ms without its verdict cache)"
        cells.append(cell)
    L += ["| Time per request, one core | | " + " | ".join(cells) + " |", "",
          "Every list and CSIC category:", "",
          "| Requests | Count | " + " | ".join(names) + " |", "| --- | --- | " + " | ".join("---" for _ in names) + " |"]
    for g, v in groups.items():
        row = [f"{v[n]:,} flagged" if g == "csic normal" else f"{v[n] / v['requests']:.1%}" for n in names]
        L.append(f"| {g} | {v['requests']:,} | " + " | ".join(row) + " |")
    L += ["", f"Requests with attack syntax caught by only one of them: Aegis alone {overlap['aegis_only']:,}, "
          f"CRS PL1 alone {overlap['crs_only']:,} (both {overlap['both']:,}, neither {overlap['neither']:,}).", "",
          "How to read it:", "",
          "- **Tuning rows favour Aegis**: its authors studied those misses, the CRS authors never tuned on these lists.",
          "  The held-out rows are the fair comparison.",
          "- **CRS at level 2 catches the most, and flags 4% of normal traffic.** Level 1 is the level CRS itself",
          "  recommends to start with; real deployments then add rule exclusions per CMS, which cost detection.",
          "- **What CRS flags and Aegis lets through on purpose**: HTML that cannot run (`<a href>`, `<img src=http://…>`,",
          "  `<marquee>`), which is ordinary content on many sites, and CSIC values that are unusual but hold no attack",
          "  syntax (a learned profile, `learn=N`, is Aegis' answer to those: section 2b).",
          "- **Same input for both.** CSIC's generator sends `Accept-Charset` on every request; CRS level 2 refuses that",
          "  header outright (rule 920451), so it is removed for both engines (with it, level 2 flags all 72,000).",
          "- **Speed** is Python (Aegis) against Go (Coraza), one process on one core, the whole request inspected.", ""]
    return "\n".join(L)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--csic", type=Path)
    ap.add_argument("--seclists", type=Path, required=True)
    ap.add_argument("--patt", type=Path, help="PayloadsAllTheThings checkout: adds the fresh lists")
    ap.add_argument("--no-lists", action="store_true", help="skip the SecLists tuning and held-out lists")
    ap.add_argument("--crseval", type=Path, required=True)
    ap.add_argument("--levels", default="1,2")
    ap.add_argument("--json", type=Path)
    ap.add_argument("--markdown", type=Path)
    ap.add_argument("--from-json", type=Path, help="only write the markdown from an earlier --json result")
    args = ap.parse_args()
    if args.from_json:
        args.markdown.write_text(markdown(json.loads(args.from_json.read_text())), encoding="utf-8")
        return

    reqs = ((list(requests_csic(args.csic)) if args.csic else []) +
            ([] if args.no_lists else list(requests_lists(args.seclists))) +
            (list(requests_fresh(args.patt, args.seclists)) if args.patt else []))
    groups = list(dict.fromkeys(r[0] for r in reqs))
    results, timing, raw = {}, {}, {}
    verdicts, spent = aegis_verdicts(reqs)
    raw["Aegis"] = verdicts
    results["Aegis"] = tally(reqs, verdicts)
    timing["Aegis"] = spent / len(reqs) * 1e6
    print(f"Aegis: {spent:.0f}s", file=sys.stderr)
    # Real traffic repeats itself, CSIC even more: also time every value scored from scratch.
    cached, detectors.CACHED_LENGTH = detectors.CACHED_LENGTH, -1
    try:
        _, spent = aegis_verdicts(reqs)
    finally:
        detectors.CACHED_LENGTH = cached
    timing["Aegis without verdict cache"] = spent / len(reqs) * 1e6
    for level in (int(x) for x in args.levels.split(",")):
        name = f"CRS PL{level}"
        verdicts, spent = crs_verdicts(args.crseval, level, reqs)
        raw[name] = verdicts
        results[name] = tally(reqs, verdicts)
        timing[name] = spent / len(reqs) * 1e6
        print(f"{name}: {spent:.0f}s", file=sys.stderr)

    attack = [i for i, r in enumerate(reqs) if r[0] != "csic normal" and not r[0].startswith("csic: renamed")
              and not r[0].startswith("csic: unusual")]
    a, c = raw["Aegis"], raw.get("CRS PL1", raw["Aegis"])
    overlap = {"aegis_only": sum(a[i] and not c[i] for i in attack), "crs_only": sum(c[i] and not a[i] for i in attack),
               "both": sum(a[i] and c[i] for i in attack), "neither": sum(not a[i] and not c[i] for i in attack)}
    _, totals = results["Aegis"]
    out = {"groups": {g: {"requests": totals[g], **{n: results[n][0][g] for n in results}} for g in groups},
           "us_per_request": timing, "overlap": overlap}
    print(json.dumps(out, indent=1, ensure_ascii=False))
    if args.json:
        args.json.write_text(json.dumps(out, indent=1, ensure_ascii=False))
    if args.markdown:
        args.markdown.write_text(markdown(out), encoding="utf-8")


if __name__ == "__main__":
    main()
