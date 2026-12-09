"""Command line interface.

    aegis scan [PATH]      find vulnerabilities (text / json / sarif / markdown / html)
    aegis fix  [PATH]      apply verified patches (rules, then Claude with --ai)
    aegis baseline [PATH]  record current findings so CI only fails on new ones
    aegis demo             run the self-healing demo and write an HTML report
    aegis lab              run VulnShop on localhost and watch it heal itself live
    aegis range            real vulnerable apps (VulnShop, DSVW, vulpy) behind one Aegis Gateway
    aegis gateway -c FILE  protect any HTTP apps from one server (config in TOML)
    aegis rules            list detection rules
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import __version__
from .config import TEST_FILES, filter_baseline, load_config, write_baseline
from .models import SEVERITY_ORDER
from .scanner.engine import iter_python_files, scan_path, sort_by_severity
from .scanner.rules import RULES

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


_SPENDING = None


def _ai_client(required: bool, budget: float | None = None):
    """One Claude client per run, with one spending guard; prints what was spent on exit."""
    import atexit

    from .ai.client import ClaudeClient, Spending

    global _SPENDING
    if _SPENDING is None:
        _SPENDING = Spending(budget=budget)
        atexit.register(lambda: _SPENDING.calls and print("  " + _SPENDING.summary(), file=sys.stderr))
    client = ClaudeClient(spending=_SPENDING)
    if not client.available:
        if required:
            print("aegis: --ai needs the ANTHROPIC_API_KEY environment variable.", file=sys.stderr)
            sys.exit(EXIT_ERROR)
        return None
    return client


def _write(text: str, output: str | None) -> None:
    if output:
        Path(output).write_text(text, encoding="utf-8")
        print(f"aegis: wrote {output}", file=sys.stderr)
    else:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")


def cmd_scan(args) -> int:
    root = args.path
    cfg = load_config(root)
    errors: list[str] = []
    findings = scan_path(root, exclude=cfg.exclude + (args.exclude or []),
                         disabled=cfg.disable | {r.upper() for r in (args.disable or [])}, errors=errors)
    baseline = args.baseline or cfg.baseline
    suppressed = 0
    if baseline and Path(baseline).exists():
        findings, suppressed = filter_baseline(findings, baseline, root if Path(root).is_dir() else ".")
    findings = sort_by_severity(findings)
    if args.ai_triage:
        from .ai import triage

        client = _ai_client(required=True, budget=args.ai_budget)
        triage(findings, client.cheaper(), args.lang or cfg.language)

    base = root if Path(root).is_dir() else str(Path(root).parent)
    fmt = args.format
    if fmt == "text":
        from .output import render_text
        text = render_text(findings, base)
        if suppressed:
            text += f"\n({suppressed} known finding(s) hidden by baseline)"
    elif fmt == "json":
        from .output import render_json
        text = render_json(findings, base, {"suppressed_by_baseline": suppressed, "errors": errors})
    elif fmt == "sarif":
        from .output import render_sarif
        text = render_sarif(findings, base)
    elif fmt == "markdown":
        from .output import render_markdown
        text = render_markdown(findings, base)
    else:
        from .report_html import render_scan_report
        text = render_scan_report(findings, base, lang=args.lang or cfg.language)
    _write(text, args.output)
    for err in errors:
        print(f"aegis: skipped {err}", file=sys.stderr)

    fail_on = args.fail_on or cfg.fail_on
    if fail_on == "never":
        return EXIT_OK
    limit = SEVERITY_ORDER.get(fail_on, 1)
    return EXIT_FINDINGS if any(SEVERITY_ORDER.get(f.severity, 9) <= limit for f in findings) else EXIT_OK


def cmd_fix(args) -> int:
    from .patcher.engine import fix_file

    cfg = load_config(args.path)
    ai_fixer = None
    if args.ai:
        from .ai import AIFixer
        ai_fixer = AIFixer(_ai_client(required=True, budget=args.ai_budget), max_attempts=args.ai_attempts)
    only = {r.strip().upper() for r in args.only.split(",")} if args.only else None
    select = (lambda f: f.rule_id in only) if only else (lambda f: f.rule_id not in cfg.disable)

    exclude = cfg.exclude + ([] if (cfg.fix_tests or args.include_tests) else TEST_FILES)
    all_patches, all_escalations, diffs = [], [], []
    from .scanner.project import analyze_project
    analyze_project(args.path, list(iter_python_files(args.path, cfg.exclude)))  # cross-module taint
    for file in iter_python_files(args.path, exclude):
        try:
            report = fix_file(str(file), select=select, ai_fixer=ai_fixer, test_cmd=args.test,
                              cwd=args.path if Path(args.path).is_dir() else None, write=not args.dry_run)
        except (SyntaxError, UnicodeDecodeError):
            continue
        all_patches += report.patches
        all_escalations += report.escalated
        if report.changed:
            diffs.append(report.diff)
    from .scanner.php import fix_php, iter_php_files, php_binary
    php_files = iter_php_files(args.path, exclude)
    if php_files and php_binary() is None:
        print(f"aegis: {len(php_files)} PHP file(s) skipped: install php (or set AEGIS_PHP) to fix them")
    elif php_files:
        for file in php_files:
            try:
                report = fix_php(str(file), select=select, test_cmd=args.test,
                                 cwd=args.path if Path(args.path).is_dir() else None, write=not args.dry_run)
            except (ValueError, UnicodeDecodeError, OSError):
                continue
            all_patches += report.patches
            all_escalations += report.escalated
            if report.changed:
                diffs.append(report.diff)
    from .scanner.js import fix_js, iter_js_files, node_binary
    js_files = iter_js_files(args.path, exclude)
    if js_files and node_binary() is None:
        print(f"aegis: {len(js_files)} JavaScript file(s) skipped: install Node.js (or set AEGIS_NODE) to fix them")
    elif js_files:
        for file in js_files:
            try:
                report = fix_js(str(file), select=select, test_cmd=args.test,
                                cwd=args.path if Path(args.path).is_dir() else None, write=not args.dry_run)
            except (ValueError, UnicodeDecodeError, OSError, RecursionError):
                continue
            all_patches += report.patches
            all_escalations += report.escalated
            if report.changed:
                diffs.append(report.diff)
    for p in all_patches:
        engine = "Claude" if p.engine == "ai" else "rules"
        print(f"  ✔ {p.finding.rule_id} {p.finding.title:<32} {Path(p.finding.file).name}:{p.finding.function or 'module'}"
              f"  [{engine}]  {p.description}")
    for e in all_escalations:
        print(f"  ! {e.finding.rule_id} {e.finding.title:<32} {Path(e.finding.file).name}:{e.finding.line}  {e.reason}")
    verb = "proposed" if args.dry_run else "applied"
    print(f"\naegis: {len(all_patches)} verified patch(es) {verb}, {len(all_escalations)} need a human.")
    if args.diff:
        Path(args.diff).write_text("".join(diffs), encoding="utf-8")
        print(f"aegis: wrote {args.diff}")
    elif args.dry_run and diffs:
        print("\n" + "".join(diffs))
    if args.report:
        from .report_html import render_scan_report
        from .scanner.engine import scan_path as rescan
        remaining = sort_by_severity(rescan(args.path, exclude=cfg.exclude))
        Path(args.report).write_text(render_scan_report(remaining, args.path, all_patches, all_escalations,
                                                        lang=args.lang or cfg.language), encoding="utf-8")
        print(f"aegis: wrote {args.report}")
    return EXIT_OK


def cmd_baseline(args) -> int:
    cfg = load_config(args.path)
    findings = scan_path(args.path, exclude=cfg.exclude, disabled=cfg.disable)
    n = write_baseline(findings, args.output, args.path if Path(args.path).is_dir() else ".")
    print(f"aegis: baseline with {n} known finding(s) written to {args.output}")
    return EXIT_OK


def cmd_demo(args) -> int:
    try:
        import flask  # noqa: F401
    except ImportError:
        print("aegis: the demo needs Flask: pip install \"aegis-selfheal[demo]\"", file=sys.stderr)
        return EXIT_ERROR
    from .demo import run_demo
    from .report_html import render_demo_report

    ai_fixer = None
    if args.ai:
        from .ai import AIFixer
        ai_fixer = AIFixer(_ai_client(required=True, budget=args.ai_budget))
    result = run_demo(args.workdir, ai_fixer=ai_fixer)
    Path(args.report).write_text(render_demo_report(result, args.lang), encoding="utf-8")
    s = result.summary()
    print(f"\n  {s['attacks_blocked']}/{s['attacks_total']} attacks blocked · {s['incidents_healed']} healed · "
          f"mean time-to-heal {s['mean_heal_ms']} ms · {s['exploitable_after']} exploitable after · "
          f"{s['false_positives']} false positives")
    print(f"  report: {os.path.abspath(args.report)}")
    return EXIT_OK if s["exploitable_after"] == 0 and s["false_positives"] == 0 else EXIT_FINDINGS


def cmd_lab(args) -> int:
    try:
        import flask  # noqa: F401
    except ImportError:
        print("aegis: the lab needs Flask: pip install \"aegis-selfheal[demo]\"", file=sys.stderr)
        return EXIT_ERROR
    from .lab import run_lab

    ai_fixer = None
    if args.ai:
        from .ai import AIFixer
        ai_fixer = AIFixer(_ai_client(required=True, budget=args.ai_budget))
    run_lab(args.workdir, args.port, args.shield, args.heal, args.fresh, ai_fixer)
    return EXIT_OK


def _optional_ai(args):
    if not getattr(args, "ai", False):
        return None
    from .ai import AIFixer
    return AIFixer(_ai_client(required=True, budget=getattr(args, "ai_budget", None)))


def cmd_range(args) -> int:
    try:
        import flask  # noqa: F401
    except ImportError:
        print("aegis: the range needs Flask: pip install \"aegis-selfheal[demo]\"", file=sys.stderr)
        return EXIT_ERROR
    from .range import run
    run(args.dir, args.port, args.shield, args.heal, not args.no_fetch, _optional_ai(args), learn=args.learn)
    return EXIT_OK


def cmd_gateway(args) -> int:
    import time
    from .gateway import Gateway, load_specs, serve
    import secrets
    specs = load_specs(args.config)
    token = args.dashboard_token or os.environ.get("AEGIS_DASHBOARD_TOKEN")
    if not token and args.host not in ("127.0.0.1", "localhost", "::1"):
        token = secrets.token_urlsafe(18)  # reachable from the network: never serve the dashboard without a token
    gateway = Gateway(specs, log_dir=args.log_dir, ai_fixer=_optional_ai(args), dashboard_token=token)
    serve(gateway, args.port, args.host)
    if token:
        print(f"Dashboard: http://{args.host}:{args.port}/?token={token}", flush=True)
    print(f"Aegis Gateway on http://{args.host}:{args.port}/ protecting: " + ", ".join(
        f"{s.name} ({', '.join(s.hosts) or ':' + str(s.listen)})" for s in specs), flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        return EXIT_OK


def cmd_rules(args) -> int:
    from .patcher.fixes import FIXERS
    for r in RULES:
        fix = "auto-fix" if r.id in FIXERS else "AI / manual"
        print(f"{r.id}  {r.cwe:<9} {r.severity:<8} {r.title:<34} {fix}")
    return EXIT_OK


def cmd_build_engine(args) -> int:
    from .shield import libinjection
    if args.check:
        if libinjection.available():
            print(f"libinjection: on ({libinjection.ENGINE.path})")
            return EXIT_OK
        print("libinjection: off, signatures only (run: aegis build-engine)")
        return EXIT_FINDINGS
    try:
        path = libinjection.build(Path(args.output) if args.output else None, args.cc)
    except RuntimeError as exc:
        print(f"aegis build-engine: {exc}", file=sys.stderr)
        return EXIT_ERROR
    if not libinjection.available():
        print(f"aegis build-engine: built {path} but could not load it", file=sys.stderr)
        return EXIT_ERROR
    sqli, fingerprint = libinjection.is_sqli("1' or '1'='1")
    print(f"libinjection built: {path} (self-test: {'ok' if sqli else 'FAILED'}, fingerprint {fingerprint})")
    return EXIT_OK if sqli else EXIT_ERROR


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="aegis", description="Self-healing application security.")
    p.add_argument("--version", action="version", version=f"aegis {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="find vulnerabilities")
    s.add_argument("path", nargs="?", default=".", help="file or folder (default: current folder)")
    s.add_argument("-f", "--format", choices=["text", "json", "sarif", "markdown", "html"], default="text",
                   help="output format; sarif plugs into GitHub code scanning")
    s.add_argument("-o", "--output", help="write to this file instead of the terminal")
    s.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "never"],
                   help="exit with code 1 at or above this severity (for CI)")
    s.add_argument("--baseline", help="hide findings recorded by `aegis baseline`")
    s.add_argument("--exclude", action="append", help="glob, can repeat")
    s.add_argument("--disable", action="append", help="rule id, can repeat")
    s.add_argument("--ai-triage", action="store_true", help="ask Claude to confirm findings and explain them")
    s.add_argument("--ai-budget", type=float, metavar="USD", help="stop calling Claude after this much per run (default 0.25, or AEGIS_AI_BUDGET)")
    s.add_argument("--lang", choices=["en", "ru", "kk"], help="language of AI explanations")
    s.set_defaults(func=cmd_scan)

    f = sub.add_parser("fix", help="apply verified patches")
    f.add_argument("path", nargs="?", default=".", help="file or folder (default: current folder)")
    f.add_argument("--dry-run", action="store_true", help="show patches, change nothing")
    f.add_argument("--ai", action="store_true", help="use Claude for issues rules cannot fix")
    f.add_argument("--ai-budget", type=float, metavar="USD", help="stop calling Claude after this much per run (default 0.25, or AEGIS_AI_BUDGET)")
    f.add_argument("--ai-attempts", type=int, default=3, help="tries per issue when Claude fixes it (default 3)")
    f.add_argument("--test", help='command that must pass after each patch, e.g. "pytest -q"')
    f.add_argument("--only", help="comma separated rule ids")
    f.add_argument("--include-tests", action="store_true", help="also patch test files (skipped by default)")
    f.add_argument("--diff", help="write all patches to this .diff file")
    f.add_argument("--report", help="write an HTML report")
    f.add_argument("--lang", choices=["en", "ru"], help="language of the HTML report")
    f.set_defaults(func=cmd_fix)

    b = sub.add_parser("baseline", help="record existing findings")
    b.add_argument("path", nargs="?", default=".", help="file or folder (default: current folder)")
    b.add_argument("-o", "--output", default=".aegis-baseline.json", help="where to save it")
    b.set_defaults(func=cmd_baseline)

    d = sub.add_parser("demo", help="run the self-healing demo")
    d.add_argument("--ai", action="store_true", help="let Claude fix what rules cannot (needs ANTHROPIC_API_KEY)")
    d.add_argument("--ai-budget", type=float, metavar="USD", help="stop calling Claude after this much per run (default 0.25, or AEGIS_AI_BUDGET)")
    d.add_argument("--report", default="aegis-demo-report.html", help="HTML report path")
    d.add_argument("--workdir", help="where to copy VulnShop (default: a temp folder)")
    d.add_argument("--lang", choices=["en", "ru"], default="en", help="language of the HTML report")
    d.set_defaults(func=cmd_demo)

    lab = sub.add_parser("lab", help="run VulnShop locally and watch it heal itself")
    lab.add_argument("--port", type=int, default=5000, help="local port (default 5000)")
    lab.add_argument("--shield", choices=["monitor", "block"], default="monitor",
                     help="monitor lets the first attack through so you can see the heal")
    lab.add_argument("--heal", choices=["auto", "propose", "off"], default="auto",
                     help="auto applies verified patches; propose writes .diff files")
    lab.add_argument("--workdir", default="aegis-lab", help="folder with the lab copy of VulnShop")
    lab.add_argument("--fresh", action="store_true", help="start again from the vulnerable version")
    lab.add_argument("--ai", action="store_true", help="let Claude fix what rules cannot (needs ANTHROPIC_API_KEY)")
    lab.add_argument("--ai-budget", type=float, metavar="USD", help="stop calling Claude after this much per run (default 0.25, or AEGIS_AI_BUDGET)")
    lab.set_defaults(func=cmd_lab)

    rg = sub.add_parser("range", help="real vulnerable apps behind one Aegis Gateway (local lab)")
    rg.add_argument("--dir", default="aegis-range", help="where the apps live (default ./aegis-range)")
    rg.add_argument("--port", type=int, default=8080, help="gateway port (default 8080)")
    rg.add_argument("--shield", choices=["monitor", "block"], default="monitor",
                    help="monitor lets the first attack through so you can see the heal")
    rg.add_argument("--heal", choices=["auto", "propose", "off"], default="auto",
                    help="auto patches and restarts the app; propose writes .diff files")
    rg.add_argument("--no-fetch", action="store_true", help="do not clone DSVW and vulpy from GitHub")
    rg.add_argument("--learn", type=int, default=0, metavar="N",
                    help="learn N normal requests per app, then also flag anything unusual for that app")
    rg.add_argument("--ai", action="store_true", help="let Claude fix what rules cannot (needs ANTHROPIC_API_KEY)")
    rg.add_argument("--ai-budget", type=float, metavar="USD", help="stop calling Claude after this much per run (default 0.25, or AEGIS_AI_BUDGET)")
    rg.set_defaults(func=cmd_range)

    gw = sub.add_parser("gateway", help="protect any HTTP apps from one server")
    gw.add_argument("-c", "--config", required=True, help="TOML file with [[app]] entries (see docs/GATEWAY.md)")
    gw.add_argument("--port", type=int, default=8080, help="main port (default 8080)")
    gw.add_argument("--host", default="127.0.0.1", help="address to listen on (default 127.0.0.1)")
    gw.add_argument("--log-dir", help="write incidents as JSON Lines here")
    gw.add_argument("--dashboard-token", help="require this token for the dashboard (default: local machine only; "
                                              "a random token is generated when listening on the network)")
    gw.add_argument("--ai", action="store_true", help="let Claude fix what rules cannot (needs ANTHROPIC_API_KEY)")
    gw.add_argument("--ai-budget", type=float, metavar="USD", help="stop calling Claude after this much per run (default 0.25, or AEGIS_AI_BUDGET)")
    gw.set_defaults(func=cmd_gateway)

    from .edge.cli import register as register_edge
    register_edge(sub)
    from .agent import register as register_agent
    register_agent(sub)
    ck = sub.add_parser("check", help="passive security check of a site (Russian report, for sales)")
    ck.add_argument("target", help="domain or URL, e.g. shop.kz")
    ck.add_argument("--json", action="store_true")
    ck.add_argument("--pdf", default=None, help="also write a one-page PDF to send to the site owner")
    ck.add_argument("--contact", default="", help="your contact for the PDF footer")
    ck.add_argument("--timeout", type=float, default=12.0)
    ck.set_defaults(func=lambda a: __import__("aegis.edge.check", fromlist=["main_check"]).main_check(a))

    be = sub.add_parser("build-engine", help="compile libinjection, the second SQLi/XSS detector (needs a C compiler)")
    be.add_argument("--output", help="where to put the library (default: next to the sources, or ~/.cache/aegis)")
    be.add_argument("--cc", help="C compiler to use (default: $CC, cc, gcc or clang)")
    be.add_argument("--check", action="store_true", help="only report whether the engine is loaded")
    be.set_defaults(func=cmd_build_engine)

    r = sub.add_parser("rules", help="list rules")
    r.set_defaults(func=cmd_rules)
    return p


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:  # never crash on a console that cannot print ✔ (e.g. cp1251 when redirected on Windows)
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
