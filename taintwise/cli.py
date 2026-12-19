"""Command line interface: `taintwise scan|rules|baseline`."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import List, Optional

from . import AUDIT_DIR, __version__
from .engine import SEVERITIES, ScanStats, load_rules, scan, severity_rank
from .output import not_scanned, summary, to_json, to_markdown, to_sarif, to_text

BASELINE_FILE = ".taintwise-baseline.json"


def _write(path: str, content: str) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content + "\n", encoding="utf-8")


def cmd_scan(args: argparse.Namespace) -> int:
    rules = load_rules(args.rules or [])
    stats = ScanStats()
    hotspots = scan(args.path, rules, baseline=args.baseline, min_severity=args.min_severity,
                    use_git=not args.no_git, stats=stats, inline_suppress=not args.no_inline_suppress)
    root = str(Path(args.path).resolve())

    if args.out_dir:
        if os.path.basename(os.path.normpath(args.out_dir)) == AUDIT_DIR:
            from .installer import exclude_from_git
            exclude_from_git(Path(args.out_dir).resolve().parent)
        _write(os.path.join(args.out_dir, "hotspots.json"), to_json(hotspots, root, stats))
        _write(os.path.join(args.out_dir, "hotspots.md"), to_markdown(hotspots, stats))
        _write(os.path.join(args.out_dir, "hotspots.sarif"), to_sarif(hotspots, rules, stats))

    renderers = {
        "text": lambda: to_text(hotspots, color=sys.stdout.isatty() and not os.environ.get("NO_COLOR"), stats=stats),
        "json": lambda: to_json(hotspots, root, stats),
        "sarif": lambda: to_sarif(hotspots, rules, stats),
        "md": lambda: to_markdown(hotspots, stats),
    }
    rendered = renderers[args.format]()
    if args.output:
        _write(args.output, rendered)
    elif not (args.out_dir and args.quiet):
        print(rendered)

    if args.out_dir and args.quiet:
        s = summary(hotspots)
        print("taintwise: %d hotspot(s) -> %s  (%s)" % (
            len(hotspots), args.out_dir, ", ".join("%s %d" % (k, v) for k, v in s.items() if v) or "clean"))
        for note in not_scanned(stats):
            print("  note: " + note)

    if args.fail_on and any(severity_rank(h.severity) >= severity_rank(args.fail_on) for h in hotspots):
        return 1
    return 0


def cmd_rules(args: argparse.Namespace) -> int:
    rules = load_rules(args.rules or [])
    if args.json:
        print(json.dumps([{
            "id": r.id, "title": r.title, "category": r.category, "severity": r.severity,
            "cwe": r.cwe, "languages": r.languages,
        } for r in rules], indent=2))
        return 0
    width = max(len(r.id) for r in rules)
    for r in sorted(rules, key=lambda r: (r.category, r.id)):
        print("%-*s  %-8s  %-8s  %-16s  %s" % (width, r.id, r.severity, r.cwe, r.category, r.title))
    print("\n%d rules" % len(rules))
    return 0


def cmd_baseline(args: argparse.Namespace) -> int:
    rules = load_rules(args.rules or [])
    hotspots = scan(args.path, rules)
    _write(args.output, json.dumps({
        "tool": "taintwise",
        "version": __version__,
        "note": "Accepted hotspots. Remove a fingerprint to have it reported again.",
        "fingerprints": sorted({h.fingerprint for h in hotspots}),
    }, indent=2))
    print("taintwise: baselined %d hotspot(s) -> %s" % (len(hotspots), args.output))
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    from .report import build_report
    n, errors = build_report(args.audit_dir, args.project or "")
    for e in errors:
        print("taintwise: skipped " + e, file=sys.stderr)
    print("taintwise: %d finding(s) -> %s/REPORT.md, findings.json, findings.sarif" % (n, args.audit_dir))
    return 2 if errors and args.strict else 0


# (label, key in report.status()) in pipeline order
STATUS_STAGES = [("pre-scan", "prescan"), ("map", "map"), ("plan", "plan"), ("scouts", "candidates_files"),
                 ("triage", "triage"), ("hunters/skeptics", "findings_files"), ("summary", "summary"),
                 ("report", "report")]


def cmd_status(args: argparse.Namespace) -> int:
    from .report import status
    st = status(args.audit_dir)
    if args.json:
        print(json.dumps(st, indent=2))
        return 0
    for name, key in STATUS_STAGES:
        val = st[key]
        if not val:
            mark = "-"
        elif isinstance(val, bool):
            mark = "done"
        else:
            mark = "%d file(s)" % val
        print("%-18s %s" % (name, mark))
    return 0


def _print_check(prefix: str, problems: List[str], reasons_label: str, ok: str) -> int:
    from .triage import DROP_REASONS
    for p in problems:
        print("%s: %s" % (prefix, p))
    if problems:
        print("\n%s: %s" % (reasons_label, "; ".join("%s = %s" % kv for kv in sorted(DROP_REASONS.items()))))
        return 1
    print("%s: complete — %s" % (prefix, ok))
    return 0


def cmd_triage_check(args: argparse.Namespace) -> int:
    from .triage import check
    return _print_check("triage", check(args.audit_dir), "Allowed drop reasons for logic checks",
                        "every candidate has a checkable decision")


def cmd_hunt_check(args: argparse.Namespace) -> int:
    from .triage import hunt_check
    return _print_check("hunt", hunt_check(args.audit_dir), "Allowed clear reasons",
                        "every selected and deferred candidate has an outcome")


def cmd_init(args: argparse.Namespace) -> int:
    from .installer import init
    return init(args.path, "claude" if args.claude else "agents" if args.agents else None)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="taintwise", description="Trace the taint. Prove the bug.")
    p.add_argument("--version", action="version", version="taintwise " + __version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="pattern pre-scan a file or directory")
    s.add_argument("path", nargs="?", default=".")
    s.add_argument("-f", "--format", choices=["text", "json", "sarif", "md"], default="text")
    s.add_argument("-o", "--output", help="write the chosen format to this file")
    s.add_argument("--out-dir", help="also write hotspots.{json,md,sarif} here (e.g. .taintwise)")
    s.add_argument("-q", "--quiet", action="store_true", help="with --out-dir: print a one-line summary only")
    s.add_argument("--baseline", help="baseline file; listed fingerprints are not reported")
    s.add_argument("--min-severity", choices=SEVERITIES, default="info")
    s.add_argument("--fail-on", choices=SEVERITIES, help="exit 1 if any hotspot is at or above this severity")
    s.add_argument("--rules", action="append", help="extra rule file (JSON); repeatable")
    s.add_argument("--no-git", action="store_true", help="walk the filesystem instead of honoring .gitignore")
    s.add_argument("--no-inline-suppress", action="store_true",
                   help="ignore taintwise-ignore markers in the scanned code (use for untrusted changes, e.g. PRs)")
    s.set_defaults(func=cmd_scan)

    r = sub.add_parser("rules", help="list built-in rules")
    r.add_argument("--json", action="store_true")
    r.add_argument("--rules", action="append")
    r.set_defaults(func=cmd_rules)

    b = sub.add_parser("baseline", help="accept current hotspots so only new ones are reported")
    b.add_argument("path", nargs="?", default=".")
    b.add_argument("-o", "--output", default=BASELINE_FILE)
    b.add_argument("--rules", action="append")
    b.set_defaults(func=cmd_baseline)

    rp = sub.add_parser("report", help="merge verified agent findings into REPORT.md / SARIF")
    rp.add_argument("audit_dir", nargs="?", default=AUDIT_DIR)
    rp.add_argument("--project", help="project name for the report title")
    rp.add_argument("--strict", action="store_true", help="exit 2 if any findings file is malformed")
    rp.set_defaults(func=cmd_report)

    tc = sub.add_parser("triage-check", help="verify every scout candidate has a checkable triage decision")
    tc.add_argument("audit_dir", nargs="?", default=AUDIT_DIR)
    tc.set_defaults(func=cmd_triage_check)

    hc = sub.add_parser("hunt-check", help="verify every selected and deferred candidate has a hunt or sweep outcome")
    hc.add_argument("audit_dir", nargs="?", default=AUDIT_DIR)
    hc.set_defaults(func=cmd_hunt_check)

    it = sub.add_parser("init", help="install the review skills into a project")
    it.add_argument("path", nargs="?", default=".")
    grp = it.add_mutually_exclusive_group()
    grp.add_argument("--claude", action="store_true", help="only .claude/ (Claude Code)")
    grp.add_argument("--agents", action="store_true", help="only .agents/ + AGENTS.md (other agents)")
    it.set_defaults(func=cmd_init)

    st = sub.add_parser("status", help="show which audit stages exist (for resuming)")
    st.add_argument("audit_dir", nargs="?", default=AUDIT_DIR)
    st.add_argument("--json", action="store_true")
    st.set_defaults(func=cmd_status)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)
