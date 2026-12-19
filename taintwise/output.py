"""Render hotspots as text, JSON, SARIF 2.1.0 or Markdown."""

from __future__ import annotations

import json
from collections import Counter
from typing import Dict, List, Optional, Sequence

from . import HOMEPAGE, __version__
from .engine import SEVERITIES, Hotspot, Rule, ScanStats

SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
SARIF_SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "1.0"}
ICON = {"critical": "🟥", "high": "🟧", "medium": "🟨", "low": "🟦", "info": "⬜"}
TERM_COLOR = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[2m"}
TERM_RESET = "\033[0m"
SKIPPED_DIRS_SHOWN = 5
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


def summary(hotspots: Sequence[Hotspot]) -> dict:
    c = Counter(h.severity for h in hotspots)
    return {s: c.get(s, 0) for s in reversed(SEVERITIES)}


def not_scanned(stats: Optional[ScanStats]) -> List[str]:
    """One line per reason something was left out of the results."""
    if stats is None:
        return []
    out = []
    if stats.suppressed:
        out.append("%d hotspot(s) hidden by inline `taintwise-ignore` markers" % len(stats.suppressed))
    for reason, n in sorted(stats.skipped.items()):
        out.append("%d file(s) skipped: %s" % (n, reason))
    if stats.skipped_dirs:
        dirs = stats.skipped_dirs
        shown = ", ".join(dirs[:SKIPPED_DIRS_SHOWN]) + (", ..." if len(dirs) > SKIPPED_DIRS_SHOWN else "")
        out.append("%d folder(s) skipped as likely build output (scan inside git to include tracked ones): %s"
                   % (len(stats.skipped_dirs), shown))
    return out


def to_json(hotspots: Sequence[Hotspot], root: str, stats: Optional[ScanStats] = None) -> str:
    data = {
        "tool": "taintwise",
        "version": __version__,
        "root": root,
        "summary": summary(hotspots),
        "hotspots": [h.to_dict() for h in hotspots],
    }
    if stats is not None:
        data["suppressed"] = [h.to_dict() for h in stats.suppressed]
        data["skipped"] = dict(stats.skipped)
        data["skipped_dirs"] = list(stats.skipped_dirs)
    return json.dumps(data, indent=2, ensure_ascii=False)


def to_text(hotspots: Sequence[Hotspot], color: bool = True, stats: Optional[ScanStats] = None) -> str:
    out: List[str] = []
    for h in hotspots:
        sev = h.severity.upper()
        if color:
            sev = TERM_COLOR[h.severity] + sev + TERM_RESET
        out.append("%s:%d:%d  %s  %s [%s]" % (h.path, h.line, h.column, sev, h.title, h.rule_id))
        out.append("    " + h.snippet)
    s = summary(hotspots)
    out.append("")
    counts = ", ".join("%s %d" % (k, v) for k, v in s.items() if v)
    out.append("%d hotspot(s)%s" % (len(hotspots), (": " + counts) if hotspots else " — clean"))
    out += ["  note: " + n for n in not_scanned(stats)]
    return "\n".join(out)


def _md_rows(hotspots: Sequence[Hotspot]) -> List[str]:
    rows = ["| Sev | Rule | Location | Snippet |", "|---|---|---|---|"]
    for h in hotspots:
        snip = h.snippet.replace("|", "\\|").replace("`", "'")
        rows.append("| %s | `%s` | `%s:%d` | `%s` |" % (ICON[h.severity], h.rule_id, h.path, h.line, snip))
    return rows


def to_markdown(hotspots: Sequence[Hotspot], stats: Optional[ScanStats] = None) -> str:
    s = summary(hotspots)
    lines = [
        "# taintwise pre-scan hotspots",
        "",
        "> Hotspots are **unverified leads** from pattern matching. Each one needs",
        "> data-flow verification before it is called a vulnerability.",
        "",
        "| Severity | Count |",
        "|---|---|",
    ]
    lines += ["| %s %s | %d |" % (ICON[k], k, v) for k, v in s.items()]
    lines.append("")
    by_cat: Dict[str, List[Hotspot]] = {}
    for h in hotspots:
        by_cat.setdefault(h.category, []).append(h)
    for cat in sorted(by_cat):
        lines += ["## %s" % cat, ""] + _md_rows(by_cat[cat]) + [""]
    notes = not_scanned(stats)
    if notes:
        lines += ["## Not in the results above", ""] + ["- " + n for n in notes] + [""]
    if stats is not None and stats.suppressed:
        lines += ["### Hidden by inline markers", "",
                  "> Markers are written by whoever wrote the code. Check that each one is justified.", ""]
        lines += _md_rows(stats.suppressed) + [""]
    return "\n".join(lines)


def to_sarif(hotspots: Sequence[Hotspot], rules: Sequence[Rule], stats: Optional[ScanStats] = None) -> str:
    # Suppressed hotspots stay out of the results: GitHub code scanning ignores the SARIF
    # `suppressions` property and would open an alert for each one. Only their count is kept.
    suppressed = len(stats.suppressed) if stats is not None else 0
    used = {h.rule_id for h in hotspots}
    rule_objs = []
    index = {}
    for r in rules:
        if r.id not in used:
            continue
        index[r.id] = len(rule_objs)
        tags = ["security", r.category]
        if r.cwe:
            tags.append("external/cwe/" + r.cwe.lower())
        rule_objs.append({
            "id": r.id,
            "name": r.id.replace("-", "_"),
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.message},
            "help": {"text": r.fix or r.message, "markdown": r.fix or r.message},
            "defaultConfiguration": {"level": SARIF_LEVEL[r.severity]},
            "properties": {
                "tags": tags,
                "precision": {"high": "high", "medium": "medium", "low": "low"}.get(r.confidence, "medium"),
                "security-severity": SARIF_SCORE[r.severity],
            },
        })
    results = []
    for h in hotspots:
        results.append({
            "ruleId": h.rule_id,
            "ruleIndex": index[h.rule_id],
            "level": SARIF_LEVEL[h.severity],
            "message": {"text": h.message},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": h.path, "uriBaseId": "%SRCROOT%"},
                    "region": {"startLine": h.line, "startColumn": h.column},
                }
            }],
            "partialFingerprints": {"taintwise/v1": h.fingerprint},
        })
    return json.dumps({
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "taintwise",
                "version": __version__,
                "informationUri": HOMEPAGE,
                "rules": rule_objs,
            }},
            "results": results,
            "properties": {"taintwise/inlineSuppressed": suppressed},
        }],
    }, indent=2, ensure_ascii=False)
