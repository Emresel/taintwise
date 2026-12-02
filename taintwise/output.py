"""Render hotspots as text, JSON, SARIF 2.1.0 or Markdown."""

from __future__ import annotations

import json
from collections import Counter
from typing import List, Sequence

from . import __version__
from .engine import SEVERITIES, Hotspot, Rule

SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
SARIF_SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "1.0"}
ICON = {"critical": "🟥", "high": "🟧", "medium": "🟨", "low": "🟦", "info": "⬜"}


def summary(hotspots: Sequence[Hotspot]) -> dict:
    c = Counter(h.severity for h in hotspots)
    return {s: c.get(s, 0) for s in reversed(SEVERITIES)}


def to_json(hotspots: Sequence[Hotspot], root: str) -> str:
    return json.dumps({
        "tool": "taintwise",
        "version": __version__,
        "root": root,
        "summary": summary(hotspots),
        "hotspots": [h.to_dict() for h in hotspots],
    }, indent=2, ensure_ascii=False)


def to_text(hotspots: Sequence[Hotspot], color: bool = True) -> str:
    colors = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[2m"}
    reset = "\033[0m"
    out: List[str] = []
    for h in hotspots:
        sev = h.severity.upper()
        if color:
            sev = colors[h.severity] + sev + reset
        out.append("%s:%d:%d  %s  %s [%s]" % (h.path, h.line, h.column, sev, h.title, h.rule_id))
        out.append("    " + h.snippet)
    s = summary(hotspots)
    out.append("")
    counts = ", ".join("%s %d" % (k, v) for k, v in s.items() if v)
    out.append("%d hotspot(s)%s" % (len(hotspots), (": " + counts) if hotspots else " — clean"))
    return "\n".join(out)


def to_markdown(hotspots: Sequence[Hotspot]) -> str:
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
    by_cat: dict = {}
    for h in hotspots:
        by_cat.setdefault(h.category, []).append(h)
    for cat in sorted(by_cat):
        lines.append("## %s" % cat)
        lines.append("")
        lines.append("| Sev | Rule | Location | Snippet |")
        lines.append("|---|---|---|---|")
        for h in by_cat[cat]:
            snip = h.snippet.replace("|", "\\|").replace("`", "'")
            lines.append("| %s | `%s` | `%s:%d` | `%s` |" % (ICON[h.severity], h.rule_id, h.path, h.line, snip))
        lines.append("")
    return "\n".join(lines)


def to_sarif(hotspots: Sequence[Hotspot], rules: Sequence[Rule]) -> str:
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
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "taintwise",
                "version": __version__,
                "informationUri": "https://github.com/Emresel/taintwise",
                "rules": rule_objs,
            }},
            "results": results,
        }],
    }, indent=2, ensure_ascii=False)
