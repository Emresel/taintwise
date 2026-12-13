"""Merge verified findings written by the agent stages into one report.

Agents write `.taintwise/findings/<playbook>-b<N>.json` (schema:
docs/finding-schema.md). This module validates them, drops rejected and
duplicate items, and renders REPORT.md, findings.json and findings.sarif
deterministically, so the final report never depends on an LLM formatting
things consistently. It also builds a coverage appendix from
`plan.json` and `candidates/*.json`.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from . import __version__
from .engine import SEVERITIES
from .output import ICON, SARIF_LEVEL, SARIF_SCORE

VERDICTS = ["confirmed", "likely", "needs-review", "rejected"]
REQUIRED = ["title", "severity", "verdict", "path", "line", "description", "fix"]
TEXT_FIELDS = ["title", "path", "description", "fix", "cwe", "entry", "source", "sink", "exploit", "poc",
               "dynamic_test", "skeptic_notes", "playbook"]
LIST_FIELDS = ["data_flow", "chain"]
_BATCH = re.compile(r"-b\d+$")


def _fid(f: dict) -> str:
    key = "%s|%s|%s|%s" % (f.get("cwe", ""), f["path"], f["line"], f["title"].strip().lower())
    return "TW-" + hashlib.sha256(key.encode()).hexdigest()[:8].upper()


def _read_json(path: Path) -> Tuple[Optional[object], Optional[str]]:
    try:
        return json.loads(path.read_text(encoding="utf-8")), None
    except (OSError, ValueError) as exc:
        return None, "%s: invalid JSON (%s)" % (path.name, exc)


def _bad_path(path: str) -> Optional[str]:
    """A finding's path must be a plain repo-relative path (it goes into SARIF and Markdown code spans)."""
    if not path.strip():
        return "is empty"
    if path.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", path):
        return "must be relative to the project root"
    if ".." in re.split(r"[\\/]", path):
        return "must not contain '..'"
    if any(c in path for c in "`\n\r|"):
        return "must not contain backticks, '|' or line breaks"
    return None


def load_findings(audit_dir: Path) -> Tuple[List[dict], List[str]]:
    errors: List[str] = []
    items: List[dict] = []
    for f in sorted((audit_dir / "findings").glob("*.json")):
        data, err = _read_json(f)
        if err:
            errors.append(err)
            continue
        playbook = _BATCH.sub("", f.stem)
        if isinstance(data, dict):
            playbook = data.get("playbook") or playbook
            entries = data.get("findings", [])
        else:
            entries = data
        if not isinstance(entries, list):
            errors.append("%s: expected a list under 'findings'" % f.name)
            continue
        for i, e in enumerate(entries):
            where = "%s[%d]" % (f.name, i)
            if not isinstance(e, dict):
                errors.append("%s: finding must be an object" % where)
                continue
            missing = [k for k in REQUIRED if k not in e]
            if missing:
                errors.append("%s: missing %s" % (where, ", ".join(missing)))
                continue
            bad = [k for k in TEXT_FIELDS if k in e and not isinstance(e[k], str)]
            bad += [k for k in LIST_FIELDS if k in e and not (isinstance(e[k], list)
                                                              and all(isinstance(x, str) for x in e[k]))]
            if bad:
                errors.append("%s: %s must be text (data_flow and chain: lists of text)" % (where, ", ".join(bad)))
                continue
            path_problem = _bad_path(e["path"])
            if path_problem:
                errors.append("%s: path %s" % (where, path_problem))
                continue
            if e["severity"] not in SEVERITIES:
                errors.append("%s: severity must be one of %s" % (where, SEVERITIES))
                continue
            if e["verdict"] not in VERDICTS:
                errors.append("%s: verdict must be one of %s" % (where, VERDICTS))
                continue
            try:
                e["line"] = int(e["line"])
            except (TypeError, ValueError):
                errors.append("%s: line must be an integer" % where)
                continue
            e.setdefault("playbook", playbook)
            items.append(e)
    return items, errors


def merge(items: List[dict]) -> List[dict]:
    best: Dict[str, dict] = {}
    rank_v = {v: i for i, v in enumerate(VERDICTS)}
    for e in items:
        e["id"] = _fid(e)
        cur = best.get(e["id"])
        if cur is None or (SEVERITIES.index(e["severity"]), -rank_v[e["verdict"]]) > \
                (SEVERITIES.index(cur["severity"]), -rank_v[cur["verdict"]]):
            best[e["id"]] = e
    out = [e for e in best.values() if e["verdict"] != "rejected"]
    out.sort(key=lambda e: (-SEVERITIES.index(e["severity"]), rank_v[e["verdict"]], e["path"], e["line"]))
    return out


def coverage(audit_dir: Path, items: List[dict]) -> List[dict]:
    """One row per playbook: planned/skipped, candidates, findings kept/rejected."""
    plan, _ = _read_json(audit_dir / "plan.json") if (audit_dir / "plan.json").is_file() else (None, None)
    plan = plan if isinstance(plan, dict) else {}
    rows: Dict[str, dict] = {}
    for pb in plan.get("playbooks", []):
        rows[pb] = {"playbook": pb, "status": "planned", "candidates": None, "selected": None, "kept": 0, "rejected": 0, "note": ""}
    for pb, why in (plan.get("skipped") or {}).items():
        rows[pb] = {"playbook": pb, "status": "skipped", "candidates": None, "selected": None, "kept": 0, "rejected": 0, "note": str(why)}
    from .triage import counts as triage_counts
    has_triage = (audit_dir / "triage.json").is_file()
    tc = triage_counts(audit_dir) if has_triage else {}
    for f in sorted((audit_dir / "candidates").glob("*.json")):
        data, _ = _read_json(f)
        pb = (data or {}).get("playbook", f.stem) if isinstance(data, dict) else f.stem
        row = rows.setdefault(pb, {"playbook": pb, "status": "planned", "candidates": None, "selected": None,
                                   "kept": 0, "rejected": 0, "note": ""})
        cands = data.get("candidates", []) if isinstance(data, dict) else []
        cands = cands if isinstance(cands, list) else []
        row["candidates"] = len(cands)
        if has_triage:
            c = tc.get(pb, {})
            row["selected"] = c.get("selected", 0)
            row["swept"] = c.get("deferred", 0)
        row["status"] = "traced" if (row["selected"] or row.get("swept")) else "scouted"
    for e in items:
        row = rows.setdefault(e["playbook"], {"playbook": e["playbook"], "status": "hunted", "candidates": None,
                                              "selected": None, "kept": 0, "rejected": 0, "note": ""})
        row["status"] = "hunted"
        row["rejected" if e["verdict"] == "rejected" else "kept"] += 1
    return sorted(rows.values(), key=lambda r: (r["status"] == "skipped", r["playbook"]))


def _esc(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def _md(findings: List[dict], items: List[dict], cov: List[dict], project: str, summary: str) -> str:
    rejected = sum(1 for e in items if e["verdict"] == "rejected")
    total_cands = sum(r["candidates"] or 0 for r in cov)
    traced = sum(r.get("selected") or 0 for r in cov)
    swept = sum(r.get("swept") or 0 for r in cov)
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in reversed(SEVERITIES)}
    lines = [
        "# Security report — %s" % project, "",
        "_Generated by taintwise %s. Each finding was traced by a hunter agent and then" % __version__,
        "challenged by a skeptic, who rejected %d. %s_" % (rejected, (
            "Scouts proposed %d candidate sites; %d were traced in depth%s (see the coverage appendix)." % (
                total_cands, traced, " and %d checked in a quick sweep" % swept if swept else "")
            if total_cands else "")), "",
        "## Executive summary", "",
        summary.strip() if summary.strip() else "_No summary provided (`.taintwise/summary.md`)._", "",
        "| Severity | Count |", "|---|---|",
    ]
    lines += ["| %s %s | %d |" % (ICON[s], s, n) for s, n in counts.items()]
    lines += ["", "## Vulnerability index", "",
              "| ID | Severity | Verdict | Title | Location | Playbook |", "|---|---|---|---|---|---|"]
    for f in findings:
        lines.append("| [%s](#%s) | %s %s | %s | %s | `%s:%d` | %s |" % (
            f["id"], f["id"].lower(), ICON[f["severity"]], f["severity"], f["verdict"],
            _esc(f["title"]), f["path"], f["line"], f.get("playbook", "")))
    if not findings:
        lines.append("| — | — | — | No findings survived verification | — | — |")
    lines.append("")

    for sev in reversed(SEVERITIES):
        group = [f for f in findings if f["severity"] == sev]
        if not group:
            continue
        lines += ["## %s %s" % (ICON[sev], sev.capitalize()), ""]
        for f in group:
            lines += ['<a id="%s"></a>' % f["id"].lower(), "### %s — %s" % (f["id"], f["title"]), ""]
            meta = ["**Verdict:** %s" % f["verdict"]]
            if f.get("cwe"):
                meta.append("**CWE:** %s" % f["cwe"])
            meta.append("**Location:** `%s:%d`" % (f["path"], f["line"]))
            if f.get("entry"):
                meta.append("**Entry point:** `%s`" % f["entry"])
            lines += [" · ".join(meta), "", f["description"].strip(), ""]
            if f.get("chain"):
                lines += ["**Chains:** " + ", ".join("[%s](#%s)" % (c, c.lower()) for c in f["chain"]), ""]
            if f.get("source") or f.get("sink"):
                lines += ["**Source → sink:** `%s` → `%s`" % (f.get("source", "?"), f.get("sink", "?")), ""]
            if f.get("data_flow"):
                lines += ["**Data flow:**", ""]
                lines += ["%d. %s" % (i + 1, step) for i, step in enumerate(f["data_flow"])]
                lines.append("")
            if f.get("exploit"):
                lines += ["**Impact / exploitation:**", "", f["exploit"].strip(), ""]
            if f.get("poc"):
                lines += ["**Proof of concept:**", "", "```", f["poc"].strip(), "```", ""]
            if f.get("dynamic_test"):
                lines += ["**How to verify on a running instance:**", "", f["dynamic_test"].strip(), ""]
            lines += ["**Fix:**", "", f["fix"].strip(), ""]
            if f.get("skeptic_notes"):
                lines += ["<details><summary>Skeptic review</summary>", "", f["skeptic_notes"].strip(), "",
                          "</details>", ""]

    lines += ["## Appendix: coverage", "",
              "| Playbook | Status | Candidates | Traced | Swept | Findings kept | Rejected | Note |",
              "|---|---|---|---|---|---|---|---|"]
    dash = lambda v: "—" if v is None else v
    for r in cov:
        lines.append("| %s | %s | %s | %s | %s | %d | %d | %s |" % (
            r["playbook"], r["status"], dash(r["candidates"]), dash(r.get("selected")), dash(r.get("swept")),
            r["kept"], r["rejected"], _esc(r["note"])))
    if not cov:
        lines.append("| — | no plan or candidate files found | — | — | — | — | — | — |")
    lines += ["", "_Static analysis finds likely vulnerabilities; it cannot prove their absence._"]
    return "\n".join(lines)


def _sarif(findings: List[dict]) -> str:
    rules, index, results = [], {}, []
    for f in findings:
        rid = "taintwise/%s/%s" % (f.get("playbook", "finding"), (f.get("cwe") or "generic").lower())
        if rid not in index:
            index[rid] = len(rules)
            tags = ["security", f.get("playbook", "finding")]
            if f.get("cwe"):
                tags.append("external/cwe/" + f["cwe"].lower())
            rules.append({"id": rid, "shortDescription": {"text": f["title"]},
                          "properties": {"tags": tags, "security-severity": SARIF_SCORE[f["severity"]]}})
        first = f["description"].strip().splitlines()[0] if f["description"].strip() else f["title"]
        results.append({
            "ruleId": rid, "ruleIndex": index[rid], "level": SARIF_LEVEL[f["severity"]],
            "message": {"text": "%s: %s" % (f["title"], first)},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f["path"], "uriBaseId": "%SRCROOT%"},
                "region": {"startLine": max(1, f["line"])}}}],
            "partialFingerprints": {"taintwise/finding": f["id"]},
            "properties": {"verdict": f["verdict"], "security-severity": SARIF_SCORE[f["severity"]]},
        })
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "taintwise-verified", "version": __version__,
                                      "informationUri": "https://github.com/Emresel/taintwise", "rules": rules}},
                  "results": results}],
    }, indent=2, ensure_ascii=False)


def build_report(audit_dir: str, project: str = "") -> Tuple[int, List[str]]:
    d = Path(audit_dir)
    items, errors = load_findings(d)
    findings = merge(items)
    cov = coverage(d, items)
    project = project or d.resolve().parent.name
    summary = (d / "summary.md").read_text(encoding="utf-8") if (d / "summary.md").is_file() else ""
    (d / "REPORT.md").write_text(_md(findings, items, cov, project, summary) + "\n", encoding="utf-8")
    (d / "findings.json").write_text(json.dumps({"tool": "taintwise", "version": __version__,
                                                 "findings": findings, "coverage": cov},
                                                indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (d / "findings.sarif").write_text(_sarif(findings) + "\n", encoding="utf-8")
    return len(findings), errors


def status(audit_dir: str) -> dict:
    d = Path(audit_dir)

    def count(pattern: str) -> int:
        return len(list(d.glob(pattern))) if d.is_dir() else 0

    return {
        "audit_dir": str(d),
        "prescan": (d / "hotspots.json").is_file(),
        "map": (d / "map.md").is_file(),
        "plan": (d / "plan.json").is_file(),
        "triage": (d / "triage.json").is_file(),
        "candidates_files": count("candidates/*.json"),
        "findings_files": count("findings/*.json"),
        "summary": (d / "summary.md").is_file(),
        "report": (d / "REPORT.md").is_file(),
    }
