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

from . import HOMEPAGE, __version__
from .engine import SEVERITIES, severity_rank
from .jsonfile import read_json
from .output import ICON, SARIF_LEVEL, SARIF_SCHEMA, SARIF_SCORE
from .triage import counts as triage_counts

VERDICTS = ["confirmed", "likely", "needs-review", "rejected"]
REQUIRED = ["title", "severity", "verdict", "path", "line", "description", "fix"]
TEXT_FIELDS = ["title", "path", "description", "fix", "cwe", "entry", "source", "sink", "exploit", "poc",
               "dynamic_test", "skeptic_notes", "playbook"]
LIST_FIELDS = ["data_flow", "chain"]
_BATCH = re.compile(r"-b\d+$")
FINDING_ID_HEX_CHARS = 8


def _fid(f: dict) -> str:
    key = "%s|%s|%s|%s" % (f.get("cwe", ""), f["path"], f["line"], f["title"].strip().lower())
    return "TW-" + hashlib.sha256(key.encode()).hexdigest()[:FINDING_ID_HEX_CHARS].upper()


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


def _entry_problem(e: object) -> Optional[str]:
    """Why a finding entry cannot be used, or None when it is valid."""
    if not isinstance(e, dict):
        return "finding must be an object"
    missing = [k for k in REQUIRED if k not in e]
    if missing:
        return "missing %s" % ", ".join(missing)
    bad = [k for k in TEXT_FIELDS if k in e and not isinstance(e[k], str)]
    bad += [k for k in LIST_FIELDS if k in e and not (isinstance(e[k], list) and all(isinstance(x, str) for x in e[k]))]
    if bad:
        return "%s must be text (data_flow and chain: lists of text)" % ", ".join(bad)
    path_problem = _bad_path(e["path"])
    if path_problem:
        return "path %s" % path_problem
    if e["severity"] not in SEVERITIES:
        return "severity must be one of %s" % SEVERITIES
    if e["verdict"] not in VERDICTS:
        return "verdict must be one of %s" % VERDICTS
    try:
        int(e["line"])
    except (TypeError, ValueError):
        return "line must be an integer"
    return None


def _file_entries(path: Path) -> Tuple[str, list, Optional[str]]:
    """(playbook, entries, error) for one findings file; a bare list is accepted too."""
    data, err = read_json(path)
    if err:
        return "", [], err
    playbook = _BATCH.sub("", path.stem)
    entries = data
    if isinstance(data, dict):
        playbook = data.get("playbook") or playbook
        entries = data.get("findings", [])
    if not isinstance(entries, list):
        return playbook, [], "%s: expected a list under 'findings'" % path.name
    return playbook, entries, None


def load_findings(audit_dir: Path) -> Tuple[List[dict], List[str]]:
    errors: List[str] = []
    items: List[dict] = []
    for f in sorted((audit_dir / "findings").glob("*.json")):
        playbook, entries, err = _file_entries(f)
        if err:
            errors.append(err)
            continue
        for i, e in enumerate(entries):
            problem = _entry_problem(e)
            if problem:
                errors.append("%s[%d]: %s" % (f.name, i, problem))
                continue
            item = dict(e, line=int(e["line"]))
            item.setdefault("playbook", playbook)
            items.append(item)
    return items, errors


def _verdict_rank(verdict: str) -> int:
    """0 for confirmed (strongest) up to rejected."""
    return VERDICTS.index(verdict)


def merge(items: List[dict]) -> List[dict]:
    """One finding per id (the most severe, then most certain), without rejected ones."""
    best: Dict[str, dict] = {}
    for e in items:
        e = dict(e, id=_fid(e))
        cur = best.get(e["id"])
        if cur is None or (severity_rank(e["severity"]), -_verdict_rank(e["verdict"])) > \
                (severity_rank(cur["severity"]), -_verdict_rank(cur["verdict"])):
            best[e["id"]] = e
    out = [e for e in best.values() if e["verdict"] != "rejected"]
    out.sort(key=lambda e: (-severity_rank(e["severity"]), _verdict_rank(e["verdict"]), e["path"], e["line"]))
    return out


def _row(playbook: str, status: str, note: str = "") -> dict:
    return {"playbook": playbook, "status": status, "candidates": None, "selected": None,
            "kept": 0, "rejected": 0, "note": note}


def _plan(audit_dir: Path) -> dict:
    plan, _ = read_json(audit_dir / "plan.json")
    return plan if isinstance(plan, dict) else {}


def _add_candidates(rows: Dict[str, dict], audit_dir: Path) -> None:
    has_triage = (audit_dir / "triage.json").is_file()
    tc = triage_counts(audit_dir) if has_triage else {}
    for f in sorted((audit_dir / "candidates").glob("*.json")):
        data, _ = read_json(f)
        data = data if isinstance(data, dict) else {}
        pb = data.get("playbook", f.stem)
        row = rows.setdefault(pb, _row(pb, "planned"))
        cands = data.get("candidates", [])
        row["candidates"] = len(cands) if isinstance(cands, list) else 0
        if has_triage:
            c = tc.get(pb, {})
            row["selected"] = c.get("selected", 0)
            row["swept"] = c.get("deferred", 0)
        row["status"] = "traced" if (row["selected"] or row.get("swept")) else "scouted"


def coverage(audit_dir: Path, items: List[dict]) -> List[dict]:
    """One row per playbook: planned/skipped, candidates, findings kept/rejected."""
    plan = _plan(audit_dir)
    rows: Dict[str, dict] = {pb: _row(pb, "planned") for pb in plan.get("playbooks", [])}
    for pb, why in (plan.get("skipped") or {}).items():
        rows[pb] = _row(pb, "skipped", str(why))
    _add_candidates(rows, audit_dir)
    for e in items:
        row = rows.setdefault(e["playbook"], _row(e["playbook"], "hunted"))
        row["status"] = "hunted"
        row["rejected" if e["verdict"] == "rejected" else "kept"] += 1
    return sorted(rows.values(), key=lambda r: (r["status"] == "skipped", r["playbook"]))


def _esc(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def _dash(v: object) -> object:
    return "—" if v is None else v


def _md_header(findings: List[dict], items: List[dict], cov: List[dict], project: str, summary: str) -> List[str]:
    rejected = sum(1 for e in items if e["verdict"] == "rejected")
    total_cands = sum(r["candidates"] or 0 for r in cov)
    traced = sum(r.get("selected") or 0 for r in cov)
    swept = sum(r.get("swept") or 0 for r in cov)
    scope = ""
    if total_cands:
        scope = "Scouts proposed %d candidate sites; %d were traced in depth%s (see the coverage appendix)." % (
            total_cands, traced, " and %d checked in a quick sweep" % swept if swept else "")
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in reversed(SEVERITIES)}
    lines = [
        "# Security report — %s" % project, "",
        "_Generated by taintwise %s. Each finding was traced by a hunter agent and then" % __version__,
        "challenged by a skeptic, who rejected %d. %s_" % (rejected, scope), "",
        "## Executive summary", "",
        summary.strip() or "_No summary provided (`.taintwise/summary.md`)._", "",
        "| Severity | Count |", "|---|---|",
    ]
    return lines + ["| %s %s | %d |" % (ICON[s], s, n) for s, n in counts.items()]


def _md_index(findings: List[dict]) -> List[str]:
    lines = ["## Vulnerability index", "",
             "| ID | Severity | Verdict | Title | Location | Playbook |", "|---|---|---|---|---|---|"]
    for f in findings:
        lines.append("| [%s](#%s) | %s %s | %s | %s | `%s:%d` | %s |" % (
            f["id"], f["id"].lower(), ICON[f["severity"]], f["severity"], f["verdict"],
            _esc(f["title"]), f["path"], f["line"], f.get("playbook", "")))
    if not findings:
        lines.append("| — | — | — | No findings survived verification | — | — |")
    return lines


def _md_meta(f: dict) -> str:
    meta = ["**Verdict:** %s" % f["verdict"]]
    if f.get("cwe"):
        meta.append("**CWE:** %s" % f["cwe"])
    meta.append("**Location:** `%s:%d`" % (f["path"], f["line"]))
    if f.get("entry"):
        meta.append("**Entry point:** `%s`" % f["entry"])
    return " · ".join(meta)


def _md_section(title: str, body: str, fence: bool = False) -> List[str]:
    body = body.strip()
    return ["**%s:**" % title, ""] + (["```", body, "```"] if fence else [body]) + [""]


def _md_finding(f: dict) -> List[str]:
    lines = ['<a id="%s"></a>' % f["id"].lower(), "### %s — %s" % (f["id"], f["title"]), "",
             _md_meta(f), "", f["description"].strip(), ""]
    if f.get("chain"):
        lines += ["**Chains:** " + ", ".join("[%s](#%s)" % (c, c.lower()) for c in f["chain"]), ""]
    if f.get("source") or f.get("sink"):
        lines += ["**Source → sink:** `%s` → `%s`" % (f.get("source", "?"), f.get("sink", "?")), ""]
    if f.get("data_flow"):
        lines += ["**Data flow:**", ""] + ["%d. %s" % (i + 1, step) for i, step in enumerate(f["data_flow"])] + [""]
    if f.get("exploit"):
        lines += _md_section("Impact / exploitation", f["exploit"])
    if f.get("poc"):
        lines += _md_section("Proof of concept", f["poc"], fence=True)
    if f.get("dynamic_test"):
        lines += _md_section("How to verify on a running instance", f["dynamic_test"])
    lines += _md_section("Fix", f["fix"])
    if f.get("skeptic_notes"):
        lines += ["<details><summary>Skeptic review</summary>", "", f["skeptic_notes"].strip(), "", "</details>", ""]
    return lines


def _md_coverage(cov: List[dict]) -> List[str]:
    lines = ["## Appendix: coverage", "",
             "| Playbook | Status | Candidates | Traced | Swept | Findings kept | Rejected | Note |",
             "|---|---|---|---|---|---|---|---|"]
    for r in cov:
        lines.append("| %s | %s | %s | %s | %s | %d | %d | %s |" % (
            r["playbook"], r["status"], _dash(r["candidates"]), _dash(r.get("selected")), _dash(r.get("swept")),
            r["kept"], r["rejected"], _esc(r["note"])))
    if not cov:
        lines.append("| — | no plan or candidate files found | — | — | — | — | — | — |")
    return lines


def _md(findings: List[dict], items: List[dict], cov: List[dict], project: str, summary: str) -> str:
    lines = _md_header(findings, items, cov, project, summary) + [""] + _md_index(findings) + [""]
    for sev in reversed(SEVERITIES):
        group = [f for f in findings if f["severity"] == sev]
        if group:
            lines += ["## %s %s" % (ICON[sev], sev.capitalize()), ""]
            for f in group:
                lines += _md_finding(f)
    lines += _md_coverage(cov)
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
        "$schema": SARIF_SCHEMA, "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "taintwise-verified", "version": __version__,
                                      "informationUri": HOMEPAGE, "rules": rules}},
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
