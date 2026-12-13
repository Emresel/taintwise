"""Validate the triage step: every scout candidate gets an explicit, checkable decision.

triage.json:

    {
      "selected": ["idor-3", ...],              # traced by hunters
      "deferred": ["bl-13", ...],               # quick look by the sweeper
      "dropped": {
        "idor-6": {"reason": "scoped", "evidence": "src/routes/orders.js:42"},
        "xss-2":  "escaped by the html`` helper"   # free text allowed outside logic checks
      }
    }

Logic-type checks (where "probably low impact" is the usual way real issues get
lost) may only be dropped with a structured reason and a code location. Anything
else must be selected or deferred.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Dict, List, Tuple

LOGIC_PLAYBOOKS = {"business-logic", "race-conditions", "idor", "missing-auth", "mass-assignment"}
DROP_REASONS = {
    "scoped": "an authorization or ownership check covers it (cite the check)",
    "constant": "only server constants reach the sink (cite where the value is defined)",
    "test-only": "only tests, scripts or fixtures reach it",
    "unreachable": "no route, job or caller reaches it",
    "constraint": "a database constraint, lock or transaction prevents it (cite the schema or code)",
    "duplicate": "same root cause as another candidate (cite the candidate id)",
    "by-design": "documented intended behaviour with no security impact (cite the comment or doc)",
}
_LOCATION = re.compile(r"[\w./-]+:\d+")
_CANDIDATE = re.compile(r"^[\w-]+-\d+$")
_CANDIDATE_REF = re.compile(r"\b[A-Za-z][\w]*(?:-[A-Za-z][\w]*)*-\d+\b")


def _load(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def candidates(audit_dir: Path) -> Dict[str, str]:
    """candidate id -> playbook"""
    out: Dict[str, str] = {}
    for f in sorted((audit_dir / "candidates").glob("*.json")):
        data = _load(f)
        if not isinstance(data, dict):
            continue
        pb = data.get("playbook", f.stem)
        for c in data.get("candidates", []) or []:
            if isinstance(c, dict) and c.get("id"):
                out[str(c["id"])] = pb
    return out


def _id_list(value) -> List[str]:
    # A bare string would otherwise be split into characters.
    return [str(v) for v in value] if isinstance(value, list) else []


def decisions(audit_dir: Path) -> Tuple[List[str], List[str], Dict[str, object]]:
    data = _load(audit_dir / "triage.json")
    if not isinstance(data, dict):
        return [], [], {}
    dropped = data.get("dropped") or {}
    return _id_list(data.get("selected")), _id_list(data.get("deferred")), dropped if isinstance(dropped, dict) else {}


def _shape_problems(audit_dir: Path) -> List[str]:
    data = _load(audit_dir / "triage.json")
    if not isinstance(data, dict):
        return ["triage.json is not a JSON object"]
    problems = []
    for key in ("selected", "deferred"):
        if data.get(key) is not None and not isinstance(data[key], list):
            problems.append("%s must be a list of candidate ids" % key)
    if data.get("dropped") is not None and not isinstance(data["dropped"], dict):
        problems.append("dropped must be an object: {candidate id: reason}")
    return problems


def check(audit_dir: str) -> List[str]:
    """Return a list of problems; empty means the triage is complete and auditable."""
    d = Path(audit_dir)
    if not (d / "triage.json").is_file():
        return ["triage.json is missing"]
    cands = candidates(d)
    selected, deferred, dropped = decisions(d)
    problems: List[str] = _shape_problems(d)

    seen: Dict[str, str] = {}
    for bucket, ids in (("selected", selected), ("deferred", deferred), ("dropped", list(dropped))):
        for cid in ids:
            if cid in seen:
                problems.append("%s is both %s and %s" % (cid, seen[cid], bucket))
            seen[cid] = bucket
            if cid not in cands:
                problems.append("%s (%s) is not a known candidate" % (cid, bucket))

    for cid in sorted(set(cands) - set(seen)):
        problems.append("%s (%s) has no decision: select, defer or drop it" % (cid, cands[cid]))

    for cid, why in dropped.items():
        pb = cands.get(cid)
        if pb not in LOGIC_PLAYBOOKS:
            if not why:
                problems.append("%s: dropped without a reason" % cid)
            elif isinstance(why, dict):
                problems.extend(_check_reason(cid, why, cands))
            elif str(why).strip().lower().startswith("duplicate"):
                refs = [r for r in _CANDIDATE_REF.findall(str(why)) if r != cid]
                if not refs:
                    problems.append("%s: a duplicate drop must name the other candidate id" % cid)
                problems.extend("%s: duplicate of unknown candidate %s" % (cid, r) for r in refs if r not in cands)
            continue
        if not isinstance(why, dict):
            problems.append("%s (%s): logic-check drops need {\"reason\", \"evidence\"}; otherwise defer it" % (cid, pb))
            continue
        problems.extend(_check_reason(cid, why, cands))
    return problems


def _check_reason(cid: str, why: dict, cands: Dict[str, str]) -> List[str]:
    """Validate a structured {"reason", "evidence"} decision (triage drop or hunter/sweeper clear)."""
    reason, evidence = why.get("reason"), str(why.get("evidence", "")).strip()
    if reason not in DROP_REASONS:
        return ["%s: reason must be one of %s" % (cid, ", ".join(sorted(DROP_REASONS)))]
    if reason == "duplicate":
        other = evidence.split()[0].strip(".,;:()") if evidence else ""
        if not _CANDIDATE.match(other):
            return ["%s: duplicate needs the other candidate id as evidence" % cid]
        if other not in cands:
            return ["%s: duplicate of unknown candidate %s" % (cid, other)]
    elif not _LOCATION.search(evidence):
        return ["%s: evidence must cite a code location (path:line)" % cid]
    return []


def _refs(value) -> List[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(v) for v in value if v]
    return []


def hunt_check(audit_dir: str) -> List[str]:
    """Every selected or deferred candidate must be accounted for after hunting and sweeping.

    A candidate counts as handled when a finding names it (`candidate` or `merged`) or a
    hunter/sweeper `cleared` entry gives a reason and evidence. `escalate` hands a
    candidate to a hunter; it is not an outcome.
    """
    d = Path(audit_dir)
    if not (d / "triage.json").is_file():
        return ["triage.json is missing"]
    cands = candidates(d)
    selected, deferred, _ = decisions(d)
    handled: Dict[str, str] = {}
    escalated: Dict[str, str] = {}
    problems: List[str] = []
    for f in sorted((d / "findings").glob("*.json")):
        data = _load(f)
        if not isinstance(data, dict):
            continue
        for e in data.get("findings", []) or []:
            if isinstance(e, dict):
                for cid in _refs(e.get("candidate")) + _refs(e.get("merged")):
                    handled.setdefault(cid, f.name)
        for c in data.get("cleared", []) or []:
            if not isinstance(c, dict) or not c.get("candidate"):
                problems.append("%s: every cleared entry needs a candidate id" % f.name)
                continue
            cid = str(c["candidate"])
            if cands.get(cid) in LOGIC_PLAYBOOKS:
                problems.extend("%s: %s" % (f.name, p) for p in _check_reason(cid, c, cands))
            elif not c.get("reason"):
                problems.append("%s: %s cleared without a reason" % (f.name, cid))
            handled.setdefault(cid, f.name)
        for c in data.get("escalate", []) or []:
            cid = str(c.get("candidate")) if isinstance(c, dict) else str(c)
            escalated.setdefault(cid, f.name)
    for cid in sorted(set(handled) | set(escalated)):
        if cid not in cands:
            problems.append("%s (in %s) is not a known candidate" % (cid, handled.get(cid) or escalated[cid]))
    for bucket, ids in (("selected", selected), ("deferred", deferred)):
        for cid in ids:
            if cid in handled:
                continue
            if cid in escalated:
                problems.append("%s was escalated by %s but no hunter has traced it yet" % (cid, escalated[cid]))
            else:
                problems.append("%s (%s) has no outcome: name it in a finding's candidate/merged, or clear it with "
                                "reason and evidence" % (cid, bucket))
    return problems


def counts(audit_dir: Path) -> Dict[str, Dict[str, int]]:
    """Per playbook: selected / deferred / dropped counts."""
    cands = candidates(audit_dir)
    selected, deferred, dropped = decisions(audit_dir)
    out: Dict[str, Dict[str, int]] = {}
    for bucket, ids in (("selected", selected), ("deferred", deferred), ("dropped", list(dropped))):
        for cid in ids:
            pb = cands.get(cid)
            if pb:
                out.setdefault(pb, {"selected": 0, "deferred": 0, "dropped": 0})[bucket] += 1
    return out
