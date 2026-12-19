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

import re
from pathlib import Path
from typing import Dict, Iterable, List, Tuple

from .jsonfile import load_json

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


def candidates(audit_dir: Path) -> Dict[str, str]:
    """candidate id -> playbook"""
    out: Dict[str, str] = {}
    for f in sorted((audit_dir / "candidates").glob("*.json")):
        data = load_json(f)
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
    data = load_json(audit_dir / "triage.json")
    if not isinstance(data, dict):
        return [], [], {}
    dropped = data.get("dropped") or {}
    return _id_list(data.get("selected")), _id_list(data.get("deferred")), dropped if isinstance(dropped, dict) else {}


def _shape_problems(audit_dir: Path) -> List[str]:
    data = load_json(audit_dir / "triage.json")
    if not isinstance(data, dict):
        return ["triage.json is not a JSON object"]
    problems = []
    for key in ("selected", "deferred"):
        if data.get(key) is not None and not isinstance(data[key], list):
            problems.append("%s must be a list of candidate ids" % key)
    if data.get("dropped") is not None and not isinstance(data["dropped"], dict):
        problems.append("dropped must be an object: {candidate id: reason}")
    return problems


def _bucket_problems(buckets: Iterable[Tuple[str, List[str]]], cands: Dict[str, str]) -> Tuple[Dict[str, str], List[str]]:
    """Map each decided id to its bucket; report ids decided twice or unknown."""
    seen: Dict[str, str] = {}
    problems: List[str] = []
    for bucket, ids in buckets:
        for cid in ids:
            if cid in seen:
                problems.append("%s is both %s and %s" % (cid, seen[cid], bucket))
            seen[cid] = bucket
            if cid not in cands:
                problems.append("%s (%s) is not a known candidate" % (cid, bucket))
    return seen, problems


def _free_text_drop(cid: str, why: object, cands: Dict[str, str]) -> List[str]:
    """A drop outside the logic playbooks: any reason, but a duplicate must name a real candidate."""
    if not why:
        return ["%s: dropped without a reason" % cid]
    if isinstance(why, dict):
        return _check_reason(cid, why, cands)
    if not str(why).strip().lower().startswith("duplicate"):
        return []
    refs = [r for r in _CANDIDATE_REF.findall(str(why)) if r != cid]
    if not refs:
        return ["%s: a duplicate drop must name the other candidate id" % cid]
    return ["%s: duplicate of unknown candidate %s" % (cid, r) for r in refs if r not in cands]


def _drop_problems(cid: str, why: object, cands: Dict[str, str]) -> List[str]:
    pb = cands.get(cid)
    if pb not in LOGIC_PLAYBOOKS:
        return _free_text_drop(cid, why, cands)
    if not isinstance(why, dict):
        return ["%s (%s): logic-check drops need {\"reason\", \"evidence\"}; otherwise defer it" % (cid, pb)]
    return _check_reason(cid, why, cands)


def check(audit_dir: str) -> List[str]:
    """Return a list of problems; empty means the triage is complete and auditable."""
    d = Path(audit_dir)
    if not (d / "triage.json").is_file():
        return ["triage.json is missing"]
    cands = candidates(d)
    selected, deferred, dropped = decisions(d)
    problems: List[str] = _shape_problems(d)
    seen, bucket_problems = _bucket_problems(
        (("selected", selected), ("deferred", deferred), ("dropped", list(dropped))), cands)
    problems += bucket_problems
    problems += ["%s (%s) has no decision: select, defer or drop it" % (cid, cands[cid])
                 for cid in sorted(set(cands) - set(seen))]
    for cid, why in dropped.items():
        problems += _drop_problems(cid, why, cands)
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


class _Outcomes:
    """What the hunter and sweeper files say about each candidate."""

    def __init__(self) -> None:
        self.handled: Dict[str, str] = {}     # candidate id -> file that resolved it
        self.escalated: Dict[str, str] = {}   # candidate id -> file that escalated it
        self.problems: List[str] = []

    def read(self, name: str, data: dict, cands: Dict[str, str]) -> None:
        for e in data.get("findings", []) or []:
            if isinstance(e, dict):
                for cid in _refs(e.get("candidate")) + _refs(e.get("merged")):
                    self.handled.setdefault(cid, name)
        for c in data.get("cleared", []) or []:
            self._read_cleared(name, c, cands)
        for c in data.get("escalate", []) or []:
            cid = str(c.get("candidate")) if isinstance(c, dict) else str(c)
            self.escalated.setdefault(cid, name)

    def _read_cleared(self, name: str, c: object, cands: Dict[str, str]) -> None:
        if not isinstance(c, dict) or not c.get("candidate"):
            self.problems.append("%s: every cleared entry needs a candidate id" % name)
            return
        cid = str(c["candidate"])
        if cands.get(cid) in LOGIC_PLAYBOOKS:
            self.problems.extend("%s: %s" % (name, p) for p in _check_reason(cid, c, cands))
        elif not c.get("reason"):
            self.problems.append("%s: %s cleared without a reason" % (name, cid))
        self.handled.setdefault(cid, name)

    def unknown(self, cands: Dict[str, str]) -> List[str]:
        return ["%s (in %s) is not a known candidate" % (cid, self.handled.get(cid) or self.escalated[cid])
                for cid in sorted(set(self.handled) | set(self.escalated)) if cid not in cands]

    def missing(self, bucket: str, ids: List[str]) -> List[str]:
        out = []
        for cid in ids:
            if cid in self.handled:
                continue
            if cid in self.escalated:
                out.append("%s was escalated by %s but no hunter has traced it yet" % (cid, self.escalated[cid]))
            else:
                out.append("%s (%s) has no outcome: name it in a finding's candidate/merged, or clear it with "
                           "reason and evidence" % (cid, bucket))
        return out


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
    outcomes = _Outcomes()
    for f in sorted((d / "findings").glob("*.json")):
        data = load_json(f)
        if isinstance(data, list):  # a bare list of findings, as `taintwise report` accepts
            data = {"findings": data}
        if isinstance(data, dict):
            outcomes.read(f.name, data, cands)
    return (outcomes.problems + outcomes.unknown(cands)
            + outcomes.missing("selected", selected) + outcomes.missing("deferred", deferred))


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
