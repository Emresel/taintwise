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
    "duplicate": "same root cause as another candidate (cite the candidate id)",
    "by-design": "documented intended behaviour with no security impact (cite the comment or doc)",
}
_LOCATION = re.compile(r"[\w./-]+:\d+")
_CANDIDATE = re.compile(r"^[\w-]+-\d+$")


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


def decisions(audit_dir: Path) -> Tuple[List[str], List[str], Dict[str, object]]:
    data = _load(audit_dir / "triage.json")
    if not isinstance(data, dict):
        return [], [], {}
    dropped = data.get("dropped") or {}
    return list(data.get("selected") or []), list(data.get("deferred") or []), dropped if isinstance(dropped, dict) else {}


def check(audit_dir: str) -> List[str]:
    """Return a list of problems; empty means the triage is complete and auditable."""
    d = Path(audit_dir)
    if not (d / "triage.json").is_file():
        return ["triage.json is missing"]
    cands = candidates(d)
    selected, deferred, dropped = decisions(d)
    problems: List[str] = []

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
            continue
        if not isinstance(why, dict):
            problems.append("%s (%s): logic-check drops need {\"reason\", \"evidence\"}; otherwise defer it" % (cid, pb))
            continue
        reason, evidence = why.get("reason"), str(why.get("evidence", ""))
        if reason not in DROP_REASONS:
            problems.append("%s: reason must be one of %s" % (cid, ", ".join(sorted(DROP_REASONS))))
        elif reason == "duplicate":
            if not _CANDIDATE.match(evidence.strip()):
                problems.append("%s: duplicate needs the other candidate id as evidence" % cid)
        elif not _LOCATION.search(evidence):
            problems.append("%s: evidence must cite a code location (path:line)" % cid)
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
