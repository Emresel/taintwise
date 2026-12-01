"""Deterministic pre-scan engine.

Walks a source tree, applies regex rules per language and produces
"hotspots": places an attacker-controlled value *might* reach a dangerous
sink. Hotspots are leads, not verdicts — the LLM verify stage confirms or
rejects each one.

Standard library only, Python 3.9+.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import subprocess
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence

SEVERITIES = ["info", "low", "medium", "high", "critical"]

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "bower_components", "vendor",
    "dist", "build", "out", "target", ".next", ".nuxt", ".output",
    "__pycache__", ".venv", "venv", "env", ".tox", ".mypy_cache",
    ".pytest_cache", ".gradle", ".idea", ".vscode", "coverage",
    ".taintwise", ".terraform", "Pods", "DerivedData",
}

MAX_FILE_BYTES = 1_000_000

EXT_LANG = {
    ".py": "python",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".mts": "typescript", ".cts": "typescript",
    ".vue": "javascript", ".svelte": "javascript",
    ".java": "java", ".kt": "kotlin", ".kts": "kotlin", ".scala": "java",
    ".php": "php", ".phtml": "php",
    ".go": "go",
    ".rb": "ruby", ".erb": "ruby",
    ".cs": "csharp", ".cshtml": "csharp",
    ".swift": "swift",
    ".rs": "rust",
    ".html": "html", ".htm": "html", ".jinja": "html", ".j2": "html", ".hbs": "html", ".ejs": "html",
    ".xml": "xml", ".plist": "xml", ".entitlements": "xml",
    ".yml": "yaml", ".yaml": "yaml",
    ".json": "json",
    ".tf": "terraform",
    ".env": "dotenv",
    ".sh": "shell", ".bash": "shell", ".zsh": "shell",
    ".sql": "sql",
}

# Language groups usable in rule files.
LANG_GROUPS = {
    "js": ["javascript", "typescript"],
    "jvm": ["java", "kotlin"],
    "code": ["python", "javascript", "typescript", "java", "kotlin", "php", "go",
             "ruby", "csharp", "swift", "rust"],
}


def detect_language(path: Path) -> Optional[str]:
    name = path.name
    lower = name.lower()
    if lower == "dockerfile" or lower.startswith("dockerfile.") or lower.endswith(".dockerfile"):
        return "dockerfile"
    if lower == ".env" or lower.startswith(".env."):
        return "dotenv"
    parts = path.parts
    if lower.endswith((".yml", ".yaml")) and len(parts) >= 3 and parts[-3] == ".github" and parts[-2] == "workflows":
        return "gha"
    # Unknown text files still get "any"-language rules (secrets, keys).
    return EXT_LANG.get(path.suffix.lower(), "other")


@dataclass
class Rule:
    id: str
    title: str
    category: str
    severity: str
    confidence: str
    cwe: str
    languages: List[str]
    patterns: List["re.Pattern[str]"]
    message: str
    fix: str = ""
    playbook: str = ""
    not_patterns: List["re.Pattern[str]"] = field(default_factory=list)
    path_not: List["re.Pattern[str]"] = field(default_factory=list)
    redact: bool = False

    def applies_to(self, lang: str) -> bool:
        return "any" in self.languages or lang in self.languages


@dataclass
class Hotspot:
    rule_id: str
    title: str
    category: str
    severity: str
    confidence: str
    cwe: str
    path: str
    line: int
    column: int
    snippet: str
    message: str
    fix: str
    fingerprint: str
    playbook: str = ""

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


def _expand_langs(langs: Iterable[str]) -> List[str]:
    out: List[str] = []
    for lang in langs:
        out.extend(LANG_GROUPS.get(lang, [lang]))
    return out


def _compile(patterns: Sequence[str], rule_id: str) -> List["re.Pattern[str]"]:
    compiled = []
    for p in patterns:
        try:
            compiled.append(re.compile(p, re.MULTILINE))
        except re.error as exc:  # pragma: no cover - guarded by tests
            raise ValueError("rule %s: bad regex %r: %s" % (rule_id, p, exc))
    return compiled


def load_rules(extra_files: Sequence[str] = ()) -> List[Rule]:
    rule_dir = Path(__file__).parent / "rules"
    files = sorted(rule_dir.glob("*.json")) + [Path(f) for f in extra_files]
    rules: List[Rule] = []
    seen = set()
    for f in files:
        data = json.loads(Path(f).read_text(encoding="utf-8"))
        for r in data["rules"]:
            if r["id"] in seen:
                raise ValueError("duplicate rule id: %s" % r["id"])
            seen.add(r["id"])
            if r["severity"] not in SEVERITIES:
                raise ValueError("rule %s: bad severity %s" % (r["id"], r["severity"]))
            rules.append(Rule(
                id=r["id"],
                title=r["title"],
                category=r.get("category", data.get("category", "misc")),
                severity=r["severity"],
                confidence=r.get("confidence", "medium"),
                cwe=r.get("cwe", ""),
                languages=_expand_langs(r["languages"]),
                patterns=_compile(r["patterns"], r["id"]),
                message=r["message"],
                fix=r.get("fix", ""),
                playbook=r.get("playbook", ""),
                not_patterns=_compile(r.get("not_patterns", []), r["id"]),
                path_not=_compile(r.get("path_not", []), r["id"]),
                redact=bool(r.get("redact", False)),
            ))
    return rules


def load_ignore(root: Path) -> List[str]:
    f = root / ".taintwiseignore"
    if not f.is_file():
        return []
    globs = []
    for line in f.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            globs.append(line.rstrip("/"))
    return globs


def _ignored(rel: str, globs: Sequence[str]) -> bool:
    for g in globs:
        if fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(rel, g + "/*") or rel.startswith(g + "/"):
            return True
    return False


def _skippable_name(name: str) -> bool:
    return name.endswith((".min.js", ".map", ".lock")) or name in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml")


def git_files(root: Path) -> Optional[List[str]]:
    """Tracked + untracked-but-not-ignored files, or None if not a git work tree."""
    try:
        out = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=60,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    return sorted({f for f in out.decode("utf-8", "replace").split("\0") if f})


def iter_files(root: Path, ignore_globs: Sequence[str] = (), use_git: bool = True) -> Iterable[Path]:
    listed = git_files(root) if use_git else None
    if listed is not None:
        for rel in listed:
            parts = rel.split("/")
            if any(part in SKIP_DIRS for part in parts[:-1]) or _ignored(rel, ignore_globs) or _skippable_name(parts[-1]):
                continue
            p = root / rel
            if p.is_file():
                yield p
        return
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = os.path.relpath(dirpath, root)
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in SKIP_DIRS
            and not _ignored(os.path.normpath(os.path.join(rel_dir, d)).replace(os.sep, "/"), ignore_globs)
        )
        for name in sorted(filenames):
            p = Path(dirpath) / name
            rel = p.relative_to(root).as_posix()
            if _ignored(rel, ignore_globs):
                continue
            if _skippable_name(name):
                continue
            yield p


def _read_text(path: Path) -> Optional[str]:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return None
        raw = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in raw[:4096]:
        return None
    return raw.decode("utf-8", errors="replace")


def _redact(text: str) -> str:
    def mask(m: "re.Match[str]") -> str:
        s = m.group(0)
        return s[:4] + "*" * max(0, len(s) - 4) if len(s) > 8 else "****"
    return re.sub(r"[A-Za-z0-9_\-+/=]{12,}", mask, text)


def fingerprint(rule_id: str, rel_path: str, line_text: str) -> str:
    norm = re.sub(r"\s+", " ", line_text.strip())
    return hashlib.sha256(("%s|%s|%s" % (rule_id, rel_path, norm)).encode()).hexdigest()[:16]


def _suppressed(lines: List[str], idx: int) -> bool:
    if "taintwise-ignore" in lines[idx]:
        return True
    return idx > 0 and "taintwise-ignore-next-line" in lines[idx - 1]


def scan_file(path: Path, root: Path, rules: Sequence[Rule]) -> List[Hotspot]:
    lang = detect_language(path)
    if lang is None:
        return []
    applicable = [r for r in rules if r.applies_to(lang)]
    if not applicable:
        return []
    text = _read_text(path)
    if text is None:
        return []
    rel = path.relative_to(root).as_posix()
    lines = text.splitlines()
    line_starts = [0]
    for ln in lines:
        line_starts.append(line_starts[-1] + len(ln) + 1)

    import bisect

    found: List[Hotspot] = []
    seen = set()
    for rule in applicable:
        if any(p.search(rel) for p in rule.path_not):
            continue
        for pat in rule.patterns:
            for m in pat.finditer(text):
                idx = bisect.bisect_right(line_starts, m.start()) - 1
                if idx >= len(lines):
                    continue
                key = (rule.id, idx)
                if key in seen:
                    continue
                line_text = lines[idx]
                if any(np.search(line_text) for np in rule.not_patterns):
                    continue
                if _suppressed(lines, idx):
                    continue
                seen.add(key)
                snippet = line_text.strip()
                if len(snippet) > 240:
                    snippet = snippet[:237] + "..."
                if rule.redact:
                    snippet = _redact(snippet)
                found.append(Hotspot(
                    rule_id=rule.id,
                    title=rule.title,
                    category=rule.category,
                    severity=rule.severity,
                    confidence=rule.confidence,
                    cwe=rule.cwe,
                    path=rel,
                    line=idx + 1,
                    column=m.start() - line_starts[idx] + 1,
                    snippet=snippet,
                    message=rule.message,
                    fix=rule.fix,
                    fingerprint=fingerprint(rule.id, rel, line_text),
                    playbook=rule.playbook,
                ))
    return found


def load_baseline(path: Optional[str]) -> set:
    if not path or not Path(path).is_file():
        return set()
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return set(data.get("fingerprints", []))


def scan(root: str, rules: Sequence[Rule], baseline: Optional[str] = None,
         min_severity: str = "info", use_git: bool = True) -> List[Hotspot]:
    root_path = Path(root).resolve()
    ignore = load_ignore(root_path)
    known = load_baseline(baseline)
    floor = SEVERITIES.index(min_severity)
    results: List[Hotspot] = []
    targets = [root_path] if root_path.is_file() else iter_files(root_path, ignore, use_git)
    base = root_path.parent if root_path.is_file() else root_path
    for f in targets:
        for h in scan_file(f, base, rules):
            if h.fingerprint in known:
                continue
            if SEVERITIES.index(h.severity) < floor:
                continue
            results.append(h)
    results.sort(key=lambda h: (-SEVERITIES.index(h.severity), h.path, h.line, h.rule_id))
    return results
