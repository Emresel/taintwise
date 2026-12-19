"""Deterministic pre-scan engine.

Walks a source tree, applies regex rules per language and produces
"hotspots": places an attacker-controlled value *might* reach a dangerous
sink. Hotspots are leads, not verdicts — the LLM verify stage confirms or
rejects each one.

Standard library only, Python 3.9+.
"""

from __future__ import annotations

import bisect
import fnmatch
import hashlib
import json
import os
import re
import stat
import subprocess
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Set

SEVERITIES = ["info", "low", "medium", "high", "critical"]

# Never source code, whatever git says.
SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "bower_components", "vendor",
    ".next", ".nuxt", ".output", "__pycache__", ".venv", "venv", ".tox",
    ".mypy_cache", ".pytest_cache", ".gradle", ".idea", ".vscode",
    ".taintwise", ".terraform", "Pods", "DerivedData",
}
# Usually build output, but real source folders use these names too. Without git they are
# skipped; with git they are scanned when tracked (build output is normally gitignored).
MAYBE_OUTPUT_DIRS = {"dist", "build", "out", "target", "env", "coverage"}

MB = 1_000_000
MAX_FILE_BYTES = 1 * MB
BINARY_SNIFF_BYTES = 4096      # a NUL byte in this prefix marks the file as binary
SNIPPET_MAX_CHARS = 240
FINGERPRINT_HEX_CHARS = 16
GIT_TIMEOUT_SECONDS = 60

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


def severity_rank(severity: str) -> int:
    """0 for info up to 4 for critical."""
    return SEVERITIES.index(severity)


def _by_severity(h: Hotspot):
    return (-severity_rank(h.severity), h.path, h.line, h.rule_id)


def detect_language(path: Path) -> str:
    """The rule language for a file; "other" when unknown (it still gets "any"-language rules)."""
    name = path.name
    lower = name.lower()
    if lower == "dockerfile" or lower.startswith("dockerfile.") or lower.endswith(".dockerfile"):
        return "dockerfile"
    if lower == ".env" or lower.startswith(".env."):
        return "dotenv"
    if lower.endswith((".yml", ".yaml")) and path.parts[-3:-1] == (".github", "workflows"):
        return "gha"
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
    patterns: List[re.Pattern[str]]
    message: str
    fix: str = ""
    playbook: str = ""
    not_patterns: List[re.Pattern[str]] = field(default_factory=list)
    path_not: List[re.Pattern[str]] = field(default_factory=list)
    redact: bool = False
    unsuppressible: bool = False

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


@dataclass
class ScanStats:
    """What a scan did not report, so a clean result can be read correctly."""
    suppressed: List[Hotspot] = field(default_factory=list)   # hidden by an inline marker
    skipped: Counter = field(default_factory=Counter)          # reason -> file count
    skipped_dirs: List[str] = field(default_factory=list)      # MAYBE_OUTPUT_DIRS skipped without git

    def skip(self, reason: str) -> None:
        self.skipped[reason] += 1


def _count_skip(stats: Optional[ScanStats], reason: str) -> None:
    if stats is not None:
        stats.skip(reason)


def _expand_langs(langs: Iterable[str]) -> List[str]:
    out: List[str] = []
    for lang in langs:
        out.extend(LANG_GROUPS.get(lang, [lang]))
    return out


def _compile(patterns: Sequence[str], rule_id: str) -> List[re.Pattern[str]]:
    compiled = []
    for p in patterns:
        try:
            compiled.append(re.compile(p, re.MULTILINE))
        except re.error as exc:  # pragma: no cover - guarded by tests
            raise ValueError("rule %s: bad regex %r: %s" % (rule_id, p, exc)) from exc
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
                unsuppressible=bool(r.get("unsuppressible", False)),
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
    return any(fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(rel, g + "/*") or rel.startswith(g + "/") for g in globs)


def _skippable_name(name: str) -> bool:
    return name.endswith((".min.js", ".map", ".lock")) or name in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml")


def _git_list(root: Path, *args: str) -> Optional[List[str]]:
    try:
        out = subprocess.run(["git", "-C", str(root), "ls-files", "-z"] + list(args),
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True,
                             timeout=GIT_TIMEOUT_SECONDS).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    return [f for f in out.decode("utf-8", "replace").split("\0") if f]


def git_files(root: Path) -> Optional[List[str]]:
    """Tracked (including inside submodules) + untracked-but-not-ignored files, or None if not a git work tree."""
    untracked = _git_list(root, "--others", "--exclude-standard")
    if untracked is None:
        return None
    tracked = _git_list(root, "--cached", "--recurse-submodules")
    if tracked is None:  # older git or broken submodule: plain listing
        tracked = _git_list(root, "--cached") or []
    return sorted(set(tracked) | set(untracked))


def _regular_file(p: Path, stats: Optional[ScanStats]) -> bool:
    """Only plain files inside the tree: no symlinks (may point outside the repo), devices or FIFOs."""
    try:
        st = os.lstat(p)
    except OSError:
        return False
    if stat.S_ISREG(st.st_mode):
        return True
    if stat.S_ISLNK(st.st_mode):
        _count_skip(stats, "symlink")
    elif stat.S_ISDIR(st.st_mode):
        _count_skip(stats, "submodule or directory")
    else:
        _count_skip(stats, "special file")
    return False


def _iter_listed(root: Path, listed: Sequence[str], ignore_globs: Sequence[str],
                 stats: Optional[ScanStats]) -> Iterable[Path]:
    """Files git listed, minus SKIP_DIRS, ignored paths and generated files."""
    for rel in listed:
        parts = rel.split("/")
        if any(part in SKIP_DIRS for part in parts[:-1]) or _ignored(rel, ignore_globs) or _skippable_name(parts[-1]):
            continue
        p = root / rel
        if _regular_file(p, stats):
            yield p


def _keep_dirs(rel_dir: str, dirnames: Sequence[str], ignore_globs: Sequence[str],
               stats: Optional[ScanStats]) -> List[str]:
    """Subfolders to descend into when walking without git."""
    keep = []
    for d in sorted(dirnames):
        rel_d = os.path.normpath(os.path.join(rel_dir, d)).replace(os.sep, "/")
        if d in SKIP_DIRS or _ignored(rel_d, ignore_globs):
            continue
        if d in MAYBE_OUTPUT_DIRS:
            if stats is not None:
                stats.skipped_dirs.append(rel_d + "/")
            continue
        keep.append(d)
    return keep


def _iter_walk(root: Path, ignore_globs: Sequence[str], stats: Optional[ScanStats]) -> Iterable[Path]:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = _keep_dirs(os.path.relpath(dirpath, root), dirnames, ignore_globs, stats)
        for name in sorted(filenames):
            p = Path(dirpath) / name
            if _ignored(p.relative_to(root).as_posix(), ignore_globs) or _skippable_name(name):
                continue
            if _regular_file(p, stats):
                yield p


def iter_files(root: Path, ignore_globs: Sequence[str] = (), use_git: bool = True,
               stats: Optional[ScanStats] = None) -> Iterable[Path]:
    listed = git_files(root) if use_git else None
    if listed is not None:
        return _iter_listed(root, listed, ignore_globs, stats)
    return _iter_walk(root, ignore_globs, stats)


def _read_text(path: Path, stats: Optional[ScanStats] = None) -> Optional[str]:
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_FILE_BYTES + 1)  # never trust st_size
    except OSError:
        return None
    if len(raw) > MAX_FILE_BYTES:
        _count_skip(stats, "larger than %g MB" % (MAX_FILE_BYTES / MB))
        return None
    if b"\x00" in raw[:BINARY_SNIFF_BYTES]:
        _count_skip(stats, "binary")
        return None
    return raw.decode("utf-8", errors="replace")


_SECRET_LIKE = re.compile(r"[A-Za-z0-9_\-+/=]{12,}")
REDACT_KEEP_CHARS = 4


def _redact(text: str) -> str:
    """Keep the first few characters of each secret-looking token and mask the rest."""
    def mask(m: re.Match[str]) -> str:
        s = m.group(0)
        return s[:REDACT_KEEP_CHARS] + "*" * (len(s) - REDACT_KEEP_CHARS)
    return _SECRET_LIKE.sub(mask, text)


def fingerprint(rule_id: str, rel_path: str, line_text: str) -> str:
    norm = re.sub(r"\s+", " ", line_text.strip())
    return hashlib.sha256(("%s|%s|%s" % (rule_id, rel_path, norm)).encode()).hexdigest()[:FINGERPRINT_HEX_CHARS]


_MARKER = re.compile(r"taintwise-ignore(-next-line)?(?:\s*:\s*([\w-]+(?:\s*,\s*[\w-]+)*))?")


def _marker_covers(line: str, rule_id: str, next_line_only: bool) -> bool:
    for m in _MARKER.finditer(line):
        if next_line_only and not m.group(1):
            continue
        if m.group(2) is None:  # bare marker: every rule
            return True
        if rule_id in {x.strip() for x in m.group(2).split(",")}:
            return True
    return False


def _suppressed(lines: List[str], idx: int, rule: Rule) -> bool:
    """`taintwise-ignore` on the line or `taintwise-ignore-next-line` above it; `: rule-a, rule-b` limits it.

    The marker is written by whoever wrote the code being scanned, so rules marked
    `unsuppressible` (text aimed at AI reviewers) ignore it.
    """
    if rule.unsuppressible:
        return False
    if _marker_covers(lines[idx], rule.id, next_line_only=False):
        return True
    return idx > 0 and _marker_covers(lines[idx - 1], rule.id, next_line_only=True)


def _snippet(line_text: str, redact: bool) -> str:
    snippet = line_text.strip()
    if len(snippet) > SNIPPET_MAX_CHARS:
        snippet = snippet[:SNIPPET_MAX_CHARS - 3] + "..."
    return _redact(snippet) if redact else snippet


def _hotspot(rule: Rule, rel: str, line_no: int, column: int, line_text: str) -> Hotspot:
    return Hotspot(
        rule_id=rule.id,
        title=rule.title,
        category=rule.category,
        severity=rule.severity,
        confidence=rule.confidence,
        cwe=rule.cwe,
        path=rel,
        line=line_no,
        column=column,
        snippet=_snippet(line_text, rule.redact),
        message=rule.message,
        fix=rule.fix,
        fingerprint=fingerprint(rule.id, rel, line_text),
        playbook=rule.playbook,
    )


def _line_starts(lines: Sequence[str]) -> List[int]:
    """Offset in the text where each line starts (plus one past the end)."""
    starts = [0]
    for ln in lines:
        starts.append(starts[-1] + len(ln) + 1)
    return starts


def _rule_matches(rule: Rule, text: str, lines: List[str], starts: List[int]) -> Iterable[tuple]:
    """(line index, column) of each line the rule matches once, after not_patterns."""
    seen = set()
    for pat in rule.patterns:
        for m in pat.finditer(text):
            idx = bisect.bisect_right(starts, m.start()) - 1
            if idx >= len(lines) or idx in seen:
                continue
            if any(np.search(lines[idx]) for np in rule.not_patterns):
                continue
            seen.add(idx)
            yield idx, m.start() - starts[idx] + 1


def scan_file(path: Path, root: Path, rules: Sequence[Rule], stats: Optional[ScanStats] = None,
              inline_suppress: bool = True) -> List[Hotspot]:
    lang = detect_language(path)
    applicable = [r for r in rules if r.applies_to(lang)]
    if not applicable:
        return []
    text = _read_text(path, stats)
    if text is None:
        return []
    rel = path.relative_to(root).as_posix()
    lines = text.splitlines()
    starts = _line_starts(lines)

    found: List[Hotspot] = []
    for rule in applicable:
        if any(p.search(rel) for p in rule.path_not):
            continue
        for idx, column in _rule_matches(rule, text, lines, starts):
            hotspot = _hotspot(rule, rel, idx + 1, column, lines[idx])
            if not (inline_suppress and _suppressed(lines, idx, rule)):
                found.append(hotspot)
            elif stats is not None:
                stats.suppressed.append(hotspot)
    return found


def load_baseline(path: Optional[str]) -> Set[str]:
    if not path or not Path(path).is_file():
        return set()
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return set(data.get("fingerprints", []))


def scan(root: str, rules: Sequence[Rule], baseline: Optional[str] = None,
         min_severity: str = "info", use_git: bool = True, stats: Optional[ScanStats] = None,
         inline_suppress: bool = True) -> List[Hotspot]:
    root_path = Path(root).resolve()
    ignore = load_ignore(root_path)
    known = load_baseline(baseline)
    floor = severity_rank(min_severity)

    def wanted(h: Hotspot) -> bool:
        return h.fingerprint not in known and severity_rank(h.severity) >= floor

    targets = [root_path] if root_path.is_file() else iter_files(root_path, ignore, use_git, stats)
    base = root_path.parent if root_path.is_file() else root_path
    results = [h for f in targets for h in scan_file(f, base, rules, stats, inline_suppress) if wanted(h)]
    if stats is not None:
        stats.suppressed[:] = sorted((h for h in stats.suppressed if wanted(h)), key=_by_severity)
    return sorted(results, key=_by_severity)
