"""`taintwise init`: install the review skills, agents and engine into a project.

Cross-platform equivalent of install.sh. Assets are found next to the package
(source checkout) or in `<prefix>/share/taintwise` (pip/pipx install).
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path
from typing import List, Optional

from . import AUDIT_DIR

PKG_DIR = Path(__file__).resolve().parent
TARGETS = {"claude": ".claude", "agents": ".agents"}
SKILLS = ("taintwise-audit", "taintwise-fix")
GIT_TIMEOUT_SECONDS = 15


def asset_root() -> Optional[Path]:
    candidates = [PKG_DIR.parent, Path(sys.prefix) / "share" / "taintwise",
                  Path(sys.base_prefix) / "share" / "taintwise"]
    for c in candidates:
        if (c / "skills" / "taintwise-audit" / "SKILL.md").is_file():
            return c
    return None


def _copy_engine(dest: Path) -> None:
    if dest.exists():
        shutil.rmtree(dest)
    (dest / "rules").mkdir(parents=True)
    for f in PKG_DIR.glob("*.py"):
        shutil.copy2(f, dest / f.name)
    for f in (PKG_DIR / "rules").glob("*.json"):
        shutil.copy2(f, dest / "rules" / f.name)


def _install_into(base: Path, assets: Path) -> None:
    for skill in SKILLS:
        dest = base / "skills" / skill
        if dest.exists():
            shutil.rmtree(dest)
        shutil.copytree(assets / "skills" / skill, dest)
    (base / "agents").mkdir(parents=True, exist_ok=True)
    for f in (assets / "agents").glob("taintwise-*.md"):
        shutil.copy2(f, base / "agents" / f.name)
    # The skill finds the engine two levels above itself: <base>/taintwise
    _copy_engine(base / "taintwise")


def exclude_from_git(target: Path) -> Optional[str]:
    """Add the audit folder to the repository's local exclude file (never touches tracked files)."""
    try:
        git_dir = subprocess.run(["git", "-C", str(target), "rev-parse", "--git-dir"],
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True,
                                 timeout=GIT_TIMEOUT_SECONDS).stdout.decode().strip()
    except (OSError, subprocess.SubprocessError):
        return None
    exclude = (target / git_dir) / "info" / "exclude"  # an absolute git_dir replaces target
    exclude.parent.mkdir(parents=True, exist_ok=True)
    text = exclude.read_text(encoding="utf-8") if exclude.is_file() else ""
    entry = AUDIT_DIR + "/"
    if entry not in text.splitlines():
        sep = "\n" if text and not text.endswith("\n") else ""
        exclude.write_text(text + sep + entry + "\n", encoding="utf-8")
    return str(exclude)


def init(target: str = ".", only: Optional[str] = None) -> int:
    assets = asset_root()
    if assets is None:
        print("taintwise: cannot find the skill files. Reinstall with "
              "`pipx install --force taintwise`.", file=sys.stderr)
        return 1
    root = Path(target).resolve()
    if not root.is_dir():
        print("taintwise: folder not found: %s" % root, file=sys.stderr)
        return 1

    kinds: List[str] = [only] if only else ["claude", "agents"]
    print("taintwise: installing into %s" % root)
    for kind in kinds:
        _install_into(root / TARGETS[kind], assets)
        print("  installed  %s/" % TARGETS[kind])

    if "agents" in kinds:
        section = (assets / "AGENTS.md").read_text(encoding="utf-8")
        agents_md = root / "AGENTS.md"
        if not agents_md.exists():
            agents_md.write_text(section, encoding="utf-8")
            print("  created    AGENTS.md")
        elif "taintwise" not in agents_md.read_text(encoding="utf-8"):
            with agents_md.open("a", encoding="utf-8") as fh:
                fh.write("\n" + section)
            print("  updated    AGENTS.md (appended a taintwise section)")

    excluded = exclude_from_git(root)
    if excluded:
        print("  ignored    %s/ (in .git/info/exclude)" % AUDIT_DIR)

    print("")
    print("Done. Open this folder in your coding agent and ask:")
    print('  "run a taintwise security audit"')
    if "claude" in kinds:
        print("In Claude Code you can also type /taintwise-audit.")
    return 0
