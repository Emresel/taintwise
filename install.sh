#!/usr/bin/env bash
# Install taintwise skills, agents and the scanner into a project, without the plugin system.
#
#   ./install.sh /path/to/project            # Claude Code (.claude/) + generic agents (.agents/)
#   ./install.sh /path/to/project --claude   # only .claude/
#   ./install.sh /path/to/project --agents   # only .agents/ + AGENTS.md (Codex, Cursor, OpenCode, ...)
#
# Remote one-liner:
#   curl -fsSL https://raw.githubusercontent.com/Emresel/taintwise/main/install.sh | bash -s -- .   # taintwise-ignore
set -euo pipefail

REPO_URL="https://github.com/Emresel/taintwise"
TARGET="${1:-.}"
MODE="${2:-both}"

if [ ! -d "$TARGET" ]; then
  echo "taintwise: target directory not found: $TARGET" >&2
  exit 1
fi
TARGET="$(cd "$TARGET" && pwd)"

# Locate the source: this checkout, or a temporary clone when piped from curl.
SRC=""
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "$(dirname "${BASH_SOURCE[0]}")/skills/taintwise-audit/SKILL.md" ]; then
  SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
else
  TMP="$(mktemp -d)"
  trap 'rm -rf "$TMP"' EXIT
  git clone --depth 1 --quiet "$REPO_URL" "$TMP/taintwise"
  SRC="$TMP/taintwise"
fi

install_into() {
  local base="$1"            # e.g. $TARGET/.claude
  mkdir -p "$base/skills" "$base/agents"
  rm -rf "$base/skills/taintwise-audit" "$base/skills/taintwise-fix" "$base/taintwise"
  cp -R "$SRC/skills/taintwise-audit" "$base/skills/taintwise-audit"
  cp -R "$SRC/skills/taintwise-fix" "$base/skills/taintwise-fix"
  cp "$SRC"/agents/taintwise-*.md "$base/agents/"
  # The skill finds the engine two levels above itself: <base>/taintwise
  mkdir -p "$base/taintwise"
  cp "$SRC"/taintwise/*.py "$base/taintwise/"
  cp -R "$SRC/taintwise/rules" "$base/taintwise/rules"
  echo "  installed -> ${base#$TARGET/}/"
}

echo "taintwise: installing into $TARGET"
ENGINE_BASE="$TARGET/.claude"; [ "$MODE" = "--agents" ] && ENGINE_BASE="$TARGET/.agents"
case "$MODE" in
  --claude) install_into "$TARGET/.claude" ;;
  --agents) install_into "$TARGET/.agents" ;;
  both|--both) install_into "$TARGET/.claude"; install_into "$TARGET/.agents" ;;
  *) echo "taintwise: unknown option $MODE" >&2; exit 1 ;;
esac

if [ "$MODE" != "--claude" ]; then
  if [ -f "$TARGET/AGENTS.md" ] && ! grep -q "taintwise" "$TARGET/AGENTS.md"; then
    printf '\n' >> "$TARGET/AGENTS.md"
    cat "$SRC/AGENTS.md" >> "$TARGET/AGENTS.md"
    echo "  appended taintwise section to AGENTS.md"
  elif [ ! -f "$TARGET/AGENTS.md" ]; then
    cp "$SRC/AGENTS.md" "$TARGET/AGENTS.md"
    echo "  created AGENTS.md"
  fi
fi

if GIT_DIR=$(git -C "$TARGET" rev-parse --git-dir 2>/dev/null); then
  case "$GIT_DIR" in /*) ;; *) GIT_DIR="$TARGET/$GIT_DIR" ;; esac
  mkdir -p "$GIT_DIR/info"
  if ! grep -qx '.taintwise/' "$GIT_DIR/info/exclude" 2>/dev/null; then
    echo '.taintwise/' >> "$GIT_DIR/info/exclude"
    echo "  ignored .taintwise/ (in .git/info/exclude)"
  fi
fi

cat <<MSG

Done. Open the project in your coding agent and ask:
  "run a taintwise security audit"        (Claude Code: /taintwise-audit)
Pre-scan only, no LLM:
  PYTHONPATH="$ENGINE_BASE" python3 -m taintwise scan "$TARGET"
MSG
