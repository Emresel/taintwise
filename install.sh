#!/usr/bin/env bash
# Install codesieve skills, agents and the scanner into a project, without the plugin system.
#
#   ./install.sh /path/to/project            # Claude Code (.claude/) + generic agents (.agents/)
#   ./install.sh /path/to/project --claude   # only .claude/
#   ./install.sh /path/to/project --agents   # only .agents/ + AGENTS.md (Codex, Cursor, OpenCode, ...)
#
# Remote one-liner:
#   curl -fsSL https://raw.githubusercontent.com/Emresel/codesieve/main/install.sh | bash -s -- .   # sieve-ignore
set -euo pipefail

REPO_URL="https://github.com/Emresel/codesieve"
TARGET="${1:-.}"
MODE="${2:-both}"

if [ ! -d "$TARGET" ]; then
  echo "codesieve: target directory not found: $TARGET" >&2
  exit 1
fi
TARGET="$(cd "$TARGET" && pwd)"

# Locate the source: this checkout, or a temporary clone when piped from curl.
SRC=""
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "$(dirname "${BASH_SOURCE[0]}")/skills/sieve-audit/SKILL.md" ]; then
  SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
else
  TMP="$(mktemp -d)"
  trap 'rm -rf "$TMP"' EXIT
  git clone --depth 1 --quiet "$REPO_URL" "$TMP/codesieve"
  SRC="$TMP/codesieve"
fi

install_into() {
  local base="$1"            # e.g. $TARGET/.claude
  mkdir -p "$base/skills" "$base/agents"
  rm -rf "$base/skills/sieve-audit" "$base/codesieve"
  cp -R "$SRC/skills/sieve-audit" "$base/skills/sieve-audit"
  cp "$SRC/agents/sieve-hunter.md" "$SRC/agents/sieve-skeptic.md" "$base/agents/"
  # The skill finds the engine two levels above itself: <base>/codesieve
  mkdir -p "$base/codesieve"
  cp "$SRC"/codesieve/*.py "$base/codesieve/"
  cp -R "$SRC/codesieve/rules" "$base/codesieve/rules"
  echo "  installed -> ${base#$TARGET/}/"
}

echo "codesieve: installing into $TARGET"
ENGINE_BASE="$TARGET/.claude"; [ "$MODE" = "--agents" ] && ENGINE_BASE="$TARGET/.agents"
case "$MODE" in
  --claude) install_into "$TARGET/.claude" ;;
  --agents) install_into "$TARGET/.agents" ;;
  both|--both) install_into "$TARGET/.claude"; install_into "$TARGET/.agents" ;;
  *) echo "codesieve: unknown option $MODE" >&2; exit 1 ;;
esac

if [ "$MODE" != "--claude" ]; then
  if [ -f "$TARGET/AGENTS.md" ] && ! grep -q "codesieve" "$TARGET/AGENTS.md"; then
    printf '\n' >> "$TARGET/AGENTS.md"
    cat "$SRC/AGENTS.md" >> "$TARGET/AGENTS.md"
    echo "  appended codesieve section to AGENTS.md"
  elif [ ! -f "$TARGET/AGENTS.md" ]; then
    cp "$SRC/AGENTS.md" "$TARGET/AGENTS.md"
    echo "  created AGENTS.md"
  fi
fi

if [ -f "$TARGET/.gitignore" ] && ! grep -qx '.sieve/' "$TARGET/.gitignore"; then
  printf '\n.sieve/\n' >> "$TARGET/.gitignore"
  echo "  added .sieve/ to .gitignore"
fi

cat <<MSG

Done. Open the project in your coding agent and ask:
  "run a codesieve security audit"        (Claude Code: /sieve-audit)
Pre-scan only, no LLM:
  PYTHONPATH="$ENGINE_BASE" python3 -m codesieve scan "$TARGET"
MSG
