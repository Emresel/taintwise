# Running reviews

## Install

**Claude Code plugin** (recommended):

```
/plugin marketplace add Emresel/taintwise
/plugin install taintwise@taintwise
```

To update later: `/plugin marketplace update taintwise`.

**Any agent, one project at a time** (macOS, Linux, Windows; Python 3.9+):

```bash
pipx install git+https://github.com/Emresel/taintwise
```

```bash
cd /path/to/project
taintwise init
```

`taintwise init` adds `.claude/` and `.agents/` folders with the review instructions
and the scanner, adds a short section to `AGENTS.md` (it never replaces an existing
one), and keeps `.taintwise/` out of git. Use `--claude` or `--agents` to install only
one. To update: `pipx upgrade taintwise`, then run `taintwise init` again.

Without Python on macOS or Linux, the shell installer does the same:

```bash
curl -fsSL https://raw.githubusercontent.com/Emresel/taintwise/main/install.sh | bash -s -- /path/to/project
```

**Agent support:** tested with Claude Code. Codex, Cursor, OpenCode, Gemini CLI and
others read the same instructions via `AGENTS.md`; agents that cannot start
subagents run the stages one after another, which is slower.

## Modes

| Mode | Claude Code | Other agents — say | Use it for |
|---|---|---|---|
| full | `/taintwise:scan` | "run a taintwise security audit" | A complete review |
| diff | `/taintwise:scan diff` | "taintwise audit of my branch changes" | Changes on your branch compared with `main`, before opening a PR |
| quick | `/taintwise:scan quick` | "quick taintwise scan" | Large repositories or a fast first look; only checks what the scanner flagged |
| recheck | `/taintwise:scan recheck` | "re-check the taintwise findings" | After fixing, to confirm the findings are gone |

You can add instructions after the mode, for example
`/taintwise:scan full only the payments service`.

## Before you start

- Open your agent in the project's root folder.
- The review never edits your source files. Its output goes to `.taintwise/`, which is
  kept out of git automatically.
- Very large monorepos: review one service at a time.
- If the review stops (closed window, usage limit), run the same command again.
  Finished stages are skipped. `taintwise status` shows how far it got.

## Reading the report

Open `.taintwise/REPORT.md`. [Example.](example-report.md)

- **Executive summary** — start here. It names the overall risk and the fixes to do first.
- **Vulnerability index** — one row per finding with its ID (`TW-…`), severity,
  verdict and file location.
- **Findings** — grouped by severity. Each one has:
  - *Entry point* — the request or event that reaches the code
  - *Source → sink* and *data flow* — the path from user input to the dangerous operation
  - *Impact / exploitation* — who can exploit it and what they gain
  - *Proof of concept* — a safe, non-destructive example
  - *How to verify* — steps to confirm it on a running test instance
  - *Fix* — the concrete code change
  - *Skeptic review* — what the challenge stage checked
- **Coverage** — every check, whether it ran or was skipped and why, how many locations
  were found and how many were examined in depth.

**Verdicts:** *confirmed* means the full path was read in the code. *likely* means one
detail depends on your runtime configuration. *needs-review* means something outside
the repository (a gateway, identity provider, cloud setting) decides it.

**Chains:** a finding marked as a chain combines several smaller issues into one
realistic attack. Fixing any link breaks the chain.

## Fixing

```
/taintwise:fix
```

Or tell another agent: "fix the taintwise findings".

By default it proposes the confirmed critical and high findings and waits for you to
confirm or change the selection. For each finding it:

1. Re-reads the code to make sure the issue is still there.
2. Applies the smallest fix that removes the root cause.
3. Adds a test that fails before the fix and passes after it.
4. Runs your tests.

Then it re-checks the findings. You can choose findings by ID or severity:
`/taintwise:fix TW-1A2B3C4D` or `/taintwise:fix high`.

For leaked secrets, the fix removes the secret from the code, but you still need to
**revoke and replace the secret** with the provider. Changing the code alone does not
make a leaked secret safe.

## Sharing results

- `REPORT.md` is self-contained Markdown: paste it into a ticket, a wiki or a PR.
- Upload `findings.sarif` to GitHub (Security → Code scanning) or any SARIF viewer.
- `findings.json` is for scripts and dashboards ([format](finding-schema.md)).

## Cost and time

Reference: a ~250-file production app (TypeScript API + Swift iOS app), full mode,
used 18 helper agents, about 1.8M tokens and about 15 minutes. Cost scales with the
size of the attack surface, not just file count. Use `diff` for everyday work.

## Troubleshooting

| Problem | What to do |
|---|---|
| `/taintwise:scan` is not recognised | Run `/plugin install taintwise@taintwise` and restart Claude Code |
| "python3: command not found" | The review still works, but without the scanner. To get it, install Python 3.9 or newer |
| The review stopped halfway | Run the same command again |
| A finding is wrong | Run `/taintwise:scan recheck` with a note, or [report it](https://github.com/Emresel/taintwise/issues/new/choose) so the check can be improved |
| My project already has `AGENTS.md` / `CLAUDE.md` | Nothing to do: the plugin uses neither, and the installer appends to `AGENTS.md` instead of replacing it |
