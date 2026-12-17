# Scanner, CI and configuration

The scanner is the fast, deterministic part of taintwise. It needs only Python 3.9 or
newer and has no dependencies. It runs locally, makes no network calls, and finishes
in seconds.

The scanner matches patterns. It cannot follow data through your code, so some of
what it reports will turn out to be safe. In a full review, the AI stages check every
hotspot before anything reaches the report.

## Install

```bash
pipx install git+https://github.com/Emresel/taintwise
```

Or without installing, from a clone:

```bash
PYTHONPATH=/path/to/taintwise python3 -m taintwise scan .
```

## Commands

| Command | What it does |
|---|---|
| `taintwise scan .` | Scan the current folder and print results |
| `taintwise scan . -f sarif -o results.sarif` | Write SARIF (also `json`, `md`, `text`) |
| `taintwise scan . --min-severity medium` | Hide low and info results |
| `taintwise scan . --fail-on high` | Exit with code 1 if anything high or critical is found |
| `taintwise baseline .` | Accept everything found now; later scans only report new issues |
| `taintwise scan . --baseline .taintwise-baseline.json` | Scan, ignoring accepted issues |
| `taintwise rules` | List all rules |
| `taintwise status` | Show how far a review has progressed |
| `taintwise report .taintwise` | Rebuild the review report from its data |
| `taintwise init` | Add the AI review to a project (see [Running reviews](audit.md)) |

Exit codes: `0` success · `1` `--fail-on` threshold reached · `2` invalid review data
(`report --strict`).

## GitHub Actions

```yaml
name: security
on: [push, pull_request]
permissions:
  contents: read
jobs:
  taintwise:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v7
      - uses: Emresel/taintwise@v0.4.0
        id: taintwise
        with:
          fail-on: high
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: ${{ steps.taintwise.outputs.sarif-file }}
          category: taintwise
```

Results appear under **Security → Code scanning** and in the job summary.

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | Folder to scan |
| `fail-on` | (empty) | Fail the job at or above this severity |
| `min-severity` | `low` | Ignore results below this severity |
| `baseline` | (empty) | Baseline file of accepted results |
| `sarif-file` | `taintwise.sarif` | Where to write the SARIF report |

**Adding it to an existing project:** run `taintwise baseline .` once, commit
`.taintwise-baseline.json`, and set `baseline: .taintwise-baseline.json`. The build
then fails only on new issues. As you fix old ones, remove them from the file.

**Other CI systems:** install with `pipx`, then run
`taintwise scan . --fail-on high -f sarif -o taintwise.sarif`.

## Configuration

| To… | Do this |
|---|---|
| Skip files that git ignores | Nothing — this is the default (`--no-git` scans everything) |
| Skip folders or files | Create `.taintwiseignore` with one pattern per line, e.g. `generated/` or `**/*.pb.go` |
| Silence one line | Add a comment containing `taintwise-ignore` on that line |
| Silence the next line | Add a comment `taintwise-ignore-next-line` above it |
| Silence only some rules | `taintwise-ignore: cmdi-shell-exec, code-eval` (same for `-next-line`) |
| Ignore all markers (untrusted PRs) | `--no-inline-suppress`, or `inline-suppress: false` in the Action |
| Accept all current results | `taintwise baseline .` |
| Add company-specific rules | `taintwise scan . --rules our-rules.json` ([how to write rules](writing-rules.md)) |

Hidden hotspots are still reported: listed in `hotspots.md`, the JSON output and the job
summary. SARIF only counts them (`taintwise/inlineSuppressed` in the run properties),
because GitHub code scanning ignores SARIF suppressions and would open an alert for each. Text aimed at AI reviewers (`ai-reviewer-injection`) cannot
be silenced by a marker.

Always skipped: `node_modules`, `vendor`, virtual environments, minified files, lock
files, symlinks (they can point outside the repository) and non-regular files. `dist`,
`build`, `out`, `target`, `env` and `coverage` are scanned when git tracks them and
skipped otherwise. Files over 1 MB and binary files are skipped. Every skip is counted in
the output, so a clean result says what it did not read. Secrets are masked in all output.

## Supported languages

Python, JavaScript, TypeScript, Java, Kotlin, PHP, Go, Ruby, C#, Swift, and also
Dockerfiles, GitHub Actions workflows, Terraform, `.env` files, iOS plist files and
Android manifests. The AI review reads any language your agent can read.
