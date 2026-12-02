<p align="center">
  <img src="assets/icon.png" width="96" alt="taintwise logo">
</p>

<h1 align="center">taintwise</h1>

<p align="center"><b>Trace the taint. Prove the bug.</b><br>
Open-source static security testing (SAST) for coding agents — a fast deterministic scanner plus an LLM audit that traces data flow and argues with itself before reporting.</p>

<p align="center">
  <a href="https://github.com/Emresel/taintwise/actions/workflows/ci.yml"><img src="https://github.com/Emresel/taintwise/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT license"></a>
  <img src="https://img.shields.io/badge/python-3.9%2B-blue.svg" alt="Python 3.9+">
  <img src="https://img.shields.io/badge/dependencies-none-brightgreen.svg" alt="No dependencies">
</p>

---

taintwise has two layers you can use together or separately:

| Layer | What it is | Needs |
|---|---|---|
| **Scanner** | A stdlib-only Python engine with 57 rules for 10 languages plus Dockerfile, CI, IaC and mobile config files. Runs in seconds, emits SARIF, works in CI. | Python 3.9+ |
| **Audit** | Agent skills that map your attack surface, send *scouts*, *hunters* and *skeptics* through 28 vulnerability playbooks, and render a verified report. | Claude Code (recommended) or any agent that reads `AGENTS.md` |

```
 your repo
   │
   ├─ 1. pre-scan ─────────── 57 pattern rules, seconds, no LLM        → hotspots.{json,md,sarif}
   ├─ 2. map ──────────────── stack, route matrix, threat model         → map.md
   ├─ 3. plan ─────────────── pick from 28 playbooks, log skips         → plan.json
   ├─ 4. scouts (parallel) ── find candidate sites, maximize recall     → candidates/*.json
   ├─ 4b. triage ──────────── keep what can plausibly cause impact      → triage.json
   ├─ 5. hunters (parallel) ─ trace source → sink, write PoCs           → findings/*.json
   ├─ 6. skeptics ─────────── try to disprove every finding; chains     → verdicts in place
   └─ 7. report ───────────── rendered by code, not by the model        → REPORT.md · findings.sarif
```

## Contents

- [Quick start](#quick-start)
- [Running an audit](#running-an-audit)
- [Reading the report](#reading-the-report)
- [Fixing findings](#fixing-findings)
- [Scanner CLI](#scanner-cli)
- [CI / GitHub Action](#ci--github-action)
- [Configuration](#configuration)
- [What it covers](#what-it-covers)
- [Cost, time and privacy](#cost-time-and-privacy)
- [Limitations](#limitations)
- [FAQ](#faq)
- [Contributing](#contributing) · [Security](#security) · [License](#license)

## Quick start

### 1. Claude Code plugin (recommended)

Inside Claude Code:

```
/plugin marketplace add Emresel/taintwise
/plugin install taintwise@taintwise
```

Or from a terminal:

```bash
claude plugin marketplace add Emresel/taintwise
```

```bash
claude plugin install taintwise@taintwise
```

Then open any project and run:

```
/taintwise:scan
```

Update later with `claude plugin marketplace update taintwise`.

### 2. Install into a single project (any agent)

For Codex, Cursor, OpenCode, Gemini CLI or Claude Code without the plugin:

```bash
curl -fsSL https://raw.githubusercontent.com/Emresel/taintwise/main/install.sh | bash -s -- /path/to/project
```

Prefer to read the script first (recommended for any `curl | bash`):

```bash
git clone https://github.com/Emresel/taintwise && ./taintwise/install.sh /path/to/project
```

This copies the skills, agents and scanner into `.claude/` and `.agents/` in that
project and adds a section to `AGENTS.md`. Options: `--claude` or `--agents` to
install only one. Then ask your agent: **"run a taintwise security audit"**.

### 3. Scanner only (no LLM)

```bash
pipx install git+https://github.com/Emresel/taintwise
```

```bash
taintwise scan .
```

## Running an audit

| Command (plugin) | Plain-language request (any agent) | What happens |
|---|---|---|
| `/taintwise:scan` | "run a taintwise security audit" | Full audit of the repository |
| `/taintwise:scan diff` | "taintwise audit of my branch changes" | Only files changed vs the base branch, plus code they call — ideal before opening a PR |
| `/taintwise:scan quick` | "quick taintwise scan" | Verifies only pre-scan hotspots — cheapest, for large repos |
| `/taintwise:scan recheck` | "re-check the taintwise findings" | Re-verifies existing findings against current code (after fixes) |

You can add instructions after the mode, e.g. `/taintwise:scan full focus on the payments service`.

**Before you start**

- Run it from the project root. The audit **never modifies your source files**;
  everything goes to `.taintwise/`, which is excluded from git automatically
  (via `.git/info/exclude`).
- Audits are **resumable**: if a run stops, run the same command again and finished
  stages are skipped. `taintwise status` shows what is done.
- Large monorepos: point it at one service at a time ("audit only `services/api`").

## Reading the report

Open `.taintwise/REPORT.md`. It contains:

1. **Executive summary** — overall risk and the top fixes, in plain language.
2. **Vulnerability index** — every finding with severity, verdict and location.
3. **Findings** grouped by severity, each with entry point, source → sink data flow,
   impact, a non-destructive proof of concept, steps to verify on a running instance,
   a concrete fix, and the skeptic's review.
4. **Coverage appendix** — which playbooks ran or were skipped (and why), how many
   candidate sites were found and how many were traced in depth.

**Verdicts**

| Verdict | Meaning |
|---|---|
| `confirmed` | Every link from source to sink was read in code; no effective control in between |
| `likely` | Clear path, but one link depends on runtime config or data that is not in the repo |
| `needs-review` | Plausible, but key context lives outside the repo (gateway, IdP, infrastructure) |

Rejected candidates never appear in the report, but the header shows how many the
skeptics rejected. **Chained** findings combine smaller issues into a realistic attack
(e.g. an open redirect + OAuth = token theft).

Other outputs in `.taintwise/`:

| File | Use |
|---|---|
| `findings.sarif` | Upload to GitHub code scanning or any SARIF viewer |
| `findings.json` | Machine-readable findings + coverage ([schema](docs/finding-schema.md)) |
| `hotspots.*` | Raw pre-scan leads |
| `map.md` | Attack-surface map — useful on its own for threat modeling |

## Fixing findings

```
/taintwise:fix
```

or ask "fix the taintwise findings". By default it proposes all **confirmed critical
and high** findings and waits for you to adjust the selection. For each finding it
re-reads the code, applies a minimal root-cause fix, adds a regression test using your
project's test framework, and runs the tests. It then re-checks the findings
(`recheck` mode). Leaked secrets are flagged for **rotation** — removing them from
code is not enough.

You can also pass IDs or a severity: `/taintwise:fix TW-1A2B3C4D TW-5E6F7A8B` or
`/taintwise:fix medium`.

## Scanner CLI

The scanner is the deterministic first stage of the audit, and a standalone CI tool.

```bash
taintwise scan [path]                          # colored text output
taintwise scan . -f sarif -o taintwise.sarif   # formats: text | json | sarif | md
taintwise scan . --out-dir .taintwise -q       # writes hotspots.{json,md,sarif}
taintwise scan . --min-severity medium         # hide info/low
taintwise scan . --fail-on high                # exit 1 if any high/critical hotspot
taintwise baseline .                           # accept current hotspots
taintwise scan . --baseline .taintwise-baseline.json   # report only new ones
taintwise rules                                # list rules (add --json)
taintwise status                               # audit stages done (resume)
taintwise report .taintwise --strict           # render agent findings into REPORT.md + SARIF
```

Without installing: `PYTHONPATH=/path/to/taintwise python3 -m taintwise scan .`

Exit codes: `0` success, `1` threshold from `--fail-on` reached, `2` malformed
findings with `report --strict`.

> Hotspots are **leads, not verdicts**. Pattern matching cannot see data flow, so
> expect false positives from the scanner alone — that is what the audit stage is for.

## CI / GitHub Action

```yaml
name: taintwise
on: [push, pull_request]
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v7
      - uses: Emresel/taintwise@v0.2.0
        id: taintwise
        with:
          fail-on: high                         # optional: fail the job
          # min-severity: low                   # default
          # baseline: .taintwise-baseline.json  # optional: only new hotspots fail
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: ${{ steps.taintwise.outputs.sarif-file }}
          category: taintwise
```

Results appear under **Security → Code scanning**, and a summary is added to the job
page.

**Adopting on an existing codebase:** run `taintwise baseline .`, commit
`.taintwise-baseline.json`, and set `baseline:` in the action. Only new hotspots will
fail the build; remove fingerprints from the file as you fix them.

## Configuration

| Mechanism | Example | Effect |
|---|---|---|
| `.gitignore` | — | Ignored files are never scanned (use `--no-git` to walk everything) |
| `.taintwiseignore` | `generated/`<br>`**/*.pb.go` | Skip paths (one glob per line) |
| Inline | `eval(expr)  # taintwise-ignore` | Suppress hotspots on this line |
| Next line | `// taintwise-ignore-next-line` | Suppress hotspots on the following line |
| Baseline | `taintwise baseline .` | Accept all current hotspots |
| Custom rules | `taintwise scan . --rules my-rules.json` | Add your own rules ([format](docs/writing-rules.md)) |

Secrets are always redacted in output. Default skipped directories include
`node_modules`, `vendor`, `dist`, `build`, virtualenvs and `.taintwise`.

## What it covers

28 playbooks. Each defines what the class **is and is not**, vulnerable vs. safe
patterns per framework, recon searches, verification steps, a dynamic test, and
severity guidance.

| Group | Playbooks |
|---|---|
| Injection | SQL · NoSQL · OS command & code injection · SSTI · Unsafe deserialization · GraphQL (injection + API security) · LDAP / XPath / CRLF / Host header / log / prototype pollution / CSV |
| Client-side & web | XSS (reflected, stored, DOM, Markdown) · CSRF & CORS · Open redirect |
| Requests & files | SSRF · XXE · Path traversal, LFI & zip slip · Insecure file upload |
| Access control | IDOR / BOLA · Missing authentication & function-level authz · Mass assignment & over-exposure |
| Identity | Authentication, sessions, recovery, OAuth/OIDC/SAML, MFA · JWT |
| Secrets & crypto | Hard-coded and exposed secrets (client-shipped vs backend) · Cryptographic failures & TLS |
| Logic | Business logic (13 categories: pricing, coupons, refunds, subscriptions, transfers…) · Race conditions & TOCTOU |
| Platform | LLM & agent security (OWASP LLM Top 10) · Mobile (iOS / Android) · CI/CD & supply chain · Info disclosure & misconfiguration · Application-level DoS |

**Scanner languages:** Python, JavaScript/TypeScript, Java/Kotlin, PHP, Go, Ruby, C#,
Swift, plus Dockerfile, GitHub Actions, Terraform, `.env`, plist and Android manifests.
The audit stage reads any language your agent can read.

## Cost, time and privacy

**Scanner:** local, offline, typically a few seconds.

**Audit:** runs many subagents, so it costs real tokens. Reference point — a
production-style app with ~250 source files (TypeScript API + Swift iOS app), `full`
mode: **18 subagents, ~1.8M subagent tokens, ~15 minutes** wall-clock. Use `diff` for
day-to-day work and `quick` for large repos; scouts default to a smaller model.

**Privacy:** the scanner sends nothing anywhere. The audit runs inside your coding
agent, so your code is processed by whatever model provider that agent uses — the same
as any other agent task. taintwise itself makes no network calls and collects no
telemetry.

## Limitations

- **No tool proves absence of vulnerabilities.** A clean report means none were found,
  not that none exist.
- **LLM findings can be wrong.** The skeptic pass reduces false positives; it does not
  eliminate them. Review findings before acting, and use the dynamic-test steps.
- **Recall depends on triage.** Scouts over-collect and the orchestrator narrows the
  list; a dropped candidate is recorded in `triage.json` with a reason, so you can see
  what was not traced.
- **Static only.** No running app, no dependency CVE database — run `npm audit`,
  `pip-audit` or `osv-scanner` alongside it.
- **Only scan code you are authorized to test.**

## FAQ

**Does it change my code?** Never during an audit. Only `/taintwise:fix` edits code,
after you confirm which findings to fix.

**My project already has a `CLAUDE.md` / `AGENTS.md`.** That is fine. The plugin needs
neither; `install.sh` appends a section to an existing `AGENTS.md` instead of replacing it.

**Can I use a different model?** Yes. The skills are model-agnostic; stronger models
trace data flow better. In Claude Code, scouts request a smaller model by default and
hunters/skeptics inherit your session model.

**The audit stopped halfway.** Run the same command again; finished stages are skipped.

**How do I mark a false positive?** For scanner hotspots use `taintwise-ignore` or a
baseline. For audit findings, run `recheck` with a note, or open an issue with the
[false-positive template](https://github.com/Emresel/taintwise/issues/new/choose) so the
playbook can be improved.

## Contributing

Rules, playbooks and fixes are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).

```bash
python3 -m unittest discover -s tests -t . -v
```

## Security

Found a vulnerability in taintwise itself? Please report it privately — see
[SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE) © Emre Sel
