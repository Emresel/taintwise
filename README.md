# codesieve

**Run your code through a security sieve.**

codesieve is an open-source static application security testing (SAST) kit with
two layers:

1. **A fast, deterministic pre-scan.** A zero-dependency Python engine with 46+
   rules across Python, JS/TS, Java/Kotlin, PHP, Go, Ruby, C#, Dockerfiles,
   GitHub Actions and Terraform. It runs in seconds, in CI, without an LLM, and
   emits SARIF.
2. **An LLM audit that verifies.** Agent skills for Claude Code (and any agent
   that reads `AGENTS.md`) map your attack surface, send parallel *hunters* down
   11 vulnerability playbooks, then send *skeptics* to try to disprove every
   finding. Only what survives goes into the report.

```
 your repo ──► pre-scan ──► map ──► hunters (parallel) ──► skeptics ──► REPORT.md
              hotspots.json  map.md   findings/*.json      verdicts     findings.sarif
```

## Why another SAST tool?

| | codesieve |
|---|---|
| **No copying your project around** | Install as a Claude Code plugin, or drop it into a repo with one command |
| **Deterministic + LLM** | Pattern rules give coverage and speed; agents give data-flow reasoning |
| **Adversarial verification** | A skeptic pass tries to reject each finding (sanitizers, auth middleware, unreachable code) |
| **Structured output** | Agents write JSON; the report is rendered by code, so it is consistent every time |
| **CI-ready** | GitHub Action, SARIF upload, `--fail-on`, baselines, inline `sieve-ignore` |
| **Diff mode** | Audit only what a branch or PR changed |
| **Modern classes** | Prompt injection & LLM-output sinks, CI pwn-requests, IaC exposure |

## Quick start

### Option A — Claude Code plugin

```bash
claude plugin marketplace add Emresel/codesieve
```

```bash
claude plugin install codesieve@codesieve
```

Then, inside any project:

```
/codesieve:scan            # full audit
/codesieve:scan diff       # only this branch's changes
/codesieve:scan quick      # verify pre-scan hotspots only
```

### Option B — install into a project (Claude Code, Codex, Cursor, OpenCode, …)

```bash
curl -fsSL https://raw.githubusercontent.com/Emresel/codesieve/main/install.sh | bash -s -- /path/to/project
```

This adds `.claude/` and `.agents/` folders (skills, agents, engine) and an
`AGENTS.md`. Use `--claude` or `--agents` to install only one. Then ask your agent:
*"run a codesieve security audit"*.

### Option C — pre-scan only (no LLM)

```bash
pipx install git+https://github.com/Emresel/codesieve
```

```bash
codesieve scan .
```

## The pre-scan CLI

```bash
codesieve scan [path]                     # colored text output
codesieve scan . -f sarif -o out.sarif    # text | json | sarif | md
codesieve scan . --out-dir .sieve -q      # writes hotspots.{json,md,sarif}
codesieve scan . --fail-on high           # exit 1 if any high/critical hotspot
codesieve scan . --min-severity medium
codesieve baseline .                      # accept current hotspots -> .sieve-baseline.json
codesieve scan . --baseline .sieve-baseline.json   # report only new ones
codesieve rules                           # list rules
codesieve report .sieve                   # render agent findings into REPORT.md + SARIF
```

- Respects `.gitignore` in git repos (use `--no-git` to walk everything).
- Skip paths with a `.sieveignore` file (glob per line).
- Suppress a line with a `sieve-ignore` comment, or the next line with `sieve-ignore-next-line`.
- Secrets are redacted in all output.
- Add your own rules with `--rules my-rules.json` (same format as [`codesieve/rules/`](codesieve/rules)).

**Hotspots are leads, not verdicts.** Pattern matching cannot see data flow; the
LLM audit is what turns a hotspot into a finding (or throws it away).

## GitHub Action

```yaml
jobs:
  codesieve:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: Emresel/codesieve@main
        id: sieve
        with:
          fail-on: high          # optional
          # baseline: .sieve-baseline.json
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: ${{ steps.sieve.outputs.sarif-file }}
          category: codesieve
```

A Markdown summary is added to the job page; results appear under
**Security → Code scanning**.

## What it covers

| Playbook | Classes |
|---|---|
| injection | SQL, NoSQL, OS command, eval, SSTI, LDAP/XPath, prototype pollution |
| xss | Reflected, stored, DOM, unsafe Markdown/HTML rendering |
| ssrf | Server-side requests, webhooks, open redirects |
| files | Path traversal, file upload, XXE, zip slip |
| authn | Sessions, JWT, password reset, OAuth/OIDC, CSRF, MFA |
| authz | IDOR/BOLA, missing auth, function-level authz, mass assignment, tenancy |
| secrets-crypto | Hard-coded secrets, weak crypto/randomness, TLS, debug/CORS config |
| deserialization | pickle, YAML, Java/.NET/PHP/Ruby object deserialization |
| logic | Trusting client values, workflow bypass, race conditions, webhooks |
| ai | Prompt injection impact, LLM output to sinks, agent tool abuse |
| supply-chain | GitHub Actions, Dockerfiles, IaC, install scripts |

## Output

Everything lands in `.sieve/` in the audited project (add it to `.gitignore`):

| File | Contents |
|---|---|
| `hotspots.{json,md,sarif}` | Pre-scan leads |
| `map.md` | Stack, entry points, auth model, sinks |
| `findings/<playbook>.json` | Hunter findings with skeptic verdicts ([schema](docs/finding-schema.md)) |
| `REPORT.md` | Final report, ranked by severity, with data flow, PoC and fix |
| `findings.json` / `findings.sarif` | Machine-readable final findings |

## Repository layout

```
codesieve/            Python engine (stdlib only) + rules/*.json
skills/sieve-audit/   Orchestrator skill + playbooks/
agents/               sieve-hunter, sieve-skeptic subagents
commands/scan.md      /codesieve:scan
.claude-plugin/       Plugin + marketplace manifests
action.yml            GitHub Action
install.sh            Per-project installer
tests/                Unit tests + vulnerable/safe fixtures
```

## Contributing

New rules and playbook improvements are welcome. Every new rule needs a positive
case in `tests/fixtures/vulnapp` and must stay silent on `tests/fixtures/safeapp`.

```bash
python3 -m unittest discover -s tests -t . -v
```

## Disclaimer

codesieve helps find vulnerabilities; it does not prove their absence. Only scan
code you are authorized to test. Findings produced by language models can be wrong.
Review them before acting.

## License

[MIT](LICENSE) © Emre Sel
