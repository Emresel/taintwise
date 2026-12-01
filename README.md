# taintwise

**Trace the taint. Prove the bug.**

taintwise is an open-source static application security testing (SAST) toolkit
that combines a fast deterministic scanner with LLM agents that trace data flow
and argue with each other before anything is reported.

```
 your repo
   │
   ├─ 1. pre-scan ────────── 57 pattern rules, seconds, no LLM      → hotspots.{json,md,sarif}
   ├─ 2. map ─────────────── stack, route matrix, threat model       → map.md
   ├─ 3. plan ────────────── pick from 27 playbooks, log skips       → plan.json
   ├─ 4. scouts (parallel) ─ find candidate sites per playbook       → candidates/*.json
   ├─ 5. hunters (batched) ─ trace source → sink, write PoCs         → findings/*.json
   ├─ 6. skeptics ────────── try to disprove every finding; chains   → verdicts in place
   └─ 7. report ──────────── rendered by code, not by the model      → REPORT.md · findings.sarif
```

## Highlights

- **Zero-copy install.** Claude Code plugin, or a one-line installer for any repo.
  Works with Claude Code, Codex, Cursor, OpenCode and other `AGENTS.md`-aware agents.
- **Two layers.** A stdlib-only Python engine (CI-friendly, SARIF, baselines,
  `--fail-on`) feeds an LLM audit that reasons about data flow and business rules.
- **Scout → hunter → skeptic.** Cheap scouts maximize recall, hunters trace small
  batches (3–5 sites) in parallel, skeptics try to reject each result. Only what
  survives reaches the report, with a verdict (`confirmed` / `likely` / `needs-review`).
- **Attack chains.** The orchestrator links findings (open redirect + OAuth,
  SSRF + metadata, XSS + missing CSRF…) into chained findings.
- **Deterministic report.** Agents write JSON to a schema; the engine validates,
  de-duplicates, assigns stable IDs, and renders Markdown + SARIF with an executive
  summary, vulnerability index, per-finding data flow, PoC, dynamic-test steps,
  fix, skeptic notes, and a **coverage appendix** (what ran, what was skipped, why).
- **Modes.** `full`, `quick`, `diff` (only a branch/PR), `recheck` (after fixes).
  Resumable: finished stages are skipped on re-run (`taintwise status`).
- **Fix, too.** `taintwise-fix` remediates chosen findings with a regression test
  each, then rechecks.

## Coverage

27 playbooks, each with "it is / it is not" definitions, per-framework
vulnerable vs. safe patterns, recon searches, verification steps, dynamic tests
and severity guidance.

| Group | Playbooks |
|---|---|
| Injection | SQL injection · NoSQL injection · OS command & code injection (RCE) · SSTI · Unsafe deserialization · GraphQL injection & API security · LDAP/XPath/CRLF/host-header/log/prototype-pollution/CSV injection |
| Client-side & web | XSS (reflected, stored, DOM, Markdown) · CSRF & CORS · Open redirect |
| Server-side requests & files | SSRF · XXE · Path traversal, LFI & zip slip · Insecure file upload |
| Access control | IDOR/BOLA · Missing authentication & function-level authz · Mass assignment & data over-exposure |
| Identity | Authentication, sessions, account recovery, OAuth/OIDC/SAML, MFA · JWT |
| Secrets & crypto | Hard-coded/exposed secrets (client-shipped vs backend) · Cryptographic failures & TLS |
| Logic | Business logic (13 categories: price, coupons, refunds, subscriptions, transfers…) · Race conditions & TOCTOU |
| Platform | LLM & agent security (OWASP LLM Top 10) · Mobile (iOS/Android) · CI/CD & supply chain · Info disclosure & misconfiguration · Application-level DoS |

Languages for the pre-scan: Python, JavaScript/TypeScript, Java/Kotlin, PHP, Go,
Ruby, C#, Swift, plus Dockerfiles, GitHub Actions, Terraform, plist and Android
manifests. The LLM stage reads any language.

## Install

### Claude Code plugin

```bash
claude plugin marketplace add Emresel/taintwise
```

```bash
claude plugin install taintwise@taintwise
```

Then in any project:

```
/taintwise:scan              full audit
/taintwise:scan diff         only this branch's changes
/taintwise:scan quick        verify pre-scan hotspots only
/taintwise:scan recheck      re-verify findings after fixes
/taintwise:fix               fix confirmed critical/high findings with tests
```

### Any project, any agent

```bash
curl -fsSL https://raw.githubusercontent.com/Emresel/taintwise/main/install.sh | bash -s -- /path/to/project
```

Installs into `.claude/` and `.agents/` (skills, agents, engine) and adds an
`AGENTS.md` section. Use `--claude` or `--agents` to install only one. Then ask
your agent: *"run a taintwise security audit"*.

### Scanner only (no LLM)

```bash
pipx install git+https://github.com/Emresel/taintwise
```

```bash
taintwise scan .
```

## CLI

```bash
taintwise scan [path]                        # colored text
taintwise scan . -f sarif -o out.sarif       # text | json | sarif | md
taintwise scan . --out-dir .taintwise -q     # hotspots.{json,md,sarif}
taintwise scan . --fail-on high              # exit 1 at/above severity
taintwise scan . --min-severity medium
taintwise baseline .                         # accept current hotspots
taintwise scan . --baseline .taintwise-baseline.json
taintwise rules                              # list rules
taintwise status                             # audit stages done (resume)
taintwise report .taintwise --strict         # render agent findings
```

- Respects `.gitignore` in git repos (`--no-git` walks everything).
- `.taintwiseignore`: one glob per line to skip paths.
- Inline: `taintwise-ignore` on a line, or `taintwise-ignore-next-line` above it.
- Secrets are redacted in all output.
- Custom rules: `--rules my-rules.json` (format: [`taintwise/rules/`](taintwise/rules)).

Hotspots are **leads, not verdicts** — pattern matching cannot see data flow.

## GitHub Action

```yaml
jobs:
  taintwise:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: Emresel/taintwise@main
        id: taintwise
        with:
          fail-on: high            # optional
          # baseline: .taintwise-baseline.json
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: ${{ steps.taintwise.outputs.sarif-file }}
          category: taintwise
```

## Output

Everything goes to `.taintwise/` in the audited project (git-ignored):

| File | Contents |
|---|---|
| `hotspots.{json,md,sarif}` | Pre-scan leads, each routed to a playbook |
| `map.md` | Stack, route matrix, auth model, sinks, trust boundaries, sensitive data, business assets |
| `plan.json` | Playbooks selected and skipped (with reasons) |
| `candidates/<playbook>.json` | Scout results |
| `findings/<playbook>-b<N>.json` | Hunter findings + skeptic verdicts ([schema](docs/finding-schema.md)) |
| `summary.md` | Executive summary |
| `REPORT.md` | Final report |
| `findings.json` / `findings.sarif` | Machine-readable results + coverage |

## Repository layout

```
taintwise/                  engine (stdlib only) + rules/*.json
skills/taintwise-audit/     orchestrator skill + playbooks/ (27 + severity guide)
skills/taintwise-fix/       remediation skill
agents/                     taintwise-scout, taintwise-hunter, taintwise-skeptic
commands/                   /taintwise:scan, /taintwise:fix
.claude-plugin/             plugin + marketplace manifests
action.yml                  GitHub Action
install.sh                  per-project installer
tests/                      unit tests + vulnerable/safe fixtures
```

## Contributing

Rules: every new rule needs a `playbook`, a positive case in
`tests/fixtures/vulnapp`, and must stay silent on `tests/fixtures/safeapp`.
Playbooks: keep the structure (is / is not, stack reference, recon, gate, verify,
dynamic test, severity).

```bash
python3 -m unittest discover -s tests -t . -v
```

## Disclaimer

taintwise helps find vulnerabilities; it cannot prove their absence. Scan only
code you are authorized to test. LLM-produced findings can be wrong — review them.

## License

[MIT](LICENSE) © Emre Sel
