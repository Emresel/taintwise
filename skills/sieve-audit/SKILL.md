---
name: sieve-audit
description: >-
  Security-audit (SAST) the current codebase with codesieve: a deterministic
  pattern pre-scan, an architecture map, parallel vulnerability hunters per
  playbook, an adversarial skeptic pass that tries to disprove every finding,
  and a merged report (Markdown + SARIF). Use when the user asks to scan,
  audit, pentest, security-review or "find vulnerabilities" in their code, or
  to check only the changes on a branch. Modes: quick, full, diff.
---

# codesieve audit

You are running a static security audit. The goal is **few, real, well-evidenced
findings** — not a long list of maybes. Every reported issue must have a concrete
source → sink path you read in the code, and must survive a skeptic who tries to
prove it is not exploitable.

All output goes to `.sieve/` in the project root. Do not modify project source
files during an audit.

## 0. Pick the mode

Read the user's request (and any argument passed to the command):

| Mode | When | Scope |
|---|---|---|
| `quick` | "quick scan", CI-style check, very large repos | Pre-scan hotspots only, verified |
| `full` (default) | "audit", "scan", "find vulnerabilities" | Map + every relevant playbook |
| `diff` | "check my changes / this PR / this branch" | Files changed vs the base branch, plus code they call |

For `diff`: find the base with `git merge-base HEAD origin/HEAD` (fall back to `main`,
then `master`) and list files with `git diff --name-only <base>...HEAD` plus uncommitted
changes. Restrict hunting to those files and their direct callers/callees.

If `.sieve/REPORT.md` already exists, ask whether to start over or only re-check
earlier findings (re-check = re-run the skeptic pass on `.sieve/findings.json`).

## 1. Pre-scan (deterministic, seconds)

Locate the engine. This skill's base directory is given to you when the skill loads;
the engine sits two levels up:

```bash
PYTHONPATH="<skill base dir>/../.." python3 -m codesieve scan . --out-dir .sieve -q
```

If that fails, try `codesieve scan . --out-dir .sieve -q` (pip/pipx install). If Python
is unavailable, skip this step and note it in the report — the hunters will do the
recon themselves.

This writes `.sieve/hotspots.json` (pattern hits: **leads, not findings**). Add
`.sieve/` to the project's `.gitignore` if it is not ignored yet, and tell the user.

## 2. Map the attack surface

Write `.sieve/map.md` yourself (do not delegate; keep it under ~150 lines):

- **Stack:** languages, frameworks, DB/ORM, template engine, auth library, hosting hints.
- **Entry points:** HTTP routes (method + path + handler file:line), GraphQL resolvers,
  WebSocket handlers, queue consumers, CLI args, cron jobs, webhooks, file parsers.
- **Auth model:** how identity is established, where authorization is enforced
  (middleware vs per-handler), tenant/ownership model.
- **Trust boundaries & sinks:** DB, shell, filesystem, outbound HTTP, templates,
  deserializers, LLM calls, redirects.
- **Out of scope:** tests, fixtures, examples, generated and vendored code.

Use Glob/Grep to find route registrations and framework conventions rather than
reading every file.

## 3. Choose playbooks

Playbooks live in `playbooks/` next to this file. Pick the ones relevant to the map
(skip e.g. `ai.md` when there are no LLM calls, `supply-chain.md` when there is no CI,
Dockerfile or IaC). `quick` mode uses only the playbooks whose categories appear in
`hotspots.json`.

| Playbook | Covers |
|---|---|
| `injection.md` | SQL, NoSQL, OS command, code eval, SSTI, LDAP/XPath, prototype pollution |
| `xss.md` | Reflected, stored, DOM XSS; unsafe markdown/HTML rendering |
| `ssrf.md` | Server-side requests, webhooks, URL fetchers, open redirects |
| `files.md` | Path traversal, file upload, XXE, zip slip |
| `authn.md` | Login, sessions, JWT, password reset, OAuth/OIDC, CSRF, MFA |
| `authz.md` | IDOR/BOLA, missing auth, function-level authz, mass assignment, multi-tenant leaks |
| `secrets-crypto.md` | Hard-coded secrets, weak crypto, randomness, TLS |
| `deserialization.md` | Unsafe deserialization and object binding |
| `logic.md` | Business logic, race conditions, money/quantity math, workflow bypass |
| `ai.md` | Prompt injection, LLM output to sinks, agent tool abuse, data exfiltration |
| `supply-chain.md` | CI workflows, Dockerfiles, IaC, dependency and install scripts |

## 4. Hunt (parallel)

Launch one **`sieve-hunter`** subagent per chosen playbook, all in a single message
so they run in parallel. If the `sieve-hunter` agent type is unavailable, use a
general-purpose subagent and paste the hunter instructions from
`agents/sieve-hunter.md` (or `../../agents/sieve-hunter.md`). Each prompt contains:

1. The absolute path of the playbook file to follow.
2. The mode and file scope (all files, or the diff list).
3. Paths to `.sieve/map.md` and `.sieve/hotspots.json` (the hunter filters hotspots by
   its playbook's categories).
4. The output path: `.sieve/findings/<playbook-name>.json`.

For very large repos, split a playbook across several hunters by directory.

## 5. Challenge (skeptic pass)

When all hunters are done, read every `.sieve/findings/*.json`. Launch **`sieve-skeptic`**
subagents (batches of ~5 findings each, in parallel). The skeptic tries to *disprove*
each finding: framework auto-escaping, validation upstream, unreachable route, auth
middleware, type coercion, constant inputs, test-only code. It edits the finding's
`verdict` (`confirmed` / `likely` / `needs-review` / `rejected`), may lower
`severity`, and fills `skeptic_notes`. It writes back to the same file.

Never skip this step: it is what keeps the report trustworthy.

## 6. Report

```bash
PYTHONPATH="<skill base dir>/../.." python3 -m codesieve report .sieve --strict
```

This validates and merges findings into `.sieve/REPORT.md`, `.sieve/findings.json`
and `.sieve/findings.sarif`. If it reports malformed entries, fix the JSON and re-run.

Then give the user a short summary in chat: counts by severity, the top 3–5 findings
with `file:line`, and the path to `.sieve/REPORT.md`. Mention that
`.sieve/findings.sarif` can be uploaded to GitHub code scanning.

## Rules of evidence

- A finding needs: a reachable entry point, an attacker-controlled source, the
  propagation path, and a dangerous sink without an effective control in between.
- Quote real code locations (`path:line`) you have opened. Never invent line numbers.
- Severity reflects realistic impact *in this app* (see `playbooks/_severity.md`).
- Pattern hits in tests, fixtures, docs and dead code are not findings.
- Prefer one finding per root cause; list extra affected locations in its description.
