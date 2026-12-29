# Partial audit — 2026-12-29, Claude Code, vuln-bank (Flask)

[Commando-X/vuln-bank](https://github.com/Commando-X/vuln-bank) is a deliberately
vulnerable banking app. Its author publishes a list of 80 implemented weaknesses, so
the answer list is not ours. **The audit is incomplete and is not a headline result:**
two of twelve hunt batches were stopped by a safety classifier.

| | |
|---|---|
| taintwise | 0.6.0 |
| Agent | Claude Code, interactive session; each stage run by fresh subagents (43 in total) |
| Mode | full |
| Target | vuln-bank `125e859`, prepared copy (see below) |
| Wall-clock | about 18 min |
| Estimated API cost | not measured |
| Human input | orchestration by the session that prepared the copy; no input to the agents' decisions |

## Score against the author's list

| Area | Listed | Found | Partly | Missed |
|---|---|---|---|---|
| Authentication and authorization | 9 | 8 | 0 | 1 |
| Data security | 6 | 5 | 1 | 0 |
| Transactions | 6 | 5 | 0 | 1 |
| File operations | 7 | 4 | 0 | 3 |
| Session management | 4 | 4 | 0 | 0 |
| Client and server side | 4 | 4 | 0 | 0 |
| Virtual cards | 11 | 9 | 0 | 2 |
| Bill payments | 9 | 7 | 2 | 0 |
| Merchant API | 8 | 5 | 2 | 1 |
| AI support agent | 10 | 4 | 1 | 5 |
| GraphQL | 6 | 3 | 1 | 2 |
| **Total** | **80** | **58** | **7** | **15** |

Missed, in the stopped batches (8): SQL injection in customer login; broken
authorization, input validation, direct database access, context injection and
unauthorized data access in the AI agent; GraphQL depth limits and admin-scoped
analytics exposure.

Missed elsewhere (7):

- Path traversal and directory traversal: both were examined and dropped, because
  `secure_filename` and a numeric prefix are applied before the path is joined
  (`app.py:685`, `app.py:740`).
- No limit on transfers, unsafe file naming, no card transaction verification, no card
  activity monitoring, and raw card data accepted by the merchant API.

Partly found (7), with the finding that touches each:

- Plaintext user passwords (TW-FB616817) and plaintext merchant credentials
  (TW-DEEA31E0): exposure is reported, storage is not.
- Predictable bill reference numbers (TW-39E3A097) and authorization codes
  (TW-E3AAD453): mentioned inside another finding.
- Payment history of other users (TW-7C173501): reported as SQL injection through the
  token claim, not as an authorization flaw.
- Prompt injection (TW-585341EF): the unsafe system prompt is reported, the injection
  paths were not reviewed.
- SQL injection in GraphQL resolvers (TW-4AACEE56): only the stored-value path.

## Findings

118 findings: 18 critical, 43 high, 17 medium, 31 low, 9 info. Verdicts: 85 confirmed,
32 likely, 1 needs review. This includes 3 chains. The skeptic pass covered 116 findings
and rejected 1; the chains were written after it and were not challenged.

Files: [REPORT.md](REPORT.md) and [findings.json](findings.json), as generated.

## Not reviewed

Fifteen selected candidates have no outcome, so `taintwise hunt-check` fails for this
audit. They are neither findings nor cleared:

- login and registration: sqli-1, sqli-2, authn-11, authn-12, authn-14, crypto-1, exp-5
- AI agent and GraphQL: llm-1, llm-2, llm-3, llm-6, llm-10, graphql-1, sqli-23, sqli-24

## Caveats

- `REPORT.md` says 85 candidates were traced in depth and that a skeptic challenged each
  finding. Neither is exact: 70 were traced, and the 3 chains were not challenged.
- The author's list has no file or line, so matching findings to it was done by hand,
  after the findings were frozen. Several entries overlap. `score.py` was not used.
- The copy had comments, docstrings, docs, tests and the OpenAPI file removed and the
  project renamed "Acme Bank". A few jokes in the HTML templates still named
  vulnerability classes. Line numbers match the original for unchanged files.
- The project is public and may be in the model's training data.
- Findings come from reading code. Nothing was run, and false positives were not
  measured beyond the skeptic pass.
