# Case study: first real-world review

The first full taintwise review ran on a production-style application before its
public launch. The application is not named and no exploitable details are included;
this page covers how the pipeline performed and what changed because of it.

## The target

- A location-based consumer app: native iOS client plus a TypeScript API on Postgres.
- ~250 tracked source files (~100 Swift, ~90 TypeScript, ~30 SQL migrations).
- Already security-conscious: parameterized SQL throughout, an escaping HTML helper
  for its admin page, pinned JWT algorithms, signed media URLs, advisory locks on
  hot paths, and an earlier review by another AI-based SAST tool.

## The run

| Stage | Result |
|---|---|
| Pre-scan | 35 hotspots in seconds (7 high). The only "SQL injection" hotspot was a false positive: a helper interpolating a constant placeholder |
| Map | Route matrix of ~60 endpoints, auth model, sensitive-data inventory |
| Plan | 19 checks selected, 9 skipped with reasons (no GraphQL, no XML, no LLM features, …) |
| Scouts (6 agents) | 285 candidate locations |
| Triage | 73 selected for tracing in 8 themed batches; 212 dropped with a recorded reason |
| Hunters (8 agents) | 21 findings; the admin-surface batch returned 0 after confirming every defence in code |
| Skeptics (4 agents) | 1 duplicate merged, 2 severities lowered, 1 raised, 2 file/line corrections, 1 proof of concept corrected |
| Chains | 2 medium location-privacy findings combined into 1 high-severity attack chain |

Cost: 18 subagents, ~1.8M subagent tokens, ~15 minutes wall-clock.

## What it found

| Severity | Count | Themes |
|---|---|---|
| High | 1 | Attack chain: two location-privacy weaknesses that, combined, reveal where and when a specific user starts their walks |
| Medium | 4 | The two parts of that chain; two memory-exhaustion issues confirmed against the installed library versions (unbounded multipart fields, 100 MiB WebSocket frames) |
| Low | 12 | Session lifecycle (refresh-token reuse detection expiring, rotation race, notifications after suspension), business-logic abuse (allowance reset, moderation abuse, badge persistence, timezone-based streaks), configuration (environment-dependent sandbox acceptance, signed URLs in logs, CI permissions) |
| Info | 4 | Hardening notes |

No injection, XSS, SSRF, path-traversal or authentication-bypass issue survived
verification. That matched the codebase: those defences were present and the hunters
cited them.

## Compared with the earlier review

The earlier tool reported 6 findings on an older commit, all business-logic. Three
overlapped with taintwise (both location-privacy issues and the moderation abuse);
taintwise additionally chained the two location issues. taintwise found the session,
resource-exhaustion, race-condition and configuration issues, which belong to checks
the other tool does not have. It **missed** one reward-abuse issue the other tool
reported: a scout had listed it, but triage dropped it.

The comparison is indicative only — the two runs were on different commits, and some
of the earlier findings had been fixed in between.

## What changed in taintwise because of this run

| Observation | Change |
|---|---|
| One scout per check was wasteful on a mid-sized repo | Scouts group 2–4 related checks for repos under ~500 files |
| 285 candidates is too many to trace one by one | New triage stage with recorded reasons (`triage.json`) |
| Per-check hunter batches re-read the same files | Themed batches across checks |
| The report hid how much was examined | Coverage table shows candidates found vs. traced per check |
| Writing `.taintwise/` to `.gitignore` modified a tracked file | Use `.git/info/exclude` instead |
| Triage dropped a real issue as "low impact" | Logic-check drops now need cited code evidence (enforced by `taintwise triage-check`); everything else is deferred to a new **sweep** stage |

## Follow-up: re-running triage under the new rules

The 9 business-logic and race-condition candidates the first triage had dropped
without evidence were deferred and given to one sweeper agent (smaller model,
~2 minutes, ~120K tokens):

| Outcome | Count | Notes |
|---|---|---|
| Cleared with evidence | 5 | Each cites the lock, ownership query or constraint that prevents it (`path:line`) |
| New findings | 4 | **The reward-abuse issue that had been missed** (confirmed, low); a verification-approval timing gap that the earlier tool had also listed for review; an ordering duplicate of an existing finding; an info-level crash-consistency note |
| Escalated to a full trace | 0 | |

The finding the comparison showed taintwise missing is now covered, plus one item the
other tool had listed for manual review, at a fraction of the cost of tracing every
candidate in full. (Sweep findings go through the skeptic pass in a normal run; this
follow-up was a targeted re-check and skipped it.)
