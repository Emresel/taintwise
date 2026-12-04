# Audit file schemas

## Findings — `.taintwise/findings/<theme>-b<N>.json`

Written by hunters (one file per themed batch; set `playbook` on each finding when a
batch spans playbooks) and sweepers (`sweep-b<N>.json`), edited in place by skeptics. Chained
findings go to `findings/chains-b1.json`.

```json
{
  "playbook": "sqli",
  "findings": [
    {
      "title": "SQL injection in product search",
      "severity": "high",
      "verdict": "confirmed",
      "cwe": "CWE-89",
      "path": "src/services/search.js",
      "line": 18,
      "entry": "GET /api/products?q=",
      "source": "req.query.q",
      "sink": "db.query(`SELECT ... LIKE '%${q}%'`)",
      "data_flow": [
        "routes/products.js:30 reads req.query.q",
        "passes q to searchProducts() at services/search.js:12",
        "interpolated into SQL at services/search.js:18"
      ],
      "description": "The search term is interpolated into raw SQL ...",
      "exploit": "Any visitor can read the users table with a UNION payload.",
      "poc": "curl 'http://localhost:3000/api/products?q=%27%20UNION%20SELECT%20email,null%20FROM%20users--'",
      "dynamic_test": "1. Start the app. 2. Send the PoC. 3. Expect emails in the product list.",
      "fix": "db.query('... LIKE $1', [`%${q}%`])",
      "candidate": "sqli-3",
      "hotspots": ["a1b2c3d4e5f60718"],
      "chain": [],
      "skeptic_notes": "No validation between route and sink; route is public (app.js:55)."
    }
  ]
}
```

| Field | Required | Notes |
|---|---|---|
| `title` | yes | Short and specific |
| `severity` | yes | `critical` `high` `medium` `low` `info` (see `playbooks/_severity.md`) |
| `verdict` | yes | `confirmed` `likely` `needs-review` `rejected` |
| `path`, `line` | yes | Primary location (the sink, or the missing check) |
| `description` | yes | What is wrong, why controls fail, other affected locations |
| `fix` | yes | Concrete code-level remediation |
| `cwe` | no | e.g. `CWE-79` |
| `entry` | no | Route / operation / event that reaches the code |
| `source`, `sink`, `data_flow` | no | Strongly recommended for injection-type issues |
| `exploit`, `poc`, `dynamic_test` | no | Impact, non-destructive PoC, steps to verify on a running instance |
| `candidate`, `hotspots` | no | Scout candidate ID, pre-scan fingerprints |
| `merged` | no | Other candidate IDs this finding also covers (checked by `hunt-check`) |
| `chain` | no | IDs of findings combined into this one |
| `skeptic_notes` | no | Filled by the skeptic |

Besides `findings`, a hunter or sweeper file may hold `cleared`
(`[{"candidate", "reason", "evidence"}]`, reasons as in triage) and, for sweepers,
`escalate` (`[{"candidate", "why"}]`). `taintwise hunt-check` requires every selected
or deferred candidate to appear in a finding or in `cleared`. A chains file is
optional.

`taintwise report` drops `rejected` items, de-duplicates on CWE + location +
title, assigns stable IDs (`TW-XXXXXXXX`), and renders `REPORT.md`,
`findings.json` and `findings.sarif`.

## Candidates — `.taintwise/candidates/<playbook>.json`

```json
{"playbook": "sqli",
 "candidates": [{"id": "sqli-1", "path": "src/db/users.js", "line": 42, "kind": "sink",
                 "sink": "db.query(`... ${name}`)", "why": "...", "hotspot": null, "entry": "GET /api/users"}],
 "searched": ["db.query(", "knex.raw"],
 "notes": ""}
```

## Plan — `.taintwise/plan.json`

```json
{"mode": "full", "playbooks": ["sqli", "xss", "idor"], "skipped": {"mobile": "no mobile code"}}
```
