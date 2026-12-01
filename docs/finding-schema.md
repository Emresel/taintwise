# Finding schema

Hunters and skeptics write `.sieve/findings/<playbook>.json`:

```json
{
  "playbook": "injection",
  "findings": [
    {
      "title": "SQL injection in product search",
      "severity": "high",
      "verdict": "confirmed",
      "cwe": "CWE-89",
      "path": "src/routes/products.js",
      "line": 42,
      "source": "req.query.q",
      "sink": "db.query(`SELECT ... LIKE '%${q}%'`)",
      "data_flow": [
        "GET /api/products?q= handled in src/routes/products.js:30",
        "q passed unchanged to searchProducts() at src/services/search.js:12",
        "interpolated into SQL at src/services/search.js:18"
      ],
      "description": "The search term is interpolated into a raw SQL string ...",
      "exploit": "An unauthenticated user can dump the users table with a UNION payload.",
      "poc": "curl 'https://host/api/products?q=%27%20UNION%20SELECT%20email,password_hash%20FROM%20users--'",
      "fix": "Use a bound parameter: db.query('... LIKE $1', [`%${q}%`])",
      "hotspots": ["a1b2c3d4e5f60718"],
      "skeptic_notes": "Checked for middleware sanitization: none. Route is public (no auth middleware in app.js:55)."
    }
  ]
}
```

| Field | Required | Notes |
|---|---|---|
| `title` | yes | Short, specific |
| `severity` | yes | `critical` `high` `medium` `low` `info` |
| `verdict` | yes | `confirmed` `likely` `needs-review` `rejected` |
| `path`, `line` | yes | Primary location (the sink, or the missing check) |
| `description` | yes | What is wrong and why; other affected locations |
| `fix` | yes | Concrete code-level remediation |
| `cwe` | no | e.g. `CWE-79` |
| `source`, `sink`, `data_flow` | no | Strongly recommended for injection-type issues |
| `exploit`, `poc` | no | Safe, non-destructive PoC (curl, payload, steps) |
| `hotspots` | no | Pre-scan fingerprints this finding confirms |
| `skeptic_notes` | no | Filled by the skeptic |

`codesieve report` drops `rejected` items, de-duplicates on CWE + location + title,
assigns stable IDs (`CS-XXXXXXXX`) and renders `REPORT.md`, `findings.json` and
`findings.sarif`.
