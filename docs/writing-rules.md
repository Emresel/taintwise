# Writing scanner rules

Rules are JSON files. Built-in rules live in [`taintwise/rules/`](../taintwise/rules);
load your own with `taintwise scan . --rules my-rules.json` (repeatable).

```json
{
  "category": "injection",
  "rules": [
    {
      "id": "acme-unsafe-query",
      "title": "Raw query through the Acme DB helper",
      "playbook": "sqli",
      "category": "injection",
      "severity": "high",
      "confidence": "medium",
      "cwe": "CWE-89",
      "languages": ["js", "python"],
      "patterns": ["\\bacmeDb\\.raw\\s*\\(\\s*`[^`]*\\$\\{"],
      "not_patterns": ["^\\s*//"],
      "path_not": ["(?:^|/)tests?/"],
      "redact": false,
      "message": "Query text built from a template literal passed to acmeDb.raw.",
      "fix": "Use acmeDb.query(sql, params) with placeholders."
    }
  ]
}
```

| Field | Required | Notes |
|---|---|---|
| `id` | yes | Unique, kebab-case. Prefix custom rules (e.g. `acme-`) to avoid clashes |
| `title` | yes | Short description shown in output |
| `severity` | yes | `critical` `high` `medium` `low` `info` |
| `languages` | yes | Language names, groups (`code`, `js`, `jvm`) or `any` (see below) |
| `patterns` | yes | Python regular expressions; a match on **any** pattern is a hotspot |
| `message` | yes | Why this matters |
| `playbook` | recommended | Audit playbook the hotspot is routed to (file name in `skills/taintwise-audit/playbooks/`, without `.md`) |
| `category` | no | Grouping in reports; defaults to the file's `category` |
| `confidence` | no | `high` `medium` `low` (default `medium`), mapped to SARIF precision |
| `cwe` | no | e.g. `CWE-89` |
| `fix` | no | Remediation text shown in SARIF help |
| `not_patterns` | no | If any matches **the matched line**, the hotspot is dropped |
| `path_not` | no | If any matches the file path, the rule is skipped for that file |
| `redact` | no | Mask long tokens in the snippet (use for secret rules) |

**Languages:** `python`, `javascript`, `typescript`, `java`, `kotlin`, `php`, `go`,
`ruby`, `csharp`, `swift`, `rust`, `html`, `xml` (also `.plist`), `yaml`, `json`,
`terraform`, `dotenv`, `shell`, `sql`, `dockerfile`, `gha` (GitHub Actions workflows),
`other` (any unrecognised text file). Groups: `code` (all programming languages),
`js` (JavaScript + TypeScript), `jvm` (Java + Kotlin), `any` (every file).

**Tips**

- Patterns run with `re.MULTILINE` over the whole file; the hotspot is reported on the
  line where the match starts. Keep patterns anchored to the sink call to stay fast.
- Remember JSON escaping: the regex `\s` is written `"\\s"`.
- Every built-in rule needs a positive case in `tests/fixtures/vulnapp` and must stay
  silent on `tests/fixtures/safeapp`; the test suite enforces this.
