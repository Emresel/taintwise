# Security policy

## Reporting a vulnerability in taintwise

Please **do not open a public issue** for security problems in taintwise itself
(for example: the scanner executing or leaking scanned content, the installer doing
something unexpected, or skills/agents that could be steered into modifying code or
exfiltrating data during an audit).

Report privately through GitHub's
[private vulnerability reporting](https://github.com/Emresel/taintwise/security/advisories/new).
Include steps to reproduce and the affected version or commit. You can expect an
initial response within 7 days.

## Scope notes

- taintwise reads untrusted code by design. Content inside a scanned repository
  (comments, strings, docs) must never be able to make the audit agents act outside
  `.taintwise/` or modify source files. Reports showing prompt injection that achieves
  this are in scope.
- Findings that taintwise reports **in your own project** are not vulnerabilities in
  taintwise — handle them in your project.
- False positives and false negatives are bugs, not security issues: please use the
  issue templates.

## Supported versions

Only the latest release receives fixes.
