# Severity and verdict guide

Rate the **realistic impact in this application**, then adjust for preconditions.

| Severity | Typical impact |
|---|---|
| critical | Unauthenticated RCE, auth bypass to admin, full DB read/write, leaked production cloud/root credentials |
| high | Authenticated RCE, SQLi, SSRF to internal network/metadata, cross-tenant data access, account takeover, stored XSS in privileged views |
| medium | Reflected/DOM XSS, IDOR on low-sensitivity data, CSRF on meaningful actions, path traversal limited to a sandbox, weak crypto on sensitive data |
| low | Hardening gaps with a plausible but narrow attack (missing cookie flags, verbose errors, unpinned CI actions) |
| info | Observations worth knowing that are not exploitable as written |

Step **down** one level when exploitation needs: an admin/privileged attacker,
a non-default configuration, user interaction beyond clicking a link, or a race
with a tiny window. Step **up** when the endpoint is unauthenticated and internet-facing.

## Verdicts

| Verdict | Meaning |
|---|---|
| confirmed | Full source → sink path read in code, no effective control, PoC is concrete |
| likely | Path is clear but one link depends on runtime behavior/config you cannot see |
| needs-review | Plausible but important context is missing (e.g. an external gateway may enforce auth) |
| rejected | Disproved: unreachable, sanitized, constant input, framework protection, test-only |
