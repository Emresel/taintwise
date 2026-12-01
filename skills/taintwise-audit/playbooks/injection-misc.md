# Playbook: injection-misc — Other injection classes

**Pre-scan rules:** `ldap-xpath-injection`, `prototype-pollution`, `regex-injection`, `header-injection`, `log-injection` · **CWE:** 90, 643, 1321, 1333, 113, 117, 93, 1236

Smaller injection classes that are easy to miss.

## LDAP injection (CWE-90)

✗ `"(uid=" + user + ")"`, `f"(&(uid={u})(userPassword={p}))"` → `*)(uid=*))(|(uid=*` bypasses auth.
✓ `ldap.filter.escape_filter_chars`, `LdapEncoder.filterEncode`, `ldap_escape($x, '', LDAP_ESCAPE_FILTER)`.

## XPath / XQuery injection (CWE-643)

✗ `doc.xpath("//user[name='" + n + "']")`. ✓ XPath variables (`$name` with a resolver).

## Prototype pollution (CWE-1321, JavaScript)

✗ Recursive merge/clone/set with user-controlled keys: `merge({}, req.body)`,
`_.set(obj, req.body.path, v)`, hand-written `for (k in src) dst[k] = ...`.
Impact needs a **gadget**: a later read of a polluted property (e.g. `isAdmin`,
`shell`, `env`, template options, `child_process` `spawn` options).
✓ Block `__proto__`/`constructor`/`prototype`; `Object.create(null)`; `Map`;
current lodash; `--disable-proto=delete`.

## Header / CRLF injection (CWE-113, 93)

✗ User data in response headers or raw HTTP: `res.setHeader("X-Name", req.query.n)`
(modern Node rejects CR/LF — check runtime), `header("Location: " . $_GET['u'])` on
old PHP, Python `http.server`, raw sockets, Go `w.Header().Set` (safe), SMTP headers
(`To:`, `Subject:` with `\r\n` → extra recipients — **email header injection**).
Also `Set-Cookie` values from input.

## Host header attacks

Absolute URLs built from `Host`/`X-Forwarded-Host` (password reset links, cache keys,
redirects, multi-tenant routing). ✓ Configured canonical base URL; trusted proxy list.

## Log injection (CWE-117)

User data written to logs without neutralizing newlines (forged log lines) or into
log viewers that render HTML (XSS in admin log UIs). Also Log4Shell-style lookups:
Log4j 2 < 2.17 with user data in log messages → critical.

## ReDoS / regex injection (CWE-1333)

✗ `new RegExp(userInput)`, `re.compile(user)`; or catastrophic patterns
(`(a+)+$`, `(.*a){20}`) applied to user input in a backtracking engine.
✓ `escapeRegExp`/`re.escape`, RE2, input length limits.

## CSV / formula injection (CWE-1236)

Exports that write user-controlled cells starting with `= + - @ \t \r` into CSV/XLSX
opened by staff. ✓ Prefix with `'` or strip leading formula characters. Usually low.

## Email/SMS template & SMTP injection

Unescaped user input in HTML emails (phishing content), or SMTP commands built from
input.

## Recon

Grep: `ldap`, `search_s`, `DirContext.search`, `xpath(`, `evaluate(`, `merge(`,
`extend(`, `defaultsDeep`, `setHeader(`, `header(`, `X-Forwarded-Host`,
`get_host()`, `request.host`, `logger.`/`log.` with request data, `new RegExp(`,
`re.compile(`, `.csv`, `xlsx`, `sendMail(`, `smtplib`.

**Gate:** nothing relevant → empty file, stop.

## Severity

LDAP auth bypass → high/critical. Prototype pollution with RCE gadget → critical,
without gadget → low/needs-review. Host-header reset poisoning → high. Log4Shell →
critical. CRLF/header injection → medium. ReDoS → medium if unauthenticated. CSV → low.
