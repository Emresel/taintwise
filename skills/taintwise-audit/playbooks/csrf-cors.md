# Playbook: csrf-cors — Cross-site request forgery & CORS

**Pre-scan rules:** `csrf-disabled`, `cors-permissive`, `session-cookie-insecure` · **CWE:** 352, 942, 346, 1385

## CSRF — it is vulnerable when

A **state-changing** request is authenticated **automatically by the browser**
(cookies, HTTP basic auth, client certs) and the server does not verify that the
request was intended by the user:

- No CSRF token / token not validated / token not bound to the session.
- Protection disabled (`@csrf_exempt`, `csrf().disable()`, `skip_before_action
  :verify_authenticity_token`, `WTF_CSRF_ENABLED = False`, `[IgnoreAntiforgeryToken]`).
- State changes on `GET` (`/delete?id=`, `/logout`, `/confirm`).
- JSON APIs that also accept `text/plain` or form encodings with cookie auth.
- `SameSite=None` cookies (or legacy browsers) with no token.
- Login CSRF (attacker logs victim into attacker account) and OAuth `state` missing.
- WebSocket handshakes authenticated by cookie without `Origin` checks (CSWSH).

It is **not** CSRF when auth uses a bearer token from JS storage/headers only, or
when `SameSite=Lax/Strict` cookies + non-GET methods + no state-changing GETs (note
Lax allows top-level GET navigations).

## CORS — it is vulnerable when

- `Access-Control-Allow-Origin` reflects the request `Origin` (or uses weak
  matching: `endsWith("example.com")`, unanchored regex, `null` allowed) **and**
  `Access-Control-Allow-Credentials: true` → any site reads authenticated data.
- `*` with credentials (browsers block it, but frameworks may "fix" it by reflecting).
- Trusting all subdomains when some host user content or are takeover-prone.
- Private network/internal APIs with permissive CORS.

`*` without credentials on public, non-sensitive data is fine.

## Stack reference

| Stack | Check |
|---|---|
| Express | `cors({ origin: true, credentials: true })` ✗; `csurf`/`csrf-csrf` usage |
| Django | `CORS_ALLOW_ALL_ORIGINS`, `CORS_ALLOWED_ORIGIN_REGEXES`, `CSRF_TRUSTED_ORIGINS`, `@csrf_exempt` |
| Flask | `CORS(app, supports_credentials=True)` with default origins ✗ |
| Spring | `@CrossOrigin` with `allowCredentials`, `allowedOriginPatterns("*")` ✗, `csrf().disable()` with cookie sessions |
| Rails | `protect_from_forgery`, `rack-cors` `origins '*'` + `credentials: true` |
| ASP.NET | `AllowAnyOrigin` + `AllowCredentials` (blocked) / `SetIsOriginAllowed(_ => true)` ✗ |
| Next.js | API routes and server actions using cookies (server actions check Origin; custom routes don't) |

## Recon

Determine auth transport (cookie vs header) from the map. List state-changing
endpoints; check CSRF middleware coverage and exemptions; read CORS config.

**Gate:** no cookie-based auth and no CORS config → empty file, stop.

## Dynamic test

Auto-submitting HTML form to a state-changing endpoint; `fetch` from
`https://evil.example` with `credentials: "include"` and inspect returned CORS headers.

## Severity

CSRF on account/email/password change or payments → high. Other meaningful actions
→ medium. CORS reflection with credentials on sensitive data → high.
