# Playbook: exposure — Information disclosure & security misconfiguration

**Pre-scan rules:** `debug-enabled`, `sensitive-data-logged`, `cors-permissive` · **CWE:** 200, 209, 215, 532, 548, 497, 16, 1004 · **OWASP:** A05, A09

## Checklist

1. **Debug & dev tooling in production** — `DEBUG=True`, Werkzeug debugger
   (interactive console = RCE), Spring Boot Actuator (`/env`, `/heapdump`,
   `/jolokia`) exposed, Django debug toolbar, PHP `display_errors`, `phpinfo()`,
   GraphQL playground, Swagger UI with "try it" on internal APIs, `/metrics`,
   `pprof` (`net/http/pprof` imported in prod), source maps published.
2. **Error handling** — stack traces, SQL errors, file paths, framework versions in
   responses; different errors that reveal existence of users/resources.
3. **Sensitive data in logs (CWE-532)** — passwords, tokens, API keys, full card
   numbers, session IDs, request bodies of auth endpoints, `Authorization` headers
   logged; logs shipped to third parties.
4. **Over-broad responses** — APIs returning full objects (hashes, tokens, emails,
   internal IDs) — coordinate with `mass-assignment.md` (read side).
5. **Directory listing & static exposure** — `autoindex on`, `express.static` on the
   project root, `.git/`, `.env`, backups (`*.bak`, `*.sql`, `*.zip`) under web root.
6. **Security headers** (low unless enabling an attack): CSP, HSTS, `X-Frame-Options`/
   `frame-ancestors` on sensitive actions (clickjacking), `X-Content-Type-Options`,
   `Referrer-Policy` when URLs contain tokens.
7. **Cache** — authenticated/personalized responses cacheable by shared caches/CDN
   (`Cache-Control: public` on `/api/me`), web cache deception (`/profile.css`),
   cache keys missing headers that affect content (cache poisoning).
8. **Default credentials & sample apps** — admin/admin in seeds used in prod,
   example apps deployed (Tomcat manager, `/phpmyadmin`).
9. **Audit logging gaps (A09)** — no logs for login failures, permission changes,
   payments; logs mutable by the app user.

## Recon

Grep config files (`settings*.py`, `application*.yml|properties`, `.env*`,
`next.config.*`, `nginx.conf`, `web.config`, `php.ini`), error handlers
(`errorHandler`, `@ControllerAdvice`, `handler500`), logger calls near
`password|token|secret|authorization|card`, static file setup, cache headers.

**Gate:** none → empty file, stop.

## Severity

Werkzeug console / actuator `/env` or `/heapdump` reachable → critical/high. Secrets in
logs → medium/high. Stack traces → low. Missing headers alone → low/info.
