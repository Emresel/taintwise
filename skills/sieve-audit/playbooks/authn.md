# Playbook: authn

**Hotspot categories:** `auth` · **CWEs:** 287, 294, 307, 347, 352, 384, 521, 613, 640

How the app decides **who** the caller is. Bugs here usually mean account takeover.

## Checklist

**Login & credentials**
- Password hashing: argon2id/bcrypt/scrypt with cost? Not MD5/SHA*, not reversible.
- Comparison: constant-time for tokens/HMACs (`timingSafeEqual`, `hmac.compare_digest`).
- Rate limiting / lockout on login, OTP, password reset, and invite endpoints.
- User enumeration through different messages or timing (low unless combined).

**Sessions**
- Session ID regenerated on login/privilege change (fixation).
- Logout and password change invalidate sessions/refresh tokens server-side.
- Cookie flags: `Secure`, `HttpOnly`, `SameSite`; reasonable expiry.

**JWT**
- Signature verified with an explicit algorithm list; `none` rejected; no
  HS/RS confusion (public key used as HMAC secret).
- `exp`, `nbf`, `aud`, `iss` validated; `decode` vs `verify` confusion.
- Secret strength and storage; `kid`/`jku`/`x5u` header used to fetch keys
  (path traversal / SSRF / key injection).
- Sensitive data in the payload (it is only base64).

**Password reset / magic links / email verification**
- Token from a CSPRNG, single-use, short-lived, bound to the user, hashed at rest.
- Reset link host built from the `Host` header (host header poisoning).
- Response leaks the token, or the token is in the URL sent to third parties.

**OAuth / OIDC / SSO**
- `state` parameter checked (login CSRF); PKCE for public clients.
- `redirect_uri` exact-match; no open redirect chained into code theft.
- ID token signature and `aud` validated; account linking by unverified email.

**CSRF**
- Cookie-authenticated state-changing endpoints: CSRF token or SameSite=Lax/Strict
  plus non-GET methods; CSRF explicitly disabled anywhere (`@csrf_exempt`, `csrf().disable()`).
- GET endpoints that change state.

**MFA**
- Second factor enforceable server-side (not only in the UI flow); backup codes
  rate-limited; "remember device" tokens secure.

## Severity hints

Auth bypass / token forgery → critical. Account takeover requiring a victim click →
high. Missing rate limit on login → medium. Missing cookie flags alone → low.
