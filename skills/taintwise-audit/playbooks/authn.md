# Playbook: authn — Authentication, sessions, account recovery, OAuth, MFA

**Pre-scan rules:** `session-cookie-insecure`, `crypto-weak-password-hash`, `crypto-insecure-random` · **CWE:** 287, 307, 384, 521, 613, 620, 640, 916, 204

JWT specifics live in `jwt.md`; CSRF/CORS in `csrf-cors.md`.

## Login & credentials

- Password hashing: argon2id / scrypt / bcrypt (cost ≥ 10) / PBKDF2 (≥ 600k
  SHA-256). ✗ MD5, SHA-*, unsalted, reversible encryption, plaintext.
- Comparison of secrets in constant time (`hmac.compare_digest`,
  `crypto.timingSafeEqual`, `MessageDigest.isEqual`, `hash_equals`).
- Brute-force protection on login, OTP/2FA, password reset, invite/coupon codes:
  rate limits keyed on account + IP; not bypassable via `X-Forwarded-For` or
  GraphQL batching.
- User enumeration: different messages/status/timing for unknown users (low alone).
- Password policy: minimum length; breached-password check; no max length < 64.
- Default/test accounts and backdoors (`if password == "debug"`), hard-coded admin.

## Sessions

- Regenerate session ID on login and privilege change (fixation).
- Server-side invalidation on logout, password change, MFA change, account disable.
- Idle/absolute timeouts; "remember me" tokens random, hashed at rest, rotated.
- Session IDs not in URLs; cookie flags `Secure`, `HttpOnly`, `SameSite`.

## Account recovery & verification

- Reset tokens: CSPRNG, ≥ 128 bits, single-use, short expiry, bound to the user,
  hashed at rest; invalidated after password change.
- Reset link built from a configured base URL — not `Host`/`X-Forwarded-Host`
  (host header poisoning).
- Response or API does not leak the token; reset doesn't log the user in without
  the token; email change requires re-auth and confirms with the **old** address.
- Email verification cannot be skipped by calling later steps directly.
- Security questions / SMS-only recovery for high-value accounts → note.

## OAuth 2.0 / OIDC / SAML

- `state` (and `nonce` for OIDC) generated and verified; PKCE for public clients.
- `redirect_uri` exact match (no prefix/wildcard); no open redirect chain.
- ID token: signature, `iss`, `aud`, `exp`, `nonce` verified.
- Account linking/login by **email from the IdP** only if `email_verified` is true
  and the IdP is trusted to assert it (pre-account takeover).
- Implicit flow / tokens in URL fragments; client secrets in frontend/mobile code.
- SAML: signature validated on the assertion actually used, XML signature wrapping,
  `Recipient`/`Audience`/`NotOnOrAfter` checks, replay protection.

## MFA

- Enforced server-side for every login path (API, mobile, SSO, password reset,
  "remember device").
- OTP verification rate-limited and bound to the session that passed step 1.
- Backup codes single-use and hashed; TOTP secrets encrypted at rest.

## Recon

Find login, logout, signup, reset, verify, OAuth callback, MFA, session
configuration, and password hashing code. Read them fully — this playbook is
checklist-driven, not sink-driven.

**Gate:** the app has no authentication at all → note it in the map and stop.

## Severity

Auth bypass / account takeover without interaction → critical. Account takeover
needing a victim click (reset poisoning, OAuth CSRF) → high. Missing brute-force
protection on login/OTP → medium/high. Enumeration, weak policy → low.
