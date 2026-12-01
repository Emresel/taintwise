# Playbook: jwt — Insecure JWT implementations

**Pre-scan rules:** `jwt-unverified`, `jwt-weak-secret`, `jwt-header-key-injection` · **CWE:** 347, 345, 327, 321, 613, 522

## Map the JWT lifecycle first

Where tokens are **issued** (login, refresh, OAuth callback), **transported**
(header, cookie, query string, localStorage), **verified** (middleware, guards,
gateways), and **revoked** (logout, password change). Note library and version.

## It is vulnerable when

1. **No signature verification** — `decode` instead of `verify`; PyJWT
   `options={"verify_signature": False}`; `jwt.decode(t)` in jsonwebtoken (decode
   never verifies); jjwt `parseUnsecuredClaims`/`parseClaimsJwt`; Go `ParseUnverified`.
2. **alg confusion** — accepting `none`; no algorithm allow-list so an RS256 public
   key is used as an HS256 secret; libraries/versions that pick the algorithm from
   the token header.
3. **Weak/leaked secret** — short or dictionary HMAC secrets, secrets in source or
   `.env.example`, same secret across environments.
4. **Header-driven key selection** — `kid` used in a file path (`../../dev/null`),
   SQL query (`' UNION SELECT 'key`), or command; `jku`/`x5u` fetched from arbitrary
   URLs (SSRF + key injection); **embedded `jwk`** header trusted as the verification key.
5. **Claims not validated** — `exp`/`nbf` ignored (`ignoreExpiration`,
   `verify_exp: False`), `aud`/`iss` unchecked (tokens from another service or
   environment accepted), very long lifetimes, no `jti` for one-time tokens.
6. **Revocation & session** — logout/password change does not invalidate refresh
   tokens; refresh tokens not rotated or reusable; access tokens accepted after
   account disable.
7. **Storage & transport** — tokens in URLs (logs, Referer), localStorage + XSS,
   cookies without `HttpOnly`/`Secure`/`SameSite`.
8. **Sensitive data in payload** — JWTs are only encoded; PII/secrets in claims.
9. **Authorization from unverified claims** — role/tenant taken from a token parsed
   without verification, or from a different token than the one verified.

## Stack reference

| Library | ✗ | ✓ |
|---|---|---|
| PyJWT | `jwt.decode(t, options={"verify_signature": False})`, `jwt.decode(t, key)` without `algorithms` (old versions) | `jwt.decode(t, key, algorithms=["RS256"], audience=AUD, issuer=ISS)` |
| python-jose / authlib | `jwt.get_unverified_claims(t)` used for auth | `jwt.decode(..., algorithms=[...])` |
| jsonwebtoken | `jwt.decode(t)` for auth, `jwt.verify(t, key)` with no `algorithms`, `ignoreExpiration: true` | `jwt.verify(t, key, { algorithms: ["RS256"], audience, issuer })` |
| jose (JS) | `decodeJwt(t)` for auth, `importJWK(header.jwk)` | `jwtVerify(t, JWKS, { algorithms, issuer, audience })` |
| jjwt | `Jwts.parser().parseClaimsJwt(t)` / `parseUnsecuredClaims` | `parseSignedClaims` with `verifyWith(key)` |
| java-jwt (auth0) | `JWT.decode(t)` for auth | `JWT.require(alg).withIssuer(...).build().verify(t)` |
| golang-jwt | `jwt.Parse(t, keyFunc)` where keyFunc ignores `t.Method`; `ParseUnverified` | check `t.Method` type; `jwt.WithValidMethods([...])` |
| PHP firebase/php-jwt | `JWT::decode($t, $key)` (pre-6 with alg list from input) | `JWT::decode($t, new Key($k, 'RS256'))` |
| Ruby jwt | `JWT.decode(t, nil, false)` | `JWT.decode(t, key, true, algorithm: "RS256")` |

## Recon

Grep `jwt`, `jsonwebtoken`, `jose`, `PyJWT`, `jjwt`, `Bearer`, `Authorization`,
`kid`, `jku`, `x5u`, `jwk`, `JWT_SECRET`, `refresh`. Read the verification
middleware completely.

**Gate:** no JWT usage → empty file, stop.

## Dynamic test

Re-sign with `alg: none` and empty signature; alter a claim without re-signing;
send an expired token; HS256 with the public key; `kid: "../../../../dev/null"` with
an empty-key HMAC.

## Severity

Forgeable tokens (no verify / none / alg confusion / weak secret / jwk injection)
→ critical. Missing `exp`/`aud` → medium/high depending on token reuse. Storage issues → low/medium.
