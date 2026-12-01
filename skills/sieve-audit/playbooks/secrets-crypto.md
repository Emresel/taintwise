# Playbook: secrets-crypto

**Hotspot categories:** `secrets`, `crypto`, `config` · **CWEs:** 798, 321, 327, 328, 330, 338, 295, 916, 489, 942

## Secrets

- Confirm each `secret-*` hotspot: is it a real credential or a placeholder/test
  value? Is the file tracked by git (`git ls-files <path>`)? Was it ever committed
  (`git log --all --oneline -- <path>` — report history exposure even if the file
  is now deleted or ignored)?
- Search beyond the pre-scan: mobile config (`GoogleService-Info.plist`,
  `google-services.json` — API keys there are often public by design; note
  restrictions), frontend bundles and `NEXT_PUBLIC_*`/`VITE_*`/`REACT_APP_*` env vars
  that ship secrets to the browser, Terraform state, notebooks, Docker/CI files.
- Never paste a full secret into findings — redact all but the first 4 characters.

## Crypto

- Hashing: MD5/SHA-1 for security purposes; fast hashes for passwords.
- Ciphers: ECB mode, DES/3DES/RC4, `createCipher` (no IV), static or reused IVs/nonces
  with GCM/CTR, unauthenticated CBC (padding oracles), home-made crypto.
- Keys: hard-coded keys, keys derived from passwords without a KDF, short HMAC keys.
- Randomness: `Math.random`, `random`, `rand`, `java.util.Random`, `math/rand`
  for tokens, IDs used as secrets, OTPs, password reset codes; UUIDv1 as secret.
- TLS: verification disabled, custom trust-all managers, `InsecureSkipVerify`.

## Configuration

- Debug mode / stack traces / dev tooling (Werkzeug console, Spring actuator, PHP
  `display_errors`, GraphQL introspection + playground) enabled in production config.
- CORS: wildcard or reflected origin **with** credentials.
- Security headers: missing CSP/HSTS/X-Frame-Options are **low** unless they enable
  a concrete attack you can describe.

## Severity hints

Live production credential in tracked code → critical. Test/sandbox key → low.
Weak password hashing → high. TLS verification off for an outbound call carrying
secrets → high.
