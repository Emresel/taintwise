# Playbook: crypto — Cryptographic failures

**Pre-scan rules:** `crypto-*`, `tls-verification-disabled` · **CWE:** 327, 328, 329, 330, 338, 295, 916, 323, 347 · **OWASP:** A02

Only report crypto issues where the primitive **protects something** (passwords,
tokens, signatures, confidentiality, integrity). MD5 for cache keys or ETags is fine.

## Checklist

| Area | ✗ | ✓ |
|---|---|---|
| Password storage | MD5/SHA-*/unsalted/fast hashes, encryption instead of hashing | argon2id, scrypt, bcrypt, PBKDF2-SHA256 ≥ 600k |
| Hashing for integrity/signatures | MD5, SHA-1 | SHA-256+, HMAC-SHA-256 |
| Symmetric encryption | ECB, DES/3DES/RC4/Blowfish, CBC without MAC, Node `createCipher` (no IV, MD5 KDF), static/zero IV, nonce reuse with GCM/CTR | AES-GCM / ChaCha20-Poly1305 with random 96-bit nonces; libsodium `secretbox` |
| Keys | hard-coded keys, keys derived from passwords without KDF, keys in the same DB as ciphertext, short HMAC keys | KMS/secret manager; HKDF/PBKDF2/scrypt for derivation |
| Asymmetric | RSA < 2048, PKCS#1 v1.5 encryption, raw RSA, custom signature checks | RSA-OAEP / Ed25519 / ECDSA P-256 via vetted libs |
| Randomness | `Math.random`, `random`, `rand()`, `mt_rand`, `java.util.Random`, `math/rand`, UUIDv1, timestamps for tokens/IDs/OTP/salts | `secrets`, `crypto.randomBytes`/`randomUUID`, `SecureRandom`, `crypto/rand`, `random_bytes` |
| Comparisons | `==` on MACs/tokens | constant-time compare |
| TLS client | `verify=False`, `rejectUnauthorized: false`, `InsecureSkipVerify`, trust-all managers, hostname verifier disabled | default verification; custom CA bundle |
| TLS server | SSLv3/TLS1.0/1.1 enabled, weak ciphers in config | TLS 1.2+ |
| Home-made crypto | XOR "encryption", custom base64 "obfuscation", rolling your own JWT/HMAC | vetted libraries |

## Recon

Pre-scan hits, then grep: `crypto`, `Cipher`, `AES`, `DES`, `RC4`, `ECB`, `md5`,
`sha1`, `random`, `Random(`, `uuid1`, `bcrypt`, `hashlib`, `createHash`, `hmac`,
`compare`, `verify=False`, `rejectUnauthorized`, `InsecureSkipVerify`,
`TrustManager`, `ssl_version`, `minVersion`.

**Gate:** none security-relevant → empty file, stop.

## Verify

Determine what the primitive protects and whether attackers can observe/influence
inputs or outputs (e.g. predictable reset tokens need the attacker to request one
and predict the victim's).

## Severity

Predictable auth/reset tokens, TLS verification off for sensitive calls, reversible
or fast password hashing → high. ECB/no-MAC on sensitive data → medium/high.
Weak hash in non-security context → do not report.
