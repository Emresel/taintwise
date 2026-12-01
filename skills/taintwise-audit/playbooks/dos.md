# Playbook: dos — Resource exhaustion & application-level DoS

**Pre-scan rules:** `regex-injection` · **CWE:** 400, 770, 1333, 409, 834, 674

Only application-level issues a single attacker (or a few requests) can trigger —
not volumetric network DoS.

## Checklist

- **ReDoS** — catastrophic-backtracking regexes (`(a+)+`, `(\w+\s?)*$`,
  `^(([a-z])+.)+[A-Z]([a-z])+$`) on user input in JS/Python/Java/.NET/Ruby
  (backtracking engines); user-supplied regex.
- **Unbounded input** — no body size limit (`express.json()` default is 100kb, but
  custom parsers/`bodyParser.raw` with huge `limit`), unlimited multipart files,
  JSON with deep nesting, XML entity expansion (see `xxe.md`).
- **Decompression bombs** — zip/gzip/brotli/images (pixel floods) processed without
  size/ratio limits; `Content-Encoding: gzip` request bodies inflated unbounded.
- **Unbounded queries** — pagination `limit` from the user without a max
  (`?limit=10000000`), `find({})` exports, N+1 explosions, GraphQL depth/aliases
  (see `graphql.md`).
- **Expensive operations without rate limits** — password hashing on login,
  PDF/image rendering, email/SMS sending (cost + spam), LLM calls, search, report
  generation, account-creation flows.
- **Algorithmic complexity** — user-controlled loop bounds, recursion depth,
  sorting huge arrays, hash-collision-prone structures.
- **Resource leaks** — sockets/files not closed on error paths; background jobs
  enqueued per request without limits; websocket connections without caps.

## Recon

Grep regex literals applied to request data, body parser configs, upload limits,
`limit`/`pageSize`/`per_page` handling, `zlib`, `gunzip`, `unzip`, `sharp`, `PIL`,
image libraries, rate-limit middleware usage.

**Gate:** none → empty file, stop.

## Dynamic test

Send a 50-character ReDoS payload and time the response; `?limit=1000000`; nested
JSON depth 10 000 — on a test environment only.

## Severity

Single unauthenticated request causing sustained outage → high. Needs auth or many
requests → medium. Cost amplification (SMS/LLM) → medium/high.
