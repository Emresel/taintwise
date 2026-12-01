# Playbook: ssrf

**Hotspot categories:** `ssrf`, `redirect` · **CWEs:** 918, 601

The server fetches a URL (or connects to a host) that the attacker influences,
or redirects the user to an attacker-chosen location.

## Discover sinks

- HTTP clients: `fetch`, `axios`, `got`, `node-fetch`, `requests`, `httpx`,
  `urllib`, `aiohttp`, `HttpClient`, `RestTemplate`, `WebClient`, `OkHttp`,
  `net/http`, `curl_*`, `file_get_contents`, `Net::HTTP`, `open-uri`.
- Indirect fetchers: webhook senders, URL preview/unfurl, PDF/image renderers
  (wkhtmltopdf, Puppeteer `page.goto`, ImageMagick), import-from-URL, OAuth/OIDC
  discovery URLs, XML parsers with external DTDs, SVG renderers, Git clone URLs.
- Redirects: `redirect()`, `res.redirect`, `Location` header, `window.location`,
  OAuth `redirect_uri` / `returnTo` / `next` parameters.

## Trace

Find where the URL, host, port or path segment comes from. Partial control counts:
`https://api.internal/${userPath}` lets `../` or `@` tricks change the target;
`http://${tenantSubdomain}.svc` lets the host change.

## What actually neutralizes it

- Host allow-list checked **after** parsing with the same parser the client uses.
- Resolving DNS and blocking private, loopback, link-local (169.254.169.254),
  IPv6 equivalents, and re-checking on every redirect (or disabling redirects).
- Egress proxy / network policy (mention as defense in depth; usually not visible).
- Redirects: relative-path only or allow-list; rejecting `//host`, `/\host`, `https:`.

## Common false positives

- URL built from config/env constants only.
- Client-side `fetch` in browser code (not SSRF; consider CORS/XSS instead).

## Severity hints

Reachable cloud metadata or internal admin APIs → high/critical. Blind SSRF with
no response → medium. Open redirect → low, medium when used in OAuth/login flows.
