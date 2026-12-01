# Playbook: ssrf — Server-side request forgery

**Pre-scan rules:** `ssrf-request-from-input` · **CWE:** 918 · **OWASP:** A10

## It is SSRF when

The server makes a network request whose **destination** (scheme, host, port, or
path on an internal service) is influenced by the attacker, letting them reach
internal services, cloud metadata (`169.254.169.254`, `metadata.google.internal`),
localhost admin ports, or other tenants.

Indirect forms count: webhooks, URL previews/unfurling, "import from URL", avatar
URLs, PDF/HTML-to-image renderers (headless Chrome, wkhtmltopdf), image processors
(ImageMagick, ffmpeg HLS), XML external entities, OIDC/OAuth discovery & JWKS URLs
(`jku`), SAML metadata URLs, Git clone URLs, S3-compatible endpoints set by users.

## It is not SSRF when

- The URL comes from server config/constants only.
- The request is made from the **browser** (that is CORS/XSS territory).
- The attacker controls only the query string of a fixed external host and that
  host is public (low impact; may still be "parameter injection").

## Defenses that work (and those that do not)

✓ Allow-list of hosts/schemes checked on the **parsed** URL; DNS resolution with
blocking of private, loopback, link-local, CGNAT, IPv6 ULA/mapped, and `0.0.0.0`;
pinning the resolved IP for the connection (prevents DNS rebinding); redirects
disabled or re-validated each hop; IMDSv2 on AWS; egress proxy.

✗ Regex/`startsWith` checks on the raw string (`http://allowed.com@evil`,
`http://allowed.com.evil.net`, `http://127.1`, `http://[::]`, `http://0x7f000001`,
`http://localtest.me`), block-lists of "localhost" strings, validating then
following redirects.

## Stack reference

| Stack | ✗ | ✓ |
|---|---|---|
| Python | `requests.get(request.args["url"])`, `urllib.request.urlopen(u)` | validator + `allow_redirects=False`; `advocate`-style safe session |
| Node | `axios.get(req.body.url)`, `fetch(url)`, `http.get(u)`, `got(u)` | `ssrf-req-filter`/custom agent with IP checks |
| Java | `new URL(u).openStream()`, `RestTemplate.getForObject(u, ...)`, `WebClient.get().uri(u)` | allow-list + resolved-IP check |
| Go | `http.Get(r.URL.Query().Get("u"))` | custom `DialContext` that rejects private IPs |
| PHP | `file_get_contents($_GET['u'])`, `curl_setopt($ch, CURLOPT_URL, $u)` (+ `gopher://`, `file://`) | `CURLOPT_PROTOCOLS` HTTP(S) only + IP checks |
| Ruby | `URI.open(params[:u])` (also command exec on `|cmd` in old open-uri), `Net::HTTP.get(URI(u))` | allow-list |
| C# | `HttpClient.GetAsync(u)` | allow-list, `SocketsHttpHandler.ConnectCallback` checks |

## Recon

Enumerate every outbound call site (clients above + wrappers). For each, find how
the URL is built. Search features: webhook, callback, notify_url, avatar_url,
image_url, import, fetch, preview, proxy, render, pdf, screenshot, oembed, rss, feed.

**Gate:** no outbound calls with dynamic destinations → empty file, stop.

## Verify

Trace the URL to a source. Check validation order (validate → fetch → follow
redirect?). Determine response visibility (full / partial / blind) and hosting
(cloud metadata reachable?).

## Dynamic test

`http://169.254.169.254/latest/meta-data/` (AWS), `http://127.0.0.1:<port>/`,
an out-of-band collaborator URL for blind SSRF, redirect from an external host to
`http://127.0.0.1`.

## Severity

Full-response SSRF in cloud with metadata → critical. Internal network reachable →
high. Blind, HTTP-only, no internal services known → medium.
