# Playbook: open-redirect — Unvalidated redirects

**Pre-scan rules:** `open-redirect` · **CWE:** 601

## It is an open redirect when

The app redirects (HTTP 3xx, `Location`, `<meta refresh>`, `window.location`) to a
destination taken from the request (`next`, `return_to`, `redirect_uri`, `url`,
`continue`, `dest`, `callback`, `RelayState`) without restricting it to the same
site or an allow-list.

It matters most in **auth flows**: post-login `next`, logout redirect, OAuth
`redirect_uri` (code/token theft), SAML `RelayState`, email-verification links.

## It is not when

- Only relative paths are accepted **and** `//host`, `/\host`, `\\host`, and
  scheme-prefixed values (`javascript:`, `data:`) are rejected.
- The destination is matched exactly against an allow-list.
- Framework helpers validate it (`url_has_allowed_host_and_scheme` in Django,
  Rails 7 `redirect_to` raising on other hosts unless `allow_other_host: true`).

## Stack reference

| Stack | ✗ | ✓ |
|---|---|---|
| Flask | `redirect(request.args["next"])` | check `urlparse(next).netloc == ""` and no leading `//` or `\` |
| Django | `HttpResponseRedirect(request.GET["next"])` | `url_has_allowed_host_and_scheme(next, allowed_hosts={request.get_host()})` |
| Express | `res.redirect(req.query.to)` | allow-list map: `res.redirect(ROUTES[req.query.to] ?? "/")` |
| Spring | `return "redirect:" + param;`, `response.sendRedirect(param)` | allow-list |
| PHP | `header("Location: " . $_GET['u'])` | allow-list |
| Rails | `redirect_to params[:url], allow_other_host: true` | default Rails 7 behavior |
| Client JS | `location.href = new URLSearchParams(location.search).get("next")` | same-origin check via `new URL(next, location.origin).origin === location.origin` |

## Recon

Grep redirect APIs and parameter names above; inspect login/logout/OAuth handlers.

**Gate:** none → empty file, stop.

## Dynamic test

`?next=//evil.example`, `?next=https:evil.example`, `?next=/\evil.example`,
`?next=javascript:alert(1)` (client-side redirects → XSS).

## Severity

Low in general; medium when it chains into OAuth code/token theft or login phishing;
client-side redirect to `javascript:` → treat as XSS.
