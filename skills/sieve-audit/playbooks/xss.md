# Playbook: xss

**Hotspot categories:** `xss` · **CWEs:** 79, 80, 83, 87

Attacker data rendered into a page where the browser treats it as markup or
script.

## Discover sinks

| Layer | Look for |
|---|---|
| DOM | `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `createContextualFragment`, jQuery `.html()/.append()` with strings, `location = ` / `href = ` with `javascript:` possibilities, `srcdoc`, `setAttribute('on…')` |
| Frameworks | React `dangerouslySetInnerHTML`, `href={userUrl}` (javascript: URLs), Vue `v-html`, Svelte `{@html}`, Angular `[innerHTML]` + `bypassSecurityTrust*` |
| Server templates | Jinja `|safe`, `Markup()`, `autoescape false`, Django `mark_safe`, EJS `<%-`, Handlebars `{{{ }}}`, Pug `!=`, ERB `raw`/`html_safe`/`<%==`, Thymeleaf `th:utext`, Razor `Html.Raw`, PHP `echo` without `htmlspecialchars` |
| Responses | `res.send(userString)` / `HttpResponse(user)` with `text/html`; JSON served as `text/html`; error pages echoing input |
| Markdown | `marked`, `markdown-it({html:true})`, `showdown` output inserted as HTML without a sanitizer |
| SVG / uploads | User-uploaded SVG/HTML served inline from the app origin |

## Trace

Reflected: request → response in the same request. Stored: input saved to DB →
rendered later (often to *other* users or admins — higher impact). DOM: from
`location.hash/search`, `postMessage`, `localStorage` → DOM sink.

## What actually neutralizes it

- Framework auto-escaping in **text** context (React `{x}`, Jinja `{{ x }}`, etc.).
- DOMPurify / sanitize-html / bleach with a sane allow-list.
- Context-correct encoding: an HTML-escaped value inside a JS string or an
  unquoted attribute is **still exploitable**; URLs need scheme allow-lists.
- A strict CSP (nonce/hash-based, no `unsafe-inline`) reduces impact — mention it,
  but do not reject a finding because of CSP alone.

## Common false positives

- `innerHTML = ''` or static strings; values built only from server constants.
- Admin-only templates rendering admin-only input (self-XSS) → info at most.
- `|safe` on output of a sanitizer.

## Severity hints

Stored XSS reaching other users/admins → high. Reflected/DOM requiring a click → medium.
Self-XSS → info.
