# Playbook: xss — Cross-site scripting

**Pre-scan rules:** `xss-raw-html-sink`, `xss-template-unescaped`, `llm-unsafe-html-render` · **CWE:** 79, 80, 83, 87 · **OWASP:** A03

## It is XSS when

Attacker data ends up in a page **in a context where the browser parses it as
markup or script**, without context-correct encoding:

- **Reflected:** request → same response.
- **Stored:** input persisted → rendered to other users (comments, profile names,
  file names, support tickets, admin dashboards, emails viewed in a web client).
- **DOM:** client-side source (`location.*`, `document.referrer`, `postMessage`,
  `localStorage`, `window.name`) → DOM sink.

Contexts matter: HTML body, attribute (quoted/unquoted), `href`/`src` (URL scheme),
`<script>` block / inline event handler (JS string), `<style>`, JSON embedded in HTML.

## It is not XSS when

- Framework auto-escaping in **text** context (`{x}` in React/Vue/Svelte/Angular,
  `{{ x }}` in Jinja/Twig/Blade/Handlebars, `<%= %>` in ERB, `html/template` in Go).
- The response is `application/json` with `X-Content-Type-Options: nosniff` and is
  never inserted as HTML by the client.
- Output passes a robust sanitizer (DOMPurify, sanitize-html, bleach/nh3, OWASP
  Java HTML Sanitizer, `HtmlSanitizer`) with a sane allow-list.
- Self-XSS only (user can only attack themselves) — report as info at most.

## Stack reference

| Stack | ✗ | ✓ |
|---|---|---|
| DOM | `el.innerHTML = msg`, `insertAdjacentHTML`, `document.write`, `$(x).html(msg)`, `location = userUrl` | `textContent`, `DOMPurify.sanitize`, URL scheme allow-list |
| React | `dangerouslySetInnerHTML={{__html: x}}`, `<a href={userUrl}>` (`javascript:`), `ref.current.innerHTML` | `{x}`, sanitize, validate `https?:` |
| Vue / Svelte / Angular | `v-html`, `{@html x}`, `[innerHTML]` + `bypassSecurityTrustHtml` | interpolation; Angular's built-in sanitizer |
| Jinja2 / Flask | `{{ x|safe }}`, `Markup(f"...{x}")`, `autoescape=False`, `render_template_string` with concat | default `{{ x }}` |
| Django | `mark_safe(x)`, `{% autoescape off %}`, `|safe`, `format_html` misuse (`format_html(x)` with x untrusted) | `format_html("<b>{}</b>", x)` |
| Express | `res.send("<h1>" + req.query.q + "</h1>")` | template engine with escaping |
| EJS / Pug / Handlebars | `<%- x %>`, `!= x`, `{{{ x }}}` | `<%= %>`, `= x`, `{{ }}` |
| PHP | `echo $_GET['q']`, `<?= $name ?>` | `htmlspecialchars($x, ENT_QUOTES, 'UTF-8')`, Blade `{{ }}` (not `{!! !!}`) |
| Rails | `raw(x)`, `x.html_safe`, `<%== x %>`, `link_to x, user_url` (`javascript:`) | `<%= x %>`, `sanitize` |
| Java JSP / Thymeleaf | `<%= request.getParameter("q") %>`, `${param.q}` without `<c:out>`, `th:utext` | `<c:out>`, `th:text` |
| Go | `text/template` for HTML, `template.HTML(x)` | `html/template` |
| ASP.NET | `@Html.Raw(x)`, `Response.Write(x)` | `@x` |
| Markdown | `marked(x)` → `innerHTML`, `markdown-it({html:true})` | sanitize the rendered HTML |

## Recon

Pre-scan hotspots, then grep the sinks above. For stored XSS, list the fields users
can write (name, bio, title, comment, filename, address, metadata) and find where
they are rendered — especially in **admin** views and email templates. Check
uploaded **SVG/HTML** served from the app origin, and `Content-Type` of user-file
download routes.

**Gate:** no candidates → empty file, stop.

## Verify

- Identify the exact output context and whether the encoding used matches it
  (HTML-escaping does not protect `href="javascript:..."` or JS string contexts).
- For stored XSS, trace write path → storage → read path → render.
- Note CSP: strict nonce/hash CSP lowers severity; `unsafe-inline` does not.

## Dynamic test

`"><svg onload=alert(document.domain)>`, `javascript:alert(1)` for URL sinks,
`'-alert(1)-'` for JS string context, `#<img src=x onerror=alert(1)>` for DOM sinks.

## Severity

Stored XSS that reaches admins/other users → high. Reflected/DOM needing a click → medium.
Behind strict CSP → step down. Self-XSS → info.
