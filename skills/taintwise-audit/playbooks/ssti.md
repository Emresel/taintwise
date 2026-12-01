# Playbook: ssti — Server-side template injection

**Pre-scan rules:** `ssti-template-from-input` · **CWE:** 1336, 94 · **OWASP:** A03

## It is SSTI when

The **template source** (not just the data) contains attacker input, so template
syntax like `{{7*7}}`, `${7*7}`, `<%= 7*7 %>`, `#{7*7}`, `*{7*7}` is evaluated.
Typical: building a template string by concatenation, user-editable email/page
templates, "custom message" features, error pages that render the path.

## It is not when

- Input is passed only as a context variable to a fixed template file.
- A logic-less engine (Mustache) renders user templates **and** no dangerous
  helpers/partials are exposed — usually only an XSS concern then.
- The engine is truly sandboxed (Jinja2 `SandboxedEnvironment`, Twig sandbox,
  Liquid) and no unsafe objects are in the context — still check for sandbox escapes
  via exposed objects (e.g. passing `request`, `config`, ORM models).

## Stack reference

| Engine | ✗ | ✓ |
|---|---|---|
| Jinja2 / Flask | `render_template_string("Hi " + name)`, `Template(user_tpl).render()`, `env.from_string(x)` | `render_template_string("Hi {{ n }}", n=name)` |
| Django templates | `Template(request.POST["tpl"]).render(ctx)` | fixed templates |
| Mako | `Template(user).render()` | fixed templates |
| EJS | `ejs.render(req.body.tpl, data)` | `res.render("view", data)` |
| Nunjucks | `nunjucks.renderString(user, ctx)` | `render("file.njk", ctx)` |
| Handlebars | `Handlebars.compile(user)(ctx)` (prototype access → RCE in old versions) | precompiled templates |
| Pug | `pug.render(user)` | `pug.renderFile` |
| Twig | `$twig->createTemplate($user)` | file templates; sandbox policy |
| Smarty | `$smarty->fetch('string:' . $user)` | file templates; `Smarty_Security` |
| FreeMarker | `new Template("t", new StringReader(user), cfg)` | `TemplateClassResolver.SAFER_RESOLVER`, no user templates |
| Velocity | `Velocity.evaluate(ctx, w, "t", user)` | fixed templates, `SecureUberspector` |
| Thymeleaf | returning user input as the view name (`return "redirect:" + x` is fine; `return x` / `__${x}__` preprocessing is not) | fixed view names |
| ERB | `ERB.new(params[:tpl]).result(binding)` | fixed templates |
| Go | `template.New("").Parse(user)` (text/template, html/template) | parse constants only |

## Recon

Grep for engine entry points that take a **string**: `render_template_string`,
`from_string`, `Template(`, `renderString`, `compile(`, `createTemplate`,
`string:`, `StringReader`, `evaluate(`, `ERB.new`, `.Parse(`. Also look at features
where users customize emails, notifications, invoices, CMS pages.

**Gate:** no candidates → empty file, stop.

## Verify

Confirm the template string itself contains request/DB-user data. Note the engine
and whether sandboxing is enabled; RCE gadgets differ per engine.

## Dynamic test

Polyglot probe `${{<%[%'"}}%\.` then engine-specific arithmetic: `{{7*7}}`, `${7*7}`,
`<%= 7*7 %>`, `#{7*7}`; expect `49`.

## Severity

Unsandboxed engine with user template → critical (RCE). Sandboxed with only data
disclosure → medium. Logic-less with HTML output → treat as XSS.
