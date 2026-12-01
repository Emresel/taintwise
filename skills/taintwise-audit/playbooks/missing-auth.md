# Playbook: missing-auth — Missing authentication & broken function-level authorization

**Pre-scan rules:** `authz-route-without-guard` (info-level leads) · **CWE:** 306, 862, 863, 285, 269 · **OWASP:** A01, API5

Object ownership is `idor.md`. This playbook is about **who may call a function at all**.

## Classes

1. **Unauthenticated sensitive endpoint** — reads/writes user data, triggers costly
   or dangerous actions (email sending, exports, payments, admin actions, internal
   tooling, debug/metrics/actuator, file listing, health endpoints that leak config)
   with no authentication.
2. **Authenticated but missing role check** — any logged-in user can call admin/
   staff/owner-only functions (user management, refunds, feature flags, impersonation,
   billing changes, role assignment).
3. **Incomplete or bypassable authorization**:
   - Guard on some HTTP methods only (GET protected, POST/PUT/DELETE not), or
     `HEAD`/`OPTIONS` falls through.
   - Matcher order/pattern bugs: Spring `permitAll()` before specific rules, regex
     anchors, trailing slash, case, `;jsessionid`, `%2e`, `/api/v1` vs `/api/v2`.
   - Middleware applied to a router but the route is registered on another router
     or before `app.use(auth)`.
   - Role read from client-controllable data (request header, body field, unsigned
     cookie, JWT claim from an unverified token, `localStorage`).
   - Client-side-only checks (hidden buttons, frontend route guards, mobile app checks).
   - Fail-open logic: exceptions caught and treated as allowed; `if (user.role !== 'user')` style negative checks.
   - Internal/microservice endpoints assumed private but exposed via gateway.
   - Serverless functions / Next.js API routes / server actions with no auth call.

## It is not when

A global guard covers the route (check bootstrap: `app.use(requireAuth)` before
routers, Django `LoginRequiredMiddleware`, Spring `anyRequest().authenticated()`,
NestJS global `APP_GUARD`, ASP.NET `FallbackPolicy`), or the endpoint is genuinely
public by design (login, signup, password-reset request, public catalog, webhooks
**with signature verification**).

## Stack reference

| Stack | Where auth is declared |
|---|---|
| Django / DRF | `@login_required`, `LoginRequiredMixin`, `permission_classes`, `DEFAULT_PERMISSION_CLASSES` (default `AllowAny`!) |
| Flask | `@login_required`, `before_request`, blueprint-level hooks |
| FastAPI | `Depends(get_current_user)`, router `dependencies=[...]` |
| Express | `router.use(auth)`, per-route middleware `app.get(p, auth, h)`; order matters |
| NestJS | `@UseGuards`, global guards, `@Public()` decorators that skip guards |
| Next.js | `middleware.ts` `matcher`, `getServerSession` in route handlers/server actions |
| Rails | `before_action :authenticate_user!` with `only:`/`except:`, `skip_before_action` |
| Spring Security | `SecurityFilterChain` `requestMatchers`, `@PreAuthorize`, `@Secured` (+ `@EnableMethodSecurity`) |
| Go | middleware chain per router group (chi `r.Group`, gin `group.Use`) |
| Laravel | `Route::middleware('auth')`, `can:` middleware, policies |
| ASP.NET | `[Authorize]`, `[AllowAnonymous]`, `FallbackPolicy` |

## Recon

Build the route matrix: method, path, handler, auth guard, role guard, source of
role. Diff sibling routes (the one without the decorator), look for
`AllowAny`/`permitAll`/`@Public`/`skip_before_action`/`[AllowAnonymous]`, and list
admin/internal/debug routes.

**Gate:** no routes (library/CLI) → empty file, stop.

## Dynamic test

Call the endpoint without a session; with a low-privilege session; with alternate
methods and path variants (`/admin/users/`, `/Admin/users`, `/admin/users;x`).

## Severity

Unauthenticated admin/data access → critical. Low-priv user → admin function → high/critical.
Unauthenticated access to non-sensitive function → low/medium.
