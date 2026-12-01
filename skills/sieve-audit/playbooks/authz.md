# Playbook: authz

**Hotspot categories:** `authz` · **CWEs:** 284, 285, 639, 862, 863, 915

Whether an authenticated (or anonymous) caller can act on **objects or functions
they should not**. Pattern scanners are weakest here; this playbook relies on
reading the route table.

## Method

1. **Build the route matrix.** From `.sieve/map.md`, list every route/resolver with:
   method, path, handler, auth middleware applied, role check, and the object IDs it
   takes. Check router-level middleware (`router.use(auth)`, `@login_required` on a
   class, Spring `SecurityFilterChain` matchers, Rails `before_action` with `only:`/`except:`).
2. **Missing authentication.** Routes that read/modify user data or trigger costly
   actions with no auth. Compare sibling routes — the one without the decorator is
   often the bug. Watch for matcher ordering (`permitAll` before specific rules),
   path normalization differences (`/admin/` vs `/admin`, case, `;` params, `%2e`),
   and HTTP method gaps (auth on POST, not on PUT).
3. **IDOR / BOLA.** For each handler taking an ID (path, query, body, GraphQL arg):
   is the lookup scoped to the caller (`where(owner_id=current_user.id)`,
   `user.posts.find(id)`, tenant filter) or checked after loading? Look at
   list/search/export endpoints and nested resources (`/orgs/:org/projects/:id` —
   is `:id` verified to belong to `:org`?).
4. **Function-level authz.** Admin/staff actions protected only in the UI, by a
   client-supplied role, or by `isAdmin` read from the request/JWT without
   verification.
5. **Mass assignment.** `Model.create(req.body)`, `**request.json`, `params.permit!`,
   `$request->all()`, serializers with `fields='__all__'` — can the caller set
   `role`, `isAdmin`, `ownerId`, `tenantId`, `price`, `verified`?
6. **Multi-tenant leaks.** Caches, background jobs, file storage paths and search
   indexes keyed without the tenant; GraphQL field resolvers that skip the parent
   check.

## Common false positives

- Global middleware applied before the router (check the app bootstrap).
- Row-level security in the database (Postgres RLS, Supabase policies) — read the
  policies before rejecting; a permissive policy is itself a finding.
- IDs that are unguessable **and** the resource is intended to be link-shareable.

## Severity hints

Cross-tenant read/write or unauthenticated access to user data → high/critical.
IDOR on low-sensitivity data → medium. Privilege escalation to admin → critical.
