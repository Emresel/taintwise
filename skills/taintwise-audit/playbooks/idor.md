# Playbook: idor — Insecure direct object reference (BOLA)

**Pre-scan rules:** none reliable (pattern-blind class) · **CWE:** 639, 284, 566 · **OWASP:** A01, API1

## It is IDOR when

An endpoint takes an object identifier (path, query, body, header, GraphQL arg,
WebSocket message) and reads, modifies or deletes that object **without checking
that the caller owns it or is allowed to access it**. Variants:

- Horizontal: user A reads/edits user B's order, invoice, file, message.
- Cross-tenant: org A's member accesses org B's resources (`/orgs/:orgId/...` where
  `:orgId` or the nested `:projectId` is not tied to the caller's membership).
- Nested-resource mismatch: `/projects/1/tasks/99` checks project 1 but task 99
  belongs to project 2.
- Write-side: `PUT /comments/:id`, `DELETE /files/:id`, "transfer ownership".
- Indirect references: filenames, emails, slugs, sequential invoice numbers,
  signed-but-not-bound URLs, export job IDs, websocket room IDs.
- List/search/export endpoints that accept a `userId`/`ownerId` filter.

## It is not when

- The query is scoped to the caller: `Order.objects.get(id=id, user=request.user)`,
  `current_user.orders.find(id)`, `where: { id, ownerId: session.userId }`.
- A policy/permission check runs **after load and before use**
  (`authorize! :update, @post`, `@PreAuthorize("@perm.canEdit(#id)")`,
  `this.authorizationService.assert(...)`, `Gate::authorize`).
- DB row-level security enforces ownership (verify the policies).
- The resource is intentionally public or shareable-by-link with unguessable IDs
  (UUIDv4/random tokens) — then check the link cannot be enumerated or leaked.

## Stack reference

| Stack | ✗ | ✓ |
|---|---|---|
| Django | `Invoice.objects.get(pk=pk)` | `get_object_or_404(Invoice, pk=pk, owner=request.user)` |
| DRF | `queryset = Invoice.objects.all()` with no `get_queryset` filter / object permission | `get_queryset()` filtered by `request.user`; `has_object_permission` |
| Flask/SQLAlchemy | `Doc.query.get(id)` | `Doc.query.filter_by(id=id, owner_id=current_user.id).first_or_404()` |
| Express/Mongoose | `Order.findById(req.params.id)` | `Order.findOne({ _id: id, user: req.user.id })` |
| Prisma | `prisma.doc.update({ where: { id } , data })` | `where: { id, ownerId: user.id }` (or check first) |
| Rails | `Post.find(params[:id])` | `current_user.posts.find(params[:id])` / Pundit |
| Spring | `repo.findById(id)` | `repo.findByIdAndOwner(id, principal)` / `@PostAuthorize` |
| Go | `db.First(&doc, id)` | `db.Where("id = ? AND owner_id = ?", id, uid).First(&doc)` |
| Laravel | `Post::findOrFail($id)` | `$this->authorize('update', $post)` / scoped relationship |
| ASP.NET | `_db.Docs.FindAsync(id)` | `_db.Docs.FirstOrDefaultAsync(d => d.Id == id && d.OwnerId == uid)` |
| Supabase/Firebase | Client-side queries with permissive RLS / rules (`using (true)`, `allow read: if true`) | policies bound to `auth.uid()` |

## Recon

From the route matrix (`.taintwise/map.md`), list every handler that takes an ID
or reference. Prioritize: user data, payments, files, messages, admin objects,
multi-tenant resources, exports, and GraphQL mutations.

**Gate:** no ID-taking endpoints → empty file, stop.

## Verify (per endpoint)

1. Where does the object load happen? Is the query scoped to the caller/tenant?
2. If not scoped, is there an explicit check between load and use — on **every**
   method (GET/PUT/PATCH/DELETE) and **every** code path (early returns, error paths)?
3. For nested routes, is the child tied to the parent and the parent to the caller?
4. Are IDs guessable (integers, short codes) or leaked elsewhere (lists, emails)?

## Dynamic test

Two accounts A and B: create a resource as B, request it as A by ID (read, then a
harmless update). For tenants, repeat with an object from another org.

## Severity

Write/delete on others' data or cross-tenant access → high (critical for
financial/health data). Read of sensitive PII → high. Read of low-sensitivity data → medium.
