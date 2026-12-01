# Playbook: mass-assignment — Over-posting / object property authorization

**Pre-scan rules:** `mass-assignment` · **CWE:** 915, 213 · **OWASP:** API3

## It is mass assignment when

Client-supplied objects are bound to models wholesale, so a user can set fields
they should not: `role`, `isAdmin`, `permissions`, `ownerId`/`userId`, `tenantId`,
`emailVerified`, `balance`, `price`, `status`, `plan`, `createdAt`.

Also the **read** side ("excessive data exposure"): returning whole ORM objects so
responses include `passwordHash`, tokens, internal flags, or other users' fields.

## It is not when

Only allow-listed fields are copied (DTOs, serializers with explicit `fields`,
strong parameters, `pick()`, Pydantic models without the sensitive fields), and
responses are serialized through explicit output schemas.

## Stack reference

| Stack | ✗ | ✓ |
|---|---|---|
| Express/Mongoose | `User.create(req.body)`, `Object.assign(user, req.body)`, `{...req.body}`, `findByIdAndUpdate(id, req.body)` | `const { name, bio } = req.body` |
| Prisma | `prisma.user.update({ data: req.body })` | explicit `data: { name, bio }`, zod schema |
| Sequelize | `User.update(req.body, ...)` | `fields: ['name', 'bio']` option |
| Django REST | `ModelSerializer` with `fields = "__all__"` or missing `read_only_fields` | explicit `fields`, `read_only_fields` |
| Django forms | `ModelForm` with `fields = "__all__"` / `exclude` | explicit `fields` |
| FastAPI / Pydantic | one model for input & DB including `is_admin` | separate `UserUpdate` schema |
| Rails | `params.permit!`, `params.require(:user).permit(:role, ...)` including privileged attrs | strong params with safe attrs only |
| Spring | `@ModelAttribute User user` / `@RequestBody User` bound directly to the entity | DTOs, `@InitBinder setAllowedFields` |
| Laravel | `$guarded = []`, `$user->update($request->all())` | `$fillable` allow-list, `$request->validated()` |
| ASP.NET | `TryUpdateModelAsync(user)` without include list, binding to entity | view models / `[Bind]` include list |
| Go | `json.NewDecoder(r.Body).Decode(&user)` on the DB struct | separate input struct |

## Recon

Grep the ✗ patterns; for each create/update handler compare accepted fields with
the model's sensitive fields. Also inspect response serialization of user/account
objects.

**Gate:** none → empty file, stop.

## Dynamic test

`PATCH /api/me {"name":"x","role":"admin"}` then re-fetch the profile.

## Severity

Privilege escalation (`role`, `isAdmin`) → critical/high. Ownership/tenant change → high.
Price/balance tampering → high. Exposure of password hashes/tokens → high; other PII → medium.
