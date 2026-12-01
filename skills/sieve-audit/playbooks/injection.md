# Playbook: injection

**Hotspot categories:** `injection` · **CWEs:** 89, 943, 78, 95, 1336, 90, 643, 1321

Anything where attacker data is interpreted as code or query syntax by another
interpreter: SQL, NoSQL, shell, the language runtime itself, template engines,
LDAP, XPath, and JavaScript prototype chains.

## Discover sinks

Start from hotspots, then search for project-specific wrappers (e.g. a
`db.ts` helper that calls `pool.query`) — those wrappers are where most real
bugs hide, because the pre-scan only sees the raw call.

| Kind | Look for |
|---|---|
| SQL | `query(`, `execute(`, `raw(`, `$queryRawUnsafe`, `knex.raw`, `whereRaw`, `orderByRaw`, `sequelize.query`, `createQuery`/`createNativeQuery` with `+`, JDBC `Statement` (not `PreparedStatement`), `fmt.Sprintf` + `db.Query`, Rails `where("... #{}")`, Laravel `DB::raw`, Django `.raw()`/`.extra()`/`RawSQL` |
| Dynamic identifiers | `ORDER BY ${sort}`, table/column names from input — **binding does not protect identifiers** |
| NoSQL | Mongo filters from `req.body`/`req.query` objects, `$where`, `$expr`, `mapReduce`, aggregation stages from input |
| OS command | `exec`, `execSync`, `spawn(...{shell:true})`, `os.system`, `subprocess(..., shell=True)`, `Runtime.exec`, backticks, `system`/`popen`/`proc_open`; also arguments starting with `-` injected into `git`, `curl`, `ffmpeg`, `tar`, `zip` (argument injection) |
| Code eval | `eval`, `new Function`, `vm.run*`, `setTimeout(string)`, Python `exec`/`eval`, `__import__`, Ruby `send`/`constantize`/`instance_eval` with input, Java `ScriptEngine`, SpEL/OGNL/MVEL |
| Template (SSTI) | `render_template_string`, `Template(user)`, `from_string`, `Handlebars.compile(user)`, `ejs.render(user)`, Twig `createTemplate`, Velocity/Freemarker evaluate |
| LDAP / XPath | filter strings with `(uid=` + input; `xpath()` with concatenation |
| Prototype pollution | recursive `merge`/`extend`/`set(obj, path, value)` with input keys; `obj[key1][key2] = v` |

## Trace

Sources: request params/query/body/headers/cookies, path params, uploaded file
names and contents, GraphQL args, WebSocket messages, queue payloads, DB values
originally written by users (second-order), and environment only if an attacker
can set it.

## What actually neutralizes it

- SQL: placeholders/bind params (`?`, `$1`, `:name`), ORM query builders with
  values (not raw fragments), tagged templates like Prisma `$queryRaw\`...\`` and
  `sql\`...\`` (safe), allow-listed identifiers.
- NoSQL: casting to string/number, schema validation (zod/joi/pydantic) that
  rejects objects, `mongo-sanitize`/`sanitizeFilter`.
- Shell: argument arrays without a shell, `--` before user args, strict allow-lists.
  `shlex.quote`/`escapeshellarg` are acceptable when used on *every* interpolated part.
- Templates: user data passed only as context variables.

## Common false positives

- Interpolating **constants** or server-built fragments (e.g. a `const WHERE_CLAUSE`)
  with values still bound — report nothing.
- `eval` in build tooling, migrations, test helpers, or on hard-coded strings.
- `exec` in Python used on a module loader with fixed input.
- Prisma `$queryRaw` tagged template (safe) vs `$queryRawUnsafe` (unsafe).

## Severity hints

Unauthenticated SQLi/command injection/SSTI/eval → critical. Authenticated → high.
Blind/limited (e.g. only `ORDER BY` with strict DB perms) → medium.
Prototype pollution without a reachable gadget → low/needs-review.
