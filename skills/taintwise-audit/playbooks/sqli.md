# Playbook: sqli — SQL injection

**Pre-scan rules:** `sqli-string-build`, `sqli-orm-raw` · **CWE:** 89, 564 · **OWASP:** A03

## It is SQLi when

Attacker-influenced data changes the **syntax** of a SQL statement: values
concatenated/interpolated into the query text, dynamic identifiers (table,
column, `ORDER BY`, `LIMIT`, direction), raw fragments passed into an ORM, or a
stored value later pasted into SQL (second-order).

## It is not SQLi when

- Values go through bind parameters (`?`, `$1`, `:name`, `@p`) — even in raw SQL.
- Only server constants are interpolated (`const COLS = "id, name"`).
- Identifiers are chosen from a hard-coded allow-list/map.
- The interpolated value was cast to a number (`int()`, `Number()` + `isNaN` check,
  `strconv.Atoi` with error handling) before use.

## Stack reference (✗ vulnerable → ✓ safe)

| Stack | ✗ | ✓ |
|---|---|---|
| Python DB-API | `cur.execute(f"... id={uid}")`, `"... %s" % uid` | `cur.execute("... id=%s", (uid,))` |
| SQLAlchemy | `text(f"... {x}")`, `.filter(f"name='{x}'")`, `order_by(text(sort))` | `text("... :x").bindparams(x=x)`, `getattr(Model, allowed[sort])` |
| Django | `.raw(f"...")`, `.extra(where=[f"..."])`, `RawSQL(f"...")`, `cursor.execute("..." + x)` | ORM filters, `.raw("... %s", [x])` |
| Node mysql/mysql2/pg | `` db.query(`... ${x}`) ``, `"..." + x` | `db.query("... ?", [x])` / `$1` |
| Knex | `knex.raw(`... ${x}`)`, `whereRaw("a=" + x)`, `orderByRaw(x)` | `knex.raw("... ?", [x])`, `.where({a: x})` |
| Sequelize | `sequelize.query(`... ${x}`)`, `literal(x)` | `replacements` / `bind` options |
| Prisma | `$queryRawUnsafe(`...${x}`)`, `Prisma.raw(x)` | `` $queryRaw`... ${x}` `` (tagged template = bound) |
| TypeORM | `.where(`name = '${x}'`)`, `query("..."+x)` | `.where("name = :x", { x })` |
| Java JDBC | `stmt.executeQuery("..." + x)` | `PreparedStatement` with `setString` |
| JPA/Hibernate | `createQuery("... '" + x + "'")`, `createNativeQuery` + concat | `:param` + `setParameter` |
| Spring JdbcTemplate | `jdbc.query("..." + x, ...)` | `jdbc.query("... ?", mapper, x)` |
| MyBatis | `${x}` in mapper XML/annotations | `#{x}` |
| Go database/sql | `db.Query(fmt.Sprintf("... %s", x))` | `db.Query("... $1", x)` |
| GORM | `db.Where(fmt.Sprintf(...))`, `db.Raw("..."+x)`, `Order(x)` | `db.Where("a = ?", x)` |
| PHP PDO/mysqli | `$pdo->query("... $id")`, `"..." . $_GET['id']` | `prepare` + `execute([$id])` |
| Laravel | `DB::raw("... $x")`, `whereRaw("a=$x")`, `orderByRaw($x)` | `whereRaw("a = ?", [$x])` |
| Rails | `where("name = '#{x}'")`, `order(params[:sort])`, `find_by_sql("...#{x}")`, `pluck(params[:c])` | `where(name: x)`, `where("name = ?", x)`, `sanitize_sql_for_order` |
| C# ADO.NET | `new SqlCommand("..." + x)` | `cmd.Parameters.AddWithValue("@x", x)` |
| EF Core | `FromSqlRaw($"... {x}")`, `ExecuteSqlRaw("..." + x)` | `FromSqlInterpolated($"... {x}")` |

## Recon

1. Start with pre-scan hotspots for this playbook.
2. Grep for raw-query entry points of the ORM in use (see table) and for SQL
   keywords inside string building: `SELECT|INSERT|UPDATE|DELETE|WHERE|ORDER BY`
   near `+`, `${`, `#{`, `%s`, `.format(`, `f"`, `Sprintf`, `String.format`.
3. Find **project wrappers** (`db.ts`, `repository.py`, `BaseDao`) that take a SQL
   string. Then treat every caller of the wrapper as a candidate.
4. Dynamic identifiers: grep `sort`, `order`, `orderBy`, `column`, `field`,
   `direction`, `table` near query code.
5. Stored procedures/functions that build dynamic SQL (`EXEC(@sql)`, `EXECUTE format(...)`).

**Gate:** no candidates → write an empty findings file and stop.

## Verify each candidate

- Trace the interpolated value back to a request source, or to a DB column that
  users can write (second-order).
- Check casts/validators on the way. Escaping helpers (`mysql.escape`,
  `pg-format %L`, `quote()`) are acceptable **only** if applied to every piece and
  in the right context (`%I` for identifiers).
- For identifiers: is the allow-list complete, or does it fall back to user input?
- Note the DB engine and privileges (stacked queries? `xp_cmdshell`? `COPY TO PROGRAM`?).

## Dynamic test (for the report)

Boolean pair (`' AND 1=1--` vs `' AND 1=2--`), time-based (`'; SELECT pg_sleep(5)--`),
or `ORDER BY 1`/`ORDER BY 99` for identifier injection. Non-destructive payloads only.

## Severity

Unauthenticated → critical. Authenticated read of other users' data → high.
Blind with strict least-privileged DB user → medium. Admin-only → step down one.
