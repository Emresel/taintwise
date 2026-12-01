# Playbook: nosqli — NoSQL injection

**Pre-scan rules:** `nosqli-operator-injection` · **CWE:** 943 · **OWASP:** A03

## It is NoSQLi when

- A request value that can be an **object** reaches a query filter, letting the
  attacker inject operators: `{"password": {"$ne": null}}`, `{"$gt": ""}`, `$regex`.
- Server-side JavaScript runs with user data: `$where`, `$function`, `$accumulator`,
  `mapReduce`, `db.eval`.
- Aggregation pipelines, projections or sort specs are built from user objects.
- Query strings in other stores are concatenated: Redis `EVAL` scripts, Cassandra
  CQL, Elasticsearch `query_string`/scripts, CouchDB Mango, DynamoDB expressions
  assembled from input.

## It is not when

- Values are coerced (`String(x)`, `str(x)`, `Number(x)`) or validated by a schema
  that rejects objects (zod/joi/yup/pydantic/class-validator with `@IsString`).
- Mongoose schema casting applies **and** `strictQuery`/`sanitizeFilter` is on
  (note: Mongoose casts values for typed paths, but `$`-operators in a top-level
  object still pass in many versions — check).

## Stack reference

| Stack | ✗ | ✓ |
|---|---|---|
| Express + Mongo driver | `users.findOne({ user: req.body.user, pass: req.body.pass })` with JSON body | `findOne({ user: String(req.body.user) })` |
| Express query parser | `?user[$ne]=x` becomes an object via `qs` | `app.set('query parser', 'simple')`, validation |
| Mongoose | `Model.find(req.query)`, `find({ $where: `this.a == '${x}'` })` | explicit fields, `mongoose.set('sanitizeFilter', true)` |
| PyMongo | `coll.find(request.json)` / `{"name": request.json["name"]}` (can be dict) | type check `isinstance(x, str)` |
| PHP | `$coll->find(['user' => $_GET['user']])` with `user[$ne]=` | `(string)$_GET['user']` |
| Elasticsearch | `query_string: { query: userInput }` | `match`/`term` queries with the value |
| Redis | `EVAL "..." .. userInput` | pass via `ARGV`/`KEYS` |

## Recon

Grep the DB client calls (`find`, `findOne`, `aggregate`, `updateOne`, `deleteMany`,
`countDocuments`, `$where`, `mapReduce`, `query_string`, `script`, `EVAL`), then
inspect whether arguments include `req.body`, `req.query`, `request.json`,
`request.args`, GraphQL `JSON` scalars, or spreads (`...req.body`).

**Gate:** no candidates → empty file, stop.

## Verify

- Can the source be a non-primitive? JSON bodies always can; query strings can with
  `qs`/PHP array syntax; form bodies depending on parser (`extended: true`).
- Login/reset/lookup endpoints are the high-value targets (auth bypass).

## Dynamic test

`POST /login {"username":"admin","password":{"$ne":null}}`;
`GET /items?name[$regex]=.*`.

## Severity

Auth bypass → critical. Data disclosure across users → high. `$where` JS execution → high.
