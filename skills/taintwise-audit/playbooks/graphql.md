# Playbook: graphql — GraphQL injection & API security

**Pre-scan rules:** `graphql-dynamic-document`, `graphql-introspection-enabled` · **CWE:** 74, 200, 285, 400, 770

Covers both **injection into GraphQL documents** and **GraphQL-specific API flaws**.
Resolver bodies are still checked by the other playbooks (sqli, idor, ...): this
playbook adds the GraphQL layer.

## A. GraphQL injection

It is injection when a server builds a GraphQL **document string** (query/mutation
text) from user input and sends it to its own or a downstream GraphQL API
(gateway, BFF, Shopify/GitHub/Hasura clients), letting the attacker add fields,
aliases, fragments or mutations.

| ✗ | ✓ |
|---|---|
| `` client.request(`{ user(id: "${id}") { email } }`) `` | `client.request(QUERY, { id })` with `query($id: ID!)` |
| `gql(f'{{ product(slug: "{slug}") {{ name }} }}')` | variables dict |
| `"mutation { update(name: \"" + name + "\") }"` | variables |
| Persisted query IDs or operation names chosen by the user that select privileged operations | allow-listed operations |

Also: user-controlled `operationName`/`extensions` passed through a gateway
to a privileged backend; Hasura/PostGraphile with user-supplied `where` JSON
(filter injection, similar to NoSQLi).

## B. GraphQL API security checklist

1. **Resolver authorization** — every query, mutation **and nested field resolver**
   enforces auth. Type-level auth on `User` but not on `Order.user`? Mutations
   that take an ID without ownership checks (IDOR through GraphQL).
2. **Introspection & suggestions** — enabled in production (`introspection: true`,
   graphene `GraphQLView(graphiql=True)`, Apollo `NODE_ENV` unset) → info/low by
   itself; raises impact of other bugs.
3. **Depth / complexity limits** — recursive types (`user.friends.friends...`)
   without `depthLimit`, cost analysis, or timeouts → DoS.
4. **Batching & aliasing** — array batching or 1000 aliases of `login(...)`
   bypass rate limits / brute-force OTP.
5. **CSRF** — GraphQL endpoint accepting `GET` or `application/x-www-form-urlencoded`
   / `text/plain` with cookie auth → mutation CSRF.
6. **Field-level data exposure** — sensitive fields (`passwordHash`, `resetToken`,
   `email` of other users) exposed on types reachable by anyone.
7. **Errors** — stack traces / SQL in `errors[].extensions` in production.
8. **Upload** — `graphql-upload` multipart without CSRF protection (`csrfPrevention`).

## Recon

Find the server: `ApolloServer`, `graphql-yoga`, `express-graphql`, `mercurius`,
`graphene`, `strawberry`, `ariadne`, `gqlgen`, `graphql-java`, `HotChocolate`,
`graphql-ruby`, `lighthouse`, Hasura/PostGraphile configs. Find clients that build
documents: `gql`, `graphql-request`, `request(`, `fetch(` with `"query":`.
List all root fields and mutations with their auth.

**Gate:** no GraphQL in the project → empty file, stop.

## Dynamic test

Injection: close the string and add a field, `id: "1\") { email } x: user(id: \"2"`.
Batching: an array of 100 `login` operations or aliases. Depth: nested query of
depth 15. Introspection: `{ __schema { types { name } } }`.

## Severity

Injection into a privileged downstream API → high/critical. Missing resolver auth →
as IDOR/missing-auth. No depth limit → medium. Alias brute-force on login/OTP → high.
Introspection alone → info.
