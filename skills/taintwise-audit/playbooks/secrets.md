# Playbook: secrets — Hard-coded and exposed secrets

**Pre-scan rules:** `secret-*`, `jwt-weak-secret`, `docker-secret-in-build` · **CWE:** 798, 321, 259, 538, 540

## Two questions decide everything

1. **Is it a real secret?** (not a placeholder, test fixture, documented sample, or
   public-by-design identifier)
2. **Who can see it?** Classify where it lives:

| Exposure | Examples | Default severity for a real secret |
|---|---|---|
| **Shipped to clients** | Frontend bundles (`src/` of React/Vue/Svelte/Angular apps), `NEXT_PUBLIC_*`, `VITE_*`, `REACT_APP_*`, `EXPO_PUBLIC_*` env vars, mobile apps (iOS/Android sources, plists, `strings.xml`), browser extensions, desktop apps, public static files | critical/high — anyone can extract it |
| **Public repository** | Any tracked file if the repo is (or will be) public, including git history | critical/high |
| **Private repo, backend only** | Server code, CI files, IaC, Dockerfiles, committed `.env` | high/medium — insider/leak risk; rotate |
| **Build artifacts** | Docker image layers (`ENV`, `ARG`, `COPY .env`), compiled bundles, source maps | high |

Distinguish frontend vs backend by directory and build tooling: Next.js `app/` and
`pages/` files without `"use server"`/`server-only` can run on the client; anything
imported by a client component ships to the browser.

## What is NOT a secret (do not report)

Publishable/public keys by design: Stripe `pk_live_`/`pk_test_`, Google Maps / Firebase
web `apiKey` (note: check API restrictions — mention as info), Supabase **anon** key
(only safe with RLS — check policies), Sentry DSN, Algolia search-only key, Mapbox
`pk.` tokens, reCAPTCHA site key, OAuth **client IDs**, public certificates. Also
placeholders (`changeme`, `xxx`, `<your-key>`), test fixtures, AWS documentation
example keys (`AKIAIOSFODNN7EXAMPLE`), values read from env/secret managers.

Supabase **service_role** key, Stripe `sk_`/`rk_`, Firebase **admin** service
accounts, AWS secret keys, database URLs with passwords, private keys, OAuth
**client secrets**, webhook signing secrets, JWT signing secrets — are secrets.

## Recon

1. Pre-scan hits (`secret-*` rules), then grep high-signal formats: `AKIA`, `ghp_`,
   `github_pat_`, `glpat-`, `xox[bp]-`, `sk_live_`, `sk-ant-`, `sk-proj-`, `AIza`,
   `-----BEGIN .*PRIVATE KEY`, `service_role`, `mongodb+srv://`, `postgres://.*:.*@`.
2. Variable names: `password`, `secret`, `token`, `api_key`, `private_key`,
   `client_secret`, `signing`, `webhook_secret`, `credentials`, `auth` — inspect values.
3. Files: `.env*`, `*.pem`, `*.p12`, `*.key`, `id_rsa`, `credentials.json`,
   `service-account*.json`, `GoogleService-Info.plist`, `google-services.json`,
   `.npmrc`, `.pypirc`, `docker-compose*.yml`, `terraform.tfstate`, notebooks.
4. History: `git log --all -p -S '<prefix>' --oneline | head`, `git log --all --diff-filter=D --name-only` for deleted secret files. Report history exposure even if HEAD is clean.
5. Ignored-but-present files are **not** findings for a public repo (they are not
   committed) — check `git ls-files` / `git check-ignore`.

**Gate:** nothing real → empty file, stop.

## Reporting rules

- Never write the full secret anywhere. Show at most the first 4 characters.
- Say where it is exposed (client bundle, repo, history, image) and what it grants.
- Fix always includes **rotate/revoke first**, then remove from code and history
  (`git filter-repo`), then load from env/secret manager, then add scanning (pre-commit).

## Severity

Production credential in client code or public repo → critical. Same in private
repo/backend → high. Test/sandbox credentials → low. Public-by-design keys → info at most.
