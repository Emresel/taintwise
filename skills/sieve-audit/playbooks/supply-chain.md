# Playbook: supply-chain

**Hotspot categories:** `ci`, `container`, `supply-chain`, `cloud` · **CWEs:** 94, 250, 494, 829, 1357, 284

The code that builds, ships and hosts the app.

## CI/CD (GitHub Actions, GitLab CI, others)

- Expression injection: `${{ github.event.* }}` attacker-controlled fields inside
  `run:` scripts or `actions/github-script` code.
- `pull_request_target` / `workflow_run` / `issue_comment` triggers that check out
  and execute fork code (build, test, install scripts) with secrets or a write token.
- Artifacts or caches produced by untrusted workflows consumed by privileged ones.
- `permissions:` missing (defaults may be write) or `write-all`.
- Third-party actions pinned to tags instead of SHAs; self-hosted runners on public repos.
- Secrets echoed to logs, passed as CLI args, or exposed to steps that do not need them.

## Containers

- Base images unpinned/`latest`, running as root, secrets in `ENV`/`ARG`/copied
  files, `curl | sh` installers, `ADD` from URLs, broad `COPY . .` that bakes in
  `.env`/`.git` (check `.dockerignore`).
- Compose/Kubernetes: privileged containers, host mounts (`/var/run/docker.sock`),
  `hostNetwork`, missing resource limits, secrets in plain manifests.

## Infrastructure as code

- Security groups `0.0.0.0/0` on admin/DB ports; public buckets/blob containers;
  wildcard IAM (`"Action": "*"`, `"Principal": "*"`); databases publicly accessible;
  missing encryption at rest is low unless data is sensitive.

## Dependencies

- `postinstall`/`preinstall` scripts in the project's own `package.json` that fetch
  remote code; git/URL dependencies; dependency confusion risk (internal package
  names without a scoped registry config).
- Do **not** try to list CVEs from memory. If a lockfile exists, recommend running
  `npm audit` / `pip-audit` / `osv-scanner` and mention it once in the report.

## Severity hints

Fork-triggered code execution with secrets → critical. Expression injection on
issue/PR text → high. Unpinned actions/images → low.
