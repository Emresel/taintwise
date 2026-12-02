# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [0.2.0] — 2026-12-02

First public release.

### Added
- Scanner: stdlib-only engine with 57 rules (injection, web, secrets, crypto/auth,
  infra/CI, mobile, LLM), git-aware file discovery, `.taintwiseignore`, inline
  suppressions, baselines, `--fail-on`, text/JSON/Markdown/SARIF output.
- Audit skill `taintwise-audit` with 28 playbooks and a severity guide; modes
  `full`, `quick`, `diff`, `recheck`; resumable stages.
- Agents: `taintwise-scout`, `taintwise-hunter`, `taintwise-skeptic`.
- Triage stage between scouts and hunters, themed hunter batches, attack chains.
- `taintwise report`: deterministic Markdown + SARIF report with executive summary,
  vulnerability index, data flow, PoC, dynamic-test steps, skeptic notes and coverage
  appendix; `taintwise status` for resuming.
- Fix skill `taintwise-fix` with regression tests and recheck.
- Claude Code plugin + marketplace manifests, `/taintwise:scan` and `/taintwise:fix`.
- `install.sh` for per-project installs (Claude Code and `AGENTS.md`-aware agents).
- GitHub Action with SARIF output and job summary.

[0.2.0]: https://github.com/Emresel/taintwise/releases/tag/v0.2.0
