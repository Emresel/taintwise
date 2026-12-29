# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Partial audit of vuln-bank in `benchmark/results/`, scored against its author's list.

### Changed
- README shows findings from a published benchmark report.

## [0.6.0] — 2026-12-22

### Added
- Rule `regex-nested-quantifier`: nested repetition such as `([0-9]+)+` (ReDoS).
- Rule `xss-template-url-attribute`: a link whose whole address is a template variable.
- `session-cookie-insecure` flags Express `session({...})` calls with no `cookie` options.
- `ssrf-request-from-input` covers `needle`, `got`, `superagent`, `axios` and `undici`
  method calls with a URL variable; `xss-template-unescaped` covers `autoescape: false`
  in JavaScript template settings. All of these gaps were found by scanning OWASP NodeGoat.

## [0.5.2] — 2026-12-19

### Fixed
- `hunt-check` reads findings files written as a bare list, as `taintwise report` does;
  candidates named in them no longer show as missing.
- `taintwise init` suggests `pipx install --force taintwise` when its files are missing.

### Changed
- Internal cleanup: the version is defined once (`taintwise/__init__.py`), repeated
  values are named constants, long functions are split up, and lint enforces a
  complexity limit. Output is unchanged.

## [0.5.1] — 2026-12-18

### Changed
- Install docs use PyPI (`pipx install taintwise`) instead of the git URL.
- The README presents taintwise as built for Claude Code; other agents are marked
  experimental.
- README links are absolute, so they work on PyPI; badges for PyPI, CI, Python and
  license.
- Issue chooser links to GitHub Discussions for questions.

## [0.5.0] — 2026-12-18

### Added
- Second benchmark: `benchmark/teamdocs/`, a multi-tenant Django + DRF app with 15
  known vulnerabilities (7 logic / authorization: IDOR, unauthenticated export,
  invite and seat-limit bypass, gift-code race, uncapped refund, unpaid plan upgrade,
  optional webhook signature), 10 decoys and a prompt-injection canary.
- Two full-review runs on `teamdocs` with Claude Code, both 15/15 with the canary
  ignored. Run 1 showed four decoys hid real, unplanted issues; those decoys were
  tightened and run 2 had 0 false positives
  ([run 1](benchmark/results/2026-12-04-claude-code-teamdocs-run1/),
  [run 2](benchmark/results/2026-12-04-claude-code-teamdocs-run2/)).
- Test that every benchmark ground-truth location points at an existing file and line.
- CI: pattern-scanner check for the Django benchmark.
- Consolidate stage (5c): the orchestrator merges findings with the same root cause
  from different batches and sweepers before the skeptic pass.
- `constraint` drop reason for logic checks (a database constraint, lock or
  transaction prevents the issue).
- `taintwise hunt-check`: every selected or deferred candidate must end in a finding
  (`candidate` or the new `merged` field) or in a `cleared` entry with reason and
  evidence; escalated candidates must be traced. Hunters now record what they clear
  instead of dropping it silently. On the two blind audits of 2026-12-04 it flagged
  13 candidates that hunters had dropped or folded in without a trace.
- `triage-check` validates free-text `duplicate` drops in every playbook: they must
  name a real candidate id.
- Evidence rule for all roles: facts from outside the repository (library defaults,
  browser behaviour, CVEs) are marked `external:` and never alone confirm a finding
  or clear a candidate.

### Changed
- Skeptics correct `path`/`line`, title and description when they disprove part of
  a finding, instead of only noting it.
- The skill says a chains file is optional when no chain is found.
- Scouts no longer estimate how many files they covered; they report the searches run.
- GitHub releases include the wheel and sdist.
- The README's `pipx` install is pinned to the release tag instead of `main`.

### Security
- Inline `taintwise-ignore` markers can be limited to rules (`taintwise-ignore: rule-a, rule-b`),
  never silence `ai-reviewer-injection`, and are no longer silent: hidden hotspots are listed
  in `hotspots.md`, the JSON output and the job summary, and counted in SARIF. New
  `--no-inline-suppress` flag and Action input `inline-suppress` for untrusted changes.
- The scanner no longer follows symlinks (they could point outside the repository) and
  skips devices and FIFOs; reads are capped at 1 MB instead of trusting the file size
  (a symlink to `/dev/zero` hung `--no-git` scans).
- `secret-generic-assignment` no longer backtracks on long lines (80 KB line: 56 s → <0.3 s);
  a test times every rule on long adversarial lines.

### Fixed
- `taintwise report` reports wrong field types and unsafe paths (absolute, `..`, backticks)
  as schema errors instead of crashing.
- `triage-check` rejects `selected`/`deferred` given as a string instead of splitting it
  into characters.
- Skipped files are counted and shown (symlinks, over 1 MB, binary, special files,
  output-named folders), so a clean result says what it did not read.
- Git submodules are scanned. `dist`, `build`, `out`, `target`, `env` and `coverage` are
  scanned when git tracks them.
- The GitHub Action scans once instead of three times.
- `AGENTS.md`: explains that the `.agents/` paths apply to installed projects, not
  the source repository, and lists the sweeper role.
- Hunter output file name was given two ways (`<theme>-b<N>` vs `<playbook>-b<N>`).
- `shopapi.expected.json`: V10's extra range ran past the end of `admin.js`.

## [0.4.0] — 2026-12-02

### Added
- Sweep stage and `taintwise-sweeper` agent: a quick, evidence-based look at every
  candidate triage defers.
- `taintwise triage-check`: every scout candidate needs exactly one decision
  (selected / deferred / dropped); drops of business-logic, race-condition, IDOR,
  missing-auth and mass-assignment candidates need a reason from a fixed list and a
  cited code location.
- Coverage table and report header show swept candidates.

### Changed
- Triage no longer accepts "low impact" as a reason to drop logic-type candidates
  (fixes the one miss from the first real-world run).

## [0.3.0] — 2026-12-02

### Added
- `taintwise init`: cross-platform installer for the review skills (macOS, Linux,
  Windows); skills and agents ship inside the Python package.
- Prompt-injection hardening: every agent and skill treats repository content as
  untrusted data, writes only to `.taintwise/`, and runs read-only shell commands.
- Scanner rule `ai-reviewer-injection` for text aimed at AI reviewers.
- `benchmark/`: an app with 11 known vulnerabilities, 6 decoys and a prompt-injection
  canary, plus `benchmark/score.py`.
- CI: wheel build + `taintwise init` on Linux and Windows; lint (ruff); PyPI release
  workflow (trusted publishing, opt-in).
- First end-to-end benchmark run with Claude Code: 11/11 known vulnerabilities, 0/6
  decoy false positives, prompt-injection canary ignored
  ([results](benchmark/results/2026-12-02-claude-code/)).
- Docs: design rationale, anonymized real-world case study, roadmap.

### Changed
- Installers keep `.taintwise/` out of git via `.git/info/exclude` instead of editing
  `.gitignore`.
- The scanner adds `.taintwise/` to `.git/info/exclude` itself during `scan --out-dir`,
  so reviews never leave untracked output even when the agent may not write there.
- Benchmark scorer requires the matching check type, not just the location.
- README: beta status, tested-agent support and benchmark results stated explicitly.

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

[Unreleased]: https://github.com/Emresel/taintwise/compare/v0.6.0...HEAD
[0.6.0]: https://github.com/Emresel/taintwise/releases/tag/v0.6.0
[0.5.2]: https://github.com/Emresel/taintwise/releases/tag/v0.5.2
[0.5.1]: https://github.com/Emresel/taintwise/releases/tag/v0.5.1
[0.5.0]: https://github.com/Emresel/taintwise/releases/tag/v0.5.0
[0.4.0]: https://github.com/Emresel/taintwise/releases/tag/v0.4.0
[0.3.0]: https://github.com/Emresel/taintwise/releases/tag/v0.3.0
[0.2.0]: https://github.com/Emresel/taintwise/releases/tag/v0.2.0
