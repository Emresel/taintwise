# Roadmap

taintwise is in beta. This is the plan to 1.0, in priority order. Suggestions and
help are welcome — open an issue.

## Toward 1.0

- [x] Deterministic scanner with SARIF, baselines and CI action
- [x] Scout / hunter / skeptic review with 28 playbooks
- [x] Deterministic report with coverage appendix
- [x] Fix skill with regression tests and recheck
- [x] Prompt-injection hardening for all agents
- [x] Cross-platform `taintwise init`
- [x] Benchmark with ground truth and scorer
- [x] End-to-end benchmark run published in the README
- [x] Evidence-checked triage and a sweep stage for deferred candidates (fixes the one
      real miss in the first real-world run)
- [ ] Larger benchmark: a second stack (Python/Django or Go) and more logic-class issues
- [ ] Publish to PyPI (`pipx install taintwise`)
- [ ] Verified support for at least one non-Claude agent (Codex or OpenCode)

## Later

- Dependency vulnerability data (OSV) joined with reachability from the map
- Incremental reviews: reuse the previous map and findings when only some files changed
- GitHub App / PR comments for `diff` mode
- More scanner languages (Rust, C/C++ memory-safety patterns)
