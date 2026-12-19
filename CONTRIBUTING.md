# Contributing to taintwise

Thanks for helping. The most valuable contributions are:

1. **False-positive / false-negative reports** with a minimal code sample.
2. **New or sharper scanner rules** (high signal beats high recall here — the audit
   stage provides recall).
3. **Playbook improvements**: framework-specific vulnerable vs. safe patterns, better
   "it is not" sections, verification steps.

## Development setup

No dependencies are needed beyond Python 3.9+.

```bash
git clone https://github.com/Emresel/taintwise && cd taintwise
python3 -m unittest discover -s tests -t . -v
python3 -m taintwise scan .          # the repo must stay clean
ruff check .                         # lint (pip install ruff)
claude plugin validate .             # if you have Claude Code
```

## Adding a scanner rule

1. Add it to the matching file in `taintwise/rules/` (format: [docs/writing-rules.md](docs/writing-rules.md)).
   Set `playbook` to an existing playbook.
2. Add a vulnerable example to `tests/fixtures/vulnapp/` and its expected
   `(file, rule_id)` pair to `test_vulnerable_fixture_detected` in `tests/test_engine.py`.
3. Make sure `tests/fixtures/safeapp/` (idiomatic safe code) still produces no hotspots.
4. Run the tests and a self-scan.

## Editing playbooks and agents

Playbooks live in `skills/taintwise-audit/playbooks/`. Keep the common structure:
*it is / it is not*, stack reference (✗ / ✓), recon, gate, verify, dynamic test,
severity. If you add a playbook, add it to the group table in
`skills/taintwise-audit/SKILL.md` (a test checks the two stay in sync) and route at
least one rule to it if a pattern makes sense.

Agent role files (`agents/*.md`) and skills are prompts: keep them short, concrete and
testable. Describe changes in the PR with an example of the behaviour before/after.

## Pull requests

- One topic per PR; include tests for engine and rule changes.
- Keep the engine dependency-free and compatible with Python 3.9.
- Do not commit real secrets, even "expired" ones. Build key-shaped test strings at
  runtime if you need them (see `test_secret_redacted`).
- By contributing you agree that your contribution is licensed under the MIT License.

## Releasing (maintainers)

1. Update `__version__` in `taintwise/__init__.py` (`pyproject.toml` reads it from
   there) and `version` in `.claude-plugin/plugin.json` (a test checks they match),
   and add a section to `CHANGELOG.md`.
2. Commit, tag `vX.Y.Z`, push the tag, and publish a GitHub release for it.
3. The `release` workflow builds the package and publishes it to PyPI.

One-time PyPI setup: on pypi.org, add a *trusted publisher* (GitHub) for
`Emresel/taintwise`, workflow `release.yml`, environment `pypi`, then set the
repository variable `PYPI_PUBLISH=true`. Until then releases build the package but
skip publishing. No API token is stored in the repository.
