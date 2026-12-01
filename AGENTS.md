# codesieve security audit

When asked to scan, audit or find vulnerabilities in this codebase, follow
`.agents/skills/sieve-audit/SKILL.md` step by step.

- Hunter instructions: `.agents/agents/sieve-hunter.md`
- Skeptic instructions: `.agents/agents/sieve-skeptic.md`
- Playbooks: `.agents/skills/sieve-audit/playbooks/`
- Engine: `PYTHONPATH=.agents python3 -m codesieve ...`

If your agent cannot start subagents, run the hunter playbooks one after another
yourself, then do the skeptic pass yourself before writing the report. Write all
output to `.sieve/` and do not modify project source files during the audit.
