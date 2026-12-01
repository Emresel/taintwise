# taintwise security audit

When asked to scan, audit or find vulnerabilities in this codebase, follow
`.agents/skills/taintwise-audit/SKILL.md` stage by stage. When asked to fix the
findings, follow `.agents/skills/taintwise-fix/SKILL.md`.

- Scout / hunter / skeptic instructions: `.agents/agents/taintwise-{scout,hunter,skeptic}.md`
- Playbooks: `.agents/skills/taintwise-audit/playbooks/`
- Engine: `PYTHONPATH=.agents python3 -m taintwise ...`

If your agent cannot start subagents, run the scout, hunter and skeptic roles
yourself, one playbook at a time, writing the same files. Write all output to
`.taintwise/` and do not modify project source files during an audit.
