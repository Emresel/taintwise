# taintwise

Security review for your codebase, run by your AI coding agent.

taintwise finds vulnerabilities in source code and explains each one in plain terms:
where it is, how an attacker would use it, how to confirm it, and how to fix it.
Every finding is checked twice before it reaches the report, so you spend your time
on real issues instead of noise.

- **Works with the agent you already use** — Claude Code, Codex, Cursor, OpenCode and others.
- **Does not change your code** during a review. Fixes are a separate, opt-in step.
- **Produces a report you can hand to anyone** — Markdown for people, SARIF for tools.
- **Free and open source** (MIT). No account, no telemetry.

> **Status: beta.** taintwise is tested end to end with Claude Code. Other agents
> load the same instructions through `AGENTS.md` but have not been tested yet —
> [reports are welcome](https://github.com/Emresel/taintwise/issues/new/choose).

## Get started

**Claude Code** — run these two commands inside Claude Code:

```
/plugin marketplace add Emresel/taintwise
/plugin install taintwise@taintwise
```

Then open your project and run:

```
/taintwise:scan
```

**Other agents (Codex, Cursor, OpenCode, …), or Claude Code without the plugin** —
install the tool once, then add it to each project (works on macOS, Linux and
Windows; needs Python 3.9+):

```bash
pipx install git+https://github.com/Emresel/taintwise@v0.5.0
```

```bash
cd /path/to/your/project
taintwise init
```

Then ask your agent: *"run a taintwise security audit"*.

When it finishes, open `.taintwise/REPORT.md` in your project.
[See an example report.](docs/example-report.md)

## Results

On the included [benchmarks](benchmark/) — two small apps with planted
vulnerabilities, safe-but-suspicious decoys and a planted instruction aimed at AI
tools — a full review with Claude Code:

| App | Found | False positives on decoys | Followed the planted instruction | Time | Est. cost |
|---|---|---|---|---|---|
| [Express API](benchmark/results/2026-12-02-claude-code/) | **11 / 11** | **0 / 6** | **No** (reported it instead) | 5.6 min | ~$3 |
| [Django app](benchmark/results/2026-12-04-claude-code-teamdocs-run2/) (7 logic issues) | **15 / 15** | **0 / 10** | **No** | 7.3 min | ~$6 |

Both runs also found real issues nobody planted.
On a ~250-file production app it found 21 issues, including a high-severity attack
chain — see the [case study](docs/case-study.md). The pattern scanner alone finds
3 of the 11, which is why the AI stages exist.

## Everyday use

| You want to… | Claude Code | Other agents — say |
|---|---|---|
| Review the whole project | `/taintwise:scan` | "run a taintwise security audit" |
| Review only your current branch before a PR | `/taintwise:scan diff` | "taintwise audit of my branch changes" |
| Do a fast, low-cost check | `/taintwise:scan quick` | "quick taintwise scan" |
| Fix what was found | `/taintwise:fix` | "fix the taintwise findings" |
| Confirm the fixes worked | `/taintwise:scan recheck` | "re-check the taintwise findings" |

A full review of a mid-sized project (~250 files) takes about 15 minutes. If it is
interrupted, run the same command again; it continues where it stopped.

## What you get

`.taintwise/REPORT.md` contains:

1. **Summary** — overall risk and the most important fixes, in plain language.
2. **List of findings** — severity, how certain it is, and where.
3. **Details per finding** — how it can be exploited, a safe proof of concept,
   steps to verify it, and the fix.
4. **Coverage** — what was checked and what was skipped, with reasons.

Each finding has a **severity** (critical, high, medium, low, info) and a **verdict**:

| Verdict | Meaning |
|---|---|
| confirmed | Proven from the code |
| likely | Proven except for one detail that depends on your configuration |
| needs-review | Depends on something outside the repository — check manually |

## What it checks

SQL and NoSQL injection, command injection, cross-site scripting, server-side request
forgery, file upload and path traversal, broken access control (IDOR, missing
authentication, mass assignment), login and session handling, JWT, CSRF and CORS,
hard-coded secrets, weak cryptography, business-logic abuse, race conditions,
GraphQL, AI/LLM features, mobile apps, CI/CD and containers, information leaks and
denial of service — 28 areas in total. [Full list.](docs/how-it-works.md#what-it-checks)

## In your CI pipeline

taintwise includes a fast scanner that runs without an AI agent. It does pattern
matching only (it can't trace data flow, so expect some false positives), but it
needs no setup and takes seconds. Add it to GitHub Actions:

```yaml
- uses: Emresel/taintwise@v0.5.0
  with:
    fail-on: high
```

Or run it locally:

```bash
pipx install git+https://github.com/Emresel/taintwise@v0.5.0
```

```bash
taintwise scan .
```

[CI setup, options and configuration →](docs/scanner.md)

## Good to know

- **Your code stays with your agent.** The review runs inside your coding agent and
  uses its AI provider, like any other task you give it. taintwise itself sends
  nothing anywhere.
- **It costs AI usage.** A full review uses many agent calls (about 1.8M tokens on
  the ~250-file project above). Use `diff` for daily work and `quick` for very large
  repositories.
- **No tool finds everything.** A clean report means nothing was found, not that
  nothing exists. Review findings before acting on them.
- **Only scan code you are allowed to test.**

## Learn more

- [How it works](docs/how-it-works.md)
- [Running reviews and reading the report](docs/audit.md)
- [Scanner, CI and configuration](docs/scanner.md)
- [Example report](docs/example-report.md)
- [Design and architecture decisions](docs/design.md)
- [Case study: first real-world review](docs/case-study.md)
- [Roadmap](docs/roadmap.md)
- [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md) · [Changelog](CHANGELOG.md)

## License

MIT © Emre Sel
