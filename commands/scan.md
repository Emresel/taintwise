---
description: Run a codesieve security audit (quick | full | diff)
argument-hint: "[quick|full|diff] [extra instructions]"
---

Run a codesieve security audit on this project using the `sieve-audit` skill.

Mode and extra instructions from the user: $ARGUMENTS

If no mode is given, use `full`. Follow the skill's steps exactly, including the
skeptic pass, and finish with the summary and the path to `.sieve/REPORT.md`.
