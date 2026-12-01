---
description: Run a taintwise security audit (full | quick | diff | recheck)
argument-hint: "[full|quick|diff|recheck] [extra instructions]"
---

Run a taintwise security audit on this project using the `taintwise-audit` skill.

Mode and extra instructions from the user: $ARGUMENTS

If no mode is given, use `full`. Follow the skill's stages exactly (including the
skeptic pass and resume rules) and finish with the summary and the path to
`.taintwise/REPORT.md`.
