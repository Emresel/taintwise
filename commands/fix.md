---
description: Fix findings from the last taintwise audit, with regression tests
argument-hint: "[finding IDs | severity] [extra instructions]"
---

Fix security findings from `.taintwise/findings.json` using the `taintwise-fix` skill.

Selection and instructions from the user: $ARGUMENTS

If nothing is specified, propose all confirmed critical/high findings and wait for
the user to confirm the selection before editing code.
