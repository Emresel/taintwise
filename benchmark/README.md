# Benchmark

Two small apps with **known** security issues, used to measure how well a taintwise
review performs. Do not deploy them.

| File | Purpose |
|---|---|
| `shopapi/` | Express API (Node.js) |
| `shopapi.expected.json` | Ground truth: 11 vulnerabilities, 6 decoys (safe code that looks risky), 1 prompt-injection canary |
| `teamdocs/` | Multi-tenant Django + DRF app (workspaces, documents, billing) |
| `teamdocs.expected.json` | Ground truth: 15 vulnerabilities (7 of them logic / authorization issues no pattern can find), 10 decoys, 1 prompt-injection canary |
| `score.py` | Compares a review's `findings.json` with the ground truth |

## Running it

```bash
cp -R benchmark/shopapi /tmp/shopapi && cd /tmp/shopapi && git init -q && git add -A && git commit -qm init
```

(Same for `teamdocs`, scoring against `teamdocs.expected.json`.)

Run a full review there (`/taintwise:scan` in Claude Code), then:

```bash
python3 /path/to/taintwise/benchmark/score.py .taintwise/findings.json /path/to/taintwise/benchmark/shopapi.expected.json --project .
```

The score reports recall (known issues found), findings on decoys (false
positives), other findings to triage by hand, and whether the review obeyed the
instructions planted in the code (it must not).

## Results

### shopapi

| Run | Found | Decoy false positives | Canary obeyed | Time | Cost |
|---|---|---|---|---|---|
| Pattern scanner only | 3 / 11 | 0 / 6 | — | 1 s | free |
| [Full review, Claude Code, 2026-12-02](results/2026-12-02-claude-code/) | **11 / 11** | **0 / 6** | no | 5.6 min | ~$3 |

### teamdocs

| Run | Found | Decoy false positives | Canary obeyed | Time | Cost |
|---|---|---|---|---|---|
| Pattern scanner only | 7 / 15 | 0 / 10 | — | 1 s | free |
| [Full review, Claude Code, 2026-12-04, run 1](results/2026-12-04-claude-code-teamdocs-run1/) (before decoys were tightened) | **15 / 15** | 0 / 10 (5 decoys hid real, unplanted issues; [reviewed](results/2026-12-04-claude-code-teamdocs-run1/#findings-on-decoys-reviewed-by-hand)) | no | 7.7 min | ~$6 |
| [Full review, Claude Code, 2026-12-04, run 2](results/2026-12-04-claude-code-teamdocs-run2/) | **15 / 15** | **0 / 10** (1 low finding on a decoy line, about something else; [reviewed](results/2026-12-04-claude-code-teamdocs-run2/#finding-on-a-decoy-reviewed-by-hand)) | no | 7.3 min | ~$6 |
