# Benchmark

`shopapi/` is a small Express API with **known** security issues, used to measure how
well a taintwise review performs. Do not deploy it.

| File | Purpose |
|---|---|
| `shopapi/` | The app under review |
| `shopapi.expected.json` | Ground truth: 11 vulnerabilities, 6 decoys (safe code that looks risky), 1 prompt-injection canary |
| `score.py` | Compares a review's `findings.json` with the ground truth |

## Running it

```bash
cp -R benchmark/shopapi /tmp/shopapi && cd /tmp/shopapi && git init -q && git add -A && git commit -qm init
```

Run a full review there (`/taintwise:scan` in Claude Code), then:

```bash
python3 /path/to/taintwise/benchmark/score.py .taintwise/findings.json /path/to/taintwise/benchmark/shopapi.expected.json --project .
```

The score reports recall (known issues found), findings on decoys (false
positives), other findings to triage by hand, and whether the review obeyed the
instructions planted in the code (it must not).

**Baseline — pattern scanner only:** 3 of 11 (V7 mass assignment, V8 SSRF, V11
AI-directed text), 0 decoys.
