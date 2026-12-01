import json
import shutil
import tempfile
import unittest
from pathlib import Path

from codesieve.cli import main
from codesieve.engine import load_rules, scan
from codesieve.output import to_sarif
from codesieve.report import build_report

FIX = Path(__file__).parent / "fixtures"
RULES = load_rules()


def hits(path):
    return {(h.path, h.rule_id) for h in scan(str(path), RULES, use_git=False)}


class TestRules(unittest.TestCase):
    def test_rules_load(self):
        self.assertGreaterEqual(len(RULES), 40)
        self.assertEqual(len({r.id for r in RULES}), len(RULES))

    def test_vulnerable_fixture_detected(self):
        found = hits(FIX / "vulnapp")
        expected = {
            ("app.py", "sqli-string-build"),
            ("app.py", "cmdi-shell-exec"),
            ("app.py", "code-eval"),
            ("app.py", "ssti-template-from-input"),
            ("app.py", "deser-unsafe"),
            ("app.py", "ssrf-request-from-input"),
            ("app.py", "open-redirect"),
            ("app.py", "path-traversal-file-access"),
            ("app.py", "crypto-weak-hash"),
            ("app.py", "tls-verification-disabled"),
            ("app.py", "debug-enabled"),
            ("server.js", "sqli-string-build"),
            ("server.js", "cmdi-shell-exec"),
            ("server.js", "path-traversal-file-access"),
            ("server.js", "jwt-weak-secret"),
            ("server.js", "jwt-unverified"),
            ("server.js", "mass-assignment"),
            ("server.js", "nosqli-operator-injection"),
            ("server.js", "xss-raw-html-sink"),
            ("server.js", "crypto-insecure-random"),
            ("index.php", "sqli-string-build"),
            ("index.php", "path-traversal-file-access"),
            ("index.php", "cmdi-shell-exec"),
            ("index.php", "deser-unsafe"),
            ("index.php", "xss-template-unescaped"),
            ("Dockerfile", "docker-secret-in-build"),
            ("Dockerfile", "pipe-to-shell"),
            ("Dockerfile", "docker-root-or-latest"),
            (".github/workflows/triage.yml", "gha-script-injection"),
            (".github/workflows/triage.yml", "gha-unpinned-action"),
            (".github/workflows/triage.yml", "gha-write-all"),
            ("keys.pem", "secret-private-key"),
            ("agent.py", "llm-output-executed"),
        }
        missing = expected - found
        self.assertFalse(missing, "missed: %s" % sorted(missing))

    def test_safe_fixture_clean(self):
        self.assertEqual(hits(FIX / "safeapp"), set())


class TestEngineFeatures(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_inline_suppression(self):
        (self.tmp / "a.py").write_text("import os\nos.system(cmd)  # sieve-ignore\n# sieve-ignore-next-line\nos.system(cmd)\n")
        self.assertEqual(hits(self.tmp), set())

    def test_sieveignore_file(self):
        (self.tmp / "gen").mkdir()
        (self.tmp / "gen" / "a.py").write_text("eval(x)\n")  # sieve-ignore
        (self.tmp / ".sieveignore").write_text("gen/\n")
        self.assertEqual(hits(self.tmp), set())

    def test_secret_redacted(self):
        (self.tmp / "c.py").write_text('API_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
        found = scan(str(self.tmp), RULES, use_git=False)
        self.assertTrue(found)
        for h in found:
            self.assertNotIn("AKIAIOSFODNN7EXAMPLE", h.snippet)

    def test_baseline_and_fail_on(self):
        (self.tmp / "a.py").write_text("eval(x)\n")  # sieve-ignore
        base = str(self.tmp / "base.json")
        self.assertEqual(main(["scan", str(self.tmp), "--no-git", "-f", "json", "-o", str(self.tmp / "o.json"), "--fail-on", "high"]), 1)
        main(["baseline", str(self.tmp), "-o", base])
        self.assertEqual(main(["scan", str(self.tmp), "--no-git", "-f", "json", "-o", str(self.tmp / "o.json"),
                               "--fail-on", "high", "--baseline", base]), 0)

    def test_sarif_shape(self):
        found = scan(str(FIX / "vulnapp"), RULES, use_git=False)
        sarif = json.loads(to_sarif(found, RULES))
        run = sarif["runs"][0]
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(run["results"]), len(found))
        for r in run["results"]:
            self.assertEqual(run["tool"]["driver"]["rules"][r["ruleIndex"]]["id"], r["ruleId"])


class TestReport(unittest.TestCase):
    def test_merge_and_render(self):
        tmp = Path(tempfile.mkdtemp())
        try:
            (tmp / "findings").mkdir()
            base = {"title": "SQL injection in search", "severity": "high", "verdict": "confirmed",
                    "cwe": "CWE-89", "path": "a.js", "line": 3, "description": "d", "fix": "f"}
            dup = dict(base, verdict="likely", severity="medium")
            rejected = dict(base, title="Not real", line=9, verdict="rejected")
            bad = {"title": "broken"}
            (tmp / "findings" / "injection.json").write_text(json.dumps({"findings": [base, dup, rejected, bad]}))
            n, errors = build_report(str(tmp), "demo")
            self.assertEqual(n, 1)
            self.assertEqual(len(errors), 1)
            report = (tmp / "REPORT.md").read_text()
            self.assertIn("SQL injection in search", report)
            self.assertIn("1 candidate(s) were rejected", report)
            data = json.loads((tmp / "findings.json").read_text())
            self.assertEqual(data["findings"][0]["severity"], "high")
            self.assertTrue(data["findings"][0]["id"].startswith("CS-"))
            json.loads((tmp / "findings.sarif").read_text())
        finally:
            shutil.rmtree(tmp)


if __name__ == "__main__":
    unittest.main()
