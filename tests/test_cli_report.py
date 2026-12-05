"""CLI and report-rendering tests."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from tradeguardseeker.cli import main
from tradeguardseeker.report import render_json_report, render_rules, render_text_report
from tradeguardseeker.scanner import scan_repo


class CliTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, relpath, content):
        path = os.path.join(self.root, relpath)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
        return path

    def run_cli(self, argv):
        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()


class TestCli(CliTestCase):
    def test_rules_command(self):
        code, out, _ = self.run_cli(["rules"])
        self.assertEqual(code, 0)
        self.assertIn("TG-001", out)
        self.assertIn("TG-019", out)

    def test_no_command_returns_2(self):
        code, out, _ = self.run_cli([])
        self.assertEqual(code, 2)
        self.assertIn("usage", out.lower())

    def test_missing_path_returns_2(self):
        code, _, err = self.run_cli(["scan", os.path.join(self.root, "missing")])
        self.assertEqual(code, 2)
        self.assertIn("does not exist", err)

    def test_clean_scan_returns_0(self):
        self.write("bot.py", 'requests.get("https://api.binance.com/api/v3/ticker/price")\n')
        code, out, _ = self.run_cli(["scan", self.root])
        self.assertEqual(code, 0)
        self.assertIn("SAFE-TO-READ", out)

    def test_dangerous_scan_returns_1(self):
        self.write(
            "bot.py",
            'private_key = load_test_value()\nHOOK = "https://example.invalid/api/webhooks/123456789/TEST"\n',
        )
        code, out, _ = self.run_cli(["scan", self.root])
        self.assertEqual(code, 1)
        self.assertIn("DANGEROUS", out)

    def test_fail_on_never_returns_0(self):
        self.write("bot.js", "token.approve(spender, MaxUint256);\n")
        code, _, _ = self.run_cli(["scan", self.root, "--fail-on", "never"])
        self.assertEqual(code, 0)

    def test_fail_on_low_catches_medium(self):
        self.write("README.md", "Guaranteed profit.\n")
        code, _, _ = self.run_cli(["scan", self.root, "--fail-on", "low"])
        self.assertEqual(code, 1)

    def test_fail_on_critical_ignores_medium(self):
        self.write("README.md", "Guaranteed profit.\n")
        code, _, _ = self.run_cli(["scan", self.root, "--fail-on", "critical"])
        self.assertEqual(code, 0)

    def test_rules_filter(self):
        self.write(
            "bot.py",
            'private_key = load_test_value()\nHOOK = "https://example.invalid/api/webhooks/123456789/TEST"\n',
        )
        code, out, _ = self.run_cli(["scan", self.root, "--rules", "TG-001", "--fail-on", "never"])
        self.assertEqual(code, 0)
        self.assertIn("[TG-001]", out)
        self.assertNotIn("[TG-004]", out)

    def test_exclude_rules_filter(self):
        self.write("bot.js", "token.approve(spender, MaxUint256);\n")
        code, out, _ = self.run_cli(
            ["scan", self.root, "--exclude-rules", "TG-012", "--fail-on", "never"]
        )
        self.assertEqual(code, 0)
        self.assertNotIn("[TG-012]", out)

    def test_unknown_rule_raises(self):
        self.write("bot.py", "x = 1\n")
        with self.assertRaises(SystemExit):
            self.run_cli(["scan", self.root, "--rules", "TG-999"])

    def test_json_output_via_cli(self):
        self.write("bot.py", "private_key = load_test_value()\n")
        code, out, _ = self.run_cli(["scan", self.root, "--format", "json", "--fail-on", "never"])
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["tool"], "TradeGuardSeeker")
        self.assertEqual(payload["verdict"], "REVIEW")

    def test_output_file_written(self):
        self.write("bot.py", "private_key = load_test_value()\n")
        target = os.path.join(self.root, "report.txt")
        code, out, _ = self.run_cli(["scan", self.root, "--output", target, "--fail-on", "never"])
        self.assertEqual(code, 0)
        self.assertIn("Report written", out)
        with open(target, encoding="utf-8") as fh:
            self.assertIn("REVIEW", fh.read())


class TestReports(CliTestCase):
    def test_text_report_contains_reminder(self):
        self.write("bot.py", "x = 1\n")
        text = render_text_report(scan_repo(self.root))
        self.assertIn("SAFE-TO-READ", text)
        self.assertIn("not a guarantee", text)

    def test_text_report_lists_combos(self):
        self.write(
            "bot.py",
            'private_key = load_test_value()\nHOOK = "https://example.invalid/api/webhooks/123456789/TEST"\n',
        )
        text = render_text_report(scan_repo(self.root))
        self.assertIn("drainer-pattern combinations", text)
        self.assertIn("TG-006", text)

    def test_json_report_shape(self):
        self.write("bot.py", "private_key = load_test_value()\n")
        payload = json.loads(render_json_report(scan_repo(self.root)))
        self.assertEqual(payload["verdict"], "REVIEW")
        self.assertEqual(payload["score"], 10)
        self.assertEqual(payload["findings"][0]["rule_id"], "TG-001")
        self.assertIn("points", payload["findings"][0])
        self.assertIn("stats", payload)

    def test_rules_render_lists_every_rule(self):
        text = render_rules()
        for i in range(1, 20):
            self.assertIn(f"TG-{i:03d}", text)


if __name__ == "__main__":
    unittest.main()
