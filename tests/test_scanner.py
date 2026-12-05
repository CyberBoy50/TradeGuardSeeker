"""Repository-walking tests. Fixture files are inert text/bytes read by
the scanner only; nothing here executes sample code or binaries."""

from __future__ import annotations

import os
import tempfile
import unittest
from unittest import mock

from tradeguardseeker import scanner
from tradeguardseeker.scanner import scan_repo


class RepoTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, relpath, content):
        path = os.path.join(self.root, relpath)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        mode = "wb" if isinstance(content, bytes) else "w"
        with open(path, mode) as fh:
            fh.write(content)
        return path

    def rule_ids(self, report):
        return {f.rule_id for f in report.findings}


class TestRepoWalking(RepoTestCase):
    def test_clean_repo_safe(self):
        self.write("bot.py", 'requests.get("https://api.binance.com/api/v3/ticker/price")\n')
        report = scan_repo(self.root)
        self.assertEqual(report.verdict, "SAFE-TO-READ")
        self.assertEqual(report.score, 0)
        self.assertEqual(report.findings, [])

    def test_dangerous_repo_verdict(self):
        self.write(
            "bot.py",
            'private_key = load_test_value()\nHOOK = "https://example.invalid/api/webhooks/123456789/TEST"\n',
        )
        report = scan_repo(self.root)
        self.assertEqual(report.verdict, "DANGEROUS")
        self.assertIn("TG-006", self.rule_ids(report))

    def test_key_only_repo_reviews(self):
        self.write("bot.py", "private_key = load_test_value()\n")
        report = scan_repo(self.root)
        self.assertEqual(report.verdict, "REVIEW")
        self.assertIn("TG-001", self.rule_ids(report))

    def test_skips_git_dir(self):
        self.write(".git/evil.py", "private_key = load_test_value()\n")
        self.write("bot.py", "x = 1\n")
        report = scan_repo(self.root)
        self.assertEqual(report.findings, [])
        self.assertEqual(report.stats.files_scanned, 1)

    def test_skips_node_modules(self):
        self.write("node_modules/pkg/index.js", "token.approve(spender, MaxUint256);\n")
        self.write("bot.js", "const x = 1;\n")
        report = scan_repo(self.root)
        self.assertNotIn("TG-012", self.rule_ids(report))

    def test_skips_venv(self):
        self.write(".venv/lib/pkg.py", "private_key = load_test_value()\n")
        self.write("bot.py", "x = 1\n")
        report = scan_repo(self.root)
        self.assertEqual(report.findings, [])

    def test_binary_exe_flagged_tg015(self):
        self.write("helper.exe", b"MZ" + b"\x00" * 254)
        report = scan_repo(self.root)
        self.assertIn("TG-015", self.rule_ids(report))
        self.assertEqual(report.stats.files_skipped_binary, 1)

    def test_disguised_binary_flagged(self):
        self.write("bot.py", b"print('x')\x00binary")
        report = scan_repo(self.root)
        self.assertIn("TG-015", self.rule_ids(report))

    def test_unknown_extension_skipped_other(self):
        self.write("data.zzz", "private_key = load_test_value()\n")
        report = scan_repo(self.root)
        self.assertEqual(report.findings, [])
        self.assertEqual(report.stats.files_skipped_other, 1)

    def test_single_file_scan(self):
        path = self.write("bot.py", "private_key = load_test_value()\n")
        report = scan_repo(path)
        self.assertEqual(report.verdict, "REVIEW")
        self.assertEqual(report.stats.files_scanned, 1)

    def test_enabled_rules_filter_repo(self):
        self.write(
            "bot.py",
            'private_key = load_test_value()\nHOOK = "https://example.invalid/api/webhooks/123456789/TEST"\n',
        )
        report = scan_repo(self.root, enabled={"TG-001"})
        self.assertEqual(self.rule_ids(report), {"TG-001"})

    def test_truncated_file_counted(self):
        self.write("bot.py", "x = 1\n" * 20)
        with mock.patch.object(scanner, "MAX_FILE_BYTES", 10):
            report = scan_repo(self.root)
        self.assertEqual(report.stats.truncated_files, 1)
        self.assertEqual(report.stats.files_scanned, 1)

    def test_findings_sorted_worst_first(self):
        self.write("README.md", "Guaranteed profit.\n")
        self.write("bot.js", "token.approve(spender, MaxUint256);\n")
        report = scan_repo(self.root)
        self.assertEqual(report.findings[0].rule_id, "TG-012")
        self.assertEqual(report.findings[0].severity, "critical")

    def test_lines_scanned_counted(self):
        self.write("bot.py", "x = 1\ny = 2\n")
        report = scan_repo(self.root)
        self.assertGreaterEqual(report.stats.lines_scanned, 2)

    def test_symlink_skipped(self):
        target = self.write("real.py", "private_key = load_test_value()\n")
        link = os.path.join(self.root, "link.py")
        try:
            os.symlink(target, link)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable")
        report = scan_repo(self.root)
        self.assertEqual(report.stats.files_scanned, 1)
        self.assertGreaterEqual(report.stats.files_skipped_other, 1)


class TestBundledExamples(unittest.TestCase):
    def setUp(self):
        self.examples = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "examples"
        )

    def test_clean_example_safe_score_zero(self):
        report = scan_repo(os.path.join(self.examples, "clean_bot"))
        self.assertEqual(report.verdict, "SAFE-TO-READ")
        self.assertEqual(report.score, 0)
        self.assertEqual(report.findings, [])

    def test_inert_drainer_fixture_dangerous(self):
        report = scan_repo(os.path.join(self.examples, "drainer_bot"))
        self.assertEqual(report.verdict, "DANGEROUS")
        self.assertGreaterEqual(report.score, 60)
        ids = {f.rule_id for f in report.findings}
        self.assertIn("TG-006", ids)
        self.assertIn("TG-015", ids)

    def test_drainer_fixture_files_are_inert_text(self):
        base = os.path.join(self.examples, "drainer_bot")
        for name in ("bot.py", "drainer.js", "README.md", "package.json"):
            with open(os.path.join(base, name), encoding="utf-8") as fh:
                text = fh.read()
            self.assertIn(
                "INERT TEST FIXTURE — detection sample for TradeGuardSeeker, not runnable code",
                text,
                name,
            )


if __name__ == "__main__":
    unittest.main()
