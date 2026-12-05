"""Scoring and verdict tests using synthetic Finding objects."""

from __future__ import annotations

import unittest

from tradeguardseeker.models import Finding
from tradeguardseeker.rules import RULES_BY_ID
from tradeguardseeker.scoring import compute_score, compute_verdict, find_combos


def finding(rule_id, severity=None, file="bot.py", line=1):
    rule = RULES_BY_ID[rule_id]
    return Finding(
        rule_id=rule_id,
        rule_name=rule.name,
        category=rule.category,
        severity=severity or rule.severity,
        file=file,
        line=line,
        evidence="test evidence",
    )


class TestScoring(unittest.TestCase):
    def test_no_findings_safe_score_zero(self):
        verdict, score, combos, categories = compute_verdict([])
        self.assertEqual(verdict, "SAFE-TO-READ")
        self.assertEqual(score, 0)
        self.assertEqual(combos, [])
        self.assertEqual(categories, {})

    def test_low_finding_alone_stays_safe(self):
        verdict, score, _, _ = compute_verdict([finding("TG-016", "low")])
        self.assertEqual(score, 4)
        self.assertEqual(verdict, "SAFE-TO-READ")

    def test_medium_non_key_finding_reviews(self):
        verdict, score, _, _ = compute_verdict([finding("TG-016", "medium")])
        self.assertEqual(score, 10)
        self.assertEqual(verdict, "REVIEW")

    def test_key_handling_alone_floors_review(self):
        verdict, score, combos, _ = compute_verdict([finding("TG-001", "medium")])
        self.assertEqual(score, 10)
        self.assertEqual(verdict, "REVIEW")
        self.assertEqual(combos, [])

    def test_hardcoded_key_alone_reviews_not_dangerous(self):
        verdict, score, combos, _ = compute_verdict([finding("TG-002", "high")])
        self.assertEqual(score, 20)
        self.assertEqual(verdict, "REVIEW")
        self.assertEqual(combos, [])

    def test_tg006_combo_is_dangerous(self):
        verdict, _, combos, _ = compute_verdict([finding("TG-006", "critical")])
        self.assertEqual(verdict, "DANGEROUS")
        self.assertTrue(any("TG-006" in c for c in combos))

    def test_ask_keys_plus_webhook_combo(self):
        findings = [finding("TG-003", "critical"), finding("TG-004", "high")]
        verdict, _, combos, _ = compute_verdict(findings)
        self.assertEqual(verdict, "DANGEROUS")
        self.assertTrue(any("TG-003 + TG-004" in c for c in combos))

    def test_hype_plus_key_solicitation_combo(self):
        findings = [finding("TG-003", "critical"), finding("TG-016", "medium")]
        verdict, _, combos, _ = compute_verdict(findings)
        self.assertEqual(verdict, "DANGEROUS")
        self.assertTrue(any("TG-016 + TG-003" in c for c in combos))

    def test_unlimited_approval_plus_obfuscation_combo(self):
        findings = [finding("TG-012", "critical"), finding("TG-007", "critical")]
        verdict, _, combos, _ = compute_verdict(findings)
        self.assertEqual(verdict, "DANGEROUS")
        self.assertTrue(any("TG-012" in c for c in combos))

    def test_install_plus_pipe_combo(self):
        findings = [finding("TG-010", "critical"), finding("TG-011", "high")]
        verdict, _, combos, _ = compute_verdict(findings)
        self.assertEqual(verdict, "DANGEROUS")
        self.assertTrue(any("TG-010" in c for c in combos))

    def test_score_threshold_dangerous_without_combo(self):
        findings = [
            finding("TG-012", "critical"),
            finding("TG-014", "high"),
            finding("TG-015", "high"),
        ]
        verdict, score, combos, _ = compute_verdict(findings)
        self.assertEqual(score, 75)
        self.assertEqual(combos, [])
        self.assertEqual(verdict, "DANGEROUS")

    def test_per_rule_cap_limits_repeated_findings(self):
        findings = [finding("TG-001", "medium", line=i) for i in range(1, 5)]
        score, categories = compute_score(findings)
        self.assertEqual(score, 20)
        self.assertEqual(categories["key-material"], 20)

    def test_category_points_grouped(self):
        findings = [finding("TG-001", "medium"), finding("TG-004", "high")]
        score, categories = compute_score(findings)
        self.assertEqual(score, 30)
        self.assertEqual(categories["key-material"], 10)
        self.assertEqual(categories["exfiltration"], 20)

    def test_find_combos_empty_for_context_only(self):
        findings = [finding("TG-001", "medium"), finding("TG-015", "medium")]
        self.assertEqual(find_combos(findings), [])


if __name__ == "__main__":
    unittest.main()
