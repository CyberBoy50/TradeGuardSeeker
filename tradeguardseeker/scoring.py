"""Verdict computation: points, per-rule caps, and drainer-pattern combos.

The discrimination this tool exists for:

- A bot that reads an exchange API key from the environment and talks
  only to exchange APIs produces no findings -> SAFE-TO-READ.
- A bot that holds private keys to sign transactions, or posts alerts
  to a Discord webhook, produces context findings -> REVIEW. Touching
  keys is not theft; alerting is a legitimate bot feature.
- Keys *combined with* an exfiltration channel, obfuscation,
  install-time execution or unlimited approvals -> DANGEROUS. That
  combination is the wallet-drainer pattern, and the combo rules below
  name it explicitly instead of relying on the point total alone.
"""

from __future__ import annotations

from .models import (
    KEY_MATERIAL_RULES,
    VERDICT_DANGEROUS,
    VERDICT_REVIEW,
    VERDICT_SAFE,
    Finding,
)

# Each rule contributes at most this many findings' worth of points, so a
# pattern repeated in twenty files cannot outvote distinct evidence.
RULE_FINDING_CAP = 2

DANGEROUS_SCORE = 60
REVIEW_SCORE = 10


def compute_score(findings: list[Finding]) -> tuple[int, dict[str, int]]:
    """Total score + per-category points, with the per-rule cap applied."""
    by_rule: dict[str, list[Finding]] = {}
    for f in findings:
        by_rule.setdefault(f.rule_id, []).append(f)
    total = 0
    category_points: dict[str, int] = {}
    for rule_findings in by_rule.values():
        counted = sorted(rule_findings, key=lambda f: -f.points)[:RULE_FINDING_CAP]
        for f in counted:
            total += f.points
            category_points[f.category] = category_points.get(f.category, 0) + f.points
    return total, category_points


def find_combos(findings: list[Finding]) -> list[str]:
    """Named drainer-pattern combinations present in the findings."""
    rules_present = {f.rule_id for f in findings}
    combos: list[str] = []
    if "TG-006" in rules_present:
        combos.append(
            "Keys + exfiltration channel in the same file (TG-006): "
            "code that handles private keys can also send data out — the core drainer pattern."
        )
    if "TG-003" in rules_present and rules_present & {"TG-004", "TG-005"}:
        combos.append(
            "Asks users for keys AND has an exfiltration channel (TG-003 + TG-004/TG-005): "
            "the repo solicits private keys/seed phrases and has somewhere to send them."
        )
    if "TG-012" in rules_present and rules_present & {"TG-004", "TG-005", "TG-007"}:
        combos.append(
            "Unlimited token approval plus exfiltration/obfuscation (TG-012 + TG-004/TG-005/TG-007): "
            "approvals that never expire, wired to hidden or outbound code."
        )
    if "TG-010" in rules_present and rules_present & {"TG-007", "TG-011", "TG-004"}:
        combos.append(
            "Install-time execution plus obfuscation/pipe-to-shell/webhook (TG-010 + TG-007/TG-011/TG-004): "
            "code runs at install time and hides or phones home."
        )
    if "TG-003" in rules_present and "TG-016" in rules_present:
        combos.append(
            "Profit hype plus key solicitation (TG-016 + TG-003): "
            "guaranteed-profit marketing paired with 'paste your private key' — the drainer lure and hook together."
        )
    return combos


def compute_verdict(findings: list[Finding]) -> tuple[str, int, list[str], dict[str, int]]:
    """Return (verdict, score, combos, category_points)."""
    score, category_points = compute_score(findings)
    combos = find_combos(findings)
    rules_present = {f.rule_id for f in findings}
    if score >= DANGEROUS_SCORE or combos:
        return VERDICT_DANGEROUS, score, combos, category_points
    if score >= REVIEW_SCORE or rules_present & KEY_MATERIAL_RULES:
        return VERDICT_REVIEW, score, combos, category_points
    if any(f.severity_rank >= 2 for f in findings):
        return VERDICT_REVIEW, score, combos, category_points
    return VERDICT_SAFE, score, combos, category_points
