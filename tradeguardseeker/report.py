"""Text and JSON report rendering for TradeGuardSeeker."""

from __future__ import annotations

import json

from . import __version__
from .models import VERDICT_DANGEROUS, VERDICT_REVIEW, RepoReport
from .rules import CATEGORIES, RULES

REMINDER = (
    "Reminder: SAFE-TO-READ means no known drainer patterns were found — "
    "it is not a guarantee of safety. Read the code before running it, "
    "test with paper trading first, and never enter a real private key "
    "or seed phrase into any bot."
)

_VERDICT_EXPLANATION = {
    "SAFE-TO-READ": "No drainer patterns found. Still read the code before running it.",
    "REVIEW": "Context signals found (the repo touches keys, has alerting webhooks, or similar). "
              "These can be legitimate — read the evidence and decide before running anything.",
    "DANGEROUS": "Drainer-pattern evidence found. Do not run this code, do not enter keys or "
                 "seed phrases anywhere near it, and do not connect a wallet to it.",
}


def render_text_report(report: RepoReport) -> str:
    lines: list[str] = []
    lines.append(f"TradeGuardSeeker v{__version__} — trading-repo safety report")
    lines.append("=" * 72)
    lines.append(f"Repo: {report.repo}")
    stats = report.stats
    skipped = (stats.files_skipped_binary + stats.files_skipped_large
               + stats.files_skipped_other)
    lines.append(
        f"Files scanned: {stats.files_scanned} "
        f"({skipped} skipped: {stats.files_skipped_binary} binary, "
        f"{stats.files_skipped_other} other"
        + (f", {stats.truncated_files} truncated at 2 MB" if stats.truncated_files else "")
        + ")"
    )
    lines.append(f"Verdict: {report.verdict}  (score {report.score})")
    lines.append(f"  {_VERDICT_EXPLANATION[report.verdict]}")
    lines.append("")

    if report.combos:
        lines.append("Why this verdict — drainer-pattern combinations:")
        for combo in report.combos:
            lines.append(f"  - {combo}")
        lines.append("")

    if report.category_points:
        lines.append("Category breakdown (counted points):")
        for category in CATEGORIES:
            if category in report.category_points:
                lines.append(f"  {category}: {report.category_points[category]}")
        lines.append("")

    if report.findings:
        lines.append(f"Findings ({len(report.findings)}, worst first):")
        lines.append("-" * 72)
        for f in report.findings:
            lines.append(f"  [{f.rule_id}] {f.rule_name} — severity: {f.severity}")
            lines.append(f"    Location: {f.file}:{f.line}")
            lines.append(f"    Evidence: {f.evidence}")
            if f.snippet:
                lines.append(f"    Snippet: {f.snippet}")
            lines.append("")
    else:
        lines.append("Findings: none.")
        lines.append("")

    lines.append(REMINDER)
    return "\n".join(lines) + "\n"


def render_json_report(report: RepoReport) -> str:
    payload = {
        "tool": "TradeGuardSeeker",
        "version": __version__,
        **report.to_dict(),
        "reminder": REMINDER,
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def render_rules() -> str:
    lines = [f"TradeGuardSeeker rules (TG-001 .. TG-{len(RULES):03d})", ""]
    current_category = None
    for rule in RULES:
        if rule.category != current_category:
            current_category = rule.category
            lines.append(f"[{current_category}]")
        lines.append(f"  {rule.id}  {rule.name}  (default severity: {rule.severity})")
        lines.append(f"         {rule.description}")
    return "\n".join(lines) + "\n"


def summarise(report: RepoReport) -> dict:
    return {
        "verdict": report.verdict,
        "score": report.score,
        "total_findings": len(report.findings),
        "files_scanned": report.stats.files_scanned,
    }
