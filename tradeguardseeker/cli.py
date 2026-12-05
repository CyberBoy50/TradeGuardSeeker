"""Command-line interface for TradeGuardSeeker."""

from __future__ import annotations

import argparse
import os
import sys

from . import __version__
from .models import SEVERITY_ORDER, VERDICT_DANGEROUS
from .report import render_json_report, render_rules, render_text_report, summarise
from .rules import RULES_BY_ID
from .scanner import scan_repo


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tradeguardseeker",
        description="TradeGuardSeeker — pre-clone safety gate for crypto/trading bot repos: "
                    "flags wallet-drainer patterns before you run anything.",
    )
    parser.add_argument("--version", action="version", version=f"TradeGuardSeeker {__version__}")
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="Scan a repository directory (or single file) for drainer patterns")
    scan.add_argument("path", help="Repository directory to scan (or a single file)")
    scan.add_argument("--format", choices=["text", "json"], default="text",
                      help="Report format (default: text)")
    scan.add_argument("--output", metavar="FILE", help="Write the report to FILE instead of stdout")
    scan.add_argument("--rules", metavar="TG-001,TG-006", help="Only run these comma-separated rules")
    scan.add_argument("--exclude-rules", metavar="TG-016", help="Exclude these comma-separated rules")
    scan.add_argument("--fail-on", choices=["low", "medium", "high", "critical", "never"],
                      default="high",
                      help="Exit 1 when a finding at or above this severity exists, or the "
                           "verdict is DANGEROUS (default: high)")

    sub.add_parser("rules", help=f"List all numbered rules (TG-001 .. TG-{len(RULES_BY_ID):03d})")
    return parser


def _parse_rule_ids(args) -> set[str] | None:
    selected = None
    if args.rules:
        selected = {r.strip().upper() for r in args.rules.split(",") if r.strip()}
        unknown = selected - set(RULES_BY_ID)
        if unknown:
            raise SystemExit(f"Unknown rule id(s): {', '.join(sorted(unknown))}")
    if args.exclude_rules:
        excluded = {r.strip().upper() for r in args.exclude_rules.split(",") if r.strip()}
        unknown = excluded - set(RULES_BY_ID)
        if unknown:
            raise SystemExit(f"Unknown rule id(s): {', '.join(sorted(unknown))}")
        base = selected if selected is not None else set(RULES_BY_ID)
        selected = base - excluded
    return selected


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "rules":
        sys.stdout.write(render_rules())
        return 0
    if args.command != "scan":
        parser.print_help()
        return 2
    if not os.path.exists(args.path):
        print(f"error: path does not exist: {args.path}", file=sys.stderr)
        return 2
    rule_ids = _parse_rule_ids(args)
    report = scan_repo(args.path, enabled=rule_ids)
    rendered = render_json_report(report) if args.format == "json" else render_text_report(report)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(rendered)
        summary = summarise(report)
        print(f"Report written to {args.output} — verdict {summary['verdict']} "
              f"(score {summary['score']}), {summary['total_findings']} finding(s) "
              f"in {summary['files_scanned']} file(s).")
    else:
        sys.stdout.write(rendered)
    if args.fail_on == "never":
        return 0
    if report.verdict == VERDICT_DANGEROUS:
        return 1
    threshold = SEVERITY_ORDER[args.fail_on]
    return 1 if report.worst_severity_rank >= threshold else 0


if __name__ == "__main__":
    raise SystemExit(main())
