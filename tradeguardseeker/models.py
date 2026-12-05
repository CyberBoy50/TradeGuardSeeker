"""Core data model for TradeGuardSeeker findings and verdicts."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}

# Points each finding contributes to the repo score, by severity.
# A rule's total contribution is capped (see scoring.py) so one noisy
# rule repeated across many files cannot dominate the verdict alone.
SEVERITY_POINTS = {"low": 4, "medium": 10, "high": 20, "critical": 35}

VERDICT_SAFE = "SAFE-TO-READ"
VERDICT_REVIEW = "REVIEW"
VERDICT_DANGEROUS = "DANGEROUS"

# Rules that mean "this repo touches key material". Their presence alone
# floors the verdict at REVIEW: touching keys is context, not proof of
# theft — it becomes dangerous when combined with an exfiltration
# channel or obfuscation (see the combo rules in scoring.py).
KEY_MATERIAL_RULES = {"TG-001", "TG-002", "TG-003"}


@dataclass
class Finding:
    """One detected drainer-pattern signal in one file."""

    rule_id: str
    rule_name: str
    category: str
    severity: str
    file: str
    line: int
    evidence: str
    snippet: str = ""

    @property
    def severity_rank(self) -> int:
        return SEVERITY_ORDER.get(self.severity, 0)

    @property
    def points(self) -> int:
        return SEVERITY_POINTS.get(self.severity, 0)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["points"] = self.points
        return data


@dataclass
class ScanStats:
    """Book-keeping for one repo scan."""

    files_scanned: int = 0
    files_skipped_binary: int = 0
    files_skipped_large: int = 0
    files_skipped_other: int = 0
    lines_scanned: int = 0
    truncated_files: int = 0


@dataclass
class RepoReport:
    """The full result of scanning one repository."""

    repo: str
    findings: list[Finding] = field(default_factory=list)
    verdict: str = VERDICT_SAFE
    score: int = 0
    combos: list[str] = field(default_factory=list)
    category_points: dict[str, int] = field(default_factory=dict)
    stats: ScanStats = field(default_factory=ScanStats)

    @property
    def worst_severity_rank(self) -> int:
        return max((f.severity_rank for f in self.findings), default=0)

    def to_dict(self) -> dict:
        return {
            "repo": self.repo,
            "verdict": self.verdict,
            "score": self.score,
            "combos": self.combos,
            "category_points": self.category_points,
            "stats": asdict(self.stats),
            "findings": [f.to_dict() for f in self.findings],
        }
