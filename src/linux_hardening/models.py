"""Data model for findings and audit reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    """Finding severity, ordered from most to least serious."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return _RANKS[self]

    @classmethod
    def parse(cls, value: str) -> "Severity":
        try:
            return cls(value.strip().lower())
        except ValueError:
            choices = ", ".join(s.value for s in cls)
            raise ValueError(f"unknown severity {value!r}; expected one of: {choices}") from None


_RANKS = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}

# Heuristic weights for a simple, explainable summary score. This is a
# triage aid invented for this tool, not a compliance score.
SEVERITY_WEIGHTS = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 10,
    Severity.MEDIUM: 5,
    Severity.LOW: 2,
    Severity.INFO: 0,
}


@dataclass(frozen=True)
class Finding:
    """One audit observation. ``evidence`` must never contain secrets."""

    check_id: str
    title: str
    severity: Severity
    category: str
    description: str
    remediation: str
    evidence: str = ""
    source: str = ""

    def to_dict(self) -> dict:
        return {
            "check_id": self.check_id,
            "title": self.title,
            "severity": self.severity.value,
            "category": self.category,
            "description": self.description,
            "remediation": self.remediation,
            "evidence": self.evidence,
            "source": self.source,
        }


@dataclass
class Report:
    """Result of one audit run against one root."""

    root: str
    findings: list[Finding] = field(default_factory=list)
    sources_checked: list[str] = field(default_factory=list)
    sources_missing: list[str] = field(default_factory=list)
    schema_version: str = "1.0"

    def sorted_findings(self) -> list[Finding]:
        """Most severe first, then category/check id for determinism."""
        return sorted(
            self.findings,
            key=lambda f: (-f.severity.rank, f.category, f.check_id, f.evidence),
        )

    def counts(self) -> dict[str, int]:
        result = {s.value: 0 for s in Severity}
        for finding in self.findings:
            result[finding.severity.value] += 1
        return result

    def heuristic_score(self) -> int:
        """100 minus weighted findings, floored at 0.

        A relative triage number for comparing two runs of this tool on
        the same kind of input. It is not a CIS/STIG/compliance score.
        """
        penalty = sum(SEVERITY_WEIGHTS[f.severity] for f in self.findings)
        return max(0, 100 - penalty)

    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max(self.findings, key=lambda f: f.severity.rank).severity

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "tool": "linux-hardening-auditor",
            "root": self.root,
            "read_only": True,
            "summary": {
                "total_findings": len(self.findings),
                "by_severity": self.counts(),
                "heuristic_score": self.heuristic_score(),
                "heuristic_score_note": (
                    "Relative triage aid for this tool only; "
                    "not a compliance or benchmark score."
                ),
            },
            "sources_checked": list(self.sources_checked),
            "sources_missing": list(self.sources_missing),
            "findings": [f.to_dict() for f in self.sorted_findings()],
        }
