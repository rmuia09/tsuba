"""Core data model shared by all checks."""

from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import SEVERITIES


@dataclass
class Finding:
    """A single privacy issue the scanner found."""

    check_id: str
    title: str
    severity: str
    detail: str
    evidence: list = field(default_factory=list)
    recommendation: str = ""

    def __post_init__(self):
        if self.severity not in SEVERITIES:
            raise ValueError(f"unknown severity: {self.severity}")


@dataclass
class CheckOutcome:
    """Result of running one named check."""

    check_id: str
    name: str
    status: str  # "pass" | "fail" | "error"
    note: str = ""


@dataclass
class ScanResult:
    """Everything one scan produced."""

    target: str
    target_type: str  # "web" | "android"
    started_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    )
    findings: list = field(default_factory=list)
    checks_run: list = field(default_factory=list)

    def add(self, outcome: CheckOutcome, *findings: Finding):
        self.checks_run.append(outcome)
        self.findings.extend(findings)

    def count(self, severity: str) -> int:
        return sum(1 for f in self.findings if f.severity == severity)

    def summary(self) -> dict:
        return {s: self.count(s) for s in SEVERITIES}