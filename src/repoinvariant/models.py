"""Small, serializable domain models shared by scanners and reporters."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any


class Severity(StrEnum):
    """Finding severity, ordered from informational to merge-blocking."""

    NOTE = "note"
    WARNING = "warning"
    ERROR = "error"


@dataclass(frozen=True, slots=True)
class Location:
    """A one-based source location inside the scanned repository."""

    path: Path
    line: int = 1
    column: int = 1

    def as_dict(self) -> dict[str, Any]:
        return {"path": self.path.as_posix(), "line": self.line, "column": self.column}


@dataclass(frozen=True, slots=True)
class Finding:
    """A deterministic contract violation or warning."""

    code: str
    message: str
    severity: Severity
    location: Location | None = None
    hint: str | None = None
    related: tuple[Location, ...] = ()
    baseline_key: str | None = field(
        default=None,
        compare=False,
        repr=False,
        kw_only=True,
    )

    def as_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "code": self.code,
            "message": self.message,
            "severity": self.severity.value,
        }
        if self.location is not None:
            payload["location"] = self.location.as_dict()
        if self.hint is not None:
            payload["hint"] = self.hint
        if self.related:
            payload["related"] = [location.as_dict() for location in self.related]
        return payload


@dataclass(frozen=True, slots=True)
class BaselineStatus:
    """Counts and policy for an adoption baseline selected by a check."""

    suppressed_count: int
    stale_count: int
    fail_on_stale: bool

    @property
    def blocks(self) -> bool:
        return self.fail_on_stale and self.stale_count > 0


@dataclass(slots=True)
class ScanResult:
    """Aggregate scanner output used to decide the command exit status."""

    findings: list[Finding] = field(default_factory=list)
    scanned_files: set[Path] = field(default_factory=set)
    baseline: BaselineStatus | None = field(default=None, kw_only=True)

    @property
    def error_count(self) -> int:
        return sum(finding.severity is Severity.ERROR for finding in self.findings)

    @property
    def warning_count(self) -> int:
        return sum(finding.severity is Severity.WARNING for finding in self.findings)

    @property
    def ok(self) -> bool:
        return not self.blocks()

    def blocks(self, fail_on: Severity = Severity.ERROR) -> bool:
        """Return whether findings or the selected baseline policy block the check."""

        if self.error_count or (self.baseline is not None and self.baseline.blocks):
            return True
        return fail_on is Severity.WARNING and self.warning_count > 0

    def extend(self, other: ScanResult) -> None:
        self.findings.extend(other.findings)
        self.scanned_files.update(other.scanned_files)

    def sorted_findings(self) -> list[Finding]:
        rank = {Severity.ERROR: 0, Severity.WARNING: 1, Severity.NOTE: 2}
        return sorted(
            self.findings,
            key=lambda item: (
                rank[item.severity],
                item.location.path.as_posix() if item.location else "",
                item.location.line if item.location else 0,
                item.location.column if item.location else 0,
                item.code,
                item.message,
                (item.hint is not None, item.hint or ""),
                tuple(
                    (location.path.as_posix(), location.line, location.column)
                    for location in item.related
                ),
                (item.baseline_key is not None, item.baseline_key or ""),
            ),
        )
