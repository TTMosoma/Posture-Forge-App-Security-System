"""The data that every part of PostureForge shares."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import Any, Callable


class Severity(IntEnum):
    """How much a finding matters. Higher numbers are worse."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.lower()


class Status(str, Enum):
    FAIL = "fail"
    PASS = "pass"
    NOT_APPLICABLE = "not_applicable"
    # The check could not reach an answer. Never treat this as a pass.
    NOT_TESTED = "not_tested"


@dataclass(frozen=True)
class Reference:
    """One entry in a public standard that a check is based on."""

    standard: str
    id: str
    title: str
    url: str


@dataclass(frozen=True)
class Outcome:
    """What one check concluded."""

    status: Status
    summary: str
    evidence: tuple[str, ...] = ()
    # Set only when this case is better or worse than the check's usual severity.
    severity: Severity | None = None
    # Steps to reproduce the finding by hand, so a person can see it for themselves.
    reproduction: tuple[str, ...] = ()


@dataclass(frozen=True)
class Check:
    """A check: what it looks for, why it matters, and how to fix it."""

    id: str
    title: str
    area: str
    severity: Severity
    why: str
    how: str
    fix: str
    references: tuple[Reference, ...]
    run: Callable[[Any], Outcome]
    # Copy-paste configuration, keyed by platform name.
    examples: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class Result:
    check: Check
    outcome: Outcome

    @property
    def severity(self) -> Severity:
        if self.outcome.severity is not None:
            return self.outcome.severity
        return self.check.severity


@dataclass(frozen=True)
class ScanReport:
    target: str
    area: str
    started_at: str
    results: tuple[Result, ...]
    notes: tuple[str, ...] = ()

    def with_status(self, status: Status) -> list[Result]:
        """Results with this status, worst first."""
        found = [r for r in self.results if r.outcome.status is status]
        return sorted(found, key=lambda r: (-r.severity, r.check.id))


def failed(summary: str, evidence=(), severity: Severity | None = None, reproduction=()) -> Outcome:
    return Outcome(Status.FAIL, summary, tuple(evidence), severity, tuple(reproduction))


def passed(summary: str, evidence=()) -> Outcome:
    return Outcome(Status.PASS, summary, tuple(evidence))


def not_applicable(summary: str) -> Outcome:
    return Outcome(Status.NOT_APPLICABLE, summary)


def not_tested(summary: str, evidence=()) -> Outcome:
    return Outcome(Status.NOT_TESTED, summary, tuple(evidence))
