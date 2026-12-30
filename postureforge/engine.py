"""Runs the checks of one area and collects the results."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from postureforge.models import Result, ScanReport, not_tested
from postureforge.registry import all_checks


def run_checks(area: str, target: str, context: Any, notes=()) -> ScanReport:
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    results = []
    for check in all_checks(area):
        try:
            outcome = check.run(context)
        except Exception as error:  # One broken check must not end the scan.
            outcome = not_tested(f"The check stopped with an error: {error!r}")
        results.append(Result(check, outcome))
    return ScanReport(target, area, started, tuple(results), tuple(notes))
