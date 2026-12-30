from __future__ import annotations

from postureforge.models import Check, ScanReport, Status

MAX_EVIDENCE = 3


def render(report: ScanReport) -> str:
    failures = report.with_status(Status.FAIL)
    untested = report.with_status(Status.NOT_TESTED)
    lines = [f"\nPostureForge: {report.target}\n"]
    lines += [f"Note: {note}" for note in report.notes]
    if report.notes:
        lines.append("")
    for result in failures:
        lines.append(f"{result.severity.label.upper():<9}{result.check.id}  {result.outcome.summary}")
        lines += _evidence(result.outcome.evidence)
    if untested:
        lines.append("\nNo clear answer (check these by hand):")
        for result in untested:
            lines.append(f"  {result.check.id}  {result.check.title}: {result.outcome.summary}")
    passed = len(report.with_status(Status.PASS))
    skipped = len(report.with_status(Status.NOT_APPLICABLE))
    lines.append(
        f"\n{len(failures)} to fix, {passed} passed, {len(untested)} unclear, "
        f"{skipped} did not apply."
    )
    if failures:
        lines.append(f"Learn about one with: postureforge explain {failures[0].check.id}")
    return printable("\n".join(lines))


def _evidence(evidence) -> list[str]:
    lines = [f"           {item}" for item in evidence[:MAX_EVIDENCE]]
    if len(evidence) > MAX_EVIDENCE:
        lines.append(f"           and {len(evidence) - MAX_EVIDENCE} more")
    return lines


def explain(check: Check) -> str:
    parts = [
        f"{check.id}  {check.title}",
        f"Usual severity: {check.severity.label}",
        f"\nWhy it matters\n{check.why}",
        f"\nHow it is tested\n{check.how}",
        f"\nHow to fix it\n{check.fix}",
    ]
    for platform, code in check.examples.items():
        indented = "\n".join(f"    {line}" for line in code.splitlines())
        parts.append(f"\n  {platform}\n{indented}")
    parts.append("\nStandards")
    parts += [f"  {r.standard} {r.id}: {r.title}\n    {r.url}" for r in check.references]
    return "\n".join(parts)


def printable(text: str) -> str:
    """Drop control characters, so a scanned site cannot send codes to the terminal."""
    return "".join(c for c in text if c == "\n" or c.isprintable())
