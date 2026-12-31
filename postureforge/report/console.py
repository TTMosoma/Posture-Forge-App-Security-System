from __future__ import annotations

from postureforge.models import Check, ScanReport, Severity, Status

MAX_EVIDENCE = 3
INDENT = "           "  # lines up under the severity column


def render(report: ScanReport) -> str:
    failures = report.with_status(Status.FAIL)
    untested = report.with_status(Status.NOT_TESTED)
    serious = [r for r in failures if r.severity >= Severity.HIGH]
    lines = [f"\nPostureForge: {report.target}\n"]
    lines += [f"Note: {note}" for note in report.notes]
    if report.notes:
        lines.append("")
    if serious:
        lines += _red_flags(serious)
    if failures:
        lines.append("Confirmed flaws, worst first:\n")
    for result in failures:
        flag = ">> " if result.severity >= Severity.HIGH else "   "
        lines.append(f"{flag}{result.severity.label.upper():<9}{result.check.id}  {result.outcome.summary}")
        lines += _evidence(result.outcome.evidence)
        lines += _reproduction(result.outcome.reproduction)
    if untested:
        lines.append("\nNo clear answer, so not a pass (check these by hand):")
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


def _red_flags(serious) -> list[str]:
    counts = {}
    for result in serious:
        counts[result.severity.label] = counts.get(result.severity.label, 0) + 1
    tally = ", ".join(f"{n} {label}" for label, n in counts.items())
    bar = "!" * 54
    return [
        bar,
        f"!!  RED FLAGS: {len(serious)} confirmed flaw(s) to act on now ({tally}).",
        f"!!  These are proven, not guesses. Fix them before you go live.",
        bar,
        "",
    ]


def _evidence(evidence) -> list[str]:
    lines = [f"{INDENT}{item}" for item in evidence[:MAX_EVIDENCE]]
    if len(evidence) > MAX_EVIDENCE:
        lines.append(f"{INDENT}and {len(evidence) - MAX_EVIDENCE} more")
    return lines


def _reproduction(steps) -> list[str]:
    if not steps:
        return []
    lines = [f"{INDENT}See it yourself:"]
    lines += [f"{INDENT}  {i}. {step}" for i, step in enumerate(steps, 1)]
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
