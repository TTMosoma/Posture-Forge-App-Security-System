from __future__ import annotations

import json
from dataclasses import asdict

from postureforge import __version__
from postureforge.models import ScanReport


def render(report: ScanReport) -> str:
    results = [
        {
            "id": r.check.id,
            "title": r.check.title,
            "status": r.outcome.status.value,
            "severity": r.severity.label,
            "summary": r.outcome.summary,
            "evidence": list(r.outcome.evidence),
            "reproduction": list(r.outcome.reproduction),
            "references": [asdict(reference) for reference in r.check.references],
        }
        for r in report.results
    ]
    document = {
        "tool": "PostureForge",
        "version": __version__,
        "target": report.target,
        "area": report.area,
        "started_at": report.started_at,
        "notes": list(report.notes),
        "results": results,
    }
    return json.dumps(document, indent=2)
