"""A single HTML file with no scripts and no outside files, so it is safe to share.

Text from the scanned site is untrusted, so everything goes through escape().
"""

from __future__ import annotations

from html import escape

from postureforge.models import Result, ScanReport, Severity, Status

LIMITS = {
    "web": "These checks look at the site from the outside, without signing in. They do not "
    "find flaws in your app's own logic, so a clean report does not mean the site is secure.",
    "code": "These checks look for patterns in the code. They do not run it or know your rules, "
    "so a finding is a place to look, and a clean report does not mean the code is secure.",
}

STYLE = """
:root { color-scheme: light dark; --line: #8884; --soft: #8881; }
body { font: 16px/1.55 system-ui, sans-serif; max-width: 52rem; margin: 2.5rem auto; padding: 0 1rem; }
h1 { margin-bottom: 0; } h2 { margin-top: 2.5rem; } h4 { margin: 1.2rem 0 .3rem; }
.meta { opacity: .75; margin-top: .3rem; overflow-wrap: anywhere; }
.counts { display: flex; flex-wrap: wrap; gap: .6rem; padding: 0; list-style: none; }
.counts li { border: 1px solid var(--line); border-radius: .5rem; padding: .4rem .9rem; }
.counts b { font-size: 1.4rem; margin-right: .3rem; }
.note { border-left: 4px solid #c77700; padding: .3rem .9rem; background: var(--soft); }
.redflag { border: 2px solid #b71c1c; border-left-width: 8px; border-radius: .5rem;
  padding: .7rem 1rem; margin: 1rem 0; background: #b71c1c14; }
.redflag b { color: #b71c1c; font-size: 1.1rem; }
.repro { background: var(--soft); border-radius: .4rem; padding: .3rem .9rem; }
.repro li { margin: .25rem 0; }
details { border: 1px solid var(--line); border-radius: .5rem; margin: .6rem 0; padding: .7rem 1rem; }
summary { cursor: pointer; font-weight: 600; }
.id { opacity: .7; font-weight: 400; font-size: .85rem; }
.badge { display: inline-block; min-width: 4.6rem; text-align: center; border-radius: .3rem;
  padding: .05rem .4rem; margin-right: .4rem; font-size: .8rem; color: #fff; }
.critical { background: #7b1fa2; } .high { background: #b71c1c; } .medium { background: #a34a00; }
.low { background: #1f5f99; } .info { background: #555; }
pre { background: var(--soft); padding: .7rem; border-radius: .4rem; overflow-x: auto; }
li, code { overflow-wrap: anywhere; }
table { border-collapse: collapse; width: 100%; } td { border-top: 1px solid var(--line); padding: .4rem .5rem .4rem 0; vertical-align: top; }
"""


def render(report: ScanReport) -> str:
    failures = report.with_status(Status.FAIL)
    untested = report.with_status(Status.NOT_TESTED)
    counts = "".join(
        f"<li><b>{sum(r.severity is s for r in failures)}</b>{s.label}</li>"
        for s in sorted(Severity, reverse=True)
    )
    notes = "".join(f'<p class="note">{escape(n)}</p>' for n in report.notes)
    serious = [r for r in failures if r.severity >= Severity.HIGH]
    banner = ""
    if serious:
        banner = (
            f'<div class="redflag"><b>&#9873; Red flags: {len(serious)} confirmed '
            f"flaw(s) to act on now.</b><br>These are proven, not guesses. "
            "Fix them before you go live.</div>"
        )
    findings = "".join(_finding(r) for r in failures) or "<p>Nothing to fix was found.</p>"
    unclear = ""
    if untested:
        unclear = "<h2>No clear answer</h2><p>Check these by hand. They are not passes.</p>"
        unclear += _table(untested)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PostureForge report: {escape(report.target)}</title><style>{STYLE}</style></head><body>
<h1>Security posture report</h1>
<p class="meta">{escape(report.target)}<br>Scanned {escape(report.started_at)}</p>
<ul class="counts">{counts}</ul>{notes}{banner}
<h2>To fix, worst first</h2>{findings}{unclear}
<h2>Passed</h2>{_table(report.with_status(Status.PASS))}
<h2>Did not apply</h2>{_table(report.with_status(Status.NOT_APPLICABLE))}
<p class="meta">{escape(LIMITS.get(report.area, ""))}</p>
</body></html>
"""


def _finding(result: Result) -> str:
    check, outcome = result.check, result.outcome
    label = result.severity.label
    evidence = "".join(f"<li><code>{escape(e)}</code></li>" for e in outcome.evidence)
    repro = ""
    if outcome.reproduction:
        steps = "".join(f"<li>{escape(s)}</li>" for s in outcome.reproduction)
        repro = f'<h4>See it yourself</h4><ol class="repro">{steps}</ol>'
    examples = "".join(
        f"<p>{escape(platform)}</p><pre>{escape(code)}</pre>"
        for platform, code in check.examples.items()
    )
    references = "".join(
        f'<li><a href="{escape(r.url)}" rel="noreferrer">{escape(r.standard)} {escape(r.id)}</a>: '
        f"{escape(r.title)}</li>"
        for r in check.references
    )
    is_open = " open" if result.severity >= Severity.HIGH else ""
    return f"""<details{is_open}><summary><span class="badge {label}">{label}</span>
{escape(outcome.summary)} <span class="id">{escape(check.id)}</span></summary>
<h4>What was found</h4><ul>{evidence}</ul>{repro}
<h4>Why it matters</h4><p>{escape(check.why)}</p>
<h4>How it was tested</h4><p>{escape(check.how)}</p>
<h4>How to fix it</h4><p>{escape(check.fix)}</p>{examples}
<h4>Standards</h4><ul>{references}</ul></details>
"""


def _table(results: list[Result]) -> str:
    rows = "".join(
        f'<tr><td class="id">{escape(r.check.id)}</td><td>{escape(r.check.title)}</td>'
        f"<td>{escape(r.outcome.summary)}</td></tr>"
        for r in results
    )
    return f"<table>{rows}</table>" if rows else "<p>None.</p>"
