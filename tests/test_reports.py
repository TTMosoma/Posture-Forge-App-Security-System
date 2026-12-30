from postureforge.engine import run_checks
from postureforge.models import Result, ScanReport, Status, failed
from postureforge.registry import all_checks, get_check
from postureforge.report import console, html_report


def test_hostile_text_cannot_reach_the_report_or_terminal():
    evil = "<script>alert(1)</script>\x1b[2J"
    result = Result(get_check("PF-WEB-017"), failed(evil, [evil]))
    report = ScanReport(evil, "web", "now", (result,), (evil,))
    assert "<script" not in html_report.render(report)
    assert "\x1b" not in console.render(report)


def test_a_crashing_check_is_reported_as_not_tested():
    report = run_checks("web", "x", context=None)
    assert {r.outcome.status for r in report.results} == {Status.NOT_TESTED}


def test_every_check_can_be_explained():
    for check in all_checks():
        text = console.explain(check)
        assert check.why in text and "OWASP" in text
