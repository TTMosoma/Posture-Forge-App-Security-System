"""Scans the weak and the hardened demo sites from end to end."""

import json

from postureforge.cli import main
from postureforge.engine import run_checks
from postureforge.models import Severity, Status
from postureforge.web.demo import make_server

# These need HTTPS or a public address, so a local HTTP site cannot trigger them.
NEEDS_HTTPS = {"PF-WEB-001", "PF-WEB-002", "PF-WEB-003", "PF-WEB-010", "PF-WEB-020", "PF-WEB-040"}


def scan(context):
    report = run_checks("web", context.base_url, context)
    return {r.check.id: r for r in report.results}


def test_weak_site_fails_every_check_that_applies(serve, open_site):
    results = scan(open_site(serve(make_server())))
    not_failing = {id for id, r in results.items() if r.outcome.status is not Status.FAIL}
    assert not_failing == NEEDS_HTTPS
    assert results["PF-WEB-051"].severity is Severity.CRITICAL


def test_hardened_site_passes(serve, open_site):
    results = scan(open_site(serve(make_server(hardened=True))))
    statuses = {id: r.outcome.status for id, r in results.items() if id not in NEEDS_HTTPS}
    assert set(statuses.values()) == {Status.PASS}, statuses


def test_scan_command_writes_reports_without_secrets(serve, tmp_path, capsys):
    url = serve(make_server())
    config = tmp_path / "none.toml"
    args = ["scan", url, "--output", str(tmp_path / "out"), "--config", str(config)]
    assert main(args) == 0
    assert main([*args, "--fail-on", "high"]) == 1

    page = next((tmp_path / "out").glob("*.html")).read_text()
    data = json.loads(next((tmp_path / "out").glob("*.json")).read_text())
    everything = page + json.dumps(data) + capsys.readouterr().out
    assert "/.env" in everything
    assert "not-a-real-secret" not in everything
    assert "demo-admin" not in everything
