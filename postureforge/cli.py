"""The command line."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from postureforge import __version__
from postureforge.code import source
from postureforge.engine import run_checks
from postureforge.models import Severity, Status
from postureforge.pentest import config as pentest_config
from postureforge.pentest import context as pentest_context
from postureforge.pentest import demo as pentest_demo
from postureforge.registry import all_checks, get_check
from postureforge.report import console, html_report, json_report
from postureforge.scope import Scope, ScopeError
from postureforge.web import demo
from postureforge.web.client import Client
from postureforge.web.context import ScanError, load

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        return args.command(args)
    except (
        ScopeError,
        ScanError,
        pentest_config.PentestConfigError,
        pentest_context.PentestError,
        source.SourceError,
        OSError,
    ) as error:
        print(console.printable(f"Error: {error}"), file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        print("\nStopped.")
        return EXIT_ERROR


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="postureforge", description="Check the security posture of systems you own."
    )
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(required=True, metavar="command")

    scan = commands.add_parser("scan", help="check a web app")
    scan.add_argument("target", help="a name from postureforge.toml, or a full address")
    scan.add_argument("--config", type=Path, default=Path("postureforge.toml"))
    scan.add_argument(
        "--delay", type=float, default=0.1, help="seconds to wait before each request"
    )
    _report_options(scan)
    scan.set_defaults(command=_scan)

    code = commands.add_parser("code", help="read the source code of an app")
    code.add_argument("folder", type=Path, help="the folder that holds the code")
    code.add_argument(
        "--permission-check",
        action="append",
        default=[],
        metavar="NAME",
        help="a function or class in the app that checks a permission (can be repeated)",
    )
    _report_options(code)
    code.set_defaults(command=_code)

    checks = commands.add_parser("checks", help="list every check")
    checks.set_defaults(command=_checks)

    explain = commands.add_parser("explain", help="explain one check in full")
    explain.add_argument("id", help="such as PF-WEB-011")
    explain.set_defaults(command=_explain)

    practice = commands.add_parser("demo", help="run a weak practice site on this computer")
    practice.add_argument("--hardened", action="store_true", help="run the fixed version")
    practice.add_argument("--port", type=int, default=8099)
    practice.set_defaults(command=_demo)

    pentest = commands.add_parser(
        "pentest", help="sign in and actively probe a test copy you own (injection, access)"
    )
    pentest.add_argument("--config", type=Path, default=Path("postureforge.toml"))
    pentest.add_argument(
        "--pentest-config", type=Path, default=Path("pentest.toml"), dest="pentest_config"
    )
    pentest.add_argument("--output", type=Path, default=Path("reports"), help="folder for reports")
    pentest.add_argument(
        "--fail-on",
        choices=[s.label for s in Severity],
        help="exit with code 1 if a finding is at least this severe",
    )
    pentest.set_defaults(command=_pentest)

    pentest_practice = commands.add_parser(
        "pentest-demo", help="run a weak practice app (sign-in, records, search) to probe"
    )
    pentest_practice.add_argument("--hardened", action="store_true", help="run the fixed version")
    pentest_practice.add_argument("--port", type=int, default=8100)
    pentest_practice.set_defaults(command=_pentest_demo)
    return parser


def _report_options(parser) -> None:
    parser.add_argument("--output", type=Path, default=Path("reports"), help="folder for reports")
    parser.add_argument(
        "--fail-on",
        choices=[s.label for s in Severity],
        help="exit with code 1 if a finding is at least this severe",
    )


def _scan(args) -> int:
    scope = Scope.load(args.config)
    target = scope.find(args.target)
    print(console.printable(f"Scanning {target.url} ..."))
    client = Client(scope, delay=args.delay)
    try:
        context = load(client, target)
        report = run_checks("web", context.base_url, context, context.notes)
    finally:
        client.close()
    return _finish(args, report, target.name)


def _code(args) -> int:
    print(console.printable(f"Reading {args.folder} ..."))
    project = source.load(args.folder, args.permission_check)
    report = run_checks("code", project.root, project, project.notes)
    return _finish(args, report, f"{project.root}-code")


def _finish(args, report, name) -> int:
    """Show the report, save it, and turn it into an exit code."""
    print(console.render(report))
    args.output.mkdir(parents=True, exist_ok=True)
    stamp = re.sub(r"\D", "", report.started_at[:19])
    name = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    base = args.output / f"{name}-{stamp}"
    for suffix, renderer in ((".html", html_report), (".json", json_report)):
        path = base.with_name(base.name + suffix)
        path.write_text(renderer.render(report), encoding="utf-8")
        print(f"Saved {path}")

    if args.fail_on:
        limit = Severity[args.fail_on.upper()]
        if any(r.severity >= limit for r in report.with_status(Status.FAIL)):
            return EXIT_FINDINGS
    return EXIT_OK


def _checks(args) -> int:
    for check in all_checks():
        print(f"{check.id}  {check.severity.label:<9} {check.title}")
    return EXIT_OK


def _explain(args) -> int:
    check = get_check(args.id)
    if check is None:
        print(f"No check has the id {args.id}. List them with: postureforge checks", file=sys.stderr)
        return EXIT_ERROR
    print(console.explain(check))
    return EXIT_OK


def _demo(args) -> int:
    server = demo.make_server(args.hardened, args.port)
    kind = "hardened" if args.hardened else "deliberately weak"
    address = f"http://127.0.0.1:{server.server_port}"
    print(f"The {kind} demo site is running at {address}")
    print(f"In a second terminal, run: postureforge scan {address}")
    print("Press Ctrl+C to stop.", flush=True)
    with server:
        server.serve_forever()
    return EXIT_OK


def _write_reports(report, output: Path, name: str) -> None:
    output.mkdir(parents=True, exist_ok=True)
    stamp = re.sub(r"\D", "", report.started_at[:19])
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "report"
    base = output / f"{slug}-{stamp}"
    for suffix, renderer in ((".html", html_report), (".json", json_report)):
        path = base.with_name(base.name + suffix)
        path.write_text(renderer.render(report), encoding="utf-8")
        print(f"Saved {path}")


def _pentest(args) -> int:
    scope = Scope.load(args.config)
    config = pentest_config.load(args.pentest_config)
    print(console.printable(f"Actively probing {config.base_url}"))
    print("Only ever run this against a test copy of an app you own.")
    context = pentest_context.start(scope, config)
    report = run_checks("pentest", config.base_url, context, context.notes)
    print(console.render(report))
    _write_reports(report, args.output, f"pentest-{context.base_url}")

    if args.fail_on:
        limit = Severity[args.fail_on.upper()]
        if any(r.severity >= limit for r in report.with_status(Status.FAIL)):
            return EXIT_FINDINGS
    return EXIT_OK


def _pentest_demo(args) -> int:
    server = pentest_demo.make_server(args.hardened, args.port)
    kind = "hardened" if args.hardened else "deliberately weak"
    address = f"http://127.0.0.1:{server.server_port}"
    print(f"The {kind} practice app is running at {address}")
    print("Copy pentest.example.toml to pentest.toml, point base_url at this address,")
    print("then in a second terminal run: postureforge pentest")
    print("Press Ctrl+C to stop.", flush=True)
    with server:
        server.serve_forever()
    return EXIT_OK
