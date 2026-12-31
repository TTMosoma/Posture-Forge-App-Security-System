"""The command line."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from postureforge import __version__
from postureforge.engine import run_checks
from postureforge.models import Severity, Status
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
    except (ScopeError, ScanError, OSError) as error:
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
    scan.add_argument("--output", type=Path, default=Path("reports"), help="folder for reports")
    scan.add_argument(
        "--delay", type=float, default=0.1, help="seconds to wait before each request"
    )
    scan.add_argument(
        "--fail-on",
        choices=[s.label for s in Severity],
        help="exit with code 1 if a finding is at least this severe",
    )
    scan.set_defaults(command=_scan)

    checks = commands.add_parser("checks", help="list every check")
    checks.set_defaults(command=_checks)

    explain = commands.add_parser("explain", help="explain one check in full")
    explain.add_argument("id", help="such as PF-WEB-011")
    explain.set_defaults(command=_explain)

    practice = commands.add_parser("demo", help="run a weak practice site on this computer")
    practice.add_argument("--hardened", action="store_true", help="run the fixed version")
    practice.add_argument("--port", type=int, default=8099)
    practice.set_defaults(command=_demo)
    return parser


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
    print(console.render(report))

    args.output.mkdir(parents=True, exist_ok=True)
    stamp = re.sub(r"\D", "", report.started_at[:19])
    name = re.sub(r"[^a-z0-9]+", "-", target.name.lower()).strip("-")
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
