"""Edge cases, tested on made-up responses."""

import pytest

from postureforge.models import Severity, Status
from postureforge.registry import get_check
from postureforge.scope import Scope
from postureforge.web.client import Client, FetchError, Response
from postureforge.web.context import WebContext

URL = "https://127.0.0.1/"


class FakeClient(Client):
    """Answers from a dict of path -> (status, body) instead of the network."""

    def __init__(self, answers=None, default=(404, "nope")):
        super().__init__(Scope(), delay=0)
        self.answers, self.default = answers or {}, default

    def request(self, url, method="GET", headers=None):
        answer = self.answers.get(url.removeprefix(URL.rstrip("/")), self.default)
        if answer is None:
            raise FetchError("no answer")
        status, body, *extra = answer
        return Response(url, status, tuple(extra), body.encode())


def run(id, headers=(), body="", client=None, url=URL):
    page = Response(url, 200, (("Content-Type", "text/html"), *headers), body.encode())
    return get_check(id).run(WebContext(client or FakeClient(), url, [page], [page]))


CSP = "Content-Security-Policy"
STRICT = "script-src 'nonce-a' 'strict-dynamic' https: 'unsafe-inline'; object-src 'none'; base-uri 'none'"


@pytest.mark.parametrize(
    "id, header, value, status",
    [
        ("PF-WEB-010", "Strict-Transport-Security", "max-age=31536000; includeSubDomains", "pass"),
        ("PF-WEB-010", "Strict-Transport-Security", "max-age=0", "fail"),
        ("PF-WEB-010", "Strict-Transport-Security", "max-age=600; includeSubDomains", "fail"),
        ("PF-WEB-010", "Strict-Transport-Security", "max-age=31536000", "fail"),
        ("PF-WEB-011", CSP, STRICT, "pass"),
        ("PF-WEB-011", CSP, "default-src 'self' 'unsafe-inline'", "fail"),
        ("PF-WEB-011", CSP + "-Report-Only", STRICT, "fail"),
        ("PF-WEB-013", "Referrer-Policy", "unsafe-url", "fail"),
        ("PF-WEB-013", "Referrer-Policy", "no-referrer, strict-origin", "pass"),
        ("PF-WEB-014", CSP, "frame-ancestors *", "fail"),
        ("PF-WEB-014", CSP, "frame-ancestors 'self'", "pass"),
        ("PF-WEB-014", "X-Frame-Options", "ALLOWALL", "fail"),
        ("PF-WEB-017", "Server", "nginx", "pass"),
        ("PF-WEB-017", "Server", "nginx/1.18.0", "fail"),
    ],
)
def test_headers(id, header, value, status):
    assert run(id, [(header, value)]).status.value == status


def test_x_frame_options_alone_is_only_informational():
    assert run("PF-WEB-014", [("X-Frame-Options", "DENY")]).severity is Severity.INFO


def test_csp_in_meta_tag_counts_but_not_for_framing():
    body = f'<meta http-equiv="{CSP}" content="{STRICT}; frame-ancestors \'none\'">'
    assert run("PF-WEB-011", body=body).status is Status.PASS
    assert run("PF-WEB-014", body=body).status is Status.FAIL


def test_a_second_policy_can_close_a_gap():
    loose = "script-src *; object-src 'none'; base-uri 'none'"
    assert run("PF-WEB-011", [(CSP, loose)]).status is Status.FAIL
    assert run("PF-WEB-011", [(CSP, loose), (CSP, STRICT)]).status is Status.PASS


@pytest.mark.parametrize(
    "id, cookie, status",
    [
        ("PF-WEB-020", "a=1; Secure", "pass"),
        ("PF-WEB-020", "a=1; HttpOnly", "fail"),
        ("PF-WEB-020", "a=; Max-Age=0", "not_applicable"),
        ("PF-WEB-021", "PHPSESSID=1", "fail"),
        ("PF-WEB-021", "PHPSESSID=1; httponly", "pass"),
        ("PF-WEB-021", "XSRF-TOKEN=1", "not_applicable"),
        ("PF-WEB-022", "a=1; SameSite=None", "fail"),
        ("PF-WEB-022", "a=1; SameSite=None; Secure", "pass"),
    ],
)
def test_cookies(id, cookie, status):
    assert run(id, [("Set-Cookie", cookie)]).status.value == status


@pytest.mark.parametrize("id", [f"PF-WEB-0{n}" for n in (50, 51, 52, 53, 55, 60, 61)])
def test_exposure_checks_ignore_a_page_that_answers_everything(id):
    page = "<!doctype html><script>\nAPI_KEY = 1\n</script><p>define('DB_PASSWORD', 'x') .git</p>"
    assert run(id, client=FakeClient(default=(200, page))).status is Status.PASS


@pytest.mark.parametrize("id", [f"PF-WEB-0{n}" for n in (30, 50, 51, 52, 53, 54, 55, 60, 61)])
def test_no_answer_is_never_a_pass(id):
    assert run(id, client=FakeClient(default=None)).status is Status.NOT_TESTED


@pytest.mark.parametrize(
    "path, content",
    [
        ("/.env.local", "\n# note\nexport API_KEY=x"),
        ("/wp-config.php.bak", "<?php\ndefine( 'DB_PASSWORD', 'x' );"),
        ("/appsettings.json", '{"ConnectionStrings": {}}'),
        ("/backup.sql", "-- MySQL dump 10.13"),
    ],
)
def test_sensitive_files(path, content):
    outcome = run("PF-WEB-051", client=FakeClient({path: (200, content)}))
    assert outcome.status is Status.FAIL
    assert path in outcome.evidence[0]


def test_cors_wildcard_passes_with_a_note():
    client = FakeClient(default=(200, "", ("Access-Control-Allow-Origin", "*")))
    outcome = run("PF-WEB-030", client=client)
    assert outcome.status is Status.PASS and outcome.evidence


def test_mixed_content_and_integrity():
    body = '<script src="http://cdn.example/a.js"></script><a href="http://x.example">link</a>'
    assert len(run("PF-WEB-040", body=body).evidence) == 1
    assert run("PF-WEB-041", body=body).status is Status.FAIL
    good = '<script src="//cdn.example/a.js" integrity="sha384-x"></script><script src="/b.js"></script>'
    assert run("PF-WEB-040", body=good).status is Status.PASS
    assert run("PF-WEB-041", body=good).status is Status.PASS
