"""Can other websites read your site's responses?"""

from __future__ import annotations

from postureforge.models import Severity, failed, not_tested, passed
from postureforge.registry import check
from postureforge.standards import asvs, cwe, guide, top10, wstg
from postureforge.web.client import FetchError

# .example is reserved, so this can never be a real site.
STRANGER = "https://postureforge-test.example"


@check(
    id="PF-WEB-030",
    title="Unknown sites cannot read responses",
    area="web",
    severity=Severity.HIGH,
    why="Browsers normally stop one site from reading another. A server that approves "
    "every origin that asks, and allows cookies, lets any site a visitor opens read "
    "their private data from yours.",
    how="Requests each page while claiming to come from a made-up site, then from the "
    "special origin 'null', and checks whether the server approves.",
    fix="Compare the Origin header with a fixed list of sites you trust. Never copy it "
    "back unchecked.",
    examples={
        "ASP.NET Core": 'policy.WithOrigins("https://app.example.com").AllowCredentials();'
    },
    references=(asvs("3.4.2"), top10("A02"), wstg("CLNT-07"), cwe(942), guide("headers")),
)
def cors(ctx):
    with_cookies, without_cookies, wildcard, errors = [], [], [], []
    for page in ctx.pages:
        for origin in (STRANGER, "null"):
            try:
                response = ctx.client.request(page.url, headers={"Origin": origin})
            except FetchError as error:
                errors.append(str(error))
                continue
            allowed = response.header("Access-Control-Allow-Origin")
            credentials = response.header("Access-Control-Allow-Credentials") == "true"
            if allowed == origin and credentials:
                with_cookies.append(f"{page.url} approves {origin} and allows cookies")
            elif allowed == origin:
                without_cookies.append(f"{page.url} approves {origin}, without cookies")
            elif allowed == "*" and page.url not in wildcard:
                wildcard.append(page.url)
    if with_cookies:
        return failed("Any site can read signed-in visitors' data.", with_cookies + without_cookies)
    if without_cookies:
        return failed(
            "Any site is approved, but cookies are not sent along.", without_cookies, Severity.LOW
        )
    if errors:
        return not_tested("Some requests failed.", errors)
    if wildcard:
        return passed(
            "Every site may read these pages, without cookies. That is fine for public "
            "content only.",
            wildcard,
        )
    return passed("The server did not approve an unknown site.")
