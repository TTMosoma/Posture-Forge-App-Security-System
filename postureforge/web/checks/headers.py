"""Response headers that switch on protections built into the browser."""

from __future__ import annotations

import re

from postureforge.models import Severity, failed, not_applicable, passed
from postureforge.registry import check
from postureforge.standards import asvs, cwe, guide, top10, wstg
from postureforge.web import csp
from postureforge.web.html import meta

ONE_YEAR = 31_536_000


def _header_examples(name: str, value: str) -> dict[str, str]:
    return {
        "Apache / WordPress (.htaccess)": f'Header always set {name} "{value}"',
        "nginx": f'add_header {name} "{value}" always;',
        "ASP.NET Core": "app.Use(async (context, next) =>\n{\n"
        f'    context.Response.Headers["{name}"] = "{value}";\n'
        "    await next();\n});",
    }


@check(
    id="PF-WEB-010",
    title="HSTS tells browsers to insist on HTTPS",
    area="web",
    severity=Severity.MEDIUM,
    why="A redirect to HTTPS still leaves the first request open to tampering. With "
    "HSTS, a browser that has visited once refuses to use plain HTTP again.",
    how="Reads the Strict-Transport-Security header on each page and expects a "
    "max-age of at least one year that covers subdomains.",
    fix="Send the header on every HTTPS response. Start with a short max-age, and add "
    "includeSubDomains only once every subdomain works over HTTPS, because browsers "
    "remember this setting.",
    examples=_header_examples(
        "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
    )
    | {"ASP.NET Core": "app.UseHsts();  // set MaxAge and IncludeSubDomains in AddHsts"},
    references=(asvs("3.4.1"), top10("A04"), wstg("CONF-07"), cwe(319), guide("headers")),
)
def hsts(ctx):
    if not ctx.is_https:
        return not_applicable("Browsers ignore HSTS on plain HTTP.")
    weak, missing = [], []
    for page in ctx.pages:
        values = page.all("Strict-Transport-Security")
        if not values:
            missing.append(f"{page.url}: header not sent")
            continue
        # Browsers use only the first header.
        match = re.search(r'max-age\s*=\s*"?(\d+)', values[0], re.IGNORECASE)
        age = int(match.group(1)) if match else 0
        if age == 0:
            missing.append(f"{page.url}: {values[0]} (this switches HSTS off)")
        elif age < ONE_YEAR:
            weak.append(f"{page.url}: max-age is {age}, less than one year")
        elif "includesubdomains" not in values[0].lower():
            weak.append(f"{page.url}: subdomains are not covered")
    if missing:
        return failed("HSTS is missing or off.", missing + weak)
    if weak:
        return failed("HSTS is on but weaker than recommended.", weak, Severity.LOW)
    return passed("HSTS is on for at least one year and covers subdomains.")


@check(
    id="PF-WEB-011",
    title="A Content-Security-Policy limits what the page can run",
    area="web",
    severity=Severity.MEDIUM,
    why="If an attacker manages to inject a script (cross-site scripting), a good "
    "policy stops the browser from running it. It is a second line of defence.",
    how="Reads the policy from the header or a meta tag and looks for settings that "
    "would let an injected script run.",
    fix="Start with Content-Security-Policy-Report-Only, see what would break, then "
    "enforce it. Replace inline scripts with files, or give them a nonce. WordPress "
    "plugins often need inline scripts, so expect to work through them one by one.",
    examples=_header_examples(
        "Content-Security-Policy",
        "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
    ),
    references=(asvs("3.4.3"), top10("A02"), wstg("CONF-12"), cwe(693), guide("headers")),
)
def content_security_policy(ctx):
    if not ctx.html_pages:
        return not_applicable("No HTML page was loaded.")
    missing, weak = [], []
    for page in ctx.html_pages:
        policies = csp.policies(page)
        if not policies:
            text = f"{page.url}: no policy"
            if page.header("Content-Security-Policy-Report-Only"):
                text += " enforced (a report-only policy is sent, which blocks nothing)"
            missing.append(text)
        else:
            weak += [f"{page.url}: {problem}" for problem in csp.weaknesses(policies)]
    if missing:
        return failed("Some pages have no enforced policy.", missing + weak)
    if weak:
        return failed("The policy has gaps.", weak, Severity.LOW)
    return passed("A policy is enforced and no common gaps were found.")


@check(
    id="PF-WEB-012",
    title="Browsers may not guess file types",
    area="web",
    severity=Severity.LOW,
    why="Browsers sometimes guess what a file is. A guess can turn an uploaded text "
    "or image file into a script that runs on your site.",
    how="Expects X-Content-Type-Options: nosniff on each page.",
    fix="Send the header on every response.",
    examples=_header_examples("X-Content-Type-Options", "nosniff"),
    references=(asvs("3.4.4"), top10("A02"), wstg("CONF-14"), cwe(693), guide("headers")),
)
def nosniff(ctx):
    bad = [
        f"{p.url}: {p.header('X-Content-Type-Options') or 'header not sent'}"
        for p in ctx.pages
        if (p.header("X-Content-Type-Options") or "").split(",")[0].strip().lower() != "nosniff"
    ]
    if bad:
        return failed("The nosniff header is missing.", bad)
    return passed("Type guessing is off.")


@check(
    id="PF-WEB-013",
    title="Addresses do not leak to other sites",
    area="web",
    severity=Severity.LOW,
    why="When a visitor follows a link, the browser can tell the next site which "
    "address they came from. That address may hold a reset token or a customer number.",
    how="Reads the Referrer-Policy header or meta tag on each HTML page.",
    fix="Send Referrer-Policy: strict-origin-when-cross-origin, or no-referrer.",
    examples=_header_examples("Referrer-Policy", "strict-origin-when-cross-origin"),
    references=(asvs("3.4.5"), top10("A02"), wstg("CONF-14"), cwe(200), guide("headers")),
)
def referrer_policy(ctx):
    if not ctx.html_pages:
        return not_applicable("No HTML page was loaded.")
    known = {
        "no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin",
        "origin", "origin-when-cross-origin", "no-referrer-when-downgrade", "unsafe-url",
    }  # fmt: skip
    leaky = {"no-referrer-when-downgrade", "unsafe-url"}
    bad = []
    for page in ctx.html_pages:
        sent = page.all("Referrer-Policy") + meta(page.text, "name", "referrer")
        # Browsers use the last value they recognise.
        values = [v.strip().lower() for text in sent for v in text.split(",")]
        policy = next((v for v in reversed(values) if v in known), None)
        if policy is None:
            bad.append(f"{page.url}: no policy, so it depends on the browser's default")
        elif policy in leaky:
            bad.append(f"{page.url}: {policy} sends full addresses to other sites")
    if bad:
        return failed("The referrer policy is missing or too open.", bad)
    return passed("Other sites do not receive full addresses.")


@check(
    id="PF-WEB-014",
    title="Other sites cannot frame the page",
    area="web",
    severity=Severity.MEDIUM,
    why="An attacker can load your page in an invisible frame and trick a signed-in "
    "visitor into clicking your buttons. This is called clickjacking.",
    how="Looks for frame-ancestors in the Content-Security-Policy header, or the "
    "older X-Frame-Options header.",
    fix="Send frame-ancestors 'none', or 'self' if your site frames its own pages. "
    "The WordPress editor needs 'self'. If you already send a policy, add this to it "
    "instead of sending a second header.",
    examples=_header_examples("Content-Security-Policy", "frame-ancestors 'self'"),
    references=(asvs("3.4.6"), top10("A02"), wstg("CLNT-09"), cwe(1021), guide("headers")),
)
def framing(ctx):
    if not ctx.html_pages:
        return not_applicable("No HTML page was loaded.")
    open_pages, old_only = [], []
    for page in ctx.html_pages:
        # Browsers ignore frame-ancestors in a meta tag, so only headers count.
        rules = [p["frame-ancestors"] for p in csp.header_policies(page) if "frame-ancestors" in p]
        if rules:
            # When frame-ancestors is present, browsers ignore X-Frame-Options.
            if all(set(rule) & {"*", "http:", "https:"} for rule in rules):
                open_pages.append(f"{page.url}: frame-ancestors allows any site")
        elif (page.header("X-Frame-Options") or "").strip().upper() in ("DENY", "SAMEORIGIN"):
            old_only.append(f"{page.url}: only the older X-Frame-Options header is sent")
        else:
            open_pages.append(f"{page.url}: no framing rule")
    if open_pages:
        return failed("Any site can frame the page.", open_pages + old_only)
    if old_only:
        return failed(
            "Framing is blocked, but only by a header that is being retired.",
            old_only,
            Severity.INFO,
        )
    return passed("The page controls who can frame it.")


@check(
    id="PF-WEB-015",
    title="Other sites cannot hold on to the page's window",
    area="web",
    severity=Severity.INFO,
    why="A site that opens yours in a new window keeps a link to that window and can "
    "send it somewhere else, such as to a fake login page.",
    how="Expects Cross-Origin-Opener-Policy: same-origin or same-origin-allow-popups.",
    fix="Send the header. Use same-origin-allow-popups if you use pop-up sign-in or "
    "payment windows.",
    examples=_header_examples("Cross-Origin-Opener-Policy", "same-origin"),
    references=(asvs("3.4.8"), top10("A02"), wstg("CLNT-14"), cwe(693), guide("headers")),
)
def opener_policy(ctx):
    if not ctx.html_pages:
        return not_applicable("No HTML page was loaded.")
    good = ("same-origin", "same-origin-allow-popups", "noopener-allow-popups")
    bad = []
    for page in ctx.html_pages:
        value = page.header("Cross-Origin-Opener-Policy") or ""
        if value.split(";")[0].strip().lower() not in good:
            bad.append(f"{page.url}: {value or 'header not sent'}")
    if bad:
        return failed("The page's window is not isolated.", bad)
    return passed("The page's window is isolated.")


@check(
    id="PF-WEB-016",
    title="Unused browser features are switched off",
    area="web",
    severity=Severity.INFO,
    why="If a script on your page is hijacked, it can ask for the camera, microphone "
    "or location in your site's name. Switching off what you don't use prevents that.",
    how="Checks that a Permissions-Policy header is sent. It does not judge the contents.",
    fix="List the features you do not use, each with an empty allowlist.",
    examples=_header_examples(
        "Permissions-Policy", "geolocation=(), camera=(), microphone=()"
    ),
    references=(top10("A02"), wstg("CONF-14"), cwe(693), guide("headers")),
)
def permissions_policy(ctx):
    if not ctx.html_pages:
        return not_applicable("No HTML page was loaded.")
    bad = [f"{p.url}: header not sent" for p in ctx.html_pages if not p.header("Permissions-Policy")]
    if bad:
        return failed("No Permissions-Policy is sent.", bad)
    return passed("A Permissions-Policy is sent.")


@check(
    id="PF-WEB-017",
    title="Software versions are not advertised",
    area="web",
    severity=Severity.LOW,
    why="An exact version number lets an attacker look up known holes in seconds. "
    "Hiding it does not fix anything, so keep software updated as well.",
    how="Looks for version numbers in the Server header, for X-Powered-By and similar "
    "headers, and for a generator meta tag.",
    fix="Remove the headers, and turn off the generator tag.",
    examples={
        "Apache": "ServerTokens Prod\nServerSignature Off\nHeader always unset X-Powered-By",
        "nginx": "server_tokens off;",
        "PHP (php.ini)": "expose_php = Off",
        "WordPress (functions.php)": "remove_action('wp_head', 'wp_generator');",
        "ASP.NET Core": "builder.WebHost.ConfigureKestrel(o => o.AddServerHeader = false);",
    },
    references=(
        asvs("13.4.6"), top10("A02"), wstg("INFO-02"), wstg("INFO-08"), cwe(200),
        guide("headers"),
    ),  # fmt: skip
)
def version_disclosure(ctx):
    found = []
    for response in ctx.responses:
        server = response.header("Server") or ""
        if re.search(r"/\d", server):
            found.append(f"Server: {server}")
        for name in ("X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator"):
            if value := response.header(name):
                found.append(f"{name}: {value}")
        if response.is_html:
            for value in meta(response.text, "name", "generator"):
                if re.search(r"\d", value):
                    found.append(f"Generator tag: {value}")
    if found:
        return failed("The site reveals what software it runs.", dict.fromkeys(found))
    return passed("No version details were found.")
