"""Are cookies protected from theft and misuse? Cookie values are never reported."""

from __future__ import annotations

import re
from dataclasses import dataclass

from postureforge.models import Severity, failed, not_applicable, passed
from postureforge.registry import check
from postureforge.standards import asvs, cwe, top10, wstg

# Names that suggest a cookie keeps someone signed in.
_SESSION = re.compile(r"sess|auth|token|jwt|sid$|^sid|logged_in|identity|aspnetcore", re.IGNORECASE)
# Anti-forgery cookies that a script, such as Angular's HttpClient, must read.
_FOR_SCRIPTS = re.compile(r"xsrf|csrf", re.IGNORECASE)

_NO_COOKIES = (
    "No cookies were set. Sign-in pages often set them, so list yours under paths."
)


@dataclass(frozen=True)
class Cookie:
    name: str
    attributes: dict[str, str]


def _cookies(ctx) -> list[Cookie]:
    found = {}
    for response in ctx.responses:
        for text in response.all("Set-Cookie"):
            pair, *rest = text.split(";")
            attributes = {}
            for part in rest:
                key, _, value = part.partition("=")
                attributes[key.strip().lower()] = value.strip().lower()
            if attributes.get("max-age") == "0":
                continue  # The server is deleting this cookie.
            cookie = Cookie(pair.partition("=")[0].strip(), attributes)
            found[(cookie.name, tuple(sorted(attributes)))] = cookie
    return list(found.values())


@check(
    id="PF-WEB-020",
    title="Cookies are only sent over HTTPS",
    area="web",
    severity=Severity.MEDIUM,
    why="Without the Secure attribute, a browser also sends the cookie over plain "
    "HTTP, where anyone on the network can copy it and take over the session.",
    how="Reads every Set-Cookie header and looks for Secure.",
    fix="Add Secure to every cookie.",
    examples={
        "PHP (php.ini)": "session.cookie_secure = On",
        "WordPress (wp-config.php)": "define('FORCE_SSL_ADMIN', true);",
        "ASP.NET Core": "options.Cookie.SecurePolicy = CookieSecurePolicy.Always;",
    },
    references=(asvs("3.3.1"), top10("A04"), wstg("SESS-02"), cwe(614)),
)
def secure(ctx):
    cookies = _cookies(ctx)
    if not cookies:
        return not_applicable(_NO_COOKIES)
    if ctx.is_local and not ctx.is_https:
        return not_applicable("Local development over HTTP. Scan the live site for this.")
    bad = [c.name for c in cookies if "secure" not in c.attributes]
    if bad:
        return failed("Some cookies can travel over plain HTTP.", bad)
    return passed(f"All cookies seen ({len(cookies)}) are Secure.")


@check(
    id="PF-WEB-021",
    title="Scripts cannot read session cookies",
    area="web",
    severity=Severity.MEDIUM,
    why="If an attacker gets a script onto your page, a session cookie without "
    "HttpOnly can be read and sent away, which hands over the visitor's account.",
    how="Picks out cookies whose names suggest a session and looks for HttpOnly. "
    "This is a guess from the name, so check the ones it lists.",
    fix="Add HttpOnly to every cookie that your own scripts do not need.",
    examples={
        "PHP (php.ini)": "session.cookie_httponly = On",
        "ASP.NET Core": "options.Cookie.HttpOnly = true;",
    },
    references=(asvs("3.3.4"), top10("A02"), wstg("SESS-02"), cwe(1004)),
)
def http_only(ctx):
    cookies = _cookies(ctx)
    if not cookies:
        return not_applicable(_NO_COOKIES)
    sessions = [
        c for c in cookies if _SESSION.search(c.name) and not _FOR_SCRIPTS.search(c.name)
    ]
    if not sessions:
        return not_applicable("None of the cookies looks like a session cookie.")
    bad = [c.name for c in sessions if "httponly" not in c.attributes]
    if bad:
        return failed("Scripts can read cookies that look like session cookies.", bad)
    return passed("Cookies that look like session cookies are HttpOnly.")


@check(
    id="PF-WEB-022",
    title="Cookies say when other sites may trigger them",
    area="web",
    severity=Severity.LOW,
    why="SameSite controls whether your cookie goes along when another site sends a "
    "request to yours. It is a defence against forged requests (CSRF).",
    how="Expects SameSite on every cookie, and Secure whenever SameSite is None.",
    fix="Use SameSite=Lax for most cookies, or Strict for sensitive ones. Use None "
    "only when another site has to embed yours.",
    examples={
        "PHP (php.ini)": 'session.cookie_samesite = "Lax"',
        "ASP.NET Core": "options.Cookie.SameSite = SameSiteMode.Lax;",
    },
    references=(asvs("3.3.2"), top10("A01"), wstg("SESS-02"), cwe(1275)),
)
def same_site(ctx):
    cookies = _cookies(ctx)
    if not cookies:
        return not_applicable(_NO_COOKIES)
    bad = []
    for cookie in cookies:
        value = cookie.attributes.get("samesite")
        if value not in ("lax", "strict", "none"):
            bad.append(f"{cookie.name}: SameSite is not set")
        elif value == "none" and "secure" not in cookie.attributes:
            bad.append(f"{cookie.name}: SameSite=None without Secure, so browsers reject it")
    if bad:
        return failed("Some cookies do not limit cross-site use.", bad)
    return passed("Every cookie sets SameSite.")
