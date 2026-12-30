"""What does the page itself load?"""

from __future__ import annotations

from urllib.parse import urljoin, urlsplit

from postureforge.models import Severity, failed, not_applicable, passed
from postureforge.registry import check
from postureforge.standards import asvs, cwe, top10, wstg
from postureforge.web.html import tags

_LOADED_LINKS = {"stylesheet", "preload", "modulepreload", "icon", "manifest"}


@check(
    id="PF-WEB-040",
    title="HTTPS pages do not load or send anything over HTTP",
    area="web",
    severity=Severity.MEDIUM,
    why="One script loaded over plain HTTP can be swapped in transit and then controls "
    "the whole page. A form that submits over HTTP exposes what was typed.",
    how="Looks in the HTML for http:// addresses in scripts, styles, images, frames, "
    "media and forms. It does not see what scripts load later.",
    fix="Change the addresses to https://. In WordPress, update the site address and "
    "then search and replace old links in the database.",
    references=(asvs("12.2.1"), top10("A04"), wstg("CRYP-03"), cwe(319)),
)
def mixed_content(ctx):
    if not ctx.is_https:
        return not_applicable("The site does not use HTTPS.")
    if not ctx.html_pages:
        return not_applicable("No HTML page was loaded.")
    bad = []
    for page in ctx.html_pages:
        names = ("script", "link", "img", "iframe", "audio", "video", "source", "form")
        for tag in tags(page.text, *names):
            if tag.name == "link":
                if not _LOADED_LINKS & set(tag.attributes.get("rel", "").lower().split()):
                    continue
                address = tag.attributes.get("href", "")
            else:
                address = tag.attributes.get("action" if tag.name == "form" else "src", "")
            if address.lower().startswith("http://"):
                bad.append(f"{page.url}: <{tag.name}> uses {address}")
    if bad:
        return failed("Parts of the page use plain HTTP.", dict.fromkeys(bad))
    return passed("Nothing in the HTML uses plain HTTP.")


@check(
    id="PF-WEB-041",
    title="Scripts and styles from other sites are integrity checked",
    area="web",
    severity=Severity.LOW,
    why="If a CDN you load from is hacked, its script runs on your page. An integrity "
    "hash makes the browser refuse a file that has changed.",
    how="Lists scripts and stylesheets from other hosts that have no integrity attribute.",
    fix="Host the file yourself, or pin an exact version and add integrity and "
    "crossorigin attributes. Some services, such as Google Fonts and tag managers, "
    "change their files, so hashes do not work there. Write down why you accept those.",
    examples={
        "Create a hash": "openssl dgst -sha384 -binary library.js | openssl base64 -A",
        "HTML": '<script src="https://cdn.example/lib-1.2.3.js"\n'
        '        integrity="sha384-..." crossorigin="anonymous"></script>',
    },
    references=(asvs("3.6.1"), top10("A08"), cwe(353)),
)
def subresource_integrity(ctx):
    if not ctx.html_pages:
        return not_applicable("No HTML page was loaded.")
    external, bad = 0, []
    for page in ctx.html_pages:
        for tag in tags(page.text, "script", "link"):
            if tag.name == "script":
                address = tag.attributes.get("src", "")
            elif "stylesheet" in tag.attributes.get("rel", "").lower().split():
                address = tag.attributes.get("href", "")
            else:
                continue
            try:
                host = urlsplit(urljoin(page.url, address)).hostname
            except ValueError:
                continue  # A malformed address loads nothing.
            if not address or not host or host == ctx.host:
                continue
            external += 1
            if not tag.attributes.get("integrity"):
                bad.append(f"{page.url}: {address}")
    if bad:
        return failed("Files from other sites are not checked.", dict.fromkeys(bad))
    if external:
        return passed(f"All {external} files from other sites have an integrity hash.")
    return passed("No scripts or styles come from other sites.")
