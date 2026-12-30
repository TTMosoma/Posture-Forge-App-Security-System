"""Reads a Content-Security-Policy and finds gaps in it."""

from __future__ import annotations

from postureforge.web.client import Response
from postureforge.web.html import meta

Policy = dict[str, list[str]]

# Sources that let a script load from almost anywhere.
_ANYWHERE = {"*", "http:", "https:", "data:"}


def parse(text: str) -> Policy:
    policy: Policy = {}
    for part in text.split(";"):
        words = part.split()
        # If a directive appears twice, browsers use the first one.
        if words and words[0].lower() not in policy:
            policy[words[0].lower()] = [w.lower() for w in words[1:]]
    return policy


def header_policies(page: Response) -> list[Policy]:
    header = page.header("Content-Security-Policy") or ""
    return [parse(text) for text in header.split(",") if text.strip()]


def policies(page: Response) -> list[Policy]:
    """Every enforced policy, from headers and meta tags."""
    tags = meta(page.text, "http-equiv", "Content-Security-Policy")
    return header_policies(page) + [parse(text) for text in tags if text.strip()]


def weaknesses(all_policies: list[Policy]) -> list[str]:
    """Gaps in the policies taken together.

    A browser applies every policy, so a script must pass all of them. A gap only
    matters if every policy has it.
    """
    gaps = [_gaps(policy) for policy in all_policies]
    return [gap for gap in gaps[0] if all(gap in other for other in gaps)]


def _gaps(policy: Policy) -> list[str]:
    gaps = []
    scripts = policy.get("script-src", policy.get("default-src"))
    if scripts is None:
        gaps.append("scripts are not restricted (no script-src or default-src)")
    else:
        trusted = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in scripts)
        # A nonce or hash makes browsers ignore 'unsafe-inline', and together with
        # 'strict-dynamic' it makes them ignore address lists too.
        if "'unsafe-inline'" in scripts and not trusted:
            gaps.append("script-src allows 'unsafe-inline', so injected scripts can run")
        if _ANYWHERE & set(scripts) and not (trusted and "'strict-dynamic'" in scripts):
            gaps.append("script-src allows scripts from almost anywhere")
        if "'unsafe-eval'" in scripts:
            gaps.append("script-src allows 'unsafe-eval', which turns text into code")
    if policy.get("object-src", policy.get("default-src")) != ["'none'"]:
        gaps.append("object-src is not 'none', so old plugin content is allowed")
    if policy.get("base-uri") not in (["'none'"], ["'self'"]):
        gaps.append("base-uri is not restricted, so relative links can be redirected")
    return gaps
