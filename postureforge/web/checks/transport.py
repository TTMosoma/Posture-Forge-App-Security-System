"""Is traffic encrypted, and encrypted well?"""

from __future__ import annotations

import socket
import ssl
import time
import warnings

from postureforge.models import Severity, failed, not_applicable, not_tested, passed
from postureforge.registry import check
from postureforge.standards import asvs, cwe, guide, top10, wstg
from postureforge.web.client import FetchError

EXPIRY_WARNING_DAYS = 14


@check(
    id="PF-WEB-001",
    title="All traffic uses HTTPS",
    area="web",
    severity=Severity.HIGH,
    why="Over plain HTTP, anyone on the network path can read or change what your "
    "visitors send and receive, including passwords and session cookies.",
    how="Requests the site over http:// and expects a redirect to https://, or no "
    "answer at all.",
    fix="Install a certificate (Let's Encrypt is free) and redirect every http:// "
    "address to https://.",
    examples={
        "Apache / WordPress (.htaccess)": "RewriteEngine On\n"
        "RewriteCond %{HTTPS} off\n"
        "RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]",
        "nginx": "server {\n    listen 80;\n    return 301 https://$host$request_uri;\n}",
        "ASP.NET Core": "app.UseHttpsRedirection();",
    },
    references=(asvs("12.2.1"), top10("A04"), wstg("CRYP-03"), cwe(319)),
)
def https_everywhere(ctx):
    if not ctx.is_https:
        if ctx.is_local:
            return not_applicable("Local development address. Scan the live site for this.")
        return failed("The site is served over plain HTTP.", [ctx.base_url])
    if ctx.port != 443:
        return passed(
            "The site uses HTTPS.",
            [f"Port {ctx.port} is not the default, so no plain HTTP address was tried."],
        )
    host = f"[{ctx.host}]" if ":" in ctx.host else ctx.host
    url = f"http://{host}/"
    try:
        response = ctx.client.request(url)
    except FetchError as error:
        if isinstance(error.__cause__, ConnectionRefusedError):
            return passed("The site uses HTTPS, and plain HTTP is switched off.")
        return not_tested("The site uses HTTPS, but plain HTTP gave no clear answer.", [str(error)])
    if (response.redirect_url or "").startswith("https://"):
        return passed("Plain HTTP redirects to HTTPS.", [f"{url} -> {response.redirect_url}"])
    return failed(
        "Plain HTTP does not redirect to HTTPS.",
        [f"{url} answered with status {response.status}"],
    )


@check(
    id="PF-WEB-002",
    title="Old TLS versions are off",
    area="web",
    severity=Severity.MEDIUM,
    why="TLS 1.0 and 1.1 have known weaknesses and were formally retired in 2021. "
    "Leaving them on lets an attacker steer a connection towards weaker encryption.",
    how="Tries one handshake with each of TLS 1.0, 1.1, 1.2 and 1.3.",
    fix="Allow only TLS 1.2 and 1.3. On shared hosting this is a setting in the "
    "control panel, or a request to the host.",
    examples={
        "Apache": "SSLProtocol -all +TLSv1.2 +TLSv1.3",
        "nginx": "ssl_protocols TLSv1.2 TLSv1.3;",
    },
    references=(asvs("12.1.1"), top10("A04"), wstg("CRYP-01"), cwe(326), guide("tls")),
)
def tls_versions(ctx):
    if not ctx.is_https:
        return not_applicable("The site does not use HTTPS.")
    versions = {
        "TLS 1.0": ssl.TLSVersion.TLSv1,
        "TLS 1.1": ssl.TLSVersion.TLSv1_1,
        "TLS 1.2": ssl.TLSVersion.TLSv1_2,
        "TLS 1.3": ssl.TLSVersion.TLSv1_3,
    }
    answers = {name: _accepts(ctx, version) for name, version in versions.items()}
    words = {True: "accepted", False: "refused", None: "could not be tested"}
    evidence = [f"{name}: {words[answer]}" for name, answer in answers.items()]
    old = [name for name in ("TLS 1.0", "TLS 1.1") if answers[name]]
    if old:
        return failed(f"The server still accepts {' and '.join(old)}.", evidence)
    if not (answers["TLS 1.2"] or answers["TLS 1.3"]):
        return not_tested("No handshake worked, so the result is unclear.", evidence)
    if None in (answers["TLS 1.0"], answers["TLS 1.1"]):
        return not_tested("Old versions could not be tested from this computer.", evidence)
    return passed("Only TLS 1.2 or newer is accepted.", evidence)


def _accepts(ctx, version: ssl.TLSVersion) -> bool | None:
    """Whether the server completes a handshake. None if we cannot tell."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            context.minimum_version = context.maximum_version = version
        # Modern OpenSSL hides old ciphers. Show them again, for this test only.
        context.set_ciphers("ALL:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        return None
    try:
        _handshake(ctx, context)
        return True
    except ssl.SSLError as error:
        # These two mean that our own OpenSSL refused, not the server.
        if error.reason in ("NO_PROTOCOLS_AVAILABLE", "NO_CIPHERS_AVAILABLE"):
            return None
        return False
    except ConnectionResetError:
        return False
    except OSError:
        return None


def _handshake(ctx, context: ssl.SSLContext) -> dict:
    ctx.client.scope.require(ctx.base_url)
    with socket.create_connection((ctx.host, ctx.port), ctx.client.timeout) as raw:
        with context.wrap_socket(raw, server_hostname=ctx.host) as secure:
            return secure.getpeercert() or {}


@check(
    id="PF-WEB-003",
    title="The certificate is trusted and not about to expire",
    area="web",
    severity=Severity.HIGH,
    why="A certificate proves that visitors reached your server and not an impostor. "
    "When it is invalid, browsers show a warning, and people learn to click past it.",
    how="Connects the way a browser does, checking the issuer, host name and expiry date.",
    fix="Renew or replace the certificate, and automate renewal.",
    examples={"Certbot": "certbot renew --dry-run"},
    references=(asvs("12.2.2"), top10("A04"), wstg("CRYP-01"), cwe(295), guide("tls")),
)
def certificate(ctx):
    if not ctx.is_https:
        return not_applicable("The site does not use HTTPS.")
    if ctx.is_local:
        return not_applicable("Local addresses cannot have a publicly trusted certificate.")
    return check_certificate(ctx, ssl.create_default_context())


def check_certificate(ctx, context: ssl.SSLContext):
    try:
        details = _handshake(ctx, context)
    except ssl.SSLCertVerificationError as error:
        return failed("Browsers will not trust the certificate.", [error.verify_message])
    except OSError as error:
        return not_tested("The connection failed.", [str(error)])
    expires = ssl.cert_time_to_seconds(details["notAfter"])
    days = int((expires - time.time()) // 86400)
    evidence = [f"Expires {details['notAfter']} ({days} days left)"]
    if days < EXPIRY_WARNING_DAYS:
        return failed("The certificate expires soon.", evidence, Severity.MEDIUM)
    return passed("The certificate is trusted.", evidence)
