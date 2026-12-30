import ssl
import subprocess
import warnings
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from postureforge.models import Severity, Status
from postureforge.registry import get_check
from postureforge.web.checks.transport import check_certificate
from postureforge.web.demo import HardenedSite


@pytest.fixture
def tls_site(serve, tmp_path):
    def start(days=90, oldest=ssl.TLSVersion.TLSv1_2):
        key, cert = tmp_path / "key.pem", tmp_path / "cert.pem"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", str(days)]
            + ["-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"]
            + ["-keyout", str(key), "-out", str(cert)],
            check=True,
            capture_output=True,
        )
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            context.minimum_version = oldest
        context.set_ciphers("ALL:@SECLEVEL=0")
        context.load_cert_chain(cert, key)
        server = ThreadingHTTPServer(("127.0.0.1", 0), HardenedSite)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        server.is_tls = True
        server.handle_error = lambda *_: None  # Refused handshakes are expected.
        return serve(server), cert

    return start


def test_modern_tls_passes(tls_site, open_site):
    outcome = get_check("PF-WEB-002").run(open_site(tls_site()[0]))
    assert outcome.status is Status.PASS, outcome


def test_old_tls_fails(tls_site, open_site):
    outcome = get_check("PF-WEB-002").run(open_site(tls_site(oldest=ssl.TLSVersion.TLSv1)[0]))
    assert outcome.status is Status.FAIL
    assert "TLS 1.0 and TLS 1.1" in outcome.summary


def test_certificate(tls_site, open_site):
    url, cert = tls_site()
    context = open_site(url)
    assert check_certificate(context, ssl.create_default_context()).status is Status.FAIL
    trusting = ssl.create_default_context(cafile=str(cert))
    assert check_certificate(context, trusting).status is Status.PASS


def test_certificate_about_to_expire(tls_site, open_site):
    url, cert = tls_site(days=5)
    outcome = check_certificate(open_site(url), ssl.create_default_context(cafile=str(cert)))
    assert outcome.status is Status.FAIL and outcome.severity is Severity.MEDIUM


def test_redirect_out_of_scope_is_not_followed(serve, open_site):
    from postureforge.web.context import ScanError

    class Away(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", "https://example.com/")
            self.end_headers()

        def log_message(self, *_):
            pass

    with pytest.raises(ScanError, match="not in your list"):
        open_site(serve(ThreadingHTTPServer(("127.0.0.1", 0), Away)))
