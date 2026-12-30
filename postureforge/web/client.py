"""A small HTTP client that shows responses exactly as the server sent them.

It never follows a redirect by itself, never sends credentials, and asks Scope
before every request. All web checks go through this one class.
"""

from __future__ import annotations

import http.client
import re
import ssl
import time
from dataclasses import dataclass

from urllib.parse import urljoin, urlsplit

from postureforge import __version__
from postureforge.scope import Scope, split_origin

MAX_BODY = 1_000_000
REDIRECTS = {301, 302, 303, 307, 308}


class FetchError(Exception):
    """The server gave no usable HTTP response."""


@dataclass(frozen=True)
class Response:
    url: str
    status: int
    headers: tuple[tuple[str, str], ...]
    body: bytes

    def all(self, name: str) -> list[str]:
        """Every value of a header. Some, like Set-Cookie, can appear many times."""
        return [v.strip() for k, v in self.headers if k.lower() == name.lower()]

    def header(self, name: str) -> str | None:
        """All values of a header as one string, or None if it was not sent."""
        values = self.all(name)
        return ", ".join(values) if values else None

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    @property
    def is_html(self) -> bool:
        return "html" in (self.header("Content-Type") or "").lower()

    @property
    def redirect_url(self) -> str | None:
        location = self.header("Location")
        if self.status in REDIRECTS and location:
            return urljoin(self.url, location)
        return None


class Client:
    def __init__(self, scope: Scope, timeout: float = 10, delay: float = 0.1):
        self.scope = scope
        self.timeout = timeout
        self.delay = delay

    def request(
        self,
        url: str,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
    ) -> Response:
        self.scope.require(url)
        scheme, host, port = split_origin(url)
        parts = urlsplit(url)
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        path = re.sub(r"[^\x21-\x7e]", _percent_encode, path)

        if scheme == "https":
            # Certificate problems are reported by their own check. Ignoring them
            # here lets the other checks still run. Nothing secret is ever sent.
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            connection = http.client.HTTPSConnection(
                host, port, timeout=self.timeout, context=context
            )
        else:
            connection = http.client.HTTPConnection(host, port, timeout=self.timeout)

        time.sleep(self.delay)  # Stay gentle on the server.
        try:
            connection.request(
                method,
                path,
                body=body,
                headers={"User-Agent": f"PostureForge/{__version__}", **(headers or {})},
            )
            reply = connection.getresponse()
            return Response(url, reply.status, tuple(reply.getheaders()), reply.read(MAX_BODY))
        except (OSError, http.client.HTTPException) as error:
            raise FetchError(f"{method} {url}: {error or type(error).__name__}") from error
        finally:
            connection.close()


def _percent_encode(match: re.Match) -> str:
    return "".join(f"%{byte:02X}" for byte in match.group().encode("utf-8"))
