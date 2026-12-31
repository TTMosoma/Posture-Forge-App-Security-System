"""A small HTTP client that shows responses exactly as the server sent them.

It never follows a redirect by itself, never sends credentials, and asks Scope
before every request. All web checks go through this one class.
"""

from __future__ import annotations

import http.client
import re
import ssl
import time
import urllib.request
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

from postureforge import __version__
from postureforge.scope import Scope, is_loopback, split_origin

# Pages made with page builders can be larger than 1 MB.
MAX_BODY = 5_000_000
# Seconds to wait before each new try when a connection drops or times out.
RETRY_WAITS = (0, 5)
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
    def __init__(
        self,
        scope: Scope,
        timeout: float = 15,
        delay: float = 0.1,
        retry_waits: tuple[float, ...] = RETRY_WAITS,
    ):
        self.scope = scope
        self.timeout = timeout
        self.delay = delay
        self.retry_waits = retry_waits
        self._open: dict[tuple[str, str, int], http.client.HTTPConnection] = {}

    def request(
        self,
        url: str,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
    ) -> Response:
        for wait in self.retry_waits:
            try:
                return self._request_once(url, method, headers, body)
            except FetchError as error:
                # Anything else, such as a refused connection, is a clear answer.
                if not isinstance(error.__cause__, (ConnectionResetError, TimeoutError)):
                    raise
                time.sleep(wait)
        return self._request_once(url, method, headers, body)

    def _request_once(
        self, url: str, method: str, headers: dict[str, str] | None, body: bytes | None = None
    ) -> Response:
        self.scope.require(url)
        scheme, host, port = split_origin(url)
        parts = urlsplit(url)
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        path = re.sub(r"[^\x21-\x7e]", _percent_encode, path)

        time.sleep(self.delay)  # Stay gentle on the server.
        origin = (scheme, host, port)
        # Reusing the connection saves the server a new handshake for every request.
        connection = self._open.pop(origin, None) or self._connect(*origin)
        try:
            connection.request(
                method,
                path,
                body=body,
                headers={"User-Agent": f"PostureForge/{__version__}", **(headers or {})},
            )
            reply = connection.getresponse()
            response = Response(url, reply.status, tuple(reply.getheaders()), reply.read(MAX_BODY))
        except (OSError, http.client.HTTPException) as error:
            connection.close()
            raise FetchError(f"{method} {url}: {error or type(error).__name__}") from error
        if reply.isclosed():  # The whole body was read, so the connection is free again.
            self._open[origin] = connection
        else:
            connection.close()
        return response

    def _connect(self, scheme: str, host: str, port: int) -> http.client.HTTPConnection:
        if scheme == "http":
            return http.client.HTTPConnection(host, port, timeout=self.timeout)
        # Certificate problems are reported by their own check. Ignoring them here
        # lets the other checks still run. Nothing secret is ever sent.
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        proxy = https_proxy(host)
        connection = http.client.HTTPSConnection(
            *(proxy or (host, port)), timeout=self.timeout, context=context
        )
        if proxy:
            connection.set_tunnel(host, port)
        return connection

    def close(self) -> None:
        for connection in self._open.values():
            connection.close()
        self._open.clear()


def https_proxy(host: str) -> tuple[str, int] | None:
    """The proxy this computer uses for HTTPS, such as in an office network."""
    address = urllib.request.getproxies().get("https")
    if not address or is_loopback(host) or urllib.request.proxy_bypass(host):
        return None
    if "://" not in address:
        address = f"http://{address}"
    # Proxies that need a password, or HTTPS to the proxy itself, are not supported.
    _, proxy_host, proxy_port = split_origin(address)
    return proxy_host, proxy_port


def _percent_encode(match: re.Match) -> str:
    return "".join(f"%{byte:02X}" for byte in match.group().encode("utf-8"))
