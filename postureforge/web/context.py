"""Loads the pages of a web target once, so that every check can share them."""

from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

from postureforge.scope import DEFAULT_PORTS, Target, is_loopback, split_origin
from postureforge.web.client import Client, FetchError, Response, https_proxy

MAX_REDIRECTS = 5


class ScanError(Exception):
    """The scan could not start."""


@dataclass
class WebContext:
    client: Client
    start_url: str
    pages: list[Response]
    # Every response seen while loading the pages, including redirects.
    responses: list[Response]
    notes: list[str] = field(default_factory=list)
    _probes: dict[str, Response | None] = field(default_factory=dict)

    @property
    def base_url(self) -> str:
        return self.pages[0].url

    @property
    def scheme(self) -> str:
        return split_origin(self.base_url)[0]

    @property
    def host(self) -> str:
        return split_origin(self.base_url)[1]

    @property
    def port(self) -> int:
        return split_origin(self.base_url)[2]

    @property
    def is_https(self) -> bool:
        return self.scheme == "https"

    @property
    def is_local(self) -> bool:
        return is_loopback(self.host)

    @property
    def html_pages(self) -> list[Response]:
        return [p for p in self.pages if p.is_html]

    @property
    def app_roots(self) -> list[str]:
        """Folders an app could live in: the site root and the start page's folder."""
        folder = urlsplit(self.base_url).path.rsplit("/", 1)[0] + "/"
        return list(dict.fromkeys(["/", folder]))

    def probe(self, path: str) -> Response | None:
        """GET a path without following redirects. None means no usable answer."""
        if path not in self._probes:
            try:
                self._probes[path] = self.client.request(urljoin(self.base_url, path))
            except FetchError:
                self._probes[path] = None
        return self._probes[path]


def load(client: Client, target: Target) -> WebContext:
    first, hops = _follow(client, target.url)
    if first.redirect_url:
        raise ScanError(
            f"{target.url} redirects to {first.redirect_url}, which is not in your list "
            "of authorised targets. If that site is yours too, list it and scan it instead."
        )
    context = WebContext(client, target.url, [first], hops)
    if context.is_https and https_proxy(context.host):
        # Many proxies replace the certificate with their own, so a TLS result seen
        # through one would describe the proxy. Those checks connect directly instead.
        context.notes.append(
            "This computer uses a proxy. If the TLS and certificate checks are unclear, "
            "run the scan from a network without one."
        )
    for path in target.paths:
        url = urljoin(first.url, path)
        if url == first.url:
            continue
        try:
            page, hops = _follow(client, url)
        except ScanError as error:
            context.notes.append(str(error))
            continue
        context.responses += hops
        if page.redirect_url or split_origin(page.url) != split_origin(first.url):
            context.notes.append(f"{url} leads to another site, so it was not checked.")
        elif page.url not in [p.url for p in context.pages]:
            context.pages.append(page)
    for page in context.pages:
        if page.status >= 400:
            context.notes.append(
                f"{page.url} answered with status {page.status}. Results for it may "
                "describe an error page or a firewall, not your app."
            )
    return context


def _follow(client: Client, url: str) -> tuple[Response, list[Response]]:
    """Follow redirects while they stay in scope. The last response may be a redirect."""
    hops = []
    for _ in range(MAX_REDIRECTS + 1):
        try:
            response = client.request(url)
        except FetchError as error:
            raise ScanError(f"No answer from the server. {error}") from error
        hops.append(response)
        next_url = response.redirect_url
        if not next_url or urlsplit(next_url).scheme not in DEFAULT_PORTS:
            return response, hops
        if not client.scope.allows(next_url):
            return response, hops
        url = next_url
    raise ScanError(f"{hops[0].url} redirects more than {MAX_REDIRECTS} times.")
