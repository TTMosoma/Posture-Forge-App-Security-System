"""Decides what PostureForge may send requests to.

Scanning a system without permission is illegal in many countries. So a host must
be on this machine or listed in postureforge.toml, and there is no override flag.
The HTTP client asks Scope before every request, including after a redirect.
"""

from __future__ import annotations

import ipaddress
import tomllib
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

DEFAULT_PORTS = {"http": 80, "https": 443}


class ScopeError(Exception):
    """The address is not one that PostureForge may test."""


@dataclass(frozen=True)
class Target:
    name: str
    url: str
    authorised_by: str
    paths: tuple[str, ...] = ()


def split_origin(url: str) -> tuple[str, str, int]:
    """Return (scheme, host, port), or raise ScopeError if the URL is unusable."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as error:
        raise ScopeError(f"{url!r} is not a valid address: {error}") from None
    if parts.scheme not in DEFAULT_PORTS or not parts.hostname:
        raise ScopeError(f"{url!r} must be a full http:// or https:// address")
    if parts.username is not None:
        raise ScopeError("Leave user names and passwords out of the address")
    return parts.scheme, parts.hostname.lower(), port or DEFAULT_PORTS[parts.scheme]


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class Scope:
    def __init__(self, targets: list[Target] = ()):
        self.targets = list(targets)

    @classmethod
    def load(cls, path: Path) -> "Scope":
        """Read the targets from a TOML file. A missing file means no targets."""
        if not path.exists():
            return cls()
        try:
            data = tomllib.loads(path.read_text(encoding="utf-8"))
        except (tomllib.TOMLDecodeError, UnicodeDecodeError) as error:
            raise ScopeError(f"{path} could not be read: {error}") from None
        entries = data.get("targets", [])
        if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
            raise ScopeError(f"{path}: write each target under a [[targets]] heading")
        targets = []
        for entry in entries:
            for key in ("name", "url", "authorised_by"):
                if not isinstance(entry.get(key), str) or not entry[key].strip():
                    raise ScopeError(f"{path}: every target needs a {key}")
            split_origin(entry["url"])
            paths = entry.get("paths", [])
            if not isinstance(paths, list) or not all(
                isinstance(p, str) and p.startswith("/") and not p.startswith("//")
                for p in paths
            ):
                raise ScopeError(f"{path}: paths must be a list, each starting with one /")
            targets.append(
                Target(entry["name"], entry["url"], entry["authorised_by"], tuple(paths))
            )
        return cls(targets)

    def find(self, name_or_url: str) -> Target:
        """Turn what the user typed into a target, or raise ScopeError."""
        for target in self.targets:
            if name_or_url in (target.name, target.url):
                return target
        if "://" not in name_or_url:
            raise ScopeError(
                f"No target is named {name_or_url!r}. Use a name from postureforge.toml "
                "or a full address such as http://localhost:4200"
            )
        self.require(name_or_url)
        return Target(name_or_url, name_or_url, "This machine or a listed target")

    def allows(self, url: str) -> bool:
        _, host, port = split_origin(url)
        if is_loopback(host):
            return True
        for target in self.targets:
            _, allowed_host, allowed_port = split_origin(target.url)
            # A site on a default port may be tested on both: a common check is
            # whether port 80 redirects to port 443.
            ports = {80, 443} if allowed_port in (80, 443) else {allowed_port}
            if host == allowed_host and port in ports:
                return True
        return False

    def require(self, url: str) -> None:
        if self.allows(url):
            return
        scheme, host, port = split_origin(url)
        address = f"{scheme}://[{host}]" if ":" in host else f"{scheme}://{host}"
        if port != DEFAULT_PORTS[scheme]:
            address += f":{port}"
        raise ScopeError(
            f"{address} is not in your list of authorised targets.\n"
            "If you own it or have written permission to test it, add this to "
            "postureforge.toml:\n\n"
            "[[targets]]\n"
            f'name = "{host}"\n'
            f'url = "{address}"\n'
            'authorised_by = "why you may test it"'
        )
