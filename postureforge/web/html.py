"""Pulls the parts that checks need out of an HTML page."""

from __future__ import annotations

from dataclasses import dataclass
from html.parser import HTMLParser


@dataclass(frozen=True)
class Tag:
    name: str
    attributes: dict[str, str]


class _Collector(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags: list[Tag] = []

    def handle_starttag(self, name, attributes):
        self.tags.append(Tag(name, {k: (v or "").strip() for k, v in attributes}))


def tags(markup: str, *names: str) -> list[Tag]:
    collector = _Collector()
    collector.feed(markup)
    return [t for t in collector.tags if t.name in names]


def meta(markup: str, attribute: str, value: str) -> list[str]:
    """The content of matching <meta> tags, such as meta(page, "name", "generator")."""
    return [
        t.attributes.get("content", "")
        for t in tags(markup, "meta")
        if t.attributes.get(attribute, "").lower() == value.lower()
    ]
