"""Keeps docs/learn/ complete. It cannot tell whether an explanation is still right."""

import re
from pathlib import Path

import pytest

from postureforge.registry import all_checks

ROOT = Path(__file__).parent.parent
DOCS = ROOT / "docs" / "learn"
INDEX = (DOCS / "README.md").read_text(encoding="utf-8")
CHAPTERS = {
    p.name: p.read_text(encoding="utf-8") for p in DOCS.glob("*.md") if p.name != "README.md"
}
PARTS = ("Concept", "How it works", "In .NET", "Test your port", "Read up")
HELP = "See 'Keep it alive' in docs/learn/README.md"


def entries():
    """(heading, body) of every entry. An entry ends at the next heading."""
    for text in CHAPTERS.values():
        yield from re.findall(r"^### (.+)\n([\s\S]*?)(?=^#{1,3} |\Z)", text, re.MULTILINE)


def test_every_check_has_one_entry_with_the_same_title():
    headings = [heading for heading, _ in entries() if re.match(r"PF-[A-Z]+-\d+", heading)]
    assert sorted(headings) == [f"{c.id}: {c.title}" for c in all_checks()], HELP


@pytest.mark.parametrize("heading, body", list(entries()), ids=lambda value: value[:30])
def test_every_entry_has_all_parts(heading, body):
    missing = [part for part in PARTS if not re.search(rf"^\*\*{re.escape(part)}\.?\*\*", body, re.M)]
    assert not missing, f"{heading} has no {missing}. {HELP}"


def test_every_module_is_named_in_a_chapter():
    everything = "\n".join(CHAPTERS.values())
    modules = [
        p.relative_to(ROOT).as_posix()
        for p in (ROOT / "postureforge").rglob("*.py")
        if not p.name.startswith("__")
    ]
    assert [m for m in modules if f"`{m}`" not in everything] == [], HELP


def test_every_chapter_is_in_the_index():
    assert [name for name in CHAPTERS if f"]({name})" not in INDEX] == [], HELP
