"""Reads the source files of an app once, so all checks share them."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path

MAX_BYTES = 1_000_000
SUFFIXES = {".cs", ".cshtml", ".razor", ".ts", ".js", ".html", ".json", ".yml", ".yaml", ".config"}
SKIPPED_FOLDERS = {
    "node_modules", "bin", "obj", "dist", "build", "wwwroot", "coverage", "vendor",
    "test", "tests", "e2e", "migrations",
}  # fmt: skip
_TEST_FILE = re.compile(r"\.(spec|test)\.[jt]s$|Tests?\.cs$")

# A comment or a piece of text in C#, TypeScript or JavaScript. The order matters: the
# first alternative that fits wins, so // inside a text is not taken for a comment.
_TOKEN = re.compile(
    r"""
    (?P<comment> //[^\n]* | /\*.*?\*/ )
  | (?P<string>
        \$*\"{3}.*?\"{3}                     # C# raw text
      | (?:@\$|\$@|@)"(?:[^"]|"")*"         # C# verbatim text, where "" is a quote
      | \$?"(?:\\.|[^"\\\n])*"
      | '(?:\\.|[^'\\\n])*'
      | `(?:\\.|[^`\\])*`                   # JavaScript template
    )
    """,
    re.VERBOSE | re.DOTALL,
)


class SourceError(Exception):
    """The folder cannot be read as source code."""


@dataclass(frozen=True)
class SourceFile:
    path: str
    text: str

    @cached_property
    def code(self) -> str:
        """The text without comments. Every character keeps its position."""
        return self._without("comment")

    @cached_property
    def bare(self) -> str:
        """The text without comments and without texts, so every bracket in it is real."""
        return self._without("comment", "string")

    @cached_property
    def strings(self) -> list[re.Match]:
        return [m for m in _TOKEN.finditer(self.text) if m["string"] is not None]

    @property
    def is_script(self) -> bool:
        return self.path.endswith((".cs", ".cshtml", ".razor", ".ts", ".js"))

    def place(self, position: int) -> str:
        return f"{self.path}:{self.text.count(chr(10), 0, position) + 1}"

    def _without(self, *kinds: str) -> str:
        if not self.is_script:
            return self.text

        def blank(match):
            if not any(match[kind] is not None for kind in kinds):
                return match[0]
            return re.sub(r"[^\n]", " ", match[0])

        return _TOKEN.sub(blank, self.text)


@dataclass(frozen=True)
class Project:
    root: str
    files: tuple[SourceFile, ...]
    # Names of the app's own functions or classes that check a permission.
    permission_checks: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()

    def ending(self, *suffixes: str) -> list[SourceFile]:
        return [f for f in self.files if f.path.endswith(suffixes)]


def load(folder: Path, permission_checks=()) -> Project:
    if not folder.is_dir():
        raise SourceError(f"{folder} is not a folder")
    files, too_large = [], 0
    for place, folders, names in os.walk(folder):  # Does not follow links to other folders.
        folders[:] = sorted(
            d for d in folders if d.lower() not in SKIPPED_FOLDERS and not d.startswith(".")
        )
        for name in sorted(names):
            path = Path(place, name)
            wanted = path.suffix.lower() in SUFFIXES or name.startswith(".env")
            if not wanted or path.is_symlink() or _TEST_FILE.search(name):
                continue
            if path.stat().st_size > MAX_BYTES:
                too_large += 1
                continue
            text = path.read_text(encoding="utf-8-sig", errors="replace")
            files.append(SourceFile(path.relative_to(folder).as_posix(), text))
    if not any(f.is_script for f in files):
        raise SourceError(f"No C#, TypeScript or JavaScript was found in {folder}")
    notes = [f"Read {len(files)} files. Tests, migrations and installed packages are left out."]
    if too_large:
        notes.append(f"{too_large} files over 1 MB were not read.")
    return Project(folder.resolve().name, tuple(files), tuple(permission_checks), tuple(notes))
