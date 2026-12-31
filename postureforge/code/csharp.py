"""Finds methods and minimal API endpoints in C#.

This is not a compiler. It matches brackets and names, which is enough to answer "which
code runs for this address?" in ordinary code, and it says so when it cannot.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from postureforge.code.source import Project, SourceFile

_CLOSING = {"(": ")", "{": "}", "[": "]"}
_METHOD = re.compile(
    r"^[ \t]*(?:(?:public|private|protected|internal|static|async|override|virtual|sealed)\s+)+"
    r"[\w<>\[\],.?() ]*?\b(?P<name>\w+)\s*(?:<[\w, ]+>)?\s*\(",
    re.MULTILINE,
)
_MAP = re.compile(r"\.Map(?P<verb>Get|Post|Put|Patch|Delete|Methods)\s*\(")
_GROUP = re.compile(r"\bvar\s+(?P<name>\w+)\s*=\s*(?P<parent>\w+)(?=[^;]*?\.MapGroup\s*\()")
_CHAINED = re.compile(r"\s*\.\s*\w+\s*(?:<[^()]*?>)?\s*(?=\()")


@dataclass(frozen=True)
class Method:
    name: str
    file: SourceFile
    parameters: str
    start: int
    end: int

    @property
    def body(self) -> str:
        return self.file.code[self.start : self.end]


@dataclass(frozen=True)
class Endpoint:
    verb: str
    route: str
    file: SourceFile
    position: int
    # Everything in the code that sets who may use it: its own calls and those of its group.
    access: str
    handler: Method | None

    @property
    def is_anonymous(self) -> bool:
        return "AllowAnonymous" in self.access

    @property
    def needs_sign_in(self) -> bool:
        return "RequireAuthorization" in self.access or "[Authorize" in self.access

    def __str__(self) -> str:
        return f"{self.verb.upper()} {self.route}  ({self.file.place(self.position)})"


def closing(bare: str, opening: int) -> int:
    """The position just after the bracket that closes the one at `opening`."""
    left, right = bare[opening], _CLOSING[bare[opening]]
    depth = 0
    for position in range(opening, len(bare)):
        if bare[position] == left:
            depth += 1
        elif bare[position] == right:
            depth -= 1
            if depth == 0:
                return position + 1
    return len(bare)


def methods(file: SourceFile) -> dict[str, Method]:
    """The methods of a file by name. Of methods with the same name, the first one counts."""
    found = {}
    for match in _METHOD.finditer(file.bare):
        after = closing(file.bare, match.end() - 1)
        body = re.compile(r"\s*(?:where[^{;]*)?(\{|=>)").match(file.bare, after)
        if not body:
            continue
        if body[1] == "{":
            end = closing(file.bare, body.start(1))
        else:
            end = _end_of_statement(file.bare, body.end())
        parameters = file.code[match.end() : after - 1]
        found.setdefault(match["name"], Method(match["name"], file, parameters, body.start(1), end))
    return found


def reachable(method: Method) -> list[Method]:
    """The method and the methods of the same file that it calls, directly or not."""
    known, found, waiting = methods(method.file), [], [method]
    while waiting:
        current = waiting.pop()
        if current in found:
            continue
        found.append(current)
        for name in re.findall(r"\b(\w+)\s*\(", current.body):
            if name in known:
                waiting.append(known[name])
    return found


def endpoints(project: Project) -> list[Endpoint]:
    found = []
    for file in project.ending(".cs"):
        if ".Map" not in file.bare:
            continue
        known, groups = methods(file), _groups(file)
        for match in _MAP.finditer(file.bare):
            opening = match.end() - 1
            end = closing(file.bare, opening)
            before = re.search(r"[^;{}]*$", file.bare[: match.start()]).start()
            chain = file.code[before : match.start()]
            owner = re.search(r"(\w+)\s*(?:\.\s*MapGroup|$)", file.bare[before : match.start()])
            group_route, group_access = _group_at(groups, owner and owner[1], match.start())
            route = group_route + "".join(_routes(chain)) + _first_text(file, opening, end)
            suffix = file.code[end : _end_of_chain(file.bare, end)]
            arguments = _split(file, opening + 1, end - 1)
            handler = _handler(file, known, arguments[-1]) if len(arguments) > 1 else None
            inline = file.code[slice(*arguments[1])][:200] if len(arguments) > 1 else ""
            found.append(
                Endpoint(
                    match["verb"], route or "/", file, match.start(),
                    group_access + chain + suffix + inline, handler,
                )  # fmt: skip
            )
    return found


def uses_controllers(project: Project) -> bool:
    return any(re.search(r"\[(ApiController|Http(Get|Post|Put|Delete))", f.bare) for f in project.ending(".cs"))


def _groups(file: SourceFile) -> list[tuple[int, str, str, str]]:
    """(position, name, route, access) of each `var g = app.MapGroup("/x")...;`."""
    found: list[tuple[int, str, str, str]] = []
    for match in _GROUP.finditer(file.bare):
        statement = file.code[match.start() : _end_of_statement(file.bare, match.start())]
        route, access = _group_at(found, match["parent"], match.start())
        later = re.findall(rf"\b{match['name']}\.(?:RequireAuthorization|AllowAnonymous)\s*\(", file.bare)
        found.append(
            (match.start(), match["name"], route + "".join(_routes(statement)), access + statement + "".join(later))
        )
    return found


def _group_at(groups, name, position) -> tuple[str, str]:
    earlier = [g for g in groups if g[1] == name and g[0] < position]
    return earlier[-1][2:] if earlier else ("", "")


def _routes(code: str) -> list[str]:
    return re.findall(r'\.MapGroup\s*\(\s*"([^"]*)"', code)


def _first_text(file: SourceFile, start: int, end: int) -> str:
    first = re.match(r'\(\s*"([^"]*)"', file.code[start:end])
    return first[1] if first else f"<{file.code[start + 1 : end].split(',')[0].strip()}>"


def _handler(file: SourceFile, known: dict[str, Method], argument: tuple[int, int]) -> Method | None:
    start, end = argument
    text = file.code[start:end].strip()
    if re.fullmatch(r"\w+", text):
        return known.get(text)
    arrow = file.bare.find("=>", start, end)
    if arrow < 0:
        return None
    return Method("(inline)", file, file.code[start:arrow], arrow, end)


def _split(file: SourceFile, start: int, end: int) -> list[tuple[int, int]]:
    """The arguments of a call: split at the commas that are not inside brackets."""
    parts, begin, position = [], start, start
    while position < end:
        if file.bare[position] in _CLOSING:
            position = closing(file.bare, position)
            continue
        if file.bare[position] == ",":
            parts.append((begin, position))
            begin = position + 1
        position += 1
    return [*parts, (begin, end)]


def _end_of_chain(bare: str, position: int) -> int:
    while match := _CHAINED.match(bare, position):
        position = closing(bare, match.end())
    return position


def _end_of_statement(bare: str, position: int) -> int:
    while position < len(bare) and bare[position] != ";":
        position = closing(bare, position) if bare[position] in _CLOSING else position + 1
    return position
