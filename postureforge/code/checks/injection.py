"""Can what a visitor types become a command?"""

from __future__ import annotations

import re

from postureforge.models import Severity, failed, passed
from postureforge.registry import check
from postureforge.standards import asvs, cwe, guide, top10, wstg

# Two words that belong together, so a sentence like "Select a colour" is not taken for SQL.
_SQL = re.compile(
    r"\b(select\b.+\bfrom|insert\s+into|update\b.+\bset|delete\s+from|exec(ute)?\s+\w+)\b",
    re.IGNORECASE | re.DOTALL,
)
# These Entity Framework methods turn each {value} into a parameter.
_SAFE_SQL = re.compile(
    r"\b(FromSql|FromSqlInterpolated|ExecuteSql(Async)?|ExecuteSqlInterpolated(Async)?|SqlQuery)"
    r"\s*(<[^()]*>)?\s*\([^()\"]*$"
)
# After the text: any further texts, and then something that is not a text.
_ADDS_VALUE = re.compile(r"""(\s*\+\s*[$@]*(?:"[^"\n]*"|'[^'\n]*'))*\s*\+\s*[A-Za-z_(]""")
_COMMAND = re.compile(
    r"\b(Process\.Start|new\s+ProcessStartInfo|execSync|child_process\.exec)\s*\((?P<call>[^;]*)"
    r"|\.Arguments\s*=(?P<set>[^;]*)"
)
_RAW_HTML = re.compile(
    r"\b(bypassSecurityTrust\w+\s*\(|insertAdjacentHTML\s*\(|document\.write(ln)?\s*\("
    r"|(inner|outer)HTML\s*\+?=(?!=)|Html\.Raw\s*\(|new\s+MarkupString\s*\(|\(MarkupString\))"
    r"(?P<value>\s*(?:''|\"\"|``)\s*;)?"
)


def has_value_inside(text: str) -> bool:
    """True for $"... {value}" in C# and `... ${value}` in JavaScript."""
    if text.startswith("`"):
        return "${" in text
    if "$" not in text[:3]:
        return False
    return "{" in text.replace("{{", "")


@check(
    id="PF-CODE-001",
    title="Values are not pasted into SQL",
    area="code",
    severity=Severity.HIGH,
    why="If a value becomes part of the SQL text, a visitor can type SQL. That can read, "
    "change or delete everything the app's database user can reach.",
    how="Looks for texts that read as SQL and have a value inside them or added to them. "
    "It skips the Entity Framework methods that turn such values into parameters. It does "
    "not see SQL that is put together over several statements.",
    fix="Pass values as parameters. In Entity Framework use FromSql($\"...\") or LINQ, and "
    "never FromSqlRaw with a built text. A table or column name cannot be a parameter: "
    "choose it from a fixed list.",
    references=(asvs("1.2.4"), top10("A05"), wstg("INPV-05"), cwe(89), guide("sql")),
)
def sql(project):
    bad = []
    for file in project.files:
        if not file.is_script:
            continue
        for text in file.strings:
            if not _SQL.search(text[0]):
                continue
            if _SAFE_SQL.search(file.code[: text.start()][-200:]):
                continue
            if has_value_inside(text[0]) or _ADDS_VALUE.match(file.code, text.end()):
                bad.append(f"{file.place(text.start())}: SQL text with a value in it")
    if bad:
        return failed("SQL is built from values.", bad)
    return passed("No SQL text with a value in it was found.")


@check(
    id="PF-CODE-002",
    title="Values are not pasted into operating system commands",
    area="code",
    severity=Severity.HIGH,
    why="A value inside a command line can add an option or a second command, which then "
    "runs on your server.",
    how="Looks where a program is started, in C# and Node, for a text with a value inside it "
    "or added to it.",
    fix="Use a library instead of a program where you can. Otherwise pass each argument "
    "separately: ProcessStartInfo.ArgumentList in .NET, execFile in Node.",
    references=(asvs("1.2.5"), top10("A05"), wstg("INPV-12"), cwe(78)),
)
def commands(project):
    bad = []
    for file in project.files:
        if not file.is_script:
            continue
        for start in _COMMAND.finditer(file.code):
            argument = start["call"] or start["set"] or ""
            built = re.search(r"""\$@?"[^"]*\{|`[^`]*\$\{|["']\s*\+|\+\s*["']""", argument)
            if built:
                bad.append(f"{file.place(start.start())}: command line with a value in it")
    if bad:
        return failed("Commands are built from values.", bad)
    return passed("No command line with a value in it was found.")


@check(
    id="PF-CODE-003",
    title="Text is not put on the page as raw HTML",
    area="code",
    severity=Severity.MEDIUM,
    why="If a visitor's text is shown as HTML, it can hold a script. The script runs for "
    "everyone who opens the page, with their session.",
    how="Looks for the calls that switch the protection off: bypassSecurityTrust in Angular, "
    "innerHTML and similar in scripts, Html.Raw and MarkupString in .NET. Angular cleans "
    "what is bound with [innerHTML], so that is not reported.",
    fix="Show it as plain text. If it must be HTML, clean it first with a library made for "
    "that, such as HtmlSanitizer in .NET or DOMPurify in the browser.",
    references=(asvs("1.2.1"), top10("A05"), wstg("CLNT-01"), cwe(79)),
)
def raw_html(project):
    pages = [f for f in project.files if f.is_script or f.path.endswith(".html")]
    bad = [
        f"{file.place(found.start())}: {re.sub(r'[^A-Za-z.]', '', found[1])}"
        for file in pages
        for found in _RAW_HTML.finditer(file.code)
        if not found["value"]
    ]
    if bad:
        return failed("HTML protection is bypassed. Check where each value comes from.", bad)
    return passed("No call that shows raw HTML was found.")
