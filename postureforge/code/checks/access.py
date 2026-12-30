"""Can one user reach what belongs to another?

These checks cannot know your rules. They point at the places where a rule is usually
written and none was found, so a person knows where to look.
"""

from __future__ import annotations

import re

from postureforge.code.csharp import endpoints, reachable, uses_controllers
from postureforge.models import Severity, failed, not_applicable, not_tested, passed
from postureforge.registry import check
from postureforge.standards import asvs, cwe, guide, top10, wstg

# The usual ways to ask "may this person do this?" in ASP.NET Core.
_PERMISSION = r"\.(Can|IsInRole|HasPermission|HasClaim|AuthorizeAsync|RequireRole|RequireClaim)\s*\("
_POLICY = re.compile(r"RequireAuthorization\s*\(\s*[^)\s]|\[Authorize\s*\(")
_OWN_RECORDS = re.compile(r"(^|/)me(/|$)")
# x => x.Id == id, with nothing else in the condition.
_BY_ID = re.compile(
    r"(?:\b(?P<result>\w+)\s*=\s*(?:await\s+)?)?(?P<source>\w[\w.?!]*\.\w+)"
    r"\s*\.\s*(?:First|Single|Find)(?:OrDefault)?(?:Async)?\s*\(\s*"
    r"(?:(?P<x>\w+)\s*=>\s*(?P=x)\.Id\s*==\s*)?(?P<id>\w+)\s*[,)]"
)


def _signed_in(project):
    """The endpoints to look at, or the outcome when there is nothing to look at."""
    found = endpoints(project)
    if found:
        return found, None
    if uses_controllers(project):
        return [], not_tested("This app uses controllers, which this check cannot read yet.")
    return [], not_applicable("No C# minimal API endpoints were found.")


def _has_fallback(project) -> bool:
    return any("FallbackPolicy" in f.bare for f in project.ending(".cs"))


def _all_code(endpoint) -> str:
    return "\n".join(m.parameters + m.body for m in reachable(endpoint.handler))


@check(
    id="PF-CODE-010",
    title="Every endpoint states who may use it",
    area="code",
    severity=Severity.HIGH,
    why="In ASP.NET Core an endpoint that says nothing is open to everyone. One forgotten "
    "line then publishes the data behind it.",
    how="Reads each MapGet, MapPost and so on, with the groups it is in, and looks for "
    "RequireAuthorization or AllowAnonymous. Passes if the app sets a fallback policy.",
    fix="Set a fallback policy, so signing in is required unless an endpoint says otherwise. "
    "Then mark the public ones with AllowAnonymous.",
    references=(asvs("8.2.1"), top10("A01"), wstg("ATHZ-02"), cwe(306)),
    examples={
        "ASP.NET Core": "builder.Services.AddAuthorizationBuilder()\n"
        "    .SetFallbackPolicy(new AuthorizationPolicyBuilder()\n"
        "        .RequireAuthenticatedUser().Build());"
    },
)
def undecided(project):
    found, nothing = _signed_in(project)
    if nothing:
        return nothing
    if _has_fallback(project):
        return passed("A fallback policy covers every endpoint.")
    bad = [str(e) for e in found if not e.is_anonymous and not e.needs_sign_in]
    if bad:
        return failed(f"{len(bad)} of {len(found)} endpoints do not say who may use them.", bad)
    return passed(f"All {len(found)} endpoints say who may use them.")


@check(
    id="PF-CODE-011",
    title="Only intended endpoints are open to everyone",
    area="code",
    severity=Severity.INFO,
    why="Anyone on the internet can call these. Each one needs its own protection, such as "
    "a signature, a secret link or a limit on attempts.",
    how="Lists every endpoint marked AllowAnonymous, on itself or on its group. Whether that "
    "is right is for you to decide.",
    fix="Go through the list. Remove AllowAnonymous where it is not needed. For the rest, "
    "write down what protects it.",
    references=(asvs("8.2.1"), top10("A01"), wstg("ATHZ-02"), cwe(306)),
)
def open_to_everyone(project):
    found, nothing = _signed_in(project)
    if nothing:
        return nothing
    public = [str(e) for e in found if e.is_anonymous]
    if public:
        return failed(f"{len(public)} endpoints are open to everyone. Check each one.", public)
    return passed("No endpoint is marked as open to everyone.")


@check(
    id="PF-CODE-012",
    title="Endpoints check what the user is allowed to do",
    area="code",
    severity=Severity.MEDIUM,
    why="Signing in proves who someone is, not what they may see. If only the sign-in is "
    "checked, the least trusted user can call it too, whatever the screens hide.",
    how="Takes each endpoint that needs a sign-in and searches its code, and the methods it "
    "calls in the same file, for a permission check. Name your own with --permission-check. "
    "Addresses with /me are skipped, because they are about the user's own records.",
    fix="Check a permission in the endpoint itself or with a policy. If any signed-in user "
    "really may use it, note that in the code.",
    references=(asvs("8.2.1"), top10("A01"), wstg("ATHZ-02"), cwe(862), guide("authorization")),
)
def no_permission(project):
    found, nothing = _signed_in(project)
    if nothing:
        return nothing
    own = "".join(rf"|\b{re.escape(name)}\b" for name in project.permission_checks)
    permission = re.compile(_PERMISSION + own)
    bad, unread, looked = [], [], 0
    fallback = _has_fallback(project)
    for endpoint in found:
        if not (endpoint.needs_sign_in or fallback):
            continue  # PF-CODE-010 reports these.
        if endpoint.is_anonymous or _OWN_RECORDS.search(endpoint.route):
            continue
        if _POLICY.search(endpoint.access):
            looked += 1
        elif endpoint.handler is None:
            unread.append(str(endpoint))
        else:
            looked += 1
            if not permission.search(_all_code(endpoint)):
                bad.append(str(endpoint))
    if bad:
        return failed(f"{len(bad)} endpoints only check that someone is signed in.", bad)
    if unread:
        return not_tested(f"The code of {len(unread)} endpoints was not found.", unread)
    if not looked:
        return not_applicable("No endpoint needs a sign-in.")
    return passed(f"All {looked} endpoints that need a sign-in check a permission.")


@check(
    id="PF-CODE-013",
    title="A record found by its id is checked for who owns it",
    area="code",
    severity=Severity.MEDIUM,
    why="If the id from the address is enough to get a record, a user can put in someone "
    "else's id. This is the most common way one user sees another's data.",
    how="Looks in endpoints for a record that is found by an id from the request and nothing "
    "else. Then it looks whether the code uses another id of that record, such as OwnerId. "
    "It does not judge whether that comparison is right. It skips lookups in a list that "
    "the code made earlier, because the owner is usually checked there.",
    fix="Put the owner in the same query: x.Id == id && x.OwnerId == userId. Answer 404 for "
    "someone else's record, so its existence is not given away.",
    references=(asvs("8.2.2"), top10("A01"), wstg("ATHZ-04"), cwe(639), guide("idor")),
)
def found_by_id(project):
    found, nothing = _signed_in(project)
    if nothing:
        return nothing
    bad = []
    for endpoint in found:
        if endpoint.is_anonymous or endpoint.handler is None:
            continue
        handler = endpoint.handler
        for lookup in _BY_ID.finditer(handler.body):
            if not re.search(rf"\b{lookup['id']}\s*(,|$)", handler.parameters):
                continue
            name = _name_of(handler.body, lookup)
            if name and re.search(rf"\b{name}[?!]?\.\w+Id\b", handler.body):
                continue
            bad.append(f"{endpoint}: {lookup['source']} found by {lookup['id']} only")
    if bad:
        return failed("Records are found by id with no owner in sight.", dict.fromkeys(bad))
    return passed("No record found by its id alone was seen in an endpoint.")


def _name_of(body: str, lookup) -> str | None:
    """The variable the record ends up in: `var a = ...` or `... is { } a`."""
    after = re.match(r"[^;{}]*?\)\s*is\s+(?:not\s+)?\{\s*\}\s+(\w+)", body[lookup.end() - 1 :])
    return after[1] if after else lookup["result"]
