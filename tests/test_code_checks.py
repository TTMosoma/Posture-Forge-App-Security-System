"""The practice bookshop from end to end, then the edge cases of each check."""

import json
from pathlib import Path

import pytest

from postureforge.cli import main
from postureforge.code.csharp import endpoints
from postureforge.code.source import SourceError, load
from postureforge.engine import run_checks
from postureforge.models import Status
from postureforge.registry import all_checks, get_check

BOOKSHOP = Path(__file__).parent.parent / "examples" / "bookshop"


def statuses(folder):
    report = run_checks("code", "x", load(folder))
    return {r.check.id: r.outcome.status for r in report.results}


def test_weak_bookshop_fails_every_check():
    assert set(statuses(BOOKSHOP / "weak").values()) == {Status.FAIL}


def test_hardened_bookshop_passes_every_check():
    found = statuses(BOOKSHOP / "hardened")
    assert found == {c.id: Status.PASS for c in all_checks("code")}


def test_code_command_writes_reports_without_secrets(tmp_path, capsys):
    args = ["code", str(BOOKSHOP / "weak"), "--output", str(tmp_path)]
    assert main(args) == 0
    assert main([*args, "--fail-on", "high"]) == 1
    page = next(tmp_path.glob("*.html")).read_text()
    data = json.loads(next(tmp_path.glob("*.json")).read_text())
    everything = page + json.dumps(data) + capsys.readouterr().out
    assert "appsettings.json:2" in everything
    assert "not-a-real-secret" not in everything
    assert "do not run it" in page


def test_a_folder_without_code_is_an_error(tmp_path, capsys):
    with pytest.raises(SourceError):
        load(tmp_path)
    assert main(["code", str(tmp_path / "missing")]) == 2


@pytest.fixture
def run(tmp_path):
    """Run one check on one file, and give back its status and evidence."""

    def start(id, text, name="a.cs", permission_checks=()):
        (tmp_path / name).write_text(text)
        if not name.endswith((".cs", ".ts")):
            (tmp_path / "other.cs").write_text("class Other;")
        outcome = get_check(id).run(load(tmp_path, permission_checks))
        return outcome.status.value, outcome.evidence

    return start


@pytest.mark.parametrize(
    "line, status",
    [
        ('db.Query("SELECT * FROM t WHERE a = \'" + name + "\'");', "fail"),
        ('var q = $"DELETE FROM t WHERE a = {name}";', "fail"),
        ('var q = "SELECT a " + "FROM t ORDER BY " + "x" ;', "pass"),
        ('var q = "SELECT a FROM t " + "ORDER BY " + column;', "fail"),
        ('var q = $"""UPDATE t SET a = {name}""";', "fail"),
        ('db.Database.ExecuteSqlAsync($"UPDATE t SET a = {name}");', "pass"),
        ('db.Database.SqlQuery<int>($"SELECT a FROM t WHERE b = {name}");', "pass"),
        ('db.Database.ExecuteSqlRawAsync($"UPDATE t SET a = {name}");', "fail"),
        ('db.Query("SELECT * FROM t WHERE a = @name", new { name });', "pass"),
        ('var text = $"Select a colour, {name}";', "pass"),
        ('// $"DELETE FROM t WHERE a = {name}"', "pass"),
    ],
)
def test_sql(run, line, status):
    assert run("PF-CODE-001", line)[0] == status


def test_sql_in_javascript(run):
    assert run("PF-CODE-001", "db.query(`SELECT * FROM t WHERE a = ${name}`);", "a.ts")[0] == "fail"
    assert run("PF-CODE-001", "db.query(`SELECT * FROM t`);", "a.ts")[0] == "pass"


@pytest.mark.parametrize(
    "line, status",
    [
        ('new ProcessStartInfo("git", "log " + branch);', "fail"),
        ('start.Arguments = $"log {branch}";', "fail"),
        ('Process.Start("git", "log");', "pass"),
    ],
)
def test_commands(run, line, status):
    assert run("PF-CODE-002", line)[0] == status


@pytest.mark.parametrize(
    "line, status",
    [
        ("box.innerHTML = text;", "fail"),
        ("box.innerHTML = '';", "pass"),
        ("if (box.innerHTML == text) {}", "pass"),
        ("box.textContent = text;", "pass"),
    ],
)
def test_raw_html(run, line, status):
    assert run("PF-CODE-003", line, "a.ts")[0] == status


APP = """
static class Api {
    public static void Map(WebApplication app) {
        %s
    }
    private static IResult Open(Guid id, Db db) { return Helper(id, db); }
    private static IResult Helper(Guid id, Db db) { %s }
}
"""


def test_an_endpoint_takes_access_and_route_from_its_groups(tmp_path):
    (tmp_path / "a.cs").write_text(
        APP % ('var a = app.MapGroup("/a").RequireAuthorization(); var b = a.MapGroup("/b"); b.MapGet("/c", Open);'
               'app.MapGroup("/d").MapPost("/e", (Guid id) => Results.Ok()).AllowAnonymous();', "return null;")
    )  # fmt: skip
    first, second = endpoints(load(tmp_path))
    assert (first.route, first.needs_sign_in, first.handler.name) == ("/a/b/c", True, "Open")
    assert (second.route, second.is_anonymous, second.handler.name) == ("/d/e", True, "(inline)")


def test_undecided_endpoint_is_covered_by_a_fallback_policy(run):
    app = APP % ('app.MapGet("/x", Open);', "return null;")
    assert run("PF-CODE-010", app)[0] == "fail"
    assert run("PF-CODE-010", app + "// FallbackPolicy")[0] == "fail"
    assert run("PF-CODE-010", app + "class S { void F() { o.FallbackPolicy = p; } }")[0] == "pass"


def test_permission_is_also_looked_for_in_called_methods(run):
    route = 'app.MapGet("/x/{id}", Open).RequireAuthorization();'
    assert run("PF-CODE-012", APP % (route, "return null;"))[0] == "fail"
    assert run("PF-CODE-012", APP % (route, 'if (user.Can("X")) return null;'))[0] == "pass"
    assert run("PF-CODE-012", APP % (route, "/* user.Can( */ return null;"))[0] == "fail"
    guarded = APP % (route, "Guard.Check(user);")
    assert run("PF-CODE-012", guarded)[0] == "fail"
    assert run("PF-CODE-012", guarded, permission_checks=["Guard.Check"])[0] == "pass"


def test_permission_check_says_when_it_could_not_read_the_code(run):
    app = APP % ('app.MapGet("/x", Elsewhere.Run).RequireAuthorization();', "return null;")
    assert run("PF-CODE-012", app)[0] == "not_tested"


def test_own_records_need_no_permission(run):
    app = APP % ('app.MapGet("/me/x", Open).RequireAuthorization();', "return null;")
    assert run("PF-CODE-012", app)[0] == "not_applicable"


@pytest.mark.parametrize(
    "body, status",
    [
        ("var a = db.Orders.First(x => x.Id == id); return Ok(a);", "fail"),
        ("var a = await db.Orders.FindAsync(id); return Ok(a);", "fail"),
        ("var a = db.Orders.First(x => x.Id == id && x.OwnerId == me); return Ok(a);", "pass"),
        ("var a = db.Orders.First(x => x.Id == id); if (a.OwnerId != me) return null;", "pass"),
        ("if (db.Orders.First(x => x.Id == id) is not { } a || a.OwnerId != me) return null;", "pass"),
        ("var a = db.Orders.First(x => x.Id == newest); return Ok(a);", "pass"),
        ("var a = mine.First(x => x.Id == id); return Ok(a);", "pass"),
    ],
)
def test_found_by_id(run, body, status):
    app = """static class Api {
        static void Map(WebApplication app) { app.MapGet("/x/{id}", Open).RequireAuthorization(); }
        static IResult Open(Guid id, Db db) { %s } }"""
    assert run("PF-CODE-013", app % body)[0] == status


def test_controllers_are_not_called_safe(run):
    app = "[ApiController] public class A { [HttpGet] public int B() => 1; }"
    for id in ("PF-CODE-010", "PF-CODE-011", "PF-CODE-012", "PF-CODE-013"):
        assert run(id, app)[0] == "not_tested"


@pytest.mark.parametrize(
    "text, status",
    [
        ('{ "ApiKey": "q8Zt1mNw55Lk" }', "fail"),
        ('{ "ApiKey": "your-key-here" }', "pass"),
        ('{ "Password": "" }', "pass"),
        ('{ "Db": "Host=x;Password=${DB_PASSWORD}" }', "pass"),
        ('{ "PasswordHint": "ask the office" }', "pass"),
    ],
)
def test_secrets(run, text, status):
    result, evidence = run("PF-CODE-020", text, "a.json")
    assert result == status
    assert "q8Zt" not in str(evidence)


def test_tests_and_installed_packages_are_not_read(tmp_path):
    for place in ("a.cs", "node_modules/b.ts", "tests/c.cs", "OrderTests.cs", "d.spec.ts"):
        (tmp_path / place).parent.mkdir(exist_ok=True)
        (tmp_path / place).write_text("x")
    assert [f.path for f in load(tmp_path).files] == ["a.cs"]
