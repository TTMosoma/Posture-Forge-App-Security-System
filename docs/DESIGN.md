# How PostureForge is built

## One scan, step by step

1. `cli.py` reads the command.
2. `scope.py` decides whether the target may be tested.
3. `web/context.py` loads the pages once, so all checks share them.
4. `engine.py` runs every check in the area. A check that crashes becomes "not tested".
5. `report/` writes the results to the screen, HTML and JSON.

## Decisions

- **Python with no dependencies.** Every line that runs can be read in this repository,
  and there is no third-party package to be attacked.
- **Permission is enforced in one place.** The HTTP client asks `Scope` before every
  request, also after a redirect. There is no flag to skip it.
- **Every check cites a standard.** Checks can only cite entries in `standards.py`. The
  registry refuses a check without one.
- **No answer is not a pass.** Each result is fail, pass, not applicable or not tested.
- **Status 200 proves nothing.** Many sites answer every address, so exposure checks look
  for text that only the real file contains.
- **Secrets stay out of reports.** Evidence names the file or cookie, never its contents.
- **No overall score.** A single number hides what matters. Findings are sorted by severity.

## Standards

| Standard | Used for |
|---|---|
| OWASP ASVS 5.0 | The requirement a check tests. Level 1 is the baseline, 3 the strictest |
| OWASP Top 10:2025 | The risk category |
| OWASP WSTG | How testers check for it by hand |
| CWE | The type of weakness |

Severities are PostureForge's own judgement, not part of these standards.

## Add a check

Write a function in `web/checks/` that takes the context and returns `passed`, `failed`,
`not_applicable` or `not_tested`:

```python
@check(
    id="PF-WEB-099",
    title="What should be true",
    area="web",
    severity=Severity.LOW,
    why="...", how="...", fix="...",
    references=(asvs("3.4.4"),),
)
def my_check(ctx):
    ...
```

Then add a weakness for it to the demo site in `web/demo.py`. The tests fail until the
weak site triggers the check and the hardened one passes it.

Last, describe it in [docs/learn/](learn/README.md), so that it can be understood and rebuilt in
.NET. The tests fail until the entry is there.

## Add an area

Source code is `area="code"`, in `code/`. Its context is a `Project` with the files, and its
practice app is `examples/bookshop/`: `weak` must fail every check and `hardened` must pass.
It matches patterns instead of using a parser, because Python has none for C# built in. The
cost is that a finding is a place to look, so every text about it says so.

Cloud and network checks use `area="cloud"` or `area="network"` with their own context
object in place of `WebContext`. The engine and reports work as they are.
`registry.all_checks` needs to import the new package, and the command line needs a way
to choose the area.
