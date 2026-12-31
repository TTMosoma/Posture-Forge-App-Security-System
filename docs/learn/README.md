# Learn PostureForge, and rebuild it in .NET

This is a living document. It describes every feature PostureForge has: the security idea
behind it, how the Python code does it, and what to know when you write it in .NET.
It gives you the logic and the traps, not a finished port. Writing that is the exercise.

## Chapters

Read them in this order. Each feature only needs the ones before it.

| Chapter | What is in it |
|---|---|
| [Python for a C# reader](python-for-dotnet.md) | The Python you will meet in this code |
| [Core](core.md) | Permission to scan, HTTP, running checks, reports, the demo site |
| [Headers](web-headers.md) | Protections the browser switches on when asked |
| [Cookies, CORS and page content](web-browser.md) | Sessions, other sites, and what a page loads |
| [Exposed files and pages](web-exposure.md) | Things that should not be reachable |
| [Encryption](web-transport.md) | HTTPS, TLS versions, certificates |
| [Reading source code](code-reading.md) | Injection, missing access checks and secrets in the code |
| [Pen testing](pen-testing.md) | Signing in and probing a test copy: injection, access control |

## A good order to build in

1. The scope guard, then the HTTP client. Everything else depends on these two.
2. The check model, the registry and the engine.
3. One easy check, `PF-WEB-012`, with a console report. You now have a working tool.
4. The demo site, so you have something safe to scan.
5. The other checks, one chapter at a time.
6. The HTML and JSON reports. Do the TLS check last: .NET makes it the hardest one.

To compare your port with the original, scan the same demo site with both. The JSON reports
should agree on the status of every check.

## Each entry has the same parts

- **Concept**: the weakness and how someone would use it.
- **How it works**: what the code does, step by step, without needing Python.
- **In .NET**: the types to look up, and where .NET behaves differently.
- **Test your port**: inputs and the result you should get.
- **Read up**: where to learn more, with free practice labs when there is a good one.

The .NET notes were tried on .NET 10 on Linux. Notes about Windows come from Microsoft's
documentation.

## Keep it alive

Change the code and the entry in the same pull request. `tests/test_learn_docs.py` fails when:

- a registered check has no entry, or its title here differs from the code
- an entry describes a check that no longer exists
- an entry is missing one of the five parts
- a file in `postureforge/` is not named in any chapter
- a chapter is not in the table above

It cannot tell when the logic of a check changed but its entry did not, so look for that in
review. This repository is public: never put scan results or real site names in here.

### Template

Copy this into the chapter that fits, or start a new chapter and add it to the table. Use the
exact id and title from the code. For a feature that is not a check, use a plain name.

```markdown
### PF-WEB-099: Title of the check

Code: `postureforge/web/checks/example.py`

**Concept.** What is weak, and what an attacker does with it.

**How it works**

1. What it requests or reads.
2. What it compares, including the exact values.
3. When the result is fail, pass, not applicable or not tested.

**In .NET.** Types to look up, and what behaves differently.

**Test your port.** Input -> expected result.

**Read up.** Links.
```

## What changed

| Date | Change |
|---|---|
| 2026-12-30 | Reading source code: 9 checks, `postureforge code` |
| 2026-12-30 | First version: the core and the 25 web checks of v0.1 |
| 2026-12-31 | Pen testing: active checks that sign in and probe a test copy (PF-PEN-001, PF-PEN-010, PF-PEN-011) |
