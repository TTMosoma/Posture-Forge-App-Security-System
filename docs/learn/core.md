# Core

The parts that every check uses. A scan runs through them in this order:

```
command line -> scope guard -> load pages -> engine runs checks -> reports
                     ^              |               |
                     +--- HTTP client asks before every request
```

### Scope guard

Code: `postureforge/scope.py`

**Concept.** Scanning a system without permission is a crime in many countries. A tool should
make the mistake hard. This is also a normal security pattern: an allowlist, enforced in one
place that nothing can go around. The hard case is a redirect, where a site you may test sends
you to one you may not.

**How it works**

1. Targets come from `postureforge.toml`. Each needs a `name`, a `url` and an `authorised_by`
   that is not blank. `paths` is optional, and each must start with exactly one `/`. A path
   starting with `//` would lead to another host.
2. An address is split into scheme, host and port. It is refused if the scheme is not http or
   https, the host is missing, the port is invalid or it contains a user name.
3. The host is allowed if it is this computer: exactly `localhost`, or a loopback IP address.
4. Otherwise host and port must equal those of a listed target. The host must match in full, so
   `example.com` does not allow `www.example.com`. If the listed port is 80 or 443, both are
   allowed, because one check tests the redirect from 80 to 443.
5. Anything else raises `ScopeError`. The message shows the text to add to the file. There is no
   flag to skip this.

**In .NET.** `Uri` does the splitting, with traps:

- Do not use `Uri.IsLoopback`. .NET turns the host name `loopback` into `localhost`, so it says
  yes to a name that Python refuses. Compare with `localhost` yourself, on the original text, and
  use `IPAddress.TryParse` with `IPAddress.IsLoopback` for the rest.
- `Uri.Host` keeps the brackets on IPv6 (`[::1]`). `DnsSafeHost` drops them.
- On Linux and macOS, `Uri.TryCreate("/login", UriKind.Absolute, ...)` succeeds, as a `file:`
  address. Always check the scheme.
- .NET has no built-in TOML reader. JSON with `System.Text.Json` is enough.

**Test your port.** With `https://www.example.com` listed:

- Allowed: `http://www.example.com`, `https://WWW.EXAMPLE.COM`, `http://127.0.0.1`, `http://[::1]:8080/`
- Refused: `https://example.com`, `https://other.www.example.com`, `https://www.example.com:8443`,
  `https://www.example.com.evil.test`, `http://localhost.evil.test`, `http://192.168.0.1`
- Invalid: `ftp://localhost`, `http://u:p@localhost`, `http://h:x`

**Read up.** [OWASP SSRF Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)
deals with the same problem from the other side: code that must not be led to the wrong host.

### HTTP client

Code: `postureforge/web/client.py`

**Concept.** A browser is helpful: it follows redirects, stores cookies and hides broken
details. A scanner needs the opposite, because those details are the evidence.

**How it works**

1. Ask the scope guard. This comes first in every request, so no check can forget it.
2. Percent-encode characters in the path that are not plain ASCII.
3. Wait 0.1 seconds, then send the request with a time limit of 10 seconds.
4. Return status, all headers and at most 1,000,000 bytes of body. A redirect is returned, not
   followed. Headers stay a list of pairs, because `Set-Cookie` can appear several times.
5. Certificate errors are ignored here. A separate check (`PF-WEB-003`) reports them, and the
   other checks should still work on such a site. This is only acceptable because the client
   never sends anything secret.
6. No usable answer raises `FetchError`. That is different from an error status such as 404,
   which is an answer.

**In .NET.** `HttpClient` on a `SocketsHttpHandler`. Its defaults are those of a browser, so
switch them off:

- Set `AllowAutoRedirect` and `UseCookies` to false. If redirects stay on, .NET follows them
  without asking your scope guard.
- `UseProxy` is on by default. Python's client ignores proxies, so set it to false to match.
- A handler can wrap another one. A `DelegatingHandler` that calls the scope guard gives you
  the "one place" rule.
- Headers are split in two: `Content-Type` is in `response.Content.Headers`, most others in
  `response.Headers`. Read both through `NonValidated` to get them as they were sent.
- `MaxResponseContentBufferSize` throws when the body is too large. To cut it off as Python
  does, use `HttpCompletionOption.ResponseHeadersRead` and read the stream up to the limit.
- `ReadAsStringAsync` throws if the site names a character set that does not exist. Read the
  bytes and use `Encoding.UTF8.GetString`, which replaces what it cannot read.
- `SslOptions.RemoteCertificateValidationCallback` returning true ignores certificate errors. Keep it to
  this one client, and never copy it into an app that handles real data.

**Test your port.** A server that sends two `Set-Cookie` headers -> you see two. A server that
redirects to an unlisted host -> you get the 302 and no request goes to that host. A closed port
-> `FetchError`.

**Read up.** [HttpHeaders.NonValidated](https://learn.microsoft.com/en-us/dotnet/api/system.net.http.headers.httpheaders.nonvalidated),
[SocketsHttpHandler](https://learn.microsoft.com/en-us/dotnet/api/system.net.http.socketshttphandler).

### Shared page loading

Code: `postureforge/web/context.py`

**Concept.** Twenty-five checks that each load the page would hit the server 25 times, and could
each see something different. Load once and share.

**How it works**

1. Request the target and follow up to 5 redirects by hand, asking the scope guard about each.
   Keep every response, because redirects can set cookies and reveal versions too.
2. If the first address ends in a redirect to an unlisted site, stop the scan with a message.
3. Load each extra path the same way. If one fails or leads to another site, add a note to the
   report and go on. Leave out a page that was already loaded.
4. Add a note for each page with status 400 or higher, because the results may describe a
   firewall or an error page.
5. `probe(path)` requests a path once and remembers the answer, or remembers that none came.
6. `app_roots` is `/` plus the folder of the start page. An app at `/blog/` is then checked in
   both places.

**In .NET.** A class with the loaded pages and a `Dictionary<string, Response?>` as the cache.
`new Uri(baseUri, "path")` does what Python's `urljoin` does.

**Test your port.** Probe the same path twice -> one request. Start at `/blog/index.php` ->
roots are `/` and `/blog/`. Six redirects in a row -> error.

**Read up.** [Redirections in HTTP](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Redirections).

### Check model and outcomes

Code: `postureforge/models.py`

**Concept.** The most dangerous result from a security tool is a false "all fine". So "we do not
know" needs its own value and must never look like a pass.

**How it works**

1. An outcome has one of four statuses: fail, pass, not applicable (the question makes no sense
   here) or not tested (no answer). It also has a one-line summary and a list of evidence.
2. A check holds its id, title, area, usual severity, why, how, fix, examples, references and the
   function that runs it.
3. Severity goes from info (0) to critical (4). An outcome can override the usual severity when
   this case is milder or worse.
4. A report sorts by severity, worst first, then by id.

**In .NET.** Records and enums. A `Severity?` on the outcome, with
`outcome.Severity ?? check.Severity`. Sort with `OrderByDescending(...).ThenBy(...)`. Use
`StringComparer.Ordinal` for the ids, because the default order depends on the language of the
computer.

**Test your port.** A check of severity high whose outcome says low -> the result is low.

**Read up.** [OWASP Risk Rating Methodology](https://owasp.org/www-community/OWASP_Risk_Rating_Methodology).
PostureForge's severities are its own judgement, so this shows how others decide.

### Check registry

Code: `postureforge/registry.py`

**Concept.** Adding a check should not mean editing a central list that someone can forget.

**How it works**

1. `@check(...)` above a function stores it in a dictionary when the file loads.
2. It refuses a second check with the same id, and a check that cites no standard. Both fail at
   start-up and not halfway through a scan.
3. `all_checks(area)` loads the package with the checks, then returns them sorted by id.

`postureforge/web/checks/__init__.py` imports each file with checks. That import is what
registers them.

**In .NET.** Choose one:

- An `ICheck` interface, one class for each check, and a list you fill by hand. Easiest to follow.
- The same interface, found by reflection: `Assembly.GetTypes()` and `Activator.CreateInstance`.
  Closest to Python. Trimming and native AOT can remove classes that only reflection uses.
- Dependency injection, with every check registered as `ICheck` and an `IEnumerable<ICheck>` in
  the engine. This is what you would do in an ASP.NET Core app.

**Test your port.** Two checks with one id -> error at start-up. No references -> error.

**Read up.** [Dependency injection in .NET](https://learn.microsoft.com/en-us/dotnet/core/extensions/dependency-injection/usage).

### Engine

Code: `postureforge/engine.py`

**Concept.** One broken check must not hide the results of the others, or pass in silence.

**How it works**

1. Note the start time in UTC.
2. Run each check of the area, one after another.
3. If a check throws, its outcome becomes "not tested", with the error as the summary.
4. Return a report with every result.

**In .NET.** A loop with `catch (Exception)`. That is normally bad style, and right here because
the error is reported. Let `OperationCanceledException` from Ctrl+C through.

**Test your port.** A check that always throws -> "not tested", and the next check still runs.

**Read up.** [OWASP Top 10:2025](https://owasp.org/Top10/2025/), A10, Mishandling of Exceptional
Conditions.

### Standards catalogue

Code: `postureforge/standards.py`

**Concept.** "Best practice" is an opinion until you can point to where it comes from. A check
cites an entry in one or more of these:

- **OWASP ASVS 5.0**: requirements an app should meet. Level 1 is the baseline, 3 the strictest.
- **OWASP Top 10:2025**: the broad categories of risk.
- **OWASP WSTG**: how a tester checks for something by hand.
- **CWE**: a numbered list of types of weakness.

**How it works**

1. One dictionary for each standard, from id to a short title in our own words.
2. Functions such as `asvs("3.4.4")` look up the id and build a reference with a link.
3. An unknown id fails when the program starts, so a typo cannot reach a report.

**In .NET.** Static dictionaries and methods are the direct translation. If you use a constant or
enum member for each entry, the compiler finds the typo even earlier.

**Test your port.** Cite an id that is not in the list -> error at start-up.

**Read up.** [ASVS](https://owasp.org/www-project-asvs/), [WSTG](https://wstg.owasp.org/latest/),
[CWE](https://cwe.mitre.org/).

### HTML reader

Code: `postureforge/web/html.py`

**Concept.** Some protections and mistakes are in the page itself. Searching HTML with a regular
expression goes wrong on comments, quotes and capitals. Use a real parser.

**How it works**

1. Go through the page and collect each opening tag with its attributes, in lower case.
2. `tags(page, "script", "link")` returns the tags with those names.
3. `meta(page, "name", "generator")` returns the `content` of the matching meta tags.

**In .NET.** There is no HTML parser built in. [AngleSharp](https://www.nuget.org/packages/AngleSharp)
is a common choice: `QuerySelectorAll("script, link")`. Do not let it load scripts or other files,
because those requests would go around your scope guard. Its default configuration does not. It
builds the page as a browser would, so on broken HTML it can see tags differently from Python.

**Test your port.** `<META NAME="Generator" content="X 1">` -> `X 1`. A tag inside `<!-- -->` -> not
found.

**Read up.** [How browsers work](https://developer.mozilla.org/en-US/docs/Web/Performance/Guides/How_browsers_work).

### Reports

Code: `postureforge/report/console.py`, `postureforge/report/html_report.py`, `postureforge/report/json_report.py`

**Concept.** A report contains text from the scanned site, and that site may be hostile. If a
header value holds `<script>`, a careless report runs it on your computer. This is cross-site
scripting (XSS) with your own tool as the victim. Terminals have the same problem, with control
codes. Reports also list real weaknesses, so they are secrets themselves.

**How it works**

1. **HTML**: one file with no scripts. Every value goes through `escape()`. The file also carries
   a policy that blocks scripts and outside files, in case one value is ever missed.
2. **Console**: control characters are removed before printing. It shows at most 3 pieces of
   evidence for each finding, and says how many more there are.
3. **JSON**: every result, for other programs.
4. "Not tested" has its own heading and is described as not a pass. There is no overall score.
5. Checks name a file or cookie and never include its contents.

**In .NET.** `WebUtility.HtmlEncode` or a Razor template, which encodes by default. `Html.Raw`
turns that off, so avoid it. `char.IsControl` finds control characters. Python also drops other
characters that cannot be printed, such as those that reverse the direction of text. In .NET
those are in `UnicodeCategory.Format`.

**Test your port.** Summary, evidence and target all set to `<script>alert(1)</script>` plus an escape
character (`\x1b`) -> no `<script` in the HTML, no escape character in the console.

**Read up.** [XSS Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html),
[XSS labs](https://portswigger.net/web-security/cross-site-scripting).

### Demo site

Code: `postureforge/web/demo.py`

**Concept.** You need a safe place to practise, and proof that each check can both fail and pass.
A check that never fails looks the same as a secure site.

**How it works**

1. A small web server with two versions. The weak one has every mistake that can be shown without
   HTTPS, and the hardened one has them fixed.
2. It listens on `127.0.0.1` only, so nobody else on the network can reach it. Its secrets are fake.
3. The tests scan both. Every check that applies must fail on the weak one and pass on the
   hardened one.

**In .NET.** An ASP.NET Core minimal API. Call `app.Urls.Add("http://127.0.0.1:8099")` and never use
`0.0.0.0` or `*`. Your port can scan the Python demo site first, so this can wait.

**Test your port.** Scan the weak site -> all fail except 001, 002, 003, 010, 020 and 040, which need
HTTPS. Scan the hardened site -> the same 19 checks pass.

**Read up.** [Minimal APIs](https://learn.microsoft.com/en-us/aspnet/core/fundamentals/minimal-apis).
For a larger practice app, see [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/).

### Command line

Code: `postureforge/cli.py`

**Concept.** A check in a build pipeline works through its exit code. "The scan could not run" must
not look like "nothing was found".

**How it works**

1. `scan` runs a scan and saves both reports, `checks` lists the checks, `explain` shows one in
   full, and `demo` runs the practice site.
2. Exit code 0 means the scan ran. 1 means a finding is at least as severe as `--fail-on`. 2 means
   an error, such as a target that is not allowed.
3. The report's file name comes from the target, with everything except letters and digits replaced,
   so a target cannot choose a path on your disk.

**In .NET.** Return an `int` from `Main`. The `System.CommandLine` package reads the arguments.

**Test your port.** Scan the weak demo with `--fail-on high` -> 1. Scan an unlisted site -> 2.

**Read up.** [System.CommandLine](https://learn.microsoft.com/en-us/dotnet/standard/commandline/).
