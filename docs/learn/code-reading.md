# Reading source code

The web checks look at a site from the outside. These read the app's code instead, so they can
see a mistake that no page shows. Run them with `postureforge code <folder>`.

They find places to look, not proof. A tool can see that an endpoint has no permission check. It
cannot know whether your rules need one there. So read every finding, and do not take "passed" to
mean "safe". The live tests are the other half: they show what really happens.

`examples/bookshop/` has the same small app twice, once with every mistake and once fixed.

## The parts

```
folder -> read the files -> find endpoints and methods -> checks -> reports
          source.py         csharp.py                    checks/
```

### Reading the files

Code: `postureforge/code/source.py`

**Concept.** The word `password` in a comment is not a password, and a `{` inside a text is not
the start of a block. Before you search code, you must know which parts are code.

**How it works**

1. Walk through the folder. Skip installed packages, build output, tests, migrations, and folders
   that start with a dot. Do not follow links, which could lead outside the folder.
2. Read files with a known ending, and every `.env` file. Skip files over 1 MB and add a note.
3. One regular expression recognises either a comment or a text. It goes from left to right, so
   the `//` in `"https://..."` is part of a text and never starts a comment.
4. Keep two copies of each file. `code` has its comments replaced by spaces. `bare` has its texts
   replaced too. Because every character becomes one space, a position in one copy is the same
   position in the others. That is how a finding knows its line number.
5. No C#, TypeScript or JavaScript at all -> error, so a typing mistake never looks like a pass.

Known limit: a text inside the `{ }` of another text, such as `$"{(a ? "x" : "y")}"`, is cut into
pieces. The brackets still match, because the pieces come in pairs.

**In .NET.** You have something better: Roslyn, the C# compiler as a library
(`Microsoft.CodeAnalysis.CSharp`). `CSharpSyntaxTree.ParseText` gives a tree in which comments,
texts and calls are already separate, and it handles the known limit. Write this part by hand
first if you want to learn how it works. You still need it for TypeScript. Traps:

- Python writes a named group as `(?P<x>...)` and .NET as `(?<x>...)`. The Python form throws.
  `(?P=x)`, "the same text again", becomes `\k<x>`.
- `re.VERBOSE` is `RegexOptions.IgnorePatternWhitespace`, and `re.DOTALL` is `Singleline`.
- `Directory.EnumerateFiles` with `SearchOption.AllDirectories` follows links. Pass
  `EnumerationOptions` with `RecurseSubdirectories` and skip `FileAttributes.ReparsePoint`.

**Test your port.** `var a = "http://x"; // b` -> `code` keeps the address and loses `b`.
`bare` has the same length as the original. A folder with only `readme.txt` -> error.

**Read up.** [Get started with syntax analysis](https://learn.microsoft.com/en-us/dotnet/csharp/roslyn-sdk/get-started/syntax-analysis)
in Roslyn.

### Finding endpoints and methods

Code: `postureforge/code/csharp.py`

**Concept.** An endpoint is a door into the app. Who may open it is often decided somewhere else:
on a group, or on the group around that group. To judge a door you need all those lines together.

**How it works**

1. `closing` counts brackets in `bare` from an opening one until the count is back to zero.
2. A method is a line with at least one word such as `private` or `static`, a name and a `(`,
   followed by a `{ }` body or by `=>`. Methods with the same name: only the first one counts.
3. A group is `var g = parent.MapGroup("/x")...;`. It adds its route and its calls, such as
   `RequireAuthorization`, to those of its parent.
4. An endpoint is `.MapGet(`, `.MapPost(` and so on. Its access is the text of its group, plus
   the calls in front of it, plus the calls after it.
5. The last argument is the code that runs: a lambda, or the name of a method in the same file.
6. `reachable` starts at that method and adds each method of the same file that it calls, until
   nothing new turns up.

Known limits: controllers are not read, and the checks then say "not tested". A group that is
passed to a method in another file loses its access, so `PF-CODE-010` may name endpoints that are
in fact covered.

**In .NET.** With Roslyn, look for `InvocationExpressionSyntax` whose name starts with `Map`. In
`a.MapGet(...).RequireAuthorization()` the outer call is `RequireAuthorization` and `MapGet` is
inside it, so walk up from `MapGet` to find what follows. By hand: `Regex.Match(text, start)`
searches from `start` onwards, while Python's `match` must fit exactly there. Begin the pattern
with `\G` for that.

**Test your port.** Group `/a` with `RequireAuthorization`, inside it a group `/b`, inside that
`MapGet("/c", Open)` -> route `/a/b/c`, needs a sign-in, runs `Open`.

**Read up.** [Route groups](https://learn.microsoft.com/en-us/aspnet/core/fundamentals/minimal-apis/route-handlers).

## Injection

Code: `postureforge/code/checks/injection.py`

Injection happens when a value is pasted into a language that something else will run: SQL, a
command line, or HTML. The cure is always the same. Send the command and the value separately.

### PF-CODE-001: Values are not pasted into SQL

**Concept.** In `"... WHERE title = '" + title + "'"`, the title `' OR '1'='1` closes the text and
adds a condition that is always true. The database cannot tell your SQL from the visitor's.

**How it works**

1. Take every text that reads as SQL: `select ... from`, `insert into`, `update ... set`,
   `delete from` or `exec`. Two words are needed, so "Select a colour" does not count.
2. Skip it when it goes straight into `FromSql`, `FromSqlInterpolated`, `ExecuteSql`,
   `ExecuteSqlInterpolated` or `SqlQuery`. Those turn each `{value}` into a parameter.
3. A value inside it, or added after it with `+` -> fail, high. Otherwise pass.
4. SQL that is put together over several statements is missed.

**In .NET.** This is a small case of what the built-in analyzer rule CA2100 does. The trap in
Entity Framework is that `FromSql($"...")` is safe and `FromSqlRaw($"...")` is not, with the same
text. The first receives a `FormattableString`, which still knows which parts were values. The
second receives a finished `string`.

**Test your port.** `$"DELETE FROM t WHERE a = {name}"` -> fail. The same inside
`ExecuteSqlAsync(...)` -> pass, inside `ExecuteSqlRawAsync(...)` -> fail. `@name` in the text -> pass.

**Read up.** [Lab: SQL injection in a WHERE clause](https://portswigger.net/web-security/sql-injection/lab-retrieve-hidden-data),
[SQL queries in EF Core](https://learn.microsoft.com/en-us/ef/core/querying/sql-queries).

### PF-CODE-002: Values are not pasted into operating system commands

**Concept.** A printer called `office -o raw` adds an option to the command. If a shell is
involved, `office; rm -rf /` adds a second command.

**How it works**

1. Find `Process.Start(`, `new ProcessStartInfo(`, `.Arguments =`, `execSync(` and
   `child_process.exec(`.
2. A text there with a value inside it or added to it -> fail, high. Otherwise pass.

**In .NET.** `ProcessStartInfo.ArgumentList` passes each argument on its own, so a space stays part
of the argument. An argument that starts with `-` can still be read as an option. Check it first.

**Test your port.** `start.Arguments = $"log {branch}"` -> fail. `Process.Start("git", "log")` -> pass.

**Read up.** [OS command injection](https://portswigger.net/web-security/os-command-injection).

### PF-CODE-003: Text is not put on the page as raw HTML

**Concept.** Cross-site scripting. A review that holds a script runs in the browser of everyone who
reads it, and can do whatever that reader may do. Angular and Razor prevent this by default, so
search for the places that switch the protection off.

**How it works**

1. Find `bypassSecurityTrust...(`, `innerHTML =`, `outerHTML =`, `insertAdjacentHTML(`,
   `document.write(`, `Html.Raw(` and `MarkupString`.
2. Skip setting it to an empty text, and comparing with `==`.
3. Anything left -> fail, medium, because the value may still be harmless. Otherwise pass.
4. Angular's `[innerHTML]="x"` is not reported, because Angular cleans the value.

**In .NET.** Razor encodes `@value`, and Blazor does too. `Html.Raw` and `MarkupString` do not.

**Test your port.** `box.innerHTML = text;` -> fail. `box.innerHTML = '';` -> pass.
`if (box.innerHTML == text)` -> pass.

**Read up.** [Angular: security](https://angular.dev/best-practices/security).

## Access

Code: `postureforge/code/checks/access.py`

Three questions, and an app needs an answer to each. Are you signed in? May someone like you do
this? Is this record yours? The first is easy to see in code, and the last is the hardest.

### PF-CODE-010: Every endpoint states who may use it

**Concept.** In ASP.NET Core, an endpoint that says nothing is open to everyone. Safe design is the
other way round: closed, unless a line says it is open.

**How it works**

1. No endpoints -> not applicable, or not tested if the app uses controllers.
2. `FallbackPolicy` is set somewhere -> pass.
3. An endpoint with neither `RequireAuthorization` nor `AllowAnonymous`, on itself or its groups
   -> fail, high. Otherwise pass.

**In .NET.** Do not mix up two settings. `DefaultPolicy` is what `RequireAuthorization()` means.
`FallbackPolicy` applies to endpoints that say nothing, and it is empty until you set it.

**Test your port.** `app.MapGet("/x", Open)` -> fail. With `.AllowAnonymous()` -> pass. The word
`FallbackPolicy` in a comment -> still fail.

**Read up.** [Require authenticated users](https://learn.microsoft.com/en-us/aspnet/core/security/authorization/secure-data).

### PF-CODE-011: Only intended endpoints are open to everyone

**Concept.** Sign-in pages, webhooks and public forms must be open. Each then needs something else:
a signature, a secret link, or a limit on attempts. This list is the outside wall of your app.

**How it works**

1. List every endpoint with `AllowAnonymous` on itself or its groups -> fail, info. The tool cannot
   tell right from wrong here, so it asks you to look.
2. None -> pass.

**In .NET.** `AllowAnonymous` wins over `RequireAuthorization`, whatever the order. Put on a group,
it opens everything in that group.

**Test your port.** Group with `RequireAuthorization`, one endpoint in it with `AllowAnonymous` ->
that endpoint is listed.

**Read up.** [Simple authorization](https://learn.microsoft.com/en-us/aspnet/core/security/authorization/simple).

### PF-CODE-012: Endpoints check what the user is allowed to do

**Concept.** Screens hide the staff list from customers, but anyone can call the address behind it.
If the endpoint only asks "are you signed in?", the answer for a customer is yes.

**How it works**

1. Take each endpoint that needs a sign-in. Skip addresses with `/me`, which are about the
   user's own records.
2. A named policy, as in `RequireAuthorization("Staff")` -> fine.
3. Otherwise search the code that runs, and the methods of the same file it calls, for `.Can(`,
   `.IsInRole(`, `.HasPermission(`, `.HasClaim(` or `.AuthorizeAsync(`.
4. Most apps have their own way. Name it: `--permission-check MyGuard`.
5. Any without one -> fail, medium. Code that was not found -> not tested. Otherwise pass.

It only sees that a check is there, not that it is the right one. A check in another file is
missed, so some findings will be fine when you read them.

**In .NET.** A `HashSet<Method>` of visited methods keeps `reachable` from going round forever
when two methods call each other.

**Test your port.** `Open` calls `Helper`, and `Helper` has `user.Can("X")` -> pass. The same in a
comment -> fail.

**Read up.** [Lab: unprotected admin functionality](https://portswigger.net/web-security/access-control/lab-unprotected-admin-functionality).

### PF-CODE-013: A record found by its id is checked for who owns it

**Concept.** Order 17 is yours, so you try order 18. If the app only asks "does 18 exist?", you read
someone else's order. The name is IDOR. A random id makes guessing hard, but ids leak through
links, exports and other pages, so it is not a check.

**How it works**

1. In each endpoint, find `First`, `Single` or `Find` where the only condition is
   `x.Id == id`, and `id` is a parameter of the endpoint.
2. Skip a lookup in a plain variable, such as `mine.First(...)`. That is a list the code made
   earlier, and the owner is usually checked there.
3. Note the variable that holds the result. If the code uses another id of it, such as
   `order.OwnerId`, assume that is the owner check.
4. Any left -> fail, medium. Otherwise pass.

It does not judge the comparison. `order.OwnerId == order.OwnerId` would pass.

**In .NET.** Prefer the owner inside the query. EF Core can also add it to every query with a
global query filter (`HasQueryFilter`), but `IgnoreQueryFilters` switches that off.

**Test your port.** `First(x => x.Id == id)` -> fail. With `&& x.OwnerId == me` -> pass. Followed by
`if (a.OwnerId != me)` -> pass.

**Read up.** [Lab: insecure direct object references](https://portswigger.net/web-security/access-control/lab-insecure-direct-object-references).

## Secrets and hashes

Code: `postureforge/code/checks/secrets.py`

### PF-CODE-020: No passwords or keys in the code

**Concept.** Code is copied to every laptop and build server, and git remembers each version. A
secret in it cannot be taken back, only replaced.

**How it works**

1. Look for keys with a known shape: private keys, and those of AWS, GitHub, Stripe, Slack and
   Google.
2. Look for a name that ends in `password`, `secret`, `apiKey` or similar and is given a text of
   8 or more characters. Also for `Password=` in a connection string.
3. Skip values that look like an example, or that contain `<`, `{`, `$` or `%`, because those are
   filled in later.
4. Any left -> fail, high, with the place and the name but never the value. Otherwise pass.

A password for a database on your own computer is reported too. That one can stay, if it is used
nowhere else.

**In .NET.** Use `dotnet user-secrets` while you develop. It keeps values outside the project
folder, but not encrypted. On a server, an environment variable `Db__Password` fills `Db:Password`.

**Test your port.** `"ApiKey": "q8Zt1mNw55Lk"` -> fail, and the report does not contain `q8Zt`.
`"ApiKey": "your-key-here"` -> pass. `Password=${DB_PASSWORD}` -> pass.

**Read up.** [Safe storage of app secrets](https://learn.microsoft.com/en-us/aspnet/core/security/app-secrets).

### PF-CODE-021: No broken hash functions

**Concept.** A hash should be a fingerprint that nobody can copy. For MD5 and SHA-1, people can make
two files with the same one. For passwords they have a second problem: they are fast, so billions
of guesses per second are possible.

**How it works**

1. Find calls to `MD5` and `SHA1` in C#, and `createHash('md5')` or `'sha1'` in Node.
2. Any -> fail, low, because the use decides how bad it is. Otherwise pass.

**In .NET.** The analyzer rules CA5350 and CA5351 report the same. For passwords use
`PasswordHasher<TUser>` from ASP.NET Core Identity.

**Test your port.** `MD5.HashData(file)` -> fail. `SHA256.HashData(file)` -> pass.

**Read up.** [Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html).
