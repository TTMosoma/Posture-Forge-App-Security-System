# Exposed files and pages

Code for this chapter: `postureforge/web/checks/exposure.py`

Nobody links to these addresses, but attackers do not need a link. They try the same list of names
on every site on the internet.

**The main lesson of this chapter: status 200 proves nothing.** Many sites answer every address with
a friendly page and status 200, and a single-page app such as Angular often does. So each check looks
for text that only the real file contains (a signature).

Most of these checks share one search:

1. For each app root (`/`, and the start page's folder) and each path, request the address once.
2. No answer, status 429 (too many requests) or 500 and up -> unclear.
3. Status 200 and the signature matches -> found.
4. Anything found -> fail. Else anything unclear -> not tested. Else pass.

The evidence is the address only. The contents may be a password, and a report gets shared.

In .NET, model the list as records with a path and a `Regex`, and compile the patterns once with
`[GeneratedRegex]`. Read the note about `\Z` in
[Python for a C# reader](python-for-dotnet.md) first.

### PF-WEB-050: Source control folders are not reachable

**Concept.** If you deploy by copying a whole folder, `.git` goes along. From it, anyone can rebuild your
source code and its full history. A password you deleted last year is still in there.

**How it works**

1. `.git/HEAD` must start with `ref: refs/`, or be exactly 40 hexadecimal characters (a commit id).
2. `.svn/entries` must start with a line that holds only a number.
3. Use the shared search. Found -> high.

**In .NET.** The first pattern uses `\Z`. Written as `\z` it means the same as in Python.

**Test your port.** `ref: refs/heads/main` -> fail. An HTML page that mentions `.git`, sent for every
address -> pass.

**Read up.** [Lab: version control history](https://portswigger.net/web-security/information-disclosure/exploiting/lab-infoleak-in-version-control-history).

### PF-WEB-051: Settings files, backups and database dumps are not reachable

**Concept.** A server runs `wp-config.php` and never shows its text. Rename it to `wp-config.php.bak` and the
server no longer knows it is code, so it sends the database password to anyone who asks. Editors
create such copies by themselves.

**How it works**

| Files | The contents must have |
|---|---|
| `.env`, `.env.local`, `.env.production` | A line like `NAME=`, and not start with `<` |
| `wp-config.php` with `.bak`, `.old`, `.save` or `~`, and `.wp-config.php.swp` | `define('DB_PASSWORD`, and not start as an HTML page |
| `appsettings.json`, `appsettings.Development.json` | Start with `{` and contain `ConnectionStrings`, `Logging` or `AllowedHosts` |
| `web.config` | `<configuration` |
| `backup.sql`, `database.sql`, `dump.sql` | A line starting with SQL such as `CREATE TABLE` or `INSERT INTO` |

Use the shared search. Found -> critical.

**In .NET.** `(?!...)` (not followed by) works the same way. Give these patterns a time limit, because
`[\s\S]*` on a large hostile page can be slow. ASP.NET Core only serves files from `wwwroot`, so
`appsettings.json` leaks when someone publishes the wrong folder.

**Test your port.** `.env.local` with a comment and then `export API_KEY=x` -> fail. `appsettings.json` with
`{"ConnectionStrings": {}}` -> fail. An HTML page with a script containing `API_KEY = 1`, sent for every
address -> pass.

**Read up.** [Lab: backup files](https://portswigger.net/web-security/information-disclosure/exploiting/lab-infoleak-via-backup-files).

### PF-WEB-052: Debug output is not public

**Concept.** A stack trace shows file paths, class names, library versions and sometimes queries. It turns
guessing into reading. Developers need it, and visitors must never get it.

**How it works**

1. Shared search for `phpinfo.php`, `info.php`, `wp-content/debug.log` and `elmah.axd`, each with its own
   signature.
2. Request one random address that cannot exist, and search the error page for the traces of Django,
   Python, Laravel, PHP, .NET and Node.js. Here the status does not matter.
3. The address is random so that no cache or rule can know it.
4. Found -> medium. The evidence names the kind of trace and does not quote it.

**In .NET.** `RandomNumberGenerator.GetHexString(12, lowercase: true)` makes the random part. In your own
apps the developer exception page must only run in development, which is decided by the
`ASPNETCORE_ENVIRONMENT` setting on the server. This only triggers a 404, so an app whose
traces appear on other errors is missed.

**Test your port.** An error page with `at Shop.Cart.Add(Int32 id) in /src/Cart.cs:line 12` -> fail. A plain
"Not found" -> pass.

**Read up.** [Lab: debug page](https://portswigger.net/web-security/information-disclosure/exploiting/lab-infoleak-on-debug-page),
[Error handling in ASP.NET Core](https://learn.microsoft.com/en-us/aspnet/core/fundamentals/error-handling).

### PF-WEB-053: Folders do not list their files

**Concept.** When a folder has no index page, some servers list its files. An uploads folder can then show
invoices or ID scans that were only "protected" because nobody knew the name.

**How it works**

1. Shared search for `wp-content/uploads/`, `wp-includes/`, `uploads/`, `files/`, `backup/` and `assets/`.
2. Also try up to 5 folders on the same host that the page loads scripts, images or styles from.
3. The signature is what Apache, nginx, IIS or Python write in a listing: `<title>Index of /`,
   `<title>Directory listing for ` or `[To Parent Directory]`.
4. Found -> low. No answer from a folder of step 2 is ignored, and one from step 1 makes it not tested.

**In .NET.** Get the folder with `path[..(path.LastIndexOf('/') + 1)]`. `Path.GetDirectoryName` is for disk
paths and gives you backslashes on Windows. ASP.NET Core only lists folders after `UseDirectoryBrowser()`.

**Test your port.** A page with `<img src="/uploads/logo.png">` -> `/uploads/` is tried.

**Read up.** [CWE-548](https://cwe.mitre.org/data/definitions/548.html).

### PF-WEB-054: The TRACE method is off

**Concept.** `TRACE` is an old debugging method that sends your request back to you. If a proxy added
internal headers on the way, you see those too. Nobody needs it in production.

**How it works**

1. Send `TRACE` to the start address with `X-PostureForge: <random text>`.
2. Status 200 and the random text comes back -> fail, low.
3. No answer -> not tested. Otherwise pass.

**In .NET.** `new HttpRequestMessage(HttpMethod.Trace, uri)`. The random text matters here too: a page with
status 200 is no proof, and your own marker is.

**Test your port.** The weak demo site -> fail. The hardened one answers 405 -> pass.

**Read up.** [MDN: TRACE](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Methods/TRACE).

### PF-WEB-055: API documentation and monitoring pages are not public by accident

**Concept.** API documentation lists every endpoint, including the admin one you forgot. Monitoring pages
show traffic and internal addresses. Public documentation can be a choice, so this only asks if you
meant it.

**How it works**

1. Shared search for `swagger/index.html`, `swagger/v1/swagger.json`, `openapi.json`, `openapi/v1.json`,
   `v3/api-docs`, `metrics` and `server-status`.
2. The schemas must contain `"openapi": "` or `"swagger": "`. Metrics must have a line starting with
   `# HELP` or `# TYPE`.
3. Found -> low.

**In .NET.** Relevant to your own work: `openapi/v1.json` is the default address of `MapOpenApi()`, and
`swagger/index.html` that of Swashbuckle. The project template only maps it in development. Check that
nobody moved it out of that `if`.

**Test your port.** `openapi.json` with `{"openapi": "3.1.0"}` -> fail. A page about "openapi" -> pass.

**Read up.** [API testing, with labs](https://portswigger.net/web-security/api-testing).

### PF-WEB-060: WordPress does not list its users

**Concept.** To guess a password you first need a login name. By default WordPress gives the names of
everyone who published something to anyone who asks.

**How it works**

1. For each app root request `wp-json/wp/v2/users` and `?rest_route=/wp/v2/users`. The second is the same
   endpoint, and a rule that blocks only the first misses it.
2. No answer, 429 or 500 and up -> unclear.
3. A JSON list that is not empty, where every item has a `slug` -> fail, low. The evidence gives the
   number of users and not their names.
4. Otherwise not tested if anything was unclear, else pass. A `401` or `403` gives no list, so it passes.

**In .NET.** `JsonDocument.Parse` in a `try`, because most sites answer with HTML. Then check `ValueKind`
before you read anything.

**Test your port.** `[{"id": 1, "slug": "demo-admin"}]` -> fail, "lists 1 users". `[]` -> pass. HTML -> pass.

**Read up.** [WordPress REST API: users](https://developer.wordpress.org/rest-api/reference/users/).

### PF-WEB-061: WordPress XML-RPC is off

**Concept.** `xmlrpc.php` is an old way to control WordPress from other programs. It can run many calls in one
request, so an attacker can try many passwords while your rate limit counts one request. It can also be
used to make your site send traffic to others.

**How it works**

1. For each app root request `xmlrpc.php` with GET.
2. WordPress answers `XML-RPC server accepts POST requests only`. That text, with any status except 429 or
   500 and up -> fail, low.
3. No answer, 429 or 500 and up -> not tested. Otherwise pass.

**In .NET.** Do not require status 200 here, and do not call `EnsureSuccessStatusCode()`. WordPress sends
this text with status 405. This is why the check does not use the shared search.

**Test your port.** That text with status 405 -> fail. Status 403 without it -> pass.

**Read up.** [Cloudflare: brute force amplification](https://blog.cloudflare.com/a-look-at-the-new-wordpress-brute-force-amplification-attack).
