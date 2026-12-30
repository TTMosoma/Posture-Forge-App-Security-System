"""Is anything reachable that should not be?

Many sites answer every address with a friendly page and status 200. So each check
looks for text that only the real file contains, and never trusts the status alone.
Evidence names the file but never includes what is in it.
"""

from __future__ import annotations

import json
import re
import secrets
from urllib.parse import urljoin, urlsplit

from postureforge.models import Severity, failed, not_tested, passed
from postureforge.registry import check
from postureforge.standards import asvs, cwe, top10, wstg
from postureforge.web.client import FetchError
from postureforge.web.html import tags


def _search(ctx, signatures: dict[str, str]) -> tuple[list[str], list[str]]:
    """Request each path. Return the URLs that match and those with no clear answer."""
    found, unclear = [], []
    for root in ctx.app_roots:
        for path, pattern in signatures.items():
            response = ctx.probe(root + path)
            if response is None or response.status == 429 or response.status >= 500:
                unclear.append(urljoin(ctx.base_url, root + path))
            elif response.status == 200 and re.search(pattern, response.text, re.MULTILINE):
                found.append(response.url)
    return found, unclear


def _conclude(found, unclear, bad: str, good: str, severity: Severity | None = None):
    if found:
        return failed(bad, found, severity)
    if unclear:
        return not_tested("Some addresses gave no clear answer.", unclear)
    return passed(good)


@check(
    id="PF-WEB-050",
    title="Source control folders are not reachable",
    area="web",
    severity=Severity.HIGH,
    why="A public .git folder lets anyone download your source code and its whole "
    "history, including passwords that were deleted later.",
    how="Requests one small file from each of .git and .svn and checks its format.",
    fix="Remove the folder from the server and block hidden files. If it was public, "
    "change every secret that was ever committed.",
    examples={
        "Apache / WordPress (.htaccess)": "RedirectMatch 404 /\\.(git|svn)",
        "nginx": "location ~ /\\.(git|svn) { return 404; }",
    },
    references=(asvs("13.4.1"), top10("A02"), wstg("CONF-04"), cwe(527)),
)
def source_control(ctx):
    found, unclear = _search(
        ctx,
        {
            ".git/HEAD": r"\A(ref: refs/|[0-9a-f]{40}\s*\Z)",
            ".svn/entries": r"\A\d+\s*$",
        },
    )
    return _conclude(
        found, unclear, "The code repository is public.", "No .git or .svn folder is reachable."
    )


@check(
    id="PF-WEB-051",
    title="Settings files, backups and database dumps are not reachable",
    area="web",
    severity=Severity.CRITICAL,
    why="These files hold database passwords, API keys or customer data. Attackers "
    "scan the whole internet for them all day.",
    how="Requests common file names and checks that the contents match. The report "
    "names the file only and never shows its contents.",
    fix="Delete the file or move it outside the web folder, then change every password "
    "and key in it. Assume that someone has already read it.",
    examples={
        "Apache / WordPress (.htaccess)": '<FilesMatch "(^\\.env|\\.(bak|old|save|sql|log|swp)$|~$)">\n'
        "    Require all denied\n</FilesMatch>",
        "nginx": "location ~ (/\\.env|\\.(bak|old|save|sql|log|swp)$|~$) { return 404; }",
    },
    references=(asvs("13.4.7"), top10("A02"), wstg("CONF-04"), cwe(538)),
)
def sensitive_files(ctx):
    # (?!\s*<) skips web pages, which some sites return for every address.
    env = r"\A(?!\s*<)[\s\S]*?^(export +)?[A-Z][A-Z0-9_]* *="
    wp_config = r"\A(?!\s*<(?:!|html))[\s\S]*define\(\s*['\"]DB_PASSWORD"
    dump = r"^(CREATE TABLE|INSERT INTO|-- MySQL dump|-- PostgreSQL database dump)"
    settings = r'\A\s*\{[\s\S]*"(ConnectionStrings|Logging|AllowedHosts)"'
    found, unclear = _search(
        ctx,
        {
            ".env": env,
            ".env.local": env,
            ".env.production": env,
            "wp-config.php.bak": wp_config,
            "wp-config.php.old": wp_config,
            "wp-config.php.save": wp_config,
            "wp-config.php~": wp_config,
            ".wp-config.php.swp": wp_config,
            "appsettings.json": settings,
            "appsettings.Development.json": settings,
            "web.config": r"<configuration[\s>]",
            "backup.sql": dump,
            "database.sql": dump,
            "dump.sql": dump,
        },
    )
    return _conclude(
        found, unclear, "Private files can be downloaded.", "None of the common file names is reachable."
    )


@check(
    id="PF-WEB-052",
    title="Debug output is not public",
    area="web",
    severity=Severity.MEDIUM,
    why="Debug pages, logs and stack traces show file paths, queries, software versions "
    "and sometimes secrets. They are a map for an attacker.",
    how="Requests common debug pages and logs, and one address that does not exist, to "
    "see whether the error page shows internal details.",
    fix="Turn debug mode off in production, log to a file outside the web folder, and "
    "show visitors a plain error page.",
    examples={
        "WordPress (wp-config.php)": "define('WP_DEBUG', false);",
        "PHP (php.ini)": "display_errors = Off\nlog_errors = On",
        "ASP.NET Core": 'if (!app.Environment.IsDevelopment())\n    app.UseExceptionHandler("/error");',
    },
    references=(asvs("13.4.2"), top10("A10"), wstg("ERRH-02"), cwe(209), cwe(489)),
)
def debug_output(ctx):
    phpinfo = r"<title>.*phpinfo\(\)</title>"
    found, unclear = _search(
        ctx,
        {
            "phpinfo.php": phpinfo,
            "info.php": phpinfo,
            "wp-content/debug.log": r"PHP (Notice|Warning|Deprecated|Fatal error|Parse error)",
            "elmah.axd": r"Error Log for",
        },
    )
    path = f"/postureforge-{secrets.token_hex(6)}"
    try:
        error_page = ctx.client.request(urljoin(ctx.base_url, path))
    except FetchError:
        unclear.append(urljoin(ctx.base_url, path))
    else:
        traces = {
            "Django debug page": r"You're seeing this error because you have <code>DEBUG = True",
            "Python stack trace": r"Traceback \(most recent call last\)",
            "Laravel or PHP stack trace": r"Whoops, looks like something went wrong|#0 /\S+\.php\(\d+\)",
            "PHP error with a file path": r"(Warning|Notice|Fatal error)(</b>)?: .* in (<b>)?/\S+\.php",
            ".NET stack trace": r"\bat [\w.<>]+\(.*\) in .+:line \d+|<title>Developer Exception Page",
            "Node.js stack trace": r"at .+ \(.*node_modules/.+:\d+:\d+\)",
        }
        for name, pattern in traces.items():
            if re.search(pattern, error_page.text):
                found.append(f"{name} on the error page for {error_page.url}")
    return _conclude(
        found, unclear, "Debug details are public.", "No debug pages, logs or stack traces were found."
    )


@check(
    id="PF-WEB-053",
    title="Folders do not list their files",
    area="web",
    severity=Severity.LOW,
    why="A folder listing shows every file in it, including ones you never linked to, "
    "such as invoices in an uploads folder.",
    how="Requests common folders, and those the page loads files from, and looks for "
    "the listing that Apache, nginx, IIS or Python creates.",
    fix="Turn directory listings off.",
    examples={
        "Apache / WordPress (.htaccess)": "Options -Indexes",
        "nginx": "autoindex off;",
    },
    references=(asvs("13.4.3"), top10("A02"), wstg("CONF-02"), cwe(548)),
)
def directory_listing(ctx):
    listing = r"<title>Index of /|<title>Directory listing for |\[To Parent Directory\]"
    common = ["wp-content/uploads/", "wp-includes/", "uploads/", "files/", "backup/", "assets/"]
    found, unclear = _search(ctx, {folder: listing for folder in common})
    for path in _linked_folders(ctx)[:5]:
        response = ctx.probe(path)
        if response and response.status == 200 and re.search(listing, response.text):
            found.append(response.url)
    return _conclude(
        list(dict.fromkeys(found)),
        unclear,
        "Some folders list their files.",
        "None of the folders tried lists its files.",
    )


def _linked_folders(ctx) -> list[str]:
    folders = []
    for page in ctx.html_pages:
        for tag in tags(page.text, "script", "img", "link"):
            address = tag.attributes.get("src") or tag.attributes.get("href") or ""
            try:
                parts = urlsplit(urljoin(page.url, address))
            except ValueError:
                continue
            folder = parts.path.rsplit("/", 1)[0] + "/"
            if parts.netloc == urlsplit(page.url).netloc and folder != "/":
                folders.append(folder)
    return list(dict.fromkeys(folders))


@check(
    id="PF-WEB-054",
    title="The TRACE method is off",
    area="web",
    severity=Severity.LOW,
    why="TRACE repeats a request back to the sender, including headers that a proxy "
    "added on the way. Nobody needs it in production.",
    how="Sends a TRACE request with a random marker and checks whether it comes back.",
    fix="Turn the method off.",
    examples={"Apache": "TraceEnable off"},
    references=(asvs("13.4.4"), top10("A02"), wstg("CONF-06"), cwe(693)),
)
def trace_method(ctx):
    marker = secrets.token_hex(8)
    try:
        response = ctx.client.request(
            ctx.base_url, method="TRACE", headers={"X-PostureForge": marker}
        )
    except FetchError as error:
        return not_tested("The request failed.", [str(error)])
    if response.status == 200 and marker in response.text:
        return failed("The server answers TRACE requests.", [ctx.base_url])
    return passed("The server does not answer TRACE requests.")


@check(
    id="PF-WEB-055",
    title="API documentation and monitoring pages are not public by accident",
    area="web",
    severity=Severity.LOW,
    why="API docs list every endpoint, including forgotten ones. Monitoring pages can "
    "show traffic and internal addresses.",
    how="Requests the usual Swagger, OpenAPI, metrics and server status addresses.",
    fix="Turn them off in production or require sign-in. If your API is meant to be "
    "public, this finding is fine to accept.",
    examples={
        "ASP.NET Core": "if (app.Environment.IsDevelopment())\n    app.MapOpenApi();",
    },
    references=(asvs("13.4.5"), top10("A02"), wstg("CONF-05"), cwe(200)),
)
def api_docs(ctx):
    schema = r'"(openapi|swagger)"\s*:\s*"'
    found, unclear = _search(
        ctx,
        {
            "swagger/index.html": r"(?i)swagger[- ]ui",
            "swagger/v1/swagger.json": schema,
            "openapi.json": schema,
            "openapi/v1.json": schema,
            "v3/api-docs": schema,
            "metrics": r"^# (HELP|TYPE) ",
            "server-status": r"Apache Server Status",
        },
    )
    return _conclude(
        found, unclear, "Internal pages are public.", "None of the usual addresses is reachable."
    )


@check(
    id="PF-WEB-060",
    title="WordPress does not list its users",
    area="web",
    severity=Severity.LOW,
    why="WordPress publishes the login names of authors by default. That gives a "
    "password-guessing attack half of what it needs.",
    how="Requests the public user list of the WordPress REST API. The report shows how "
    "many users were listed and not who they are.",
    fix="Block the user endpoint for visitors who are not signed in, and use strong "
    "passwords with two-factor sign-in.",
    examples={
        "WordPress (functions.php)": "add_filter('rest_endpoints', function ($endpoints) {\n"
        "    if (!is_user_logged_in()) {\n"
        "        unset($endpoints['/wp/v2/users']);\n"
        "        unset($endpoints['/wp/v2/users/(?P<id>[\\d]+)']);\n"
        "    }\n    return $endpoints;\n});",
    },
    references=(top10("A02"), wstg("IDNT-04"), cwe(200)),
)
def wordpress_users(ctx):
    unclear = []
    for root in ctx.app_roots:
        for path in ("wp-json/wp/v2/users", "?rest_route=/wp/v2/users"):
            response = ctx.probe(root + path)
            if response is None or response.status == 429 or response.status >= 500:
                unclear.append(urljoin(ctx.base_url, root + path))
                continue
            try:
                users = json.loads(response.text)
            except ValueError:
                continue
            if isinstance(users, list) and users and all(
                isinstance(u, dict) and "slug" in u for u in users
            ):
                return failed("Login names are public.", [f"{response.url} lists {len(users)} users"])
    return _conclude([], unclear, "", "No public WordPress user list was found.")


@check(
    id="PF-WEB-061",
    title="WordPress XML-RPC is off",
    area="web",
    severity=Severity.LOW,
    why="xmlrpc.php is an old remote access feature. Attackers use it to try many "
    "passwords in one request and to send traffic at other sites.",
    how="Requests xmlrpc.php and looks for the reply that WordPress gives.",
    fix="Block the file unless something you use, such as Jetpack, needs it.",
    examples={
        "Apache / WordPress (.htaccess)": "<Files xmlrpc.php>\n    Require all denied\n</Files>",
        "nginx": "location = /xmlrpc.php { return 404; }",
    },
    references=(top10("A02"), wstg("CONF-05"), cwe(693)),
)
def wordpress_xmlrpc(ctx):
    found, unclear = [], []
    for root in ctx.app_roots:
        response = ctx.probe(root + "xmlrpc.php")
        if response is None or response.status == 429 or response.status >= 500:
            unclear.append(urljoin(ctx.base_url, root + "xmlrpc.php"))
        elif "XML-RPC server accepts POST requests only" in response.text:
            found.append(response.url)
    return _conclude(found, unclear, "XML-RPC is reachable.", "XML-RPC did not answer.")
