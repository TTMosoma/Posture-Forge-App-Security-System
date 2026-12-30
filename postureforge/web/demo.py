"""A deliberately weak website to practise on, and a hardened copy of it.

It only ever listens on 127.0.0.1. Every secret in it is fake.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAGE = """<!doctype html>
<html lang="en"><head><title>PostureForge demo</title>{head}</head>
<body><h1>PostureForge demo</h1><img src="/uploads/logo.png" alt=""></body></html>
"""

LISTING = "<html><head><title>Index of /uploads/</title></head><body>logo.png</body></html>"

WEAK_FILES = {
    "/.git/HEAD": ("text/plain", "ref: refs/heads/main\n"),
    "/.env": ("text/plain", "# demo\nDB_PASSWORD=not-a-real-secret\n"),
    "/uploads/": ("text/html", LISTING),
    "/wp-content/debug.log": ("text/plain", "[01-Jan-2026] PHP Warning: demo in /srv/demo.php\n"),
    "/openapi.json": ("application/json", '{"openapi": "3.1.0", "paths": {}}'),
    "/xmlrpc.php": ("text/plain", "XML-RPC server accepts POST requests only."),
    "/wp-json/wp/v2/users": ("application/json", '[{"id": 1, "slug": "demo-admin"}]'),
}

HARDENED_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; object-src 'none'; base-uri 'none'; "
    "frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
}


class WeakSite(BaseHTTPRequestHandler):
    server_version = "DemoServer/1.0"

    def do_GET(self):
        if self.path == "/":
            head = (
                '<meta name="generator" content="WordPress 5.0">'
                '<script src="https://cdn.example/library.js"></script>'
            )
            self.reply(200, "text/html", PAGE.format(head=head))
        elif self.path in WEAK_FILES:
            self.reply(200, *WEAK_FILES[self.path])
        else:
            trace = 'Traceback (most recent call last):\n  File "/srv/demo.py", line 1'
            self.reply(404, "text/plain", trace)

    def do_TRACE(self):
        self.reply(200, "message/http", f"TRACE {self.path}\n{self.headers}")

    def extra_headers(self):
        yield "Set-Cookie", "session_id=demo; Path=/"
        yield "X-Powered-By", "PHP/7.2.0"
        if origin := self.headers.get("Origin"):
            yield "Access-Control-Allow-Origin", origin
            yield "Access-Control-Allow-Credentials", "true"

    def reply(self, status: int, content_type: str, text: str):
        body = text.encode()
        self.send_response(status)
        self.send_header("Content-Type", f"{content_type}; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for name, value in self.extra_headers():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class HardenedSite(WeakSite):
    def do_GET(self):
        if self.path == "/":
            self.reply(200, "text/html", PAGE.format(head=""))
        else:
            self.reply(404, "text/plain", "Not found")

    def do_TRACE(self):
        self.reply(405, "text/plain", "Method not allowed")

    def extra_headers(self):
        yield "Set-Cookie", "session_id=demo; Path=/; Secure; HttpOnly; SameSite=Lax"
        yield from HARDENED_HEADERS.items()

    def version_string(self):
        return "web"


def make_server(hardened: bool = False, port: int = 0) -> ThreadingHTTPServer:
    """Create the demo server on 127.0.0.1. Port 0 picks a free port."""
    return ThreadingHTTPServer(("127.0.0.1", port), HardenedSite if hardened else WeakSite)
