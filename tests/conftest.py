import threading

import pytest

from postureforge.scope import Scope, Target
from postureforge.web.client import Client
from postureforge.web.context import load


@pytest.fixture
def serve():
    """Run servers in the background and stop them after the test."""
    running = []

    def start(server):
        threading.Thread(target=server.serve_forever, daemon=True).start()
        running.append(server)
        scheme = "https" if getattr(server, "is_tls", False) else "http"
        return f"{scheme}://127.0.0.1:{server.server_port}/"

    yield start
    for server in running:
        server.shutdown()
        server.server_close()


@pytest.fixture
def open_site():
    """Load a URL into a WebContext the way a scan does."""

    def start(url, paths=()):
        return load(Client(Scope(), timeout=3, delay=0, retry_waits=()), Target("t", url, "test", tuple(paths)))

    return start
