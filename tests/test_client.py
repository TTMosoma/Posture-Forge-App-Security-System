import socket
import threading

import pytest

from postureforge.scope import Scope, Target
from postureforge.web.client import Client, FetchError, https_proxy


def test_https_requests_use_the_proxy(monkeypatch):
    received = []
    with socket.create_server(("127.0.0.1", 0)) as proxy:

        def refuse():
            connection, _ = proxy.accept()
            with connection:
                received.append(connection.recv(1000))
                connection.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")

        threading.Thread(target=refuse, daemon=True).start()
        monkeypatch.setenv("https_proxy", f"http://127.0.0.1:{proxy.getsockname()[1]}")
        monkeypatch.setenv("no_proxy", "")
        scope = Scope([Target("t", "https://site.example", "test")])
        # The proxy's own refusal must not be mistaken for the site's answer.
        with pytest.raises(FetchError, match="403"):
            Client(scope, timeout=3, delay=0).request("https://site.example/")
    assert received[0].startswith(b"CONNECT site.example:443")


def test_local_addresses_never_use_the_proxy(monkeypatch):
    monkeypatch.setenv("https_proxy", "http://127.0.0.1:1")
    assert https_proxy("localhost") is None


def test_a_dropped_connection_is_tried_again():
    with socket.create_server(("127.0.0.1", 0)) as server:

        def answer_second_time():
            server.accept()[0].close()
            connection, _ = server.accept()
            with connection:
                connection.recv(1000)
                connection.sendall(b"HTTP/1.1 204 No Content\r\n\r\n")

        threading.Thread(target=answer_second_time, daemon=True).start()
        client = Client(Scope(), timeout=3, delay=0, retry_waits=(0,))
        url = f"http://127.0.0.1:{server.getsockname()[1]}/"
        assert client.request(url).status == 204
