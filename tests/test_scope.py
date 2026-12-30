import pytest

from postureforge.cli import main
from postureforge.scope import Scope, ScopeError, Target
from postureforge.web.client import Client

SITE = Target("site", "https://www.example.com", "mine")


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost:4200",
        "http://127.0.0.1",
        "http://[::1]:8080/",
        "https://www.example.com/page",
        "http://www.example.com",
        "https://WWW.EXAMPLE.COM",
    ],
)
def test_allowed(url):
    assert Scope([SITE]).allows(url)


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com",
        "https://other.www.example.com",
        "https://www.example.com:8443",
        "https://www.example.com.evil.test",
        "http://localhost.evil.test",
        "http://192.168.0.1",
    ],
)
def test_refused(url):
    scope = Scope([SITE])
    assert not scope.allows(url)
    with pytest.raises(ScopeError, match="not in your list"):
        Client(scope).request(url)


@pytest.mark.parametrize("url", ["ftp://localhost", "http://", "http://u:p@localhost", "http://h:x"])
def test_unusable_addresses(url):
    with pytest.raises(ScopeError):
        Scope([SITE]).allows(url)


def test_load(tmp_path):
    path = tmp_path / "t.toml"
    path.write_text(
        '[[targets]]\nname="a"\nurl="https://a.example"\nauthorised_by="me"\npaths=["/login"]'
    )
    assert Scope.load(path).find("a").paths == ("/login",)


@pytest.mark.parametrize(
    "text",
    [
        "not toml",
        "targets = 1",
        '[[targets]]\nname="a"\nurl="https://a.example"',
        '[[targets]]\nname="a"\nurl="https://a.example"\nauthorised_by=" "',
        '[[targets]]\nname="a"\nurl="https://a.example"\nauthorised_by="me"\npaths=["//b.example"]',
    ],
)
def test_load_rejects_bad_files(tmp_path, text):
    path = tmp_path / "t.toml"
    path.write_text(text)
    with pytest.raises(ScopeError):
        Scope.load(path)


def test_command_line_refuses_unlisted_site(tmp_path, capsys):
    args = ["scan", "https://example.com", "--config", str(tmp_path / "none.toml")]
    assert main(args) == 2
    assert "[[targets]]" in capsys.readouterr().err
