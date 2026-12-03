"""The simulated OAuth provider used by the compose stack speaks enough of
GitHub's protocol for the identity service's real client code."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from servers import RunningServer

from services.auth.github import GitHubError, GitHubOAuth

_SCRIPT = Path(__file__).resolve().parent.parent / "deploy" / "compose" / "fake_github.py"


@pytest.fixture(scope="module")
def github():
    spec = importlib.util.spec_from_file_location("fake_github", _SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    server = RunningServer(module.app)
    yield GitHubOAuth("fake-github", "secret", web_url=server.url, api_url=server.url)
    server.stop()


CALLBACK = "https://vault.test/auth/callback"


def test_the_code_names_the_account(github):
    assert github.verified_email("alice", "https://vault.test/callback") == "alice@example.com"
    assert github.verified_email("bob", "https://vault.test/callback") == "bob@example.com"


def test_refuses_codes_that_are_not_account_names(github):
    for code in ("", "Alice", "a@b", "../etc"):
        with pytest.raises(GitHubError):
            github.verified_email(code, "https://vault.test/callback")


def test_the_sign_in_page_sends_the_name_back_as_the_code(github):
    """What a browser does: open the page the identity service sent it to,
    type a name, and land on the callback with that name as the code."""
    page_url = github.authorize_url("st4te", CALLBACK)
    page = httpx.get(page_url)
    assert page.status_code == 200
    assert "anyone in as anyone" in page.text
    assert 'value="st4te"' in page.text

    signed_in = httpx.post(
        page_url, data={"name": "alice", "redirect_uri": CALLBACK, "state": "st4te"}
    )
    assert signed_in.status_code == 303
    landed = urlsplit(signed_in.headers["location"])
    assert f"{landed.scheme}://{landed.netloc}{landed.path}" == CALLBACK
    assert parse_qs(landed.query) == {"code": ["alice"], "state": ["st4te"]}
    assert github.verified_email("alice", CALLBACK) == "alice@example.com"


def test_the_sign_in_page_refuses_bad_names_and_foreign_redirects(github):
    url = f"{github.web_url}/login/oauth/authorize"
    for name in ("", "Alice", "a@b", "x" * 33):
        refused = httpx.post(url, data={"name": name, "redirect_uri": CALLBACK, "state": "s"})
        assert refused.status_code == 400 and "location" not in refused.headers
    for redirect in ("https://evil.test/steal", "javascript:alert(1)//callback"):
        assert httpx.get(url, params={"redirect_uri": redirect, "state": "s"}).status_code == 400
        sent = httpx.post(url, data={"name": "alice", "redirect_uri": redirect, "state": "s"})
        assert sent.status_code == 400


def test_the_page_escapes_what_it_echoes(github):
    page = httpx.get(
        f"{github.web_url}/login/oauth/authorize",
        params={"redirect_uri": CALLBACK, "state": '"><script>x</script>'},
    )
    assert "<script>x" not in page.text


def test_browsers_can_be_sent_somewhere_else_than_the_code_exchange():
    oauth = GitHubOAuth(
        "id", "secret", web_url="http://fake-github:8000", browser_url="/fake-github"
    )
    assert oauth.authorize_url("s", CALLBACK).startswith("/fake-github/login/oauth/authorize?")
    assert GitHubOAuth("id", "secret").authorize_url("s", CALLBACK).startswith(
        "https://github.com/login/oauth/authorize?"
    )
