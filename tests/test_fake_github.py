"""The simulated OAuth provider used by the compose stack speaks enough of
GitHub's protocol for the identity service's real client code."""

from __future__ import annotations

import importlib.util
from pathlib import Path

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


def test_the_code_names_the_account(github):
    assert github.verified_email("alice", "https://vault.test/callback") == "alice@example.com"
    assert github.verified_email("bob", "https://vault.test/callback") == "bob@example.com"


def test_refuses_codes_that_are_not_account_names(github):
    for code in ("", "Alice", "a@b", "../etc"):
        with pytest.raises(GitHubError):
            github.verified_email(code, "https://vault.test/callback")
