"""The command-line client against real servers: identity service (with a
simulated GitHub), file API and key authorities."""

from __future__ import annotations

import json
import threading
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from servers import RunningServer

from client import cli, keys, vault
from services import dealer
from services.api.app import Settings as ApiSettings
from services.api.app import create_app as create_api
from services.api.storage import MemoryStorage
from services.auth.app import STATE_COOKIE
from services.auth.app import Settings as AuthSettings
from services.auth.app import create_app as create_auth
from services.auth.github import GitHubOAuth
from services.authority.app import Settings as AuthoritySettings
from services.authority.app import create_app as create_authority
from tbibe import hybrid
from tbibe import primitives as pr

N, K = 3, 2


def _fake_github(request: httpx.Request) -> httpx.Response:
    """Every OAuth code is the local part of the account it signs in:
    code "alice" belongs to alice@example.com."""
    if request.url.path == "/login/oauth/access_token":
        code = parse_qs(request.content.decode())["code"][0]
        return httpx.Response(200, json={"access_token": f"gho_{code}"})
    if request.url.path == "/user/emails":
        name = request.headers["Authorization"].removeprefix("Bearer gho_")
        email = {"email": f"{name}@example.com", "primary": True, "verified": True}
        return httpx.Response(200, json=[email])
    return httpx.Response(404)


@pytest.fixture(scope="module")
def stack(tmp_path_factory):
    """The whole system on localhost, and a client config pointing at it."""
    secrets = tmp_path_factory.mktemp("deployment")
    dealer.deal(N, K, secrets)
    ica_key, session_key = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()

    authorities = {}
    for i in range(1, N + 1):
        share = bytes.fromhex((secrets / f"authority-{i}.share").read_text("ascii").strip())
        settings = AuthoritySettings(
            index=i, sk_share=pr.deserialize_Zp(share), vk_ica=ica_key.public_key()
        )
        authorities[i] = RunningServer(create_authority(settings))
    auth = RunningServer(
        create_auth(
            AuthSettings(
                ica_key=ica_key,
                session_key=session_key,
                github=GitHubOAuth("id", "secret", transport=httpx.MockTransport(_fake_github)),
                public_url="http://auth.test",
                authority_count=N,
                session_ttl_seconds=300,
            )
        )
    )
    api = RunningServer(
        create_api(
            ApiSettings(storage=MemoryStorage(), session_public_key=session_key.public_key())
        )
    )

    config = {
        "auth_url": auth.url,
        "api_url": api.url,
        "authorities": {str(i): server.url for i, server in authorities.items()},
        "public_params": "public.json",
    }
    (secrets / "config.json").write_text(json.dumps(config), "utf-8")

    yield SimpleNamespace(config_dir=secrets)
    for server in (auth, api, *authorities.values()):
        server.stop()


def _browser_signing_in_as(name: str):
    """What `login` opens instead of a browser: walks the OAuth redirects as
    the GitHub account `name` would, ending at the CLI's loopback port."""

    def walk(login_url: str) -> None:
        with httpx.Client() as http:
            to_github = http.get(login_url)
            state = parse_qs(urlsplit(to_github.headers["location"]).query)["state"][0]
            # The state cookie is Secure and this is plain http, so it is
            # replayed by hand.
            callback = http.get(
                f"{login_url.split('/login')[0]}/callback",
                params={"code": name, "state": state},
                headers={"Cookie": f"{STATE_COOKIE}={to_github.cookies[STATE_COOKIE]}"},
            )
            http.get(callback.headers["location"])

    def open_browser(login_url: str) -> None:
        threading.Thread(target=walk, args=(login_url,), daemon=True).start()

    return open_browser


@pytest.fixture
def user(stack, tmp_path, monkeypatch):
    """`user(name)` signs `name` in and returns a function running the CLI as
    them, each with their own home directory."""

    def sign_in(name: str):
        home = tmp_path / name
        home.mkdir()
        for filename in ("config.json", "public.json"):
            (home / filename).write_bytes((stack.config_dir / filename).read_bytes())

        def run(*argv: str) -> int:
            return cli.main(["--home", str(home), *argv])

        monkeypatch.setattr("webbrowser.open", _browser_signing_in_as(name))
        assert run("login", "--timeout", "10") == 0
        return run

    return sign_in


def _only_file_id(capsys) -> str:
    lines = capsys.readouterr().out.strip().splitlines()
    return lines[-1].split()[0]


def test_two_users_send_to_each_other_and_decrypt(user, tmp_path, capsys):
    alice, bob = user("alice"), user("bob")
    (tmp_path / "to-bob.txt").write_bytes(b"for bob, from alice")
    (tmp_path / "to-alice.txt").write_bytes(b"for alice, from bob")

    assert alice("send", str(tmp_path / "to-bob.txt"), "--to", " Bob@Example.com ") == 0
    assert bob("send", str(tmp_path / "to-alice.txt"), "--to", "alice@example.com") == 0

    capsys.readouterr()
    assert bob("list") == 0
    assert bob("receive", _only_file_id(capsys), "-o", str(tmp_path / "bob.out")) == 0
    assert (tmp_path / "bob.out").read_bytes() == b"for bob, from alice"

    assert alice("list") == 0
    assert alice("receive", _only_file_id(capsys), "-o", str(tmp_path / "alice.out")) == 0
    assert (tmp_path / "alice.out").read_bytes() == b"for alice, from bob"


def test_nobody_but_the_recipient_can_decrypt(stack, user, tmp_path, capsys):
    alice, bob, carol = user("alice"), user("bob"), user("carol")
    (tmp_path / "secret.txt").write_bytes(b"for bob only")
    assert alice("send", str(tmp_path / "secret.txt"), "--to", "bob@example.com") == 0
    capsys.readouterr()
    assert bob("list") == 0
    file_id = _only_file_id(capsys)

    # Carol and the sender are refused the ciphertext...
    for other in (carol, alice):
        assert other("receive", file_id, "-o", str(tmp_path / "stolen.out")) == 1
        assert not (tmp_path / "stolen.out").exists()
    assert "404" in capsys.readouterr().err

    # ...and if Carol got hold of it anyway, her key would not open it.
    config = vault.Config.load(tmp_path / "bob" / "config.json")
    bob_token = (tmp_path / "bob" / "token").read_text("ascii")
    carol_token = (tmp_path / "carol" / "token").read_text("ascii")
    with vault._http(config, bob_token) as http:
        envelope = http.get(f"{config.api_url}/files/{file_id}").content
    with vault._http(config, carol_token) as http:
        gamma, td = vault._request_tags(config, http)
    carol_key = keys.obtain_key(config.public, config.authorities, gamma, td)
    with pytest.raises(hybrid.DecryptionError):
        hybrid.decrypt_bytes(carol_key, envelope)


def test_receive_survives_an_authority_failure(user, tmp_path, capsys):
    alice = user("alice")
    config_path = tmp_path / "alice" / "config.json"
    config = json.loads(config_path.read_text("utf-8"))
    config["authorities"]["1"] = "http://127.0.0.1:1"  # N - K authorities unreachable
    config_path.write_text(json.dumps(config), "utf-8")

    (tmp_path / "note.txt").write_bytes(b"still readable")
    assert alice("send", str(tmp_path / "note.txt"), "--to", "alice@example.com") == 0
    file_id = capsys.readouterr().out.strip().split()[-1]

    assert alice("receive", file_id, "-o", str(tmp_path / "note.out")) == 0
    assert (tmp_path / "note.out").read_bytes() == b"still readable"


def test_commands_need_a_login_and_receive_never_overwrites(stack, user, tmp_path, capsys):
    home = tmp_path / "nobody"
    home.mkdir()
    for filename in ("config.json", "public.json"):
        (home / filename).write_bytes((stack.config_dir / filename).read_bytes())
    assert cli.main(["--home", str(home), "list"]) == 1
    assert "tbibe-vault login" in capsys.readouterr().err

    alice = user("alice")
    assert alice("logout") == 0
    assert alice("list") == 1
    assert not (tmp_path / "alice" / "token").exists()

    bob = user("bob")
    (tmp_path / "existing.out").write_bytes(b"keep me")
    assert bob("receive", "0" * 64, "-o", str(tmp_path / "existing.out")) == 1
    assert (tmp_path / "existing.out").read_bytes() == b"keep me"
    assert bob("send", str(tmp_path / "existing.out"), "--to", "not-an-email") == 1
