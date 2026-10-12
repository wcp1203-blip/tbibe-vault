"""Identity service: the OAuth login against a simulated GitHub, and who can
get tags for which identity."""

from __future__ import annotations

import time
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from services import session
from services.auth.app import SESSION_COOKIE, STATE_COOKIE, Settings, create_app
from services.auth.github import GitHubOAuth
from tbibe import hybrid
from tbibe import primitives as pr
from tbibe import scheme as tb

CLIENT_ID, CLIENT_SECRET = "client-id", "client-secret"
PUBLIC_URL = "https://vault.test/auth"
ALICE = [
    {"email": "old@example.com", "primary": False, "verified": True},
    {"email": "Alice@Example.com", "primary": True, "verified": True},
]


class FakeGitHub:
    """Stands in for github.com and api.github.com. `emails` is what the
    account behind the code "good-code" has; tests replace it."""

    def __init__(self) -> None:
        self.emails: object = ALICE
        self.down = False

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if self.down:
            raise httpx.ConnectError("unreachable", request=request)
        if request.method == "POST" and request.url.path == "/login/oauth/access_token":
            form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
            assert form["client_id"] == CLIENT_ID
            assert form["client_secret"] == CLIENT_SECRET
            assert form["redirect_uri"] == f"{PUBLIC_URL}/callback"
            if form["code"] != "good-code":
                return httpx.Response(200, json={"error": "bad_verification_code"})
            return httpx.Response(200, json={"access_token": "gho_test", "token_type": "bearer"})
        if request.method == "GET" and request.url.path == "/user/emails":
            if request.headers.get("Authorization") != "Bearer gho_test":
                return httpx.Response(401, json={"message": "Bad credentials"})
            return httpx.Response(200, json=self.emails)
        return httpx.Response(404)


@pytest.fixture
def env():
    github = FakeGitHub()
    ica_key, session_key = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    settings = Settings(
        ica_key=ica_key,
        session_key=session_key,
        github=GitHubOAuth(CLIENT_ID, CLIENT_SECRET, transport=httpx.MockTransport(github)),
        public_url=PUBLIC_URL,
        authority_count=3,
        session_ttl_seconds=300,
    )
    # https, or the client would not send the Secure cookies back.
    client = TestClient(
        create_app(settings), base_url="https://vault.test", follow_redirects=False
    )
    return SimpleNamespace(github=github, ica_key=ica_key, session_key=session_key, client=client)


def _start_login(client: TestClient, **params) -> str:
    """GET /login; returns the `state` sent to GitHub."""
    response = client.get("/login", params=params)
    assert response.status_code == 302
    location = urlsplit(response.headers["location"])
    assert f"{location.scheme}://{location.netloc}{location.path}" == (
        "https://github.com/login/oauth/authorize"
    )
    query = {k: v[0] for k, v in parse_qs(location.query).items()}
    assert query["client_id"] == CLIENT_ID
    assert query["redirect_uri"] == f"{PUBLIC_URL}/callback"
    assert query["scope"] == "user:email"
    return query["state"]


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _token(env, email: str = "alice@example.com", **kwargs) -> str:
    return session.issue(env.session_key, email, 300, **kwargs)


def test_healthz(env):
    assert env.client.get("/healthz").json() == {"status": "ok"}


def test_browser_login_sets_a_session_cookie(env):
    state = _start_login(env.client)
    response = env.client.get("/callback", params={"code": "good-code", "state": state})
    assert response.status_code == 302
    assert response.headers["location"] == "/"

    cookie = next(h for h in response.headers.get_list("set-cookie") if SESSION_COOKIE in h)
    assert "HttpOnly" in cookie and "Secure" in cookie

    # The subject is the primary verified address, normalised.
    token = env.client.cookies[SESSION_COOKIE]
    assert session.verify(env.session_key.public_key(), token) == "alice@example.com"
    assert STATE_COOKIE not in env.client.cookies


def test_session_reports_who_is_signed_in_until_logout(env):
    assert env.client.get("/session").status_code == 401

    state = _start_login(env.client)
    env.client.get("/callback", params={"code": "good-code", "state": state})
    assert env.client.get("/session").json() == {"identity": "alice@example.com"}

    logout = env.client.post("/logout")
    assert logout.status_code == 204
    assert SESSION_COOKIE not in env.client.cookies
    assert env.client.get("/session").status_code == 401


def test_session_rejects_cookies_it_did_not_issue(env):
    forged = session.issue(Ed25519PrivateKey.generate(), "alice@example.com", 300)
    for value in ("garbage", forged, _token(env, now=time.time() - 3600)):
        env.client.cookies.set(SESSION_COOKIE, value)
        assert env.client.get("/session").status_code == 401


def test_cli_login_hands_the_token_to_loopback(env):
    state = _start_login(env.client, cli_port=53682)
    response = env.client.get("/callback", params={"code": "good-code", "state": state})
    assert response.status_code == 302
    location = urlsplit(response.headers["location"])
    assert (location.scheme, location.netloc, location.path) == (
        "http",
        "127.0.0.1:53682",
        "/callback",
    )
    token = parse_qs(location.query)["token"][0]
    assert session.verify(env.session_key.public_key(), token) == "alice@example.com"
    assert SESSION_COOKIE not in env.client.cookies


def test_login_rejects_ports_outside_the_unprivileged_range(env):
    for port in (0, 80, 65536):
        assert env.client.get("/login", params={"cli_port": port}).status_code == 422


def test_callback_requires_the_state_this_browser_was_given(env):
    state = _start_login(env.client)

    for params in (
        {"code": "good-code", "state": "someone-elses-state"},
        {"code": "good-code"},
        {"state": state},
        {"error": "access_denied", "state": state},
    ):
        assert env.client.get("/callback", params=params).status_code == 400

    # The right state, but from a browser that never started this login.
    env.client.cookies.clear()
    response = env.client.get("/callback", params={"code": "good-code", "state": state})
    assert response.status_code == 400


def test_callback_refuses_a_tampered_port(env):
    state = _start_login(env.client)
    for port in ("80", "99999", "abc"):
        env.client.cookies.set(STATE_COOKIE, f"{state}:{port}")
        response = env.client.get("/callback", params={"code": "good-code", "state": state})
        assert response.status_code == 400


def test_login_needs_a_verified_primary_email(env):
    for emails in (
        [{"email": "alice@example.com", "primary": True, "verified": False}],
        # A verified secondary address does not stand in for the primary.
        [
            {"email": "alice@example.com", "primary": True, "verified": False},
            {"email": "other@example.com", "primary": False, "verified": True},
        ],
        [],
    ):
        env.github.emails = emails
        state = _start_login(env.client)
        response = env.client.get("/callback", params={"code": "good-code", "state": state})
        assert response.status_code == 403
        assert SESSION_COOKIE not in env.client.cookies


def test_github_failures_do_not_log_anyone_in(env):
    state = _start_login(env.client)
    response = env.client.get("/callback", params={"code": "stolen-code", "state": state})
    assert response.status_code == 502

    env.github.emails = {"message": "not a list"}
    response = env.client.get("/callback", params={"code": "good-code", "state": state})
    assert response.status_code == 502

    env.github.down = True
    response = env.client.get("/callback", params={"code": "good-code", "state": state})
    assert response.status_code == 502
    assert SESSION_COOKIE not in env.client.cookies


def test_cert_requires_a_valid_session(env):
    other_key = Ed25519PrivateKey.generate()
    expired = _token(env, now=time.time() - 301)

    for headers in (
        {},
        {"Authorization": "Bearer"},
        {"Authorization": "Bearer not-a-token"},
        {"Authorization": f"Basic {_token(env)}"},
        _bearer(expired),
        _bearer(session.issue(other_key, "alice@example.com", 300)),
        # The ICA key is not a session key.
        _bearer(session.issue(env.ica_key, "alice@example.com", 300)),
    ):
        response = env.client.post("/cert", json={}, headers=headers)
        assert response.status_code == 401

    # The session cookie is for the browser; it does not authorise /cert.
    env.client.cookies.set(SESSION_COOKIE, _token(env))
    assert env.client.post("/cert", json={}).status_code == 401


def test_cert_issues_tags_for_the_token_subject_only(env):
    # Asking for someone else's identity in the body changes nothing.
    response = env.client.post(
        "/cert",
        json={"indices": [2], "identity": "bob@example.com", "email": "bob@example.com"},
        headers=_bearer(_token(env)),
    )
    assert response.status_code == 200
    body = response.json()
    assert body["identity"] == "alice@example.com"
    assert set(body["tags"]) == {"2"}

    tag = body["tags"]["2"]
    u_bytes = bytes.fromhex(tag["u"])
    assert pr.ed25519_verify(env.ica_key.public_key(), u_bytes, bytes.fromhex(tag["sigma"]))

    # u_i = H(alice) * g1^{td_i}
    td_i = pr.deserialize_Zp(bytes.fromhex(tag["td"]))
    expected = pr.add_G1(pr.hash_to_G1(b"alice@example.com"), pr.scalar_mult_G1(pr.G1, td_i))
    assert pr.eq_G1(pr.deserialize_G1(u_bytes), expected)


def test_cert_defaults_to_every_authority_and_validates_indices(env):
    headers = _bearer(_token(env))
    for body in ({}, None):
        response = env.client.post("/cert", json=body, headers=headers)
        assert set(response.json()["tags"]) == {"1", "2", "3"}

    for indices in ([], [0], [4], [1, 1], [-1, 2]):
        response = env.client.post("/cert", json={"indices": indices}, headers=headers)
        assert response.status_code == 400


def test_tags_from_a_login_yield_a_working_private_key(env):
    setup = tb.kgc_setup(3, 2)
    envelope = hybrid.encrypt_bytes(setup.pk, b"alice@example.com", b"for alice")

    state = _start_login(env.client)
    env.client.get("/callback", params={"code": "good-code", "state": state})
    token = env.client.cookies[SESSION_COOKIE]

    body = env.client.post("/cert", json={"indices": [1, 3]}, headers=_bearer(token)).json()
    gamma, td = {}, {}
    for index, tag in body["tags"].items():
        u_i = pr.deserialize_G1(bytes.fromhex(tag["u"]))
        gamma[int(index)] = tb.CertTag(u_i=u_i, sigma_i=bytes.fromhex(tag["sigma"]))
        td[int(index)] = pr.deserialize_Zp(bytes.fromhex(tag["td"]))

    vk_ica = env.ica_key.public_key()
    shares = [tb.issue_key(setup, i, gamma[i], vk_ica) for i in gamma]
    sk_ID = tb.obtain_key(setup.pk, setup.vk, setup.wk, gamma, shares, td, setup.k)
    assert sk_ID is not None
    assert hybrid.decrypt_bytes(sk_ID, envelope) == b"for alice"


def test_settings_from_env(tmp_path, monkeypatch):
    raw = serialization.Encoding.Raw
    keys = {name: Ed25519PrivateKey.generate() for name in ("ica", "session")}
    for name, key in keys.items():
        private = key.private_bytes(
            raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
        )
        (tmp_path / f"{name}.key").write_text(private.hex() + "\n", "ascii")
    (tmp_path / "github-client-secret").write_text(CLIENT_SECRET + "\n", "ascii")

    monkeypatch.setenv("ICA_KEY_FILE", str(tmp_path / "ica.key"))
    monkeypatch.setenv("SESSION_KEY_FILE", str(tmp_path / "session.key"))
    monkeypatch.setenv("GITHUB_CLIENT_ID", CLIENT_ID)
    monkeypatch.setenv("GITHUB_CLIENT_SECRET_FILE", str(tmp_path / "github-client-secret"))
    monkeypatch.setenv("PUBLIC_URL", PUBLIC_URL + "/")
    monkeypatch.setenv("AUTHORITY_COUNT", "3")
    monkeypatch.setenv("GITHUB_WEB_URL", "http://oauth-stub:8080/")

    settings = Settings.from_env()
    public = serialization.PublicFormat.Raw
    for name, loaded in (("ica", settings.ica_key), ("session", settings.session_key)):
        assert loaded.public_key().public_bytes(raw, public) == (
            keys[name].public_key().public_bytes(raw, public)
        )
    assert settings.github.client_secret == CLIENT_SECRET
    assert settings.github.web_url == "http://oauth-stub:8080"
    assert settings.github.api_url == "https://api.github.com"
    assert settings.public_url == PUBLIC_URL
    assert settings.authority_count == 3

    monkeypatch.setenv("AUTHORITY_COUNT", "0")
    with pytest.raises(ValueError):
        Settings.from_env()
