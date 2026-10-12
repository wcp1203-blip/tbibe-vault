"""Smoke test against the running compose stack, entirely over HTTPS.

    python deploy/compose/smoke_test.py

Two users sign in through the identity service, one sends the other a file,
and the recipient lists it, gets their key from the authorities and decrypts
it -- all with the same client code the `tbibe-vault` command uses. The
recipient then signs in as a browser would and reads the same list through
the web frontend's requests. Nothing here holds a signing key: tokens and
tags come from the identity service.

Signing in needs the simulated OAuth provider (`fake_github.py`), which is
what `setup.py` configures unless it was given a real GitHub OAuth App.
"""

from __future__ import annotations

import secrets
import sys
import threading
import time
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx

from client import keys, vault
from client.login import receive_token
from services import session
from services.auth.app import STATE_COOKIE

HERE = Path(__file__).resolve().parent
SECRETS = HERE / "secrets"
BASE = "https://localhost:8443"
FAKE_PROVIDER_HOST = "fake-github"


def _finish_login(config: vault.Config, name: str, login_url: str) -> httpx.Response:
    """Play the browser from `login_url` to the identity service's final
    redirect, signing in as <name>@example.com."""
    to_provider = httpx.get(login_url, verify=config.verify)
    authorize = urlsplit(to_provider.headers["location"])
    if authorize.hostname != FAKE_PROVIDER_HOST:
        raise RuntimeError(
            f"the stack signs in through {authorize.hostname}, not the simulated provider"
        )
    # The simulated provider has no consent page to visit: its code for an
    # account is the account's name.
    state = parse_qs(authorize.query)["state"][0]
    cookie = SimpleCookie(to_provider.headers["set-cookie"])[STATE_COOKIE].value
    callback = httpx.get(
        f"{config.auth_url}/callback",
        params={"code": name, "state": state},
        headers={"Cookie": f"{STATE_COOKIE}={cookie}"},
        verify=config.verify,
    )
    if callback.status_code != 302:
        raise RuntimeError(f"sign-in as {name} refused: {callback.status_code} {callback.text}")
    return callback


def _sign_in(config: vault.Config, name: str) -> str:
    """A session token for <name>@example.com, obtained the way the CLI
    does, with this function playing the browser."""

    def browser(login_url: str) -> None:
        try:
            httpx.get(_finish_login(config, name, login_url).headers["location"])
        except Exception as exc:
            print(f"browser: {exc!r}")

    def open_browser(login_url: str) -> None:
        threading.Thread(target=browser, args=(login_url,), daemon=True).start()

    return receive_token(config.auth_url, open_browser=open_browser, timeout=30)


def _check_web(config: vault.Config, name: str, expected_file_id: str) -> None:
    """The frontend is served, and its requests work on the session cookie."""
    with httpx.Client(base_url=BASE, verify=config.verify, timeout=30) as http:
        page = http.get("/")
        assert page.status_code == 200 and "TB-IBE Vault" in page.text, "frontend is not served"
        assert "default-src 'self'" in page.headers.get("content-security-policy", "")
        for asset in ("/app.js", "/style.css"):
            assert http.get(asset).status_code == 200, f"{asset} is not served"
        assert http.get("/auth/session").status_code == 401

        landed = _finish_login(config, name, f"{config.auth_url}/login")
        assert landed.headers["location"] == "/", "browser login does not land on the frontend"
        # Two Set-Cookie headers come back: the session, and the spent state.
        issued = next(
            h for h in landed.headers.get_list("set-cookie") if h.startswith(session.COOKIE)
        )
        cookie = SimpleCookie(issued)[session.COOKIE].value
        as_browser = {"Cookie": f"{session.COOKIE}={cookie}"}

        who = http.get("/auth/session", headers=as_browser)
        assert who.json() == {"identity": f"{name}@example.com"}, who.text
        listed = http.get("/api/files", headers=as_browser)
        assert expected_file_id in {f["id"] for f in listed.json()}, "file is not listed"
        assert http.get(f"/api/files/{expected_file_id}", headers=as_browser).status_code == 200
        upload = http.post(
            "/api/files", content=b"", headers=as_browser | {"X-Recipient": "a@example.com"}
        )
        assert upload.status_code == 401, "the session cookie was accepted for an upload"


def main() -> None:
    public = keys.load_public(SECRETS / "public.json")
    config = vault.Config(
        auth_url=f"{BASE}/auth",
        api_url=f"{BASE}/api",
        authorities={i: f"{BASE}/authority/{i}" for i in range(1, public.n + 1)},
        public=public,
        verify=str(SECRETS / "tls.crt"),
    )
    plaintext = secrets.token_bytes(64 * 1024)

    alice, bob = _sign_in(config, "alice"), _sign_in(config, "bob")
    print("alice and bob signed in")

    sent = vault.send(config, bob, "alice@example.com", plaintext)
    print(f"bob sent alice {sent['size']} bytes as {sent['id'][:16]}...")
    assert sent["id"] in {f["id"] for f in vault.list_files(config, alice)}, "file is not listed"
    assert vault.list_files(config, bob) == [], "the sender can list the recipient's file"

    started = time.perf_counter()
    assert vault.receive(config, alice, sent["id"]) == plaintext, "plaintext mismatch"
    print(f"alice downloaded and decrypted it in {time.perf_counter() - started:.2f}s")

    try:
        vault.receive(config, bob, sent["id"])
    except vault.VaultError:
        pass
    else:
        raise AssertionError("someone other than the recipient downloaded the file")

    _check_web(config, "alice", sent["id"])
    print("alice sees the file through the web frontend's requests")

    with httpx.Client(base_url=BASE, verify=config.verify, timeout=30) as http:
        anonymous = http.post("/api/files", content=b"", headers={"X-Recipient": "a@example.com"})
        assert anonymous.status_code == 401, f"expected 401, got {anonymous.status_code}"
        no_token = http.post("/auth/cert")
        assert no_token.status_code == 401, f"expected 401, got {no_token.status_code}"
        oversized = http.post("/authority/1/extract", content=bytes(64 * 1024))
        assert oversized.status_code == 413, f"expected 413, got {oversized.status_code}"

    print("smoke test passed")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        sys.exit(f"smoke test FAILED: {exc!r}")
