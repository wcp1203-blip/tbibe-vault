"""Smoke test against the running stack, entirely over HTTPS.

    python deploy/smoke_test.py compose      # docker compose stack
    python deploy/smoke_test.py kind         # kind cluster
    python deploy/smoke_test.py kind --base https://HOST:PORT

Both stacks answer at https://localhost:8443 by default; what differs is
where their key material is (`deploy/compose/secrets/` or
`deploy/k8s/secrets/`): the test reads the public parameters and the TLS
certificate from there, nothing secret.

Two users sign in through the identity service, one sends the other a file,
and the recipient lists it, gets their key from the authorities and decrypts
it -- all with the same client code the `tbibe-vault` command uses. The
recipient then signs in as a browser would and reads the same list through
the web frontend's requests. Nothing here holds a signing key: tokens and
tags come from the identity service.

Signing in needs the simulated OAuth provider (`compose/fake_github.py`),
which is what each stack's `setup.py` configures unless it was given a real
GitHub OAuth App.
"""

from __future__ import annotations

import argparse
import secrets
import sys
import threading
import time
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.parse import parse_qs, urljoin, urlsplit

import httpx

from client import keys, vault
from client.login import receive_token
from services import session
from services.auth.app import STATE_COOKIE

HERE = Path(__file__).resolve().parent
STACK_SECRETS = {"compose": HERE / "compose" / "secrets", "kind": HERE / "k8s" / "secrets"}
DEFAULT_BASE = "https://localhost:8443"
FAKE_PROVIDER_PATH = "/fake-github/"


def _finish_login(config: vault.Config, name: str, login_url: str) -> httpx.Response:
    """Play the browser from `login_url` to the identity service's final
    redirect, signing in as <name>@example.com on the simulated provider's
    page, reached through the stack's entry point as a browser would."""
    to_provider = httpx.get(login_url, verify=config.verify)
    page_url = urljoin(login_url, to_provider.headers["location"])
    if not urlsplit(page_url).path.startswith(FAKE_PROVIDER_PATH):
        raise RuntimeError(f"the stack signs in through {page_url}, not the simulated provider")
    cookie = SimpleCookie(to_provider.headers["set-cookie"])[STATE_COOKIE].value
    query = parse_qs(urlsplit(page_url).query)

    page = httpx.get(page_url, verify=config.verify)
    if page.status_code != 200:
        raise RuntimeError(f"sign-in page: {page.status_code} {page.text[:200]}")
    signed_in = httpx.post(
        page_url,
        data={"name": name, "redirect_uri": query["redirect_uri"][0], "state": query["state"][0]},
        verify=config.verify,
    )
    if signed_in.status_code != 303:
        raise RuntimeError(f"sign-in page refused {name}: {signed_in.status_code}")
    back = parse_qs(urlsplit(signed_in.headers["location"]).query)
    callback = httpx.get(
        f"{config.auth_url}/callback",
        params={"code": back["code"][0], "state": back["state"][0]},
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


def _check_web(config: vault.Config, base: str, name: str, expected_file_id: str) -> None:
    """The frontend is served, and its requests work on the session cookie."""
    with httpx.Client(base_url=base, verify=config.verify, timeout=30) as http:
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


def run(base: str, secrets_dir: Path) -> None:
    public = keys.load_public(secrets_dir / "public.json")
    config = vault.Config(
        auth_url=f"{base}/auth",
        api_url=f"{base}/api",
        authorities={i: f"{base}/authority/{i}" for i in range(1, public.n + 1)},
        public=public,
        verify=str(secrets_dir / "tls.crt"),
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

    _check_web(config, base, "alice", sent["id"])
    print("alice sees the file through the web frontend's requests")

    with httpx.Client(base_url=base, verify=config.verify, timeout=30) as http:
        anonymous = http.post("/api/files", content=b"", headers={"X-Recipient": "a@example.com"})
        assert anonymous.status_code == 401, f"expected 401, got {anonymous.status_code}"
        no_token = http.post("/auth/cert")
        assert no_token.status_code == 401, f"expected 401, got {no_token.status_code}"
        oversized = http.post("/authority/1/extract", content=bytes(64 * 1024))
        assert oversized.status_code == 413, f"expected 413, got {oversized.status_code}"
        _check_no_metrics(http, public.n)

    print("smoke test passed")


def _check_no_metrics(http: httpx.Client, n: int) -> None:
    """No service's /metrics is reachable through the entry point (#48)."""
    paths = ["/metrics", "/auth/metrics", "/api/metrics"]
    paths += [f"/authority/{i}/metrics" for i in range(1, n + 1)]
    for path in paths:
        response = http.get(path)
        assert response.status_code in (403, 404), f"{path} answered {response.status_code}"
        assert "http_requests_total" not in response.text, f"{path} served metrics"
    print(f"no /metrics from outside ({len(paths)} paths: 403 or 404)")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("stack", choices=sorted(STACK_SECRETS), help="whose key material to use")
    parser.add_argument(
        "--base", default=DEFAULT_BASE, help=f"entry point (default {DEFAULT_BASE})"
    )
    args = parser.parse_args()
    run(args.base.rstrip("/"), STACK_SECRETS[args.stack])


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        sys.exit(f"smoke test FAILED: {exc!r}")
