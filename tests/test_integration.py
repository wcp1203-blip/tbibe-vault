"""End to end over real HTTP: dealer -> encrypt -> ICA tags -> key
authorities -> combine -> decrypt, including authority failures.

The ICA runs in-process here (`tb.ica_cert`); the identity service that
will play that role arrives in a later phase.
"""

from __future__ import annotations

import threading
import time

import pytest
import uvicorn
from fastapi import FastAPI

from client import keys
from services import dealer
from services.authority.app import Settings, create_app
from tbibe import hybrid
from tbibe import primitives as pr
from tbibe import scheme as tb

N, K = 4, 2
ALICE = b"alice@example.com"


class RunningServer:
    """A uvicorn server on an ephemeral localhost port, in a thread."""

    def __init__(self, app: FastAPI) -> None:
        config = uvicorn.Config(app, host="127.0.0.1", port=0, log_level="warning")
        self._server = uvicorn.Server(config)
        self._thread = threading.Thread(target=self._server.run, daemon=True)
        self._thread.start()
        deadline = time.monotonic() + 10
        while not self._server.started:
            if time.monotonic() > deadline:
                raise RuntimeError("authority did not start")
            time.sleep(0.01)
        port = self._server.servers[0].sockets[0].getsockname()[1]
        self.url = f"http://127.0.0.1:{port}"

    def stop(self) -> None:
        self._server.should_exit = True
        self._thread.join(timeout=10)


@pytest.fixture
def deployment(tmp_path):
    """N authorities started from the dealer's files, as a deployment would."""
    dealer.deal(N, K, tmp_path)
    public = keys.load_public(tmp_path / "public.json")
    ik, vk = tb.ica_setup()

    servers = {}
    for i in range(1, N + 1):
        share_hex = (tmp_path / f"authority-{i}.share").read_text("ascii").strip()
        sk_share = pr.deserialize_Zp(bytes.fromhex(share_hex))
        servers[i] = RunningServer(create_app(Settings(index=i, sk_share=sk_share, vk_ica=vk)))

    yield public, ik, vk, servers
    for server in servers.values():
        server.stop()


def _endpoints(servers) -> dict[int, str]:
    return {i: s.url for i, s in servers.items()}


def test_encrypt_retrieve_key_decrypt(deployment):
    public, ik, _, servers = deployment
    plaintext = b"quarterly report, for alice only"
    envelope = hybrid.encrypt_bytes(public.pk, ALICE, plaintext)

    gamma, td = tb.ica_cert(ALICE, list(servers), ik)
    sk_alice = keys.obtain_key(public, _endpoints(servers), gamma, td)
    assert hybrid.decrypt_bytes(sk_alice, envelope) == plaintext

    # Bob's key, obtained the same way, does not open Alice's file.
    gamma_bob, td_bob = tb.ica_cert(b"bob@example.com", list(servers), ik)
    sk_bob = keys.obtain_key(public, _endpoints(servers), gamma_bob, td_bob)
    with pytest.raises(hybrid.DecryptionError):
        hybrid.decrypt_bytes(sk_bob, envelope)


def test_survives_n_minus_k_failures_and_fails_below_threshold(deployment):
    public, ik, _, servers = deployment
    envelope = hybrid.encrypt_bytes(public.pk, ALICE, b"still readable")
    gamma, td = tb.ica_cert(ALICE, list(servers), ik)
    endpoints = _endpoints(servers)

    for i in (1, 3):  # N - K authorities go down
        servers[i].stop()
    sk_alice = keys.obtain_key(public, endpoints, gamma, td, timeout=3)
    assert hybrid.decrypt_bytes(sk_alice, envelope) == b"still readable"

    servers[2].stop()  # one more: K - 1 left
    with pytest.raises(keys.KeyRetrievalError):
        keys.obtain_key(public, endpoints, gamma, td, timeout=3)


def test_authority_with_a_wrong_share_is_ignored(deployment):
    public, ik, vk, servers = deployment
    envelope = hybrid.encrypt_bytes(public.pk, ALICE, b"robust")
    gamma, td = tb.ica_cert(ALICE, list(servers), ik)

    rogue = RunningServer(create_app(Settings(index=1, sk_share=123456789, vk_ica=vk)))
    try:
        endpoints = {**_endpoints(servers), 1: rogue.url}
        sk_alice = keys.obtain_key(public, endpoints, gamma, td)
        assert hybrid.decrypt_bytes(sk_alice, envelope) == b"robust"

        # With only the rogue and one honest authority, K = 2 is not met.
        with pytest.raises(keys.KeyRetrievalError):
            keys.obtain_key(public, {1: rogue.url, 2: servers[2].url}, gamma, td)
    finally:
        rogue.stop()


def test_tags_from_an_unknown_ica_get_no_key(deployment):
    public, _, _, servers = deployment
    impostor_ik, _ = tb.ica_setup()
    gamma, td = tb.ica_cert(ALICE, list(servers), impostor_ik)
    with pytest.raises(keys.KeyRetrievalError):
        keys.obtain_key(public, _endpoints(servers), gamma, td)


def test_too_few_endpoints_is_reported_before_any_request(deployment):
    public, ik, _, servers = deployment
    gamma, td = tb.ica_cert(ALICE, list(servers), ik)
    with pytest.raises(keys.KeyRetrievalError, match="threshold"):
        keys.obtain_key(public, {1: servers[1].url}, gamma, td)
