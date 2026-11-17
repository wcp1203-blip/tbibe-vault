"""End to end over real HTTP: dealer -> encrypt -> ICA tags -> key
authorities -> combine -> decrypt, including authority failures.

The ICA runs in-process here (`tb.ica_cert`); the identity service that
will play that role arrives in a later phase.
"""

from __future__ import annotations

import pytest
from servers import RunningServer

from client import keys
from services import dealer
from services.authority.app import Settings, create_app
from tbibe import hybrid
from tbibe import primitives as pr
from tbibe import scheme as tb

N, K = 4, 2
ALICE = b"alice@example.com"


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


@pytest.fixture
def silent_url():
    """An address that accepts the connection and then never answers, like
    an authority whose process hangs or whose replies are lost."""
    import socket

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(16)  # never accepted: the client connects, then waits
    yield f"http://127.0.0.1:{listener.getsockname()[1]}"
    listener.close()


def test_a_silent_authority_does_not_hold_up_the_key(deployment, silent_url):
    import time

    public, ik, _, servers = deployment
    envelope = hybrid.encrypt_bytes(public.pk, ALICE, b"no waiting")
    gamma, td = tb.ica_cert(ALICE, list(servers), ik)
    endpoints = {**_endpoints(servers), 4: silent_url}

    started = time.monotonic()
    sk_alice = keys.obtain_key(public, endpoints, gamma, td, timeout=10)
    assert time.monotonic() - started < 5, "waited for the silent authority"
    assert hybrid.decrypt_bytes(sk_alice, envelope) == b"no waiting"


def test_a_wrong_share_is_passed_over_for_the_next_one(deployment, silent_url):
    public, ik, vk, servers = deployment
    envelope = hybrid.encrypt_bytes(public.pk, ALICE, b"next one")
    gamma, td = tb.ica_cert(ALICE, list(servers), ik)

    rogue = RunningServer(create_app(Settings(index=1, sk_share=123456789, vk_ica=vk)))
    try:
        # Authority 1 answers wrongly and 2 never answers: 3 and 4 make K = 2.
        endpoints = {**_endpoints(servers), 1: rogue.url, 2: silent_url}
        sk_alice = keys.obtain_key(public, endpoints, gamma, td, timeout=10)
        assert hybrid.decrypt_bytes(sk_alice, envelope) == b"next one"
    finally:
        rogue.stop()


def test_below_the_threshold_it_waits_for_every_authority_then_refuses(
    deployment, silent_url
):
    import time

    public, ik, _, servers = deployment
    gamma, td = tb.ica_cert(ALICE, list(servers), ik)
    for i in (2, 3):
        servers[i].stop()
    endpoints = {**_endpoints(servers), 4: silent_url}  # 1 valid share, K = 2

    started = time.monotonic()
    with pytest.raises(keys.KeyRetrievalError, match="fewer than 2 of 4"):
        keys.obtain_key(public, endpoints, gamma, td, timeout=1)
    assert time.monotonic() - started >= 1, "gave up before the silent authority timed out"


def test_only_k_shares_are_verified(deployment, monkeypatch):
    public, ik, _, servers = deployment
    gamma, td = tb.ica_cert(ALICE, list(servers), ik)
    calls = []
    real = tb.accept_share
    monkeypatch.setattr(tb, "accept_share", lambda *a: calls.append(a[5].index) or real(*a))

    keys.obtain_key(public, _endpoints(servers), gamma, td)
    assert len(calls) == K


def test_the_binding_check_runs_once_per_authority(deployment, monkeypatch):
    public, ik, _, servers = deployment
    checked = []
    real = tb.dual_commitment_check
    monkeypatch.setattr(
        tb, "dual_commitment_check", lambda pk, v, w: checked.append(v) or real(pk, v, w)
    )

    for _ in range(4):
        gamma, td = tb.ica_cert(ALICE, list(servers), ik)
        keys.obtain_key(public, _endpoints(servers), gamma, td)
    assert K <= len(checked) <= N
    assert len({pr.serialize_G2(v) for v in checked}) == len(checked)
