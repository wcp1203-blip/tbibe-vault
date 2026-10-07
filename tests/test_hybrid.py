"""Hybrid encryption: round trip, wrong key, tampering, malformed input."""

from __future__ import annotations

import pytest

from tbibe import hybrid
from tbibe import primitives as pr
from tbibe import scheme as tb


@pytest.fixture(scope="module")
def env():
    setup = tb.kgc_setup(3, 2)
    ik, vk = tb.ica_setup()

    def key_for(identity: bytes):
        gamma, td = tb.ica_cert(identity, [1, 2], ik)
        responses = [tb.issue_key(setup, i, gamma[i], vk) for i in (1, 2)]
        return tb.obtain_key(setup.pk, setup.vk, setup.wk, gamma, responses, td, setup.k)

    return setup, key_for(b"alice@example.com"), key_for(b"bob@example.com")


@pytest.mark.parametrize(
    "plaintext",
    [b"", b"x", b"hello vault", bytes(range(256)) * 400],
    ids=["empty", "one-byte", "short", "100KiB"],
)
def test_round_trip(env, plaintext):
    setup, sk_alice, _ = env
    envelope = hybrid.encrypt_bytes(setup.pk, b"alice@example.com", plaintext)
    assert len(envelope) == hybrid.MIN_ENVELOPE_BYTES + len(plaintext)
    assert hybrid.decrypt_bytes(sk_alice, envelope) == plaintext


def test_encryption_is_randomised(env):
    setup, _, _ = env
    a = hybrid.encrypt_bytes(setup.pk, b"alice@example.com", b"same")
    b = hybrid.encrypt_bytes(setup.pk, b"alice@example.com", b"same")
    assert a != b


def test_key_for_another_identity_is_rejected(env):
    setup, _, sk_bob = env
    envelope = hybrid.encrypt_bytes(setup.pk, b"alice@example.com", b"for alice only")
    with pytest.raises(hybrid.DecryptionError):
        hybrid.decrypt_bytes(sk_bob, envelope)


def test_tampering_is_rejected(env):
    setup, sk_alice, _ = env
    envelope = hybrid.encrypt_bytes(setup.pk, b"alice@example.com", b"integrity matters")
    c2_offset = len(hybrid.MAGIC) + pr.G2_BYTES
    for offset in (c2_offset + 47, hybrid.HEADER_BYTES, hybrid.HEADER_BYTES + 12, -1):
        tampered = bytearray(envelope)
        tampered[offset] ^= 0x01
        with pytest.raises(hybrid.DecryptionError):
            hybrid.decrypt_bytes(sk_alice, bytes(tampered))


def test_malformed_envelopes_are_rejected(env):
    setup, sk_alice, _ = env
    envelope = hybrid.encrypt_bytes(setup.pk, b"alice@example.com", b"payload")
    bad_c1 = envelope[:4] + b"\xff" * pr.G2_BYTES + envelope[4 + pr.G2_BYTES:]
    for bad in (b"", b"TBV1", b"XXXX" + envelope[4:], envelope[:-10][:700], bad_c1):
        with pytest.raises(hybrid.DecryptionError):
            hybrid.decrypt_bytes(sk_alice, bad)
