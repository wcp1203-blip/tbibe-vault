"""Session tokens: what verifies, and what must not."""

from __future__ import annotations

import base64
import json
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from services import session

KEY = Ed25519PrivateKey.generate()
VK = KEY.public_key()


def _b64(document: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(document).encode()).rstrip(b"=").decode()


def test_round_trip_normalises_the_email():
    token = session.issue(KEY, "  Alice@Example.com ", 60)
    assert session.verify(VK, token) == "alice@example.com"


def test_expiry():
    token = session.issue(KEY, "alice@example.com", 60, now=1000)
    assert session.verify(VK, token, now=1059) == "alice@example.com"
    assert session.verify(VK, token, now=1060) is None
    stale = session.issue(KEY, "alice@example.com", 60, now=time.time() - 61)
    assert session.verify(VK, stale) is None


def test_rejects_other_keys_and_tampering():
    token = session.issue(KEY, "alice@example.com", 60)
    header, payload, signature = token.split(".")

    assert session.verify(Ed25519PrivateKey.generate().public_key(), token) is None

    claims = {"sub": "bob@example.com", "iat": 0, "exp": 2**40}
    assert session.verify(VK, f"{header}.{_b64(claims)}.{signature}") is None

    # A different header is refused even when the signature covers it.
    other_header = _b64({"alg": "none", "typ": "JWT"})
    signed = base64.urlsafe_b64encode(KEY.sign(f"{other_header}.{payload}".encode())).decode()
    assert session.verify(VK, f"{other_header}.{payload}.{signed}") is None
    assert session.verify(VK, f"{other_header}.{payload}.") is None


def test_rejects_malformed_tokens():
    for token in ("", "a.b", "a.b.c.d", "....", "not a token", "é.é.é"):
        assert session.verify(VK, token) is None
