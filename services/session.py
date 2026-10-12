"""Session tokens: issued by the identity service, verified by the file API.

A token is a compact JWS with a fixed header (EdDSA) and three claims:

    sub   the holder's verified email, normalised
    iat   issued at, seconds since the epoch
    exp   expiry, seconds since the epoch

The session key is separate from the ICA key. The ICA key signs nothing but
blinded tags, so a signature made for a session can never be presented to a
key authority as a tag, whatever the token happens to contain.
"""

from __future__ import annotations

import base64
import json
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _json(document: dict) -> bytes:
    return json.dumps(document, separators=(",", ":")).encode()


_HEADER = _b64(_json({"alg": "EdDSA", "typ": "JWT"}))

# The cookie a browser carries the token in. The services share one origin
# behind the reverse proxy, so the identity service sets it and the file API
# reads it.
COOKIE = "session"


def normalise_email(email: str) -> str:
    """The form of an email used as a TB-IBE identity and as a token subject."""
    return email.strip().lower()


def issue(
    key: Ed25519PrivateKey, email: str, ttl_seconds: int, *, now: float | None = None
) -> str:
    issued_at = int(time.time() if now is None else now)
    claims = {"sub": normalise_email(email), "iat": issued_at, "exp": issued_at + ttl_seconds}
    signing_input = f"{_HEADER}.{_b64(_json(claims))}"
    return f"{signing_input}.{_b64(key.sign(signing_input.encode('ascii')))}"


def verify(public_key: Ed25519PublicKey, token: str, *, now: float | None = None) -> str | None:
    """The subject of a valid, unexpired token, or None.

    The header is compared against the one `issue` writes rather than
    parsed, so no other algorithm can be selected by the token."""
    try:
        header, payload, signature = token.split(".")
        if header != _HEADER:
            return None
        public_key.verify(_unb64(signature), f"{header}.{payload}".encode())
        claims = json.loads(_unb64(payload))
        subject, expires_at = claims["sub"], claims["exp"]
    except (ValueError, KeyError, TypeError, InvalidSignature):
        return None
    if not isinstance(subject, str) or not isinstance(expires_at, int):
        return None
    if (time.time() if now is None else now) >= expires_at:
        return None
    return subject


def verify_bearer(
    public_key: Ed25519PublicKey, authorization: str | None, *, now: float | None = None
) -> str | None:
    """The subject of the token in an `Authorization: Bearer` header, or None."""
    scheme, _, token = (authorization or "").partition(" ")
    if scheme.lower() != "bearer":
        return None
    return verify(public_key, token.strip(), now=now)
