"""Hybrid encryption: TB-IBE wraps a per-file key, AES-256-GCM encrypts the
file body (ADR-001, decision 4).

`scheme.encrypt` takes a message in GT, so the file key is not encrypted
directly. A uniform GT element M = e(g1, g2)^s is sampled and IBE-encrypted,
and the AES key is HKDF-SHA256 of M's serialisation.

Envelope layout, all fixed-width except the body:

    magic (4) | C1 (96, G2) | C2 (576, GT) | nonce (12) | AES-GCM body + tag

The header (magic, C1, C2) is authenticated as AES-GCM associated data. A
key for another identity recovers a different M, hence a different AES key,
and the tag check fails -- so decryption needs no separate identity check.
"""

from __future__ import annotations

import secrets
from functools import lru_cache

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import primitives as pr
from . import scheme

MAGIC = b"TBV1"
NONCE_BYTES = 12
TAG_BYTES = 16
HEADER_BYTES = len(MAGIC) + pr.G2_BYTES + pr.GT_BYTES
MIN_ENVELOPE_BYTES = HEADER_BYTES + NONCE_BYTES + TAG_BYTES

_KDF_INFO = b"tbibe-vault/v1/file-key"


class DecryptionError(Exception):
    """The envelope is malformed, was tampered with, or the key is wrong."""


@lru_cache(maxsize=1)
def _gt_generator() -> pr.GTElement:
    return pr.pairing(pr.G1, pr.G2)


def _random_gt() -> pr.GTElement:
    return pr.pow_GT(_gt_generator(), 1 + secrets.randbelow(pr.curve_order - 1))


def _derive_key(M: pr.GTElement) -> bytes:
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_KDF_INFO)
    return hkdf.derive(pr.serialize_GT(M))


def encrypt_bytes(pk: scheme.PublicParams, identity: bytes, plaintext: bytes) -> bytes:
    """Encrypt `plaintext` to `identity`; returns the envelope."""
    M = _random_gt()
    ct = scheme.encrypt(pk, identity, M)
    header = MAGIC + pr.serialize_G2(ct.C1) + pr.serialize_GT(ct.C2)
    nonce = secrets.token_bytes(NONCE_BYTES)
    body = AESGCM(_derive_key(M)).encrypt(nonce, plaintext, header)
    return header + nonce + body


def decrypt_bytes(sk_ID: scheme.G1Point, envelope: bytes) -> bytes:
    """Recover the plaintext, or raise `DecryptionError`."""
    if len(envelope) < MIN_ENVELOPE_BYTES or envelope[: len(MAGIC)] != MAGIC:
        raise DecryptionError("not a TBV1 envelope")
    header = envelope[:HEADER_BYTES]
    c1_end = len(MAGIC) + pr.G2_BYTES
    try:
        C1 = pr.deserialize_G2(header[len(MAGIC):c1_end])
        C2 = pr.deserialize_GT(header[c1_end:])
    except Exception as exc:  # py_ecc raises several types on bad encodings
        raise DecryptionError("malformed IBE ciphertext") from exc
    if not pr.in_subgroup_G2(C1):
        raise DecryptionError("C1 is not in the prime-order subgroup")

    M = scheme.decrypt(sk_ID, scheme.Ciphertext(C1=C1, C2=C2))
    nonce = envelope[HEADER_BYTES:HEADER_BYTES + NONCE_BYTES]
    body = envelope[HEADER_BYTES + NONCE_BYTES:]
    try:
        return AESGCM(_derive_key(M)).decrypt(nonce, body, header)
    except InvalidTag as exc:
        raise DecryptionError("wrong key or tampered envelope") from exc
