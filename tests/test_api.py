"""File API: upload, list, download, and what it refuses."""

from __future__ import annotations

import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from services import session
from services.api.app import Settings, create_app
from services.api.storage import MemoryStorage
from tbibe import hybrid

SESSION_KEY = Ed25519PrivateKey.generate()


def _signed_in(email: str, key: Ed25519PrivateKey = SESSION_KEY, **issue_args) -> dict[str, str]:
    token = session.issue(key, email, 60, **issue_args)
    return {"Authorization": f"Bearer {token}"}


ALICE = _signed_in("alice@example.com")
BOB = _signed_in("bob@example.com")
TO_ALICE = {"X-Recipient": "alice@example.com"}
TO_BOB = {"X-Recipient": "bob@example.com"}


def _envelope(body: bytes = b"ciphertext") -> bytes:
    """Shaped like a TBV1 envelope; the API never looks inside one."""
    return hybrid.MAGIC + bytes(hybrid.MIN_ENVELOPE_BYTES - len(hybrid.MAGIC)) + body


@pytest.fixture
def client():
    settings = Settings(
        storage=MemoryStorage(),
        session_public_key=SESSION_KEY.public_key(),
        max_upload_bytes=4096,
    )
    return TestClient(create_app(settings))


def test_healthz(client):
    assert client.get("/healthz").json() == {"status": "ok"}


class _Unreachable(MemoryStorage):
    def __init__(self) -> None:
        super().__init__()
        self.down = True

    def check(self) -> None:
        if self.down:
            raise ConnectionError("storage unreachable")


def test_not_ready_while_storage_is_down_but_still_alive():
    storage = _Unreachable()
    settings = Settings(storage=storage, session_public_key=SESSION_KEY.public_key())
    client = TestClient(create_app(settings))

    assert client.get("/readyz").status_code == 503
    assert client.get("/healthz").status_code == 200

    storage.down = False
    response = client.get("/readyz")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_upload_then_download(client):
    envelope = _envelope(b"hello")
    response = client.post("/files", content=envelope, headers=BOB | TO_ALICE)
    assert response.status_code == 201
    info = response.json()
    assert info["size"] == len(envelope)

    download = client.get(f"/files/{info['id']}", headers=ALICE)
    assert download.status_code == 200
    assert download.content == envelope
    assert download.headers["content-type"] == "application/octet-stream"


def test_listing_is_per_recipient_and_ignores_case(client):
    to_alice_mixed_case = {"X-Recipient": " Alice@Example.com "}
    first = client.post("/files", content=_envelope(b"1"), headers=BOB | TO_ALICE).json()
    second = client.post(
        "/files", content=_envelope(b"22"), headers=BOB | to_alice_mixed_case
    ).json()
    client.post("/files", content=_envelope(b"333"), headers=ALICE | TO_BOB)

    assert {f["id"] for f in client.get("/files", headers=ALICE).json()} == {
        first["id"],
        second["id"],
    }
    assert len(client.get("/files", headers=BOB).json()) == 1
    assert client.get("/files", headers=_signed_in("carol@example.com")).json() == []


def test_listing_takes_the_recipient_from_the_token_not_the_header(client):
    client.post("/files", content=_envelope(), headers=BOB | TO_ALICE)
    assert client.get("/files", headers=BOB | TO_ALICE).json() == []


def test_only_the_recipient_can_download(client):
    info = client.post("/files", content=_envelope(), headers=BOB | TO_ALICE).json()
    # The uploader is not the recipient, and sees it as missing.
    assert client.get(f"/files/{info['id']}", headers=BOB).status_code == 404
    assert client.get(f"/files/{info['id']}", headers=BOB | TO_ALICE).status_code == 404
    assert client.get(f"/files/{info['id']}", headers=ALICE).status_code == 200


def test_every_files_route_needs_a_valid_token(client):
    file_id = client.post("/files", content=_envelope(), headers=ALICE | TO_ALICE).json()["id"]
    other_key = _signed_in("alice@example.com", key=Ed25519PrivateKey.generate())
    expired = _signed_in("alice@example.com", now=time.time() - 3600)
    not_bearer = {"Authorization": ALICE["Authorization"].replace("Bearer", "Basic")}

    for headers in ({}, other_key, expired, not_bearer, {"Authorization": "Bearer garbage"}):
        upload = client.post("/files", content=_envelope(), headers=headers | TO_ALICE)
        for response in (
            upload,
            client.get("/files", headers=headers | TO_ALICE),
            client.get(f"/files/{file_id}", headers=headers),
        ):
            assert response.status_code == 401
            assert response.headers["www-authenticate"] == "Bearer"
    assert len(client.get("/files", headers=ALICE).json()) == 1


def test_recipient_is_not_stored_in_the_clear(client):
    info = client.post("/files", content=_envelope(), headers=BOB | TO_ALICE).json()
    assert "alice" not in info["id"]
    assert len(info["id"]) == 64


def test_rejects_bodies_that_are_not_envelopes(client):
    for body in (b"", b"plain text", hybrid.MAGIC, b"XXXX" + _envelope()[4:]):
        assert client.post("/files", content=body, headers=ALICE | TO_ALICE).status_code == 400


def test_rejects_oversized_uploads(client):
    too_big = _envelope(bytes(4096))
    headers = ALICE | TO_ALICE
    assert client.post("/files", content=too_big, headers=headers).status_code == 413

    def chunks():  # no Content-Length: the limit must hold while streaming
        yield too_big[:2048]
        yield too_big[2048:]

    assert client.post("/files", content=chunks(), headers=headers).status_code == 413


def test_upload_requires_a_recipient(client):
    assert client.post("/files", content=_envelope(), headers=ALICE).status_code == 422
    blank = ALICE | {"X-Recipient": "  "}
    assert client.post("/files", content=_envelope(), headers=blank).status_code == 400


def test_unknown_or_malformed_ids_are_not_found(client):
    for file_id in ("0" * 64, "abc", "A" * 64, "..%2f" * 8):
        assert client.get(f"/files/{file_id}", headers=ALICE).status_code == 404


def test_the_session_cookie_reads_but_does_not_upload(client):
    info = client.post("/files", content=_envelope(), headers=BOB | TO_ALICE).json()
    token = ALICE["Authorization"].removeprefix("Bearer ")

    client.cookies.set(session.COOKIE, token)
    assert [f["id"] for f in client.get("/files").json()] == [info["id"]]
    assert client.get(f"/files/{info['id']}").status_code == 200
    # A cross-site form could make a browser send this; it must not count.
    assert client.post("/files", content=_envelope(), headers=TO_BOB).status_code == 401

    # A bad Authorization header is not rescued by a good cookie.
    assert client.get("/files", headers={"Authorization": "Bearer garbage"}).status_code == 401

    client.cookies.set(session.COOKIE, "garbage")
    assert client.get("/files").status_code == 401
