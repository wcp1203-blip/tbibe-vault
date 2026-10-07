"""File API: upload, list, download, and what it refuses."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from services.api.app import Settings, create_app
from services.api.storage import MemoryStorage
from tbibe import hybrid

ALICE = {"X-Recipient": "alice@example.com"}
BOB = {"X-Recipient": "bob@example.com"}


def _envelope(body: bytes = b"ciphertext") -> bytes:
    """Shaped like a TBV1 envelope; the API never looks inside one."""
    return hybrid.MAGIC + bytes(hybrid.MIN_ENVELOPE_BYTES - len(hybrid.MAGIC)) + body


@pytest.fixture
def client():
    settings = Settings(storage=MemoryStorage(), max_upload_bytes=4096)
    return TestClient(create_app(settings))


def test_healthz(client):
    assert client.get("/healthz").json() == {"status": "ok"}


def test_upload_then_download(client):
    envelope = _envelope(b"hello")
    response = client.post("/files", content=envelope, headers=ALICE)
    assert response.status_code == 201
    info = response.json()
    assert info["size"] == len(envelope)

    download = client.get(f"/files/{info['id']}")
    assert download.status_code == 200
    assert download.content == envelope
    assert download.headers["content-type"] == "application/octet-stream"


def test_listing_is_per_recipient_and_ignores_case(client):
    first = client.post("/files", content=_envelope(b"1"), headers=ALICE).json()
    second = client.post("/files", content=_envelope(b"22"), headers=ALICE).json()
    client.post("/files", content=_envelope(b"333"), headers=BOB)

    listed = client.get("/files", headers={"X-Recipient": " Alice@Example.com "}).json()
    assert {f["id"] for f in listed} == {first["id"], second["id"]}
    assert len(client.get("/files", headers=BOB).json()) == 1
    assert client.get("/files", headers={"X-Recipient": "carol@example.com"}).json() == []


def test_recipient_is_not_stored_in_the_clear(client):
    info = client.post("/files", content=_envelope(), headers=ALICE).json()
    assert "alice" not in info["id"]
    assert len(info["id"]) == 64


def test_rejects_bodies_that_are_not_envelopes(client):
    for body in (b"", b"plain text", hybrid.MAGIC, b"XXXX" + _envelope()[4:]):
        assert client.post("/files", content=body, headers=ALICE).status_code == 400


def test_rejects_oversized_uploads(client):
    too_big = _envelope(bytes(4096))
    assert client.post("/files", content=too_big, headers=ALICE).status_code == 413

    def chunks():  # no Content-Length: the limit must hold while streaming
        yield too_big[:2048]
        yield too_big[2048:]

    assert client.post("/files", content=chunks(), headers=ALICE).status_code == 413


def test_requires_a_recipient(client):
    assert client.post("/files", content=_envelope()).status_code == 422
    blank = {"X-Recipient": "  "}
    assert client.post("/files", content=_envelope(), headers=blank).status_code == 400
    assert client.get("/files").status_code == 422


def test_unknown_or_malformed_ids_are_not_found(client):
    for file_id in ("0" * 64, "abc", "A" * 64, "..%2f" * 8):
        assert client.get(f"/files/{file_id}").status_code == 404
