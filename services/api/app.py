"""File API: stores and serves encrypted envelopes.

    GET  /healthz
    POST /files          body: a TBV1 envelope; header X-Recipient: the
                         recipient's identity. Returns the file id.
    GET  /files          header X-Recipient -> that recipient's files
    GET  /files/{id}     the envelope

This service handles ciphertext and metadata only (ADR-001, decision 1): it
never sees a key share, a private key, or a plaintext. The recipient travels
in a header rather than the URL so it stays out of access logs, and only its
hash is used in storage keys.

There is no authentication yet -- anyone can upload, list and download.
Downloads are ciphertext, so confidentiality does not depend on it, but
metadata does; the identity service adds it in a later phase.
"""

from __future__ import annotations

import hashlib
import os
import re
import secrets
from dataclasses import dataclass
from datetime import datetime

from fastapi import FastAPI, Header, HTTPException, Request, Response
from pydantic import BaseModel

from tbibe import hybrid

from .storage import S3Storage, Storage

DEFAULT_MAX_UPLOAD_BYTES = 50 * 1024 * 1024
_ID_PATTERN = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class Settings:
    storage: Storage
    max_upload_bytes: int = DEFAULT_MAX_UPLOAD_BYTES

    @classmethod
    def from_env(cls) -> Settings:
        """S3_BUCKET, S3_ENDPOINT_URL and optionally MAX_UPLOAD_BYTES."""
        storage = S3Storage(os.environ["S3_BUCKET"], os.environ.get("S3_ENDPOINT_URL"))
        storage.ensure_bucket()
        limit = int(os.environ.get("MAX_UPLOAD_BYTES", DEFAULT_MAX_UPLOAD_BYTES))
        return cls(storage=storage, max_upload_bytes=limit)


class FileInfo(BaseModel):
    id: str
    size: int
    uploaded_at: datetime


def _recipient_prefix(recipient: str) -> str:
    """32 hex chars identifying a recipient in storage keys and file ids."""
    normalised = recipient.strip().lower()
    if not normalised:
        raise HTTPException(status_code=400, detail="X-Recipient must not be empty")
    return hashlib.sha256(normalised.encode()).hexdigest()[:32]


def _key(file_id: str) -> str:
    return f"{file_id[:32]}/{file_id[32:]}"


async def _read_limited(request: Request, limit: int) -> bytes:
    declared = request.headers.get("content-length")
    if declared is not None and declared.isdigit() and int(declared) > limit:
        raise HTTPException(status_code=413, detail="upload too large")
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > limit:
            raise HTTPException(status_code=413, detail="upload too large")
        chunks.append(chunk)
    return b"".join(chunks)


def create_app(settings: Settings) -> FastAPI:
    app = FastAPI(title="TB-IBE Vault file API")
    storage = settings.storage

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/files", status_code=201)
    async def upload(request: Request, x_recipient: str = Header()) -> FileInfo:
        prefix = _recipient_prefix(x_recipient)
        envelope = await _read_limited(request, settings.max_upload_bytes)
        if len(envelope) < hybrid.MIN_ENVELOPE_BYTES or not envelope.startswith(hybrid.MAGIC):
            raise HTTPException(status_code=400, detail="body is not a TBV1 envelope")
        file_id = prefix + secrets.token_hex(16)
        storage.put(_key(file_id), envelope)
        info = next(o for o in storage.list(_key(file_id)) if o.key == _key(file_id))
        return FileInfo(id=file_id, size=info.size, uploaded_at=info.last_modified)

    @app.get("/files")
    def list_files(x_recipient: str = Header()) -> list[FileInfo]:
        prefix = _recipient_prefix(x_recipient)
        objects = sorted(storage.list(prefix + "/"), key=lambda o: o.last_modified)
        return [
            FileInfo(id=o.key.replace("/", ""), size=o.size, uploaded_at=o.last_modified)
            for o in objects
        ]

    @app.get("/files/{file_id}")
    def download(file_id: str) -> Response:
        envelope = storage.get(_key(file_id)) if _ID_PATTERN.fullmatch(file_id) else None
        if envelope is None:
            raise HTTPException(status_code=404, detail="no such file")
        return Response(content=envelope, media_type="application/octet-stream")

    return app


def app_from_env() -> FastAPI:
    """Factory for `uvicorn services.api.app:app_from_env --factory`."""
    return create_app(Settings.from_env())
