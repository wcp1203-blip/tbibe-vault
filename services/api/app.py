"""File API: stores and serves encrypted envelopes.

    GET  /healthz        liveness: the process answers
    GET  /readyz         readiness: 503 while the object storage cannot be
                         reached, so no traffic is sent to this replica
    POST /files          body: a TBV1 envelope; header X-Recipient: the
                         recipient's identity. Returns the file id.
    GET  /files          the caller's own files
    GET  /files/{id}     the envelope, if it was sent to the caller

Every /files request needs a session token from the identity service, as
`Authorization: Bearer <token>`. The two GET routes also accept it in the
browser's session cookie; uploading does not, so no request a browser can be
tricked into sending changes anything (ADR-003, decision 5). Anyone signed in
may upload to any recipient; listing and downloading are limited to the
token's own email, so nothing a caller sends chooses whose files they see.

This service handles ciphertext and metadata only (ADR-001, decision 1): it
never sees a key share, a private key, or a plaintext. The recipient travels
in a header rather than the URL so it stays out of access logs, and only its
hash is used in storage keys.

Metrics (services/metrics.py) are served on their own port: besides the
request counts, the envelope bytes uploaded and downloaded, and object
storage errors by operation. None of them is labelled by caller or file.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import secrets
from dataclasses import dataclass
from datetime import datetime

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import Cookie, Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from services import session
from services.metrics import Metrics
from tbibe import hybrid

from .storage import ObjectInfo, S3Storage, Storage

log = logging.getLogger(__name__)

DEFAULT_MAX_UPLOAD_BYTES = 50 * 1024 * 1024
_ID_PATTERN = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class Settings:
    storage: Storage
    session_public_key: Ed25519PublicKey
    max_upload_bytes: int = DEFAULT_MAX_UPLOAD_BYTES

    @classmethod
    def from_env(cls) -> Settings:
        """S3_BUCKET, S3_ENDPOINT_URL, SESSION_PUBLIC_KEY (hex of the identity
        service's raw Ed25519 session public key) and optionally
        MAX_UPLOAD_BYTES."""
        session_public_key = Ed25519PublicKey.from_public_bytes(
            bytes.fromhex(os.environ["SESSION_PUBLIC_KEY"])
        )
        # The bucket is made by the first readiness check, not here, so the
        # service starts even while the storage is down (#33).
        storage = S3Storage(os.environ["S3_BUCKET"], os.environ.get("S3_ENDPOINT_URL"))
        limit = int(os.environ.get("MAX_UPLOAD_BYTES", DEFAULT_MAX_UPLOAD_BYTES))
        return cls(storage=storage, session_public_key=session_public_key, max_upload_bytes=limit)


class FileInfo(BaseModel):
    id: str
    size: int
    uploaded_at: datetime


def _recipient_prefix(recipient: str) -> str:
    """32 hex chars identifying a recipient in storage keys and file ids."""
    return hashlib.sha256(session.normalise_email(recipient).encode()).hexdigest()[:32]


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


class _CountingStorage:
    """Counts every exception the object storage raises, then re-raises it."""

    def __init__(self, storage: Storage, metrics: Metrics) -> None:
        self._storage = storage
        self._errors = metrics.counter(
            "api_storage_errors", "Object storage calls that failed", ("operation",)
        )
        for operation in ("put", "get", "list", "check"):
            self._errors.labels(operation)

    def _call(self, operation: str, *args: str | bytes):
        try:
            return getattr(self._storage, operation)(*args)
        except Exception:
            self._errors.labels(operation).inc()
            raise

    def put(self, key: str, data: bytes) -> None:
        self._call("put", key, data)

    def get(self, key: str) -> bytes | None:
        return self._call("get", key)

    def list(self, prefix: str) -> list[ObjectInfo]:
        return self._call("list", prefix)

    def check(self) -> None:
        self._call("check")


def create_app(settings: Settings, metrics: Metrics | None = None) -> FastAPI:
    app = FastAPI(title="TB-IBE Vault file API")
    metrics = metrics or Metrics()
    metrics.instrument(app)
    storage = _CountingStorage(settings.storage, metrics)
    uploaded = metrics.counter("api_upload_bytes", "Envelope bytes stored")
    downloaded = metrics.counter("api_download_bytes", "Envelope bytes served")

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    # Not part of liveness: a storage outage must take the replicas out of
    # the Service, not have the kubelet restart every one of them.
    @app.get("/readyz")
    def readyz() -> JSONResponse:
        try:
            storage.check()
        except Exception as exc:
            log.warning("not ready: object storage unavailable: %s", exc)
            return JSONResponse({"status": "storage unavailable"}, status_code=503)
        return JSONResponse({"status": "ok"})

    def signed_in(
        request: Request,
        authorization: str | None = Header(default=None),
        cookie: str | None = Cookie(default=None, alias=session.COOKIE),
    ) -> str:
        """The caller's verified email, from their session token."""
        if authorization is not None:
            email = session.verify_bearer(settings.session_public_key, authorization)
        elif request.method in ("GET", "HEAD"):
            email = session.verify(settings.session_public_key, cookie or "")
        else:
            email = None
        if email is None:
            raise HTTPException(
                status_code=401,
                detail="missing, invalid or expired session token",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return email

    # The dependency runs before the body is read, so an unauthenticated
    # caller cannot make the service buffer an upload.
    @app.post("/files", status_code=201, dependencies=[Depends(signed_in)])
    async def upload(request: Request, x_recipient: str = Header()) -> FileInfo:
        if not x_recipient.strip():
            raise HTTPException(status_code=400, detail="X-Recipient must not be empty")
        prefix = _recipient_prefix(x_recipient)
        envelope = await _read_limited(request, settings.max_upload_bytes)
        if len(envelope) < hybrid.MIN_ENVELOPE_BYTES or not envelope.startswith(hybrid.MAGIC):
            raise HTTPException(status_code=400, detail="body is not a TBV1 envelope")
        file_id = prefix + secrets.token_hex(16)
        storage.put(_key(file_id), envelope)
        uploaded.inc(len(envelope))
        info = next(o for o in storage.list(_key(file_id)) if o.key == _key(file_id))
        return FileInfo(id=file_id, size=info.size, uploaded_at=info.last_modified)

    @app.get("/files")
    def list_files(email: str = Depends(signed_in)) -> list[FileInfo]:
        prefix = _recipient_prefix(email)
        objects = sorted(storage.list(prefix + "/"), key=lambda o: o.last_modified)
        return [
            FileInfo(id=o.key.replace("/", ""), size=o.size, uploaded_at=o.last_modified)
            for o in objects
        ]

    @app.get("/files/{file_id}")
    def download(file_id: str, email: str = Depends(signed_in)) -> Response:
        # Someone else's file is reported exactly like a missing one.
        mine = _ID_PATTERN.fullmatch(file_id) and file_id.startswith(_recipient_prefix(email))
        envelope = storage.get(_key(file_id)) if mine else None
        if envelope is None:
            raise HTTPException(status_code=404, detail="no such file")
        downloaded.inc(len(envelope))
        return Response(content=envelope, media_type="application/octet-stream")

    return app


def app_from_env() -> FastAPI:
    """Factory for `uvicorn services.api.app:app_from_env --factory`."""
    metrics = Metrics()
    app = create_app(Settings.from_env(), metrics)
    metrics.serve()
    return app
