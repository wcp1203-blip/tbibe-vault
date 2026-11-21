"""Key authority HTTP service (KGC i in the TB-IBE protocol).

    GET  /healthz   liveness
    GET  /public    index, v_i, w_i -- for comparison against the published
                    VK_KGC / W_KGC; clients must not take them from here
    POST /extract   (u_i, sigma_i) -> mu_i = u_i^{SK_i}

The service never sees an identity: it only checks that the ICA signed the
blinded tag. Group elements travel as hex of their compressed encoding.

Metrics (services/metrics.py) are served on their own port. Besides the
request counts, `authority_extract_total` counts /extract by outcome: issued,
or why it was refused. It has no other label, so it never says whose tag it
was.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from services.metrics import Metrics
from tbibe import primitives as pr
from tbibe import scheme


@dataclass(frozen=True)
class Settings:
    index: int
    sk_share: int
    vk_ica: Ed25519PublicKey

    @classmethod
    def from_env(cls) -> Settings:
        """AUTHORITY_INDEX, AUTHORITY_SHARE_FILE (hex SK_i) and ICA_PUBLIC_KEY
        (hex of the raw 32-byte Ed25519 key). The share comes from a file so
        it can be mounted as a secret rather than passed in the environment."""
        share_hex = Path(os.environ["AUTHORITY_SHARE_FILE"]).read_text(encoding="ascii").strip()
        sk_share = pr.deserialize_Zp(bytes.fromhex(share_hex))
        if not 0 < sk_share < pr.curve_order:
            raise ValueError("share is not a non-zero scalar below the group order")
        vk_ica = Ed25519PublicKey.from_public_bytes(bytes.fromhex(os.environ["ICA_PUBLIC_KEY"]))
        return cls(index=int(os.environ["AUTHORITY_INDEX"]), sk_share=sk_share, vk_ica=vk_ica)


# Every value authority_extract_total's `outcome` label can take.
_OUTCOMES = ("issued", "not_hex", "bad_signature", "bad_encoding", "invalid_tag")


class ExtractRequest(BaseModel):
    u: str = Field(description="hex of the compressed G1 tag u_i")
    sigma: str = Field(description="hex of the ICA's Ed25519 signature over u_i")


class ExtractResponse(BaseModel):
    index: int
    mu: str


class PublicKeys(BaseModel):
    index: int
    v: str
    w: str


def create_app(settings: Settings, metrics: Metrics | None = None) -> FastAPI:
    app = FastAPI(title=f"TB-IBE key authority {settings.index}")
    metrics = metrics or Metrics()
    metrics.instrument(app)
    extracts = metrics.counter("authority_extract", "/extract requests by outcome", ("outcome",))
    for outcome in _OUTCOMES:
        extracts.labels(outcome)  # present at 0 before the first request

    def refuse(outcome: str, status: int, detail: str) -> HTTPException:
        extracts.labels(outcome).inc()
        return HTTPException(status_code=status, detail=detail)

    v_i = pr.serialize_G2(pr.scalar_mult_G2(pr.G2, settings.sk_share)).hex()
    w_i = pr.serialize_G1(pr.scalar_mult_G1(pr.G1, settings.sk_share)).hex()

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/public")
    def public() -> PublicKeys:
        return PublicKeys(index=settings.index, v=v_i, w=w_i)

    @app.post("/extract")
    def extract(request: ExtractRequest) -> ExtractResponse:
        try:
            u_bytes = bytes.fromhex(request.u)
            sigma = bytes.fromhex(request.sigma)
        except ValueError as exc:
            raise refuse("not_hex", 400, "u and sigma must be hex") from exc

        # Signature first, over the bytes as received: nothing unsigned is
        # ever decoded into a group element or multiplied by SK_i.
        if not pr.ed25519_verify(settings.vk_ica, u_bytes, sigma):
            raise refuse("bad_signature", 403, "tag is not signed by the ICA")

        try:
            u_i = pr.deserialize_G1(u_bytes)
        except Exception as exc:  # py_ecc raises several types on bad encodings
            raise refuse("bad_encoding", 400, "u is not a valid G1 encoding") from exc
        if pr.eq_G1(u_i, pr.Z1) or not pr.in_subgroup_G1(u_i):
            raise refuse("invalid_tag", 400, "u is not a valid tag")

        tag = scheme.CertTag(u_i=u_i, sigma_i=sigma)
        share = scheme.issue_share(settings.sk_share, settings.index, tag, settings.vk_ica)
        if share is None:
            raise refuse("bad_signature", 403, "tag is not signed by the ICA")
        extracts.labels("issued").inc()
        return ExtractResponse(index=share.index, mu=pr.serialize_G1(share.mu_i).hex())

    return app


def app_from_env() -> FastAPI:
    """Factory for `uvicorn services.authority.app:app_from_env --factory`."""
    metrics = Metrics()
    app = create_app(Settings.from_env(), metrics)
    metrics.serve()
    return app
