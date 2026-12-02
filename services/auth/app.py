"""Identity service: GitHub OAuth login, and the ICA of the TB-IBE protocol
(ADR-001, decision 2).

    GET  /healthz    liveness
    GET  /login      start GitHub OAuth. `?cli_port=N` hands the session token
                     to a command-line client listening on 127.0.0.1:N
    GET  /callback   GitHub redirects here; issues the session token
    GET  /session    who the browser's session cookie belongs to
    POST /logout     clears the session cookie
    POST /cert       Authorization: Bearer <session token>. Returns blinded
                     tags (u_i, sigma_i) and trapdoors td_i for the holder's
                     own email

The identity a tag is issued for is always the subject of the session token,
which is the primary verified email GitHub reported at login. No request
field can name another one.

The service keeps no state. The OAuth `state` lives in a short-lived cookie,
and a session is the signed token itself.

Request counts and latency (services/metrics.py) are served on their own
port, labelled by route template only.
"""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import Cookie, FastAPI, Header, HTTPException, Query, Response
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field

from services import session
from services.metrics import Metrics
from tbibe import primitives as pr
from tbibe import scheme

from .github import GitHubError, GitHubOAuth

DEFAULT_SESSION_TTL_SECONDS = 3600
STATE_COOKIE = "oauth_state"
SESSION_COOKIE = session.COOKIE
_STATE_TTL_SECONDS = 600


def load_signing_key(path: str | Path) -> Ed25519PrivateKey:
    """An Ed25519 private key stored as hex of its raw 32 bytes."""
    return Ed25519PrivateKey.from_private_bytes(
        bytes.fromhex(Path(path).read_text(encoding="ascii").strip())
    )


@dataclass(frozen=True)
class Settings:
    ica_key: Ed25519PrivateKey
    session_key: Ed25519PrivateKey
    github: GitHubOAuth
    public_url: str
    authority_count: int
    session_ttl_seconds: int = DEFAULT_SESSION_TTL_SECONDS

    @classmethod
    def from_env(cls) -> Settings:
        """ICA_KEY_FILE, SESSION_KEY_FILE, GITHUB_CLIENT_ID,
        GITHUB_CLIENT_SECRET_FILE, PUBLIC_URL (where browsers reach this
        service; the OAuth App's callback is PUBLIC_URL/callback) and
        AUTHORITY_COUNT. Optionally SESSION_TTL_SECONDS, and GITHUB_WEB_URL /
        GITHUB_API_URL / GITHUB_BROWSER_URL to point at a stand-in provider. Keys and the client
        secret come from files so they can be mounted as secrets."""
        client_secret = Path(os.environ["GITHUB_CLIENT_SECRET_FILE"]).read_text("ascii").strip()
        github = GitHubOAuth(
            client_id=os.environ["GITHUB_CLIENT_ID"],
            client_secret=client_secret,
            web_url=os.environ.get("GITHUB_WEB_URL", "https://github.com").rstrip("/"),
            api_url=os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/"),
            browser_url=os.environ.get("GITHUB_BROWSER_URL", "").rstrip("/") or None,
        )
        authority_count = int(os.environ["AUTHORITY_COUNT"])
        if authority_count < 1:
            raise ValueError("AUTHORITY_COUNT must be at least 1")
        return cls(
            ica_key=load_signing_key(os.environ["ICA_KEY_FILE"]),
            session_key=load_signing_key(os.environ["SESSION_KEY_FILE"]),
            github=github,
            public_url=os.environ["PUBLIC_URL"].rstrip("/"),
            authority_count=authority_count,
            session_ttl_seconds=int(
                os.environ.get("SESSION_TTL_SECONDS", DEFAULT_SESSION_TTL_SECONDS)
            ),
        )


class CertRequest(BaseModel):
    indices: list[int] | None = Field(
        default=None, description="authorities to issue tags for; all of them if omitted"
    )


class Tag(BaseModel):
    u: str = Field(description="hex of the compressed G1 tag u_i")
    sigma: str = Field(description="hex of the ICA's Ed25519 signature over u_i")
    td: str = Field(description="hex of the trapdoor td_i that unblinds the share")


class CertResponse(BaseModel):
    identity: str
    tags: dict[int, Tag]


def create_app(settings: Settings, metrics: Metrics | None = None) -> FastAPI:
    app = FastAPI(title="TB-IBE Vault identity service")
    (metrics or Metrics()).instrument(app)
    redirect_uri = f"{settings.public_url}/callback"
    session_public_key = settings.session_key.public_key()

    def _cookie(response: RedirectResponse, name: str, value: str, max_age: int) -> None:
        response.set_cookie(
            name, value, max_age=max_age, httponly=True, secure=True, samesite="lax"
        )

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/login")
    def login(cli_port: int | None = Query(default=None, ge=1024, le=65535)) -> RedirectResponse:
        nonce = secrets.token_urlsafe(32)
        response = RedirectResponse(settings.github.authorize_url(nonce, redirect_uri), 302)
        # The browser that started the login must be the one that finishes
        # it: the callback only accepts a `state` matching this cookie.
        _cookie(response, STATE_COOKIE, f"{nonce}:{cli_port or ''}", _STATE_TTL_SECONDS)
        return response

    @app.get("/callback")
    def callback(
        code: str | None = None,
        state: str | None = None,
        oauth_state: str | None = Cookie(default=None),
    ) -> RedirectResponse:
        nonce, _, port_text = (oauth_state or "").partition(":")
        if not code or not state or not nonce or not secrets.compare_digest(state, nonce):
            raise HTTPException(status_code=400, detail="login was not completed")
        cli_port = int(port_text) if port_text.isascii() and port_text.isdigit() else None
        if port_text and (cli_port is None or not 1024 <= cli_port <= 65535):
            raise HTTPException(status_code=400, detail="login was not completed")

        try:
            email = settings.github.verified_email(code, redirect_uri)
        except GitHubError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        if email is None:
            raise HTTPException(
                status_code=403, detail="the GitHub account has no verified primary email"
            )

        token = session.issue(settings.session_key, email, settings.session_ttl_seconds)
        if cli_port is not None:
            # Loopback only: the token never leaves the user's machine.
            response = RedirectResponse(f"http://127.0.0.1:{cli_port}/callback?token={token}", 302)
        else:
            response = RedirectResponse("/", 302)
            _cookie(response, SESSION_COOKIE, token, settings.session_ttl_seconds)
        response.delete_cookie(STATE_COOKIE, httponly=True, secure=True, samesite="lax")
        return response

    @app.get("/session")
    def current_session(
        token: str | None = Cookie(default=None, alias=SESSION_COOKIE),
    ) -> dict[str, str]:
        email = session.verify(session_public_key, token or "")
        if email is None:
            raise HTTPException(status_code=401, detail="not signed in")
        return {"identity": email}

    @app.post("/logout", status_code=204)
    def logout() -> Response:
        response = Response(status_code=204)
        response.delete_cookie(SESSION_COOKIE, httponly=True, secure=True, samesite="lax")
        return response

    @app.post("/cert")
    def cert(
        request: CertRequest | None = None, authorization: str | None = Header(default=None)
    ) -> CertResponse:
        email = session.verify_bearer(session_public_key, authorization)
        if email is None:
            raise HTTPException(
                status_code=401,
                detail="missing, invalid or expired session token",
                headers={"WWW-Authenticate": "Bearer"},
            )

        everyone = range(1, settings.authority_count + 1)
        indices = list(everyone) if request is None or request.indices is None else request.indices
        if not indices or len(set(indices)) != len(indices) or not set(indices) <= set(everyone):
            raise HTTPException(
                status_code=400,
                detail=f"indices must be distinct and within 1..{settings.authority_count}",
            )

        gamma, td = scheme.ica_cert(email.encode(), indices, settings.ica_key)
        tags = {
            i: Tag(
                u=pr.serialize_G1(gamma[i].u_i).hex(),
                sigma=gamma[i].sigma_i.hex(),
                td=pr.serialize_Zp(td[i]).hex(),
            )
            for i in indices
        }
        return CertResponse(identity=email, tags=tags)

    return app


def app_from_env() -> FastAPI:
    """Factory for `uvicorn services.auth.app:app_from_env --factory`."""
    metrics = Metrics()
    app = create_app(Settings.from_env(), metrics)
    metrics.serve()
    return app
