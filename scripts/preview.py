"""Run the web side of the stack in one process, for working on the frontend
without Docker.

    python scripts/preview.py [--port 8080]

Serves the frontend at /, the identity service at /auth and the file API at
/api, as the reverse proxy does. Nothing here is real: signing in goes
through the simulated OAuth provider and always lands on alice@example.com,
storage is in memory, and the listed files are placeholders that do not
decrypt. Key authorities are not started.
"""

from __future__ import annotations

import argparse
import importlib.util
import sys
from pathlib import Path

import uvicorn
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from services import session  # noqa: E402
from services.api.app import Settings as ApiSettings  # noqa: E402
from services.api.app import create_app as create_api  # noqa: E402
from services.api.storage import MemoryStorage  # noqa: E402
from services.auth.app import Settings as AuthSettings  # noqa: E402
from services.auth.app import create_app as create_auth  # noqa: E402
from services.auth.github import GitHubOAuth  # noqa: E402
from tbibe import hybrid  # noqa: E402

ACCOUNT = "alice"


def _provider() -> FastAPI:
    """The simulated provider, plus the consent page a browser is sent to:
    it "approves" at once, as ACCOUNT."""
    spec = importlib.util.spec_from_file_location(
        "fake_github", ROOT / "deploy" / "compose" / "fake_github.py"
    )
    fake_github = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fake_github)

    provider = FastAPI()

    @provider.get("/login/oauth/authorize")
    def authorize(redirect_uri: str, state: str) -> RedirectResponse:
        return RedirectResponse(f"{redirect_uri}?code={ACCOUNT}&state={state}", 302)

    provider.mount("/", fake_github.app)
    return provider


def create_app(port: int) -> FastAPI:
    origin = f"http://localhost:{port}"
    session_key = Ed25519PrivateKey.generate()
    api = create_api(
        ApiSettings(storage=MemoryStorage(), session_public_key=session_key.public_key())
    )
    auth = create_auth(
        AuthSettings(
            ica_key=Ed25519PrivateKey.generate(),
            session_key=session_key,
            github=GitHubOAuth(
                "preview", "preview", web_url=f"{origin}/github", api_url=f"{origin}/github"
            ),
            public_url=f"{origin}/auth",
            authority_count=3,
            session_ttl_seconds=3600,
        )
    )

    sender = {"Authorization": f"Bearer {session.issue(session_key, 'bob@example.com', 60)}"}
    with TestClient(api) as uploads:
        for size in (2_000, 180_000, 4_200_000):
            placeholder = hybrid.MAGIC + bytes(hybrid.MIN_ENVELOPE_BYTES + size)
            uploads.post(
                "/files",
                content=placeholder,
                headers=sender | {"X-Recipient": f"{ACCOUNT}@example.com"},
            )

    app = FastAPI()
    app.mount("/auth", auth)
    app.mount("/api", api)
    app.mount("/github", _provider())
    app.mount("/", StaticFiles(directory=ROOT / "frontend", html=True))
    return app


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()
    print(f"preview at http://localhost:{args.port} (simulated sign-in, placeholder files)")
    uvicorn.run(create_app(args.port), host="127.0.0.1", port=args.port, log_level="warning")
