"""A stand-in for GitHub's OAuth endpoints. Development and CI only.

IT SIGNS ANYONE IN AS ANYONE. The OAuth `code` is taken as the name of the
account: code "alice" signs in alice@example.com, with no password and no
consent page. It exists so the compose stack and its smoke test can run the
identity service's real login and tag-issuing code without a GitHub OAuth
App. It only runs under the compose profile `fake-github`, is reachable only
on the stack's internal network, and is never built into an image.
"""

from __future__ import annotations

import re
from urllib.parse import parse_qs

from fastapi import FastAPI, Header, HTTPException, Request

_NAME = re.compile(r"[a-z0-9]{1,32}")
_TOKEN_PREFIX = "gho_fake_"

app = FastAPI(title="Fake GitHub (development only)")


@app.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/login/oauth/access_token")
async def access_token(request: Request) -> dict[str, str]:
    form = parse_qs((await request.body()).decode())
    code = form.get("code", [""])[0]
    if not _NAME.fullmatch(code):
        # GitHub answers a refused code with 200 and an "error" field.
        return {"error": "bad_verification_code"}
    return {"access_token": _TOKEN_PREFIX + code, "token_type": "bearer"}


@app.get("/user/emails")
def emails(authorization: str = Header(default="")) -> list[dict]:
    name = authorization.removeprefix(f"Bearer {_TOKEN_PREFIX}")
    if name == authorization or not _NAME.fullmatch(name):
        raise HTTPException(status_code=401, detail="Bad credentials")
    return [{"email": f"{name}@example.com", "primary": True, "verified": True}]
