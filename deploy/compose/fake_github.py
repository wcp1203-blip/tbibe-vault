"""A stand-in for GitHub's OAuth endpoints. Development and CI only.

IT SIGNS ANYONE IN AS ANYONE. The OAuth `code` is taken as the name of the
account: code "alice" signs in alice@example.com, with no password and no
consent page. It exists so the compose stack and its smoke test can run the
identity service's real login and tag-issuing code without a GitHub OAuth
App. It only runs under the compose profile `fake-github` (and kind's
fake-oauth overlay) and is never built into an image.

The identity service exchanges codes on the internal network. Browsers reach
its sign-in page through the stack's entry point at /fake-github/, where
GITHUB_BROWSER_URL points them: a form that asks for a name and sends the
browser back to the identity service with it as the code.
"""

from __future__ import annotations

import html
import re
from urllib.parse import parse_qs, urlencode, urlsplit

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse

_NAME = re.compile(r"[a-z0-9]{1,32}")
_TOKEN_PREFIX = "gho_fake_"

app = FastAPI(title="Fake GitHub (development only)")


@app.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok"}


_PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Simulated sign-in</title>
<style>
  body {{ font-family: system-ui, sans-serif; max-width: 26rem; margin: 4rem auto; }}
  .warn {{ background: #fff4d6; border: 1px solid #e0b100; padding: .75rem; border-radius: 6px; }}
  input, button {{ font-size: 1rem; padding: .5rem; }}
  input {{ width: 100%; box-sizing: border-box; margin: .25rem 0 1rem; }}
  .error {{ color: #b00020; }}
</style>
</head>
<body>
<h1>Simulated sign-in</h1>
<p class="warn"><strong>Development only.</strong> This stands in for GitHub and signs
anyone in as anyone, with no password.</p>
{error}
<form method="post">
  <label for="name">Sign in as (lowercase letters and digits)</label>
  <input id="name" name="name" pattern="[a-z0-9]{{1,32}}" required autofocus placeholder="alice">
  <input type="hidden" name="redirect_uri" value="{redirect_uri}">
  <input type="hidden" name="state" value="{state}">
  <button type="submit">Sign in as &lt;name&gt;@example.com</button>
</form>
</body>
</html>
"""


def _check_redirect(redirect_uri: str) -> None:
    # Like a registered OAuth App, send codes only to an identity service's
    # callback, never to an arbitrary address.
    parts = urlsplit(redirect_uri)
    if parts.scheme not in ("http", "https") or not parts.path.endswith("/callback"):
        raise HTTPException(status_code=400, detail="redirect_uri is not a callback")


def _page(redirect_uri: str, state: str, error: str = "", status: int = 200) -> HTMLResponse:
    return HTMLResponse(
        _PAGE.format(
            redirect_uri=html.escape(redirect_uri),
            state=html.escape(state),
            error=f'<p class="error">{html.escape(error)}</p>' if error else "",
        ),
        status_code=status,
    )


@app.get("/login/oauth/authorize", response_class=HTMLResponse)
def authorize_page(redirect_uri: str, state: str) -> HTMLResponse:
    _check_redirect(redirect_uri)
    return _page(redirect_uri, state)


@app.post("/login/oauth/authorize", response_model=None)
async def authorize(request: Request) -> RedirectResponse | HTMLResponse:
    # Parsed by hand like access_token: the auth image this runs on has no
    # python-multipart, which FastAPI's Form needs.
    form = parse_qs((await request.body()).decode())
    name, redirect_uri, state = (form.get(k, [""])[0] for k in ("name", "redirect_uri", "state"))
    _check_redirect(redirect_uri)
    if not _NAME.fullmatch(name):
        return _page(redirect_uri, state, "Use 1 to 32 lowercase letters and digits.", 400)
    query = urlencode({"code": name, "state": state})
    return RedirectResponse(f"{redirect_uri}?{query}", status_code=303)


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
