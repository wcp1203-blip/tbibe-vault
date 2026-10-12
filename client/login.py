"""Browser login for command-line use.

The identity service's `/login?cli_port=N` runs the GitHub OAuth flow in the
user's browser and then redirects it to `http://127.0.0.1:N/callback` with
the session token. This module is the listener on port N.
"""

from __future__ import annotations

import webbrowser
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse


class LoginError(Exception):
    """The browser never came back with a token."""


def receive_token(
    auth_url: str,
    *,
    open_browser: Callable[[str], object] = webbrowser.open,
    timeout: float = 180.0,
) -> str:
    """Send the user's browser through the login and return the token it
    brings back. Listens on loopback only, for one request."""
    received: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            url = urlparse(self.path)
            token = parse_qs(url.query).get("token", [""])[0]
            if url.path != "/callback" or not token:
                self.send_error(404)
                return
            received.append(token)
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"Signed in. You can close this tab.")

        def log_message(self, *args: object) -> None:
            # The default log line contains the token.
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    server.timeout = timeout
    login_url = f"{auth_url.rstrip('/')}/login?cli_port={server.server_port}"
    print(f"Finish signing in in your browser: {login_url}", flush=True)
    open_browser(login_url)
    try:
        server.handle_request()
    finally:
        server.server_close()
    if not received:
        raise LoginError(f"no token arrived within {timeout:.0f} seconds")
    return received[0]
