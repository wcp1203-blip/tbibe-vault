"""The two GitHub calls the identity service makes: exchanging an OAuth code
for an access token, and reading the account's email addresses with it.

The access token is used once and dropped; nothing from GitHub is stored.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlencode

import httpx

SCOPE = "user:email"


class GitHubError(Exception):
    """GitHub was unreachable, or refused the code or the access token."""


@dataclass(frozen=True)
class GitHubOAuth:
    client_id: str
    client_secret: str
    web_url: str = "https://github.com"
    api_url: str = "https://api.github.com"
    # Where browsers are sent to sign in, if not web_url: a stand-in provider
    # the identity service reaches on an internal network but browsers reach
    # through the entry point. May be a path, resolved against the page that
    # started the sign-in.
    browser_url: str | None = None
    transport: httpx.BaseTransport | None = None
    timeout: float = 10.0

    def authorize_url(self, state: str, redirect_uri: str) -> str:
        query = urlencode(
            {
                "client_id": self.client_id,
                "redirect_uri": redirect_uri,
                "scope": SCOPE,
                "state": state,
            }
        )
        return f"{self.browser_url or self.web_url}/login/oauth/authorize?{query}"

    def verified_email(self, code: str, redirect_uri: str) -> str | None:
        """The account's primary email if GitHub has verified it, else None.

        Only the primary address counts: it is the one identity a GitHub
        account maps to, so one login can never obtain keys for two."""
        try:
            with httpx.Client(transport=self.transport, timeout=self.timeout) as http:
                exchange = http.post(
                    f"{self.web_url}/login/oauth/access_token",
                    data={
                        "client_id": self.client_id,
                        "client_secret": self.client_secret,
                        "code": code,
                        "redirect_uri": redirect_uri,
                    },
                    headers={"Accept": "application/json"},
                )
                exchange.raise_for_status()
                # A refused code comes back as 200 with an "error" field.
                access_token = exchange.json().get("access_token")
                if not isinstance(access_token, str) or not access_token:
                    raise GitHubError("GitHub did not accept the authorization code")

                emails = http.get(
                    f"{self.api_url}/user/emails",
                    headers={
                        "Authorization": f"Bearer {access_token}",
                        "Accept": "application/vnd.github+json",
                    },
                )
                emails.raise_for_status()
                entries = emails.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise GitHubError("request to GitHub failed") from exc

        if not isinstance(entries, list):
            raise GitHubError("unexpected reply from GitHub")
        for entry in entries:
            if (
                isinstance(entry, dict)
                and entry.get("primary") is True
                and entry.get("verified") is True
                and isinstance(entry.get("email"), str)
            ):
                return entry["email"]
        return None
