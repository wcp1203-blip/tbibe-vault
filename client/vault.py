"""What a signed-in client does: send a file to an email, list what it was
sent, and receive a file.

Encryption and decryption happen here, on the user's machine. The private
key is reconstructed in memory for one `receive` and is never written
anywhere (ADR-001, decision 1).
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from pathlib import Path

import httpx

from services.session import normalise_email
from tbibe import hybrid, scheme
from tbibe import primitives as pr

from . import keys


class VaultError(Exception):
    """A service refused or could not complete a request."""


class NotSignedIn(VaultError):
    """The session token is missing, invalid or expired."""


@dataclass(frozen=True)
class Config:
    auth_url: str
    api_url: str
    authorities: dict[int, str]
    public: keys.PublicInfo
    verify: bool | str = True
    timeout: float = 30.0

    @classmethod
    def load(cls, path: Path) -> Config:
        """Read a JSON config:

            auth_url, api_url   base URLs of the identity service and file API
            authorities         {"1": url, ...}, one per key authority
            public_params       path to the dealer's public.json
            ca_bundle           optional CA certificate for a private CA

        Paths are relative to the config file."""
        path = Path(path)
        document = json.loads(path.read_text(encoding="utf-8"))
        ca_bundle = document.get("ca_bundle")
        return cls(
            auth_url=document["auth_url"].rstrip("/"),
            api_url=document["api_url"].rstrip("/"),
            authorities={int(i): url for i, url in document["authorities"].items()},
            public=keys.load_public(path.parent / document["public_params"]),
            verify=str(path.parent / ca_bundle) if ca_bundle else True,
        )


def token_claims(token: str) -> dict:
    """The claims in a session token, unverified -- for display only. The
    services verify the signature; the client has no key to do so."""
    try:
        payload = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (IndexError, ValueError):
        return {}
    return claims if isinstance(claims, dict) else {}


def _http(config: Config, token: str) -> httpx.Client:
    return httpx.Client(
        headers={"Authorization": f"Bearer {token}"},
        verify=config.verify,
        timeout=config.timeout,
    )


def _checked(response: httpx.Response) -> httpx.Response:
    if response.status_code == 401:
        raise NotSignedIn("the session token is missing, invalid or expired")
    if response.is_error:
        try:
            detail = response.json()["detail"]
        except (ValueError, KeyError, TypeError):
            detail = response.text[:200]
        raise VaultError(f"{response.request.url.path}: {response.status_code} {detail}")
    return response


def send(config: Config, token: str, recipient: str, plaintext: bytes) -> dict:
    """Encrypt `plaintext` for `recipient` and upload it. Returns the file's
    id, size and upload time."""
    recipient = normalise_email(recipient)
    envelope = hybrid.encrypt_bytes(config.public.pk, recipient.encode(), plaintext)
    with _http(config, token) as http:
        response = http.post(
            f"{config.api_url}/files", content=envelope, headers={"X-Recipient": recipient}
        )
    return _checked(response).json()


def list_files(config: Config, token: str) -> list[dict]:
    """The files sent to the signed-in identity, oldest first."""
    with _http(config, token) as http:
        return _checked(http.get(f"{config.api_url}/files")).json()


def _request_tags(
    config: Config, http: httpx.Client
) -> tuple[dict[int, scheme.CertTag], dict[int, int]]:
    """Blinded tags and trapdoors for the signed-in identity, from the ICA."""
    body = _checked(http.post(f"{config.auth_url}/cert")).json()
    gamma: dict[int, scheme.CertTag] = {}
    td: dict[int, int] = {}
    try:
        for index, tag in body["tags"].items():
            u_i = pr.deserialize_G1(bytes.fromhex(tag["u"]))
            gamma[int(index)] = scheme.CertTag(u_i=u_i, sigma_i=bytes.fromhex(tag["sigma"]))
            td[int(index)] = pr.deserialize_Zp(bytes.fromhex(tag["td"]))
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise VaultError("the identity service returned malformed tags") from exc
    return gamma, td


def receive(config: Config, token: str, file_id: str) -> bytes:
    """Download a file sent to the signed-in identity and decrypt it.

    Raises `VaultError` if the file is not there for this identity,
    `keys.KeyRetrievalError` below the authority threshold, and
    `hybrid.DecryptionError` if the envelope does not open."""
    with _http(config, token) as http:
        # Download first: a wrong id fails here, before any key is requested.
        envelope = _checked(http.get(f"{config.api_url}/files/{file_id}")).content
        gamma, td = _request_tags(config, http)
    sk = keys.obtain_key(
        config.public, config.authorities, gamma, td, timeout=config.timeout, verify=config.verify
    )
    return hybrid.decrypt_bytes(sk, envelope)
