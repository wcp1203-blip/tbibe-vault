"""Generate development key material for the compose stack.

    python deploy/compose/setup.py
    python deploy/compose/setup.py --github-client-id ID \
        --github-client-secret-file PATH

Writes into `deploy/compose/secrets/` (git-ignored):

    authority-<i>.share    master-key shares, one per key authority
    public.json            Y, VK_KGC, W_KGC
    ica.key, session.key   the identity service's signing keys (hex)
    github_client_secret   the OAuth client secret
    tls.crt, tls.key       a self-signed certificate for localhost
    s3.json                object-storage credentials (SeaweedFS format)

and `deploy/compose/.env` with the values compose substitutes.

Without the GitHub options the stack signs users in through a simulated
OAuth provider (`fake_github.py`) that accepts anyone as anyone, which is
what the smoke test and CI use. With them it uses the given GitHub OAuth
App, whose callback URL must be https://localhost:8443/auth/callback.

Everything here is for local development only: the dealer sees every share
and all the keys sit in one directory.
"""

from __future__ import annotations

import argparse
import datetime
import ipaddress
import json
import secrets
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID

from services import dealer

HERE = Path(__file__).resolve().parent
SECRETS = HERE / "secrets"
N, K = 3, 2


def _write_signing_key(filename: str) -> str:
    """Write a fresh Ed25519 private key as hex; return its public key as hex."""
    key = Ed25519PrivateKey.generate()
    raw_private = key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    raw_public = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    (SECRETS / filename).write_text(raw_private.hex() + "\n", "ascii")
    return raw_public.hex()


def _write_tls_certificate() -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=90))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, hashes.SHA256())
    )
    (SECRETS / "tls.crt").write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    (SECRETS / "tls.key").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )


def _write_s3_config() -> tuple[str, str]:
    access_key, secret_key = secrets.token_hex(10), secrets.token_hex(20)
    config = {
        "identities": [
            {
                "name": "api",
                "credentials": [{"accessKey": access_key, "secretKey": secret_key}],
                "actions": ["Admin", "Read", "Write", "List"],
            }
        ]
    }
    (SECRETS / "s3.json").write_text(json.dumps(config, indent=2) + "\n", "ascii")
    return access_key, secret_key


def _write_github_settings(client_id: str | None, secret_file: Path | None) -> str:
    """Write the client secret; return the identity service's .env lines."""
    if client_id and secret_file:
        secret = secret_file.read_text("ascii").strip()
        (SECRETS / "github_client_secret").write_text(secret + "\n", "ascii")
        return f"GITHUB_CLIENT_ID={client_id}\n"
    (SECRETS / "github_client_secret").write_text(secrets.token_hex(20) + "\n", "ascii")
    return (
        "GITHUB_CLIENT_ID=fake-github\n"
        "GITHUB_WEB_URL=http://fake-github:8000\n"
        "GITHUB_API_URL=http://fake-github:8000\n"
        "COMPOSE_PROFILES=fake-github\n"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--github-client-id")
    parser.add_argument("--github-client-secret-file", type=Path)
    args = parser.parse_args()
    if bool(args.github_client_id) != bool(args.github_client_secret_file):
        parser.error("--github-client-id and --github-client-secret-file go together")

    if SECRETS.exists() and any(SECRETS.iterdir()):
        sys.exit(f"{SECRETS} is not empty; delete it to generate fresh key material")
    SECRETS.mkdir(exist_ok=True)

    dealer.deal(N, K, SECRETS)
    ica_public_key = _write_signing_key("ica.key")
    session_public_key = _write_signing_key("session.key")
    github_settings = _write_github_settings(
        args.github_client_id, args.github_client_secret_file
    )
    _write_tls_certificate()
    access_key, secret_key = _write_s3_config()

    (HERE / ".env").write_text(
        f"ICA_PUBLIC_KEY={ica_public_key}\n"
        f"SESSION_PUBLIC_KEY={session_public_key}\n"
        f"S3_ACCESS_KEY={access_key}\n"
        f"S3_SECRET_KEY={secret_key}\n"
        f"{github_settings}",
        "ascii",
    )
    print(f"wrote key material for {N} authorities (threshold {K}) to {SECRETS}")
    if args.github_client_id:
        print("sign-in: GitHub; callback URL https://localhost:8443/auth/callback")
    else:
        print("sign-in: SIMULATED provider that accepts anyone as anyone (development only)")


if __name__ == "__main__":
    main()
