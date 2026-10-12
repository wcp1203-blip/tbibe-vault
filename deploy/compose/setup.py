"""Generate development key material for the compose stack.

    python deploy/compose/setup.py

Writes into `deploy/compose/secrets/` (git-ignored):

    authority-<i>.share   master-key shares, one per key authority
    public.json           Y, VK_KGC, W_KGC
    ica-dev.key           a development ICA signing key (hex)
    session-dev.key       a development session-token signing key (hex)
    tls.crt, tls.key      a self-signed certificate for localhost
    s3.json               object-storage credentials (SeaweedFS format)

and `deploy/compose/.env` with the values compose substitutes. Everything
here is for local development only: the ICA and session keys stand in for
the identity service, and the dealer sees every share.
"""

from __future__ import annotations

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


def main() -> None:
    if SECRETS.exists() and any(SECRETS.iterdir()):
        sys.exit(f"{SECRETS} is not empty; delete it to generate fresh key material")
    SECRETS.mkdir(exist_ok=True)

    dealer.deal(N, K, SECRETS)
    ica_public_key = _write_signing_key("ica-dev.key")
    session_public_key = _write_signing_key("session-dev.key")
    _write_tls_certificate()
    access_key, secret_key = _write_s3_config()

    (HERE / ".env").write_text(
        f"ICA_PUBLIC_KEY={ica_public_key}\n"
        f"SESSION_PUBLIC_KEY={session_public_key}\n"
        f"S3_ACCESS_KEY={access_key}\n"
        f"S3_SECRET_KEY={secret_key}\n",
        "ascii",
    )
    print(f"wrote key material for {N} authorities (threshold {K}) to {SECRETS}")


if __name__ == "__main__":
    main()
