"""Development key material, shared by the compose and kind setups.

`generate` writes into one directory (git-ignored wherever it is used):

    authority-<i>.share    master-key shares, one per key authority
    public.json            Y, VK_KGC, W_KGC
    ica.key, session.key   the identity service's signing keys (hex)
    github_client_secret   the OAuth client secret
    tls.crt, tls.key       a self-signed certificate for localhost
    s3.json                object-storage credentials (SeaweedFS format)

and returns the settings the stack is configured with. Without a GitHub
OAuth App the stack signs users in through a simulated provider
(`compose/fake_github.py`) that accepts anyone as anyone.

Everything here is for local development only: the dealer sees every share
and all the keys sit in one directory.
"""

from __future__ import annotations

import argparse
import base64
import datetime
import ipaddress
import json
import secrets
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID

from services import dealer

# Authorities and threshold when none are given; compose always runs these.
N, K = 3, 2
# Where the identity service reaches the simulated provider; the same
# service name and port in compose and in the cluster.
FAKE_OAUTH_URL = "http://fake-github:8000"
# Browsers reach the simulated provider's sign-in page through the stack's
# entry point; a path, so it works on whatever address that is.
FAKE_OAUTH_BROWSER_URL = "/fake-github"


def _write_signing_key(directory: Path, filename: str) -> str:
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
    (directory / filename).write_text(raw_private.hex() + "\n", "ascii")
    return raw_public.hex()


def _write_tls_certificate(directory: Path) -> None:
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
    (directory / "tls.crt").write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    (directory / "tls.key").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )


def _write_s3_config(directory: Path) -> tuple[str, str]:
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
    (directory / "s3.json").write_text(json.dumps(config, indent=2) + "\n", "ascii")
    return access_key, secret_key


def _write_github_settings(
    directory: Path, client_id: str | None, secret_file: Path | None
) -> dict[str, str]:
    """Write the client secret; return the identity service's OAuth settings."""
    if client_id and secret_file:
        secret = secret_file.read_text("ascii").strip()
        (directory / "github_client_secret").write_text(secret + "\n", "ascii")
        return {"OAUTH_CLIENT_ID": client_id}
    (directory / "github_client_secret").write_text(secrets.token_hex(20) + "\n", "ascii")
    return {
        "OAUTH_CLIENT_ID": "fake-github",
        "OAUTH_WEB_URL": FAKE_OAUTH_URL,
        "OAUTH_API_URL": FAKE_OAUTH_URL,
        "OAUTH_BROWSER_URL": FAKE_OAUTH_BROWSER_URL,
    }


def uses_fake_oauth(settings: dict[str, str]) -> bool:
    return settings.get("OAUTH_WEB_URL") == FAKE_OAUTH_URL


def generate(
    directory: Path,
    github_client_id: str | None = None,
    github_client_secret_file: Path | None = None,
    n: int = N,
    t: int = K,
) -> dict[str, str]:
    """Write fresh key material for `n` authorities with threshold `t` into
    `directory`, which must be empty or missing; return the settings: public
    keys, S3 credentials and OAuth."""
    check_threshold(n, t)
    if directory.exists() and any(directory.iterdir()):
        raise FileExistsError(
            f"{directory} is not empty; delete it to generate fresh key material"
        )
    directory.mkdir(parents=True, exist_ok=True)

    dealer.deal(n, t, directory)
    settings = {
        "ICA_PUBLIC_KEY": _write_signing_key(directory, "ica.key"),
        "SESSION_PUBLIC_KEY": _write_signing_key(directory, "session.key"),
    }
    _write_tls_certificate(directory)
    access_key, secret_key = _write_s3_config(directory)
    settings |= {"S3_ACCESS_KEY": access_key, "S3_SECRET_KEY": secret_key}
    settings |= _write_github_settings(directory, github_client_id, github_client_secret_file)
    return settings


def write_client_config(directory: Path, client_dir: Path, base: str) -> Path:
    """Write a `tbibe-vault` home into `client_dir` for the stack behind
    `base`: config.json, plus copies of the public parameters and the
    certificate it trusts, all of them public. Only the token the client
    saves there after `login` is not, so `client_dir` must be git-ignored.

    Run the client with `--home client_dir` or TBIBE_VAULT_HOME=client_dir;
    nothing is written to the user's own home. Returns config.json's path."""
    client_dir.mkdir(parents=True, exist_ok=True)
    for name in ("public.json", "tls.crt"):
        (client_dir / name).write_bytes((directory / name).read_bytes())
    # A token from an earlier stack was signed by a session key that no longer
    # exists; leaving it would only make the next command fail with 401.
    (client_dir / "token").unlink(missing_ok=True)
    n = json.loads((directory / "public.json").read_text("ascii"))["n"]
    config = {
        "auth_url": f"{base}/auth",
        "api_url": f"{base}/api",
        "authorities": {str(i): f"{base}/authority/{i}" for i in range(1, n + 1)},
        "public_params": "public.json",
        "ca_bundle": "tls.crt",
    }
    path = client_dir / "config.json"
    path.write_text(json.dumps(config, indent=2) + "\n", "ascii")
    return path


ETCD_ENCRYPTION_KEY = "etcd-encryption.key"


def write_etcd_encryption_key(directory: Path) -> Path:
    """Write a fresh 32-byte key, base64, for the API server's `secretbox`
    encryption of Secrets in etcd (ADR-007). kind only; compose has no etcd.
    Keeps an existing one: replacing it would leave a running cluster's
    Secrets unreadable by the next `up`."""
    path = directory / ETCD_ENCRYPTION_KEY
    if not path.exists():
        path.write_text(base64.b64encode(secrets.token_bytes(32)).decode("ascii") + "\n", "ascii")
    return path


def check_threshold(n: int, t: int) -> None:
    """Refuse a threshold that would let one authority issue keys alone, or
    one that no set of authorities can meet."""
    if not 2 <= t <= n:
        raise ValueError(f"need 2 <= t <= n, got n={n}, t={t}")


def parse_args(
    description: str, callback_url: str, authorities: bool = False
) -> argparse.Namespace:
    """The setup scripts' shared command line: the optional GitHub OAuth App,
    and with `authorities` the number of authorities and the threshold."""
    parser = argparse.ArgumentParser(description=description)
    if authorities:
        parser.add_argument("--n", type=int, default=N, help=f"key authorities (default {N})")
        parser.add_argument(
            "--t", type=int, default=K, help=f"threshold, 2 <= t <= n (default {K})"
        )
    parser.add_argument("--github-client-id")
    parser.add_argument(
        "--github-client-secret-file",
        type=Path,
        help=f"file holding the OAuth App's client secret; its callback URL is {callback_url}",
    )
    args = parser.parse_args()
    if bool(args.github_client_id) != bool(args.github_client_secret_file):
        parser.error("--github-client-id and --github-client-secret-file go together")
    if authorities:
        try:
            check_threshold(args.n, args.t)
        except ValueError as exc:
            parser.error(str(exc))
    return args


def report(directory: Path, settings: dict[str, str], callback_url: str) -> None:
    public = json.loads((directory / "public.json").read_text("ascii"))
    print(
        f"wrote key material for {public['n']} authorities (threshold {public['k']}) to {directory}"
    )
    if uses_fake_oauth(settings):
        print("sign-in: SIMULATED provider that accepts anyone as anyone (development only)")
    else:
        print(f"sign-in: GitHub; callback URL {callback_url}")
