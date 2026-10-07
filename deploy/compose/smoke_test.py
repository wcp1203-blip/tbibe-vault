"""Smoke test against the running compose stack, entirely over HTTPS.

    python deploy/compose/smoke_test.py

Encrypts a file for a recipient, uploads it through the API, obtains the
recipient's key from the authorities, downloads the file and decrypts it.
The ICA step uses the development key written by setup.py.
"""

from __future__ import annotations

import secrets
import sys
import time
from pathlib import Path

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from client import keys
from tbibe import hybrid
from tbibe import scheme as tb

HERE = Path(__file__).resolve().parent
SECRETS = HERE / "secrets"
BASE = "https://localhost:8443"
RECIPIENT = "alice@example.com"


def main() -> None:
    ca = str(SECRETS / "tls.crt")
    public = keys.load_public(SECRETS / "public.json")
    ica_key = Ed25519PrivateKey.from_private_bytes(
        bytes.fromhex((SECRETS / "ica-dev.key").read_text("ascii").strip())
    )
    authorities = {i: f"{BASE}/authority/{i}" for i in range(1, public.n + 1)}
    plaintext = secrets.token_bytes(64 * 1024)

    with httpx.Client(base_url=BASE, verify=ca, timeout=30) as http:
        envelope = hybrid.encrypt_bytes(public.pk, RECIPIENT.encode(), plaintext)
        uploaded = http.post("/api/files", content=envelope, headers={"X-Recipient": RECIPIENT})
        uploaded.raise_for_status()
        file_id = uploaded.json()["id"]
        print(f"uploaded {len(envelope)} bytes as {file_id[:16]}...")

        listed = http.get("/api/files", headers={"X-Recipient": RECIPIENT})
        listed.raise_for_status()
        assert file_id in {f["id"] for f in listed.json()}, "uploaded file is not listed"

        gamma, td = tb.ica_cert(RECIPIENT.encode(), list(authorities), ica_key)
        started = time.perf_counter()
        sk = keys.obtain_key(public, authorities, gamma, td, verify=ca)
        print(f"obtained key from {public.n} authorities in {time.perf_counter() - started:.2f}s")

        downloaded = http.get(f"/api/files/{file_id}")
        downloaded.raise_for_status()
        assert hybrid.decrypt_bytes(sk, downloaded.content) == plaintext, "plaintext mismatch"

        oversized = http.post("/authority/1/extract", content=bytes(64 * 1024))
        assert oversized.status_code == 413, f"expected 413, got {oversized.status_code}"

    print("smoke test passed")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        sys.exit(f"smoke test FAILED: {exc!r}")
