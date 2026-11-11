"""Measure the CPU the services spend per request, to size their Kubernetes
requests, limits and probes from numbers rather than guesses (#33).

    python scripts/measure_cpu.py [--rounds 20]

Times, in this process and on one core, what each service does that costs
more than parsing a request:

    authority startup   create_app: v_i = g2^SK_i and w_i = g1^SK_i
    authority /extract  signature check, decoding and subgroup check of u_i,
                        then mu_i = u_i^SK_i
    auth /cert          ica_cert for all three authorities
    api /files          upload and download of a 1 MiB envelope (no S3)

and prints the median CPU and wall seconds of each. A container limited to `L`
cores takes at least (CPU seconds / L) of wall time for the same work, so
these give the floor under each probe timeout and request deadline.
"""

from __future__ import annotations

import argparse
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from services import session  # noqa: E402
from services.api.app import Settings as ApiSettings  # noqa: E402
from services.api.app import create_app as create_api  # noqa: E402
from services.api.storage import MemoryStorage  # noqa: E402
from services.authority.app import Settings as AuthoritySettings  # noqa: E402
from services.authority.app import create_app as create_authority  # noqa: E402
from tbibe import hybrid  # noqa: E402
from tbibe import primitives as pr  # noqa: E402
from tbibe import scheme as tb  # noqa: E402


def _cpu(fn, rounds: int) -> tuple[float, float]:
    """Median CPU and wall seconds of `fn()` over `rounds` runs. CPU time
    shows the work is not waiting on anything; wall time has the finer
    clock (Windows counts CPU time in 15.6 ms steps)."""
    cpu, wall = [], []
    for _ in range(rounds):
        start_cpu, start_wall = time.process_time(), time.perf_counter()
        fn()
        cpu.append(time.process_time() - start_cpu)
        wall.append(time.perf_counter() - start_wall)
    return statistics.median(cpu), statistics.median(wall)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--rounds", type=int, default=20)
    rounds = parser.parse_args().rounds

    setup = tb.kgc_setup(3, 2)
    ik, vk = tb.ica_setup()
    authority = AuthoritySettings(index=1, sk_share=setup.sk_shares[1], vk_ica=vk)
    results: dict[str, tuple[float, float]] = {}

    results["authority startup"] = _cpu(lambda: create_authority(authority), rounds)

    client = TestClient(create_authority(authority))
    gamma, _ = tb.ica_cert(b"alice@example.com", [1], ik)
    body = {"u": pr.serialize_G1(gamma[1].u_i).hex(), "sigma": gamma[1].sigma_i.hex()}

    def extract() -> None:
        assert client.post("/extract", json=body).status_code == 200

    results["authority /extract"] = _cpu(extract, rounds)
    results["auth /cert (3 tags)"] = _cpu(
        lambda: tb.ica_cert(b"alice@example.com", [1, 2, 3], ik), rounds
    )

    key = Ed25519PrivateKey.generate()
    api = TestClient(
        create_api(ApiSettings(storage=MemoryStorage(), session_public_key=key.public_key()))
    )
    bearer = {"Authorization": f"Bearer {session.issue(key, 'alice@example.com', 60)}"}
    envelope = hybrid.MAGIC + bytes(hybrid.MIN_ENVELOPE_BYTES + 1024 * 1024)

    def upload_download() -> None:
        headers = bearer | {"X-Recipient": "alice@example.com"}
        file_id = api.post("/files", content=envelope, headers=headers).json()["id"]
        assert api.get(f"/files/{file_id}", headers=bearer).content == envelope

    results["api upload+download 1 MiB"] = _cpu(upload_download, rounds)

    version = sys.version.split()[0]
    print(f"median seconds over {rounds} rounds ({sys.platform}, Python {version})")
    print(f"  {'':28} {'cpu':>7} {'wall':>7}")
    for name, (cpu, wall) in results.items():
        print(f"  {name:28} {cpu:7.3f} {wall:7.3f}")


if __name__ == "__main__":
    main()
