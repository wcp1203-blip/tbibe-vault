"""One-off dealer: generate the master-key shares and public parameters.

    python -m services.dealer --n 3 --k 2 --out secrets/

Writes `authority-<i>.share` (hex SK_i, one per key authority) and
`public.json` (n, k, Y, VK_KGC, W_KGC). Hand each share to its authority and
delete the local copy. See ADR-001, decision 3, for what this does and does
not protect against.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from tbibe import primitives as pr
from tbibe import scheme


def public_document(setup: scheme.SetupResult) -> dict:
    return {
        "n": setup.n,
        "k": setup.k,
        "Y": pr.serialize_G2(setup.pk.Y).hex(),
        "vk": {str(i): pr.serialize_G2(v).hex() for i, v in setup.vk.items()},
        "wk": {str(i): pr.serialize_G1(w).hex() for i, w in setup.wk.items()},
    }


def deal(n: int, k: int, out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    if any(out.glob("authority-*.share")) or (out / "public.json").exists():
        raise FileExistsError(f"{out} already holds key material; refusing to overwrite")
    setup = scheme.kgc_setup(n, k)
    for i, sk_i in setup.sk_shares.items():
        (out / f"authority-{i}.share").write_text(pr.serialize_Zp(sk_i).hex() + "\n", "ascii")
    (out / "public.json").write_text(json.dumps(public_document(setup), indent=2) + "\n", "ascii")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--n", type=int, required=True, help="number of key authorities")
    parser.add_argument("--k", type=int, required=True, help="threshold")
    parser.add_argument("--out", type=Path, required=True, help="output directory")
    args = parser.parse_args()
    deal(args.n, args.k, args.out)
    print(f"wrote {args.n} shares and public.json to {args.out}")


if __name__ == "__main__":
    main()
