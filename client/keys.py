"""Client-side key retrieval: ask the key authorities for blind shares and
combine them into sk_ID locally (ADR-001, decision 1).

The private key is only ever assembled here. Every authority named in the
tags is asked in parallel; an authority that is down, slow, or answers with
something that fails verification is simply left out, and retrieval succeeds
as long as k valid shares remain.
"""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

import httpx

from tbibe import primitives as pr
from tbibe import scheme


class KeyRetrievalError(Exception):
    """Fewer than k authorities returned a valid share."""


@dataclass(frozen=True)
class PublicInfo:
    """The published parameters: Y, VK_KGC, W_KGC and the (n, k) structure."""
    pk: scheme.PublicParams
    vk: dict[int, scheme.G2Point]
    wk: dict[int, scheme.G1Point]
    n: int
    k: int


def _g1(hex_text: str) -> scheme.G1Point:
    P = pr.deserialize_G1(bytes.fromhex(hex_text))
    if not pr.in_subgroup_G1(P):
        raise ValueError("G1 point is not in the prime-order subgroup")
    return P


def _g2(hex_text: str) -> scheme.G2Point:
    P = pr.deserialize_G2(bytes.fromhex(hex_text))
    if not pr.in_subgroup_G2(P):
        raise ValueError("G2 point is not in the prime-order subgroup")
    return P


def parse_public(document: dict) -> PublicInfo:
    """Parse the dealer's `public.json` document."""
    n, k = int(document["n"]), int(document["k"])
    vk = {int(i): _g2(v) for i, v in document["vk"].items()}
    wk = {int(i): _g1(w) for i, w in document["wk"].items()}
    if not (1 <= k <= n) or set(vk) != set(range(1, n + 1)) or set(wk) != set(vk):
        raise ValueError("public parameters do not describe a (k, n) authority set")
    pk = scheme.PublicParams(g1=pr.G1, g2=pr.G2, Y=_g2(document["Y"]))
    return PublicInfo(pk=pk, vk=vk, wk=wk, n=n, k=k)


def load_public(path: Path) -> PublicInfo:
    return parse_public(json.loads(Path(path).read_text(encoding="ascii")))


def _request_share(
    http: httpx.Client, url: str, index: int, tag: scheme.CertTag
) -> scheme.ShareResponse | None:
    """One authority's share, or None for any failure. The share is not
    trusted yet -- `scheme.obtain_key` verifies it against the published v_i."""
    body = {"u": pr.serialize_G1(tag.u_i).hex(), "sigma": tag.sigma_i.hex()}
    try:
        response = http.post(f"{url.rstrip('/')}/extract", json=body)
        if response.status_code != 200:
            return None
        return scheme.ShareResponse(index=index, mu_i=_g1(response.json()["mu"]))
    except Exception:  # unreachable, timed out, or a malformed reply
        return None


def obtain_key(
    public: PublicInfo,
    endpoints: dict[int, str],
    gamma: dict[int, scheme.CertTag],
    td: dict[int, int],
    *,
    timeout: float = 10.0,
    verify: bool | str = True,
    binding_cache: scheme.DualCommitmentCache | None = None,
) -> scheme.G1Point:
    """Fetch shares from every authority that has both a tag and an endpoint,
    and reconstruct sk_ID. Raises `KeyRetrievalError` below the threshold.
    `verify` is passed to httpx: a CA bundle path for a private CA."""
    targets = sorted(set(gamma) & set(endpoints))
    if len(targets) < public.k:
        raise KeyRetrievalError(
            f"only {len(targets)} authorities to ask, the threshold is {public.k}"
        )

    with (
        httpx.Client(timeout=timeout, verify=verify) as http,
        ThreadPoolExecutor(len(targets)) as pool,
    ):
        futures = [pool.submit(_request_share, http, endpoints[i], i, gamma[i]) for i in targets]
        responses = [r for r in (f.result() for f in futures) if r is not None]

    sk_ID = scheme.obtain_key(
        public.pk, public.vk, public.wk, gamma, responses, td, public.k, binding_cache
    )
    if sk_ID is None:
        raise KeyRetrievalError(
            f"fewer than {public.k} of {len(targets)} authorities returned a valid share"
        )
    return sk_ID
