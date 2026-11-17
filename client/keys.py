"""Client-side key retrieval: ask the key authorities for blind shares and
combine them into sk_ID locally (ADR-001, decision 1).

The private key is only ever assembled here. Every authority named in the
tags is asked in parallel, and each share is verified as it arrives; as soon
as k have passed, sk_ID is assembled from those k and the rest are not waited
for. An authority that is down, slow, or answers with something that fails
verification is simply left out, and retrieval succeeds as long as k valid
shares arrive.
"""

from __future__ import annotations

import json
import queue
import threading
from dataclasses import dataclass, field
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
    # The dual-commitment check depends only on (v_i, w_i), so its result is
    # kept for as long as these parameters are: once per authority per
    # process, not once per key request.
    binding: scheme.DualCommitmentCache = field(
        default_factory=scheme.DualCommitmentCache, compare=False, repr=False
    )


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
    """Ask every authority that has both a tag and an endpoint for its share,
    and reconstruct sk_ID from the first k that pass verification. Raises
    `KeyRetrievalError` once every authority has answered or timed out with
    fewer than k valid shares. `verify` is passed to httpx: a CA bundle path
    for a private CA. `binding_cache` defaults to the one kept on `public`.

    Each request runs on its own daemon thread with its own HTTP client, so
    returning early leaves the slow ones to finish or time out on their own
    without holding up the caller, or the process at exit."""
    targets = sorted(set(gamma) & set(endpoints))
    if len(targets) < public.k:
        raise KeyRetrievalError(
            f"only {len(targets)} authorities to ask, the threshold is {public.k}"
        )
    cache = binding_cache if binding_cache is not None else public.binding

    replies: queue.Queue[scheme.ShareResponse | None] = queue.Queue()

    def ask(i: int) -> None:
        share = None
        try:
            with httpx.Client(timeout=timeout, verify=verify) as http:
                share = _request_share(http, endpoints[i], i, gamma[i])
        finally:
            replies.put(share)

    for i in targets:
        threading.Thread(target=ask, args=(i,), daemon=True, name=f"share-{i}").start()

    accepted: list[scheme.ShareResponse] = []
    seen: set[int] = set()
    for _ in targets:
        if len(accepted) == public.k:
            break
        reply = replies.get()
        if reply is None or reply.index in seen:
            continue
        if scheme.accept_share(public.pk, public.vk, public.wk, gamma, td, reply, cache):
            seen.add(reply.index)
            accepted.append(reply)

    if len(accepted) < public.k:
        raise KeyRetrievalError(
            f"fewer than {public.k} of {len(targets)} authorities returned a valid share"
        )
    return scheme.reconstruct(public.wk, accepted, td)
