"""TB-IBE: Threshold Blind Identity-Based Encryption with Identity
Authentication. Type-3 instantiation over BLS12-381, per `docs/spec/01-tbibe-spec.md`.

Dealer-free KGC.Setup. `kgc_setup` simulates a Pedersen/GJKR-style DKG
in-process (there is no real network here, so all n parties' steps just run
sequentially): each party samples its own polynomial, and the master public
key `Y` is aggregated from each party's Feldman commitment to its own
constant term, `Y = prod_j g2^{f_j(0)}`, computed as a product of published
G2 elements. MSK = sum_j f_j(0) is never computed as a scalar anywhere in
this module, transiently or otherwise -- dealer-free key generation is a
claimed TB-IBE contribution, and this is the property that makes it true.

(A party's own combined share SK_i = sum_j f_j(i) *is* computed as a plain
scalar -- that's the party's legitimate per-server secret, not the master
secret, and the scheme requires it to derive v_i/w_i and to run IssueKey.)
"""

from __future__ import annotations

import secrets
from collections.abc import Sequence
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from . import primitives as pr

G1Point = tuple
G2Point = tuple
GTElement = pr.FQ12


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class PublicParams:
    g1: G1Point   # G1 generator
    g2: G2Point   # G2 generator
    Y: G2Point    # g2^MSK, master public key


@dataclass(frozen=True)
class SetupResult:
    pk: PublicParams
    vk: dict[int, G2Point]         # VK_KGC: v_i = g2^{SK_i}, published
    wk: dict[int, G1Point]         # W_KGC: w_i = g1^{SK_i}, published
    sk_shares: dict[int, int]      # SK_i, held by key server i
    n: int
    k: int


@dataclass(frozen=True)
class CertTag:
    """One entry of Gamma: (u_i, sigma_i) sent to key server i."""
    u_i: G1Point
    sigma_i: bytes


@dataclass(frozen=True)
class ShareResponse:
    """Key server i's reply to a key-issuing request: M_KGC,i = mu_i.

    The server sends nothing else. The user checks mu_i against the
    published v_i/w_i, never against values supplied in the reply.
    """
    index: int
    mu_i: G1Point


@dataclass(frozen=True)
class Ciphertext:
    C1: G2Point
    C2: GTElement


# ---------------------------------------------------------------------------
# Setup
# ---------------------------------------------------------------------------

def _random_scalar() -> int:
    return 1 + secrets.randbelow(pr.curve_order - 1)


def _random_polynomial(degree: int) -> list[int]:
    return [_random_scalar() for _ in range(degree + 1)]


def _eval_polynomial(coeffs: Sequence[int], x: int) -> int:
    """Horner's method, highest degree first. A degree-(k-1) polynomial (k
    coefficients) needs k-1 multiplications: the leading coefficient seeds
    the accumulator directly, with nothing yet to multiply it into."""
    rev = list(reversed(coeffs))
    result = rev[0]
    for c in rev[1:]:
        result = (pr.mod_mul(result, x) + c) % pr.curve_order
    return result


def ica_setup() -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    """ICA.Setup(PP) -> (ik_ICA, vk_ICA)."""
    sk, pk = pr.ed25519_keygen()
    return sk, pk


def kgc_setup(n: int, k: int) -> SetupResult:
    """KGC.Setup(PP, n, k) -> (Y, VK_KGC, W_KGC, {SK_i})."""
    if not (1 <= k <= n):
        raise ValueError(f"require 1 <= k <= n, got k={k}, n={n}")

    g1, g2 = pr.G1, pr.G2

    dealer_polynomials = {j: _random_polynomial(degree=k - 1) for j in range(1, n + 1)}

    # Feldman commitment to each dealer's own constant term. Y is the
    # product of these -- a G2 group operation over public values, never a
    # scalar sum of the f_j(0) values themselves.
    Y: G2Point | None = None
    for j in range(1, n + 1):
        commitment = pr.scalar_mult_G2(g2, dealer_polynomials[j][0])
        Y = commitment if Y is None else pr.add_G2(Y, commitment)

    # Party i's own combined share SK_i = sum_j f_j(i). This is i's
    # legitimate secret, not MSK, so assembling it is fine.
    sk_shares: dict[int, int] = {}
    for i in range(1, n + 1):
        total = 0
        for j in range(1, n + 1):
            total = (total + _eval_polynomial(dealer_polynomials[j], i)) % pr.curve_order
        sk_shares[i] = total

    pk = PublicParams(g1=g1, g2=g2, Y=Y)

    vk: dict[int, G2Point] = {}
    wk: dict[int, G1Point] = {}
    for i in range(1, n + 1):
        vk[i] = pr.scalar_mult_G2(g2, sk_shares[i])
        wk[i] = pr.scalar_mult_G1(g1, sk_shares[i])

    return SetupResult(pk=pk, vk=vk, wk=wk, sk_shares=sk_shares, n=n, k=k)


# ---------------------------------------------------------------------------
# ICA.Cert
# ---------------------------------------------------------------------------

def ica_cert(
    identity: bytes, target_indices: Sequence[int], ik_ICA: Ed25519PrivateKey
) -> tuple[dict[int, CertTag], dict[int, int]]:
    """ICA.Cert(ID, I, ik_ICA) -> (Gamma, TD), for |I| >= k.

    Each td_i is sampled fresh and independently -- a shared trapdoor would
    make the tags routed to different servers perfectly correlated, which
    defeats per-server request unlinkability.
    """
    u_ID = pr.hash_to_G1(identity)
    gamma: dict[int, CertTag] = {}
    td: dict[int, int] = {}
    for i in target_indices:
        td_i = _random_scalar()
        u_i = pr.add_G1(u_ID, pr.scalar_mult_G1(pr.G1, td_i))
        sigma_i = pr.ed25519_sign(ik_ICA, pr.serialize_G1(u_i))
        gamma[i] = CertTag(u_i=u_i, sigma_i=sigma_i)
        td[i] = td_i
    return gamma, td


# ---------------------------------------------------------------------------
# IssueKey (KGC side, one key server at a time)
# ---------------------------------------------------------------------------

def issue_share(
    sk_i: int, i: int, tag: CertTag, vk_ICA: Ed25519PublicKey
) -> ShareResponse | None:
    """IssueKey as key server i runs it, holding only its own SK_i: verifies
    the ICA signature, returns None (bot) on failure. The KGC holds no
    per-user state between requests."""
    if not pr.ed25519_verify(vk_ICA, pr.serialize_G1(tag.u_i), tag.sigma_i):
        return None
    return ShareResponse(index=i, mu_i=pr.scalar_mult_G1(tag.u_i, sk_i))


def issue_key(
    setup: SetupResult, i: int, tag: CertTag, vk_ICA: Ed25519PublicKey
) -> ShareResponse | None:
    """`issue_share` for server i of an in-process `SetupResult`."""
    return issue_share(setup.sk_shares[i], i, tag, vk_ICA)


# ---------------------------------------------------------------------------
# ObtainKey (user side): share verification, dual-commitment binding,
# reconstruction
# ---------------------------------------------------------------------------

def share_verify(pk: PublicParams, u_i: G1Point, mu_i: G1Point, v_i: G2Point) -> bool:
    """e(mu_i, g2) == e(u_i, v_i). 2*T_ml + T_fe."""
    return pr.pairing_equal([(mu_i, pk.g2)], [(u_i, v_i)])


def dual_commitment_check(pk: PublicParams, v_i: G2Point, w_i: G1Point) -> bool:
    """e(w_i, g2) == e(g1, v_i). 2*T_ml + T_fe, its own final exponentiation
    -- never fused with share_verify's."""
    return pr.pairing_equal([(w_i, pk.g2)], [(pk.g1, v_i)])


class DualCommitmentCache:
    """Caches the dual-commitment binding-check result per server index.

    The check is over system-wide, per-i public values (v_i, w_i) that
    never change once published, so it only needs to be paid once per
    server, ever -- not once per key request. Passing an instance of this
    to `obtain_key` gets the cached path; passing None gets the per-request
    path, so both are independently measurable.
    """

    def __init__(self) -> None:
        self._verified: dict[int, bool] = {}

    def check(self, pk: PublicParams, i: int, v_i: G2Point, w_i: G1Point) -> bool:
        if i not in self._verified:
            self._verified[i] = dual_commitment_check(pk, v_i, w_i)
        return self._verified[i]


def obtain_key(
    pk: PublicParams,
    vk: dict[int, G2Point],
    wk: dict[int, G1Point],
    gamma: dict[int, CertTag],
    responses: Sequence[ShareResponse],
    td: dict[int, int],
    k: int,
    binding_cache: DualCommitmentCache | None = None,
) -> G1Point | None:
    """ObtainKey: verify each share, discard failures, reconstruct sk_ID.

    `vk`/`wk` are the published VK_KGC/W_KGC and `gamma` the user's own
    tags; a reply for an unknown or repeated server index is discarded.

    `binding_cache=None` runs the dual-commitment check per request (the
    default, always-correct path); passing a `DualCommitmentCache` reuses a
    cached result across calls for the same server index.
    """
    accepted: list[ShareResponse] = []
    seen: set[int] = set()
    for r in responses:
        if r.index in seen:
            continue
        if not accept_share(pk, vk, wk, gamma, td, r, binding_cache):
            continue
        seen.add(r.index)
        accepted.append(r)

    if len(accepted) < k:
        return None
    return reconstruct(wk, accepted, td)


def accept_share(
    pk: PublicParams,
    vk: dict[int, G2Point],
    wk: dict[int, G1Point],
    gamma: dict[int, CertTag],
    td: dict[int, int],
    r: ShareResponse,
    binding_cache: DualCommitmentCache | None = None,
) -> bool:
    """Whether one reply is a share `obtain_key` would use: for a known
    server index the user holds a tag and trapdoor for, passing
    `share_verify` and the dual-commitment binding check. Does not look at
    repeats; that is the caller's to track."""
    i = r.index
    if i not in vk or i not in wk or i not in gamma or i not in td:
        return False
    if not share_verify(pk, gamma[i].u_i, r.mu_i, vk[i]):
        return False
    if binding_cache is not None:
        return binding_cache.check(pk, i, vk[i], wk[i])
    return dual_commitment_check(pk, vk[i], wk[i])


def reconstruct(
    wk: dict[int, G1Point], accepted: Sequence[ShareResponse], td: dict[int, int]
) -> G1Point:
    """sk_ID from shares that already passed `accept_share`, one per server
    index, at least k of them: Lagrange-combine the mu_i and strip the
    trapdoor blinding through W_KGC."""
    indices = [r.index for r in accepted]
    lambdas = pr.lagrange_coefficients(indices)

    y_raw: G1Point | None = None
    D: G1Point | None = None
    for r in accepted:
        lam = lambdas[r.index]
        term_y = pr.scalar_mult_G1(r.mu_i, lam)
        y_raw = term_y if y_raw is None else pr.add_G1(y_raw, term_y)

        exponent = pr.mod_mul(lam, td[r.index])
        term_d = pr.scalar_mult_G1(wk[r.index], exponent)
        D = term_d if D is None else pr.add_G1(D, term_d)

    return pr.add_G1(y_raw, pr.neg_G1(D))


# ---------------------------------------------------------------------------
# Encrypt / Decrypt
# ---------------------------------------------------------------------------

def encrypt(pk: PublicParams, identity: bytes, message: GTElement) -> Ciphertext:
    """Encrypt(Y, ID, M) -> C."""
    u_ID = pr.hash_to_G1(identity)
    r = _random_scalar()
    C1 = pr.scalar_mult_G2(pk.g2, r)
    base = pr.pairing(u_ID, pk.Y)
    C2 = pr.mul_GT(pr.pow_GT(base, r), message)
    return Ciphertext(C1=C1, C2=C2)


def decrypt(sk_ID: G1Point, ct: Ciphertext) -> GTElement:
    """Decrypt(sk_ID, C) -> M. One online pairing (division folded in via
    negating sk_ID, so no separate GT inversion is needed)."""
    return pr.mul_GT(ct.C2, pr.pairing(pr.neg_G1(sk_ID), ct.C1))
