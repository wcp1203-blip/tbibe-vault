"""Shared primitive layer for TB-IBE / BBH / E-17: pairing, hashing,
Lagrange interpolation, and compressed serialisation.

Curve: BLS12-381, Type-3 asymmetric pairing e : G1 x G2 -> GT.
Library: py_ecc (py_ecc.optimized_bls12_381), per `00-common-conventions.md`.

Every primitive call increments the active `OpCounter` (see counters.py).
Counting is a no-op unless a `counting()` block is active, so timing runs
and counting runs stay separate as required.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence

import py_ecc.bls.point_compression as _pc
import py_ecc.optimized_bls12_381 as _b
import py_ecc.optimized_bls12_381.optimized_pairing as _op
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from py_ecc.bls.hash_to_curve import (
    expand_message_xmd as _expand_message_xmd,
)
from py_ecc.bls.hash_to_curve import (
    hash_to_G1 as _hash_to_G1,
)
from py_ecc.bls.hash_to_curve import (
    os2ip as _os2ip,
)

from . import counters

# ---------------------------------------------------------------------------
# Curve constants
# ---------------------------------------------------------------------------

G1 = _b.G1
G2 = _b.G2
Z1 = _b.Z1  # G1 identity
Z2 = _b.Z2  # G2 identity
curve_order = _b.curve_order  # p: order of G1 / G2 / GT, and the Zp field
field_modulus = _b.field_modulus  # q: base field modulus, size of a G1/G2 coordinate

FQ12 = _b.FQ12

G1Point = tuple  # (FQ, FQ, FQ) in Jacobian coordinates
G2Point = tuple  # (FQ2, FQ2, FQ2)
GTElement = FQ12
Zp = int

# Domain separation tags, so this benchmark's hashes never collide with
# another ciphersuite's. hash_to_G1 uses the IETF hash-to-curve DST slot;
# hash_to_Zp reuses the same expand_message_xmd machinery aimed at the
# scalar field instead of the base field, per `00-common-conventions.md`:
# these are different costs and must not be substituted for each other.
DST_HASH_TO_G1 = b"TBIBE-BENCHMARK-BLS12381G1_XMD:SHA-256_SSWU_RO_"
DST_HASH_TO_ZP = b"TBIBE-BENCHMARK-BLS12381_XMD:SHA-256_HASH_TO_ZP_"

# Encodings, per the table in `00-common-conventions.md`.
G1_BYTES = 48
G2_BYTES = 96
GT_BYTES = 576
ZP_BYTES = 32
ED25519_SIG_BYTES = 64

# Security margin used by RFC 9380 hash-to-field: extra bits so the final
# reduction mod p is statistically close to uniform.
_HASH_TO_FIELD_SECURITY_BITS = 128


# ---------------------------------------------------------------------------
# Pairing
# ---------------------------------------------------------------------------

def miller_loop(P: G1Point, Q: G2Point) -> GTElement:
    """Miller loop only, no final exponentiation. Counts T_ml."""
    counters.bump("T_ml")
    if _b.is_inf(P) or _b.is_inf(Q):
        return FQ12.one()
    return _op.miller_loop(Q, P, final_exponentiate=False)


def final_exponentiate(f: GTElement) -> GTElement:
    """Final exponentiation of a Miller loop output. Counts T_fe."""
    counters.bump("T_fe")
    return _b.final_exponentiate(f)


def pairing(P: G1Point, Q: G2Point) -> GTElement:
    """A single, complete pairing e(P, Q). Counts T_p as one atomic op.

    Used where a scheme calls for exactly one pairing (e.g. TB-IBE/E-17
    decryption). For multi-term verification equations, use
    `pairing_product` instead so only one final exponentiation is paid.

    Deliberately does NOT call py_ecc's `optimized_pairing.pairing` /
    `miller_loop(..., final_exponentiate=True)`: that path's fused final
    exponentiation is the naive full-exponent computation, not the
    optimised easy-part/hard-part one that `final_exponentiate` (below)
    uses. `00-common-conventions.md` explicitly rules the naive path out.
    Composing the raw Miller loop with the optimised final exponentiation
    directly (bypassing the T_ml/T_fe-counted wrappers, so this call books
    only T_p) keeps this function both correct-fast and a fair, independent
    check against the decomposed T_ml + T_fe path in Table C.
    """
    counters.bump("T_p")
    if _b.is_inf(P) or _b.is_inf(Q):
        return FQ12.one()
    f = _op.miller_loop(Q, P, final_exponentiate=False)
    return _b.final_exponentiate(f)


def pairing_product(terms: Sequence[tuple[G1Point, G2Point]]) -> GTElement:
    """Batched pairing product: prod_i e(P_i, Q_i), one final exponentiation.

    Costs len(terms) * T_ml + 1 * T_fe. Two independently meaningful
    verification equations must each call this separately -- never combine
    their terms into one call, or a crafted input could cancel both checks
    at once.
    """
    if len(terms) == 0:
        raise ValueError("pairing_product requires at least one term")
    acc = FQ12.one()
    for P, Q in terms:
        acc = acc * miller_loop(P, Q)
    return final_exponentiate(acc)


def pairing_equal(lhs: Sequence[tuple[G1Point, G2Point]],
                   rhs: Sequence[tuple[G1Point, G2Point]]) -> bool:
    """Check prod e(lhs) == prod e(rhs) as one batched pairing product.

    The right-hand terms are moved to the left by negating their G1 leg,
    so the whole equation is evaluated with a single final exponentiation.
    """
    terms = list(lhs) + [(neg_G1(P), Q) for P, Q in rhs]
    return pairing_product(terms) == FQ12.one()


# ---------------------------------------------------------------------------
# Group arithmetic
# ---------------------------------------------------------------------------

def scalar_mult_G1(P: G1Point, k: int) -> G1Point:
    counters.bump("T_e1")
    return _b.multiply(P, k % curve_order)


def scalar_mult_G2(P: G2Point, k: int) -> G2Point:
    counters.bump("T_e2")
    return _b.multiply(P, k % curve_order)


def pow_GT(f: GTElement, k: int) -> GTElement:
    counters.bump("T_eT")
    return f ** (k % curve_order)


def add_G1(P: G1Point, Q: G1Point) -> G1Point:
    counters.bump("T_s1")
    return _b.add(P, Q)


def add_G2(P: G2Point, Q: G2Point) -> G2Point:
    counters.bump("T_s2")
    return _b.add(P, Q)


def mul_GT(f: GTElement, g: GTElement) -> GTElement:
    counters.bump("T_sT")
    return f * g


def neg_G1(P: G1Point) -> G1Point:
    """Point negation. Not a counted primitive (no OpCounter field for it)."""
    return _b.neg(P)


def neg_G2(P: G2Point) -> G2Point:
    return _b.neg(P)


def eq_G1(P: G1Point, Q: G1Point) -> bool:
    return _b.eq(P, Q)


def eq_G2(P: G2Point, Q: G2Point) -> bool:
    return _b.eq(P, Q)


# ---------------------------------------------------------------------------
# Zp arithmetic
# ---------------------------------------------------------------------------

def mod_mul(a: int, b: int, modulus: int = curve_order) -> int:
    counters.bump("T_m")
    return (a % modulus) * (b % modulus) % modulus


def mod_inv(a: int, modulus: int = curve_order) -> int:
    counters.bump("T_inv")
    return pow(a % modulus, modulus - 2, modulus)


# ---------------------------------------------------------------------------
# Hashing
# ---------------------------------------------------------------------------

def hash_to_G1(data: bytes) -> G1Point:
    """H : {0,1}* -> G1, RFC 9380 BLS12381G1_XMD:SHA-256_SSWU_RO_. Counts T_h."""
    counters.bump("T_h")
    return _hash_to_G1(data, DST_HASH_TO_G1, hashlib.sha256)


def hash_to_Zp(data: bytes) -> Zp:
    """H : {0,1}* -> Zp via RFC 9380 hash_to_field aimed at the scalar field.

    Distinct cost from hash_to_G1 (no SSWU map, no isogeny, no cofactor
    clearing) -- kept as a separate function per `00-common-conventions.md`.
    Counts T_hZp.
    """
    counters.bump("T_hZp")
    length = (curve_order.bit_length() + _HASH_TO_FIELD_SECURITY_BITS + 7) // 8
    uniform_bytes = _expand_message_xmd(data, DST_HASH_TO_ZP, length, hashlib.sha256)
    return _os2ip(uniform_bytes) % curve_order


# ---------------------------------------------------------------------------
# Signatures (Ed25519, for ICA / certificate signing -- same code path in
# every scheme, per `00-common-conventions.md`)
# ---------------------------------------------------------------------------

def ed25519_keygen() -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    counters.bump("T_sigkg")
    sk = Ed25519PrivateKey.generate()
    return sk, sk.public_key()


def ed25519_sign(sk: Ed25519PrivateKey, message: bytes) -> bytes:
    counters.bump("T_sign")
    return sk.sign(message)


def ed25519_verify(pk: Ed25519PublicKey, message: bytes, signature: bytes) -> bool:
    counters.bump("T_verify")
    try:
        pk.verify(signature, message)
        return True
    except InvalidSignature:
        return False


# ---------------------------------------------------------------------------
# Lagrange coefficients
# ---------------------------------------------------------------------------

def lagrange_coeff(i: int, subset: Sequence[int], modulus: int = curve_order) -> int:
    """lagrange_coeff(i, S, p) = prod_{j in S, j != i} (-j) * inv(i - j) mod p

    Evaluated at z = 0, per `00-common-conventions.md`. The numerator
    product and the denominator product are each accumulated once, then
    combined with a single modular inversion of the denominator -- not one
    inversion per (i,j) pair. Per index: k-2 T_m to build each product,
    plus 1 T_m to combine with the inverse -- 2k-3 T_m and 1 T_inv per
    index, k(2k-3) T_m and k T_inv total for `lagrange_coefficients`.

    Footnote: a shared prefix/suffix leave-one-out pass could compute all k
    numerator products in one O(k) pass instead of k independent O(k)
    passes, bringing the total to k^2+2k-2 T_m. That crosses below k(2k-3)
    only around k=5, and at this benchmark's k<=10 and T_m ~ 0.001-0.002 ms
    the saving is on the order of tens of microseconds -- not worth the
    added complexity here.
    """
    others = [j for j in subset if j != i]
    if not others:
        return 1
    numerator = (-others[0]) % modulus
    denominator = (i - others[0]) % modulus
    for j in others[1:]:
        numerator = mod_mul(numerator, (-j) % modulus, modulus)
        denominator = mod_mul(denominator, (i - j) % modulus, modulus)
    return mod_mul(numerator, mod_inv(denominator, modulus), modulus)


def lagrange_coefficients(subset: Sequence[int], modulus: int = curve_order) -> dict:
    """All Lagrange coefficients for `subset`, evaluated at z = 0."""
    subset = list(subset)
    return {i: lagrange_coeff(i, subset, modulus) for i in subset}


# ---------------------------------------------------------------------------
# Compressed serialisation
# ---------------------------------------------------------------------------

def serialize_G1(P: G1Point) -> bytes:
    compressed = _pc.compress_G1(P)
    return int(compressed).to_bytes(G1_BYTES, "big")


def deserialize_G1(data: bytes) -> G1Point:
    if len(data) != G1_BYTES:
        raise ValueError(f"G1 compressed encoding must be {G1_BYTES} bytes, got {len(data)}")
    return _pc.decompress_G1(int.from_bytes(data, "big"))


def serialize_G2(P: G2Point) -> bytes:
    c0, c1 = _pc.compress_G2(P)
    half = G2_BYTES // 2
    return int(c0).to_bytes(half, "big") + int(c1).to_bytes(half, "big")


def deserialize_G2(data: bytes) -> G2Point:
    if len(data) != G2_BYTES:
        raise ValueError(f"G2 compressed encoding must be {G2_BYTES} bytes, got {len(data)}")
    half = G2_BYTES // 2
    c0 = int.from_bytes(data[:half], "big")
    c1 = int.from_bytes(data[half:], "big")
    return _pc.decompress_G2((c0, c1))


def serialize_GT(f: GTElement) -> bytes:
    per_coeff = GT_BYTES // 12
    return b"".join(int(c).to_bytes(per_coeff, "big") for c in f.coeffs)


def deserialize_GT(data: bytes) -> GTElement:
    if len(data) != GT_BYTES:
        raise ValueError(f"GT uncompressed encoding must be {GT_BYTES} bytes, got {len(data)}")
    per_coeff = GT_BYTES // 12
    coeffs = tuple(
        int.from_bytes(data[i:i + per_coeff], "big")
        for i in range(0, GT_BYTES, per_coeff)
    )
    return FQ12(coeffs)


def serialize_Zp(x: int) -> bytes:
    return (x % curve_order).to_bytes(ZP_BYTES, "big")


def deserialize_Zp(data: bytes) -> int:
    if len(data) != ZP_BYTES:
        raise ValueError(f"Zp encoding must be {ZP_BYTES} bytes, got {len(data)}")
    return int.from_bytes(data, "big")


# ---------------------------------------------------------------------------
# Subgroup membership (for points received from an untrusted party)
# ---------------------------------------------------------------------------

def in_subgroup_G1(P: G1Point) -> bool:
    """True iff P lies in the order-p subgroup. Decompression only puts a
    point on the curve; this rules out the cofactor components."""
    return _b.is_inf(_b.multiply(P, curve_order))


def in_subgroup_G2(P: G2Point) -> bool:
    return _b.is_inf(_b.multiply(P, curve_order))
