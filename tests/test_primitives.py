"""Tests for the primitive layer: serialisation round-trips, Lagrange
reconstruction, and pairing bilinearity.
"""

from __future__ import annotations

import random
from itertools import combinations

from tbibe import counters as ct
from tbibe import primitives as pr

# ---------------------------------------------------------------------------
# Serialisation round-trips
# ---------------------------------------------------------------------------

def test_g1_roundtrip_generator():
    data = pr.serialize_G1(pr.G1)
    assert len(data) == pr.G1_BYTES == 48
    assert pr.eq_G1(pr.deserialize_G1(data), pr.G1)


def test_g1_roundtrip_random_points():
    for k in [1, 2, 3, 1000, pr.curve_order - 1]:
        P = pr.scalar_mult_G1(pr.G1, k)
        data = pr.serialize_G1(P)
        assert len(data) == 48
        assert pr.eq_G1(pr.deserialize_G1(data), P)


def test_g2_roundtrip_generator():
    data = pr.serialize_G2(pr.G2)
    assert len(data) == pr.G2_BYTES == 96
    assert pr.eq_G2(pr.deserialize_G2(data), pr.G2)


def test_g2_roundtrip_random_points():
    for k in [1, 2, 3, 1000, pr.curve_order - 1]:
        Q = pr.scalar_mult_G2(pr.G2, k)
        data = pr.serialize_G2(Q)
        assert len(data) == 96
        assert pr.eq_G2(pr.deserialize_G2(data), Q)


def test_gt_roundtrip():
    for a, b in [(1, 1), (2, 3), (7, 11), (12345, 67890)]:
        f = pr.pairing(pr.scalar_mult_G1(pr.G1, a), pr.scalar_mult_G2(pr.G2, b))
        data = pr.serialize_GT(f)
        assert len(data) == pr.GT_BYTES == 576
        assert pr.deserialize_GT(data) == f


def test_zp_roundtrip():
    for x in [0, 1, 42, pr.curve_order - 1, 2 ** 200 % pr.curve_order]:
        data = pr.serialize_Zp(x)
        assert len(data) == pr.ZP_BYTES == 32
        assert pr.deserialize_Zp(data) == x % pr.curve_order


def test_deserialize_rejects_wrong_length():
    for fn, n in [
        (pr.deserialize_G1, pr.G1_BYTES),
        (pr.deserialize_G2, pr.G2_BYTES),
        (pr.deserialize_GT, pr.GT_BYTES),
        (pr.deserialize_Zp, pr.ZP_BYTES),
    ]:
        try:
            fn(b"\x00" * (n - 1))
        except ValueError:
            pass
        else:
            raise AssertionError(f"{fn.__name__} accepted a short payload")


# ---------------------------------------------------------------------------
# Lagrange reconstruction
# ---------------------------------------------------------------------------

def _random_polynomial(secret: int, degree: int, modulus: int) -> list:
    return [secret] + [random.randrange(modulus) for _ in range(degree)]


def _eval_polynomial(coeffs: list, x: int, modulus: int) -> int:
    return sum(c * pow(x, e, modulus) for e, c in enumerate(coeffs)) % modulus


def test_lagrange_reconstructs_known_secret_over_several_subsets():
    p = pr.curve_order
    random.seed(1234)
    secret = random.randrange(p)
    k = 5
    n = 12
    coeffs = _random_polynomial(secret, degree=k - 1, modulus=p)
    shares = {i: _eval_polynomial(coeffs, i, p) for i in range(1, n + 1)}

    all_indices = list(range(1, n + 1))
    subsets_tried = 0
    for subset in combinations(all_indices, k):
        subsets_tried += 1
        lambdas = pr.lagrange_coefficients(subset)
        reconstructed = 0
        for i in subset:
            reconstructed = (reconstructed + pr.mod_mul(lambdas[i], shares[i])) % p
        assert reconstructed == secret
        if subsets_tried >= 8:
            break
    assert subsets_tried >= 8


def test_lagrange_coeff_matches_lagrange_coefficients():
    subset = [2, 5, 9, 17]
    batch = pr.lagrange_coefficients(subset)
    for i in subset:
        assert pr.lagrange_coeff(i, subset) == batch[i]


def test_lagrange_k_of_1_is_identity():
    assert pr.lagrange_coeff(7, [7]) == 1


# ---------------------------------------------------------------------------
# Pairing bilinearity
# ---------------------------------------------------------------------------

def test_bilinearity_scalar_on_both_sides():
    base = pr.pairing(pr.G1, pr.G2)
    for a, b in [(1, 1), (3, 5), (7, 11), (123, 456)]:
        lhs = pr.pairing(pr.scalar_mult_G1(pr.G1, a), pr.scalar_mult_G2(pr.G2, b))
        rhs = pr.pow_GT(base, a * b)
        assert lhs == rhs


def test_bilinearity_additive_in_g1():
    # e(aP + bP, Q) == e(P, Q)^(a+b)
    Q = pr.G2
    a, b = 17, 29
    P_sum = pr.add_G1(pr.scalar_mult_G1(pr.G1, a), pr.scalar_mult_G1(pr.G1, b))
    lhs = pr.pairing(P_sum, Q)
    rhs = pr.pow_GT(pr.pairing(pr.G1, Q), a + b)
    assert lhs == rhs


def test_bilinearity_additive_in_g2():
    # e(P, aQ + bQ) == e(P, Q)^(a+b)
    P = pr.G1
    a, b = 13, 41
    Q_sum = pr.add_G2(pr.scalar_mult_G2(pr.G2, a), pr.scalar_mult_G2(pr.G2, b))
    lhs = pr.pairing(P, Q_sum)
    rhs = pr.pow_GT(pr.pairing(P, pr.G2), a + b)
    assert lhs == rhs


def test_pairing_matches_decomposed_miller_loop_and_final_exponentiation():
    P = pr.scalar_mult_G1(pr.G1, 991)
    Q = pr.scalar_mult_G2(pr.G2, 337)
    full = pr.pairing(P, Q)
    decomposed = pr.final_exponentiate(pr.miller_loop(P, Q))
    assert full == decomposed


def test_pairing_product_matches_manual_product():
    terms = [
        (pr.scalar_mult_G1(pr.G1, 3), pr.scalar_mult_G2(pr.G2, 5)),
        (pr.scalar_mult_G1(pr.G1, 7), pr.scalar_mult_G2(pr.G2, 11)),
        (pr.scalar_mult_G1(pr.G1, 13), pr.scalar_mult_G2(pr.G2, 17)),
    ]
    batched = pr.pairing_product(terms)
    acc = pr.FQ12.one()
    for P, Q in terms:
        acc = acc * pr.miller_loop(P, Q)
    manual = pr.final_exponentiate(acc)
    assert batched == manual


def test_pairing_equal_detects_mismatch():
    P, Q = pr.G1, pr.G2
    assert pr.pairing_equal([(P, Q)], [(P, Q)])
    tampered = pr.scalar_mult_G1(P, 2)
    assert not pr.pairing_equal([(P, Q)], [(tampered, Q)])


# ---------------------------------------------------------------------------
# Hashing: separately measurable, land in the right groups
# ---------------------------------------------------------------------------

def test_hash_to_g1_lands_on_curve_and_is_deterministic():
    from py_ecc.optimized_bls12_381 import b as curve_b
    from py_ecc.optimized_bls12_381 import is_on_curve

    h1 = pr.hash_to_G1(b"alice@example.com")
    h2 = pr.hash_to_G1(b"alice@example.com")
    h3 = pr.hash_to_G1(b"bob@example.com")
    assert is_on_curve(h1, curve_b)
    assert pr.eq_G1(h1, h2)
    assert not pr.eq_G1(h1, h3)


def test_hash_to_zp_in_range_and_deterministic():
    z1 = pr.hash_to_Zp(b"alice@example.com")
    z2 = pr.hash_to_Zp(b"alice@example.com")
    z3 = pr.hash_to_Zp(b"bob@example.com")
    assert 0 <= z1 < pr.curve_order
    assert z1 == z2
    assert z1 != z3


# ---------------------------------------------------------------------------
# OpCounter: switchable and per-phase scoped
# ---------------------------------------------------------------------------

def test_counting_off_by_default():
    assert ct.current() is None
    pr.scalar_mult_G1(pr.G1, 5)  # should not raise, should not count anywhere
    assert ct.current() is None


def test_counting_scopes_to_block():
    with ct.counting() as c:
        pr.scalar_mult_G1(pr.G1, 2)
        pr.scalar_mult_G2(pr.G2, 3)
        pr.mod_mul(2, 3)
        pr.mod_inv(5)
    assert c.T_e1 == 1
    assert c.T_e2 == 1
    assert c.T_m == 1
    assert c.T_inv == 1
    assert ct.current() is None  # counting stops outside the block


def test_pairing_product_counts_batched_not_per_term_final_exp():
    with ct.counting() as c:
        pr.pairing_product([
            (pr.G1, pr.G2),
            (pr.scalar_mult_G1(pr.G1, 2), pr.G2),
            (pr.scalar_mult_G1(pr.G1, 3), pr.G2),
        ])
    assert c.T_ml == 3
    assert c.T_fe == 1
