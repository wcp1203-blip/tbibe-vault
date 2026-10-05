from py_ecc.optimized_bls12_381 import G1, G2, multiply, pairing


def test_pairing_is_bilinear():
    a, b = 5, 7
    lhs = pairing(multiply(G2, b), multiply(G1, a))
    rhs = pairing(G2, G1) ** (a * b)
    assert lhs == rhs
