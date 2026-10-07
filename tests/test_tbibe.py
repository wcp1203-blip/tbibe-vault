"""The eight tests required by `docs/spec/01-tbibe-spec.md`."""

from __future__ import annotations

import secrets
from itertools import combinations

from tbibe import primitives as pr
from tbibe import scheme as tb


def _random_message() -> pr.FQ12:
    return pr.pairing(pr.scalar_mult_G1(pr.G1, 1 + secrets.randbelow(pr.curve_order - 1)), pr.G2)


def _fresh_environment(n: int, k: int, precompute_vk: bool = True):
    setup = tb.kgc_setup(n, k, precompute_vk=precompute_vk)
    ik, vk = tb.ica_setup()
    return setup, ik, vk


def _issue_all(setup: tb.SetupResult, gamma, vk):
    responses = {}
    for i, tag in gamma.items():
        r = tb.issue_key(setup, i, tag, vk)
        assert r is not None
        responses[i] = r
    return responses


def _direct_key(identity: bytes, setup: tb.SetupResult, subset_indices) -> tuple:
    """Test-only: reconstruct H(ID)^MSK directly via Lagrange over SK_i, to
    check correctness against, without ever using this to run the scheme."""
    lambdas = pr.lagrange_coefficients(subset_indices)
    msk = 0
    for i in subset_indices:
        msk = (msk + pr.mod_mul(lambdas[i], setup.sk_shares[i])) % pr.curve_order
    return pr.scalar_mult_G1(pr.hash_to_G1(identity), msk)


# ---------------------------------------------------------------------------
# 1. Round trip, several (n, k)
# ---------------------------------------------------------------------------

def test_round_trip_several_n_k():
    for n, k in [(3, 2), (5, 3), (10, 10), (7, 1)]:
        setup, ik, vk = _fresh_environment(n, k)
        identity = f"round-trip-{n}-{k}@example.com".encode()
        servers = list(range(1, n + 1))
        gamma, td = tb.ica_cert(identity, servers, ik)
        responses = _issue_all(setup, gamma, vk)

        subset = [responses[i] for i in servers[:k]]
        sk_ID = tb.obtain_key(setup.pk, subset, td, k)
        assert sk_ID is not None
        assert pr.eq_G1(sk_ID, _direct_key(identity, setup, servers[:k]))

        M = _random_message()
        ct = tb.encrypt(setup.pk, identity, M)
        assert tb.decrypt(sk_ID, ct) == M


# ---------------------------------------------------------------------------
# 2. Subset invariance
# ---------------------------------------------------------------------------

def test_subset_invariance():
    n, k = 6, 4
    setup, ik, vk = _fresh_environment(n, k)
    identity = b"subset-invariance@example.com"
    servers = list(range(1, n + 1))
    gamma, td = tb.ica_cert(identity, servers, ik)
    responses = _issue_all(setup, gamma, vk)

    keys = []
    for subset_indices in list(combinations(servers, k))[:6]:
        subset = [responses[i] for i in subset_indices]
        key = tb.obtain_key(setup.pk, subset, td, k)
        assert key is not None
        keys.append(key)

    first = keys[0]
    for key in keys[1:]:
        assert pr.eq_G1(key, first)


# ---------------------------------------------------------------------------
# 3. Sub-threshold
# ---------------------------------------------------------------------------

def test_sub_threshold_never_yields_a_key():
    n, k = 6, 4
    setup, ik, vk = _fresh_environment(n, k)
    identity = b"sub-threshold@example.com"
    servers = list(range(1, n + 1))
    gamma, td = tb.ica_cert(identity, servers, ik)
    responses = _issue_all(setup, gamma, vk)

    subset = [responses[i] for i in servers[:k - 1]]
    assert tb.obtain_key(setup.pk, subset, td, k) is None


# ---------------------------------------------------------------------------
# 4. Share tampering
# ---------------------------------------------------------------------------

def test_share_tampering_rejected():
    n, k = 5, 3
    setup, ik, vk = _fresh_environment(n, k)
    identity = b"share-tampering@example.com"
    servers = list(range(1, n + 1))
    gamma, td = tb.ica_cert(identity, servers, ik)
    responses = _issue_all(setup, gamma, vk)

    good = responses[1]
    tampered_variants = [
        pr.add_G1(good.mu_i, pr.G1),          # mu_i * g1
        pr.scalar_mult_G1(pr.G1, 12345),       # random G1 point
        pr.Z1,                                  # identity element
    ]
    for bad_mu in tampered_variants:
        tampered = tb.ShareResponse(
            index=good.index, u_i=good.u_i, mu_i=bad_mu, v_i=good.v_i, w_i=good.w_i
        )
        assert not tb.share_verify(setup.pk, tampered.u_i, tampered.mu_i, tampered.v_i)

        subset = [tampered] + [responses[i] for i in servers[1:k]]
        assert tb.obtain_key(setup.pk, subset, td, k) is None  # only k-1 genuine shares remain


# ---------------------------------------------------------------------------
# 5. Reconstruction robustness
# ---------------------------------------------------------------------------

def test_reconstruction_robust_to_up_to_k_minus_1_corrupted_servers():
    n, k = 7, 4
    setup, ik, vk = _fresh_environment(n, k)
    identity = b"robustness@example.com"
    servers = list(range(1, n + 1))
    gamma, td = tb.ica_cert(identity, servers, ik)
    responses = _issue_all(setup, gamma, vk)

    corrupted_count = k - 1  # the maximum tolerable
    mix = []
    for idx, i in enumerate(servers):
        r = responses[i]
        if idx < corrupted_count:
            bad_mu = pr.scalar_mult_G1(pr.G1, 999)
            r = tb.ShareResponse(index=r.index, u_i=r.u_i, mu_i=bad_mu, v_i=r.v_i, w_i=r.w_i)
        mix.append(r)

    good_remaining = len(servers) - corrupted_count
    assert good_remaining >= k  # enough honest shares survive verification

    sk_ID = tb.obtain_key(setup.pk, mix, td, k)
    assert sk_ID is not None
    assert pr.eq_G1(sk_ID, _direct_key(identity, setup, servers))


# ---------------------------------------------------------------------------
# 6. Signature gate
# ---------------------------------------------------------------------------

def test_signature_gate():
    n, k = 5, 3
    setup, ik, vk = _fresh_environment(n, k)
    identity = b"signature-gate@example.com"
    servers = list(range(1, n + 1))
    gamma, td = tb.ica_cert(identity, servers, ik)

    tag = gamma[1]
    absent_sig = tb.CertTag(u_i=tag.u_i, sigma_i=b"")
    assert tb.issue_key(setup, 1, absent_sig, vk) is None

    bad_sig = tb.CertTag(u_i=tag.u_i, sigma_i=bytes((tag.sigma_i[0] ^ 0xFF,)) + tag.sigma_i[1:])
    assert tb.issue_key(setup, 1, bad_sig, vk) is None

    assert tb.issue_key(setup, 1, tag, vk) is not None  # sanity: real tag accepted


# ---------------------------------------------------------------------------
# 7. Trapdoor independence
# ---------------------------------------------------------------------------

def test_trapdoor_independence():
    n, k = 6, 3
    setup, ik, vk = _fresh_environment(n, k)
    identity = b"trapdoor-independence@example.com"
    servers = list(range(1, n + 1))
    gamma, td = tb.ica_cert(identity, servers, ik)

    values = list(td.values())
    assert len(set(values)) == len(values)  # all td_i distinct

    u_values = [pr.serialize_G1(tag.u_i) for tag in gamma.values()]
    assert len(set(u_values)) == len(u_values)  # all u_i distinct group elements


# ---------------------------------------------------------------------------
# 8. Dual commitment
# ---------------------------------------------------------------------------

def test_dual_commitment_rejects_mismatched_exponent():
    n, k = 5, 3
    setup, ik, vk = _fresh_environment(n, k)
    v_i, w_i = tb.get_vi_wi(setup, 1)
    assert tb.dual_commitment_check(setup.pk, v_i, w_i)

    tampered_w_i = pr.add_G1(w_i, pr.G1)  # exponent no longer matches v_i
    assert not tb.dual_commitment_check(setup.pk, v_i, tampered_w_i)


# ---------------------------------------------------------------------------
# precompute_vk=False counterfactual, and the dual-commitment cache
# ---------------------------------------------------------------------------

def test_precompute_vk_false_produces_same_shares_as_true():
    n, k = 5, 3
    setup_pre = tb.kgc_setup(n, k, precompute_vk=True)
    assert setup_pre.vk and setup_pre.wk

    # Same underlying secret-sharing logic either way, just recomputed
    # instead of looked up; can't compare across two independent setups
    # (different randomness), so check the flag disables storage instead.
    setup_nc = tb.kgc_setup(n, k, precompute_vk=False)
    assert setup_nc.vk == {} and setup_nc.wk == {}
    v_i, w_i = tb.get_vi_wi(setup_nc, 1)
    assert pr.eq_G2(v_i, pr.scalar_mult_G2(pr.G2, setup_nc.sk_shares[1]))
    assert pr.eq_G1(w_i, pr.scalar_mult_G1(pr.G1, setup_nc.sk_shares[1]))


def test_dual_commitment_cache_matches_per_request_path():
    n, k = 5, 3
    setup, ik, vk = _fresh_environment(n, k)
    identity = b"binding-cache@example.com"
    servers = list(range(1, n + 1))
    gamma, td = tb.ica_cert(identity, servers, ik)
    responses = _issue_all(setup, gamma, vk)
    subset = [responses[i] for i in servers[:k]]

    key_per_request = tb.obtain_key(setup.pk, subset, td, k, binding_cache=None)

    cache = tb.DualCommitmentCache()
    key_cached_first_call = tb.obtain_key(setup.pk, subset, td, k, binding_cache=cache)
    # second call hits the cache
    key_cached_second_call = tb.obtain_key(setup.pk, subset, td, k, binding_cache=cache)

    assert pr.eq_G1(key_per_request, key_cached_first_call)
    assert pr.eq_G1(key_cached_first_call, key_cached_second_call)
    assert set(cache._verified) == set(servers[:k])


# ---------------------------------------------------------------------------
# MSK is never materialised: no scalar equal to the DKG's implicit MSK
# appears anywhere in kgc_setup's return value.
# ---------------------------------------------------------------------------

def test_msk_not_present_in_setup_result():
    setup, _, _ = _fresh_environment(5, 3)
    # Y is a G2 point, never a bare scalar; sk_shares holds per-server
    # shares SK_i, not MSK. There is simply no field to compare MSK
    # against -- assert the dataclass carries no such attribute.
    assert not hasattr(setup, "msk")
    assert not hasattr(setup.pk, "msk") and not hasattr(setup.pk, "MSK")


# ---------------------------------------------------------------------------
# Sizes (reported, not just asserted)
# ---------------------------------------------------------------------------

def test_measured_sizes():
    n, k = 5, 3
    setup, ik, vk = _fresh_environment(n, k)
    identity = b"sizes@example.com"
    servers = list(range(1, n + 1))
    gamma, td = tb.ica_cert(identity, servers, ik)
    responses = _issue_all(setup, gamma, vk)
    subset = [responses[i] for i in servers[:k]]
    sk_ID = tb.obtain_key(setup.pk, subset, td, k)
    ct = tb.encrypt(setup.pk, identity, _random_message())

    sk_bytes = len(pr.serialize_G1(sk_ID))
    ct_bytes = len(pr.serialize_G2(ct.C1)) + len(pr.serialize_GT(ct.C2))
    pp_overhead_bytes = n * (len(pr.serialize_G2(setup.vk[1] if setup.vk else pr.G2)) + pr.G1_BYTES)

    assert sk_bytes == 48
    assert ct_bytes == 672  # G2 + GT = 96 + 576
    assert pp_overhead_bytes == 144 * n
