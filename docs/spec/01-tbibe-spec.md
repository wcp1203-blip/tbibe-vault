# TB-IBE Implementation Spec

Threshold Blind Identity-Based Encryption with Identity Authentication.
Type-3 instantiation over BLS12-381.

## Group typing

| Element | Group | Note |
|---|---|---|
| `H(ID)`, `u_i`, `mu_i`, `y_raw`, `D`, `sk_ID` | G1 | identity and key material |
| `Y = g2^MSK` | G2 | master public key |
| `v_i = g2^{SK_i}` | G2 | verification key vector `VK_KGC` |
| `w_i = g1^{SK_i}` | G1 | de-blinding commitment vector `W_KGC` |
| `C1 = g2^r` | G2 | ciphertext component |
| `C2` | GT | ciphertext component |

`W_KGC` exists because the share check forces `v_i` into G2, so the
de-blinding factor built from `v_i` would land in G2 and could not be
combined with `y_raw` in G1. The dual commitment is bound by an extra check
(below).

## Algorithms

### `Setup(lambda) -> PP`

Bilinear group parameters, `H : {0,1}* -> G1`. Publish `PP = (G, H)`.

### `ICA.Setup(PP) -> (ik_ICA, vk_ICA)`

Ed25519 keypair. Publish `vk_ICA`.

### `KGC.Setup(PP, n, k) -> (Y, VK_KGC, W_KGC, {SK_i})`

Dealer-free DKG. For the benchmark, simulate a Pedersen/GJKR-style DKG:

1. Each party `j in [n]` samples a degree-`(k-1)` polynomial `f_j` over Zp
2. Party `j` sends `f_j(i)` to party `i`
3. Party `i` sets `SK_i = sum_j f_j(i)`, which is `f(i)` for the implicit
   `f = sum_j f_j`
4. `MSK = f(0)` is never assembled anywhere

Then publish, for all `i in [n]`:

```
v_i = g2^{SK_i}        (VK_KGC in G2^n)
w_i = g1^{SK_i}        (W_KGC  in G1^n)
Y   = g2^{MSK}         (from the public commitments, not from MSK directly)
```

Precompute all `n` pairs `(v_i, w_i)` once at setup. This is the deliberate
trade: a one-time `O(n)` setup cost buys `O(1)`-per-share lookups on every
later key request.

**Expose this as a flag: `KGC.Setup(..., precompute_vk: bool)`.**

- `precompute_vk=True` (the scheme as specified): `v_i` and `w_i` are
  derived once at setup and looked up thereafter
- `precompute_vk=False` (counterfactual): `v_i` and `w_i` are derived on
  demand inside every key-issuing request

The paper claims the one-time setup cost is amortised away after a small
number of users. That claim is only measurable if the counterfactual exists
in code. The amortisation experiment in `04-benchmark-spec.md` runs both.

### `ICA.Cert(ID, I, ik_ICA) -> (Gamma, TD)`

Authenticate the user; on failure output `bot`. Otherwise, for each
`i in I` (`|I| >= k`):

```
td_i <- Zp                       # independent trapdoor per KGC
u_i  = H(ID) * g1^{td_i}         # in G1
sigma_i = Sign(ik_ICA, u_i)
```

Output `Gamma = {(u_i, sigma_i)}`, `TD = {td_i}`.

**Critical: `td_i` must be sampled fresh and independently for each `i`.**
A single shared trapdoor would make the tags routed to different servers
perfectly correlated. The per-server independence is the whole point of the
design.

### `IssueKey` (KGC side)

On receiving `M_user,i = (u_i, sigma_i)`:

```
if Verify(vk_ICA, u_i, sigma_i) fails: return bot
mu_i = u_i^{SK_i}                # in G1
```

The KGC holds no per-user state between requests.

### `ObtainKey` (user side)

On receiving `{mu_i}`:

1. **Share verification**, for each `i`, as one batched 2-term equation:

   ```
   e(mu_i, g2) == e(u_i, v_i)
   ```

   Cost: `2*T_ml + T_fe` per share.

2. **Dual-commitment binding**, for each `i` used in reconstruction:

   ```
   e(w_i, g2) == e(g1, v_i)
   ```

   This forces `log_{g1} w_i == log_{g2} v_i`, so the `w_i` used for
   de-blinding commits to the same exponent the share check certifies.
   Separate final exponentiation from step 1.

   Note: this check is over system-wide, per-`i` public values, so it can be
   done once at first use and cached, not per request. Implement both paths
   and measure them, since the amortisation matters for the Setup discussion.

3. Discard failing shares. Let `S` be the accepting set. If `|S| < k`,
   output `bot`.

4. Reconstruct:

   ```
   lambda_i = lagrange_coeff(i, S, p)
   y_raw    = prod_{i in S} mu_i^{lambda_i}          # G1
   D        = prod_{i in S} w_i^{lambda_i * td_i}    # G1
   sk_ID    = y_raw * D^{-1}                          # G1
   ```

Correctness: `sk_ID = H(ID)^{MSK}`.

### `Encrypt(Y, ID, M) -> C`

```
u_ID = H(ID)                     # G1
r <- Zp
C1 = g2^r                        # G2
C2 = M * e(u_ID, Y)^r            # GT
```

`M` is an element of GT.

### `Decrypt(sk_ID, C) -> M`

```
M = C2 / e(sk_ID, C1)
```

One online pairing.

## Sizes to verify

| Object | Expected |
|---|---|
| `sk_ID` | 48 bytes (G1) |
| Ciphertext | 672 bytes (G2 + GT) |
| PP overhead | `144n` bytes (`n*G2` for VK + `n*G1` for W) |
| ObtainKey traffic | `160k` bytes (`k` x 112 sent, `k` x 48 received) |

## Tests

1. **Round trip**: encrypt then decrypt recovers `M`, for several `(n,k)`
2. **Subset invariance**: every k-subset of valid shares reconstructs the
   *same* `sk_ID`
3. **Sub-threshold**: `k-1` valid shares produce `bot`, never a key
4. **Share tampering**: replace some `mu_i` with an arbitrary G1 element;
   the check must reject it. Sweep several tampered values including
   `mu_i * g1`, a random G1 point, and the identity element
5. **Reconstruction robustness**: with up to `k-1` corrupted servers
   returning arbitrary values, if at least `k` shares still pass
   verification, the reconstructed key must equal `H(ID)^MSK`
6. **Signature gate**: a tag with an invalid or absent ICA signature must be
   refused by `IssueKey`
7. **Trapdoor independence**: assert `td_i != td_j` for `i != j` within one
   certification session, and that the `u_i` are distinct group elements
8. **Dual commitment**: a `w_i` whose exponent does not match `v_i` must be
   rejected by the binding check
