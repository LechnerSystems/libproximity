# Security arguments

This file collects the arguments for the parts of libproximity that are its own design. They are proof
sketches, not machine-checked proofs, and they were not reviewed by a third party.

**Scope.** The arguments assume ideal primitives: HMAC-SHA-256 is a PRF, the composite KEM is IND-CCA
secure. They say nothing about the Rust code, side channels, or how an application stores keys. The Tamarin
model in [formal/ake.spthy](formal/ake.spthy) checks the key exchange in the symbolic model only; its header
says what it leaves out. A green CI run of either is not a proof of the implementation.

## 1. Key exchange

The exchange has the structure of the generic KEM-based authenticated key exchange of Fujioka, Suzuki,
Xagawa and Yoneyama (PKC 2012), which has a proof in the CK+ model, and of its instance Kyber.AKE (Bos et
al., EuroS&P 2018). Both derive the session key from three KEM secrets: one to each static key and one to an
ephemeral key. libproximity differs in three places, and only these are its own design:

1. **Combiner:** each KEM step is a composite of ECDH on P-384 and ML-KEM-1024 with the combiner of NIST
   SP 800-227, which preserves IND-CCA if one component is IND-CCA (random oracle model).
2. **Transcript:** the key derivation binds the purpose, both identity keys and both messages. FSXY bind
   the identities and messages through the session identifier; adding the purpose separates the two uses
   without changing the argument.
3. **Key confirmation:** HMAC tags per SP 800-227, section 4.4, with a key that is derived next to `k_AB`
   and used only for them. The tags are computed after the key is fixed, so they do not change the key's
   secrecy; they add explicit authentication.

The symbolic model checks secrecy, weak forward secrecy, injective agreement on `(pair_id, k_AB)` in both
directions, resistance to key-compromise impersonation, no unknown key share, and purpose separation.
Its adversary can corrupt static keys only. It has no reveal of a session key, a session state or an
ephemeral key, so it does not check the CK+ properties that rest on such reveals. For those the argument
relies on the FSXY proof alone.

## 2. The chain

`c_0 = HMAC(k_AB, "libproximity/v5/chain" ‖ pair_id ‖ direction ‖ side_m ‖ radius_m ‖ margin_m ‖ K ‖ C ‖ not_after ‖ slot_s ‖ min_interval_s)`,
`c_n = HMAC(c_{n-1}, "libproximity/v5/step")`. The masks of run `n` are
`HMAC(c_n, "libproximity/v5/pet" ‖ …)` and the canary order uses `HMAC(c_n, "libproximity/v5/canary" ‖ …)`.

**Claim.** An attacker who learns `c_n` learns nothing about the masks of runs before `n`, as long as HMAC
is a PRF.

**Argument.** Under one key `c_{m}`, the chain step and the masks of run `m` are PRF outputs on different
inputs: the step label differs from the mask and canary labels in its 17th byte (index 16, after the common prefix `libproximity/v5/`), so no input is a prefix
of another. A PRF gives jointly pseudo-random outputs on distinct inputs, so `c_{m+1}` is independent of the
masks of run `m` up to the PRF advantage. By induction over `m = n-1, …, 0`, the view `c_n` is independent
of every earlier mask, with a loss of `n` times the PRF advantage. The device erases `c_{m}` as soon as it
holds `c_{m+1}`, so no earlier key exists to be stolen.

The chain protects only the past. `c_n` determines every later key, so a stolen chain key evaluates every
later run of that direction until the chain ends (whitepaper, Limitations).

## 3. Numbers from the PRF modulo p

`k1 = X1 mod p` and `k2 = X2 mod p` for 128-bit values `X1`, `X2`, and `r = (X1 mod (p − 1)) + 1`, with
`p = 2^32 + 15`.

**Claim.** If `X` is uniform on `[0, 2^128)`, `X mod m` is within statistical distance `m / 2^128` of the
uniform distribution on `[0, m)`.

**Argument.** Write `2^128 = q · m + t` with `0 ≤ t < m`. The values below `t` occur `q + 1` times, the
others `q` times. The statistical distance is `t (m − t) / (m · 2^128) ≤ m / (4 · 2^128)`, below
`m / 2^128`. For `m = p` this is below `2^-95`, for `m = p − 1` the same. `r` is therefore uniform on
`[1, p − 1]` up to `2^-95`, which is the condition of FIPS 186-5, appendix A.4.1. Over `2^40` runs the
total distance stays below `2^-55`.

## 4. Batches and canaries

A run has `n = K + C` entries. Entry `i` uses the masks `k1_i`, `k2_i` from the chain key `c_n` and the
blinding factor `r_i` from B's server key `k_r,day` and the batch salt, all from PRF inputs that contain `i`.
The two parties hold `c_n`; only the server holds `k_r,day`.

**Claim 1 (server).** The server's view of one honest run, the `n` values of B and the `n` values of A, is
simulatable without the cells, up to the PRF advantage and section 3.

**Argument.** B sends `m_B,i = r_i · (v_i + k1_i) + k2_i` and A sends `m_A,i = a_i + k1_i`. The server
knows `r_i` and answers `r_i · m_A,i − m_B,i = r_i · (a_i − v_i) − k2_i`. With `k1_i` and `k2_i` uniform
and independent, `m_A,i` is uniform for every `a_i`, and `m_B,i` is uniform given `m_A,i` and `r_i` because
`k2_i` appears only there. The `2n` values are therefore uniform and independent, which a simulator draws
without knowing `v_i` or `a_i`. This is the argument of Narayanan et al. for one instance, applied to `n`
instances with independent keys.

**Claim 2 (A).** A learns from a run only, for each entry, whether `a_i = v_i`.

**Argument.** A adds `k2_i` to the answer and obtains `z_i = r_i · (a_i − v_i)`. For `a_i = v_i` this is 0. For
`a_i ≠ v_i` it is a non-zero residue times `r_i`, which is uniform on `[1, p − 1]` and unknown to A, so
`z_i` is uniform on the non-zero residues and carries nothing beyond the bit. B puts the same `v_i = b` in
every entry that is not a canary. Because the masks are independent, the repetition adds nothing beyond the
bits. A malicious A thus tests, per run, whether `b` is among `K` values of its choice.

**Claim 3 (canaries).** A server that changes the value of an entry before evaluation is detected with
probability `C / n` for one changed entry, and with probability `1 − (n − C choose j) / (n choose j)` for
`j` changed entries.

**Argument.** Canary entries hold the same value `CANARY` on both sides, so an honest run gives `z_i = 0`
there. Adding `δ ≠ 0` to A's or B's value of entry `i` gives `z_i = r_i · δ ≠ 0` or a value that is
uniform and non-zero; swapping or replaying entries does the same, because each entry has masks of its own.
The canary positions come from `c_n`, which the server does not know, so the changed entries are a set that
is independent of the canary set. A misses the change only if no changed entry is a canary, which has the
probability above. Changing every entry is always detected, because the library requires `C ≥ 1`.
Changing every entry that is not a canary goes unnoticed with probability `1 / binom(K + C, K)`, so the
library requires `C ≥ K`. A malicious B can break the canaries itself, so a failure
does not tell A who changed the run.

**Not covered.** The server and one party together learn the other party's cell. A run that the server
changes is detected afterwards, not prevented. What the application does after a match is outside these
claims; `pet::client::Client` keeps the messages the same in every case.
