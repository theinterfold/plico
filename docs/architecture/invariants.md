# Plico: invariants

## Enforced now

`plico-math` supports [scalar arithmetic][scalar tests], [polynomial addition][polynomial tests]
and [negacyclic multiplication][product] for [public inputs only][security]. Callers supply
the coefficient and limb order and choose the roots required by their protocol.

| ID | Guarantee | Regression check |
|---|---|---|
| A1 | Match degree and ordered moduli by value. | At degree 8, accept restored `[17, 97]`. [Reject][mismatch] `[97, 17]` and `[17, 113]` before any write. |
| A2 | Import only `0 ≤ x < q` in each limb. Compare all 64 modulus bits and scan every word after checking length. | At `q = 17`, [accept `16` and reject `17` and `2³²`][import]. [Distinguish][modulus] `17` from `2³² + 17`. [Count][scan] invalid words across limbs. |
| A3 | Bound sums, products and carries before narrowing. Use one conditional subtraction for each correction at `q` or `2q`. | [Verify][estimate] `0 ≤ ab − kq < 2q` at full width, including [lazy `a < 2q`][lazy] with `b < q`. [Check both correction ranges][fold]. |
| A4 | Add coefficients and multiply evaluations in matching order. Invert with the original transform. | [Reject mixed forms][forms] at compile time. [Reject a permutation][order] before any write. Require [`X⁷·X = −1`][product] and [signed convolution][convolution]. |
| A8 | Public parameters fix the transform schedule. One table and two disjoint operands each need `n` words per limb. No extra scratch. | [Check slice bounds][size], [setup][setup] and [both capacities][capacity] before writing. Check [operation counts][qualification] and [build without an allocator][workspace]. |
| A10 | Fixed roots determine the ordered evaluation slots and canonical outputs. | [Check][points] the image of `X` and a supplied inverse vector. [Repeat][profiles] across the profile and auxiliary primes. |
| A12 | Drop clears the stored scalar word. Temporary scopes clear entire residue and byte slices on return, error or Rust unwinding. Product cleanup starts once both buffers fit. | [Require scalar drop][drop] and [review stores][qualification]. [Reject overlap and escaping borrows][escape]. [Check reuse][clear] and [stop during fill, after multiplication or during conversion][lifecycle]. |

### A3: multiplication and reduction

| Test | Expected | Why check it |
|---|---|---|
| [Shared reciprocal][reciprocal], `q = 8` | `μ = ⌊2¹²⁸/q⌋ = 2¹²⁵` | `reduce(8)` returns `0` with either `2¹²⁵` or `2¹²⁵ − 1`. |
| [Generalized Shoup][shoup-test], `(q−1)²`, `q = 2⁶²−1` | [Mazonka et al., Eq. (2)][shoup]: `k = q−3`, then `q+1 → 1` | A switch to [Barrett][d9] changes `k` to `q−2` but still returns `1`. |
| [Wide product][wide], `(q−1)²`, `q = 4503599637200897` | `1` | Reducing only the low word gives `96636764160000`. |
| [Barrett][carry], `17·(2⁶⁴+1) mod 17` | `0` | Dropping the carry between cross-products leaves `17` after correction. |

## Future requirements

### Arithmetic

`plico-bfv` selects the lift, rounding rule and operand bounds. `plico-math` checks the
ring and arithmetic ranges.

| ID | Requirement | Acceptance check |
|---|---|---|
| A5 | Preserve the caller’s chosen lift. | Extend `16 mod 17` to modulus 13. New limb: canonical `16 → 3`, centered `−1 → 12`. |
| A6 | For odd `Q`, decode `u` as `⌊(t·u + (Q−1)/2)/Q⌋ mod t`. | At `Q = 17, t = 5`, require `15 → 4` and `16 → 0`. Truncation misses the wrap. |
| A7 | For a signed sum of `n` products with operand bounds `A,B`, require auxiliary modulus product `P > 2nAB`. | `n = 8`, all `aᵢ = 1, bᵢ = 2`: coefficient 7 is `16 ≡ −1 mod 17`. Reject `P = 17` even for zeros under the same bounds. |

### Operations

| ID | Requirement | Acceptance check |
|---|---|---|
| A8 | Public parameters alone determine the kernel and scratch size. | Compare plans for zero and maximal inputs. Audit both crates for secret-dependent fallbacks. |
| A9 | Witnesses satisfy the integer identity. | For `3 = 17 + 7r`, accept `−2`. Reject `−1`, which still passes modulo 7. |
| A10 | Fixed inputs and labelled randomness give identical outputs across targets and schedules. | Reverse worker completion order. Match public rows, bytes, statements and commitments to the same vectors. Reject swapped labels. |
| A11 | Interpolate at authenticated committee coordinates. | Modulo 17, the line through `(2,11)` and `(5,3)` has constant `5`. Renumbering to `1,2` gives `2`. |
| A12 | Owners clear all secret copies on success, error and cancellation across workers. | Fail a worker late. Check scratch before reuse. Inspect conversion buffers, witnesses and partial sponge states. |

### Where checks meet

#### Parameters and representation

- **Wider inputs (A3, A7, A9).** Recompute the product range in `plico-math` and signed
  quotient width in `plico-bfv`. Test the extreme product and an off-by-one quotient.
- **Noise (A6, A9).** Require `2·(Z + t·N·B_sm) < Q` at each [profile] depth.
  `Z` bounds scaled error; `N·B_sm` bounds aggregate smudging. Recheck when the lift,
  sampler, roster or rounding changes.
- **[Evaluator limits][evaluator] (A6, A9).** For sums of up to 5,000 fresh inputs followed
  by products to depth 3, independently reject input 5,001, depth 4 and post-product addition.
- **Seeded rows (A4, A10).** The [sampler][seed] fills evaluation slots directly.
  Changing the root can permute them. After [transform][ntt] or sampling changes, compare
  the ordered images of `X` and fixed-seed [rows and commitments][rows].

#### Setup

- **Deal (A9, A10).** The application authenticates contributions and verifies proofs.
  Plico binds each dealer’s PK, D0 and D2 to one C2a secret commitment. Use the same `H`
  ordered contributions for all three and both share sums. Reject a substituted D2 even
  with matching party IDs.
- **Recipient (A10, A12).** The [key commitment][bindings] omits the owner. Match each C3
  recipient and transport key to the application’s frozen C0 records. Change only the
  recipient: Plico must reject the row before publication.
- **[Key reuse][reuse] (A10, A12).** Small can reuse one checked key for six secret and six
  noise rows. Give each row independent randomness and clear its scratch.

#### Output authorization (A9, A10)

| Stage | Owner | Required check |
|---|---|---|
| [Admission][admission] | Application | Require proofs of encryption and plaintext bounds on the same `k1`. |
| Evaluation | Guest | Recompute the ordered root, apply the pinned selection and reject changed bytes on reread. |
| Receipt | Application | Check the admitted set, count and all selection and evaluation metadata. Reject even a change to the pinned program image alone. |
| [Output width][width] | Evaluator | Enforce the bound before publication. The application requires evidence of this bound to authorize a complete result. |
| [Opening][opening] | Plico | Before slot reservation, reject missing or mismatched authorization and execution limits outside the profile. |

**Authorization fields:** canonical bytes, digest, commitment, version, session, key,
roster, domain, output position and execution limits.

**Width test:** C6 checks the full share relation; C7 opens a prefix. Neither proves
a zero plaintext tail. For 50 coefficients, accept `X²⁴·X²⁵ = X⁴⁹`. Reject `X²⁵·X²⁵ = X⁵⁰`:
the entire prefix is zero.

#### Noise and retries (A10, A12)

- **Reservation.** Before private work, the application durably pairs slot and target
  one-to-one per member and key. Reject reassignment in either direction, even after failure.
- **Use.** C4 key and noise commitments share a domain. Reject role or slot changes even
  for identical values. Consume the noise owner before C6 workers borrow it. A second
  use must fail to compile.
- **Recovery.** The application persists publications before sending and replays the
  [exact bytes][retry]. Before a result exists, Plico rechecks all bindings on restore.

#### Late quorum (A11)

- **Confidentiality:** Count everyone who can recover a share, including outsiders and
  expelled members.
- **Reconstruction:** After verifying shares, the application selects exactly `T+1`
  distinct, non-expelled roster members. Plico uses that subset for interpolation and C7.
  Reject every other share, even with a previously valid C4 commitment.

## Updating a check

1. Start with a failing test at the owner’s boundary. Removing the check must break it again.
2. In CI, check invalid calls at compile time and arithmetic independently in debug and release.
   Review bounds and secret lifetimes by hand.
3. Keep derivations beside the code. Move each enforced guarantee above with a link to
   its test. Keep open requirements under the same ID. Never reuse a retired ID.

[security]: ../../SECURITY.md
[scalar tests]: ../../crates/math/src/rns/tests/rns.rs
[polynomial tests]: ../../crates/math/src/rns/tests/poly.rs
[forms]: ../../crates/math/src/rns/tests/poly.rs#L3-L32
[escape]: ../../crates/math/src/rns/tests/poly.rs#L34-L81
[size]: ../../crates/math/src/rns/tests/poly.rs#L205-L226
[mismatch]: ../../crates/math/src/rns/tests/poly.rs#L302-L323
[import]: ../../crates/math/src/rns/tests/poly.rs#L228-L258
[setup]: ../../crates/math/src/rns/tests/poly.rs#L325-L357
[product]: ../../crates/math/src/rns/tests/poly.rs#L359-L389
[points]: ../../crates/math/src/rns/tests/poly.rs#L391-L423
[order]: ../../crates/math/src/rns/tests/poly.rs#L425-L488
[convolution]: ../../crates/math/src/rns/tests/poly.rs#L490-L530
[profiles]: ../../crates/math/src/rns/tests/poly.rs#L532-L629
[scan]: ../../crates/math/src/rns/tests/poly.rs#L631-L645
[clear]: ../../crates/math/src/rns/tests/poly.rs#L647-L739
[capacity]: ../../crates/math/src/rns/tests/poly.rs#L741-L794
[lifecycle]: ../../crates/math/src/rns/tests/poly.rs#L796-L932
[workspace]: ../qualification/ntt.md#temporary-products
[fold]: ../../crates/math/src/rns/tests/rns.rs#L193-L202
[drop]: ../../crates/math/src/rns/tests/rns.rs#L204-L210
[qualification]: ../qualification/ntt.md#corrections-and-cleanup
[modulus]: ../../crates/math/src/rns/tests/rns.rs#L91-L102
[estimate]: ../../crates/math/src/rns/tests/rns.rs#L5-L23
[lazy]: ../../crates/math/src/rns/tests/rns.rs#L176-L191
[reciprocal]: ../../crates/math/src/rns/tests/rns.rs#L55-L67
[shoup-test]: ../../crates/math/src/rns/tests/rns.rs#L104-L121
[wide]: ../../crates/math/src/rns/tests/rns.rs#L123-L132
[carry]: ../../crates/math/src/rns/tests/rns.rs#L25-L46
[shoup]: https://doi.org/10.1145/3649476.3660374
[d9]: decisions.md#d9-one-reciprocal-per-modulus
[profile]: https://github.com/theinterfold/plico/issues/28
[evaluator]: https://github.com/theinterfold/plico/issues/34
[seed]: https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe/src/bfv/crp.rs#L59-L67
[rows]: https://github.com/theinterfold/plico/issues/16
[ntt]: https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe-math/src/ntt/native.rs#L60-L157
[bindings]: https://github.com/theinterfold/plico/issues/44
[reuse]: https://github.com/theinterfold/plico/issues/45
[admission]: https://github.com/theinterfold/plico/issues/32
[opening]: https://github.com/theinterfold/plico/issues/40
[width]: https://github.com/theinterfold/plico/issues/33
[retry]: https://github.com/theinterfold/plico/issues/39
