# Plico: invariants

## Enforced now

Both crates support [public inputs only][security]. `plico-math` checks the ring,
residues and arithmetic ranges. `plico-bfv` chooses the lift, rounding and sampling
rules. Callers supply the ordered parameters, authenticated labels and random words.
Run `bash qualify exact` for the Rust checks in both profiles. Select a test by
module and name prefix, for example `bash qualify exact poly.ordered_evaluations`.
The [manual checks][arithmetic] require additional tools or reference sources.

| ID | Guarantee | Regression check |
|---|---|---|
| A1 | Match degree and ordered moduli by value. | At degree 8, accept restored `[17, 97]`. [Reject][poly] `[97, 17]` and `[17, 113]` before any write. |
| A2 | Import only `0 ≤ x < q` in each limb. Compare all 64 modulus bits and scan every word after checking length. | At `q = 17`, [accept `16`, reject `17` and `2³²`, count invalid words across limbs][poly]. [Distinguish][rns] `17` from `2³² + 17`. |
| A3 | Bound sums, products and carries before narrowing. Use one conditional subtraction for each correction at `q` or `2q`. | [Verify][rns] `0 ≤ ab − kq < 2q` at full width, including lazy `a < 2q` with `b < q`. Check both correction ranges. |
| A4 | Add coefficients or evaluations in matching order. Multiply matching evaluations and invert with the original transform. | [Reject mixed forms and permuted slots][poly], including after copying. Check every coefficient, canonical squares, `X⁷·X = −1` and signed convolution. |
| A5 | Choose the canonical or centered representative of an odd, pairwise coprime basis. | [Project][projection] `16 mod 17` to `3` or `12` modulo 13. Check the shift `500 mod 8 = 4` at `Q=1001`, shared targets, reordered inputs, a 129-bit sum and missing inverses. |
| A6 | For odd `Q` coprime to `t`, decode `⌊(tu+(Q−1)/2)/Q⌋ mod t`. Scale all three tensor components with centered inputs and nearest rounding. | [Decode][decode] `15 → 4`, `16 → 0` at `(17,5)` and both sides of 65,537 thresholds. [Check both signs and both cross terms][tensor] before decryption. |
| A7 | Require disjoint auxiliary primes with `P > 2nAB` for a signed product and `P > tnQ` for tensor scaling. | [Accept `±824` at `P=1649`][bounded]. Reject larger bounds before reading inputs. [Reject five primes][tensor] and repeat with six in both orders. |
| A8 | Public shapes and bounds fix transform, projection and product workspaces. Small fixes ten terms and 19 recipients. | Check [slice and table capacities][poly], [untouched short decode buffers][decode] and [Horner extrema][sharing]. Replay [transform counts][qualification], [projection counts and allocator controls][controls]. |
| A9 | Emit `n` signed coefficients on success. For odd `q`, return `d=x+qr` with `d` centered. Preserve the signed sample in each limb and the Small split at bit 145. | Check [long division and a 65-bit quotient][bounded]. [Check `B+e` and the split carry by subtraction][sampling] and compare [all six quotient rows][split]. |
| A10 | Fixed roots bind ordered slots. Labels separate purposes, slots, coefficients, mask powers, limbs and attempts. | Check the [image of `X`][poly] and [twelve ordered anchors][anchors]. [Reverse workers and force both sides of each mask cutoff][sharing]. [Check slot bytes and vary unused bits][sampling]. Manually [rederive rows and permute roots][replay]. |
| A11 | Deal row `r` to member `coordinates[r]−1`. Use `id+1` for the ten selected members of the authenticated 14-member roster. | [Recover a rotated deal and separately check all 1,001 subsets][sharing]. Reject missing, duplicate, foreign or mismatched shares before writing. The application verifies each binding. |
| A12 | Drop clears stored scalars, sampled offsets, splits and reserved noise. Temporary scopes clear entire admitted slices on return, error or Rust unwinding. | Check [scalar][rns] and [sample cleanup][sampling], [overlap, reuse and late errors][poly], [failed products][bounded] and [consumption][opening-owner]. Inspect [scalar][qualification] and [sample stores][controls]. |

### C3: one public share row

- **A3, A7, A8.** [Check][encryption] the selected threshold prime, ordered
  transport basis, level, centered key, ternary `u` and single lifts of both
  errors before authentication. Check `14n` scratch words and both signs at
  the product bound. Accept dealer 18 at degree 16,384 and reject degree
  32,768 before touching scratch. [Count][c3] transforms for one, twelve and 216 rows.
- **A9, A10.** Compare both signed equations with schoolbook multiplication.
  Change only `z` or one quotient. Reject a changed key, label or share under
  the fixture callback. [Replay][c3] the C0 anchor, C2 roots frozen in
  dealing order and ciphertext commitment, including the original indices.
- **A12.** [Check][encryption] the whole scratch slice after a failed binding,
  consumer error or unwind. The [compile check][row] prevents returning the
  borrowed evidence. The caller owns the coins and any retained copies.

### A3: multiplication and reduction

| Test | Expected | Why check it |
|---|---|---|
| `rns.barrett_reciprocal`, `q = 8` | `μ = ⌊2¹²⁸/q⌋ = 2¹²⁵` | `reduce(8)` returns `0` with either `2¹²⁵` or `2¹²⁵ − 1`. |
| `rns.generalized_shoup`, `(q−1)²`, `q = 2⁶²−1` | [Mazonka et al., Eq. (2)][shoup]: `k = q−3`, then `q+1 → 1` | A switch to [Barrett][d9] changes `k` to `q−2` but still returns `1`. |
| `rns.squaring_minus_one`, `(q−1)²`, `q = 4503599637200897` | `1` | Reducing only the low word gives `96636764160000`. |
| `rns.every_pair_of_small_residues`, `17·(2⁶⁴+1) mod 17` | `0` | Dropping the carry between cross-products leaves `17` after correction. |

## Future requirements

### Operations

| ID | Requirement | Acceptance check |
|---|---|---|
| A8 | Public parameters alone determine the kernel and scratch size. | Compare plans for zero and maximal inputs. Audit both crates for secret-dependent fallbacks. |
| A9 | Witnesses satisfy the integer identity. | For `3 = 17 + 7r`, accept `−2`. Reject `−1`, which still passes modulo 7. |
| A10 | Fixed inputs and labelled randomness give identical outputs across targets and schedules. | Reverse worker completion order. Match public rows, bytes, statements and commitments to the same vectors. Reject swapped labels. |
| A11 | Bind the interpolation inputs to verified publications and C7. | Reject a stale proof or a change to the roster, selected identities or original coordinates. |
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

- **Reservation.** The application reloads and authenticates the exact noise share.
  A valid zero share and a cleared buffer can have identical bytes. Before private work,
  durably pair slot and target one-to-one per member and key. Reject reassignment in
  either direction, even after failure.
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
[projection]: ../../crates/math/src/rns/tests/projection.rs
[bounded]: ../../crates/math/src/rns/tests/product.rs
[decode]: ../../crates/bfv/src/tests/decode.rs
[tensor]: ../../crates/bfv/src/tests/tensor.rs
[sampling]: ../../crates/bfv/src/tests/sampling.rs
[opening-owner]: ../../crates/bfv/src/sampling.rs
[sharing]: ../../crates/bfv/src/tests/sharing.rs
[encryption]: ../../crates/bfv/src/tests/encryption.rs
[row]: ../../crates/bfv/src/encryption.rs
[c3]: ../qualification/arithmetic.md#share-encryption
[anchors]: ../../crates/bfv/src/tests/rows.rs
[replay]: ../../qualification/replay.rs
[arithmetic]: ../qualification/arithmetic.md#reproduce-the-checks
[split]: ../../qualification/native/sharing.rs
[controls]: ../qualification/arithmetic.md#release-controls
[poly]: ../../crates/math/src/rns/tests/poly.rs
[rns]: ../../crates/math/src/rns/tests/rns.rs
[qualification]: ../qualification/ntt.md#corrections-and-cleanup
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
