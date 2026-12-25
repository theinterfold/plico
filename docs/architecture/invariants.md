# Plico: invariants

## Enforced now

Both crates support [public inputs only](../../SECURITY.md). Run
`bash testing/test.sh full` to include the large release checks.

| ID | Guarantee | Regression check |
|---|---|---|
| A1 | Match degree and ordered moduli by value. | [Restore an equal ring and reject reordered or replaced limbs before writing.][poly] |
| A2 | Check length and scan every residue for `0 ≤ x < q`. | [Count invalid words across limbs][poly] and [distinguish moduli differing by 2³²][rns]. |
| A3 | Bound intermediate sums, products and carries before narrowing. | [Compare exact division, both reductions and the `q` and `2q` corrections with integer arithmetic.][rns] |
| A4 | Keep coefficients and evaluations distinct. Match all four orders before overwriting a linear product. Invert in the original order. | [Reject mixed forms and reordered evaluations. Check every slot, signed convolution and direct inversion.][poly] |
| A5 | Project the canonical or centered representative from an odd, pairwise coprime basis. | [Exhaust small tuples in two orders. Check even and shared targets, digit rows across groups of eight and a wide sum.][projection] |
| A6 | Decode `⌊(tu+M)/Q⌋ mod t` for odd `Q` coprime to `t`, with `M=(Q−1)/2`. Center before extension and round each tensor component once. | [Check decode boundaries, both cross terms, ±2nM², a lift differing by Q and both sides of the level-zero rounding step.][arithmetic] |
| A7 | Require disjoint auxiliary primes with `P > 2nAB` per signed product, including each digit of a split operand, and `P > tnQ` for ciphertext multiplication. | [Check both operand rings and signed endpoints][bounded], [check capacity and digits above 128 bits][large], [test both sides of the split threshold before reservation][decryption] and [check overlap and degree][arithmetic]. |
| A8 | Public shapes and bounds determine table sizes, per-operation scratch and Horner reduction intervals. | [Check tensor and fixture sizes across profiles and bases, square and decode][arithmetic]. Check exact and short buffers for [C0, restore, aggregation and C4](../../crates/bfv/tests/v1_workspace.rs) and [transport][encryption]. Compare [both distributions and full-width recovery](../../crates/bfv/tests/arithmetic/sharing.rs) and [all Small keys, one deal, C3 and C6](../../crates/bfv/tests/arithmetic/witness.rs) with [native limits](../../testing/native-limits.txt). Check [plan selection](../../crates/bfv/src/tests/decryption.rs), [opening scratch][decryption] and [a permuted deal against direct sums of powers][sharing]. |
| A9 | Start each draw with zeros and preserve the sampled integer in every limb. Signed reductions satisfy `d = x + qr` with `d` centered, including products wider than `i128`. | [Check retries and split carries][sampling], [client input bounds](../../crates/bfv/tests/v1_validation.rs), [both encryption equations and the decoded share range][encryption] and [dense partial decryptions of both signs, their quotients and ascending native prefixes][decryption]. |
| A10 | Roots fix ordered slots. Draw IDs separate jobs, purposes, slots, coefficients, limbs, powers and retries. V1 fixes packing, domains, order and digest bytes. Checked inputs retain their bindings. | [Evaluate `X` directly][large], [force retries][sampling], [test the mask cutoff][sharing], check [V1 carriers and tags][safe] and [ordered commitments][commitments], reject [changed key limbs and sessions][encryption] and [swapped roles, keys and outputs][decryption]. |
| A11 | Deal row `r` to `coordinates[r]−1`. Check the selected quorum and verify all shares before interpolating at original `id+1`. | [Reject duplicate, foreign or mismatched shares][sharing] and [recover after decryption in reverse arrival order][roundtrip]. |
| A12 | Clear stored scalars on drop and admitted scratch on return, error or unwinding. Transfer the generated C0 secret only on success. Clear an admitted deal limb on failure or unwinding. Consume a reserved noise owner once. | [Check scalar drop][rns], [slice tails and unwinding][poly], [failed mask draws][sharing], [stopped delivery][bounded], [cancelled key preparation][encryption], [C0 handoff and cleanup](../../crates/bfv/tests/v1_cleanup.rs), [failed consumption][opening], [cancelled reservations and prefix hashing][decryption] and [compile-time rejection of reuse][owner]. |
| A13 | Bind each V1 SS configuration to its statement, committee rules, noise split and ordered setup. Require a canonical seeded v3 envelope and its combined commitment before lending row zero. | Check [public samples][poly], [profiles and restored requests](../../crates/bfv/tests/v1_profile.rs), [integer bounds](../../testing/v1-bounds.py), [all twelve polynomials and the key link](../../crates/bfv/tests/v1_key.rs) and [signed tensor scaling in both auxiliary orders][arithmetic]. |
| A14 | Encrypt once. Keep inspection, proof admission and conditional execution distinct. Admit bounded sums before products; immediately relinearize under the same envelope. | [Check the lifted quotient, failed handoff, second pass, reserialized product and independent limits](../../crates/bfv/tests/v1_execution.rs). |
| A15 | Freeze N positions with at least H keys. One public deal binds the PK, D0, D2 and both share distributions and takes every draw from one source. Use the same ordered contributions in every fold and in C4. | [Check draw labels, refusal, replay and cleanup](../../crates/bfv/src/tests/draws.rs). [Check missing keys, signed equations, manifest digests, packing and both recovered intercepts](../../crates/bfv/tests/v1_deal.rs). [Pin the proof session and party set, replay each commitment and reject row and component swaps](../../crates/bfv/tests/v1_handoff.rs). [Interfold bindings](handoff.md). |
| A16 | Require admission, an independently verified output and a matching reservation before opening. Check each full share and its C6 prefix on receipt and again at late selection. | [Pin replay hashes, recover after interruption, reject a valid outsider point and changes invisible to decoding, and check all 1,001 Small subsets](../../crates/bfv/tests/v1_open.rs). [Distinguish a zero prefix from a zero product at degrees 49 and 50](../../crates/bfv/tests/v1_prefix.rs). |

## Future requirements

The application supplies the following guarantees for any integration that
needs them. The current checks cannot establish them.

| ID | Requirement | Acceptance check |
|---|---|---|
| A6, A9 | Validate the noise budget and execution limits for each authorized computation. | Reject excessive depth, input count or output width, including a nonzero omitted tail. |
| A8, A12 | Qualify secret inputs on each target. | Audit control flow, generated code and cleanup of every worker, conversion and witness copy on failure or cancellation. |
| A9, A10 | Bind proofs to the authorized inputs, keys, roles, session, output and execution record. | Reject changed identities, labels or integer quotients even when residues still match. |
| A10 | Preserve canonical bytes and commitments across targets and schedules. | Replay pinned inputs in each integration with reordered workers and independently recorded outputs. |
| A10, A12 | Reserve each authorized target and noise slot one-to-one per member and key. | Reject stale restores, reassignment, rollback and concurrent reuse. Replay only persisted publication bytes. |
| A11 | Use the same verified subset for recovery and its proof. | Reject excluded members, stale proofs or substituted coordinates after late selection. |

Keep IDs stable. Update each guarantee and its check together.

[rns]: ../../crates/math/src/rns/tests/rns.rs
[poly]: ../../crates/math/src/rns/tests/poly.rs
[projection]: ../../crates/math/src/rns/tests/projection.rs
[bounded]: ../../crates/math/src/rns/tests/product.rs
[large]: ../../crates/math/tests/large.rs
[arithmetic]: ../../crates/bfv/tests/arithmetic.rs
[sampling]: ../../crates/bfv/tests/sampling.rs
[sharing]: ../../crates/bfv/tests/sharing.rs
[encryption]: ../../crates/bfv/tests/encryption.rs
[decryption]: ../../crates/bfv/tests/decryption.rs
[roundtrip]: ../../crates/bfv/tests/roundtrip.rs
[opening]: ../../crates/bfv/tests/opening.rs
[owner]: ../../crates/bfv/src/opening.rs
[safe]: ../../crates/bfv/src/tests/safe.rs
[commitments]: ../../crates/bfv/tests/commitments.rs
