# Plico: decision log

`plico-math` checks arithmetic and storage. `plico-bfv` chooses the lift,
rounding and witness for each operation. Applications supply policy, entropy,
authenticated records, proof adapters and persistence.

| ID | Decision | Reason |
|---|---|---|
| D1 | Derive expected values from the integer equation. | A round trip can hide two matching errors. |
| D2 | Retain signed quotients only where a witness needs them. | A residue loses the multiple of the modulus. |
| D3 | Size workspaces and select algorithms from public bounds. | Callers can budget memory before supplying operands. |
| D4 | Version changes to canonical bytes or the mapping from seeds to polynomials. | Either can change a commitment. |
| D5 | Budget queued rows, worker scratch and witnesses together. | Limiting one buffer leaves total memory unbounded. |
| D6 | Implement each commitment transcript once. | Reuse a commitment only with the immutable value it binds. |
| D7 | Require explicit authorization to decrypt. | A digest identifies bytes; a commitment binds a value. Neither establishes authority. |
| D8 | Pin [Rust 1.95.0](../../rust-toolchain.toml). | `carrying_mul` exposes the [high product word](https://github.com/theinterfold/plico/issues/8#issuecomment-7845197328). |
| D9 | Share [one reciprocal](#d9-one-reciprocal-per-modulus) per modulus. | Avoid a table of per-factor quotients. |
| D10 | Borrow the ordered basis and modulus-major residues. | Callers control allocation and bound the quadratic duplicate check. |
| D11 | Require coprimality at reconstruction. | Addition works over `[9, 15]` even though `0` and `45` have identical residues. |
| D12 | Bind evaluations to the [original transform](../../crates/math/src/rns/poly/ntt.rs). | A different primitive root can permute slots. Mirrored powers let both directions share one table. |
| D13 | Use conditional moves for corrections and scoped cleanup for temporary storage. | Clearing a borrowed polynomial on drop would erase retained results. |
| D14 | Project exact mixed-radix digits with an explicit lift. | This also handles even or shared target moduli. |
| D15 | Check [separate product bounds](#d15-two-different-product-bounds). | A witness needs the signed product; ciphertext multiplication only needs its rounded scale. |
| D16 | Accept parameters, draws and reservation callbacks from the caller. | Only the application can authenticate a restored share and prevent reuse across restarts. |
| D17 | Share [generated fixtures](../../testing/fixtures.rs) across crates. | Keep consumer parameters, byte vectors and replay tools with each integration. |
| D18 | Borrow one centered key and prepare `u` once per [row](../../crates/bfv/src/encryption.rs). | All components reuse the factor. The consumer sees complete evidence before scratch is cleared. |
| D19 | Derive the [partial decryption](../../crates/bfv/src/decryption.rs) and prefix from the same signed equation per limb. | Quotients can exceed 64 bits. Borrowing the low coefficients from the full share preserves their order without a second buffer. |
| D20 | Keep [V1 SAFE](#d20-v1-safe) optional in BFV. | Share public permutation parameters across commitments. Arithmetic callers need no field or hash dependencies. |
| D21 | [Prepare a recipient key](#d21-reuse-a-recipients-public-key) once per distribution. | Each row still needs its own authentication and coins. |
| D22 | [Keep the scaling carry and start with the smaller prime](#d22-keep-the-exact-message-carry-and-lift-from-the-smaller-prime). | Avoid repeated division and reduction. |
| D23 | [Borrow checked V1 inputs](#d23-check-v1-inputs-where-they-become-immutable). | Preserve the exact bytes through one authorized opening. |
| D24 | [Split a wide partial decryption](#d24-split-a-wide-partial-decryption-into-two-exact-products) when only the digit products fit. | Reuse the transformed key and quotient storage. |
| D25 | [Lift signed products from any number of primes](#d25-lift-a-signed-product-from-any-number-of-primes). | Keep the two-prime path and borrow wider digits from the inverse transform. |
| D26 | [Read the seeded V1 envelope](#d26-reading-a-v1-committee-key). | A fixed setup can reproduce an existing key. It cannot authorize a fresh contribution. |
| D27 | [Bound a complete integer result](#d27-bounding-a-complete-integer-result). | Check the expression before reading the ciphertext stream. |
| D28 | [Freeze public deals](#d28-reproducible-public-deals). | Both keys, both distributions and recovery must refer to the same contributors. |
| D29 | [Reserve before restore](#d29-reserve-before-restore). | An unfinished attempt can recover the same partial. A completed one can only retransmit. |
| D30 | [Reuse the four tensor inputs](#d30-reuse-the-four-tensor-inputs). | The fourth buffer can hold the remainder once the three products are written. |
| D31 | [Check native allocation counts](#d31-native-resource-limits). | Detect hidden heap work separately from caller-provided scratch. |
| D32 | [Scope intermediate words to one operation](#d32-keep-intermediate-words-within-their-operation). | Limit reuse of draw, quotient and packing temporaries. |
| D33 | [Reuse transport scratch before encryption](#d33-reuse-transport-scratch-before-encryption). | A dealer finishes the share matrix before preparing a recipient key. |
| D34 | [Size fixture operations separately](#d34-fixture-workspaces). | A recipient can restore its key and recover both aggregates without allocating a dealer matrix. |

### D9: one reciprocal per modulus

For `2 ≤ q < 2⁶²`, [Barrett reduction](https://doi.org/10.1007/3-540-47721-7_24)
uses `μ = ⌊2¹²⁸/q⌋`. For `b < q`, `bμ` fits in 128 bits. The high word gives
the [generalized Shoup](https://doi.org/10.1145/3649476.3660374) estimate
for multiplying by `b`. [The implementation](../../crates/math/src/rns/mod.rs)
bounds the error for a first operand below `2q`.

### D13: corrections and cleanup

[cmov](https://github.com/RustCrypto/utils/tree/5c7e4f9bb31af81bf766360e836b6d633b84dbff/cmov)
supplies conditional selection and
[zeroize](https://github.com/RustCrypto/utils/tree/c66481d9952cb8f363e7140c7122e3d238581ca6/zeroize)
preserves clearing writes. These keep assembly and volatile writes outside
Plico. Both pins disable default features and add no active transitive crates.
Retain their MIT or Apache-2.0 notices. Review optional dependencies and target
backends on upgrades under [#4](https://github.com/theinterfold/plico/issues/4).

### D14: exact lifts and rounding

For `k` odd coprime source limbs and `d` targets, [projection](../../crates/math/src/rns/projection.rs)
uses `(k+1)(k+2d)/2` table words and `k` temporary digits. Adding `(Q−1)/2`
before reconstruction and subtracting it afterwards gives the centered lift.
[Decoding](../../crates/bfv/src/decode.rs) uses `r = center_Q(tu)`. Since
`|r| < Q/2`, `(tu−r)/Q` is the nearest integer to `tu/Q`. It equals
`−r·Q⁻¹` modulo `t` when `Q` is invertible there.

### D15: two different product bounds

For degree `n` and coefficient bounds `A,B`, auxiliary primes with product
`P > 2nAB` distinguish every signed coefficient. For a ciphertext product `X`,
compute `r = center_Q(tX)` and reconstruct `(tX−r)/Q` modulo `P`. The middle
component contains two cross terms. `P > tnQ` covers both after rounding.
Caller-sized tables and [four scratch polynomials](#d30-reuse-the-four-tensor-inputs)
plus digits avoid storing wide numerators.

### D20: V1 SAFE

The [V1 bindings](../../crates/bfv/src/commitments.rs) adapt the [witness](https://github.com/theinterfold/interfold/tree/08b4dab28fce641dfdf7fe140f335a13436f7c47/crates/zk/witness/src)
and [SAFE](https://github.com/theinterfold/interfold/tree/08b4dab28fce641dfdf7fe140f335a13436f7c47/crates/safe).
`sha3` derives Keccak tags. `ark-bn254` and `ark-ff` supply the same scalar
arithmetic as the reference. `zeroize` guards stored words. The [locked](../../Cargo.lock)
normal and build graph with D26 includes 50 external packages on Apple ARM
and 48 on browser WASM. The default graph stays at two.

[fast-poseidon2](https://github.com/TypiCal25/fast-poseidon2/tree/01c62c346616e5eb3be6f9b74e1e5eea223c20be)
supplies the BN254 width-four permutation and constants with `std` disabled.
On x86-64 it [enables `ark-ff/asm`](https://github.com/TypiCal25/fast-poseidon2/blob/01c62c346616e5eb3be6f9b74e1e5eea223c20be/Cargo.toml#L19-L22).
The [generated field code](https://github.com/arkworks-rs/algebra/blob/7ad88c46e859a94ab8e0b19fd8a217c3dc472f1c/ff-macros/src/montgomery/mul.rs#L40-L71)
also requires BMI2, ADX and an `asm` feature in the crate defining the field.
[`ark-bn254` 0.5.0](https://github.com/arkworks-rs/algebra/blob/df907e8c1601a898c2903ed7ab7bbbb10607f36b/curves/bn254/Cargo.toml#L28-L33)
declares no such feature, so its scalar multiplication uses Rust. On compatible
Linux hosts the [full suite](../../testing/test.sh) repeats the V1 vectors with
both CPU features enabled.

The [TACEO reference](https://github.com/TaceoLabs/eddsa-babyjubjub/blob/4d3e9b43643f5821d1d5a73aebcdd5d697bfa84a/poseidon2/Cargo.toml)
requires `getrandom` even with defaults off. `Commitments` decodes the public
table once using temporary allocations, then borrows its 2,944 bytes for each
hash. On upgrades review the pin and [upstream notice](https://github.com/TypiCal25/fast-poseidon2/blob/01c62c346616e5eb3be6f9b74e1e5eea223c20be/NOTICE)
under [#4](https://github.com/theinterfold/plico/issues/4). Recheck the 92 constants,
all four output words and the [commitment vectors](../../crates/bfv/tests/commitments.rs).

### D21: reuse a recipient's public key

For twelve rows under one recipient key, [`Transport::with_key`](../../crates/bfv/src/encryption.rs)
checks and transforms the two public components once. Each row still authenticates
its own label and message and transforms fresh coins. For `k` transport limbs
and `m` auxiliary primes, `2mnk` additional words save `2mk` forward prime
transforms per subsequent row. Size this optional storage separately:
`2mnk` words can exceed a slice even when serial `encrypt` fits. Prepare
once per distribution to keep one share matrix live.

### D22: keep the exact message carry and lift from the smaller prime

Encryption needs both the quotient and remainder of `(Q mod t)·m` by `t`.
Correct the existing Barrett estimate once and retain both outputs. To lift
each exact product from two primes, use the smaller prime's residue first:
it already fits the larger one. Only the two borrowed views change order.
The [paired dealer runs](https://github.com/theinterfold/plico/issues/25)
measure each change separately, including sampling and witness delivery.

### D23: check V1 inputs where they become immutable

[`check_aggregates` and `check_output`](../../crates/bfv/src/checked.rs)
charge the two aggregate hashes at aggregation and the ciphertext hash and
byte digest at admission. The owners borrow the exact inputs without copying
polynomials. A restore repeats the checks. `open_checked` consumes the noise
owner and asks the caller to confirm current authority and reserve the pair.
On success the reservation takes the noise buffer. Until then the checked
owner clears it on every exit. Each opening computes its own share and prefix.

### D24: split a wide partial decryption into two exact products

For `b = maxᵢ floor(qᵢ/2)`, keep one product per limb when `P > 2n·b²`.
Otherwise write the centered ciphertext component as `c₁ = B·h + l` with
`B = 2³¹`. Both digits have magnitude at most `2³⁰`. Require `P > 2n·2³⁰·b`
before reservation. This costs one extra forward and inverse transform
per auxiliary prime per limb. Both passes reuse the transformed key, the
same primes and the same scratch.

Let `H = fold(h·s)` and `L = fold(l·s)`. Keep `H` in the quotient buffer.
Center `H` as `dₕ = H + q·rₕ`, then center `L + B·dₕ + c₀ + e` to obtain
`d` and `rₗ`. Substitution gives `r = B·rₕ + rₗ`. Each reduction fits
`i128` even when `B·H + L` would overflow.

### D25: lift a signed product from any number of primes

Each transform prime is `1 mod 2n`. Starting at `c = 0`, update
`c ← cp + ⌊p/(2n)⌋` for each prime `p`. This tracks `(P−1)/(2n)` until
it exceeds `u128::MAX`, which already covers any two `u64` bounds multiplied
together. The exact test is `c ≥ AB`.

Keep the [two-prime lift](#d22-keep-the-exact-message-carry-and-lift-from-the-smaller-prime)
for `i128` output. For the general lift, overwrite the inverse transform
with the mixed-radix digits of `x + (P−1)/2`. Subtracting `⌊p/2⌋` from
each digit gives the signed coefficient. This costs `O(nm²)` word operations
for `m` primes and needs no extra table or wide integer allocation.

Partial decryption can consume these digits directly. Given `d = x + qr`,
center `pd + digit` with quotient `h`. The next quotient is `pr + h`.
The share and quotient use `3nk` words; the two operands use `2nm` more.

### D26: reading a V1 committee key

The [writer](https://github.com/theinterfold/interfold/blob/08b4dab28fce641dfdf7fe140f335a13436f7c47/crates/bfv/client/src/lbfv_key_envelope.rs)
emits an 18-byte `IFLBFVKE` header (big-endian version 3, zero PK length,
11,723,082 RLK bytes). Accept only two level-zero switching keys `(D0,URS)`
and `(D2,CRS)`, then `b`. Each family contains six rows. Each row encodes
six limbs of 16,384 ascending 53-bit coefficients, low bits first. The
NTT-Shoup tag describes the reader's representation. Reject explicit shared
rows, timing flags and alternate framing. Migration needs a separate codec.

Expand consecutive 32-byte ChaCha8 sub-seeds from each public seed. Hash
each with SHA-256, restart ChaCha8 and sample the six limbs consecutively at
the [pinned points](../../crates/bfv/src/setup.rs). The exact URS seed fixes
all `d1` rows even though the envelope hash covers only `(b,a)`, D0 and D2.
The table, retained pair and one temporary row cost 3 MiB beyond the borrowed
11,723,100 bytes, on both 32- and 64-bit targets.

The optional V1 graph reuses [rand_chacha](https://github.com/rust-random/rand/tree/98a0339f99ecfe0467b2829c329bd8b7525a1c21)
and adds only [sha2](https://github.com/RustCrypto/hashes/tree/82c36a428f8d6f05f3bfccdedb243e9d1f85359d/sha2)
for the public derivation. Both are MIT or Apache-2.0 with defaults disabled.
Review the resolved SIMD and CPU dispatch, optional features and locked
sources on upgrades under [#4](https://github.com/theinterfold/plico/issues/4).
The integer check uses Python 3 outside the crates to avoid a big-integer
dependency in portable code.

The three read-only profiles use `N` for the conservative noise bound, `H`
for the accepted roster and `T+1` for reconstruction. The [check](../../testing/v1-bounds.py)
assumes a common secret and ephemeral sum over exactly those H dealers,
exact tensor rounding, canonical digits and no level changes. It checks
integer margins, not proof acceptance. New starts require Interfold protocol
and cryptography approval of the setup source, reuse limits, independent
rows across levels and ceremonies, and matching verifier route ([#16](https://github.com/theinterfold/plico/issues/16)).

### D27: bounding a complete integer result

The client uses ordinary BFV row zero and one common ternary `u`. Both
paths compute `k1 = Q·m mod t` and keep the lifted `e0` through reduction.
Only the witness path retains the two quotient polynomials. The client
writer and inspector accept exactly 1,302,556 bytes: two level-zero rows
with NTT tags and the coefficient packing used in D26.

The verified program fixes each occurrence, its metadata, bounds and
selection. `Plan::inspect` commits to the count and every ordered record
using a Plico-specific Keccak transcript. A canonical entry binds tag 1,
digest and commitment. An unselected malformed entry binds tag 0 and its
entire byte digest. A truncated read or selected malformed entry fails.
Interfold must bind this statement to the verified image
and its application root. The second pass reads each selected record once.
The application independently verifies row zero, the ciphertext and the
constraint proof over the same `k1`. Its duplicate policy applies separately.

For integer coefficients below `t`, adding fresh inputs adds their maxima.
Multiplication adds widths minus one and multiplies the maxima by the smaller
width (the most terms at any index). Require width at most 50 at the root.
The expression stores at most 15 two-component nodes for depth three.
The larger operand depth bounds both inputs by the monotone recurrence
in [the integer check](../../testing/v1-bounds.py). Relinearize each tensor
with two canonical decompositions before another product can read it.
The existing `CiphertextProduct` arithmetic primitive remains available
for independent scaling checks. Its three raw arrays have no V1 encoding
or admission path. The V1 evaluator only returns the final pair.

### D28: reproducible public deals

The [fixture](../../crates/bfv/src/fixture.rs) uses SHA-256 on public
labels. The version, setup, request, ordered committee and original party
fix the summand `s`, ephemeral `r`, errors and Shamir masks. C0 expands a
single seed in the fork's transport slot order. Preserve all N slots in
one shared view. At least H keys must be present: each dealer needs its
own key. This public fixture requires agreement even on outside recipients.
Self stays local. A missing destination uses the dealer's key
for a proof-only placeholder. The C3 label also includes the destination,
route, lane, limb and actual key commitment.

Keep draw acquisition private so tests can refuse a second grant or
interrupt a deal without exposing a live randomness interface. Check
the view, dealer and storage before acquiring the source.

For diagonal gadget `g`, summing over exactly the same H dealers gives
`B = −aS + E`, `D0 = −d1·S + gR + E0` and `D2 = aR + gS + E2`.
Write `F(x,Y) = Σ digitᵢ(x)·Yᵢ`, so `F(x,g) = x`. The evaluator first
computes `v = F(c₂,B)`, then decomposes `v` again. The D2 fold enters
`c₁`, so its contribution to the phase is multiplied by `S`. In total,
`F(v,D0+d1·S) + S·F(c₂,D2) = c₂S² + R·F(c₂,E) + F(v,E0) + S·F(c₂,E2)`.
Using different summands would invalidate the cancellation. Bind each
dealer's ordered rows, `r`, C2 roots and deliveries in one manifest.
The application checks the signatures, proofs and exact signed bytes.

One lane at a time keeps a single `N·6·n`-word distribution matrix.
Each recipient key is prepared once per lane for six encryptions. Keep
the two passes separate to avoid retaining a second matrix. C4 checks the
local key pair, remote ciphertexts and all recovered roots before lending
the two aggregates. Its roster digest includes the frozen view and exact
manifest order. The application must persist the actual publications.

### D29: reserve before restore

The [opening](../../crates/bfv/src/release.rs) binds a single position and
slot, both zero. The application verifies the receipt and ordered input set.
Plico checks the matching admission, publication, transcript, output digest
and commitment. Per key and member, reserve both slot → target and target →
slot atomically. The key index binds the publication. Alternate contribution
documents and receipts cannot grant another slot. The reservation pins the
exact documents, receipt and C4 anchors. One attempt holds a permit and
consumes its noise owner.

Interfold persists the final bytes before sending. Include every signature,
randomized proof and public input in the corresponding publication:

- **Dealer:** pin the ceremony, versions, ordered committee and frozen C0
  keys and routes before drawing. Save the signed PK and RLK documents
  together with the delivery manifest and labelled C3 ciphertexts. Preserve
  the PK, D0 and D2 rows, common ephemeral commitment and commitments for
  both C2 distributions. One `Contribution::document()` digest binds this
  dealer's ordered commitments. Keep local shares sealed separately.
  Proof placeholders never become deliveries.
- **Opening:** save the reservation, accepted manifest and authorization
  record with the exact output bytes and receipt. Preserve the full share
  and signed C6 statement, including the C4 anchors, full digest and prefix
  commitment. Keep any private recovery material separate from the payload.

On restart check current authority, the latest sealed revision and exclusive
ownership. Before a result write, only that reservation may restore the two
aggregates and recompute the deterministic partial. Once committed, replay
the complete signed bytes. A digest or seed cannot replace them. The
application supplies atomicity, sealing and independent rollback checks.

Verify each selected member's C4 anchors, full-share digest and C6 proof.
The native prefix binds only the first 50 coefficients per limb. Interpolate
the full shares at their original coordinates, decode every coefficient and
reject a nonzero tail. C7 receives the same order and the low 50 coefficients.

### D30: reuse the four tensor inputs

The [product](../../crates/bfv/src/product.rs) reads the four values at
each evaluation point before replacing three of them with the tensor.
Both bases use the same operation. The fourth buffer then holds the
projected remainder. For `k` source and `d` auxiliary primes this takes
`(4n+1)·max(k,d)` words, saving one polynomial (768 KiB at `n=16384`,
`k=d=6`). The caller still supplies three output polynomials.

Each product makes ten [projections](../../crates/math/src/rns/projection.rs).
Scale the triangular weights by the inverse prefix once at setup. Each
digit after the first then takes one dot product including its input
residue. Reduce after at most eight terms. This keeps the same table
size and avoids a second modular product per digit per coefficient.
Splitting weights and digits at the same index gives the inner loop one
length to check and avoids advancing two independent chunk iterators.

### D31: native resource limits

The [release test](../../crates/bfv/tests/arithmetic.rs) measures V1
commitment setup, a Small square, decoding, [both distributions and
recovery](../../crates/bfv/tests/arithmetic/sharing.rs),
[C0, a complete deal, C3 and C6](../../crates/bfv/tests/arithmetic/witness.rs) on one
thread. Use the pinned Rust toolchain, all features and default release flags on 64-bit
Linux or macOS. Count allocation requests inside each operation and size
caller scratch separately. Times and parallel jobs stay in [#25](https://github.com/theinterfold/plico/issues/25).

The two distributions use fixed public draws and reuse one output matrix.
Recovery imports ten full shares, selects and verifies the members, interpolates,
decodes every coefficient and clears the phase. Its scratch covers weights,
phase and decoder storage. The caller supplies the share rows and plaintext
buffer. Neither check measures a random generator or wire conversion.

C3 authenticates and prepares one recipient key. For each of six rows it
fills the message, samples coins, computes the share root, authenticates
the row and encrypts it. C6 checks the full ciphertext and both aggregates,
reserves a fresh synthetic slot and hashes the full share and its prefix.
Both use two 62-bit auxiliary primes and count evidence checks and cleanup
through success and late cancellation.

Prepare plans, transform tables, the C3 key and its commitment, and C6
inputs and application records before counting. The C3 scratch and key
limits exclude the caller's four preallocated row buffers (288 KiB for
message, ephemeral and two errors). Neither path counts caller witness
conversion, storage or proofs.

[allocation-counter 0.8.1](https://github.com/fornwall/allocation-counter/tree/97fedeb4fcc7d307461f2b643d6dcf29bc3a5a9e)
is a test dependency (MIT or Apache-2.0) with no dependencies of its own.
Its system allocator wrapper counts only the current thread, isolating
concurrent tests. Review its unsafe forwarding and thread-local state on upgrades.
Update [limits](../../testing/native-limits.txt) with each improvement.
CI rejects stale values and [increases against the base](../../testing/native-limits.py).

### D32: keep intermediate words within their operation

The [sampler](../../crates/bfv/src/sampling.rs) clears the draw destination
before every attempt. Split quotients use the modulus reciprocal for each
word, including the carry from the previous word. Retry counts still vary.
The [C4 carrier](../../crates/bfv/src/fixture/recovery.rs) fits in 240 bits,
so it can borrow the guarded packing integer and export its bytes directly.
Only sponge absorption needs the conversion into a field element.

After checking lengths, scan the whole client message and coins, decoded
share or result tail before deciding whether to accept it. This removes
source-level early exits within those scans. It gives no timing guarantee.
See the [cleanup limits](../../SECURITY.md#cleanup) before considering private use.

### D33: reuse transport scratch before encryption

The [dealer](../../crates/bfv/src/fixture/generation.rs) fills all six
share limbs before preparing any recipient key. Keep the distribution
constant in the idle C3 workspace, clear it after the last limb and reuse
the space for each encryption. `DealerWork` clears the entire allocation
on all exits. This saves one `6·16384`-word polynomial (768 KiB) without
changing the draw order or retaining a second share matrix.

The [native limits](../../testing/native-limits.txt) count all 19 Small
C0 generations and a complete public deal separately. The deal includes
the 18 generation rows, both distributions, all commitments, 12 local rows,
216 remote encryptions and cleanup. The caller preallocates tables, keys,
link records, factors, errors and scratch. The callback checks borrowed
events without copying them. Count conversion, queues and storage separately.

### D34: fixture workspaces

For degree `n` and `m` auxiliary primes, [C0](../../crates/bfv/src/fixture.rs)
restore needs `4n` words for the table and expanded row. Generation reuses
them for two auxiliary operands, taking `max(4n, 2mn)`. Aggregation keeps
one six-limb sum and one incoming row (`12n`).

[Recovery](../../crates/bfv/src/fixture/recovery.rs) checks the local pair
before borrowing the same storage for the two totals (`12n`), key, ciphertext
and message (`7n`) and [decryption](../../crates/bfv/src/encryption.rs)
(`5n + 8`, including two digits and six projection weights). Take the larger
of `2mn` and `24n + 8`. With two auxiliary primes this takes 3,145,792 bytes.
The [native check](../../crates/bfv/tests/arithmetic/witness.rs) measures
all 19 Small key generations (`c0_only`) and restores with 524,288 bytes
per worker. These sizes exclude caller inputs and outputs. `c0` still
checks the full dealer budget before drawing, so an undersized dealer
cannot publish a key and discover the shortfall later.

[Review rules](../../AGENTS.md) · [Invariants and checks](invariants.md)
