# Plico: decision log

## Rules for Plico code

- **`plico-math`:** Check ring arithmetic and intermediate bounds.
- **`plico-bfv`:** Choose the ring, lift and rounding rule. Produce each result with
  any required witness.
- **Application:** Authorize inputs, supply randomness, persist state, generate and
  verify proofs. Adapters only encode witnesses.

Reuse a checked commitment only with the immutable value it binds.
Extract a crate only for isolation or a second consumer.

## Decisions

| ID | Topic | Decision |
|---|---|---|
| D1 | Test vectors | Derive expected results from the integer equation before coding. Use pinned cases to find gaps and check interoperability. |
| D2 | Quotients | Retain signed reduction quotients only for witnesses that need them. |
| D3 | Planning | Select algorithms and workspace sizes from public bounds before reading secrets. |
| D4 | Versioning | Change the protocol version if a new layout changes canonical bytes or how public seeds map to polynomials. |
| D5 | Dealer memory | Size batches and workers to fit queued rows, scratch and witnesses in one budget. |
| D6 | Transcripts | One implementation per commitment transcript. All targets must match the same byte vectors. |
| D7 | Decryption | Require explicit authorization. A digest identifies bytes; a commitment binds a value. |
| D8 | Toolchain | Support Rust 1.95.0 in both crates. `carrying_mul` exposes the [high half of a product][probe]. |
| [D9](#d9-one-reciprocal-per-modulus) | Arithmetic | [Barrett][barrett] for any `u128`; generalized Shoup for canonical residue products. |
| D10 | [Storage][ring] | Borrow the ordered basis and residues. Callers bound the basis length because allocation-free duplicate checks take quadratic time. |
| D11 | [Coprimality][poly] | Check it where reconstruction requires it. Addition works over `[9, 15]`, which cannot distinguish `0` from `45`. |
| [D12](#d12-one-table-for-both-directions) | Negacyclic NTT | Borrow a caller-supplied root per prime and one reusable table. Bind each evaluation to its transform. |
| [D13](#d13-corrections-and-cleanup) | Residue handling | Use conditional moves for corrections. Clear owned scalar words on drop and borrowed temporary slices at the caller’s scope boundary. |
| [D14](#d14-exact-lifts-and-rounding) | Projection | Use mixed-radix digits for exact changes of basis. State the lift at each call. |
| [D15](#d15-two-different-product-bounds) | Products | Reconstruct the signed product for a witness and the rounded coefficient for a BFV tensor. |
| [D16](#d16-fixtures-and-authority) | Fixtures | Keep legacy public rows read-only. Require caller-supplied randomness, persistent reservations and authenticated share bindings. |
| [D17](#d17-replaying-public-fixtures) | Qualification | Share inputs across checks. Keep exact answers independent of pinned reference results. |
| [D18](#d18-one-encrypted-share-at-a-time) | Share encryption | Borrow the transport key and transform `u` once for the four products of a single row. |

### D9: one reciprocal per modulus

[`Modulus::reduce` and `Residue::try_mul`][rns] share `μ = ⌊2¹²⁸/q⌋`
for `2 ≤ q < 2⁶²`. Local code avoids the [sampling and dispatch dependencies][deps]
of [fhe.rs v0.8.0][reference].

For `b < q`, `b·μ` fits in 128 bits. Computing the Shoup estimate `s = ⌊b·μ/2⁶⁴⌋`
on demand avoids a factor table and the high half of a 128-by-128-bit product.

**Source:** Mazonka, Thari Moopan and Maniatakos,
[Exploring Generalization of Shoup Modular Multiplier][shoup] (GLSVLSI 2024),
Eq. (2). Plico sets both shifts to 64 bits.

### D12: one table for both directions

[`NegacyclicNtt`][transform] requires power-of-two `n ≥ 8`, prime `q ≡ 1 mod 2n`
and `ψⁿ ≡ −1`. Slot `j` evaluates at `ψ^(2·rev(j)+1)` with `log₂(n)` reversed bits.
This incorporates the negacyclic twist. For compatibility, supply the root from
slot zero of the [reference transform][fork] of `X`. A different root can permute
seeded evaluations. Check the [ordered points, inverse and products][poly] on upgrades.

The table stores `n⁻¹` and `n−1` powers of `ψ`. Mirrored powers in each stage
multiply to `−1`, so reversing that stage and negating the difference supplies
the inverse factors. [Generalized Shoup][rns] allows the first operand below `2q` and the
second below `q`. Each butterfly folds its sum and biased difference from
`[0, 4q)` into `[0, 2q)`. Both directions return canonical residues.

The [fork package][deps] brings sampling and dispatch into the graph. Its isolated
scalar butterflies need four tables and separate setup. [Target checks][checks]
favored a local kernel for table size, setup and browser time. The extraction
was faster for repeated native transforms and used fewer guest instructions per pair.

### D13: corrections and cleanup

[RustCrypto `cmov` 0.5.4][cmov] supplies one selection per correction, including
the `2q` butterfly fold. [RustCrypto `zeroize` 1.9.2][zeroize] preserves
clearing writes. These narrow dependencies keep assembly and volatile writes
outside Plico. Both are MIT OR Apache-2.0, pinned with features off, with no
active transitive dependencies or build scripts. Keep their license notices
when distributing them.

The arithmetic maintainer reviews both pins on upgrade under [#4][origin],
including optional dependencies and target backends. WASM and RV32 use a
best-effort mask fallback. Repeat the [code generation checks][cleanup].

Polynomial import scans every word after checking length. Dropping a scalar
clears one word. A `Poly` borrows storage: clearing it on drop would also erase
retained results. Instead, [temporary products][transform] check both capacities
before borrowing the buffers for cleanup. Zeroing both active prefixes costs
two extra writes per coefficient per limb and lets callers fill sparse inputs.
The guards stay outside the callbacks and clear the full slices, including tails.

### D14: exact lifts and rounding

[`Projection`][projection] precomputes the prefix weights and their required
inverses. For `k` odd coprime source limbs and `d` targets this costs
`(k+1)(k+2d)/2` public words and `k` temporary digits. Evaluating the digits
costs `k(k−1)/2 + dk` products per coefficient. This works even for shared
or even targets. With `b=(Q−1)/2`, shifting by `b` before reconstruction
and subtracting it afterwards gives the centered representative.

[`decode`][decode] projects `r=center_Q(tu)` directly into modulus `t`.
Since `|r|<Q/2`, `(tu−r)/Q` is the nearest integer; reducing it modulo `t`
gives `−r·Q⁻¹`. Reject nonunits before scaling. The [midpoint checks][results]
distinguish exact rounding from the reference approximation.

### D15: two different product bounds

[`BoundedProduct`][bounded] uses two forwards and one inverse on each of
two auxiliary primes with `P > 2nAB`. Keep a right factor within the caller’s
scope. Emit coefficients in order so a witness consumer can keep only its
signed quotients. Wider products require a different bound and implementation.

For an `i128` coefficient, `|x| ≤ 2¹²⁷`. The [same reciprocal](#d9-one-reciprocal-per-modulus)
underestimates `|x|/q` by less than half a unit before flooring. The remainder
is below `3q/2`, so one subtraction suffices to center it for odd `q`.

[`Tensor`][tensor] needs `h=round(tX/Q)`, where `X` includes both cross terms.
Compute `r=center_Q(tX)` in the ciphertext basis and `(tX−r)Q⁻¹` in the
auxiliary basis. `P > tnQ` makes the centered lift of `h` unique. The fixture
limits both bases to six primes, compares their capacities at setup and reuses
five scratch polynomials. This saves storing a wide signed numerator per
coefficient. The [exact tensor][results] took longer than the reference.

### D16: fixtures and authority

The [public-row replay][results] pins the expansion and slot order outside the
portable crates. New generation requires setup and verifier approval. A sampled
signed integer stays available for its witness; Shamir masks instead have
independent logical labels per field and power. The application supplies the
stream and owns its state. `Opening` consumes a reserved borrow once. A cleared
share can encode a legitimate zero. The application must authenticate the
restored value for that slot and enforce uniqueness across restarts.

In the Small fixture, fixed array sizes bound evaluation and interpolation.
The recipient at row `r` has ID `coordinates[r]−1`. Compute the weights once
per verified subset at the original `id+1`, even when rows arrive out of order.
The application authenticates the roster, selects eligible responders late
and checks each supplied share against its selected anchor.

### D17: replaying public fixtures

[Cargo tests][fixtures] own the exact answers and public inputs. The
[qualification driver][driver] reuses these inputs across targets. Keep
independent row anchors in the tests: reading both sides from the same
vector would hide a changed commitment. Full derivation, fork comparisons
and target runs require reviewed external tools and stay outside ordinary CI.

Run timings and allocation counts in separate builds. Only the standalone
host [counter][requests] uses unsafe code to forward allocator calls. A
known allocation checks the counter. Neither workspace crate links it.

### D18: one encrypted share at a time

[`Row::encrypt`][row] needs the exact signed product to derive each quotient.
It borrows the centered key and holds one transformed `u` for four products.
This saves six single-prime forward transforms per row. The two errors each
fit in one signed byte per coefficient. `u` uses the product’s `i64` input
format to avoid a conversion buffer.

The consumer sees the ciphertext, signed quotients, `k1` and carry together
in `10n` words. The factor and current product use another `4n`. Keeping a
row until all four products succeed gives the consumer a complete witness
and [bounds storage][c3] independently of the number of recipients. The
application authenticates each row and supplies independent coins. Plico
retains no key digest or transformed operand across rows.

[Review rules](../../AGENTS.md) · [Invariants and checks](invariants.md)

[barrett]: https://doi.org/10.1007/3-540-47721-7_24
[shoup]: https://doi.org/10.1145/3649476.3660374
[reference]: https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe-math/src/zq/mod.rs#L719-L754
[deps]: https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe-math/Cargo.toml#L17-L45
[probe]: https://github.com/theinterfold/plico/issues/8#issuecomment-7845197328
[rns]: ../../crates/math/src/rns/mod.rs
[ring]: ../../crates/math/src/rns/poly.rs
[poly]: ../../crates/math/src/rns/tests/poly.rs
[transform]: ../../crates/math/src/rns/poly/ntt.rs
[fork]: https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe-math/src/ntt/native.rs#L60-L157
[checks]: ../qualification/ntt.md
[cleanup]: ../qualification/ntt.md#corrections-and-cleanup
[cmov]: https://github.com/RustCrypto/utils/tree/5c7e4f9bb31af81bf766360e836b6d633b84dbff/cmov
[zeroize]: https://github.com/RustCrypto/utils/tree/c66481d9952cb8f363e7140c7122e3d238581ca6/zeroize
[origin]: https://github.com/theinterfold/plico/issues/4
[projection]: ../../crates/math/src/rns/projection.rs
[bounded]: ../../crates/math/src/rns/product.rs
[decode]: ../../crates/bfv/src/decode.rs
[tensor]: ../../crates/bfv/src/tensor.rs
[results]: ../qualification/arithmetic.md
[fixtures]: ../../crates/bfv/src/tests
[driver]: ../../qualify
[requests]: ../../qualification/requests.rs
[row]: ../../crates/bfv/src/encryption.rs
[c3]: ../qualification/arithmetic.md#share-encryption
