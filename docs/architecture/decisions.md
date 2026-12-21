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
| D1 | Test vectors | Derive expected results from the integer equation before coding. |
| D2 | Quotients | Retain signed reduction quotients only for witnesses that need them. |
| D3 | Planning | Select algorithms and workspace sizes from public bounds before reading secrets. |
| D4 | Versioning | Change the protocol version if a new layout changes canonical bytes or how public seeds map to polynomials. |
| D5 | Dealer memory | Size batches and workers to fit queued rows, scratch and witnesses in one budget. |
| D6 | Transcripts | One implementation per commitment transcript. All targets must match the same byte vectors. |
| D7 | Decryption | Require explicit authorization. A digest identifies bytes; a commitment binds a value. |
| D8 | Toolchain | Support Rust 1.95.0 in both crates. `carrying_mul` exposes the [high half of a product][probe]. |
| [D9](#d9-one-reciprocal-per-modulus) | Arithmetic | [Barrett][barrett] for any `u128`; generalized Shoup for canonical residue products. |
| D10 | [Storage][ring] | Borrow the ordered basis and residues. Callers bound the basis length because allocation-free duplicate checks take quadratic time. |
| D11 | [Coprimality][addition] | Check it where reconstruction requires it. Addition works over `[9, 15]`, which cannot distinguish `0` from `45`. |

### D9: one reciprocal per modulus

[`Modulus::reduce`][reduce] and [`Residue::try_mul`][mul] share `μ = ⌊2¹²⁸/q⌋`
for `2 ≤ q < 2⁶²`. Local code avoids the [sampling and dispatch dependencies][deps]
of [fhe.rs v0.8.0][reference].

For `b < q`, `b·μ` fits in 128 bits. Computing the Shoup estimate `s = ⌊b·μ/2⁶⁴⌋`
on demand avoids a factor table and the high half of a 128-by-128-bit product.

**Source:** Mazonka, Thari Moopan and Maniatakos,
[Exploring Generalization of Shoup Modular Multiplier][shoup] (GLSVLSI 2024),
Eq. (2). Plico sets both shifts to 64 bits.

[Review rules](../../AGENTS.md) · [Invariants and checks](invariants.md)

[barrett]: https://doi.org/10.1007/3-540-47721-7_24
[shoup]: https://doi.org/10.1145/3649476.3660374
[reference]: https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe-math/src/zq/mod.rs#L719-L754
[deps]: https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe-math/Cargo.toml#L17-L45
[probe]: https://github.com/theinterfold/plico/issues/8#issuecomment-7845197328
[reduce]: ../../crates/math/src/rns/mod.rs#L68-L83
[mul]: ../../crates/math/src/rns/mod.rs#L131-L147
[ring]: ../../crates/math/src/rns/poly.rs
[addition]: ../../crates/math/src/rns/tests/poly.rs#L72-L81
