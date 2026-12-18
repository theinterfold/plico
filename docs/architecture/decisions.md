# Plico: decision log

## Rules for Plico code

1. `plico-bfv` chooses the ring, integer representative and rounding rule for each operation,
   while `plico-math` checks the arithmetic and its bounds.
2. The operation that computes a result also produces any required witness so the proof
   adapter only has to encode it.
3. The application supplies authorized inputs and randomness, manages persistent state,
   and generates and verifies proofs.
4. Reuse a checked commitment only with the immutable value it binds.
5. Extract a crate only when two consumers need the same code or the code requires isolation.

## Decisions

- **D1.** Before implementing an operation, derive its expected results directly from the
  integer equation that defines it.
- **D2.** Keep the signed quotient from modular reduction only when a witness requires it.
- **D3.** Choose the algorithm and workspace size from public bounds before reading any
  secret coefficients.
- **D4.** Changing an internal layout requires a new protocol version if it changes canonical
  output bytes or the polynomial derived from a public seed.
- **D5.** Size the dealer's batches and worker pool so queued rows, scratch space and retained
  witnesses fit within one memory budget.
- **D6.** All targets must share one implementation of each commitment transcript and match
  the expected bytes for every test vector.
- **D7.** A digest identifies bytes and a commitment binds a value, but neither authorizes
  decryption.
- **D8.** Support Rust 1.95.0 for both crates. It provides `carrying_mul` for the high
  half of a product in Barrett and Shoup across the [tested targets][probe].
- **D9.** Implement [Barrett][barrett] and [Shoup][shoup] locally to keep the reference
  package's [sampling and dispatch dependencies][deps] out of `plico-math`.
- **D10.** A [ring] borrows the ordered moduli, even when a polynomial owns its buffer.
  Callers keep the moduli alive and bound the basis length. For small bases, comparing
  each new modulus with earlier ones keeps duplicate detection allocation-free.
- **D11.** Addition works independently in each limb, even for `[9, 15]`. Those residues
  cannot distinguish 0 from 45 modulo 135. Operations that reconstruct an integer must
  check the coprimality they require.

See the [review rules](../../AGENTS.md) and [invariants with counterexamples](invariants.md).

[barrett]: https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe-math/src/zq/mod.rs#L719-L754
[shoup]: https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe-math/src/zq/mod.rs#L191-L234
[deps]: https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe-math/Cargo.toml#L17-L45
[probe]: https://github.com/theinterfold/plico/issues/8#issuecomment-7845197328
[ring]: ../../crates/math/src/rns/poly.rs
