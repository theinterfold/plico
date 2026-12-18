# Plico: decision log

## Rules for Plico code

1. `plico-bfv` chooses the ring, integer representative and rounding rule for each operation,
   while `plico-math` checks the arithmetic and its bounds.
2. The operation that computes a result also produces any required witness so the proof
   adapter only has to encode it.
3. Interfold supplies authorized inputs and randomness, manages persistent state, and generates
   and verifies proofs.
4. Reuse a checked commitment only with the immutable value it binds.
5. Extract a crate only when two consumers need the same code or the code requires isolation.

## Decisions

- **D1.** Use the [Python oracle](../../tests/oracle/arithmetic.py) to derive expected results
  from each operation's integer equation before implementing it in Rust.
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

See the [review rules](../../AGENTS.md) and [invariants with counterexamples](invariants.md).
