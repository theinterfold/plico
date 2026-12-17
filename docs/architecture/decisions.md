# Plico: decision log

Plico owns the computation and the mathematical evidence for its result. The caller supplies
the authorized inputs and randomness, manages persistent state, and produces and verifies proofs.

## Rules for Plico code

Each rule is checkable in review.

1. **One owner per operation.** Keep the operation, its statement, its witness and its tests
   together. An adapter may encode the witness; it must not repeat the operation.
2. **Dependencies point inward.** `plico-math` ← `plico-bfv` ← callers. Math knows about rings
   and bounds. BFV decides which ring, representative and rounding rule an operation needs.
3. **Inputs are explicit.** Pass context and randomness in. No clocks, environment reads,
   hidden entropy or mutable globals.
4. **Make misuse hard.** Use types to distinguish keys, representations and consumed values.
   Check runtime facts such as the order of the moduli, even in release builds.
5. **Keep interfaces small.** Hide storage, scratch and kernel choices. Add a separate crate
   only for a second consumer or a concrete isolation requirement.
6. **Test at the owner's boundary.** Start with a failing example. For each new check, show
   an input that would pass if the check were removed.

## Decisions

- **D1. The integer equation decides correctness.** Two implementations can share a mistake.
  Derive expected answers independently before implementing an operation. The Python
  [arithmetic oracle](../../tests/oracle/arithmetic.py) gives us unbounded integers without
  adding dependencies to either Rust crate. This costs a separate test run and a check that
  the inputs and expected answers carry over correctly to the operation's Rust tests.
- **D2. Each operation defines the result it needs.** Both 3 and 17 reduce to 3
  modulo 7. A witness may need the missing quotient in `3 = 17 + 7 × (−2)`. Derive it before
  discarding the product. Ordinary modular multiplication need not pay for it.
- **D3. Public bounds determine the work.** Choose the algorithm and size the workspace before
  reading secret coefficients. A smaller plan needs a tighter public bound. Choosing an algorithm
  based on the largest secret coefficient can leak its magnitude through timing.
- **D4. Internal representations stay private.** A kernel can reorder its working data if it
  restores the agreed order at the boundary. If reordering changes the polynomial derived
  from a public seed, the order is part of the protocol and needs a version change.
- **D5. Bound live memory.** Prepare a dealer's rows in batches. Each worker owns its scratch
  and clears secret copies on success and failure. Count queued rows and retained witnesses
  when deciding how many workers fit.
- **D6. Implement each commitment transcript once.** Native, browser and guest code share
  the same coefficient order, packing, domain and output encoding. A target may substitute
  a faster primitive only if it passes the same known-answer tests on that target.
- **D7. A binding cannot grant authority.** A digest identifies exact bytes. A commitment
  binds a mathematical value. Neither establishes who may use it. Reuse a checked commitment
  only with the immutable value it belongs to. It cannot authorize a second decryption.
- **D8. Check declarations and resolved dependencies separately.** A build can omit an optional
  dependency or include a feature enabled by another crate. Check each declared dependency
  and use [cargo-deny] to trace active features. Running the checker as an external tool
  keeps its dependencies out of both libraries.

[cargo-deny]: https://github.com/EmbarkStudios/cargo-deny/tree/ad2e4bfa0993badcdc05f40041a967f181494886
