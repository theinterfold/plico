# Introducing Plico

Plico is a Rust workspace for verifiable threshold ℓ-BFV. So far, `plico-math` supports
checked modular arithmetic and polynomial addition for public inputs. `plico-bfv` is
still a scaffold.

## What ℓ-BFV means here

Fully homomorphic encryption (FHE) lets a program compute on encrypted data. BFV gives exact
modular sums and products within a noise budget. Threshold decryption requires shares from a
quorum of parties.

The [fhe.rs v0.8.0 reference][lbfv] represents polynomial coefficients by their residues modulo
an ordered set of primes. This is a residue number system (RNS). Here **ℓ** counts those primes:
with six primes, the public key has six rows.

In `plico-math`, a polynomial borrows a flat slice of residues from the caller. Supply
one row per modulus in the ring's order, with the constant term first in each row.
Plico checks the length and residue ranges on import. Before adding in place, it checks
that the degrees and ordered moduli agree. A mismatch leaves the destination unchanged.

## Why keep the evidence with the operation?

To prove how a client produced a ciphertext, the prover needs a **witness**: private values
from that encryption. Repeating the calculation in a proof adapter can create extra copies of
secrets. If encryption changes, the adapter may still follow the old algorithm.

In Plico's design, one encryption produces both the ciphertext and its witness. The adapter
only encodes those values for the proof circuit.

## Where the work belongs

- **`plico-math`** owns polynomial arithmetic and checks which ring and representation a
  calculation uses.
- **`plico-bfv`** uses that arithmetic to define BFV operations, the evidence they require and
  commitments to the values a verifier checks.
- **The application** supplies randomness and decides which keys and inputs are authorized.
  It encodes witnesses for its proof system, generates and verifies proofs, and manages
  persistent state.

The only dependency in the workspace is `plico-bfv` → `plico-math`.

[lbfv]: https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe/src/lbfv/keys/public_key.rs#L25-L37
