# Introducing Plico

Plico is a Rust workspace for verifiable threshold ℓ-BFV. Its design connects a browser client
that encrypts, an OpenVM guest that computes on ciphertexts and a committee of nodes that
jointly decrypts the result. The two crates are currently scaffolds with no cryptographic API.

## What ℓ-BFV means here

Fully homomorphic encryption (FHE) lets a program compute on encrypted data. BFV gives exact
modular sums and products within a noise budget. Threshold decryption requires shares from a
quorum of parties.

The [fhe.rs v0.8.0 reference][lbfv] represents polynomial coefficients by their residues modulo
an ordered set of primes. This is a residue number system (RNS). Here **ℓ** counts those primes:
with six primes, the public key has six rows.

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
- **Interfold** supplies randomness and decides which keys and inputs are authorized. It maps
  witnesses into circuits, generates and verifies proofs, and manages persistent jobs.

The only dependency in the workspace is `plico-bfv` → `plico-math`.

[lbfv]: https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe/src/lbfv/keys/public_key.rs#L25-L37
