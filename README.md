# Plico

Plico provides two `no_std` Rust libraries for modular arithmetic and BFV.
**[Use public inputs only.](SECURITY.md)**

- [`plico-math`](crates/math/src/rns) checks residues and polynomial rings. It
  provides negacyclic transforms, exact changes of residue basis and bounded
  signed products. [`BoundedProduct`](crates/math/src/rns/product.rs) accepts
  any nonempty auxiliary basis of disjoint transform primes with product
  `P > 2nAB` for coefficient bounds `A,B`. `multiply_centered_wide` returns
  signed mixed-radix digits when a coefficient can exceed `i128`.
- [`plico-bfv`](crates/bfv/src) decodes and multiplies ciphertexts, samples
  signed values, deals and transports shares, prepares partial decryptions
  and interpolates a selected quorum. The optional `v1` feature computes
  [SAFE commitments](crates/bfv/src/commitments.rs) to transport keys, share
  rows, aggregates, ciphertexts and partial decryption prefixes. Construct
  `v1::Commitments::default()` once and reuse it. Only setup needs an allocator.

For existing secure-16384 SS records, resolve the [configuration and
statement](crates/bfv/src/profile.rs) before accepting an ordered roster.
[`bind_key`](crates/bfv/src/key.rs) checks the seeded v3 envelope against the
authenticated publication and retains row zero for reuse. The fixed V1 setup
is for public compatibility checks only. New ceremonies remain disabled.

[`v1::fixture`](crates/bfv/src/fixture.rs) replays a **public** deal from
versioned labels. Freeze all recipient positions before generating paired
key rows. Use one authenticated roster for aggregation and recipient recovery.
Every sample, including each secret, can be recomputed by anyone.
`Fixture::c0` checks the full dealer workspace (`scratch_words()`) before
generating a key. Separate workers can use `c0_words()` for `c0_only`,
`READ_C0_WORDS` for restore, `AGGREGATE_WORDS` for aggregation and
`recovery_words()` for one recipient. All counts are in `u64` words.
Cleanup covers the entire admitted slice.

[`Client`](crates/bfv/src/client.rs) encrypts an ascending plaintext and
lends its optional witness during that same call. [`Program`](crates/bfv/src/evaluation.rs)
checks integer bounds for sums followed by products. Inspect the ordered
stream separately in the guest and the application. The application must
verify proofs, the receipt and its own input set before authorizing an output.

[`Run::with_authorized`](crates/bfv/src/release.rs) checks the expected
output against the application verdict and exact bytes. Reserve before
restoring C4 material. A completed retry returns the saved publication.
Combine exactly the late quorum in committee order, using full shares.

Callers supply the ordered moduli and roots, storage, sampling bounds, random
words and committee rules. A polynomial stores one contiguous block of
coefficients per modulus. The [round trip](crates/bfv/tests/roundtrip.rs)
shows how to recover from the shares each recipient decrypted.

[`Transport::with_key`](crates/bfv/src/encryption.rs) prepares a public
recipient key for several rows. If `key_words()` reports `CapacityExceeded`,
use `encrypt` directly. With `v1`, [checked inputs](crates/bfv/src/checked.rs)
let a caller verify aggregates and an output once, then reserve and open
with the same borrowed values. Each opening consumes one noise slot. Build
[`Decryption`](crates/bfv/src/decryption.rs) and size its scratch before
reserving a slot. For maximum centered magnitude `b` and auxiliary prime
product `P`, partial decryption uses one product per limb if `P > 2n·b²`,
including when the product exceeds `i128`.
Otherwise it uses two products if `P > 2n·b·2³⁰` and rejects smaller windows.

Ring degrees are powers of two. Each modulus fits in 62 bits. Transforms
require degree `n ≥ 8` and primes congruent to `1` modulo `2n`. The
[sharing API](crates/bfv/src/sharing.rs) supports up to 255 members and
256 share primes, each larger than the committee size. This limit applies
only to the labelled shares. Auxiliary prime counts depend on the caller's
choice of transform and available storage.

Applications own parameter selection, authentication, proofs, persistent
state and the surrounding protocol. Keep their fixtures with the integration.
See the [decisions](docs/architecture/decisions.md) and
[invariants](docs/architecture/invariants.md).

## Checks

Use the [pinned Rust toolchain](rust-toolchain.toml) and Python 3 for the
independent integer bounds check. Run from the workspace root:

```sh
bash testing/test.sh       # formatting, check, Clippy, debug and release tests, WASM build
bash testing/test.sh full  # also run the large cases in release mode
```

Both modes check the default build and test all features. Run `full` before
pushing. Pull requests use the fast checks. Pushes to `main`
or a `v*` tag, published releases and manual runs include the full suite.
Review the [origin of dependencies and borrowed code](https://github.com/theinterfold/plico/issues/4)
before use.

## License

[GNU Lesser General Public License, version 3 only](LICENSE.md) (`LGPL-3.0-only`).
