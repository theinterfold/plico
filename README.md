# Plico

Plico is a Rust workspace for verifiable threshold ℓ-BFV.

Plico should be small enough to understand, structured enough to audit, and explicit enough that
using it incorrectly is difficult.

## Workspace

Use both crates with [public inputs only](SECURITY.md).

- [`plico-math`](crates/math) provides checked modular arithmetic, exact RNS projection
  and modular or bounded integer negacyclic products on borrowed slices.
- [`plico-bfv`](crates/bfv) provides exact decoding and tensor scaling, plus sampling,
  dealing, share encryption and recovery for public fixtures. The application supplies
  randomness, authenticated inputs and persistent state.

See the [design decisions](docs/architecture/decisions.md) and
[arithmetic checks and benchmarks](docs/qualification/arithmetic.md).

## Checking a change

Development and CI use [Rust 1.95.0](rust-toolchain.toml). From the workspace root, run:

```sh
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo test --workspace --locked
cargo test --workspace --locked --release
```

Check the [origin of new dependencies and borrowed code](https://github.com/theinterfold/plico/issues/4)
before fetching or using them.

For a focused replay, run `bash qualify exact decode.midpoint` from the root.
`bash qualify help` lists the other [public fixture checks](docs/qualification/arithmetic.md#reproduce-the-checks)
and `bash qualify metrics main` compares the working tree with `main`.

## The Plico Book

CI publishes [The Plico Book](https://theinterfold.github.io/plico/) to GitHub Pages after
checks pass on `main`. To preview the [book source](docs/book/src/SUMMARY.md) locally:

```sh
cargo install mdbook --version 0.5.4 --locked
mdbook serve docs/book
```

Open <http://localhost:3000>. To build the book and check its Rust examples as CI does:

```sh
mdbook build docs/book
mdbook test docs/book
```

## License

[GNU Lesser General Public License, version 3 only](LICENSE.md) (`LGPL-3.0-only`).
