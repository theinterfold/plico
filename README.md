# Plico

Plico is a Rust workspace for verifiable threshold ℓ-BFV.

Plico should be small enough to understand, structured enough to audit, and explicit enough that
using it incorrectly is difficult.

## Workspace

- [`plico-math`](crates/math) checks modular arithmetic and adds polynomials in place for
  [public inputs only](SECURITY.md). It borrows slices by default. Enable `alloc` to
  transfer ownership of a coefficient vector.
- [`plico-bfv`](crates/bfv) is a scaffold for BFV operations, their witnesses and commitments.

See the [design decisions](docs/architecture/decisions.md) for how the crates fit together.

## Checking a change

Development and CI use [Rust 1.95.0](rust-toolchain.toml). From the workspace root, run:

```sh
cargo clippy --workspace --locked --all-targets --features plico-math/alloc -- -D warnings
cargo test --workspace --locked
cargo test --workspace --locked --features plico-math/alloc
cargo test --workspace --locked --release --features plico-math/alloc
```

Check the [origin of new dependencies and borrowed code](https://github.com/theinterfold/plico/issues/4)
before fetching or using them.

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
