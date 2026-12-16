# Plico

Verifiable threshold cryptography for the Interfold.

Plico should be small enough to understand, structured enough to audit, and explicit enough that
using it incorrectly is difficult.

## Workspace

[`plico-bfv`](crates/bfv) depends on [`plico-math`](crates/math).

```sh
cargo check --workspace --locked
```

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
