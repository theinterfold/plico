# Plico

Verifiable threshold cryptography for the Interfold.

Plico should be small enough to understand, structured enough to audit, and explicit enough that
using it incorrectly is difficult.

[The Plico Book](docs/book/src/SUMMARY.md) follows one computation. Two people encrypt 2 and 3.
Somebody else multiplies them. How can anyone tell that the 6 the committee opens came from those
two inputs?

The [first design](https://github.com/theinterfold/plico/issues/1) is for threshold ℓ-BFV. The
book describes the design as it stands. Its worked examples run on their own. Its code links point
to the reference implementations until the corresponding Plico code lands.

## Read the book locally

With Rust installed, run these from the root of the repository:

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
