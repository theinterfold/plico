# Plico

Plico should be small enough to understand, structured enough to audit, and explicit enough that
using it incorrectly is difficult.

Plico is a Rust workspace for verifiable threshold ℓ-BFV. Its intended consumers are browser
clients, OpenVM guests and native Ciphernode jobs. Both crates are scaffolds; there is no
cryptographic API yet.

## Workspace

- [`plico-math`](crates/math) owns checked arithmetic over polynomial rings.
- [`plico-bfv`](crates/bfv) depends on `plico-math` and owns each BFV operation together with
  its mathematical evidence and commitments.

Interfold supplies randomness and authorization, manages jobs, and generates and verifies proofs.
Neither crate depends on Interfold. See the [design decisions](docs/architecture/decisions.md) and
[security status](SECURITY.md).

## Checking a change

Use stable Rust, Bash and Python 3.9 or newer. Put `jq` and the
[cargo-deny 0.22.3 binary](https://github.com/EmbarkStudios/cargo-deny/releases/tag/0.22.3) on `PATH`.
From the workspace root, check dependencies offline, run Clippy and test the
[arithmetic oracle](tests/oracle/arithmetic.py) on public inputs:

```sh
scripts/check-deps.sh
cargo clippy --workspace --locked --all-targets -- -D warnings
python3 -IBS tests/oracle/arithmetic.py -v
```

Check the [origin of new dependencies and borrowed code](https://github.com/theinterfold/plico/issues/4)
before fetching or using them. The automated checks cannot establish authorship.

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
