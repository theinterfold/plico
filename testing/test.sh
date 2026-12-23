#!/bin/bash
# SPDX-License-Identifier: LGPL-3.0-only
set -euo pipefail
cd "$(dirname "$0")/.."
case "$#:${1-}" in
    0:|1:fast) set --;;
    1:full) set -- --include-ignored;;
    *) echo 'Usage: bash testing/test.sh [fast|full]' >&2; exit 2;;
esac

# Apply the bans even if a crate forgets to inherit the workspace lints.
lints=(-D warnings -F unsafe_code -F clippy::disallowed_methods
       -F clippy::disallowed_types -F clippy::disallowed_macros)
cargo fmt --all --check
cargo check --workspace --locked
cargo clippy --workspace --locked --all-targets -- "${lints[@]}"
cargo test --workspace --locked
cargo test --workspace --locked --release -- "$@"
cargo clippy --workspace --locked --target wasm32-unknown-unknown --lib -- "${lints[@]}"
cargo build --workspace --locked --target wasm32-unknown-unknown --release
