#!/bin/bash
# SPDX-License-Identifier: LGPL-3.0-only
set -euo pipefail
cd "$(dirname "$0")/.."
mode=${1-}
case "$#:$mode" in
    0:|1:fast) set --;;
    1:full) set -- --include-ignored;;
    *) echo 'Usage: bash testing/test.sh [fast|full]' >&2; exit 2;;
esac

# Apply the bans even if a crate forgets to inherit the workspace lints.
lints=(-D warnings -F unsafe_code -F clippy::disallowed_methods
       -F clippy::disallowed_types -F clippy::disallowed_macros)
cargo fmt --all --check
python3 -I testing/v1-bounds.py < testing/v1-profiles.txt
cargo check --workspace --locked
all=(--workspace --locked --all-features)
cargo clippy "${all[@]}" --all-targets -- "${lints[@]}"
cargo test "${all[@]}"
cargo test "${all[@]}" --release -- "$@"
cargo clippy "${all[@]}" --target wasm32-unknown-unknown --lib -- "${lints[@]}"
cargo build "${all[@]}" --target wasm32-unknown-unknown --release

# D20: check the same vectors with both x86-64 target features enabled.
if [[ $mode == full && $(uname -m) == x86_64 && -r /proc/cpuinfo ]] &&
   grep -qw bmi2 /proc/cpuinfo && grep -qw adx /proc/cpuinfo; then
    echo 'Checking V1 commitments with BMI2 and ADX'
    RUSTFLAGS="${RUSTFLAGS:-} -Ctarget-feature=+bmi2,+adx" \
        cargo test --release --locked -p plico-bfv --features v1 --lib --test commitments
fi
