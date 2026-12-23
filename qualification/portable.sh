#!/bin/bash
# SPDX-License-Identifier: LGPL-3.0-only
# Minimal consumers in fresh directories. No guest or browser dependencies
# enter the workspace. Sourced by `qualify portable`.
cd "$out"
ln -s "$repo" plico

if test "$1" = guest; then
    cli=${2:?absolute path to the pinned cargo-openvm}
    export OPENVM_RUST_TOOLCHAIN=nightly-2026-02-28
    rustc +"$OPENVM_RUST_TOOLCHAIN" -vV >> run.txt
    echo "cargo-openvm $(git -C "$repo" hash-object --no-filters "$cli")" >> run.txt
    mkdir src
    cp "$src/openvm.lock" Cargo.lock
    cat > Cargo.toml <<'TOML'
[workspace]
exclude = ["plico"]

[package]
name = "ntt-guest"
version = "0.0.0"
edition = "2024"
publish = false

[dependencies]
openvm = { git = "https://github.com/openvm-org/openvm.git", tag = "v2.1.0", default-features = false }
plico-math = { path = "plico/crates/math" }
plico-bfv = { path = "plico/crates/bfv" }

[profile.release]
lto = "fat"
codegen-units = 1
TOML
    printf '[app_vm_config.rv32i]\n[app_vm_config.rv32m]\n[app_vm_config.io]\n' > openvm.toml
    cat > src/main.rs <<'RUST'
#![no_std]
#![no_main]
#[path = "../plico/crates/bfv/tests/portable.rs"]
mod portable;
openvm::entry!(main);
pub fn main() {
    let b = openvm::io::read_vec();
    openvm::io::reveal_u32(portable::run(b[0]), 0);
}
RUST
    cargo +"$OPENVM_RUST_TOOLCHAIN" tree --locked -e normal,build,features --target riscv32im-risc0-zkvm-elf > guest.tree
    if grep -iE 'tfhe|zama|spqlios|getrandom' guest.tree; then exit 1; fi
    "$cli" openvm build --locked --offline --quiet
    "$cli" openvm keygen --app-only
    exe=openvm/release/ntt-guest.vmexe
    wc -c "$exe"
    for mode in 00 01 02; do
        printf '{"input":["01%s"]}\n' "$mode" > "$mode.json"
        "$cli" openvm run --mode meter --input "$mode.json" --exe "$exe" | tee "$mode.log"
    done
    grep -Fq 'Execution output: [0, 0, 0, 0,' 00.log
    grep -Fq 'Execution output: [1, 192, 149, 192,' 01.log
    grep -Fq 'Execution output: [0, 0, 8, 0,' 02.log
    exit
fi

test "$1" = web
chrome=${2:?absolute path to the headless Chrome binary}
cat > cases.rs <<'RUST'
#[path = "plico/crates/bfv/tests/portable.rs"]
mod portable;
#[unsafe(no_mangle)]
pub extern "C" fn run(mode: u8) -> u32 { portable::run(mode) }
RUST
echo 'const modules = {};' > modules.js
for mode in wasm simd; do
    flags=
    target=wasm32-unknown-unknown
    if test "$mode" = simd; then flags="-Ctarget-feature=+simd128"; fi
    args=(--manifest-path "$repo/Cargo.toml" --locked --workspace --target "$target")
    RUSTFLAGS="$flags" cargo +1.95.0 tree "${args[@]}" -e normal,build,features > "$mode.tree"
    if grep -iE 'tfhe|zama|spqlios|getrandom' "$mode.tree"; then exit 1; fi
    RUSTFLAGS="$flags" cargo +1.95.0 build "${args[@]}" --quiet --release --target-dir "target-$mode"
    lib="target-$mode/$target/release"
    args=(--edition 2024 -O --target "$target" -L "dependency=$lib/deps"
          --extern "plico_math=$lib/libplico_math.rlib" --extern "plico_bfv=$lib/libplico_bfv.rlib")
    rustc +1.95.0 "${args[@]}" $flags --crate-type cdylib cases.rs -o "$mode.wasm"
    printf 'modules["%s"]="' "$mode" >> modules.js
    base64 < "$mode.wasm" | tr -d '\n' >> modules.js
    printf '";\n' >> modules.js
done
cp "$src/cases.html" .
"$chrome" --version | tee -a run.txt
"$chrome" --headless --disable-background-networking --no-first-run --user-data-dir="$out/chrome" \
    --dump-dom --timeout=120000 "file://$out/cases.html" > output.html 2> browser.log
for mode in wasm simd; do
    grep "^PASS $mode " output.html
done
