#!/bin/bash
# SPDX-License-Identifier: LGPL-3.0-only
# Sourced by `qualify`. Instrument a private copy only.
export CARGO_TARGET_DIR="$out/target"
if test "$mode" = counts; then
    cp -R Cargo.toml Cargo.lock rust-toolchain.toml clippy.toml crates "$out/"
    cd "$out"
    file=crates/math/src/rns/projection.rs
    awk '
        {print}
        /^fn evaluate\(/ {print "    EVAL.fetch_add(1, Relaxed);"}
        /sum \+= u128::from\(w\)/ {print "            TERMS.fetch_add(1, Relaxed);"}
        /carry = m\.reduce\(sum\)/ {print "        GROUPS.fetch_add(1, Relaxed);"}
        /digits\[i\] = q.mul_reduced/ {print "                    DIGITS.fetch_add(1, Relaxed);"}
    ' "$repo/$file" > "$file"
    cat "$src/counts.rs" >> "$file"
    cargo +1.95.0 test --locked --release -p plico-math --lib count_schedule -- --nocapture | tee counts.log
    grep -q '^test result: ok\. 1 passed;' counts.log
    exit
fi

if test "$#" = 0; then set -- "$(rustc +1.95.0 -vV | sed -n 's/^host: //p')"; fi
for target in "$@"; do
    lib="$CARGO_TARGET_DIR/$target/release"
    cargo +1.95.0 build --release --workspace --locked --target "$target"
    args=(--edition 2024 -O -Cpanic=abort --target "$target" --out-dir "$lib" --crate-type staticlib,rlib
          -L "dependency=$lib/deps" --extern "plico_math=$lib/libplico_math.rlib" --extern "plico_bfv=$lib/libplico_bfv.rlib")
    if rustc +1.95.0 "${args[@]}" --cfg control "$src/noheap.rs" > "$out/$target.log" 2>&1; then
        echo "$target: allocating control built unexpectedly"; exit 1
    fi
    grep -q 'no global memory allocator found' "$out/$target.log"
    rustc +1.95.0 "${args[@]}" --emit=asm,link "$src/noheap.rs"
    for symbol in both product scaled encrypt; do grep -q "$symbol" "$lib/noheap.s"; done
    if grep -E '(__rust_.*alloc|malloc|calloc|realloc)' "$lib/noheap.s"; then exit 1; fi
    # Keep compiler output for the separate manual review of clearing stores.
    for pkg in math bfv; do
        cargo +1.95.0 rustc --release --locked --target "$target" -p "plico-$pkg" --lib -- --emit=asm,llvm-ir
    done
    awk '/^define / {show = /sampling.*(Lift|Split).*Drop/} show {print} /^}/ {show=0}' \
        "$lib"/deps/plico_bfv-*.ll > "$out/$target-drop.ll"
    for owner in Lift Split; do grep -q "$owner" "$out/$target-drop.ll"; done
    echo "$target: allocator control rejected, no_std release OK"
done
