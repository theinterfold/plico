#!/bin/bash
# SPDX-License-Identifier: LGPL-3.0-only
# Sourced by `qualify` with a reviewed, offline V1 checkout.
ref=$(cd "${1:?supply the pinned reference checkout}" && pwd)
fixture=${2-all}
case "$fixture" in
    all|projection|tensor|tensor.midpoint|product|product.c3|product.c6|sharing|sharing.key|sharing.noise|recovery|decode.midpoint|encryption|encryption.dealer) ;;
    rows|keys) test "$mode" = diff || { usage >&2; exit 2; };;
    *) usage >&2; exit 2;;
esac
pin=$(git -C "$ref" rev-parse HEAD)
if test "$pin" != 08b4dab28fce641dfdf7fe140f335a13436f7c47 ||
    ! changes=$(git -C "$ref" status --porcelain) ||
    test -n "$changes"; then
    echo "Expected a clean checkout at the reviewed V1 revision" >&2
    exit 1
fi
echo "V1 $pin; RAYON_NUM_THREADS=$RAYON_NUM_THREADS" >> "$out/run.txt"
cd "$out"
host=$(rustc +1.95.0 -vV | sed -n 's/^host: //p')
local_manifest="$repo/Cargo.toml"
if test "$mode" = alloc; then
    # Count actual single-prime calls only in the untimed private build.
    cp -R "$repo"/{Cargo.toml,Cargo.lock,clippy.toml,rust-toolchain.toml,crates} .
    local_manifest="$out/Cargo.toml"
    for symbol in FORWARD INVERSE; do
        echo "pub static $symbol: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);" >> crates/math/src/lib.rs
    done
    file=crates/math/src/rns/poly/ntt.rs
    awk '
        {print}
        /fn forward\(&self,/ {print "crate::FORWARD.fetch_add(1, core::sync::atomic::Ordering::Relaxed);"}
        /fn inverse\(&self,/ {print "crate::INVERSE.fetch_add(1, core::sync::atomic::Ordering::Relaxed);"}
    ' "$repo/$file" > "$file"
fi
local_args=(--locked --manifest-path "$local_manifest" --workspace)
ref_args=(--locked --manifest-path "$ref/Cargo.toml" -p e3-zk-witness -p e3-zk-config -p e3-fhe-params -p e3-polynomial-fhe)
names=(fhe fhe_math fhe_traits ndarray e3_fhe_params e3_zk_witness e3_zk_config e3_polynomial num_traits sha2 rand rand_chacha num_bigint e3_committee ark_bn254)
if test "$mode" = diff; then
    ref_args+=(-p e3-bfv-client)
    names+=(e3_bfv_client)
fi

cargo +1.95.0 tree "${local_args[@]}" --target "$host" -e normal,build,features > local.tree
for target in all "$host"; do
    cargo +1.95.0 tree "${ref_args[@]}" --target "$target" -e normal,build,features > "$target.tree"
    grep -q 'fhe-math v0.8.0 .*#e454a38f)' "$target.tree"
done
if grep -iE 'tfhe|zama|spqlios' ./*.tree; then exit 1; fi

cargo +1.95.0 build "${local_args[@]}" --quiet --release --target-dir local
cargo +1.95.0 build "${ref_args[@]}" --quiet --release --target "$host" --target-dir reference
deps="reference/$host/release/deps"
args=(--edition 2024 -O -Funsafe_code -L "dependency=$deps" -L dependency=reference/release/deps -L dependency=local/release/deps
      --extern plico_bfv=local/release/libplico_bfv.rlib --extern plico_math=local/release/libplico_math.rlib)
# The explicit target separates host build dependencies. Resolve the three
# remaining version pairs from dep-info, without relying on filename hashes.
for name in "${names[@]}"; do
    libs=()
    for lib in "$deps"/lib"$name"-*.rlib; do
        id=${lib##*/lib}
        info="$deps/${id%.rlib}.d"
        case "$name" in
            rand) grep -Fq '/rand-0.9.5/' "$info" || continue;;
            rand_chacha) grep -Fq '/rand_chacha-0.9.0/' "$info" || continue;;
            num_bigint) grep -Fq '/num-bigint-0.5.1/' "$info" || continue;;
        esac
        libs+=("$lib")
    done
    test "${#libs[@]}" = 1 && test -f "${libs[0]}" || { echo "Ambiguous or missing $name" >&2; exit 1; }
    args+=(--extern "$name=${libs[0]}")
done

if test "$mode" = diff && { test "$fixture" = rows || test "$fixture" = all; }; then
    # Compare circuit constants independently of the V1 witness code.
    awk '/^    [0-9]+,$/{sub(/,/,""); print $1}' \
        "$ref/circuits/lib/src/configs/secure_16384/lbfv/mod.nr" > verifier
    awk '{print $8}' "$repo/crates/bfv/src/tests/rows.txt" | diff -u verifier -
    rustc +1.95.0 "${args[@]}" "$src/replay.rs" -o replay
    ./replay | tee rows.log
    if test "$fixture" = rows; then exit 0; fi
fi
# The two private V1 products are used verbatim, only in this temporary build.
ln -s "$ref/crates/zk/witness/src/negacyclic.rs" reference_product.rs
ln -s "$repo/crates/bfv/src/tests/profile.rs" profile.rs
cp "$src/native/"*.rs .
if test "$mode" = alloc; then
    rustc +1.95.0 --edition 2024 -O --crate-type rlib "$src/requests.rs"
    args+=(--extern requests=librequests.rlib)
fi
rustc +1.95.0 "${args[@]}" --cfg "$mode" main.rs -o native
./native "$fixture" | tee native.log
