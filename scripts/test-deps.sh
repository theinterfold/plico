#!/usr/bin/env bash
# All packages are empty local stubs. Never download or compile the rejected graph.
set -euo pipefail
repo=$PWD
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
export CARGO_HOME="$tmp/cargo" CARGO_NET_OFFLINE=true

stub() {
    mkdir -p "$1/src"
    touch "$1/src/lib.rs"
    printf '[package]\nname = "%s"\nversion = "1.0.0"\nedition = "2024"\n' "$2" > "$1/Cargo.toml"
    cat >> "$1/Cargo.toml"
}

printf '[workspace]\nmembers = ["crates/*"]\nexclude = ["stubs"]\nresolver = "3"\n' > Cargo.toml
cp "$repo/clippy.toml" .
stub crates/math plico-math <<'EOF'
[target.'cfg(target_arch = "wasm32")'.dependencies]
helper = { package = "io-helper", path = "../../stubs/io-helper", optional = true }
EOF
echo 'too-many-arguments-threshold = 9' > crates/math/clippy.toml
stub crates/bfv plico-bfv <<'EOF'
[target.'cfg(target_arch = "wasm32")'.dependencies]
fhe = { path = "../../stubs/fhe", features = ["tfhe-ntt"] }
[dev-dependencies]
fhe-math = { path = "../../stubs/fhe-math", features = ["tfhe-ntt"] }
EOF
stub stubs/fhe fhe <<'EOF'
[dependencies]
fhe-math = { path = "../fhe-math" }
[features]
tfhe-ntt = ["fhe-math/tfhe-ntt"]
EOF
stub stubs/fhe-math fhe-math <<'EOF'
[dependencies]
alias = { package = "tfhe-ntt", path = "../tfhe-ntt", optional = true }
[features]
tfhe-ntt = ["dep:alias"]
EOF
stub stubs/io-helper io-helper </dev/null
stub stubs/tfhe-ntt tfhe-ntt </dev/null

cargo generate-lockfile
if bash "$repo/scripts/check-deps.sh" >log 2>&1; then
    echo "expected the dependency check to fail" >&2
    exit 1
fi
trap 'cat log >&2' ERR
grep -Fq 'crates/math/clippy.toml' log
grep -Fq 'stubs/fhe/Cargo.toml' log
grep -q 'plico-math.*wasm32.*io-helper' log
awk '/^(plico-|Workspace)/ { wasm = /^plico-bfv \(wasm32-unknown-unknown,/ } wasm' log |
    grep -Fq "feature 'tfhe-ntt' for crate 'fhe ="
grep -Fq "feature 'tfhe-ntt' for crate 'fhe-math =" log
grep -Fq "(dev) plico-bfv" log
grep -Fq "crate 'tfhe-ntt = 1.0.0' is explicitly banned" log
