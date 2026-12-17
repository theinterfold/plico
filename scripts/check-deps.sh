#!/usr/bin/env bash
set -euo pipefail

for tool in jq cargo-deny; do
    if ! command -v "$tool" >/dev/null; then
        echo "Missing $tool on PATH. See 'Checking a change' in README.md." >&2
        exit 1
    fi
done

policy="$(dirname "$0")/../deny.toml"
for file in "$policy" clippy.toml; do
    if [[ ! -s "$file" ]]; then
        echo "Missing or empty policy: $file" >&2
        exit 1
    fi
done

failed=0

# Standalone manifests escape workspace checks. A closer Clippy config replaces ours.
crates=(math bfv)
files=$(find . \( -name .git -o -name target \) -prune -o \
    \( -name Cargo.toml -o -name clippy.toml -o -name .clippy.toml \) -print | sort)
{
    printf '%s\n' ./Cargo.toml ./clippy.toml
    printf './crates/%s/Cargo.toml\n' "${crates[@]}"
} | sort | diff -u -L checked -L found - <(echo "$files") || failed=1

# Check declarations too: a disabled optional dependency can be absent from every build.
cargo metadata --frozen --format-version 1 --no-deps | jq -r '
    .workspace_root as $root
    | [.packages[] as $crate | $crate.dependencies[]
       | select(($crate.name == "plico-bfv" and .name == "plico-math"
                 and .path == ($root + "/crates/math") and .kind == null
                 and .target == null and (.optional | not) and .features == []) | not)
       | "\($crate.name) [\(.target // "all targets"), \(.kind // "normal")]"
         + " -> \(.name) (\(.source // .path), features: \(.features)): unapproved dependency"]
    | select(length > 0) | join("\n") + "\n" | halt_error(1)
' || failed=1

# Keep each library build separate from the dev tools used by tests and benchmarks.
host=$(rustc --print host-tuple)
for crate in "${crates[@]}"; do
    for target in "$host" wasm32-unknown-unknown; do
        echo "plico-$crate ($target, normal and build)"
        cargo-deny --config "$policy" --frozen --manifest-path "crates/$crate/Cargo.toml" \
            --target "$target" --exclude-dev check bans sources || failed=1
    done
done

echo "Workspace (all targets, including dev)"
cargo-deny --config "$policy" --frozen check bans sources || failed=1
exit "$failed"
