#!/usr/bin/env bash
# CI: ./scripts/bench.sh --markdown >> "$GITHUB_STEP_SUMMARY"
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ $# -gt 1 || ( $# -eq 1 && $1 != --markdown ) ]]; then
    echo 'usage: scripts/bench.sh [--markdown]' >&2
    exit 2
fi

ext=so
if [[ $(uname -s) == Darwin ]]; then ext=dylib; fi
target=${CARGO_TARGET_DIR:-target}/bench-bindings
for binding in python typescript; do
    cargo build --quiet --release --target-dir "$target" --manifest-path "bindings/$binding/Cargo.toml"
done

# Load only these release artifacts, without replacing local development addons.
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/spectre/core" "$stage/spectre/util" "$stage/core" "$stage/util"
cp bindings/python/python/spectre/*.py "$stage/spectre/"
cp bindings/python/python/spectre/core/*.py "$stage/spectre/core/"
cp bindings/python/python/spectre/util/*.py "$stage/spectre/util/"
cp "$target/release/lib_native.$ext" "$stage/spectre/_native.so"
cp "$target/release/libspectre_js.$ext" "$stage/spectre_js.node"
cp bindings/typescript/index.js bindings/typescript/bench.ts "$stage/"
cp bindings/typescript/core/*.js "$stage/core/"
cp bindings/typescript/util/*.js "$stage/util/"
python_seconds=$(PYTHONPATH="$stage" python3 bindings/python/bench.py)
bun_seconds=$(bun run "$stage/bench.ts")
cargo run --quiet --release -p spectre-bench --bin bench -- "$@" --bindings "$python_seconds" "$bun_seconds"
