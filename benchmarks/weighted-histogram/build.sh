#!/bin/bash
# Build a fixture against an exact production latencies.rs and locked release mimalloc.
set -euo pipefail
root=$(realpath "$1")
source=$(realpath "$2")
out=$(realpath -m "$3")
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir -p "$tmp/src/stats" "$tmp/benchmarks"
cp "$root/src/stats.rs" "$tmp/src/stats.rs"
cp "$source" "$tmp/src/stats/latencies.rs"
cp "$here/fixture.rs" "$tmp/benchmarks/fixture.rs"
args=()
while IFS= read -r p; do args+=("-L" "dependency=$p" "-L" "native=$p"); done < <(find "$root/target/release/build" -type d -name out)
mapfile -t libs < <(find "$root/target/release" -type f -name 'libmimalloc-*.rlib')
test "${#libs[@]}" -eq 1
rustc --edition=2024 -O -C lto=fat -C codegen-units=1 --cfg 'feature="mimalloc"' "${args[@]}" --extern "mimalloc=${libs[0]}" "$tmp/benchmarks/fixture.rs" -o "$out"
