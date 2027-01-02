#!/bin/bash
# Use the locked release dependencies of the regular CLI and Quinn example build.
set -euo pipefail
root=$(realpath "$1")
out=$(realpath -m "$2")
cd "$root"
args=()
while IFS= read -r d; do args+=(-L "dependency=$d" -L "native=$d"); done < <(find target/release/build -type d -name out)
for x in bytes h3 h3_quinn http quinn rcgen rustls tokio; do
    mapfile -t libs < <(find target/release -name "lib$x-*.rlib")
    test "${#libs[@]}" -eq 1
    args+=(--extern "$x=${libs[0]}")
done
rustc --edition=2024 -O -C lto=fat -C codegen-units=1 "${args[@]}" benchmarks/h3-request-body-peer.rs -o "$out"
