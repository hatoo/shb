#!/bin/bash
# Build the production frame/varint replay using the locked release artifacts.
set -euo pipefail
root=$(realpath "$1")
out=$(realpath -m "$2")
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir -p "$tmp/quic"
cp "$root/src/quic/"{frame,varint}.rs "$tmp/quic/"
# The frame decoder only needs this packet-module constant.
grep '^pub const MAX_CID_LEN: usize = ' "$root/src/quic/packet.rs" >"$tmp/quic/packet.rs"
cp "$here/replay.rs" "$tmp/main.rs"
mapfile -t anyhow < <(find "$root/target/release" -type f -name 'libanyhow-*.rlib')
mapfile -t libc < <(find "$root/target/release" -type f -name 'liblibc-*.rlib')
test "${#anyhow[@]}" -eq 1
test "${#libc[@]}" -eq 1
rustc --edition=2024 -O -C lto=fat -C codegen-units=1 \
  --extern "anyhow=${anyhow[0]}" --extern "libc=${libc[0]}" "$tmp/main.rs" -o "$out"
