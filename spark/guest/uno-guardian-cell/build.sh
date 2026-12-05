#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: MIT
# Build the guardian cell and pre-initialize it with Wizer (src/warm.rs): Cedar's parsers and
# two JS contexts are set up once at build time instead of on every call.
#   WIZER=<wizer 10 binary> guest/uno-guardian-cell/build.sh [out.wasm]
# Default WIZER: the one npm installs for the JS builder (tools/js/node_modules/@bytecodealliance).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
: "${CARGO_TARGET_DIR:=$here/target}"
W="${WIZER:-$(ls "$here"/../../tools/js/node_modules/@bytecodealliance/wizer-linux-x64/wizer 2>/dev/null || command -v wizer)}"
[ -x "$W" ] || { echo "no wizer: set WIZER" >&2; exit 2; }
out="${1:-$CARGO_TARGET_DIR/uno-guardian-cell.wasm}"
cargo=${CARGO:-$HOME/.cargo/bin/cargo}
(cd "$here/wizer-stub" && "$cargo" build -q --release --target wasm32-unknown-unknown)
(cd "$here" && "$cargo" build -q --release --target wasm32-wasip1 --features wizer)
"$W" --allow-wasi --wasm-bulk-memory true --inherit-env false --inherit-stdio true \
  --preload spark="$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/spark_wizer_stub.wasm" \
  -o "$out" "$CARGO_TARGET_DIR/wasm32-wasip1/release/uno_guardian_cell.wasm"
ls -l "$out"
