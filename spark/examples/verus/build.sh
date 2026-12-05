#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: MIT
# Verus example -> proof log + Spark app. Needs the unpacked Verus release (VERUS_DIR), its Rust
# toolchain via rustup and that toolchain's wasm32-wasip1 target. Verification is CPU-heavy (-j 6).
#
#   examples/verus/build.sh OUT.wasm       writes OUT.wasm and OUT.wasm.log (the proof log)
#
# Exit 1 = Verus refused a proof (the log says which), 2 = a fault of ours.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
: "${VERUS_DIR:?set VERUS_DIR to the unpacked Verus release (the directory with version.json)}"
export PATH="$HOME/.cargo/bin:$VERUS_DIR:$PATH"
: "${CARGO_TARGET_DIR:=$here/target}"; export CARGO_TARGET_DIR
out=$(realpath -m "$1")
toolchain=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["verus"]["toolchain"].split()[0])' "$VERUS_DIR/version.json")
version=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["verus"]["version"])' "$VERUS_DIR/version.json")
cd "$here"
echo "(verifying…)" > proof.txt
t=$(date +%s%N)
set +e
RUSTUP_TOOLCHAIN=$toolchain nice cargo verus verify -j 6 > verify.out 2>&1
rc=$?
set -e
ms=$(( ($(date +%s%N) - t) / 1000000 ))
summary=$(grep -E "verification results::" verify.out | tail -1 || true)
{
  echo "Verus $version checked src/lib.rs in $ms ms: ${summary#*:: }"
  if [[ $rc -eq 0 && $summary == *", 0 errors"* ]]; then
    echo "OK: every function in verus! {} meets its specification for all inputs (no overflow, no out-of-bounds, loops end)"
  else
    echo "REFUSED: Verus could not prove everything"
  fi
  echo
  # Verus checks vstd (its standard library, a dependency) first, then this crate: label the lines.
  grep -vE "^\s*(Compiling|Checking|Finished|Downloaded|Downloading|Locking|Adding|Updating|Blocking)\b" verify.out \
    | sed "s|$here/||g" | tac | awk '/verification results::/ { print (seen++ ? "vstd (dependency): " : "demo-verus (this file): ") $0; next } 1' | tac
} > proof.txt
rm -f verify.out
cp proof.txt "$out.log"
[[ $rc -eq 0 && $summary == *", 0 errors"* ]] || { cat proof.txt >&2; exit 1; }
t=$(date +%s%N)
RUSTUP_TOOLCHAIN=$toolchain nice cargo build -q --release --target wasm32-wasip1 -j 6
cp "$CARGO_TARGET_DIR/wasm32-wasip1/release/demo_verus.wasm" "$out"
echo "build: $out $(stat -c %s "$out") bytes; verus ${ms} ms, cargo $(( ($(date +%s%N) - t) / 1000000 )) ms [host]"
