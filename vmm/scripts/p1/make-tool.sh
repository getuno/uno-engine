#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# P1: the Microkit 2.3.1 tool built from source with p1/patches/microkit (2 MiB frames in an I/O
# address space when the kernel has AMD-Vi), installed as bin/microkit of the P1 SDK.
# Source: the Microkit 2.3.1 tree of vendor/spark (read-only; the same tree scripts/m1/make-sdk.sh
# builds the M1 tool from, with Spark's cells patch, which a system without cell elements does not use).
# Everything is written under build/p1. Usage: make-tool.sh <sdk dir>
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/scripts/linux/lib.sh"
SDK=$1
SPARK=${SPARK_ENGINE:-$ROOT/vendor/spark}
MKSRC=${MICROKIT_SRC:-$SPARK/vendor/cells/microkit-src/microkit}
W=$ROOT/build/p1
export RUSTUP_HOME=${RUSTUP_HOME:-$UNO_OPT/rustup} CARGO_HOME=${CARGO_HOME:-$UNO_OPT/cargo}
export PATH=$CARGO_HOME/bin:$PATH
export RUSTUP_TOOLCHAIN=1.99.0
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-4}
say() { printf '[p1-tool] %s\n' "$*"; }
[ -f "$MKSRC/tool/microkit/src/sdf/iommu.rs" ] || { say "need the Microkit 2.3.1 source at $MKSRC"; exit 1; }
SRC=$W/microkit-src
rm -rf "$SRC"; mkdir -p "$SRC/tool"
cp -R "$MKSRC/tool/microkit" "$SRC/tool/microkit"
cp -R "$MKSRC/initialiser" "$MKSRC/.cargo" "$SRC/" 2>/dev/null || true
cp "$MKSRC/Cargo.toml" "$MKSRC/Cargo.lock" "$MKSRC/VERSION" "$SRC/"
for p in "$ROOT"/p1/patches/microkit/*.patch; do
  say "apply $(basename "$p")"; (cd "$SRC" && patch -p1 -F0 -s < "$p")
done
say "cargo build (host)"
(cd "$SRC" && CARGO_TARGET_DIR=$W/target-tool nice -n 10 cargo build --release --locked --offline -p microkit-tool \
   > "$W/tool.log" 2>&1) || { tail -30 "$W/tool.log"; exit 1; }
mkdir -p "$SDK/bin"
cp "$W/target-tool/release/microkit" "$SDK/bin/microkit"
say "installed $SDK/bin/microkit"
