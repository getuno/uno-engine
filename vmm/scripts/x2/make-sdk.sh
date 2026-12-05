#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# X2: a Microkit 2.3.1 SDK for x86 guests with several VCPUs, in build/x2/sdk (or $X2_SDK_DIR).
#
#   bin/microkit   the Microkit tool built from the Microkit 2.3.1 source with Spark's patches
#                  (vendor/spark/..., read-only; the same source the VM manager stream builds)
#                  + x2/patches/microkit/*.patch: an x86 VM may have several VCPUs, each after
#                  the first gets a thread of its own in the VMM's address space
#   board x86_64_generic_svm   copied from the V5a SDK (build/v5/sdk: our kernel with the SVM
#                  backend, monitor, libmicrokit, the upstream capDL initialiser). The patched
#                  tool emits only objects the upstream initialiser knows.
#                  X2_BOARD=x86_64_generic_vtx X2_BOARD_SRC=build/x1/sdk X2_SDK_DIR=build/x2/sdk-vmx:
#                  the same tool with the X1 board (our VT-x kernel), for make x2-vmx-smp.
#
# Everything is written under build/x2; vendor/ and build/v5 are only read.
# Usage: make-sdk.sh [debug|release ...]     (default: debug)
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/scripts/linux/lib.sh"
SPARK=${SPARK_ENGINE:-$ROOT/vendor/spark}
MKSRC=${MICROKIT_SRC:-$SPARK/vendor/cells/microkit-src/microkit}
W=$ROOT/build/x2
SDK=${X2_SDK_DIR:-$W/sdk}
BOARDSRC=${X2_BOARD_SRC:-$ROOT/build/v5/sdk}
BOARD=${X2_BOARD:-x86_64_generic_svm}
CONFIGS=${*:-debug}
export RUSTUP_HOME=${RUSTUP_HOME:-$UNO_OPT/rustup} CARGO_HOME=${CARGO_HOME:-$UNO_OPT/cargo}
export PATH=$CARGO_HOME/bin:$PATH
export RUSTUP_TOOLCHAIN=1.99.0
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-${JOBS:-6}}
say() { printf '[x2-sdk] %s\n' "$*"; }

[ -f "$MKSRC/tool/microkit/src/capdl/builder.rs" ] || {
  say "need the Microkit 2.3.1 source at $MKSRC (scripts/linux/make-spark-mirror.sh)"; exit 1; }
mkdir -p "$W" "$SDK/bin"

# --- the tool ---------------------------------------------------------------------------------
SRC=$W/microkit-src
STAMP=$(cat "$ROOT"/scripts/linux/spark-patches/SHA256SUMS "$ROOT"/x2/patches/microkit/*.patch | sha256sum | cut -c1-16)
if [ "$(cat "$SRC/.stamp" 2>/dev/null)" != "$STAMP" ]; then
  rm -rf "$SRC"; mkdir -p "$SRC/tool"
  cp -R "$MKSRC/tool/microkit" "$SRC/tool/microkit"
  cp -R "$MKSRC/initialiser" "$SRC/"
  [ -d "$MKSRC/.cargo" ] && cp -R "$MKSRC/.cargo" "$SRC/"
  cp "$MKSRC/Cargo.toml" "$MKSRC/Cargo.lock" "$MKSRC/VERSION" "$SRC/"
  for p in "$ROOT"/x2/patches/microkit/*.patch; do
    say "apply $(basename "$p")"; (cd "$SRC" && patch -p1 -F0 -s < "$p")
  done
  echo "$STAMP" > "$SRC/.stamp"
fi
if [ ! -x "$W/microkit" ] || [ "$SRC/.stamp" -nt "$W/microkit" ]; then
  say "microkit tool (cargo, host)"
  # a fresh $CARGO_HOME has no crates yet (as scripts/m1/make-sdk.sh): fill the registry once, then build offline
  (cd "$SRC" && nice -n 10 cargo fetch --locked > "$W/fetch.log" 2>&1) || { tail -10 "$W/fetch.log"; exit 1; }
  (cd "$SRC" && CARGO_TARGET_DIR=$W/target-tool nice -n 10 cargo build --release --locked --offline -p microkit-tool \
     > "$W/tool.log" 2>&1) || { tail -40 "$W/tool.log"; exit 1; }
  cp "$W/target-tool/release/microkit" "$W/microkit"
fi
cp "$W/microkit" "$SDK/bin/microkit"
cp "$SRC/VERSION" "$SDK/VERSION"

# --- the board --------------------------------------------------------------------------------
for cfg in $CONFIGS; do
  V=$BOARDSRC/board/$BOARD/$cfg
  [ -f "$V/elf/sel4.elf" ] || { say "no $V: build it first (make v5-amd, or the SMP kernel)"; exit 1; }
  D=$SDK/board/$BOARD/$cfg
  rm -rf "$D"; mkdir -p "$SDK/board/$BOARD"
  cp -R "$V" "$D"
  say "board $BOARD/$cfg from $BOARDSRC"
done
say "SDK: $SDK"
