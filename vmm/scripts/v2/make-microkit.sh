#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Microkit tool + capDL initialiser for V2 (lazy restore needs the VMM to own the stage-2 mapping of
# guest RAM). Run after scripts/v2/make-kernel.sh, which creates build/v2/sdk.
#   tool: Microkit 2.3.1 + Spark cells patches (../spark/cells/patches: untyped/CNode/ASID cap
#         maps in <cspace>) + v2/microkit-patches (cap_vm_vspace, cap_mr_frames)
#   initialiser: the one of the Spark cells SDK (rust-sel4 dbe6445 + capdl control-caps patch);
#         it uses only invocation labels that our kernel patch left unchanged.
# Reuses Spark's patched Microkit tree and SDK read-only (Spark's SDK build
# must have been run there); nothing in the Spark tree is changed.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
SPARK=${SPARK:-$ROOT/vendor/spark}
CELLS_MK=$SPARK/vendor/cells/microkit-src/microkit
CELLS_SDK=$SPARK/vendor/cells/sdk/microkit-sdk-2.3.1-cells
W=$ROOT/build/v2
SDK=$W/sdk
BOARD=qemu_virt_aarch64
say() { printf '[make-microkit] %s\n' "$*"; }

[ -d "$SDK/board/$BOARD" ] || { say "run scripts/v2/make-kernel.sh first"; exit 1; }
[ -d "$CELLS_MK/tool/microkit" ] && [ -d "$CELLS_SDK/board/$BOARD" ] || {
  say "need Spark's cells Microkit tree and SDK: (cd $SPARK && cells/scripts/make-sdk.sh)"; exit 1; }

rm -rf "$W/microkit-src"
mkdir -p "$W/microkit-src"
cp -R "$CELLS_MK" "$W/microkit-src/microkit"
rm -rf "$W/microkit-src/microkit/.git"
for p in "$ROOT"/v2/microkit-patches/*.patch; do
  say "apply $(basename "$p")"
  (cd "$W/microkit-src/microkit" && patch -p1 -F0 -s < "$p")
done
(cd "$W/microkit-src/microkit/tool/microkit" && \
  RUSTUP_TOOLCHAIN=1.99.0 CARGO_TARGET_DIR="$W/mk-target" cargo build --release --offline -q 2>/dev/null || \
  RUSTUP_TOOLCHAIN=1.99.0 CARGO_TARGET_DIR="$W/mk-target" cargo build --release -q)
cp "$W/mk-target/release/microkit" "$SDK/bin/microkit"
for cfg in debug release; do
  cp "$CELLS_SDK/board/$BOARD/$cfg/elf/initialiser.elf" "$SDK/board/$BOARD/$cfg/elf/initialiser.elf"
done
rm -rf "$W/mk-target" "$W/microkit-src"
say "tool + initialiser -> $SDK"
