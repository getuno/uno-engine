#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# M1 backend: a Microkit 2.3.1 SDK for the VM manager on x86_64 AMD SVM, in build/m1s/sdk.
#
#   board x86_64_generic_svm   copied from the V5a SDK (build/v5/sdk: our kernel with the SVM backend,
#                              monitor, libmicrokit) — built first by scripts/v5/make-sdk.sh if missing
#   bin/microkit               the Microkit tool built from the Microkit 2.3.1 source with Spark's
#                              "cells" patch (vendor/spark/..., read-only) + manager/patches/microkit/*.patch
#                              (ours, on top; none are needed so far)
#   elf/initialiser.elf        the capDL initialiser for x86_64 built from rust-sel4 dbe6445 + Spark's
#                              control-caps patch (the upstream x86 binary used by V5a does not know the
#                              Untyped / SchedControl / AsidControl objects the patched tool emits)
#   build/m1s/sysroot          a private rustc sysroot: the installed 1.99.0 toolchain plus rust-std for
#                              x86_64-unknown-none (downloaded here, sha256 from the toolchain's own
#                              channel manifest). Nothing is installed into ~/opt or the system.
#
# Everything is written under build/m1s; vendor/ is only read.
# Usage: make-sdk.sh [debug|release ...]     (default: debug)
#
# Variant (uno-vmm P2, the manager that gives PCI devices to VMs; defaults = the M1 SDK above):
#   M1S_WORK=dir            work directory instead of build/m1s
#   M1S_BOARD_SDK=dir       take the board (kernel, libmicrokit) from this SDK instead of build/v5/sdk;
#                           it must exist (e.g. build/p1/sdk: the kernel with AMD-Vi)
#   M1S_TOOL_PATCHES=files  Microkit patches instead of manager/patches/microkit/*.patch
#   M1S_RUST_SEL4_PATCHES=files  patch a private copy of rust-sel4 (the capDL initializer) with these
#   M1S_BOARD=name          the board to copy from M1S_BOARD_SDK (default x86_64_generic_svm; uno-vmm P3:
#                           x86_64_generic_vtx, the X1-style SDK with VT-d options)
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/scripts/linux/lib.sh"
SPARK=${SPARK_ENGINE:-$ROOT/vendor/spark}
MKSRC=${MICROKIT_SRC:-$SPARK/vendor/cells/microkit-src/microkit}
W=${M1S_WORK:-$ROOT/build/m1s}
SDK=$W/sdk
V5SDK=${M1S_BOARD_SDK:-$ROOT/build/v5/sdk}
TOOL_PATCHES=${M1S_TOOL_PATCHES-$(ls "$ROOT"/manager/patches/microkit/*.patch 2>/dev/null || true)}
RS_PATCHES=${M1S_RUST_SEL4_PATCHES:-}
BOARD=${M1S_BOARD:-x86_64_generic_svm}
CONFIGS=${*:-debug}
RUST_STD_URL=https://static.rust-lang.org/dist/2026-10-01/rust-std-1.99.0-x86_64-unknown-none.tar.xz
RUST_STD_SHA=a6fe3e655de135b3cb1b960a29880a95c3450ba6cffbdbeb5fce23450d84c9c0
export RUSTUP_HOME=${RUSTUP_HOME:-$UNO_OPT/rustup} CARGO_HOME=${CARGO_HOME:-$UNO_OPT/cargo}
export PATH=$CARGO_HOME/bin:$PATH
export RUSTUP_TOOLCHAIN=1.99.0
export LIBCLANG_PATH=${LIBCLANG_PATH:-/usr/lib/llvm-18/lib}
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-6}
say() { printf '[m1-sdk] %s\n' "$*"; }

[ -f "$MKSRC/tool/microkit/src/sdf/cspace.rs" ] && grep -q cap_untyped "$MKSRC/tool/microkit/src/sdf/cspace.rs" || {
  say "need the Microkit 2.3.1 source with Spark's cells patch at $MKSRC (scripts/linux/make-spark-mirror.sh)"; exit 1; }
mkdir -p "$W/dl" "$SDK/bin"

# --- 1. rustc sysroot with x86_64-unknown-none ---------------------------------------------------
TC=$(rustc --print sysroot)
SYSROOT=$W/sysroot
if [ ! -f "$SYSROOT/.ok" ]; then
  T=$W/dl/$(basename "$RUST_STD_URL")
  [ -f "$T" ] || { say "fetch $(basename "$T")"; curl -sSfL -o "$T.part" "$RUST_STD_URL" && mv "$T.part" "$T"; }
  sha256_check "$RUST_STD_SHA" "$T" || { say "rust-std sha256 mismatch"; exit 1; }
  # the pin must be the one the installed toolchain itself names
  grep -q "$RUST_STD_SHA" "$TC/lib/rustlib/multirust-channel-manifest.toml" || {
    say "rust-std hash is not in the channel manifest of $TC"; exit 1; }
  rm -rf "$W/rust-std" "$SYSROOT"
  mkdir -p "$W/rust-std" "$SYSROOT/lib/rustlib"
  tar -xJf "$T" -C "$W/rust-std" --strip-components=1
  ln -s "$W/rust-std/rust-std-x86_64-unknown-none/lib/rustlib/x86_64-unknown-none" "$SYSROOT/lib/rustlib/x86_64-unknown-none"
  for e in "$TC"/lib/rustlib/*; do
    n=$(basename "$e"); [ -e "$SYSROOT/lib/rustlib/$n" ] || ln -s "$e" "$SYSROOT/lib/rustlib/$n"
  done
  for e in "$TC"/lib/*; do
    n=$(basename "$e"); [ "$n" = rustlib ] || ln -s "$e" "$SYSROOT/lib/$n"
  done
  touch "$SYSROOT/.ok"
  say "sysroot: $SYSROOT"
fi

# --- 2. Microkit source: Spark-patched tree + our patches, copied out ------------------------------
SRC=$W/microkit-src
STAMP=$(cat "$ROOT"/scripts/linux/spark-patches/SHA256SUMS $TOOL_PATCHES $RS_PATCHES 2>/dev/null | sha256sum | cut -c1-16)
if [ "$(cat "$SRC/.stamp" 2>/dev/null)" != "$STAMP" ]; then
  rm -rf "$SRC"; mkdir -p "$SRC/tool"
  cp -R "$MKSRC/tool/microkit" "$SRC/tool/microkit"
  cp -R "$MKSRC/initialiser" "$MKSRC/.cargo" "$SRC/"
  cp "$MKSRC/Cargo.toml" "$MKSRC/Cargo.lock" "$MKSRC/VERSION" "$SRC/"
  for p in $TOOL_PATCHES; do
    [ -f "$p" ] || continue
    say "apply $(basename "$p")"; (cd "$SRC" && patch -p1 -F0 -s < "$p")
  done
  if [ -n "$RS_PATCHES" ]; then
    # a private copy of the rust-sel4 tree the workspace points at, patched; the workspace is redirected to it
    RS=$(grep -o 'path = "[^"]*/rust-sel4-[0-9a-f]*' "$SRC/Cargo.toml" | head -1 | sed 's/^path = "//')
    [ -d "$RS" ] || { say "no rust-sel4 tree at '$RS'"; exit 1; }
    rm -rf "$W/rust-sel4"; cp -R "$RS" "$W/rust-sel4"
    for p in $RS_PATCHES; do
      say "apply $(basename "$p") to rust-sel4"; (cd "$W/rust-sel4" && patch -p1 -F0 -s < "$p")
    done
    sed -i "s#$RS#$W/rust-sel4#g" "$SRC/Cargo.toml"
  fi
  echo "$STAMP" > "$SRC/.stamp"
fi

if [ ! -x "$SDK/bin/microkit" ] || [ "$SRC/.stamp" -nt "$SDK/bin/microkit" ]; then
  say "microkit tool (cargo, host)"
  # a fresh server has no crates in $CARGO_HOME yet (the spark mirror only builds the aarch64 initialiser):
  # fill the registry once, then build offline as before. Idempotent and quick when everything is cached.
  (cd "$SRC" && nice -n 10 cargo fetch --locked > "$W/fetch.log" 2>&1) || { tail -10 "$W/fetch.log"; exit 1; }
  (cd "$SRC" && CARGO_TARGET_DIR=$W/target-tool nice -n 10 cargo build --release --locked --offline -p microkit-tool \
     > "$W/tool.log" 2>&1) || { tail -30 "$W/tool.log"; exit 1; }
  cp "$W/target-tool/release/microkit" "$SDK/bin/microkit"
fi
cp "$SRC/VERSION" "$SDK/VERSION"

# --- 3. per configuration: board from the V5a SDK + the patched x86 initialiser --------------------
for cfg in $CONFIGS; do
  V=$V5SDK/board/$BOARD/$cfg
  if [ -n "${M1S_BOARD_SDK:-}" ]; then
    [ -f "$V/elf/sel4.elf" ] || { say "no board $BOARD/$cfg in $V5SDK: build that SDK first"; exit 1; }
  else
    # with KernelX86SVMDeadline, as make v5-amd builds it by default (V5_DEADLINE=1). Rebuilt when missing
    # or built from other kernel patches (.ksrc-stamp, scripts/svm/ksrc-stamp.sh: Spark's sel4-*.patch + svm)
    KS=$("$ROOT/scripts/svm/ksrc-stamp.sh")
    [ -f "$V/elf/sel4.elf" ] && [ "$(cat "$V/.ksrc-stamp" 2>/dev/null)" = "$KS" ] || {
      say "V5a SDK $cfg (kernel patches $KS; was: $(cat "$V/.ksrc-stamp" 2>/dev/null || echo none))"
      SDK_KOPTS=${SDK_KOPTS--DKernelX86SVMDeadline=ON} JOBS=${JOBS:-6} "$ROOT/scripts/v5/make-sdk.sh" "$cfg"; }
  fi
  D=$SDK/board/$BOARD/$cfg
  rm -rf "$D"; mkdir -p "$SDK/board/$BOARD"
  cp -R "$V" "$D"
  say "initialiser x86_64 $cfg (cargo, x86_64-unknown-none)"
  (cd "$SRC" && RUSTC_BOOTSTRAP=1 SEL4_INCLUDE_DIRS="$D/include" CARGO_TARGET_DIR=$W/target-init-$cfg \
     RUSTFLAGS="-C relocation-model=static --sysroot=$SYSROOT" \
     nice -n 10 cargo build --target x86_64-unknown-none --release --locked --offline -p initialiser \
     > "$W/init-$cfg.log" 2>&1) || { tail -30 "$W/init-$cfg.log"; exit 1; }
  cp "$W/target-init-$cfg/x86_64-unknown-none/release/initialiser" "$D/elf/initialiser.elf"
  say "board $BOARD/$cfg ready"
done
say "SDK: $SDK"
