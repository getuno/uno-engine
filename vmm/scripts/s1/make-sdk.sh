#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# S1 (snapshots on x86): a Microkit 2.3.1 SDK for a VMM that maps guest RAM into its VM itself, in
# build/s1/sdk. Same construction as scripts/m1/make-sdk.sh (M1 backend), other patches:
#
#   board x86_64_generic_svm   copied from the V5a SDK (build/v5/sdk: our kernel with the SVM backend,
#                              monitor, libmicrokit) — built first by scripts/v5/make-sdk.sh if missing;
#                              the kernel itself rebuilt from the same source and options with
#                              KernelRootCNodeSizeBits=18 (a configuration value, no code change)
#   bin/microkit               the Microkit tool built from the Microkit 2.3.1 source with Spark's
#                              "cells" patch (vendor/spark/..., read-only) + s1/patches/microkit/*.patch
#                              (cap_vm_vspace + cap_mr_frames: the VM's NPT root and guest RAM frames)
#   elf/initialiser.elf        the capDL initialiser for x86_64 built from rust-sel4 dbe6445 + Spark's
#                              control-caps patch (the upstream x86 binary used by V5a does not know the
#                              Untyped / SchedControl / AsidControl objects the patched tool emits)
#   build/s1/sysroot           a private rustc sysroot: the installed 1.99.0 toolchain plus rust-std for
#                              x86_64-unknown-none (downloaded here, sha256 from the toolchain's own
#                              channel manifest). Nothing is installed into ~/opt or the system.
#
# Everything is written under build/s1; vendor/ is only read.
# Usage: make-sdk.sh [debug|release ...]     (default: debug)
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/scripts/linux/lib.sh"
SPARK=${SPARK_ENGINE:-$ROOT/vendor/spark}
MKSRC=${MICROKIT_SRC:-$SPARK/vendor/cells/microkit-src/microkit}
W=$ROOT/build/s1
SDK=$W/sdk
V5SDK=$ROOT/build/v5/sdk
BOARD=x86_64_generic_svm
CONFIGS=${*:-debug}
RUST_STD_URL=https://static.rust-lang.org/dist/2026-10-01/rust-std-1.99.0-x86_64-unknown-none.tar.xz
RUST_STD_SHA=a6fe3e655de135b3cb1b960a29880a95c3450ba6cffbdbeb5fce23450d84c9c0
export RUSTUP_HOME=${RUSTUP_HOME:-$UNO_OPT/rustup} CARGO_HOME=${CARGO_HOME:-$UNO_OPT/cargo}
export PATH=$CARGO_HOME/bin:$PATH
export RUSTUP_TOOLCHAIN=1.99.0
export LIBCLANG_PATH=${LIBCLANG_PATH:-/usr/lib/llvm-18/lib}
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-6}
say() { printf '[s1-sdk] %s\n' "$*"; }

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
STAMP=$(cat "$ROOT"/scripts/linux/spark-patches/SHA256SUMS "$ROOT"/s1/patches/microkit/*.patch 2>/dev/null | sha256sum | cut -c1-16)
if [ "$(cat "$SRC/.stamp" 2>/dev/null)" != "$STAMP" ]; then
  rm -rf "$SRC"; mkdir -p "$SRC/tool"
  cp -R "$MKSRC/tool/microkit" "$SRC/tool/microkit"
  cp -R "$MKSRC/initialiser" "$MKSRC/.cargo" "$SRC/"
  cp "$MKSRC/Cargo.toml" "$MKSRC/Cargo.lock" "$MKSRC/VERSION" "$SRC/"
  for p in "$ROOT"/s1/patches/microkit/*.patch; do
    [ -f "$p" ] || continue
    say "apply $(basename "$p")"; (cd "$SRC" && patch -p1 -F0 -s < "$p")
  done
  echo "$STAMP" > "$SRC/.stamp"
fi

if [ ! -x "$SDK/bin/microkit" ] || [ "$SRC/.stamp" -nt "$SDK/bin/microkit" ]; then
  say "microkit tool (cargo, host)"
  # a fresh $CARGO_HOME has no crates yet (as scripts/m1/make-sdk.sh): fill the registry once, then build offline
  (cd "$SRC" && nice -n 10 cargo fetch --locked > "$W/fetch.log" 2>&1) || { tail -10 "$W/fetch.log"; exit 1; }
  (cd "$SRC" && CARGO_TARGET_DIR=$W/target-tool nice -n 10 cargo build --release --locked --offline -p microkit-tool \
     > "$W/tool.log" 2>&1) || { tail -30 "$W/tool.log"; exit 1; }
  cp "$W/target-tool/release/microkit" "$SDK/bin/microkit"
fi
cp "$SRC/VERSION" "$SDK/VERSION"

# --- 3. per configuration: board from the V5a SDK + the patched x86 initialiser --------------------
for cfg in $CONFIGS; do
  V=$V5SDK/board/$BOARD/$cfg
  # rebuilt when missing or built from other kernel patches (.ksrc-stamp, scripts/svm/ksrc-stamp.sh)
  KS=$("$ROOT/scripts/svm/ksrc-stamp.sh")
  [ -f "$V/elf/sel4.elf" ] && [ "$(cat "$V/.ksrc-stamp" 2>/dev/null)" = "$KS" ] || {
    say "V5a SDK $cfg (kernel patches $KS; was: $(cat "$V/.ksrc-stamp" 2>/dev/null || echo none))"
    JOBS=${JOBS:-6} "$ROOT/scripts/v5/make-sdk.sh" "$cfg"; }
  D=$SDK/board/$BOARD/$cfg
  rm -rf "$D"; mkdir -p "$SDK/board/$BOARD"
  cp -R "$V" "$D"
  # The same kernel with a bigger root CNode for the capDL initialiser: it needs a slot per object
  # and per mapping copy, and the S1 VMM gets every 4 KiB frame of guest RAM (65 536 frames, each
  # mapped by the VMM and given to it as a cap) - 2^17 slots are not enough (as on aarch64 in V2).
  # fresh source every time: build/v5/sel4-src may predate newer kernel-patches/svm
  "$ROOT/scripts/svm/prepare-src.sh" "$W/sel4-src" | sed 's/^/[s1-sdk]   /'
  K=$W/kernel-$cfg
  say "kernel $cfg: V5a options + KernelRootCNodeSizeBits=18 ${SDK_KOPTS:-}"
  JOBS=${JOBS:-4} "$ROOT/scripts/svm/build-kernel.sh" "$W/sel4-src" "$K" "$cfg" \
    -DKernelVTX=ON -DKernelX86_64VTX64BitGuests=ON -DKernelX86SVM=ON -DKernelRootCNodeSizeBits=18 ${SDK_KOPTS:-} >/dev/null
  cp "$K/install/bin/kernel.elf" "$D/elf/sel4.elf"
  cp "$K/sel4_32.elf" "$D/elf/sel4_32.elf"
  cp -R "$K/install/libsel4/include/." "$D/include/"
  grep -q '"ROOT_CNODE_SIZE_BITS": "18"\|"ROOT_CNODE_SIZE_BITS": 18' "$D/include/kernel/gen_config.json" &&
    grep -q '"X86_SVM": true' "$D/include/kernel/gen_config.json" || { say "kernel config of $D is not the S1 one"; exit 1; }
  case "${SDK_KOPTS:-}" in *KernelX86SVMDeadline=ON*)
    grep -q '"X86_SVM_DEADLINE": true' "$D/include/kernel/gen_config.json" || { say "KernelX86SVMDeadline missing in $D"; exit 1; } ;;
  esac
  case "${SDK_KOPTS:-}" in *KernelX86SVMTSCRatio=ON*)
    grep -q '"X86_SVM_TSC_RATIO": true' "$D/include/kernel/gen_config.json" || { say "KernelX86SVMTSCRatio missing in $D"; exit 1; } ;;
  esac
  cmp -s "$K/build/generated/invocations_all.json" "$D/invocations_all.json" || { say "invocation numbers changed"; exit 1; }
  rm -rf "$K/build"
  say "initialiser x86_64 $cfg (cargo, x86_64-unknown-none)"
  (cd "$SRC" && RUSTC_BOOTSTRAP=1 SEL4_INCLUDE_DIRS="$D/include" CARGO_TARGET_DIR=$W/target-init-$cfg \
     RUSTFLAGS="-C relocation-model=static --sysroot=$SYSROOT" \
     nice -n 10 cargo build --target x86_64-unknown-none --release --locked --offline -p initialiser \
     > "$W/init-$cfg.log" 2>&1) || { tail -30 "$W/init-$cfg.log"; exit 1; }
  cp "$W/target-init-$cfg/x86_64-unknown-none/release/initialiser" "$D/elf/initialiser.elf"
  say "board $BOARD/$cfg ready"
done
say "SDK: $SDK"
