#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# S2 (snapshots on Intel VT-x): a Microkit 2.3.1 SDK for a VMM that maps guest RAM into its VM
# itself and reads/writes the whole VCPU, in build/s2/sdk. The X1 SDK recipe for the kernel and the
# S1 recipe for the tools:
#
#   board x86_64_generic_vtx   scripts/x1/make-sdk.sh with X1_BUILD=build/s2/x1 and kernel options
#                              KernelX86VTXDeadline=ON with S2_DEADLINE=1 (the default: guest
#                              deadlines on VMEnter, kernel-patches/vtx/0013; S2_DEADLINE=0 - the
#                              VMM programs the VMX-preemption timer itself), KernelX86VTXSnapshot=ON (kernel-patches/vtx/0014: FPU, GPRs, CR2,
#                              KERNEL_GS_BASE, TSC offset of the VCPU) + KernelRootCNodeSizeBits=18
#                              (a configuration value: the capDL initialiser needs a slot per guest
#                              RAM frame, as in S1). Kernel, libsel4 headers, monitor, libmicrokit.
#   bin/microkit               the Microkit tool built from the Microkit 2.3.1 source with Spark's
#                              "cells" patch + s1/patches/microkit (cap_vm_vspace, cap_mr_frames)
#   elf/initialiser.elf        the capDL initialiser for x86_64 built from that source against the
#                              board's headers (the upstream binary knows neither the objects the
#                              patched tool emits nor the new invocation numbers)
#   build/s2/sysroot           a private rustc sysroot (as scripts/s1/make-sdk.sh; nothing installed)
#
# Everything is written under S2_BUILD (default build/s2; make s2 S2_DEADLINE=0 uses build/s2-nodl);
# vendor/ is only read.
# S3 (make s3, docs/S3_REPORT.md) builds its SDK with this recipe: S2_BUILD=build/s3-n<nodes>,
# SDK_KOPTS='-DKernelMaxNumNodes=<nodes> -DKernelNumDomains=1' (SMP kernel) and
# S2_MK_PATCH_DIRS='x2/patches/microkit s1/patches/microkit' (a VM with several VCPUs as well).
# Usage: make-sdk.sh [debug|release ...]     (default: debug)
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/scripts/linux/lib.sh"
SPARK=${SPARK_ENGINE:-$ROOT/vendor/spark}
MKSRC=${MICROKIT_SRC:-$SPARK/vendor/cells/microkit-src/microkit}
W=${S2_BUILD:-$ROOT/build/s2}
DL=${S2_DEADLINE:-1}
MKPATCHES=
for d in ${S2_MK_PATCH_DIRS:-s1/patches/microkit}; do MKPATCHES="$MKPATCHES $(ls "$ROOT/$d"/*.patch 2>/dev/null)"; done
SDK=$W/sdk
BOARD=x86_64_generic_vtx
CONFIGS=${*:-debug}
# uno-vmm S5: KernelX86VTXTSCScaling (kernel-patches/vtx/0019, guest TSC multiplier) unless S2_TSC_SCALING=0
TSC=${S2_TSC_SCALING:-1}
KOPTS="-DKernelX86VTXSnapshot=ON -DKernelRootCNodeSizeBits=18 $([ "$TSC" = 1 ] && echo -DKernelX86VTXTSCScaling=ON) ${SDK_KOPTS:-}"
RUST_STD_URL=https://static.rust-lang.org/dist/2026-10-01/rust-std-1.99.0-x86_64-unknown-none.tar.xz
RUST_STD_SHA=a6fe3e655de135b3cb1b960a29880a95c3450ba6cffbdbeb5fce23450d84c9c0
export RUSTUP_HOME=${RUSTUP_HOME:-$UNO_OPT/rustup} CARGO_HOME=${CARGO_HOME:-$UNO_OPT/cargo}
export PATH=$CARGO_HOME/bin:$PATH
export RUSTUP_TOOLCHAIN=1.99.0
export LIBCLANG_PATH=${LIBCLANG_PATH:-/usr/lib/llvm-18/lib}
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-4}
say() { printf '[s2-sdk] %s\n' "$*"; }

[ -f "$MKSRC/tool/microkit/src/sdf/cspace.rs" ] && grep -q cap_untyped "$MKSRC/tool/microkit/src/sdf/cspace.rs" || {
  say "need the Microkit 2.3.1 source with Spark's cells patch at $MKSRC (scripts/linux/make-spark-mirror.sh)"; exit 1; }
mkdir -p "$W/dl" "$SDK/bin"

# --- 1. rustc sysroot with x86_64-unknown-none (as S1) -------------------------------------------
TC=$(rustc --print sysroot)
SYSROOT=$W/sysroot
if [ ! -f "$SYSROOT/.ok" ]; then
  T=$W/dl/$(basename "$RUST_STD_URL")
  # S1's download, if this tree has it
  [ -f "$T" ] || [ ! -f "$ROOT/build/s1/dl/$(basename "$T")" ] || cp "$ROOT/build/s1/dl/$(basename "$T")" "$T"
  [ -f "$T" ] || { say "fetch $(basename "$T")"; curl -sSfL -o "$T.part" "$RUST_STD_URL" && mv "$T.part" "$T"; }
  sha256_check "$RUST_STD_SHA" "$T" || { say "rust-std sha256 mismatch"; exit 1; }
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

# --- 2. Microkit tool: Spark-patched source + S1's patch, copied out (as S1) ------------------------
SRC=$W/microkit-src
STAMP=$(cat "$ROOT"/scripts/linux/spark-patches/SHA256SUMS $MKPATCHES 2>/dev/null | sha256sum | cut -c1-16)
if [ "$(cat "$SRC/.stamp" 2>/dev/null)" != "$STAMP" ]; then
  rm -rf "$SRC"; mkdir -p "$SRC/tool"
  cp -R "$MKSRC/tool/microkit" "$SRC/tool/microkit"
  cp -R "$MKSRC/initialiser" "$MKSRC/.cargo" "$SRC/"
  cp "$MKSRC/Cargo.toml" "$MKSRC/Cargo.lock" "$MKSRC/VERSION" "$SRC/"
  for p in $MKPATCHES; do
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

# --- 3. per configuration: the X1 board with the S2 kernel options + the x86 initialiser ----------
for cfg in $CONFIGS; do
  say "board $cfg: scripts/x1/make-sdk.sh, X1_DEADLINE=$DL X1_KOPTS='$KOPTS'"
  X1_DEADLINE=$DL X1_BUILD=$W/x1 X1_KOPTS="$KOPTS" JOBS=${JOBS:-4} "$ROOT/scripts/x1/make-sdk.sh" "$cfg" > "$W/x1-sdk-$cfg.log" 2>&1 ||
    { sed 's/^/[s2-sdk] /' "$W/x1-sdk-$cfg.log" | tail -40; exit 1; }
  sed 's/^/[s2-sdk] /' "$W/x1-sdk-$cfg.log"
  V=$W/x1/sdk/board/$BOARD/$cfg
  D=$SDK/board/$BOARD/$cfg
  rm -rf "$D"; mkdir -p "$SDK/board/$BOARD"
  cp -R "$V" "$D"
  rm -f "$D/elf/initialiser.elf" # the upstream binary: replaced below
  J=$D/include/kernel/gen_config.json
  grep -q '"ROOT_CNODE_SIZE_BITS": "18"\|"ROOT_CNODE_SIZE_BITS": 18' "$J" && grep -q '"X86_VTX_SNAPSHOT": true' "$J" &&
    grep -q '"VTX": true' "$J" && ! grep -q '"X86_SVM": true' "$J" || { say "kernel config of $D is not the S2 one"; exit 1; }
  if grep -q '"X86_VTX_DEADLINE": true' "$J"; then d=1; else d=0; fi
  [ "$d" = "$DL" ] || { say "KernelX86VTXDeadline is $d in $D, S2_DEADLINE=$DL"; exit 1; }
  if grep -q '"X86_VTX_TSC_SCALING": true' "$J"; then t=1; else t=0; fi
  [ "$t" = "$TSC" ] || { say "KernelX86VTXTSCScaling is $t in $D, S2_TSC_SCALING=$TSC"; exit 1; }
  say "initialiser x86_64 $cfg (cargo, x86_64-unknown-none)"
  (cd "$SRC" && RUSTC_BOOTSTRAP=1 SEL4_INCLUDE_DIRS="$D/include" CARGO_TARGET_DIR=$W/target-init-$cfg \
     RUSTFLAGS="-C relocation-model=static --sysroot=$SYSROOT" \
     nice -n 10 cargo build --target x86_64-unknown-none --release --locked --offline -p initialiser \
     > "$W/init-$cfg.log" 2>&1) || { tail -30 "$W/init-$cfg.log"; exit 1; }
  cp "$W/target-init-$cfg/x86_64-unknown-none/release/initialiser" "$D/elf/initialiser.elf"
  say "board $BOARD/$cfg ready"
done
say "SDK: $SDK"
