#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Build the debug-log kernel of hardware batch 1 (docs/HW_BATCH_SPARK_1.md, cells/manager/b1klog.h):
# our seL4 (cells/patches/sel4-000*.patch, as unpacked by cells/scripts/make-sdk.sh) plus the patches in
# cells/patches/debug/, configured exactly like the SDK's x86_64_generic *debug* kernel.
# Output: build/dbglog-kernel/{sel4.elf,sel4_32.elf,BUILDINFO}. The ABI is the debug kernel's, so an
# image built with CONFIG=debug boots on it unchanged: only the kernel file is swapped.
# NEVER a product kernel: it writes its log to a fixed physical RAM window (0x801000000, 2 MiB) that the
# boot loader must hide from it (GRUB: cutmem 32768M 32896M, as every spark-* entry does).
# Does not touch the shared SDK or the shared source tree: works on a copy under CARGO_TARGET_DIR.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/scripts/host.sh"
V=${CELLS_VENDOR:-$SPARK_CELLS_VENDOR}
SEL4_REV=6e7c3b733d296cfd88d5fbf635c96e447a882374
SEL4=$V/sel4-src/seL4-$SEL4_REV
TGT=${CARGO_TARGET_DIR:-$ROOT/target-cells}
OUT=$ROOT/build/dbglog-kernel
X86_CROSS=${X86_CROSS:-$SPARK_X86_CROSS}
[ -d "$SEL4/.spark-patches" ] || { echo "no patched seL4 tree in $SEL4: run cells/scripts/make-sdk.sh" >&2; exit 1; }
for p in "$ROOT"/cells/patches/sel4-*.patch; do
  [ -f "$SEL4/.spark-patches/$(basename "$p" .patch)" ] || { echo "$SEL4 lacks $(basename "$p"): run cells/scripts/make-sdk.sh" >&2; exit 1; }
done
SRC=$TGT/sel4-dbglog/src
B=$TGT/sel4-dbglog/build
rm -rf "$TGT/sel4-dbglog"
mkdir -p "$TGT/sel4-dbglog" "$OUT"
cp -R "$SEL4" "$SRC"
for p in "$ROOT"/cells/patches/debug/sel4-debug-*.patch; do
  (cd "$SRC" && patch -p1 -F0 -s < "$p")
  echo "applied $(basename "$p")"
done
# Keep in step with build_kernel() in cells/scripts/make-sdk.sh (debug).
opts="-DKernelIsMCS=ON -DKernelRootCNodeSizeBits=17 -DLibSel4UseThreadLocals=OFF -DKernelNumDomains=16
      -DKernelNumDomainSchedules=100 -DKernelSel4Arch=x86_64 -DKernelPlatform=pc99 -DKernelX86MicroArch=generic
      -DKernelIOMMU=ON -DKernelSupportPCID=OFF -DKernelVTX=OFF
      -DKernelDebugBuild=ON -DKernelPrinting=ON -DKernelVerificationBuild=OFF -DHardwareDebugAPI=ON"
# shellcheck disable=SC2086
PATH="$V/sel4-venv/bin:$PATH" cmake -GNinja -DCMAKE_INSTALL_PREFIX="$B/install" -DPYTHON3="$V/sel4-venv/bin/python3" \
  -DCROSS_COMPILER_PREFIX="$X86_CROSS" $opts -S "$SRC" -B "$B/build" >/dev/null
PATH="$V/sel4-venv/bin:$PATH" cmake --build "$B/build" > "$B/build.log" 2>&1 || { tail -40 "$B/build.log"; exit 1; }
cmake --install "$B/build" >/dev/null
cp "$B/install/bin/kernel.elf" "$OUT/sel4.elf"
"${X86_CROSS}objcopy" -O elf32-i386 "$OUT/sel4.elf" "$OUT/sel4_32.elf"
{
  echo "seL4 $SEL4_REV + cells/patches/sel4-000*.patch + debug patches:"
  for p in "$ROOT"/cells/patches/debug/sel4-debug-*.patch; do echo "  $(shasum -a 256 "$p" | cut -c1-64)  $(basename "$p")"; done
  echo "  $(shasum -a 256 "$0" | cut -c1-64)  make-dbglog-kernel.sh"
  echo "config: x86_64_generic debug (as make-sdk.sh); log window phys 0x801000000, 2 MiB"
  echo "sel4_32.elf sha256 $(shasum -a 256 "$OUT/sel4_32.elf" | cut -c1-64)"
} > "$OUT/BUILDINFO"
rm -rf "$TGT/sel4-dbglog"
cat "$OUT/BUILDINFO"
