#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Build seL4 for x86_64 (pc99) with the AMD SVM backend, configured like Microkit 2.3.1's
# x86_64_generic kernel (same options as Spark's own SDK build) plus
# KernelVTX=ON (x86 virtualisation objects/syscalls) and KernelX86SVM=ON (AMD backend).
# Usage: build-kernel.sh <seL4 src> <build dir> <debug|release> [extra -D options...]
# Output: <build dir>/install/{bin/kernel.elf,libsel4/include}, <build dir>/sel4_32.elf
set -eu
SRC=$1; B=$2; CFG=$3; shift 3
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
VENV=${SEL4_VENV:-$ROOT/vendor/sel4-venv}
if [ "$(uname -s)" = Linux ]; then X86_CROSS=${X86_CROSS:-x86_64-linux-gnu-}; else X86_CROSS=${X86_CROSS:-x86_64-elf-}; fi
command -v "${X86_CROSS}gcc" >/dev/null || { echo "need ${X86_CROSS}gcc (macOS: brew install x86_64-elf-gcc; Linux: gcc-x86-64-linux-gnu)" >&2; exit 1; }
opts="-DKernelIsMCS=ON -DKernelRootCNodeSizeBits=17 -DLibSel4UseThreadLocals=OFF -DKernelNumDomains=16
      -DKernelNumDomainSchedules=100 -DKernelSel4Arch=x86_64 -DKernelPlatform=pc99 -DKernelX86MicroArch=generic
      -DKernelIOMMU=ON -DKernelSupportPCID=OFF"
[ "$CFG" = debug ] && opts="$opts -DKernelDebugBuild=ON -DKernelPrinting=ON -DKernelVerificationBuild=OFF -DHardwareDebugAPI=ON"
[ "$CFG" = release ] && opts="$opts -DKernelDebugBuild=OFF -DKernelPrinting=OFF -DKernelVerificationBuild=OFF"
rm -rf "$B"
# shellcheck disable=SC2086
PATH="$VENV/bin:$PATH" cmake -GNinja -DCMAKE_INSTALL_PREFIX="$B/install" -DPYTHON3="$VENV/bin/python3" \
  -DCROSS_COMPILER_PREFIX="$X86_CROSS" $opts "$@" -S "$SRC" -B "$B/build" >"$B.cmake.log" 2>&1 || { cat "$B.cmake.log"; exit 1; }
PATH="$VENV/bin:$PATH" cmake --build "$B/build" -j "${JOBS:-4}" >"$B.build.log" 2>&1 || { grep -E -B2 -A12 "error|Error" "$B.build.log" | head -120; exit 1; }
cmake --install "$B/build" >/dev/null
# QEMU's -kernel takes only a 32-bit ELF (same conversion as Microkit's build_sdk.py).
"${X86_CROSS}objcopy" -O elf32-i386 "$B/install/bin/kernel.elf" "$B/sel4_32.elf"
grep -E "^#define CONFIG_(VTX|X86_SVM|X86_64_VTX_64BIT_GUESTS|KERNEL_MCS|KERNEL_SKIM_WINDOW|XSAVE|FSGSBASE_INST|MAX_NUM_NODES) " \
  "$B/build/gen_config/kernel/gen_config.h" || true
ls -la "$B/sel4_32.elf"
