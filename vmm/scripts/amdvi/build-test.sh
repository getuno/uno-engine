#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Build the AMD-Vi spike root task (tests/amdvi) against a kernel build's libsel4 headers.
# Usage: build-test.sh <kernel build dir (from scripts/svm/build-kernel.sh)> <out elf>
set -eu
K=$1; OUT=$2
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
T=$ROOT/tests/amdvi
if [ "$(uname -s)" = Linux ]; then X86_CROSS=${X86_CROSS:-x86_64-linux-gnu-}; else X86_CROSS=${X86_CROSS:-x86_64-elf-}; fi
INC=$K/install/libsel4/include
O=$(dirname "$OUT")/obj
mkdir -p "$O"
CFLAGS="-std=gnu11 -O2 -g -ffreestanding -fno-stack-protector -fno-pic -fno-pie -mgeneral-regs-only
        -fno-asynchronous-unwind-tables -Wall -Wextra -Wno-unused-parameter -Werror -I$INC"
# shellcheck disable=SC2086
"${X86_CROSS}gcc" $CFLAGS -c "$T/iommu.c" -o "$O/iommu.o"
"${X86_CROSS}gcc" -c "$ROOT/tests/svm/crt0.S" -o "$O/crt0.o"
"${X86_CROSS}ld" -nostdlib -static -T "$ROOT/tests/svm/link.ld" "$O/crt0.o" "$O/iommu.o" -o "$OUT"
ls -la "$OUT"
