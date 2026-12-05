#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Build the E2 VT-d interrupt remapping test root task (tests/vtd) against a kernel build's
# libsel4 headers. Usage: build-test.sh <kernel build dir (scripts/svm/build-kernel.sh)> <out elf>
set -eu
K=$1; OUT=$2
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
T=$ROOT/tests/vtd
if [ "$(uname -s)" = Linux ]; then X86_CROSS=${X86_CROSS:-x86_64-linux-gnu-}; else X86_CROSS=${X86_CROSS:-x86_64-elf-}; fi
INC=$K/install/libsel4/include
O=$(dirname "$OUT")/obj-$(basename "$OUT" .elf)
mkdir -p "$O"
CFLAGS="-std=gnu11 -O2 -g -ffreestanding -fno-stack-protector -fno-pic -fno-pie -mgeneral-regs-only
        -fno-asynchronous-unwind-tables -Wall -Wextra -Wno-unused-parameter -Werror -I$INC"
# shellcheck disable=SC2086
"${X86_CROSS}gcc" $CFLAGS -c "$T/irtest.c" -o "$O/irtest.o"
"${X86_CROSS}gcc" -c "$ROOT/tests/svm/crt0.S" -o "$O/crt0.o"
"${X86_CROSS}ld" -nostdlib -static -T "$ROOT/tests/svm/link.ld" "$O/crt0.o" "$O/irtest.o" -o "$OUT"
rm -rf "$O"
ls -la "$OUT"
