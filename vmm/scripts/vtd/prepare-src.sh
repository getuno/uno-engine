#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Prepare the seL4 source of the X1/G1 kernels: scripts/svm/prepare-src.sh (seL4 16.0.0 + Spark
# kernel patches + kernel-patches/svm) plus kernel-patches/vtx, which contain the VT-d interrupt
# remapping (0015, KernelVTDIntRemap). No fuzz (-F0).
# Usage: prepare-src.sh <dest dir> [last patch number]   (e.g. 0014: stop before 0015)
set -eu
DEST=$1
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
"$ROOT/scripts/svm/prepare-src.sh" "$DEST" >/dev/null
n=0
for p in "$ROOT"/kernel-patches/vtx/*.patch; do
  num=$(basename "$p" | cut -c1-4)
  [ -n "${2:-}" ] && [ "$num" \> "$2" ] && break
  (cd "$DEST" && patch -p1 -F0 -s < "$p"); n=$((n + 1))
done
echo "seL4 source ready: $DEST (+ $n vtx patches)"
