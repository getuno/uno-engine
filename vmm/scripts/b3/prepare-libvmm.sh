#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# B3: libvmm + sDDF for the VMM cell whose guest's RAM is resized on the fly (manager/sys/cell_mem.mk),
# in build/b3/libvmm.
#   = the V13 tree (V5a + s1 + d1 + v13 patches: virtio-mem, and the fixes of R3/R4 and 8.1 fuzzing a guest
#     reaches; scripts/v13/prepare-libvmm.sh) + b3/patches/libvmm/*.patch on top (the build may let
#     virtio-mem have more blocks). Until 10.11.2026 it was the D1 tree, without the v13 fixes.
# Usage: prepare-libvmm.sh [dest]
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DEST=${1:-$ROOT/build/b3/libvmm}
"$ROOT/scripts/v13/prepare-libvmm.sh" "$DEST"
n=0
for p in "$ROOT"/b3/patches/libvmm/*.patch; do
  git -C "$DEST" -c user.name=uno-vmm -c user.email=build@uno-vmm.invalid am -q --committer-date-is-author-date "$p"
  n=$((n + 1))
done
echo "[b3-libvmm] $DEST: + $n b3 patches -> $(git -C "$DEST" rev-parse --short HEAD)"
