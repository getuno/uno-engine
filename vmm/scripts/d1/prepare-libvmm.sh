#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# D1: libvmm + sDDF for the D1 devices, in build/d1/libvmm.
#   = the S1 tree (V5a: vendor/libvmm d2e3716 + v5/patches/libvmm, sDDF + v5/patches/sddf; then
#     s1/patches/libvmm: device-model state save/restore, used here for the power-on state of a
#     machine reset) + d1/patches/libvmm/*.patch on top.
# Usage: prepare-libvmm.sh [dest]
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DEST=${1:-$ROOT/build/d1/libvmm}
"$ROOT/scripts/s1/prepare-libvmm.sh" "$DEST"
n=0
for p in "$ROOT"/d1/patches/libvmm/*.patch; do
  git -C "$DEST" -c user.name=uno-vmm -c user.email=build@uno-vmm.invalid am -q --committer-date-is-author-date "$p"
  n=$((n + 1))
done
echo "[d1-libvmm] $DEST: + $n d1 patches -> $(git -C "$DEST" rev-parse --short HEAD)"
