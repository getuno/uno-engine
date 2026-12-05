#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# U1: libvmm + sDDF for the unified VMM, in build/u1/libvmm.
#   = the D1 tree (scripts/d1/prepare-libvmm.sh: V5a + s1 + s4 + s5 + d1 patches) + u1/patches/libvmm/*.patch.
# Usage: prepare-libvmm.sh [dest]
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DEST=${1:-$ROOT/build/u1/libvmm}
"$ROOT/scripts/d1/prepare-libvmm.sh" "$DEST"
n=0
for p in "$ROOT"/u1/patches/libvmm/*.patch; do
  git -C "$DEST" -c user.name=uno-vmm -c user.email=build@uno-vmm.invalid am -q --committer-date-is-author-date "$p"
  n=$((n + 1))
done
echo "[u1-libvmm] $DEST: + $n u1 patches -> $(git -C "$DEST" rev-parse --short HEAD)"
