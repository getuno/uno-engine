#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# V13: libvmm + sDDF for the M1 stand's cell VMM (IMAGE_VMM), in build/v13/libvmm.
#   = the D1 tree (scripts/d1/prepare-libvmm.sh: V5a + s1 + d1 patches: \_S5 and the reset register,
#     virtio-vsock, virtio-mem, virtio-rng) + v13/patches/libvmm/*.patch (the virtio-net TX frame
#     filter hook of uno-ctl 1.3 SET_GUEST_ADDR).
# Usage: prepare-libvmm.sh [dest]
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DEST=${1:-$ROOT/build/v13/libvmm}
"$ROOT/scripts/d1/prepare-libvmm.sh" "$DEST"
n=0
for p in "$ROOT"/v13/patches/libvmm/*.patch; do
  git -C "$DEST" -c user.name=uno-vmm -c user.email=build@uno-vmm.invalid am -q --committer-date-is-author-date "$p"
  n=$((n + 1))
done
echo "[v13-libvmm] $DEST: + $n v13 patches -> $(git -C "$DEST" rev-parse --short HEAD)"
