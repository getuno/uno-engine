#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
#
# The aarch64 spikes (make v0, make v2-snap) build libvmm's virtio-MMIO example. This copies the pinned
# libvmm and applies the architecture-neutral virtio hardening of the x86-64 series (v13/patches/libvmm):
# 0002 guest RAM ranges, 0006 PCI queue bounds, 0007 unset/out-of-RAM queues, 0014 MMIO bounds and the
# indirect recheck, 0015 copy address wrap. The x86-only patches of the series are not applied.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DEST=${1:-$ROOT/build/v0/libvmm}
SRC=$ROOT/vendor/libvmm
P=$ROOT/v13/patches/libvmm
[ -d "$SRC/src/virtio" ] || { echo "no libvmm at $SRC: run 'make deps'" >&2; exit 2; }
rm -rf "$DEST"
mkdir -p "$(dirname "$DEST")"
cp -a "$SRC" "$DEST"
n=0
for p in "$P"/0002-*.patch "$P"/0006-*.patch "$P"/0007-*.patch "$P"/0014-*.patch "$P"/0015-*.patch; do
  (cd "$DEST" && patch -s -p1 < "$p") || { echo "patch failed: $p" >&2; exit 2; }
  n=$((n + 1))
done
touch "$DEST/.patched"
echo "[v0-libvmm] $DEST: + $n virtio patches"
