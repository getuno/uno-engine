#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# S1: libvmm + sDDF for snapshots on x86, in build/s1/libvmm.
#   = the V5a tree (vendor/libvmm d2e3716 + v5/patches/libvmm, sDDF 1fb8889 + v5/patches/sddf;
#     scripts/v5/prepare-libvmm.sh) + s1/patches/libvmm/*.patch on top.
# Usage: prepare-libvmm.sh [dest]
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DEST=${1:-$ROOT/build/s1/libvmm}
"$ROOT/scripts/v5/prepare-libvmm.sh" "$DEST"
n=0
for p in "$ROOT"/s1/patches/libvmm/*.patch; do
  git -C "$DEST" -c user.name=uno-vmm -c user.email=build@uno-vmm.invalid am -q --committer-date-is-author-date "$p"
  n=$((n + 1))
done
# uno-vmm S4: CPU profile hooks (s4/patches/libvmm; used by the VMMs that link cpuprof/, weak otherwise)
for p in "$ROOT"/s4/patches/libvmm/*.patch; do
  git -C "$DEST" -c user.name=uno-vmm -c user.email=build@uno-vmm.invalid am -q --committer-date-is-author-date "$p"
  n=$((n + 1))
done
# uno-vmm S5: guest TSC scaling (s5/patches/libvmm/s1; scaled guest TSC, deadlines back in host ticks)
for p in "$ROOT"/s5/patches/libvmm/s1/*.patch; do
  [ -f "$p" ] || continue
  git -C "$DEST" -c user.name=uno-vmm -c user.email=build@uno-vmm.invalid am -q --committer-date-is-author-date "$p"
  n=$((n + 1))
done
echo "[s1-libvmm] $DEST: + $n s1/s4/s5 patches -> $(git -C "$DEST" rev-parse --short HEAD)"
