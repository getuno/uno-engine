#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# S2: libvmm + sDDF for snapshots on Intel VT-x, in build/s2/libvmm.
#   = the X1 tree (scripts/x1/prepare-libvmm.sh: V5a tree + x1/patches/libvmm, the VMX backend)
#     with x1/0009 (guest deadlines on VMEnter) taken out first: it changes the same lines as the
#     S1 and S2 patches (guest_time.c after guest_time_tsc_now(), VMCS_PPVC_DEFAULT)
#   + s1/patches/libvmm (device state and guest time for snapshots; backend independent)
#   + s2/patches/libvmm: 0001 VMX VCPU state, TSC offsetting, EPT violation hook; 0002 = x1/0009 again
#     on this tree, with the deadline translated to host TSC (guest expiry - TSC offset: after a
#     restore the offset is not 0; S3, docs/S3_REPORT.md). Deadlines on VMEnter are compiled in with
#     -DLIBVMM_VMX_DEADLINE and a kernel with KernelX86VTXDeadline (make s2, S2_DEADLINE=1, default).
#   + s4/patches/libvmm CPU profile hooks (docs/SNAPSHOT_CPU_PROFILE.md)
# The S1 patch also moves the dep/sddf submodule pointer to the commit x1/0008 already moved it
# to: that hunk is left out (--exclude=dep/sddf), the tree is the same.
# Usage: prepare-libvmm.sh [dest]
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DEST=${1:-$ROOT/build/s2/libvmm}
"$ROOT/scripts/x1/prepare-libvmm.sh" "$DEST"
git_() { git -C "$DEST" -c user.name=uno-vmm -c user.email=build@uno-vmm.invalid "$@"; }
am() { git_ am -q --committer-date-is-author-date "$@"; }
for p in "$ROOT"/x1/patches/libvmm/0009-*.patch; do
  [ -f "$p" ] || continue
  git_ apply -R "$p"
  git_ commit -q -a -m "S2: without x1/$(basename "$p") (s2/0002 brings it back on the S2 tree)"
done
n=0
for p in "$ROOT"/s1/patches/libvmm/*.patch; do
  am --exclude=dep/sddf "$p"
  n=$((n + 1))
done
for p in "$ROOT"/s2/patches/libvmm/*.patch; do
  am "$p"
  n=$((n + 1))
done
# uno-vmm S4: CPU profile hooks (s4/patches/libvmm; used by the VMMs that link cpuprof/, weak otherwise)
for p in "$ROOT"/s4/patches/libvmm/*.patch; do
  am "$p"
  n=$((n + 1))
done
# uno-vmm S5: guest TSC scaling (s5/patches/libvmm/s2; scaled guest TSC, deadlines back in host ticks)
for p in "$ROOT"/s5/patches/libvmm/s2/*.patch; do
  [ -f "$p" ] || continue
  am "$p"
  n=$((n + 1))
done
echo "[s2-libvmm] $DEST: - x1/0009 + $n s1/s2/s4/s5 patches -> $(git -C "$DEST" rev-parse --short HEAD)"
