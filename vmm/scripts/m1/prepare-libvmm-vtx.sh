#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Gap 1.1 (docs/M1_VTX.md): libvmm + sDDF for the M1 stand's cell VMM on Intel VT-x (make m1-sel4 M1S_VTX=1),
# in build/m1v/libvmm.
#   = the S2 tree (scripts/s2/prepare-libvmm.sh: the X1 tree, i.e. V5a + x1/patches/libvmm, the VMX backend; then
#     s1 + s2 + s4 + s5/s2 patches: device and VCPU state for snapshots, TSC offsetting, the EPT violation hook, guest
#     deadlines on VMEnter with a TSC offset, CPU profile hooks, TSC scaling)
#   + d1/patches/libvmm (\_S5 and the reset register, virtio-vsock/-mem/-rng; as scripts/d1/prepare-libvmm.sh on S1's
#     SVM tree)
#   + v13/patches/libvmm (the virtio-net TX filter hook and the rest of the V13 tree: scripts/v13/prepare-libvmm.sh)
#   + m1v/patches/libvmm (HLT exits on VT-x: an idle guest's VMM thread sleeps, as on SVM; docs/M1_VTX.md)
# That is the SVM stand's V13 tree (V5a + s1 + s4 + s5/s1 + d1 + v13) with S2's VMX half in place of S1's SVM one.
# Every patch applies as it is (checked 12.11.2026 on the Intel reference machine).
# Usage: prepare-libvmm-vtx.sh [dest]
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DEST=${1:-$ROOT/build/m1v/libvmm}
"$ROOT/scripts/s2/prepare-libvmm.sh" "$DEST"
n=0
for p in "$ROOT"/d1/patches/libvmm/*.patch "$ROOT"/v13/patches/libvmm/*.patch "$ROOT"/m1v/patches/libvmm/*.patch; do
  git -C "$DEST" -c user.name=uno-vmm -c user.email=build@uno-vmm.invalid am -q --committer-date-is-author-date "$p"
  n=$((n + 1))
done
echo "[m1v-libvmm] $DEST: + $n d1/v13/m1v patches -> $(git -C "$DEST" rev-parse --short HEAD)"
# NVMe (docs/NVME_STAND.md): sDDF's NVMe driver takes the device's memory and IRQ from .device_resources
s=0
for p in "$ROOT"/m1v/patches/sddf/*.patch; do
  git -C "$DEST/dep/sddf" -c user.name=uno-vmm -c user.email=build@uno-vmm.invalid am -q --committer-date-is-author-date "$p"
  s=$((s + 1))
done
echo "[m1v-libvmm] $DEST/dep/sddf: + $s m1v/sddf patches -> $(git -C "$DEST/dep/sddf" rev-parse --short HEAD)"
