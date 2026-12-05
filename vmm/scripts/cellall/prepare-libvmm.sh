#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# CELLALL: libvmm + sDDF for the one cell VMM with everything a product VM needs (docs/CELL_VMM_ALL.md):
# virtio-blk + virtio-net on PCI, snapshots, vmgenid, several VCPUs, virtio-mem, the ACPI power
# button, the CMOS wall clock. In build/cellall/libvmm. Not run yet (written 11.11.2026 in light mode).
#   = the X2 AMD tree without its v13 tail (V5a + x2/patches/libvmm + x2/patches/libvmm-amd)
#   + the snapshot layer rebased onto it (cellall/patches/libvmm 0001, 0003, 0005 in place of
#     s1/0001, s3/0003, s5/s1/0001) interleaved with s1/0002 (set MAC) and s4/0001 (CPU profile):
#       cellall/0001  device and time snapshot state, several VCPUs   (= s3/0001 on the AMD tree)
#       s1/0002       virtio-net: set the MAC of a running device
#       cellall/0003  pause every VCPU, work on the parked ones, resume (= s3/0003 on the AMD tree)
#       s4/0001       the guest CPU from the VMM's CPU profile
#       cellall/0005  guest TSC scaling (= s5/s1/0001 with the SMP svm_arm_soonest hunk placed by hand)
#   + d1/patches/libvmm (S5/reset, vsock, virtio-mem, their snapshot state, rng, vsock kicks)
#   + v13/patches/libvmm (main's copies: s1/0002 is in this tree, so X2's own 0005 is NOT used)
#     0009 (TSC calibration bracket, eubk-tsc), 0010 (CMOS wall clock, rtc), 0011 (the TSC rate given by the VMM,
#     tsccfg): all in v13/patches/libvmm; cellall/patches/libvmm-time held copies
#     of 0009/0010 before the merge and is empty now (a copy there is used only if v13 has no patch of its number)
#   + b3/patches/libvmm (virtio-mem may have more blocks).
# The Makefile's build/cellall/libvmm/.patched depends on every patch file of these dirs (wildcard): a removed
# patch, or a checkout that leaves the files older than the stamp, needs the stamp deleted by hand.
# Usage: prepare-libvmm.sh [dest]
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DEST=${1:-$ROOT/build/cellall/libvmm}
"$ROOT/scripts/v5/prepare-libvmm.sh" "$DEST"
n=0
am() { # <patch>
  git -C "$DEST" -c user.name=uno-vmm -c user.email=build@uno-vmm.invalid am -q -3 --committer-date-is-author-date "$1"
  n=$((n + 1))
}
one() { # <dir> <number>: the one patch NNNN-* of a dir
  p=$(ls "$1"/"$2"-*.patch 2>/dev/null || true)
  [ -n "$p" ] && [ -f "$p" ] || { echo "[cellall-libvmm] no $1/$2-*.patch" >&2; exit 1; }
  echo "$p"
}
for p in "$ROOT"/x2/patches/libvmm/*.patch "$ROOT"/x2/patches/libvmm-amd/*.patch; do am "$p"; done
am "$(one "$ROOT/cellall/patches/libvmm" 0001)"
am "$(one "$ROOT/s1/patches/libvmm" 0002)"
am "$(one "$ROOT/cellall/patches/libvmm" 0003)"
for p in "$ROOT"/s4/patches/libvmm/*.patch; do am "$p"; done
am "$(one "$ROOT/cellall/patches/libvmm" 0005)"
for p in "$ROOT"/d1/patches/libvmm/*.patch; do am "$p"; done
for p in "$ROOT"/v13/patches/libvmm/*.patch; do am "$p"; done
for p in "$ROOT"/cellall/patches/libvmm-time/*.patch; do
  [ -f "$p" ] || continue # none (0009 and 0010 are in v13/patches/libvmm)
  num=$(basename "$p" | cut -c1-4)
  if ls "$ROOT"/v13/patches/libvmm/"$num"-*.patch >/dev/null 2>&1; then
    echo "[cellall-libvmm] $num: in v13/patches/libvmm (branch merged), the cellall copy is not used" >&2
    continue
  fi
  am "$p"
done
for p in "$ROOT"/b3/patches/libvmm/*.patch; do am "$p"; done
echo "[cellall-libvmm] $DEST: + $n patches -> $(git -C "$DEST" rev-parse --short HEAD)"
