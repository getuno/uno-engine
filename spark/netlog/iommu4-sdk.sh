#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Uno Spark netlog, TEST ONLY: a copy of the patched SDK whose kernel prefers 4-level VT-d page tables.
#
# Some x86-64 IOMMUs support only 4-level tables (SAGAW = 4-level); QEMU's
# intel-iommu offers 3-level, or 3- and 4-level with aw-bits=48, and seL4 then picks 3. So in the
# emulator the 4-level path - the kernel's and the capDL initialiser's extra top level for an
# <io_address_space> - never runs with our kernel. This script builds a second SDK in
# build/iommu4/ whose kernel takes 4 levels when the IOMMU offers them (one-line change of the
# preference order in vtd_init_num_iopts, applied to a private copy of the kernel source), so that
#   make -C netlog check-iommu4
# can run the network console over 4-level tables under `-device intel-iommu,aw-bits=48`.
# Nothing built here goes to hardware: the real kernel is unchanged and needs no such patch there.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
. "$ROOT/scripts/host.sh"
SRC=$SPARK_CELLS_VENDOR
DST=$ROOT/build/iommu4/cells
[ -x "$SRC/sdk/microkit-sdk-2.3.1-cells/bin/microkit" ] || { echo "no patched SDK in $SRC: run cells/scripts/make-sdk.sh" >&2; exit 1; }
if [ ! -d "$DST" ]; then
  mkdir -p "$ROOT/build/iommu4"
  cp -R "$SRC" "$DST.tmp"
  rm -rf "$DST.tmp/sdk"
  mv "$DST.tmp" "$DST"
fi
F=$(echo "$DST"/sel4-src/seL4-*/src/plat/pc99/machine/intel-vtd.c)
if [ ! -f "$DST/.iommu4-patched" ]; then
  python3 -I - "$F" <<'EOF'
import sys
p = sys.argv[1]
s = open(p).read()
old = """    if (aw_bitmask & SAGAW_3_LEVEL) {
        x86KSnumIOPTLevels = 3;
    } else if (aw_bitmask & SAGAW_4_LEVEL) {
        x86KSnumIOPTLevels = 4;
"""
new = """    if (aw_bitmask & SAGAW_4_LEVEL) { /* TEST ONLY (netlog/iommu4-sdk.sh): prefer 4 levels */
        x86KSnumIOPTLevels = 4;
    } else if (aw_bitmask & SAGAW_3_LEVEL) {
        x86KSnumIOPTLevels = 3;
"""
assert s.count(old) == 1, "intel-vtd.c does not look as expected"
open(p, "w").write(s.replace(old, new))
EOF
  touch "$DST/.iommu4-patched"
fi
CELLS_VENDOR=$DST CARGO_TARGET_DIR=$ROOT/build/iommu4/target CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-6} "$ROOT/cells/scripts/make-sdk.sh"
echo "test SDK (4-level VT-d preferred): $DST/sdk/microkit-sdk-2.3.1-cells"
