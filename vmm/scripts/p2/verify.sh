#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# uno-vmm P2: everything P2 checks, one after the other, on the test server (emulator, not hardware).
# Usage (from the repository root): scripts/p2/verify.sh [log dir]       (about 60 minutes from a clean tree)
#   1. make m1-test                          uno-ctl 1.1 + the model on the host (74 tests)
#   2. make p2-msix-check                    MSI-X of the passed-through device on the static stand, then the P1
#                                            runs on the same image (INTx with vectors=0, no IOMMU domain)
#   3. make p2-mgr p2-mgr-run                the VM manager gives the device to VMs over uno-ctl and takes it back
#   4. make m1-sel4 m1-sel4-run              regression: the M1 manager stand (no device) as before
# Each step's output goes to <log dir>/<n>.log; the summary to <log dir>/summary.
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
LOG=${1:-$HOME/log/p2/verify}
JOBS=${JOBS:-4}
mkdir -p "$LOG"
: > "$LOG/summary"
cd "$ROOT" || exit 1
fails=0
step() {
    n=$1; shift
    t0=$(date +%s)
    if "$@" > "$LOG/$n.log" 2>&1; then r=PASS; else r=FAIL; fails=$((fails + 1)); fi
    echo "$n $r $(( $(date +%s) - t0 )) s: $*" | tee -a "$LOG/summary"
}
export CARGO_BUILD_JOBS=$JOBS
step 1-m1-test nice -n 10 make m1-test
step 2-p2-msix-check nice -n 10 make JOBS="$JOBS" p2-msix-check
step 3-p2-mgr nice -n 10 make JOBS="$JOBS" p2-mgr p2-mgr-run
step 4-m1-sel4 nice -n 10 make JOBS="$JOBS" m1-sel4 m1-sel4-run
echo "P2 VERIFY: $fails failed" | tee -a "$LOG/summary"
[ "$fails" = 0 ]
