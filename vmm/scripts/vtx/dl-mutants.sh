#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Does the G1 self-check DL (g1/bench.c, selfcheck_dl) notice a kernel with one deliberate mistake in
# kernel-patches/vtx/0013 (VMEnter with a deadline)? For each mutant in tests/vtx/dl-mutants: build
# the G1 kernel with KernelX86VTXDeadline and that patch on top (G1_DEADLINE=1 G1_KPATCH_EXTRA) and
# the benchmark with only its self-checks (G1_SELFCHECK_ONLY), run it under QEMU+KVM with nested
# VT-x and require that the check guarding against it says false. Nested KVM, NOT hardware.
# Usage: dl-mutants.sh [release|debug] [nodes]  (one QEMU at a time; ONLY="dl-early ..." runs just these)
set -u
CFG=${1:-release}
NODES=${2:-1}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
rc=0
mutant() { # mutant name, selfcheck_dl field that must be false
  m=$1; field=$2
  case " ${ONLY:-$m} " in *" $m "*) ;; *) return ;; esac
  p=$ROOT/tests/vtx/dl-mutants/$m.patch
  var=$CFG; [ "$NODES" = 1 ] || var=$var-smp$NODES; var=$var-dl-x$m
  make -C "$ROOT" -s JOBS="${JOBS:-4}" g1-bench G1_CONFIG="$CFG" G1_NODES="$NODES" G1_DEADLINE=1 G1_KPATCH_EXTRA="$p" \
    G1_CFLAGS=-DG1_SELFCHECK_ONLY >/dev/null 2>&1 || { echo "ERROR  $m: build"; rc=1; return; }
  make -C "$ROOT" -s g1-bench-run G1_CONFIG="$CFG" G1_NODES="$NODES" G1_DEADLINE=1 G1_KPATCH_EXTRA="$p" >/dev/null 2>&1
  rec=$(grep -a -o "G1|{\"bench\":\"selfcheck_dl\".*" "$ROOT/out/g1/run-$var.log" | head -1)
  if [ -z "$rec" ]; then
    echo "MISSED $m: no selfcheck_dl record (log out/g1/run-$var.log)"; tail -3 "$ROOT/out/g1/run-$var.log"
    rc=1; return
  fi
  if echo "$rec" | grep -q "\"$field\":false"; then
    echo "caught $m: $field false   $(echo "$rec" | cut -c1-330)"
  else
    echo "MISSED $m: $field not false   $(echo "$rec" | cut -c1-330)"
    rc=1
  fi
}
mutant no-dl-arm budget_400ms         # the timer is never armed: only the scheduler's 400 ms budget ends the guest
mutant no-dl-at-vmenter passed_at_vmenter # VMEnter enters the guest with a deadline already passed
mutant no-dl-mr-clear message         # the deadline register is not zeroed: entering again exits at once
mutant dl-ignores-flag without_flag   # the deadline register is read without the flag (an old VMM's garbage)
mutant dl-sticky cancelled            # deadline 0 does not cancel the earlier one
mutant dl-early on_time               # the exit comes 2 ms early
mutant dl-no-disarm no_pin_left       # the timer stays on in the VMCS when the VMM stops asking for deadlines
mutant dl-no-echo message             # the flag is not echoed in the primary-controls register
exit $rc
