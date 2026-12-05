#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Does the G1 self-check of step K1 (g1/bench.c, selfcheck_k1) notice a kernel without one of the
# K1 fixes? For each of kernel-patches/vtx/0008-0012 and 0018: build the G1 kernel without that patch
# (G1_VTX_SKIP) and the benchmark with only its self-checks (G1_SELFCHECK_ONLY), run it under
# QEMU+KVM with nested VT-x and require that the field guarding against it says false.
# Nested KVM, NOT hardware. 0010 is left out together with 0011 (0011 is written on top of it; the
# CR2 check runs on one core, where 0011 changes nothing).
# Usage: mutants.sh [release|debug]      (one QEMU at a time; ONLY="0008 ..." runs just these;
#        0011-2vcpu: two VCPUs of one VM on cores 1 and 2)
set -u
CFG=${1:-release}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
rc=0
mutant() { # patch number, patches left out, nodes, JSON field that must be false, required (1) or report only (0)
  #          [, record (default selfcheck_k1) [, set: vtx (default) or svm]]
  n=$1; skip=$2; nodes=$3; field=$4; required=$5; record=${6:-selfcheck_k1}; set=${7:-vtx}
  case " ${ONLY:-$n} " in *" $n "*) ;; *) return ;; esac
  var=$CFG; [ "$nodes" = 1 ] || var=$var-smp$nodes
  if [ "$set" = svm ]; then var=$var-skipsvm$(echo "$skip" | tr , -); vskip=""; sskip=$skip
  else
    # vtx/0013 (VMEnter deadline, option off in these kernels: no change, make vtx-deadline-identical)
    # is written on top of 0011: left out with it
    case ",$skip," in *,0010,*|*,0011,*) skip=$skip,0013;; esac
    var=$var-skip$(echo "$skip" | tr , -); vskip=$skip; sskip=""
  fi
  make -C "$ROOT" -s JOBS="${JOBS:-4}" g1-bench G1_CONFIG="$CFG" G1_NODES="$nodes" G1_VTX_SKIP="$vskip" \
    G1_SVM_SKIP="$sskip" G1_CFLAGS=-DG1_SELFCHECK_ONLY >/dev/null 2>&1 || { echo "ERROR  $n: build"; rc=1; return; }
  make -C "$ROOT" -s g1-bench-run G1_CONFIG="$CFG" G1_NODES="$nodes" G1_VTX_SKIP="$vskip" G1_SVM_SKIP="$sskip" \
    >/dev/null 2>&1
  rec=$(grep -o "G1|{\"bench\":\"$record\".*" "$ROOT/out/g1/run-$var.log" | head -1)
  if [ -z "$rec" ]; then
    echo "MISSED $n: no $record record (log out/g1/run-$var.log)"; tail -3 "$ROOT/out/g1/run-$var.log"
    [ "$required" = 1 ] && rc=1; return
  fi
  if echo "$rec" | grep -q "\"$field\":false"; then
    echo "caught $n: $field false   $(echo "$rec" | cut -c1-400)"
  else
    echo "MISSED $n: $field not false   $(echo "$rec" | cut -c1-400)"
    [ "$required" = 1 ] && rc=1
  fi
}
mutant 0008 0008 1 wbinvd_exits 1
mutant 0009 0009 1 controls_within_list 1
mutant 0010 0010,0011 1 cr2_kept_after_host_fault 1
mutant 0011 0011 2 smp_unmap_ok 1
# uno-vmm X2 on VT-x: two VCPUs of one VM on cores 1 and 2 (3 cores)
mutant 0011-2vcpu 0011 3 smp_unmap_ok 1
# an event whose delivery a VM exit interrupted (docs/SMP_MULTICORE_REPORT.md; 0018 goes with it)
mutant 0012 0012 1 events_requeued 1
# vtx/0018: no stale re-injection after a failed VM entry (the NMI half of 0018 - blocking by NMI -
# only hardware shows: nested KVM clears the bit itself; docs/G1_HW_20261010.md)
mutant 0018 0018 1 failed_entry_keeps_event 1
# a passive server called from another core: without svm/0013 the server stalls (2 cores)
mutant svm0013 0013 2 ok 1 selfcheck_mc svm
exit $rc
