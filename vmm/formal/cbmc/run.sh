#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Bounded model checking of uno-vmm's small pure-C components with CBMC (docs/VERIFICATION_MAP.md §4 (b)3).
# Only single C files are compiled — no make, no cargo, no project build. Outputs: <harness>.log and
# <harness>_expect_fail.log beside this script. Exit status 0 when every main run is VERIFICATION SUCCESSFUL
# and every expected-fail run fails exactly on its intended assertions (and nothing else).
#
#   PATH=~/opt/cbmc/usr/bin:$PATH ./run.sh            all harnesses
#   ./run.sh frame_filter | i8042 | uxr1 | identity_args | guest_ram | svm_event | dirty_log | vtx_controls | vtx_event | uno_ctl_drv | tsc_plan | guest_ram_cell   one of them
#   ./run.sh guest_ram_cell_c3   gap 5.1 step 5 (b): guest_ram_cell at 3 chunks of 2 pages, 2 steps, with its mutants (not in all)
#   (svm_event, dirty_log, vtx_controls and vtx_event need the seL4 source: extract_kernel.sh runs prepare-src, ~1 min the first time)
set -u
cd "$(dirname "$0")" || exit 2
command -v cbmc >/dev/null || { echo "cbmc not in PATH (expected ~/opt/cbmc/usr/bin)"; exit 2; }
CHECKS="--unwinding-assertions --bounds-check --pointer-check --signed-overflow-check --unsigned-overflow-check --conversion-check --div-by-zero-check"
V13=../../v13
rc=0

# run <name> <log> <expected-fail-count> <cbmc args...>
run() {
    name=$1; log=$2; want_fail=$3; shift 3
    start=$(date +%s)
    cbmc "$@" $CHECKS > "$log" 2>&1
    end=$(date +%s)
    verdict=$(grep -E '^VERIFICATION (SUCCESSFUL|FAILED)$' "$log" | tail -1)
    summary=$(grep -E '^\*\* [0-9]+ of [0-9]+ failed|^\*\* 0 of' "$log" | tail -1)
    failures=$(grep -c ': FAILURE$' "$log")
    printf '%s\t%s\t%s\t%ss\n' "$name" "${verdict:-NO VERDICT}" "${summary:-$(tail -1 "$log")}" "$((end - start))" | tee -a summary.tsv
    if [ "$want_fail" = 0 ]; then
        [ "$verdict" = "VERIFICATION SUCCESSFUL" ] || rc=1
    elif [ "$want_fail" = + ]; then
        # a mutant whose failure count is not pinned yet: at least one, every one of them its own (MUTANT_TAG)
        [ "$failures" -ge 1 ] || rc=1
        grep ': FAILURE$' "$log" | grep -vE "${MUTANT_TAG:-^$}" && rc=1
        # MUTANT_MUST: the failure the mutant is for has to be among them (MUTANT_TAG may also allow its consequences)
        [ -z "$MUTANT_MUST" ] || grep ': FAILURE$' "$log" | grep -qE "$MUTANT_MUST" || rc=1
    else
        # every failure must be one of the intended ones (tagged DOC / TASK / REACH / CAD-FULL / LATCH;
        # a mutant run names its own tag in MUTANT_TAG)
        [ "$failures" = "$want_fail" ] || rc=1
        grep ': FAILURE$' "$log" | grep -vE "DOC |TASK |REACH:|WRAP:|CAD-FULL:|LATCH:${MUTANT_TAG:+|$MUTANT_TAG}" && rc=1
    fi
}

: > summary.tsv
sel=${1:-all}

if [ "$sel" = all ] || [ "$sel" = frame_filter ]; then
    # frame of 0..1600 bytes, nondet addresses; loops: memcmp of 6 bytes (unwind 8 covers 6+1)
    run frame_filter harness_frame_filter.log 0 harness_frame_filter.c $V13/frame_filter.c --unwind 8
    run frame_filter_expect_fail harness_frame_filter_expect_fail.log 7 harness_frame_filter.c $V13/frame_filter.c -DFF_EXPECT_FAIL --unwind 8
fi
if [ "$sel" = all ] || [ "$sel" = i8042 ]; then
    # 8 nondet port operations; loops: the 8 steps, 6 scancodes, memcmp of the 16-byte FIFO (unwind 17 covers 16+1)
    run i8042 harness_i8042.log 0 harness_i8042.c $V13/i8042.c --unwind 17
    run i8042_expect_fail harness_i8042_expect_fail.log 3 harness_i8042.c $V13/i8042.c -DKB_EXPECT_FAIL --unwind 17
fi
if [ "$sel" = all ] || [ "$sel" = uxr1 ]; then
    # exec_data() of d1/devices.c extracted verbatim. Part 3 only (frames of concrete length, nondet bodies):
    # parts 1-2 (chunks of nondet length) did not finish in 5+ minutes at --unwind 34 / 18 / 6, see README.
    # The hex loop of sess_finish and the memcmp of the 48-byte head need 49.
    ./extract_uxr1.sh >/dev/null || exit 2
    run uxr1 harness_uxr1.log 0 harness_uxr1.c -DUX_PART=3 --unwind 34 --unwindset sess_finish.0:49,memcmp.0:49
fi
if [ "$sel" = all ] || [ "$sel" = identity_args ]; then
    # d1/identity_args.h included directly (pure); loops: 6 MAC bytes, 17 characters, 9 hex digits (unwind 20)
    run identity_args harness_identity_args.log 0 harness_identity_args.c --unwind 20
    run identity_args_expect_fail harness_identity_args_expect_fail.log 3 harness_identity_args.c -DID_EXPECT_FAIL --unwind 20
fi
if [ "$sel" = all ] || [ "$sel" = guest_ram ]; then
    # vendor libvmm src/guest_ram.c included as is (stubs_guest_ram/ for Microkit, guest_t, logging) + ranges_overlap
    # extracted from vendor util.c; 4 add_region calls and one gpa_to_hva, all arguments nondet (unwind 5 covers 3+1).
    # Without --unsigned-overflow-check: unsigned wrap is defined C, and the three wraps (gpa_start + size) are the
    # finding itself, checked by WRAP in the expect-fail run (docs/FORMAL_SCOUT_1109.md).
    mkdir -p build && sed -n '/^bool ranges_overlap/,/^}/p' ../../vendor/libvmm/src/util/util.c > build/ranges_overlap.c
    SAVED=$CHECKS; CHECKS=$(echo "$CHECKS" | sed 's/ --unsigned-overflow-check//')
    run guest_ram harness_guest_ram.log 0 harness_guest_ram.c -I stubs_guest_ram -I ../../vendor/libvmm/include --unwind 5
    run guest_ram_expect_fail harness_guest_ram_expect_fail.log 3 harness_guest_ram.c -I stubs_guest_ram -I ../../vendor/libvmm/include -DGR_EXPECT_FAIL --unwind 5
    # with v13/patches/libvmm/0002 the full T2 holds, and the unsigned-overflow check is back on (no wrap left)
    T=$(mktemp -d); cp -r ../../vendor/libvmm/src "$T/" && (cd "$T" && patch -s -p1 < "$OLDPWD/../../v13/patches/libvmm/0002-guest_ram-refuse-a-region-whose-end-wraps-past-2-64-.patch") \
        && cp "$T/src/guest_ram.c" build/guest_ram_patched.c; rm -rf "$T"
    CHECKS=$SAVED
    run guest_ram_patched harness_guest_ram_patched.log 0 harness_guest_ram.c -I stubs_guest_ram -I ../../vendor/libvmm/include -DGR_PATCHED --unwind 5
    # S1/U1's copy with the lazy-restore hooks (s1/guest_ram_lazy.c): T1, full T2, T3 (the hook stays inside guest RAM)
    run guest_ram_lazy harness_guest_ram_lazy.log 0 harness_guest_ram.c -I stubs_guest_ram -I ../../vendor/libvmm/include -I ../../s1 -DGR_LAZY --unwind 5
    run guest_ram_lazy_expect_fail harness_guest_ram_lazy_expect_fail.log 3 harness_guest_ram.c -I stubs_guest_ram -I ../../vendor/libvmm/include -I ../../s1 -DGR_LAZY -DGR_EXPECT_FAIL --unwind 5
fi
if [ "$sel" = all ] || [ "$sel" = guest_ram_cell ] || [ "$sel" = guest_ram_cell_c3 ]; then
    # gap 5.1 step 4: the lazy RESTORE of the M1 cell VMM end to end — s1/guest_ram_lazy.c, the real hook of
    # s1/snapshot.c, manager/sys/cell_npt.c, the gap 5.1 block of manager/sys/cell_vmm.c (extract_cell_lazy.sh, verbatim),
    # against the shadow state of harness_guest_ram_cell.c. Headers: the V13 libvmm tree the cell is built against
    # (V13_LIBVMM, default ../../build/v13/libvmm). Memory: ulimit -v outside (the server's rule: at most 9.5 GB).
    # The touch loop of s1_lazy_touch() runs over every page of RAM at every call site, and a background turn of a
    # halted guest (lazy_poll) is 8 of them: what fits in 9.5 GB (docs/SNAP_CELL_51.md, step 4) is GEOM=small
    # (extract_cell_lazy.sh) and
    #   guest_ram_cell       4 pages per chunk, 1 chunk, 2 steps of any kind
    #   guest_ram_cell_c2    2 pages per chunk, 2 chunks, 2 steps of any kind
    #   guest_ram_cell_s3    2 pages per chunk, 1 chunk, 3 steps of any kind
    # Out of memory (more than 9.5 GB): 4 pages 1 chunk 3 steps, 4 pages 2 chunks 2 steps (60-65 M clauses), and the
    # cell's own geometry (512 pages per chunk) even for one access of the VMM. The expect-fail run and the mutants
    # run at the first configuration.
    # Loop bounds (CBMC: a loop of n turns needs n + 1): the touch loop every page; the background turn
    # (lazy_poll) LAZY_BG_IDLE_CHUNKS = 8 (after a refused chunk it turns on that chunk till n runs out); PAUSE
    # (lazy_finish) and cell_npt_next_unmapped a distinct chunk per turn; the rest --unwind 12.
    # --unwinding-assertions (CHECKS) proves each bound is enough.
    V13L=${V13_LIBVMM:-../../build/v13/libvmm}
    mkdir -p build && { printf '#include <stdbool.h>\n#include <stdint.h>\n'; sed -n '/^bool ranges_overlap/,/^}/p' $V13L/src/util/util.c; } > build/ranges_overlap_cell.c
    # gc <dir> <chunks> <steps> <pages per chunk>: files, include path, sizes and loop bounds of one configuration
    gc() { echo "harness_guest_ram_cell.c build/$1/guest_ram_lazy_cell.c build/ranges_overlap_cell.c build/$1/s1_lazy.c build/$1/cell_npt_cell.c build/$1/cell_lazy.c -I build/$1/inc -I stubs_guest_ram -I $V13L/include -I ../../s1 -I ../../manager/sys -DGC_CHUNKS=$2 -DGC_STEPS=$3 --unwind ${GC_UNWIND:-12} --unwindset s1_lazy_touch.0:$(( $2 * $4 + 1 )),lazy_poll.0:9,lazy_finish.0:$(( $2 + 1 )),cell_npt_next_unmapped.0:$(( $2 + 1 ))"; }
    GEOM=small OUT=build/small ./extract_cell_lazy.sh >/dev/null || exit 2
    GEOM=small SMALL_PAGES=2 OUT=build/small2 ./extract_cell_lazy.sh >/dev/null || exit 2
fi
if [ "$sel" = guest_ram_cell_c3 ]; then
    # gap 5.1 step 5 (b), 12.11: the largest geometry that fits in 9.5 GB of the ones tried — 3 chunks of 2 pages, 2
    # steps (411 s); 2 chunks of 2 pages with 3 steps, and 4 chunks of 2
    # pages with 2 steps, run out of memory. The expect-fail run and every mutant here too
    # (each 7-9 min; a mutant at 1 chunk is not one at 3: the touch loop and the chunk choice span all three).
    # complete: 2 failures here (L6 twice), 4 at the small configuration (L6 three times and L7)
    run guest_ram_cell_c3 harness_guest_ram_cell_c3.log 0 $(gc small2 3 2 2)
    run guest_ram_cell_c3_expect_fail harness_guest_ram_cell_c3_expect_fail.log 6 $(gc small2 3 2 2) -DGC_EXPECT_FAIL
    MUTANT_TAG="L3:" run guest_ram_cell_c3_mut_map_before_copy harness_guest_ram_cell_c3_mut_map_before_copy.log 1 \
        $(gc small2 3 2 2) -DCELL_LAZY_MUTANT_MAP_BEFORE_COPY
    for mut in touch1 nodead early complete; do
        GEOM=small SMALL_PAGES=2 MUT=$mut OUT=build/mut2-$mut ./extract_cell_lazy.sh >/dev/null || exit 2
    done
    MUTANT_TAG=L1: run guest_ram_cell_c3_mut_touch1 harness_guest_ram_cell_c3_mut_touch1.log 1 $(gc mut2-touch1 3 2 2)
    MUTANT_TAG=L[15]: run guest_ram_cell_c3_mut_nodead harness_guest_ram_cell_c3_mut_nodead.log 3 $(gc mut2-nodead 3 2 2)
    MUTANT_TAG=L3: run guest_ram_cell_c3_mut_early harness_guest_ram_cell_c3_mut_early.log 1 $(gc mut2-early 3 2 2)
    MUTANT_TAG=L[67]: run guest_ram_cell_c3_mut_complete harness_guest_ram_cell_c3_mut_complete.log 2 $(gc mut2-complete 3 2 2)
fi
if [ "$sel" = all ] || [ "$sel" = guest_ram_cell ]; then
    run guest_ram_cell harness_guest_ram_cell.log 0 $(gc small 1 2 4)
    run guest_ram_cell_c2 harness_guest_ram_cell_c2.log 0 $(gc small2 2 2 2)
    run guest_ram_cell_s3 harness_guest_ram_cell_s3.log 0 $(gc small2 1 3 2)
    run guest_ram_cell_expect_fail harness_guest_ram_cell_expect_fail.log 6 $(gc small 1 2 4) -DGC_EXPECT_FAIL
    # the stand's mutant: the chunk the guest touched goes to it before its pages are copied
    MUTANT_TAG="L3:" run guest_ram_cell_mut_map_before_copy harness_guest_ram_cell_mut_map_before_copy.log ${GC_MUT_MAP:-1} \
        $(gc small 1 2 4) -DCELL_LAZY_MUTANT_MAP_BEFORE_COPY
    # <mutant>:<failures expected>:<the properties that catch it> (nodead: L5 twice and L1, the bytes of a
    # damaged chunk are never loaded; complete: L6 three times and L7, a refusal after the early COMPLETE is not reported)
    for m in touch1:1:L1: nodead:3:L[15]: early:1:L3: complete:4:L[67]:; do
        mut=${m%%:*}; rest=${m#*:}; want=${rest%%:*}; tag=${rest#*:}
        GEOM=small MUT=$mut OUT=build/mut-$mut ./extract_cell_lazy.sh >/dev/null || exit 2
        MUTANT_TAG=$tag run guest_ram_cell_mut_$mut harness_guest_ram_cell_mut_$mut.log "$want" $(gc mut-$mut 1 2 4)
    done
fi
if [ "$sel" = all ] || [ "$sel" = svm_event ] || [ "$sel" = dirty_log ] || [ "$sel" = vtx_controls ] || [ "$sel" = vtx_event ]; then
    ./extract_kernel.sh >/dev/null || exit 2
fi
if [ "$sel" = all ] || [ "$sel" = svm_event ]; then
    # svm_requeue_event() of kernel-patches/svm/0005 extracted verbatim; a 4096-byte VMCB of any content;
    # loops: the field-by-field comparison of the VMCB (512 words + 1)
    run svm_event harness_svm_event.log 0 harness_svm_event.c --unwind 514
    run svm_event_expect_fail harness_svm_event_expect_fail.log 5 harness_svm_event.c -DSE_EXPECT_FAIL --unwind 514
    # mutant (formal/REGISTRY.toml): without the SOFT test a software interrupt is re-injected
    MUTANT_TAG='never injected|nothing is re-injected' run svm_event_mutant harness_svm_event_mutant.log + harness_svm_event.c -DSE_MUTANT --unwind 514
fi
if [ "$sel" = all ] || [ "$sel" = dirty_log ]; then
    # eptDirtyLookupPDE/eptDirtyTest/decodeX86EPTPML4DirtyLog of svm/0007 (+vtx/0006) extracted verbatim over a
    # four-level table model (index bits 1/1/2/3, four large-page regions, see the harness header); requests of
    # up to DL_MAX_PAGES=8 pages; the properties in four groups (-DDL_PROP: 1 errors, 2 reply, 3 bitmap, 4 table
    # changes) because one SAT instance for all of them does not finish; loop bounds per loop in unwindset_dirty_log.txt.
    # Memory: one cbmc at a time, a few GB each (a 512-word model needed > 20 GB and took the machine down).
    US=$(cat unwindset_dirty_log.txt)
    for grp in 1 2 3 4; do
        run dirty_log_svm_p$grp harness_dirty_log_svm_p$grp.log 0 harness_dirty_log.c -DCONFIG_X86_SVM -DDL_PROP=$grp -DseL4_MsgMaxLength=8 --unwind 12 --unwindset "$US" --slice-formula
        run dirty_log_vtx_p$grp harness_dirty_log_vtx_p$grp.log 0 harness_dirty_log.c -DDL_PROP=$grp -DseL4_MsgMaxLength=8 --unwind 12 --unwindset "$US" --slice-formula
    done
    # reachability witnesses (group 4 holds the clear/invept view they need)
    run dirty_log_svm_expect_fail harness_dirty_log_svm_expect_fail.log 9 harness_dirty_log.c -DCONFIG_X86_SVM -DDL_PROP=4 -DseL4_MsgMaxLength=8 -DDL_EXPECT_FAIL --unwind 12 --unwindset "$US" --slice-formula
    # mutants (formal/REGISTRY.toml): CLEAR takes a large page's flag although the window ends inside it;
    # group 4 (table changes) must fail, on both lines; the flush check fails with it (a flag taken where none
    # should be is also a flush that should not be) — allowed, but the large-page property has to be the one hit
    MUTANT_MUST='a large-page entry' MUTANT_TAG='a large-page entry|translations are flushed exactly|a flush for a cleared flag' run dirty_log_svm_mutant harness_dirty_log_svm_mutant.log + harness_dirty_log.c -DCONFIG_X86_SVM -DDL_PROP=4 -DseL4_MsgMaxLength=8 -DDL_MUTANT --unwind 12 --unwindset "$US" --slice-formula
    MUTANT_MUST='a large-page entry' MUTANT_TAG='a large-page entry|translations are flushed exactly|a flush for a cleared flag' run dirty_log_vtx_mutant harness_dirty_log_vtx_mutant.log + harness_dirty_log.c -DDL_PROP=4 -DseL4_MsgMaxLength=8 -DDL_MUTANT --unwind 12 --unwindset "$US" --slice-formula
fi
if [ "$sel" = all ] || [ "$sel" = vtx_controls ]; then
    # init_vtx_fixed_values/check_vtx_fixed_values/applyFixedBits of vtx/0009 extracted verbatim; all capability
    # MSRs of two cores and the owner's value nondet; no loops beyond the harness's own (5 fields, 13 MSRs).
    # Both kernel configurations; the mutant is the same kernel without the five allow-list lines (P1 must fail).
    run vtx_controls harness_vtx_controls.log 0 harness_vtx_controls.c --unwind 14
    run vtx_controls_dl64 harness_vtx_controls_dl64.log 0 harness_vtx_controls.c -DCONFIG_X86_VTX_DEADLINE -DCONFIG_X86_64_VTX_64BIT_GUESTS --unwind 14
    run vtx_controls_expect_fail harness_vtx_controls_expect_fail.log 5 harness_vtx_controls.c -DVC_EXPECT_FAIL -DCONFIG_X86_VTX_DEADLINE -DCONFIG_X86_64_VTX_64BIT_GUESTS --unwind 14
    MUTANT_TAG='P1 ' run vtx_controls_mutant harness_vtx_controls_mutant.log 2 harness_vtx_controls.c -DVC_MUTANT --unwind 14
fi
if [ "$sel" = all ] || [ "$sel" = vtx_event ]; then
    # vmx_requeue_event() of vtx/0012 (+0016, 0018) extracted verbatim, the VMX counterpart of svm_event; every field
    # it touches, the exit reason and the IDT-vectoring information nondet. Mutants: without vtx/0018's NMI-blocking
    # clear (M1), without vtx/0016's VM-entry-failure return (M2) - each must fail exactly its own property.
    run vtx_event harness_vtx_event.log 0 harness_vtx_event.c --unwind 6
    run vtx_event_expect_fail harness_vtx_event_expect_fail.log 5 harness_vtx_event.c -DVE_EXPECT_FAIL --unwind 6
    MUTANT_TAG='\(M1\)' run vtx_event_mut1 harness_vtx_event_mut1.log 1 harness_vtx_event.c -DVE_MUT=1 --unwind 6
    MUTANT_TAG='\(M2\)' run vtx_event_mut2 harness_vtx_event_mut2.log 1 harness_vtx_event.c -DVE_MUT=2 --unwind 6
fi
if [ "$sel" = all ] || [ "$sel" = uno_ctl_drv ]; then
    # the Linux driver svm/guest/uno_ctl.c as is (gap 8.1), stubs_uno_ctl/ for the kernel API; two nondet operations
    # (an open, then any) plus the releases; loops: the 32-word slot copies (unwind 34), the harness's 256-byte compare.
    # Without --unsigned-overflow-check and --conversion-check: the driver's u32 seq wraps past 0 to 1 and is split
    # into bytes on purpose (defined C); everything else (bounds, pointers, signed overflow, leaks) is on.
    SAVED=$CHECKS; CHECKS=$(echo "$CHECKS" | sed 's/ --unsigned-overflow-check//; s/ --conversion-check//')
    DRV="harness_uno_ctl_drv.c -I stubs_uno_ctl -I ../../svm -I ../../svm/guest --memory-leak-check --unwind 34 --unwindset op_ctl_ioctl.0:257 --slice-formula"
    run uno_ctl_drv harness_uno_ctl_drv.log 0 $DRV
    run uno_ctl_drv_expect_fail harness_uno_ctl_drv_expect_fail.log 5 $DRV -DUC_EXPECT_FAIL
    CHECKS=$SAVED
fi
if [ "$sel" = all ] || [ "$sel" = tsc_plan ]; then
    # s1/tsc_plan.h included directly (pure): the TSC decision of a restore (docs/TSC_TOLERANCE.md), any host and
    # snapshot rate, any tolerance the VMM can be given, either answer of the kernel; VT-x 16.48 and SVM 8.32.
    # No loops. The floor division is the DIVQ's definition (S1_TSC_PLAN_CBMC), 64x64 -> 128-bit products.
    run tsc_plan_vtx harness_tsc_plan_vtx.log 0 harness_tsc_plan.c --unwind 2
    run tsc_plan_svm harness_tsc_plan_svm.log 0 harness_tsc_plan.c -DTP_SVM --unwind 2
    run tsc_plan_expect_fail harness_tsc_plan_expect_fail.log 5 harness_tsc_plan.c -DTP_EXPECT_FAIL --unwind 2
fi
echo "---"; cat summary.tsv; echo "rc=$rc"
exit $rc
