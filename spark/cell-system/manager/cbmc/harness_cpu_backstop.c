/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* CBMC proof harness: the CPU accounting and backstop of the cell manager (engine.c: eng_cell_begin,
 * eng_cell_run, cell_fault, collect, retarget, over_backstop, kill) against a hostile cell.
 *
 * The manager runs cell 0 (eng_cell_run) while cell 1, a neighbour, is also live. The kernel is a
 * script chosen by the model checker, event by event (up to N_EV): a budget expiry (timeout fault)
 * of either cell with any CPU consumed, a CPU mark asked by cell 0 of any kind at any moment (the
 * cell chooses when to say its guest code starts), a memory fault of cell 0 outside its windows,
 * and at the end cell 0's answer. The kernel's figure at a mark (seL4_SchedContext_Consumed) is any
 * value too. Every seL4 call is a stand-in here (the script); what is checked is the manager's
 * logic of accounting and stopping, not the kernel.
 *
 * Properties, after every event:
 *   1. The manager's CPU figure of each cell is exactly what the kernel reported for that cell
 *      since its invocation began; a cell's events never change the neighbour's figure.
 *   2. The guest-start mark is the figure at the first guest mark the cell asked for, and never
 *      above the running figure (the guest CPU, figure minus mark, never wraps).
 *   3. The backstop, as documented: after a budget expiry or a memory fault the cell is stopped
 *      for CPU (DEATH_CPU) exactly when its guest CPU is past the limit plus GRACE_US or its whole
 *      invocation is past the limit plus START_ALLOWANCE_US; otherwise a budget expiry lets it go on.
 *      A stopped running cell ends eng_cell_run (-1) at once.
 *   4. Every budget the manager configures is within [MIN_SLICE_US, TICK_US], period budget + 1 µs.
 * Two runs (run.sh): the base, from the invocation's begin (eng_cell_begin), and the step, built with
 * FROM_ANY_STATE: both cells in any state the accounting can reach (properties 1 and 2 holding,
 * any figure up to 2^44 µs, a mark or not, any budget, ticks, epoch). Each runs N_EV events (1 by
 * default: two events no longer fit in 4 GB) and then the answer. Base plus step: the properties
 * hold after every event of a run of any length.
 * Bounds: the limits up to 2^40 µs (the tariff's, chosen by the manager, not the cell), each
 * kernel figure up to 2^36 µs; the watchdog (wall limit) is off. */
#include <stdbool.h>
#include <stdint.h>
#include "engine_model.c"   /* engine.c with three array sizes shrunk, made by run.sh */
#include "kernel_any.h"

#ifndef N_EV
#define N_EV 1
#endif
#define FIG_MAX (1ull << 36)
#define ANY_FIG_MAX (1ull << 44) /* a figure in the step: far past any limit plus allowance */
#define LIMIT_MAX (1ull << 40)

const uint64_t spark_start_allowance_us = 4000000; /* spark_proto::START_ALLOWANCE_US */
static uint32_t tsc_info[8];
static struct cell_ctrl ctrl0, ctrl1;

uint64_t nondet_u64(void);
unsigned nondet_unsigned(void);
bool nondet_bool(void);

/* ---- the specification's own account of each cell (independent of struct cell) */
static uint64_t spec_t[2], spec_mark[2], spec_lim[2];
static bool spec_has_mark[2], mark_pending;

/* ---- the script */
enum { EV_NONE, EV_TICK, EV_MARK, EV_VMFAULT, EV_ANSWER };
static int n_ev, prev_kind, prev_cell = -1, label_now;
static seL4_Word mr_consumed;
static bool started;

static int cell_of_cap(seL4_CPtr cap)
{
    if (cap == CN(cs(&cells[0], SL_SC))) return 0;
    if (cap == CN(cs(&cells[1], SL_SC))) return 1;
    return -1;
}
static bool over(int k)
{
    uint64_t lim = spec_lim[k];
    return spec_t[k] > lim + 4000000 || (spec_has_mark[k] && spec_t[k] - spec_mark[k] > lim + GRACE_US);
}
static void check_accounts(void)
{
    for (int k = 0; k < 2; k++) {
        if (!cells[k].live) continue;
        __CPROVER_assert(cells[k].cpu_us == spec_t[k], "the CPU figure is what the kernel reported for this cell");
        __CPROVER_assert(cells[k].has_guest == spec_has_mark[k], "guest start marked iff the cell asked for it");
        if (cells[k].has_guest) {
            __CPROVER_assert(cells[k].mark_guest == spec_mark[k], "the mark is the figure at the first guest mark");
            __CPROVER_assert(cells[k].mark_guest <= cells[k].cpu_us, "guest CPU never wraps");
        }
    }
}
/* What the previous event must have led to. */
static void check_prev(void)
{
    if (prev_kind == EV_TICK) {
        int k = prev_cell;
        if (over(k)) {
            __CPROVER_assert(!cells[k].live && cells[k].death == DEATH_CPU, "past the backstop at a tick: stopped for CPU");
            __CPROVER_assert(k != 0, "a stopped running cell ends eng_cell_run at once");
        } else {
            __CPROVER_assert(cells[k].live, "within the backstop: a tick lets the cell go on");
        }
    }
    __CPROVER_assert(prev_kind != EV_VMFAULT, "a memory fault outside the windows ends eng_cell_run");
    check_accounts();
}

seL4_MessageInfo_t seL4_Recv(seL4_CPtr ep, seL4_Word *badge, seL4_CPtr reply)
{
    (void)ep; (void)reply;
    if (started) check_prev();
    started = true;
    unsigned kind = nondet_unsigned(), who = 0;
    if (nondet_bool()) who = 1; /* a branch, not a value: each path names its cell (see run.sh) */
    if (n_ev >= N_EV) kind = 3; /* the last event is the answer (the default case below) */
    n_ev++;
    /* only live cells take faults (a queued fault of a dead cell is ignored by the manager) */
    if (!cells[who].live) who = 0;
    label_now = 0;
    switch (kind % 4) {
    case 0: /* EV_TICK */
        prev_kind = EV_TICK; prev_cell = (int)who;
        mr_consumed = nondet_u64();
        __CPROVER_assume(mr_consumed <= FIG_MAX);
        spec_t[who] += mr_consumed;
        label_now = seL4_Fault_Timeout;
        *badge = FAULT_BIT | who;
        break;
    case 1: /* EV_MARK of cell 0 (marks of the neighbour while 0 runs are ignored) */
        prev_kind = EV_MARK; prev_cell = 0;
        ctrl0.status = CELL_MARK;
        ctrl0.len = nondet_u64();
        mark_pending = ctrl0.len == CELL_MARK_GUEST && !spec_has_mark[0];
        *badge = 0;
        break;
    case 2: /* EV_VMFAULT of cell 0 at an address outside all its windows */
        prev_kind = EV_VMFAULT; prev_cell = 0;
        mr_consumed = 0;
        label_now = seL4_Fault_VMFault;
        *badge = FAULT_BIT | 0;
        break;
    default: /* EV_ANSWER: cell 0's CellOut is ready (any status but a mark) */
        prev_kind = EV_ANSWER; prev_cell = 0;
        ctrl0.status = nondet_u64();
        __CPROVER_assume(ctrl0.status != CELL_MARK);
        *badge = 0;
        break;
    }
    return seL4_MessageInfo_new(label_now, 0, 0, 0);
}
seL4_Word seL4_GetMR(int i)
{
    if (label_now == seL4_Fault_Timeout && i == seL4_Timeout_Consumed) return mr_consumed;
    return 0; /* VMFault: address 0 (outside the windows), not an instruction fetch */
}
seL4_MessageInfo_t seL4_MessageInfo_new(seL4_Word label, seL4_Word a, seL4_Word b, seL4_Word c)
{
    (void)a; (void)b; (void)c;
    return (seL4_MessageInfo_t){ { label } };
}
seL4_Word seL4_MessageInfo_get_label(seL4_MessageInfo_t t) { return t.words[0]; }
seL4_Error seL4_SchedControl_ConfigureFlags(seL4_CPtr a, seL4_CPtr b, uint64_t budget, uint64_t period, seL4_Word e, seL4_Word f, seL4_Word g)
{
    (void)a; (void)b; (void)e; (void)f; (void)g;
    __CPROVER_assert(budget >= MIN_SLICE_US && budget <= TICK_US, "budget within [MIN_SLICE_US, TICK_US]");
    __CPROVER_assert(period == budget + PERIOD_SLACK_US, "period is budget + 1 us");
    return seL4_NoError;
}
/* The kernel's figure since the last read: any value, credited to the cell it is asked for. */
seL4_SchedContext_Consumed_t seL4_SchedContext_Consumed(seL4_CPtr cap)
{
    seL4_Word r = nondet_u64();
    __CPROVER_assume(r <= FIG_MAX);
    int k = cell_of_cap(cap);
    if (k >= 0) {
        spec_t[k] += r;
        if (k == 0 && mark_pending) { spec_has_mark[0] = true; spec_mark[0] = spec_t[0]; mark_pending = false; }
    }
    return (seL4_SchedContext_Consumed_t){ 0, r };
}

int main(void)
{
    tsc_info_base = (uintptr_t)tsc_info;
    tsc_info[4] = 3000;
    for (int k = 0; k < 2; k++) {
        cells[k].live = true;
        cells[k].blk_head = NONE;
        cells[k].budget_us = 0;
    }
    cells[0].ctrl = &ctrl0;
    cells[1].ctrl = &ctrl1;
    uint64_t lim0 = nondet_u64(), lim1 = nondet_u64();
    __CPROVER_assume(lim0 <= LIMIT_MAX && lim1 <= LIMIT_MAX);
    spec_lim[0] = lim0; spec_lim[1] = lim1;
    eng_cell_begin(0, lim0, 0); /* wall limit 0: the watchdog is not this harness's subject */
    eng_cell_begin(1, lim1, 0);
    spec_t[0] = spec_t[1] = 0; /* what the idle cells consumed before is dropped at the begin */
#ifdef FROM_ANY_STATE
    /* The step: both cells in any state the accounting can be in after any number of events
     * (properties 1 and 2 hold: the figure is the kernel's, the mark at most the figure), any
     * budget, ticks, epoch, first-overrun figure; one event from there. With the run from the
     * begin (the base) this covers runs of any length, not only N_EV events. */
    for (int k = 0; k < 2; k++) {
        uint64_t t = nondet_u64(), m = nondet_u64();
        bool has = nondet_bool();
        __CPROVER_assume(t <= ANY_FIG_MAX && m <= t);
        cells[k].cpu_us = spec_t[k] = t;
        cells[k].has_guest = spec_has_mark[k] = has;
        cells[k].mark_guest = spec_mark[k] = has ? m : 0;
        cells[k].has_begin = nondet_bool();
        cells[k].budget_us = nondet_unsigned();
        cells[k].ticks = nondet_u64();
        cells[k].over_at = nondet_u64();
    }
    ctrl0.epoch = nondet_u64(); ctrl1.epoch = nondet_u64();
#endif
    int r = eng_cell_run(0);
    if (r == 0) {
        __CPROVER_assert(prev_kind == EV_ANSWER && cells[0].live, "eng_cell_run returns 0 only on the cell's answer");
        check_accounts();
    } else {
        __CPROVER_assert(!cells[0].live, "eng_cell_run returns -1 only for a stopped cell");
        __CPROVER_assert(prev_cell == 0 && (prev_kind == EV_TICK || prev_kind == EV_VMFAULT), "stopped by its own fault");
        if (prev_kind == EV_TICK) __CPROVER_assert(over(0) && cells[0].death == DEATH_CPU, "stopped at a tick only past the backstop");
        if (prev_kind == EV_VMFAULT) __CPROVER_assert(cells[0].death == (over(0) ? DEATH_CPU : DEATH_VM_DATA), "a memory fault: CPU first, else the fault");
        int k = 1;
        if (cells[k].live) __CPROVER_assert(cells[k].cpu_us == spec_t[k], "the neighbour's figure untouched");
    }
    return 0;
}
