/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Host check of the manager's two waits (engine.c) with a scripted kernel: `make -C cell-system
 * wait-test`. A cell is below the manager, so after its message to us it runs on to its wait only
 * when the manager blocks — in eng_broker_wait_until as well as in eng_cell_run. A fault it takes on
 * that way (its 1 ms budget running out, a page not yet mapped) must be answered wherever it comes:
 * dropped, the cell stayed stopped for good, and its next request hung to the plan's wall limit with
 * the whole manager inside eng_cell_run (servecheck 31 and 33 under host load, 11.11: ~300 s, Plus). */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include "../engine.c"

/* ---- the scripted kernel: what seL4_Recv returns, what was answered */
struct ev { seL4_Word badge, label, mr[3]; };
static struct ev script[16];
static int n_script, at;
static const struct ev *cur;
static int replies, signals;

seL4_MessageInfo_t seL4_Recv(seL4_CPtr ep, seL4_Word *badge, seL4_CPtr reply)
{
    (void)ep; (void)reply;
    if (at >= n_script) {
        fprintf(stderr, "test_wait: the manager waits again with nothing left to give it\n");
        abort();
    }
    cur = &script[at++];
    *badge = cur->badge;
    return (seL4_MessageInfo_t){ { cur->label } };
}
seL4_Word seL4_GetMR(int i) { return cur && i < 3 ? cur->mr[i] : 0; }
seL4_MessageInfo_t seL4_MessageInfo_new(seL4_Word label, seL4_Word a, seL4_Word b, seL4_Word c) { (void)a; (void)b; (void)c; return (seL4_MessageInfo_t){ { label } }; }
seL4_Word seL4_MessageInfo_get_label(seL4_MessageInfo_t t) { return t.words[0]; }
void seL4_Send(seL4_CPtr dest, seL4_MessageInfo_t t) { (void)t; if (dest == CN(S_REPLY)) replies++; }
void seL4_Signal(seL4_CPtr c) { (void)c; signals++; }
seL4_Error seL4_SchedControl_ConfigureFlags(seL4_CPtr a, seL4_CPtr b, uint64_t c, uint64_t d, seL4_Word e, seL4_Word f, seL4_Word g) { (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; return seL4_NoError; }
seL4_SchedContext_Consumed_t seL4_SchedContext_Consumed(seL4_CPtr c) { (void)c; return (seL4_SchedContext_Consumed_t){ 0, 0 }; }
const uint64_t spark_start_allowance_us = 30000000;

static uint32_t tsc_info[8];

static void reset(void)
{
    memset(cells, 0, sizeof cells);
    memset(&st, 0, sizeof st);
    n_script = at = replies = signals = 0;
    cur = NULL;
}
static void give(seL4_Word badge, seL4_Word label, seL4_Word mr1) { script[n_script++] = (struct ev){ badge, label, { 0, mr1, 0 } }; }

/* A budget expiry of cell 3 while the manager waits for the broker: counted, the cell resumed. */
static void fault_while_waiting(void)
{
    reset();
    cells[3].live = true;
    cells[3].limit_us = 50000;
    give(FAULT_BIT | 3, seL4_Fault_Timeout, 700);
    give(BROKER_BIT, 0, 0);
    assert(eng_broker_wait_until(~0ull) == 0);
    assert(replies == 1 && "the fault is answered: the cell goes on to its wait");
    assert(cells[3].cpu_us == 700 && cells[3].ticks == 1 && st.ticks == 1);
    assert(eng_stat(21) == 1 && "counted as a fault taken while waiting");
    assert(cells[3].live);
}

/* A fault of a cell destroyed since (its message was queued before): nothing to answer. */
static void fault_of_a_dead_cell(void)
{
    reset();
    give(FAULT_BIT | 5, seL4_Fault_Timeout, 700);
    give(GUARDIAN_BIT, 0, 0);
    assert(eng_broker_wait_until(~0ull) == 0);
    assert(replies == 0 && eng_stat(21) == 0 && cells[5].cpu_us == 0);
}

/* The same in eng_cell_run (the path the helper came out of): a tick of the running cell, a tick of
 * another one that is still on its way to its wait, then the running cell's answer. */
static void faults_in_a_run(void)
{
    reset();
    cells[2].live = cells[4].live = true;
    cells[2].limit_us = cells[4].limit_us = 50000;
    give(FAULT_BIT | 2, seL4_Fault_Timeout, 300);
    give(FAULT_BIT | 4, seL4_Fault_Timeout, 200);
    give(EDGE_BIT, 0, 0); /* its message waits in the ring until the cell answers */
    give(2, 0, 0);        /* cell 2: CellOut ready */
    assert(eng_cell_run(2) == 0);
    assert(signals == 1 && replies == 2);
    assert(cells[2].cpu_us == 300 && cells[4].cpu_us == 200 && eng_stat(21) == 0);
}

int main(void)
{
    tsc_info_base = (uintptr_t)tsc_info;
    tsc_info[4] = 3000; /* MHz */
    fault_while_waiting();
    fault_of_a_dead_cell();
    faults_in_a_run();
    puts("wait-test: ok (3 cases: a cell's fault while the manager waits is answered)");
    return 0;
}
