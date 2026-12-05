/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Uno Spark edge PD, C side (docs/EDGE_SEL4.md, docs/EDGE_CELLS.md): Microkit's entry points, COM1 and
 * the channel to the cell manager. Everything else is Rust (rs/: spark-edge-core on netlog's packet
 * rings, and on the rings to the cell manager when this image has them). */
#include <stdint.h>
#include <microkit.h>
#include "serial16550.h" /* cells/manager */
#include "edge_cfg.h"    /* generated from netlog.json: EDGE_IP, EDGE_PREFIX, EDGE_GW, EDGE_PORT, EDGE_HTTP_PORT */

/* the cell manager's end of our ring pair (cell image only); netlog is channel 3 */
#define CH_CELLS 4

/* set by the Microkit tool (edge/gen_system.py, cell-system/gen_system.py); 1 = not mapped */
uintptr_t edge_heap_base = 1, nl_pub_rx_base = 1, nl_pub_tx_base = 1, nl_tsc_base = 1;
/* the heap's size (setvar_size: gen_system.py edge_heap_mib, the Makefiles' SPARK_EDGE_HEAP_MIB); 1 = not set
 * (not 0: the tool patches initialised data, as every variable here) */
uintptr_t edge_heap_size = 1;
/* the console owner's pages (netlog serves nl_ring over UDP): mapped, not written yet */
uintptr_t nl_ring_base = 1, nl_diag_base = 1;
/* cell image: edge -> manager ring, manager -> edge ring, our status page (netlog diag format).
 * With eg_diag the PD has no COM1 (the manager's): status lines go to the page only. */
uintptr_t eg_in_base = 1, eg_out_base = 1, eg_diag_base = 1;
/* cell image: the node's time page, owned by the manager */
uintptr_t clock_page_base = 1;

static int com_ours(void) { return eg_diag_base == 1; }

void edge_putc(uint8_t c)
{
    if (com_ours()) com_putc((char)c);
}
void edge_notify_cells(void)
{
    if (eg_in_base != 1 && eg_out_base != 1) microkit_notify(CH_CELLS);
}
void edge_start(uint32_t ip, uint32_t prefix, uint32_t gw, uint32_t port, uint32_t http_port);
void edge_round(void);

void init(void)
{
    if (com_ours()) com_init();
    edge_start(EDGE_IP, EDGE_PREFIX, EDGE_GW, EDGE_PORT, EDGE_HTTP_PORT);
    if (com_ours()) com_drain();
}

/* netlog (3): packets for us, or its 10 ms tick; the cell manager (4): answers, or room in its ring */
void notified(microkit_channel ch)
{
    (void)ch;
    edge_round();
    if (com_ours()) com_drain();
}
