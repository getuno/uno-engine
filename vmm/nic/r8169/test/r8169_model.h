/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * r8169_model.h — a model of an RTL8111/8168 for the host test (make r8169-test): the register file, PCI
 * configuration space, the PHY (through PHYAR or GPHY_OCP, by family), PHYstatus with a cable that the test plugs
 * in and out, the soft reset, and the NIC's side of the descriptor rings over a host buffer standing for the DMA
 * region. It watches the rule of r8169.h: every write that starts DMA (bus mastering, a ring address, RX/TX on, a
 * TX poll) while this port has no link is a violation, as is RX/TX on before bus mastering and any descriptor or
 * buffer address outside the region.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../r8169.h"

#define MODEL_EV_MAX 8192
#define MODEL_TX_MAX 512

typedef enum { EV_WR8, EV_WR16, EV_WR32, EV_BME } model_ev_kind_t;

typedef struct {
    model_ev_kind_t kind;
    uint32_t off, val;
    bool link;  /* the cable at the time of the write */
} model_ev_t;

typedef struct {
    uint8_t regs[256];
    bool bme;              /* bus mastering (the PD's) */
    uint16_t phy[32];
    uint16_t xid;          /* TxConfig bits 20..31 */
    bool ocp;              /* the PHY answers on GPHY_OCP (8168G+), else on PHYAR */
    bool link;             /* the cable */
    uint8_t speed_bits;    /* PHYST_1000F etc. while the link is up */
    bool all_ones;         /* the window holds no device */
    bool reset_stuck;
    bool bme_stuck;        /* bus mastering does not switch off */
    int reset_left;
    bool tx_hold;          /* the NIC does not send until model_tx_release() */
    bool fifo_stuck;       /* the MCU never says the FIFOs are empty */
    /* the rings' DMA memory, and the buffers' region (sDDF's: io addresses) */
    uint8_t *va;
    uint64_t pa;
    size_t size;
    uint8_t *data_va;
    uint64_t data_pa;
    size_t data_size;
    uint32_t rx_idx, tx_idx;
    /* what the NIC did */
    uint32_t rx_not_receiving, rx_no_desc;
    uint32_t tx_n;
    uint32_t tx_len[MODEL_TX_MAX];
    uint8_t tx_frame[MODEL_TX_MAX][2048];
    /* the rule */
    int violations;
    char violation[160];
    model_ev_t ev[MODEL_EV_MAX];
    int ev_n;
    int mmio_writes;
    char log[64][128];
    int log_n;
} model_t;

void model_init(model_t *m, uint16_t vendor, uint16_t device, uint16_t xid, bool ocp, const uint8_t mac[6]);
void model_ops(model_t *m, r8169_ops_t *ops);
void model_rings(model_t *m, void *va, uint64_t pa, size_t size);
void model_data(model_t *m, void *va, uint64_t pa, size_t size);
void model_set_bme(model_t *m, bool on);  /* what the PD does around start() and after drain() */

/* the NIC receives one frame from the wire (len without CRC); bad: with an error bit. Returns true if it went into
 * a descriptor. */
bool model_wire_rx(model_t *m, const uint8_t *frame, uint32_t len, bool bad);

void model_tx_release(model_t *m);
bool model_bme(const model_t *m);
uint32_t model_rd32(const model_t *m, uint32_t off);
