/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * nic_config.h — the build-time configuration of the multiplexer (section .netmux_config), of the PD «nic»
 * (.nic_config) and of a driver PD's port (.netport_config). Packed by nic/meta.py: keep the two in step (the
 * static asserts below and meta.py's own asserts).
 */
#pragma once

#include <stdint.h>
#include <sddf/resources/common.h>
#include <sddf/network/config.h>

#define NETMUX_MAGIC "netmux/1"
#define NETMUX_MAX_PORTS 4

/* one driver PD as the multiplexer sees it */
typedef struct netmux_port_config {
    net_connection_resource_t rx;   /* the multiplexer's end: it enqueues free buffers, dequeues received frames */
    net_connection_resource_t tx;   /* it enqueues frames to send, dequeues sent ones; rx.id == tx.id: one channel */
    region_resource_t port;         /* the port page (nic/netport.h) */
} netmux_port_config_t;

typedef struct netmux_config {
    char magic[8];                  /* NETMUX_MAGIC */
    uint8_t num_ports;
    uint8_t client_mac[6];          /* the clients' MAC (one client: the broker), given to the ports' filters */
    uint8_t pad;
    region_resource_t link;         /* the clients' link page (uno_netlink_t); vaddr 0: none */
    netmux_port_config_t ports[NETMUX_MAX_PORTS];
} netmux_config_t;

/* a driver PD's port (the usb PD: section .netport_config; the PD «nic»: inside .nic_config) */
#define NETPORT_CONFIG_MAGIC "netport1"
typedef struct netport_config {
    char magic[8];                  /* NETPORT_CONFIG_MAGIC; anything else: no multiplexer, the PD talks to the
                                     * virtualisers directly as before */
    region_resource_t port;         /* the port page */
} netport_config_t;

#define NIC_CONFIG_MAGIC "uno-nic1"
/* the PD «nic»: the PCI Ethernet drivers behind one window (nic/nic_drv.h) */
typedef struct nic_config {
    char magic[8];                  /* NIC_CONFIG_MAGIC */
    uint64_t regs_vaddr;            /* the window (BAR0 of the first class-02:00:00 device, docs/PCI_WINDOW.md) */
    uint64_t regs_size;
    uint64_t regs_placeholder;      /* the window's placeholder: BAR0 equal to it means the initialiser found nothing */
    uint64_t dma_vaddr;             /* descriptor rings: uncached, contiguous, in the RAM band */
    uint64_t dma_io;
    uint64_t dma_size;
    uint8_t cfg_ioport_id;          /* the PD's I/O port cap for 0xCF8..0xCFF */
    uint8_t irq_ch;                 /* the MSI's channel; 0xFF: none (polled) */
    uint8_t msi_vector;             /* the CPU vector the system gave the MSI (programmed into the device) */
    uint8_t drivers;                /* bit 0 e1000e, bit 1 r8169: the ones linked in AND wanted (--nic) */
    uint32_t pad;
    netport_config_t port;
} nic_config_t;

_Static_assert(sizeof(region_resource_t) == 16, "region_resource_t");
_Static_assert(sizeof(net_connection_resource_t) == 40, "net_connection_resource_t");
_Static_assert(sizeof(netmux_port_config_t) == 96, "netmux_port_config_t");
_Static_assert(sizeof(netmux_config_t) == 32 + 4 * 96, "netmux_config_t");
_Static_assert(sizeof(netport_config_t) == 24, "netport_config_t");
_Static_assert(sizeof(nic_config_t) == 64 + 24, "nic_config_t");
