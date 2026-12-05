/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Foundation NVMe stand: the dead-man PD. Arms one timeout at start (FND_DEADMAN_S, from the build) and when
 * it fires resets the machine through the keyboard controller (i8042 port 0x64, command 0xFE = pulse the CPU
 * reset line; the PCI reset register 0xCF9 is inside the driver's PCI config port range and seL4 wants I/O
 * port ranges disjoint), so that a run on
 * the Intel node always ends in Ubuntu again even if everything else hangs - the rule of Spark's hardware
 * windows (netlog's dead-man). Nothing feeds it: the window has a fixed length. Priority 198: below the
 * timer and serial drivers it uses, above the driver's clients, so a spinning PD cannot starve it. Under
 * QEMU with -no-reboot the reset ends the emulator (run.sh --expect-reset).
 */
#include <os/sddf.h>
#include <sddf/util/printf.h>
#include <sddf/util/util.h>
#include <sddf/timer/config.h>
#include <sddf/timer/client.h>
#include <sddf/serial/queue.h>
#include <sddf/serial/config.h>

#ifndef FND_DEADMAN_S
#define FND_DEADMAN_S 0
#endif
#define RESET_PORT 0x64
#define RESET_CMD 0xfe
#define RESET_PORT_ID 0

__attribute__((__section__(".timer_client_config"))) timer_client_config_t timer_config;
__attribute__((__section__(".serial_client_config"))) serial_client_config_t serial_config;
static serial_queue_handle_t serial_tx_queue_handle;

void init(void)
{
    assert(serial_config_check_magic(&serial_config));
    serial_queue_init(&serial_tx_queue_handle, serial_config.tx.queue.vaddr, serial_config.tx.data.size,
                      serial_config.tx.data.vaddr);
    serial_putchar_init(serial_config.tx.id, &serial_tx_queue_handle);
    assert(timer_config_check_magic(&timer_config));
    sddf_printf("WATCHDOG|dead-man: the machine resets in %u s\n", (unsigned)FND_DEADMAN_S);
    sddf_timer_set_timeout(timer_config.driver_id, (uint64_t)FND_DEADMAN_S * 1000000000ull);
}

void notified(sddf_channel ch)
{
    if (ch != timer_config.driver_id) {
        return;
    }
    sddf_printf("WATCHDOG|dead-man: %u s are over, resetting the machine\n", (unsigned)FND_DEADMAN_S);
    /* let the serial virtualiser push the line out before the reset */
    for (volatile int i = 0; i < 20000000; i++) {
    }
    for (int i = 0; i < 8; i++) {
        microkit_x86_ioport_write_8(RESET_PORT_ID, RESET_PORT, RESET_CMD);
        for (volatile int j = 0; j < 2000000; j++) {
        }
    }
    sddf_printf("WATCHDOG|dead-man: the i8042 reset did not take, the machine is still alive\n");
    for (;;) {
    }
}
