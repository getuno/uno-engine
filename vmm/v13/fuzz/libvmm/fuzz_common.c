/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * uno-vmm 8.1: the stand-ins the libvmm virtio harnesses link against (see fuzz_common.h).
 */
#include <sanitizer/asan_interface.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <microkit.h>
#include <libvmm/guest.h>
#include <libvmm/guest_ram.h>
#include <libvmm/pci.h>
#include <libvmm/virq.h>
#include <uno_ring.h>

#include "fuzz_common.h"

char microkit_name[MICROKIT_PD_NAME_LENGTH] = "fuzz";
guest_t guest;
seL4_Bool microkit_have_signal;
seL4_CPtr microkit_signal_cap;
seL4_MessageInfo_t microkit_signal_msg;

uint8_t *fuzz_ram;
uint8_t *fuzz_window;
jmp_buf fuzz_vmm_died;
const char *fuzz_last_assert;
unsigned long fuzz_notified[64];
unsigned long fuzz_virq;

bool fuzz_verbose(void)
{
    static int v = -1;
    if (v < 0) {
        v = getenv("FUZZ_VERBOSE") != NULL;
    }
    return v;
}

void fuzz_reset(void)
{
    if (!fuzz_ram) {
        /* separate heap blocks: ASan sees a step past either */
        fuzz_ram = malloc(FUZZ_RAM_SIZE);
        fuzz_window = aligned_alloc(4096, UNO_RING_WINDOW);
        guest.guest_ram_regions_len = 0;
        if (!guest_ram_add_region((struct guest_ram_region) { FUZZ_RAM_GPA, FUZZ_RAM_SIZE, fuzz_ram })) {
            abort();
        }
    }
    fuzz_window_unpoison();
    memset(fuzz_ram, 0, FUZZ_RAM_SIZE);
    memset(fuzz_window, 0, UNO_RING_WINDOW);
    memset(fuzz_notified, 0, sizeof(fuzz_notified));
    fuzz_virq = 0;
    fuzz_last_assert = NULL;
}

void fuzz_window_unpoison(void)
{
    ASAN_UNPOISON_MEMORY_REGION(fuzz_window, UNO_RING_WINDOW);
}

void fuzz_window_allow_only(const uint64_t (*ranges)[2], int n)
{
    ASAN_POISON_MEMORY_REGION(fuzz_window, UNO_RING_WINDOW);
    for (int i = 0; i < n; i++) {
        ASAN_UNPOISON_MEMORY_REGION(fuzz_window + ranges[i][0], ranges[i][1]);
    }
}

void fuzz_note_assert(const char *what)
{
    fuzz_last_assert = what;
    if (fuzz_verbose()) {
        fprintf(stderr, "VMM ASSERT (the VMM traps here): %s\n", what);
    }
}

void fuzz_fail(const char *file, int line, const char *what)
{
    fprintf(stderr, "HARNESS PROPERTY VIOLATED at %s:%d: %s\n", file, line, what);
    abort();
}

/* ---- sDDF and libvmm ---- */

/* sddf/util/util.h with CONFIG_DEBUG_BUILD: a failed assert traps the VMM. The rest of the input is
 * what a dead VMM would not do: it ends here. FUZZ_ASSERT_ABORT=1 makes it a crash instead. */
void _assert_fail(const char *assertion, const char *file, unsigned int line, const char *function)
{
    static char buf[512];
    snprintf(buf, sizeof(buf), "%s:%u %s: assert(%s)", file, line, function, assertion);
    fuzz_note_assert(buf);
    if (getenv("FUZZ_ASSERT_ABORT")) {
        fprintf(stderr, "VMM ASSERT: %s\n", buf);
        abort();
    }
    longjmp(fuzz_vmm_died, 1);
}

int sddf_printf_(const char *format, ...)
{
    if (fuzz_verbose()) {
        va_list ap;
        va_start(ap, format);
        vfprintf(stderr, format, ap);
        va_end(ap);
    }
    return 0;
}

void _sddf_putchar(char c)
{
    (void)c;
}

void microkit_dbg_putc(int c)
{
    (void)c;
}

void microkit_dbg_puts(const char *s)
{
    (void)s;
}

void fuzz_microkit_notify(microkit_channel ch)
{
    fuzz_notified[ch % 64]++;
}

bool virq_inject(irq_routing_info_t irq_routing_info)
{
    (void)irq_routing_info;
    fuzz_virq++;
    return true;
}

bool virq_set_level(irq_routing_info_t irq_routing_info, bool level)
{
    (void)irq_routing_info;
    fuzz_virq += level;
    return true;
}

/* ---- the PCI bus: one device, its BAR handler called by the harness directly ---- */

pci_dev_handle_t pci_register_device(uint8_t bus, uint8_t dev, uint8_t func, pci_device_register_data_t *device_data)
{
    (void)bus, (void)dev, (void)func, (void)device_data;
    return 1;
}

bool pci_register_device_irq(pci_dev_handle_t h, irq_routing_info_t r, virq_ack_fn_t ack_fn, void *ack_data)
{
    (void)h, (void)r, (void)ack_fn, (void)ack_data;
    return true;
}

bool pci_device_set_irq_status(pci_dev_handle_t h, bool new_status)
{
    (void)h, (void)new_status;
    return true;
}

bool pci_register_device_capability(pci_dev_handle_t h, uint8_t cap_id, void *payload, uint8_t payload_len)
{
    (void)h, (void)cap_id, (void)payload, (void)payload_len;
    return true;
}

bool pci_register_device_mmio_bar(pci_dev_handle_t h, uint8_t bar_index, uint64_t size,
                                  pci_bar_mmio_fault_handler_t callback, void *cookie)
{
    (void)h, (void)bar_index, (void)size, (void)callback, (void)cookie;
    return true;
}

void fuzz_only_changed(const void *before, const void *after, size_t n, const size_t (*allowed)[2], int na,
                       const char *what)
{
    const uint8_t *a = before, *b = after;
    for (size_t i = 0; i < n; i++) {
        if (a[i] == b[i]) {
            continue;
        }
        bool ok = false;
        for (int k = 0; k < na && !ok; k++) {
            ok = i >= allowed[k][0] && i < allowed[k][0] + allowed[k][1];
        }
        if (!ok) {
            fprintf(stderr, "HARNESS PROPERTY VIOLATED: %s changed byte %zu of the device (%#x -> %#x), outside the "
                            "registers it names\n", what, i, a[i], b[i]);
            abort();
        }
    }
}
