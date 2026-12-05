#
# Copyright 2026, Uno (uno-vmm)
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Include in a system's Makefile (SDDF, CFLAGS, LD, LDFLAGS, LIBS as sDDF's snippets expect) to build the multiplexer
# netmux.elf and the PD nic_pd.elf (docs/V_LIVE.md §5). NIC_DRIVERS: the PCI Ethernet drivers linked into the PD nic
# (nic/<name>.c, each a nic_drv_t: nic/nic_drv.h); one missing from the list is a weak NULL in nic_pd.c, and meta.py's
# --nic says which of the linked ones the PD may use.
#
NIC_DIR := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
NIC_DRIVERS ?= e1000e
NIC_HEADERS := $(wildcard $(NIC_DIR)/*.h $(NIC_DIR)/r8169/*.h)
# the objects of each driver (nic/<name>.c, or a directory of its own)
NIC_OBJS_e1000e := nic/e1000e.o
NIC_OBJS_r8169 := nic/r8169/r8169.o nic/r8169/r8169_nic.o
$(foreach d,$(NIC_DRIVERS),$(if $(NIC_OBJS_$(d)),,$(error NIC_DRIVERS: no driver '$(d)' (nic/nic.mk knows: e1000e r8169))))

netmux.elf: nic/netmux.o nic/netmux_core.o
	$(LD) $(LDFLAGS) $^ $(LIBS) -o $@

nic_pd.elf: nic/nic_pd.o $(foreach d,$(NIC_DRIVERS),$(NIC_OBJS_$(d)))
	$(LD) $(LDFLAGS) $^ $(LIBS) -o $@

nic/%.o: $(NIC_DIR)/%.c $(NIC_HEADERS) $(CHECK_FLAGS_BOARD_MD5) | $(SDDF_LIBC_INCLUDE)
	mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -I$(NIC_DIR) -c -o $@ $<

clean::
	rm -rf nic
clobber::
	rm -f netmux.elf nic_pd.elf
