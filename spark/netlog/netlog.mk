# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Uno Spark netlog: included by hello/Makefile and cells/Makefile when SPARK_NET=1 (x86_64 only).
# Before the include set:
#   NET_BUILD   the image's build directory (netlog.elf, netlog.json and, by default, netlog.key go there)
#   BOARD_DIR   Microkit SDK board/config directory
# After it: $(NET_BUILD)/netlog.elf is a target, $(NET_CFG) is the argument for gen_system.py (net=...).
#
# Options (netlog/netcfg.py; the defaults are QEMU q35 + SeaBIOS + igb behind two root ports + user
# networking; a hardware server sets its own values):
SPARK_NET_IP        ?= 10.0.2.15
SPARK_NET_PREFIX    ?= 24
SPARK_NET_GW        ?= 10.0.2.2
SPARK_NET_GW_MAC    ?=
SPARK_NET_PORT      ?= 41100
SPARK_NET_PCI       ?= 02:00.0
SPARK_NET_BAR0      ?= 0xfe600000
SPARK_NET_ECAM      ?= 0xb0000000
# seconds without an authenticated client before netlog resets the machine itself (0 = never)
SPARK_NET_DEADMAN_S ?= 0
# HMAC key file (64 hex digits, mode 600), created if missing; lives outside git
SPARK_NET_KEY       ?= $(NET_BUILD)/netlog.key
# physical address of the NIC's BAR3: also run the MSI-X self-test
SPARK_NET_MSIX      ?=
# dma-fault: receive buffers outside the IOSpace mapping (the IOMMU must block the NIC)
SPARK_NET_SELFTEST  ?=
# who owns the reset port 0xcf9: own (netlog) or watchdog (set by cells/Makefile for SPARK_B1 images)
SPARK_NET_RESET     ?= own
# phase 2: the TCP port handed to the broker PD (set by cell-system/Makefile for
# SPARK_LINK=net), and optionally the only address TCP is accepted from (the Spark gateway)
SPARK_NET_FWD       ?=
SPARK_NET_PEER      ?=
# docs/EDGE_SEL4.md: the TCP port (443) handed to the edge PD, from any address
SPARK_NET_PUB       ?=
SPARK_NET_PUB_HTTP  ?=
# docs/FETCH_NODE.md: 1 = the fetch PD's ring pair (set by cell-system/Makefile for SPARK_FETCH=1); its
# resolvers (QEMU user networking: 10.0.2.3; hardware: the hoster's), remote ports, extra deny networks, and
# SPARK_NET_FETCH_DEV_ALLOW - TESTS ONLY, never in a default build: private ip:port pairs fetch may reach
SPARK_NET_FETCH     ?=
SPARK_NET_FETCH_DNS ?=
SPARK_NET_FETCH_PORTS ?= 80,443,8080,8443
SPARK_NET_FETCH_DENY ?=
SPARK_NET_FETCH_DEV_ALLOW ?=
# TESTS ONLY, with SPARK_NET_FETCH_DEV_ALLOW: those servers at port + N, the resolvers at 53 + N (netcfg.py fetch_dev_shift)
SPARK_NET_FETCH_DEV_SHIFT ?=
# docs/NODE_CLOCK.md: the pinned Roughtime servers, name:ip:port:version:base64key,... (cell-system/Makefile
# passes SPARK_TIME_SERVERS); netlog lets UDP to exactly these ip:port pairs and their answers through
SPARK_NET_FETCH_TIME ?=

NETLOG_DIR := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
NET_CFG := $(NET_BUILD)/netlog.json
NET_KEY := $(abspath $(SPARK_NET_KEY))
NET_ARGS := ip=$(SPARK_NET_IP) prefix=$(SPARK_NET_PREFIX) gw=$(SPARK_NET_GW) gw_mac=$(SPARK_NET_GW_MAC) \
            port=$(SPARK_NET_PORT) pci=$(SPARK_NET_PCI) bar0=$(SPARK_NET_BAR0) ecam=$(SPARK_NET_ECAM) \
            deadman=$(SPARK_NET_DEADMAN_S) key=$(NET_KEY) msix=$(SPARK_NET_MSIX) selftest=$(SPARK_NET_SELFTEST) reset=$(SPARK_NET_RESET) \
            fwd=$(SPARK_NET_FWD) peer=$(SPARK_NET_PEER) pub=$(SPARK_NET_PUB) pub_http=$(SPARK_NET_PUB_HTTP) \
            fetch=$(SPARK_NET_FETCH) fetch_dns=$(SPARK_NET_FETCH_DNS) fetch_ports=$(SPARK_NET_FETCH_PORTS) \
            fetch_deny=$(SPARK_NET_FETCH_DENY) fetch_dev_allow=$(SPARK_NET_FETCH_DEV_ALLOW) fetch_dev_shift=$(SPARK_NET_FETCH_DEV_SHIFT) \
            fetch_time=$(SPARK_NET_FETCH_TIME)

# rewritten only when an option changed, so that a change rebuilds netlog.elf and the image
$(NET_CFG): FORCE
	@mkdir -p $(NET_BUILD)
	@python3 -I $(NETLOG_DIR)/netcfg.py json $@ $(NET_ARGS)

$(NET_KEY):
	python3 -I $(NETLOG_DIR)/netcfg.py key $@

$(NET_BUILD)/netlog.elf: $(NET_CFG) $(NET_KEY) $(wildcard $(NETLOG_DIR)/*.c $(NETLOG_DIR)/*.h $(NETLOG_DIR)/freestanding/*.h) \
                         $(NETLOG_DIR)/Makefile $(NETLOG_DIR)/netcfg.py $(NETLOG_DIR)/../cells/manager/x86hw.h
	$(MAKE) -C $(NETLOG_DIR) BUILD_DIR=$(abspath $(NET_BUILD)) BOARD_DIR=$(abspath $(BOARD_DIR)) \
	    NETCFG=$(abspath $(NET_CFG)) NETKEY=$(NET_KEY)
