# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Uno Spark edge image (docs/EDGE_SEL4.md): netlog + the edge PD (TCP/TLS/HTTP in Rust) on x86_64, release
# kernel of the patched cells SDK (IOSpace for the NIC). Run in the build stand (clang, ld.lld, cargo, qemu):
#   make -C edge                 -> $(OUT)/loader.img, sel4_32.elf, netlog.json, netlog.key
#   make -C edge test            host tests of spark-edge-core (TCP + TLS + HTTP end to end in memory)
#   make -C edge check           boot it in QEMU (q35 + intel-iommu + igb), clients over a forwarded port
ROOT := $(abspath ..)
.DEFAULT_GOAL := all
include $(ROOT)/scripts/host.mk
SDK ?= $(SPARK_CELLS_SDK)
CONFIG ?= release
BOARD := x86_64_generic
BOARD_DIR := $(SDK)/board/$(BOARD)/$(CONFIG)
OUT ?= $(HOME)/.cache/spark-edge/$(BOARD)-$(CONFIG)
TGT ?= $(HOME)/.cache/spark-tls-target
SPARK_NET_PUB := 443
SPARK_NET_PUB_HTTP := 80
NET_BUILD := $(OUT)
include $(ROOT)/netlog/netlog.mk

CC := clang -target x86_64-linux-gnu
CFLAGS := -nostdlib -ffreestanding -O2 -Wall -Wextra -Werror -march=x86-64 -mtune=generic -mno-red-zone \
          -I$(BOARD_DIR)/include -I$(ROOT)/cells/manager -I$(OUT)
LIB := $(TGT)/x86_64-unknown-none/release/libspark_edge_pd.a

.PHONY: all test check FORCE
all: $(OUT)/loader.img

$(OUT)/edge_cfg.h: $(NET_CFG)
	python3 -I -c 'import json,sys,ipaddress as a; c=json.load(open(sys.argv[1])); print("#define EDGE_IP %#xu\n#define EDGE_PREFIX %su\n#define EDGE_GW %#xu\n#define EDGE_PORT %su\n#define EDGE_HTTP_PORT %su" % (int(a.IPv4Address(c["ip"])), c["prefix"], int(a.IPv4Address(c["gw"])), c["pub"], c.get("pub_http") or 0))' $< > $@

# The apps' domain and the certificate's names, the entry's sockets and the PD's heap for them (cell-system/Makefile:
# SPARK_EDGE_DOMAIN, SPARK_EDGE_SOCKETS, SPARK_EDGE_HEAP_MIB - the same rule, edge/core heap_for).
SPARK_EDGE_DOMAIN ?= spark.test
SPARK_EDGE_SOCKETS ?= 512
SPARK_EDGE_HEAP_MIB ?= $(shell echo $$(( (98304 + $(SPARK_EDGE_SOCKETS) * 144 + 2047) / 2048 * 2 )))
$(LIB): FORCE
	cd pd/rs && SPARK_EDGE_DOMAIN='$(SPARK_EDGE_DOMAIN)' SPARK_EDGE_SOCKETS='$(SPARK_EDGE_SOCKETS)' CARGO_TARGET_DIR=$(TGT) cargo build --release --target x86_64-unknown-none

$(OUT)/edge.o: pd/edge.c $(OUT)/edge_cfg.h
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/edge.elf: $(OUT)/edge.o $(LIB)
	ld.lld --gc-sections -L$(BOARD_DIR)/lib $^ -lmicrokit -Tmicrokit.ld -o $@

$(OUT)/edge.system: gen_system.py $(NET_CFG) $(ROOT)/netlog/netcfg.py FORCE
	python3 -I gen_system.py $(NET_CFG) $(SPARK_EDGE_HEAP_MIB) > $@

$(OUT)/loader.img: $(OUT)/edge.elf $(OUT)/netlog.elf $(OUT)/edge.system
	$(SDK)/bin/microkit $(OUT)/edge.system --search-path $(OUT) --board $(BOARD) --config $(CONFIG) -o $@ -r $(OUT)/report.txt
	cp $(BOARD_DIR)/elf/sel4_32.elf $(OUT)/ 2>/dev/null || cp $(SDK)/board/$(BOARD)/$(CONFIG)/elf/sel4_32.elf $(OUT)/

test:
	cd core && CARGO_TARGET_DIR=$(TGT) cargo test --release

check: all
	python3 -I check.py $(OUT)

FORCE:
