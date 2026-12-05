# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Uno Spark cell system (S1-D, docs/S1D_E2E.md; docs/NET_PHASE2.md): a manager PD that owns untyped
# memory and creates cells (dynamic seL4 PDs) running the real spark-core runtime, and a broker PD
# that owns the transport to the gateway - here one PL011/COM1 byte stream (QEMU -serial) - and
# hands the manager fixed-format messages. Reuses the cells spike's crt0/linker/arch and the
# patched Microkit SDK (cells/scripts/make-sdk.sh). Release kernel so the transport line is ours.
#
#   make run                      # aarch64, waits for the gateway/sim/test tool on :7000
#   make BOARD=x86_64_generic run
#   SPARK_COM_PORT=0x2f8   x86_64: the console/transport 16550 (default 0x3f8 = COM1)
#   SPARK_LINK=net         x86_64: the gateway connects over TCP through the Intel NIC (docs/NET_PHASE2.md):
#                          netlog PD (driver, console over UDP) + lwIP in the broker; SPARK_LINK_PORT (41500),
#                          SPARK_LINK_PEER (the only address TCP is accepted from; empty = any) and the
#                          SPARK_NET_* options of netlog/netlog.mk. The COM port is then a text console;
#                          SPARK_FB=<framebuffer address> also draws that console on the screen (hardware
#                          images: cells/scripts/hw-artifacts.sh link), SPARK_VARIANT names it in the header
#   SPARK_B1=1 SPARK_FB=0xfa000000 SPARK_B1_MODULE=<hostfns.cwasm for x86_64-unknown-none>   x86_64: hardware
#                          batch 1 (docs/HW_BATCH_SPARK_1.md): no gateway, the manager runs manager/src/bench.rs
#                          and shows the answers on the screen; SPARK_B1_REPS / SPARK_B1_REPS_1S = repeats
BOARD  ?= qemu_virt_aarch64
CONFIG ?= release
SPARK_COM_PORT ?= 0x3f8
PORT   ?= 7000
ROOT   := $(abspath ..)
# Host-dependent paths (macOS / Linux): scripts/host.mk
include $(ROOT)/scripts/host.mk
SDK    ?= $(SPARK_CELLS_SDK)
BOARD_DIR := $(SDK)/board/$(BOARD)/$(CONFIG)
SPARK_B1 ?= 0
SPARK_FB ?=
SPARK_B1_MODULE ?=
SPARK_B1_PAGE_HOLD_MS ?= 12000
SPARK_B1_FINAL_HOLD_MS ?= 40000
SPARK_VARIANT ?= b1-s1e
SPARK_B1_ROLE ?= 0
export SPARK_B1_REPS ?= 100
export SPARK_B1_REPS_1S ?= $(SPARK_B1_REPS)
SPARK_LINK ?= serial
SPARK_LINK_PORT ?= 41500
SPARK_LINK_PEER ?=
# TESTS ONLY (make linkcheck): the broker obeys two extra record kinds from the
# authenticated gateway - "fault now" and "hang now" - so that its restart by the manager can be
# checked. Such an image has its own directory (…-nettest) and never goes to hardware.
SPARK_LINK_TEST ?= 0
# SPARK_GUARDIAN=1 (SPARK_LINK=net): the guardian PD of the data service in the image (crates/uno-guardian-pd) and the
# broker's data link to it on SPARK_LINK_PORT+1 (docs/DATA_LINK.md section 5). Its own directory (…-guardian).
SPARK_GUARDIAN ?= 0
# SPARK_STORAGE=1 (SPARK_GUARDIAN=1): the guardian's disk - the Storage PD and the sDDF NVMe blk subsystem of
# foundation/nvme in the image (docs/DATA_LINK.md section 5.2), so that the guardian journals to the disk and replays at
# a restart. Built by `make -C ../foundation/nvme fragment` (sdfgen, the pinned sDDF) into $(OUT)/blk and spliced in by
# gen_system.py blk=. The NVMe: SPARK_NVME_BDF/SPARK_NVME_BAR0 (QEMU q35's `-device nvme,addr=0x4.0` by default; on
# the node from lspci), IOMMU domain 17 (the engine's plan), the GPT partition named SPARK_NVME_PARTITION. Its own
# directory (…-store).
SPARK_STORAGE ?= 0
SPARK_NVME_BDF ?= 00:04.0
# BAR0 as SeaBIOS assigns it in the stand's machine of netlog/check.py (q35, two root ports with the igb, the NVMe at
# 00:04.0): 0xfea10000; the NVMe stand of foundation/nvme alone gets 0xfebd4000. The driver checks and refuses a mismatch.
# The refusal stops storage, guardian and all after them: on hardware take it from lspci (an acceptance check); QEMU above
# 2 GiB keeps it only with netlog/check.py's machine_args (35 address bits).
SPARK_NVME_BAR0 ?= 0xfea10000
SPARK_NVME_PARTITION ?= uno-fnd
# The journal's geometry when the Storage PD formats a blank partition (foundation/nvme meta.py --seg-blocks /
# --mirror-blocks, in 4 KiB blocks; a formatted journal keeps the geometry it was made with). The tail-mirror slot caps
# one write batch: 513 blocks (M1_SPEC, ~2 MiB) takes a batch of 2 093 008 bytes - a KV value of 1 MiB with room to
# spare (GAPS D1b step 2; until then foundation/nvme's stand defaults, 16 blocks = a batch of ~56 KiB). Segments: 16 MiB
# so that the emulator's disk stays small (cell-system/scripts/netcheck.py: 512 MiB, ~31 segments); M1_SPEC's 64 MiB
# (SPARK_FND_SEG_BLOCKS=16384) wants a partition of 1 GiB or more. Either needs >= 3 segments after the two mirror slots.
SPARK_FND_SEG_BLOCKS ?= 4096
SPARK_FND_MIRROR_BLOCKS ?= 513
SPARK_NVME_DOMAIN ?= 17
# The PCI MMCONFIG base (ACPI MCFG; netlog's SPARK_NET_ECAM): the NVMe driver reads its config space from its ECAM
# page, because netlog owns the reset port 0xcf9 inside the legacy config ports (foundation/nvme patch 0009).
SPARK_NVME_ECAM ?= 0xb0000000
# DEVELOPMENT ONLY (SPARK_LINK=net): the manager starts although the kernel runs without an IOMMU. By default it
# refuses (docs/IOMMU_GATE.md). The NIC stays off either way - netlog never drives it without an IOMMU - so
# this is for working on the rest of such an image in an emulator without one. Its own directory
# (…-noiommu-ok); cells/scripts/hw-artifacts.sh refuses to build hardware images with it.
SPARK_ALLOW_NO_IOMMU ?= 0
# docs/EDGE_CELLS.md: the edge PD takes HTTPS on port 443 itself and sends requests straight to the manager
SPARK_EDGE ?= 0
# The entry's TLS sockets (edge/core SOCKETS; docs/NODE_ACCEPTANCE.md V4: 500 HTTPS clients at once, 16..1024) and
# the edge PD's heap for them, MiB: edge/core heap_for - 80 MiB of large bodies and buffers, 144 KiB a socket, 16 MiB
# more, in whole 2 MiB pages (168 for 512; 132 for 256, which had 128). Its own copy of the rule here: keep the two
# alike. A smaller heap than the rule's: the PD says so at start (`EDGE: warning: heap …`).
SPARK_EDGE_SOCKETS ?= 512
SPARK_EDGE_HEAP_MIB ?= $(shell echo $$(( (98304 + $(SPARK_EDGE_SOCKETS) * 144 + 2047) / 2048 * 2 )))
# TESTS ONLY (the emulator's load at the entry, scripts/stand/README.md): connections one client address may have at
# the entry instead of edge/core IP_CONNS (64); 0 = no bound. QEMU's user network shows every client as 10.0.2.2, so
# 500 clients at once there need it. The console says `TEST IMAGE`; cells/scripts/hw-artifacts.sh refuses it.
SPARK_EDGE_TEST_IP_CONNS ?=
# docs/FETCH_NODE.md: the fetch PD - the outgoing fetch of the entry's requests, on the node. With SPARK_EDGE=1 it is
# in by default; SPARK_FETCH=0 leaves it out (its own directory, …-nofetch). Its resolvers: SPARK_NET_FETCH_DNS (default
# 10.0.2.3, QEMU user networking: a hardware image must name the hoster's), SPARK_NET_FETCH_DENY (more networks no
# app may reach). SPARK_FETCH_TEST=1 - TESTS ONLY, the emulator check's (make fetchcheck): the resolver and the HTTP(S)
# servers are the stand behind slirp's 10.0.2.2, a private address fetch may reach only in this build, and the stand's
# own CA is trusted. Its own directory (…-fetchtest); never for hardware.
SPARK_FETCH ?= $(SPARK_EDGE)
SPARK_FETCH_TEST ?= 0
SPARK_FETCH_TEST_PORT_SHIFT ?=
ifneq ($(SPARK_FETCH_TEST_PORT_SHIFT),)
  ifneq ($(SPARK_FETCH_TEST),1)
    $(error SPARK_FETCH_TEST_PORT_SHIFT is for SPARK_FETCH_TEST=1 images only)
  endif
endif
# docs/NODE_CLOCK.md: the pinned Roughtime servers the node keeps its own time by (GAPS D5), through the fetch PD's
# UDP; only with SPARK_FETCH=1. name:ip:port:version:base64key,... (version 1 = RFC, 0x8000000c / 0x8000000b = drafts
# 12 / 11). The manager verifies their signatures (crates/uno-roughtime) and needs 2 of them to agree; netlog lets UDP
# to exactly these ip:port pairs and their answers through. Empty: no Roughtime, the gateway's time as before.
SPARK_TIME_SERVERS ?= cloudflare:162.159.200.1:2003:0x8000000b:0GD7c3yP8xEc4Zl2zeuN2SlLvDVVocjsPSL8/Rl/7zg=,int08h:51.81.57.55:2002:0x8000000c:AW5uAoTSTDfG5NfY1bTh08GUnOqlRb+HVhbJ3ODJvsE=,roughtime.se:192.36.143.134:2002:0x8000000c:S3AzfZJ5CjSdkJ21ZJGbxqdYP/SoE8fXKY0+aicsehI=,txryan:149.56.214.17:2002:1:iBVjxg/1j7y1+kQUTBYdTabxCppesU/07D4PMDJk2WA=
MGR_TIME_SERVERS :=
# Artifact storage of the manager (docs/SHARED_RUNTIME.md §5): its untyped is 2^STORE_BITS bytes.
# 28 (256 MiB) holds the two shared runtimes and ~90 MiB of apps; the hackathon image is 31 (2 GiB:
# 300 apps, their redeploys and ten apps with an engine of their own). Under QEMU 31 needs
# QEMU_MEM=4G or more (make run sets 6G for it unless QEMU_MEM is given).
STORE_BITS ?= 28
ifeq ($(filter $(STORE_BITS),28 29 30 31 32),)
  $(error STORE_BITS=$(STORE_BITS): use 28..32)
endif
OUT    := out/$(BOARD)-$(CONFIG)$(if $(filter-out 0x3f8,$(SPARK_COM_PORT)),-com$(SPARK_COM_PORT),)$(if $(filter 1,$(SPARK_B1)),-b1-fb$(SPARK_FB),)$(if $(filter-out 0,$(SPARK_B1_ROLE)),-role$(SPARK_B1_ROLE),)$(if $(filter net,$(SPARK_LINK)),$(if $(SPARK_FB),-fb$(SPARK_FB),)-net$(if $(filter 1,$(SPARK_LINK_TEST)),test,)$(if $(filter 1,$(SPARK_ALLOW_NO_IOMMU)),-noiommu-ok,)$(if $(filter 1,$(SPARK_GUARDIAN)),-guardian$(if $(filter 1,$(SPARK_STORAGE)),-store,),)$(if $(filter 1,$(SPARK_EDGE)),-edge$(if $(filter 1,$(SPARK_FETCH)),$(if $(filter 1,$(SPARK_FETCH_TEST)),-fetchtest,),-nofetch),),)$(if $(filter 1,$(SPARK_WDOG)),-wdog$(if $(filter 1,$(SPARK_WDOG_TEST)),test,),)
# The gateway link key (SPARK_LINK=net): 64 hex digits, mode 600, created if missing, never in git.
# The gateway gets the same file (SPARK_LINK_KEY=<file> spark-gw --cell remote link:HOST:PORT).
SPARK_LINK_KEY ?= $(OUT)/link.key
# The control channel's keys (docs/CONTROL_CHANNEL.md §3.5). SPARK_LINK_GW_PUB: a file with the gateway's public key
# (64 hex digits on a line - `spark-gw linkkey pub FILE` on the gateway's machine; a second line: its next key).
# The image then also answers the Noise KK handshake, with a static key of the node's own (SPARK_LINK_NODE_KEY, a
# key file like the others, created if missing); the node's public half is written to $(OUT)/link-node.pub - the
# gateway's SPARK_LINK_NODE_PUB. Empty: the image as it was, shared key only.
#   SPARK_LINK_GW_PUB=test   the emulator stand: a gateway key is made here too ($(OUT)/link-gw.key, link-gw.pub;
#                            scripts/netcheck.py hands both to the gateway). Never for an image that leaves the stand.
#   SPARK_LINK_SHARED=0      no shared key in the image (needs SPARK_LINK_GW_PUB): the last step of the rollout
SPARK_LINK_GW_PUB ?=
SPARK_LINK_NODE_KEY ?= $(OUT)/link-node.key
SPARK_LINK_SHARED ?= 1
# The guardian's copy (SPARK_GUARDIAN=1 SPARK_STORAGE=1; owner: foundation, docs/DATA_LINK.md §5.2 (2)): a key file
# as host N's FND_REPL_KEY_FILE (REPL_PSK, REPL_NODE_KEY, REPL_KEEPER_PUB; never in git) packed into guardian.elf's
# .fnd_repl_config by scripts/replcfg.py. Empty: no copy. The keeper is the gateway's (SPARK_REPL_LOCAL).
SPARK_REPL_KEY_FILE ?=
SPARK_REPL_STREAM ?= fnd-node
SPARK_REPL_POLICY ?= strict
SPARK_REPL_TIMEOUT_MS ?= 1000
SPARK_REPL_WINDOW ?= 4096
# The policy module in the guardian PD (DATA_LINK.md section 5.2 (3); owner: foundation). SPARK_POLICY=1 builds
# uno-policy for wasm32-wasip1 (rustup target add wasm32-wasip1), compiles it ahead of time for the PD's target
# (uno-policy-aot: the cells' engine settings, SSE3..SSE4.2) and embeds it in guardian.elf; SPARK_POLICY_ROOT_PUBKEY is
# the tickets' root public key (64 hex, `uno-ticket keygen`; public, not a secret) or @file (FND_ROOT_PUBKEY=... line).
# Without SPARK_POLICY the image has no module: vouch tickets only, fail closed.
SPARK_POLICY ?=
SPARK_POLICY_ROOT_PUBKEY ?=
SPARK_POLICY_REQUIRED ?= 1
SPARK_POLICY_SPACES ?= 0
SPARK_POLICY_MEMORY_MIB ?= 0
ifneq ($(SPARK_POLICY),)
  ifeq ($(SPARK_POLICY_ROOT_PUBKEY),)
    $(error SPARK_POLICY=1 needs SPARK_POLICY_ROOT_PUBKEY=<64 hex or @file> (the tickets' root public key))
  endif
  POLICY_CWASM := $(abspath $(OUT)/uno_policy.cwasm)
  GUARDIAN_FEATURES := --features policy
endif
LD     := $(ROOT)/tools/ld.lld
NM     := $(ROOT)/tools/llvm-nm
export CARGO_TARGET_DIR := $(ROOT)/target-cells

ifeq ($(BOARD),x86_64_generic)
  ARCH := x86_64
  CC := clang -target x86_64-none-elf
  CFLAGS_ARCH := -march=x86-64 -mtune=generic -mno-red-zone
  RUST_TARGET := x86_64-unknown-none
else
  ARCH := aarch64
  CC := clang -target aarch64-none-elf
  CFLAGS_ARCH := -mstrict-align
  RUST_TARGET := aarch64-unknown-none
endif

comma := ,
CFLAGS := -nostdlib -ffreestanding -fno-pic -fno-stack-protector -O2 -Wall -Wextra -Werror \
          -Wno-unused-function -Iinclude -I../cells/manager -I$(BOARD_DIR)/include $(CFLAGS_ARCH)
ifeq ($(filter $(SPARK_COM_PORT),0x3f8 0x2f8 0x3e8 0x2e8),)
  $(error SPARK_COM_PORT=$(SPARK_COM_PORT): use 0x3f8 (COM1), 0x2f8 (COM2), 0x3e8 or 0x2e8)
endif
ifeq ($(ARCH),x86_64)
  COM_ARG := $(SPARK_COM_PORT)
else ifneq ($(SPARK_COM_PORT),0x3f8)
  $(error SPARK_COM_PORT is x86_64-only)
endif

ifeq ($(SPARK_B1),1)
  ifneq ($(ARCH),x86_64)
    $(error SPARK_B1 is x86_64-only)
  endif
  ifeq ($(SPARK_FB)$(SPARK_B1_MODULE),$(SPARK_FB))
    $(error SPARK_B1=1 needs SPARK_FB=<framebuffer address> and SPARK_B1_MODULE=<bench .cwasm>)
  endif
  B1_CFLAGS := -DSPARK_B1=1 -DSPARK_B1_ROLE=$(SPARK_B1_ROLE) -DSPARK_FB=$(SPARK_FB) -DSPARK_B1_PAGE_HOLD_MS=$(SPARK_B1_PAGE_HOLD_MS)ull \
               -DSPARK_B1_FINAL_HOLD_MS=$(SPARK_B1_FINAL_HOLD_MS)ull '-DSPARK_VARIANT="$(SPARK_VARIANT)"'
  B1_FEATURE := hwbench
  B1_SYS := b1=$(SPARK_FB),$(shell echo $$(( 4096 * 768 )))
  B1_IMAGES := $(OUT)/b1wdog.elf $(OUT)/module.cwasm
else
  # a gateway image: the broker PD stands between the transport and the manager
  BROKER_IMAGES := $(OUT)/broker.elf
endif

ifeq ($(filter $(SPARK_LINK),serial net),)
  $(error SPARK_LINK=$(SPARK_LINK): use serial or net)
endif
ifeq ($(SPARK_LINK),net)
  ifneq ($(ARCH)$(SPARK_B1),x86_640)
    $(error SPARK_LINK=net is x86_64-only and not for batch images)
  endif
  # netlog PD: owner of the NIC; TCP port SPARK_LINK_PORT is the broker's
  NET_BUILD := $(OUT)
  SPARK_NET_FWD := $(SPARK_LINK_PORT)
  SPARK_NET_PEER := $(SPARK_LINK_PEER)
  NET_SYS = net=$(NET_CFG)
  NET_IMAGES := $(OUT)/netlog.elf
  ifeq ($(SPARK_EDGE),1)
    SPARK_NET_PUB := 443
    SPARK_NET_PUB_HTTP := 80
    NET_IMAGES += $(OUT)/edge.elf
    EDGE_SYS := edge=1 edge_heap_mib=$(SPARK_EDGE_HEAP_MIB)
    ifeq ($(SPARK_FETCH),1)
      SPARK_NET_FETCH := 1
      SPARK_NET_FETCH_DNS ?= 10.0.2.3
      SPARK_NET_FETCH_TIME := $(SPARK_TIME_SERVERS)
      MGR_TIME_SERVERS := $(SPARK_TIME_SERVERS)
      NET_IMAGES += $(OUT)/fetch.elf
      EDGE_SYS += fetch=1
      ifeq ($(SPARK_FETCH_TEST),1)
        # TESTS ONLY (fetch/fetchcheck.py): the stand behind slirp - resolver, HTTP on 80, HTTPS on 443, TLS-1.2-only on 8443, CBC-only on 8080
        SPARK_NET_FETCH_DNS := 10.0.2.2
        SPARK_NET_FETCH_DEV_ALLOW := 10.0.2.2:80,10.0.2.2:443,10.0.2.2:8443,10.0.2.2:8080
        # SPARK_FETCH_TEST_PORT_SHIFT=N: that stand at port + N, its resolver at 53 + N (a host without root, where
        # 53/80/443 are not a user's); fetch/fetchcheck.py reads N from netlog.json
        SPARK_NET_FETCH_DEV_SHIFT := $(SPARK_FETCH_TEST_PORT_SHIFT)
        SPARK_FETCH_TEST_CA := $(OUT)/fetchtest/ca.der
      endif
    endif
  else ifeq ($(SPARK_FETCH),1)
    $(error SPARK_FETCH=1 needs SPARK_EDGE=1 (the fetch PD serves the entry's requests))
  endif
  MGR_NET_CFLAGS := -DSPARK_NET=1 -I../netlog $(if $(SPARK_FB),-DSPARK_FB=$(SPARK_FB) '-DSPARK_VARIANT="$(SPARK_VARIANT)"',) \
                    $(if $(filter 1,$(SPARK_ALLOW_NO_IOMMU)),-DSPARK_ALLOW_NO_IOMMU=1,)
  NET_FB_SYS := $(if $(SPARK_FB),fb=$(SPARK_FB)$(comma)$(shell echo $$(( 4096 * 768 ))),)
  BROKER_FEATURES := --features net$(if $(filter 1,$(SPARK_LINK_TEST)),$(comma)linktest,)
  ifeq ($(SPARK_GUARDIAN),1)
    GUARDIAN_IMAGES := $(OUT)/guardian.elf
    GUARDIAN_SYS := guardian=1
    ifeq ($(SPARK_STORAGE),1)
      BLK_DIR := $(OUT)/blk
      STORAGE_IMAGES := $(BLK_DIR)/fragment.xml
      STORAGE_SYS := blk=$(BLK_DIR)
      STORAGE_SEARCH := --search-path blk
    endif
  else ifeq ($(SPARK_STORAGE),1)
    $(error SPARK_STORAGE=1 needs SPARK_GUARDIAN=1 (the Storage PD serves the guardian PD))
  endif
  ifeq ($(SPARK_LINK_SHARED),1)
    LINK_KEY := $(abspath $(SPARK_LINK_KEY))
    LINK_KEY_ARG := $(LINK_KEY)
  else ifeq ($(SPARK_LINK_GW_PUB),)
    $(error SPARK_LINK_SHARED=0 needs SPARK_LINK_GW_PUB (an image without any link key lets no gateway in))
  else
    LINK_KEY :=
    LINK_KEY_ARG := -
  endif
  ifneq ($(SPARK_LINK_GW_PUB),)
    LINK_NODE_KEY := $(abspath $(SPARK_LINK_NODE_KEY))
    LINK_GW_PUB := $(abspath $(if $(filter test,$(SPARK_LINK_GW_PUB)),$(OUT)/link-gw.pub,$(SPARK_LINK_GW_PUB)))
    LINK_KK_ARGS := node=$(LINK_NODE_KEY) gw=$(LINK_GW_PUB)
    LINK_KK_DEPS := $(LINK_NODE_KEY) $(LINK_GW_PUB) $(abspath $(OUT)/link-node.pub)
  endif
  # lwIP as shipped in the sDDF tree (BSD-3-Clause), unmodified: the TCP/IPv4 core only
  LWIP := $(SPARK_SDDF)/network/ipstacks/lwip/src
  LWIP_SRCS := core/init.c core/def.c core/inet_chksum.c core/ip.c core/mem.c core/memp.c core/netif.c core/pbuf.c \
               core/tcp.c core/tcp_in.c core/tcp_out.c core/timeouts.c core/ipv4/ip4.c core/ipv4/ip4_addr.c
  BKOBJ := $(OUT)/broker-obj
  BROKER_NET_OBJS := $(BKOBJ)/net.o $(BKOBJ)/sha256.o $(patsubst %.c,$(BKOBJ)/lwip/%.o,$(LWIP_SRCS))
  BROKER_INC := -Ibroker/lwip -Ibroker/libc -I$(LWIP)/include -I../netlog -I$(BKOBJ)
endif

.PHONY: all run clean cell manager broker broker-test FORCE
all: $(OUT)/loader.img

ifeq ($(SPARK_LINK),net)
  # Who resets the machine (netlog/netcfg.py reset=): netlog through 0xcf9 (own). The NVMe driver of SPARK_STORAGE=1 reads
  # its PCI configuration space from its ECAM page (foundation/nvme patch 0009, SPARK_NVME_ECAM), so it holds no ports and
  # 0xcf9 stays netlog's; a driver built on the legacy ports [0xcf8,0xcfc) instead needs reset=kbd (netlog through the 8042,
  # port 0x64), and gen_system.py insists on it when the fragment has those ports.
  SPARK_NET_RESET ?= own
  include ../netlog/netlog.mk
endif

# --- cell program: spark-core runtime in a dynamically created PD -------------------------------
# The cell runtime runs core modules and components (JS on StarlingMonkey, Python on CPython).
cell: FORCE
	scripts/vendor-wasmtime.sh
	cd cell && cargo build --release --target $(RUST_TARGET) --features component$(if $(B1_FEATURE),$(comma)$(B1_FEATURE),)

$(OUT)/cell.elf: cell ../cells/cell/crt0_$(ARCH).S cell/sel4_shim.c ../cells/cell/cell.ld
	mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c ../cells/cell/crt0_$(ARCH).S -o $(OUT)/cell_crt0.o
	$(CC) $(CFLAGS) -c cell/sel4_shim.c -o $(OUT)/cell_shim.o
	$(LD) --gc-sections -T ../cells/cell/cell.ld $(OUT)/cell_crt0.o $(OUT)/cell_shim.o \
	    $(CARGO_TARGET_DIR)/$(RUST_TARGET)/release/libspark_cell.a -o $@

# --- manager/broker PD ---------------------------------------------------------------------------
# The public keys whose signatures the manager accepts on artifacts are baked into it
# (docs/ARTIFACT_SIGNING.md §3). Default: the TEST keyset of this tree, made on first use; a
# production image names its own keyset and sets SPARK_SIGN_PROD=1 (a test key then fails the build).
SIGN_KEYS := $(abspath $(or $(SPARK_SIGN_PUBKEYS),$(ROOT)/build/sign/trusted.keys))
$(ROOT)/build/sign/trusted.keys:
	env -u CARGO_TARGET_DIR $(MAKE) -C $(ROOT) sign-keys

manager: FORCE $(SIGN_KEYS)
	cd manager && SPARK_SIGN_PUBKEYS=$(SIGN_KEYS) SPARK_TIME_SERVERS='$(MGR_TIME_SERVERS)' cargo build --release --target $(RUST_TARGET) $(if $(B1_FEATURE),--features $(B1_FEATURE),)

$(OUT)/manager.elf: manager manager/engine.c manager/region.h manager/jmp.S include/spark_cell_abi.h ../cells/manager/arch.h
	mkdir -p $(OUT)
	$(CC) $(CFLAGS) -I../netlog $(if $(COM_ARG),-DSPARK_COM_PORT=$(COM_ARG)) $(B1_CFLAGS) $(MGR_NET_CFLAGS) $(MGR_WDOG_CFLAGS) -DSYS_UT_BITS=$(STORE_BITS) -c manager/engine.c -o $(OUT)/engine.o
	$(CC) $(CFLAGS) -c manager/jmp.S -o $(OUT)/jmp.o
	$(LD) --gc-sections -L$(BOARD_DIR)/lib $(OUT)/engine.o $(OUT)/jmp.o \
	    $(CARGO_TARGET_DIR)/$(RUST_TARGET)/release/libspark_manager.a -lmicrokit -Tmicrokit.ld -o $@

# --- broker PD: transport + frame parsing, no rights over cells -------------------------------------
broker: FORCE
	cd broker && cargo build --release --target $(RUST_TARGET) $(BROKER_FEATURES)

$(OUT)/broker.elf: broker broker/broker.c $(BROKER_NET_OBJS)
	mkdir -p $(OUT)
	$(CC) $(CFLAGS) $(if $(COM_ARG),-DSPARK_COM_PORT=$(COM_ARG)) $(if $(filter net,$(SPARK_LINK)),-DSPARK_LINK_NET=1) \
	    -c broker/broker.c -o $(OUT)/broker.o
	$(LD) --gc-sections -L$(BOARD_DIR)/lib $(OUT)/broker.o $(BROKER_NET_OBJS) \
	    $(CARGO_TARGET_DIR)/$(RUST_TARGET)/release/libspark_broker.a -lmicrokit -Tmicrokit.ld -o $@
ifeq ($(SPARK_LINK),net)
	# the broker's copy of its initial state (broker.c first_state) must hold all its writable memory
	$(NM) $@ | python3 -I -c 'import sys; s = {l.split()[2]: int(l.split()[0], 16) for l in sys.stdin if len(l.split()) == 3}; n = s["_bss_end"] - s["__data_rel_ro_start"]; sys.exit("broker.elf: %d bytes of data and .bss do not fit bk_snap (BK_SNAP_SIZE in broker/broker.c)" % n if n + 24 > 0x400000 else 0)'
endif

ifeq ($(SPARK_LINK),net)
# network transport of the broker: our glue (warnings are errors) and lwIP (its own code style: not ours to lint)
ifneq ($(LINK_KEY),)
$(LINK_KEY):
	python3 -I ../netlog/netcfg.py key $@
endif

ifneq ($(SPARK_LINK_GW_PUB),)
$(LINK_NODE_KEY):
	python3 -I ../netlog/netcfg.py key $@

# the node's public key, for the gateway (not a secret)
$(abspath $(OUT)/link-node.pub): $(LINK_NODE_KEY) ../netlog/netcfg.py
	python3 -I ../netlog/netcfg.py pub $(LINK_NODE_KEY) > $@.tmp && mv $@.tmp $@

ifeq ($(SPARK_LINK_GW_PUB),test)
# the emulator stand's gateway key: made next to the image, where netcheck.py finds it
$(abspath $(OUT)/link-gw.key):
	python3 -I ../netlog/netcfg.py key $@

$(LINK_GW_PUB): $(abspath $(OUT)/link-gw.key) ../netlog/netcfg.py
	python3 -I ../netlog/netcfg.py pub $< > $@.tmp && mv $@.tmp $@
endif
endif

# which key files this build directory was last built with: another file (even an older one) rebuilds the header
$(BKOBJ)/link_key.path: FORCE
	@mkdir -p $(BKOBJ)
	@echo '$(LINK_KEY_ARG) $(LINK_KK_ARGS)' | cmp -s - $@ || echo '$(LINK_KEY_ARG) $(LINK_KK_ARGS)' > $@

# holds the link keys, like netlog_cfg.h holds the console's: owner-only, in the build directory
$(BKOBJ)/link_cfg.h: $(NET_CFG) $(LINK_KEY) $(LINK_KK_DEPS) $(BKOBJ)/link_key.path $(NET_KEY) ../netlog/netcfg.py
	@mkdir -p $(BKOBJ)
	umask 077 && python3 -I ../netlog/netcfg.py link-header $(NET_CFG) $(LINK_KEY_ARG) $(LINK_KK_ARGS) > $@.tmp && mv $@.tmp $@

$(BKOBJ)/net.o: broker/net.c $(BKOBJ)/link_cfg.h $(wildcard broker/lwip/*.h broker/lwip/arch/*.h broker/libc/*.h ../netlog/*.h)
	$(CC) $(CFLAGS) $(BROKER_INC) -c $< -o $@

$(BKOBJ)/sha256.o: ../netlog/sha256.c ../netlog/sha256.h
	@mkdir -p $(BKOBJ)
	$(CC) $(CFLAGS) -Ibroker/libc -I../netlog -c $< -o $@

$(BKOBJ)/lwip/%.o: $(LWIP)/%.c broker/lwip/lwipopts.h broker/lwip/arch/cc.h broker/lwip/bk_hooks.h
	@mkdir -p $(dir $@)
	$(CC) $(filter-out -Werror -Wextra -I../cells/manager -Iinclude,$(CFLAGS)) $(BROKER_INC) -c $< -o $@

# Host test of the broker's network half (broker/tests/test_net.c): net.c and lwIP as configured for the PD,
# under ASan + UBSan, between an honest and a hostile peer. Twice: lwIP's pools as in the PD, and every lwIP
# object a malloc of its own.   make -C cell-system BOARD=x86_64_generic SPARK_LINK=net broker-test
HOST_CC ?= clang
BKTEST := out/broker-test
BKTEST_FLAGS := -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer \
                -Ibroker/tests/stub -Ibroker/lwip -I$(LWIP)/include -I../netlog -I../cells/manager
broker-test:
	@mkdir -p $(BKTEST)
	@for v in pools malloc; do \
	    d=; [ $$v = pools ] || d=-DBK_HOST_TEST_MALLOC; \
	    $(HOST_CC) $(BKTEST_FLAGS) $$d -Wall -Wextra -Werror -Dstrncmp=bk_strncmp -Datoi=bk_atoi -c broker/net.c -o $(BKTEST)/net-$$v.o && \
	    $(HOST_CC) $(BKTEST_FLAGS) $$d -Wall -Wextra -Werror -c broker/tests/test_net.c -o $(BKTEST)/test_net-$$v.o && \
	    $(HOST_CC) $(BKTEST_FLAGS) $$d -w $(BKTEST)/net-$$v.o $(BKTEST)/test_net-$$v.o ../netlog/sha256.c \
	        $(addprefix $(LWIP)/,$(LWIP_SRCS)) -o $(BKTEST)/test_net-$$v && \
	    echo "== lwIP memory: $$v" && $(BKTEST)/test_net-$$v || exit 1; \
	done
endif

# --- edge PD (docs/EDGE_CELLS.md): the rules of edge/Makefile, with this image's netlog configuration ------
ifeq ($(SPARK_EDGE),1)
EDGE_TGT ?= $(HOME)/.cache/spark-tls-target
EDGE_LIB := $(EDGE_TGT)/x86_64-unknown-none/release/libspark_edge_pd.a
# The apps' domain and the certificate's names (`*.D`, `D`); the gateway's SPARK_DOMAIN must match.
SPARK_EDGE_DOMAIN ?= spark.test
edge-lib: FORCE
	@echo '$(SPARK_EDGE_DOMAIN)' | grep -Eqx '([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]' || { echo 'SPARK_EDGE_DOMAIN=$(SPARK_EDGE_DOMAIN): not a lowercase domain name'; exit 1; }
	@echo '$(SPARK_EDGE_SOCKETS) $(SPARK_EDGE_HEAP_MIB)' | grep -Eqx '[0-9]+ [0-9]+' && [ $(SPARK_EDGE_SOCKETS) -ge 16 ] && [ $(SPARK_EDGE_SOCKETS) -le 1024 ] || { echo 'SPARK_EDGE_SOCKETS=$(SPARK_EDGE_SOCKETS): use 16..1024'; exit 1; }
	@echo 'edge PD: $(SPARK_EDGE_SOCKETS) sockets, heap $(SPARK_EDGE_HEAP_MIB) MiB$(if $(SPARK_EDGE_TEST_IP_CONNS), - TEST IMAGE: $(SPARK_EDGE_TEST_IP_CONNS) connections a client address,)'
	cd ../edge/pd/rs && SPARK_EDGE_DOMAIN='$(SPARK_EDGE_DOMAIN)' SPARK_EDGE_SOCKETS='$(SPARK_EDGE_SOCKETS)' SPARK_EDGE_TEST_IP_CONNS='$(SPARK_EDGE_TEST_IP_CONNS)' \
	    CARGO_TARGET_DIR=$(EDGE_TGT) cargo build --release --target x86_64-unknown-none

$(EDGE_LIB): edge-lib

$(OUT)/edge_cfg.h: $(NET_CFG)
	python3 -I -c 'import json,sys,ipaddress as a; c=json.load(open(sys.argv[1])); print("#define EDGE_IP %#xu\n#define EDGE_PREFIX %su\n#define EDGE_GW %#xu\n#define EDGE_PORT %su\n#define EDGE_HTTP_PORT %su" % (int(a.IPv4Address(c["ip"])), c["prefix"], int(a.IPv4Address(c["gw"])), c["pub"], c.get("pub_http") or 0))' $< > $@

$(OUT)/edge.o: ../edge/pd/edge.c $(OUT)/edge_cfg.h
	clang -target x86_64-linux-gnu -nostdlib -ffreestanding -O2 -Wall -Wextra -Werror -march=x86-64 -mtune=generic -mno-red-zone \
	    -I$(BOARD_DIR)/include -I../cells/manager -I$(OUT) -c $< -o $@

$(OUT)/edge.elf: $(OUT)/edge.o edge-lib
	$(LD) --gc-sections -L$(BOARD_DIR)/lib $(OUT)/edge.o $(EDGE_LIB) -lmicrokit -Tmicrokit.ld -o $@
endif

# --- fetch PD (docs/FETCH_NODE.md): fetch/pd, with this image's netlog configuration ---------------------
ifeq ($(SPARK_FETCH),1)
FETCH_TGT ?= $(HOME)/.cache/spark-fetch-pd-target
FETCH_LIB := $(FETCH_TGT)/x86_64-unknown-none/release/libspark_fetch_pd.a
SPARK_FETCH_TEST_CA ?=
fetch-lib: FORCE
	cd ../fetch/pd/rs && CARGO_TARGET_DIR=$(FETCH_TGT) cargo build --release --target x86_64-unknown-none

$(FETCH_LIB): fetch-lib

$(OUT)/fetch_cfg.h: $(NET_CFG) ../netlog/netcfg.py
	python3 -I ../netlog/netcfg.py fetch-header $(NET_CFG) > $@.tmp && mv $@.tmp $@

ifeq ($(SPARK_FETCH_TEST),1)
# TESTS ONLY: the stand's CA and server certificate (openssl), made once per image directory
$(SPARK_FETCH_TEST_CA):
	python3 -I ../fetch/fetchcheck.py ca $(dir $@)
endif

# The extra root CA of a test build as a C array; FT_CA_LEN 0 otherwise (rewritten only when it changes)
$(OUT)/fetch_ca.h: FORCE $(SPARK_FETCH_TEST_CA)
	@mkdir -p $(OUT)
	@python3 -I -c 'import sys; d = open(sys.argv[1], "rb").read() if sys.argv[1:] and sys.argv[1] else b""; print("/* Generated by cell-system/Makefile. TESTS ONLY when FT_CA_LEN != 0 (SPARK_FETCH_TEST=1). */\n#define FT_CA_LEN %du\nstatic const unsigned char ft_ca[%d] = { %s };" % (len(d), max(len(d), 1), ", ".join(str(x) for x in d) or "0"))' $(SPARK_FETCH_TEST_CA) > $@.tmp
	@cmp -s $@.tmp $@ && rm $@.tmp || mv $@.tmp $@

$(OUT)/fetch.o: ../fetch/pd/fetch.c $(OUT)/fetch_cfg.h $(OUT)/fetch_ca.h
	clang -target x86_64-linux-gnu -nostdlib -ffreestanding -O2 -Wall -Wextra -Werror -march=x86-64 -mtune=generic -mno-red-zone \
	    -I$(BOARD_DIR)/include -I$(OUT) -c $< -o $@

$(OUT)/fetch.elf: $(OUT)/fetch.o fetch-lib
	$(LD) --gc-sections -L$(BOARD_DIR)/lib $(OUT)/fetch.o $(FETCH_LIB) -lmicrokit -Tmicrokit.ld -o $@
endif

# --- guardian PD of the data service (SPARK_GUARDIAN=1; owner: foundation) -----------------------------
# The Rust staticlib (root workspace: crates/uno-guardian-pd) linked like the Storage PD of foundation/nvme:
# the same two-call shim (microkit_notify, microkit_dbg_puts) and libmicrokit. Knobs read by its build
# (option_env!, a bad value fails it; docs/DATA_MEMORY.md §5): SPARK_GUARDIAN_HISTORY_BUDGET (n/d of the room for
# the view, or MiB; unset: 1/8; 0/off: none, windows in entries as before) and
# SPARK_GUARDIAN_HISTORY_KV (a KV account's window; unset: by SPARK_GUARDIAN_HEAP_MIB — 16 under 1 GiB, else 64;
# 64 with the budget off).
$(OUT)/guardian.elf: FORCE ../foundation/nvme/fnd_storage_shim.c $(if $(SPARK_POLICY),$(OUT)/uno_policy.cwasm)
	mkdir -p $(OUT)
	cd $(ROOT) && $(if $(SPARK_POLICY),FND_POLICY_CWASM=$(POLICY_CWASM)) cargo build --release -p uno-guardian-pd --target $(RUST_TARGET) $(GUARDIAN_FEATURES)
	$(CC) $(CFLAGS) -c ../foundation/nvme/fnd_storage_shim.c -o $(OUT)/guardian_shim.o
	$(LD) --gc-sections -L$(BOARD_DIR)/lib $(OUT)/guardian_shim.o \
	    $(CARGO_TARGET_DIR)/$(RUST_TARGET)/release/libuno_guardian_pd.a -lmicrokit -Tmicrokit.ld -o $@
ifneq ($(SPARK_REPL_KEY_FILE),)
	@test -f '$(SPARK_REPL_KEY_FILE)' || { echo 'SPARK_REPL_KEY_FILE=$(SPARK_REPL_KEY_FILE): no such file'; exit 1; }
	umask 077 && python3 -I scripts/replcfg.py '$(SPARK_REPL_KEY_FILE)' stream=$(SPARK_REPL_STREAM) policy=$(SPARK_REPL_POLICY) \
	    timeout_ms=$(SPARK_REPL_TIMEOUT_MS) window=$(SPARK_REPL_WINDOW) > $(OUT)/repl_cfg.data
	$(ROOT)/tools/llvm-objcopy --update-section .fnd_repl_config=$(OUT)/repl_cfg.data $@
	chmod go-rwx $@ $(OUT)/repl_cfg.data   # the ELF holds the copy's keys now
endif
ifneq ($(SPARK_POLICY),)
	python3 -I scripts/policycfg.py '$(SPARK_POLICY_ROOT_PUBKEY)' required=$(SPARK_POLICY_REQUIRED) spaces=$(SPARK_POLICY_SPACES) \
	    memory_mib=$(SPARK_POLICY_MEMORY_MIB) > $(OUT)/policy_cfg.data
	$(ROOT)/tools/llvm-objcopy --update-section .fnd_policy_config=$(OUT)/policy_cfg.data $@
endif

# The policy module for the guardian PD: uno-policy as a wasm module, then the AOT artifact for the PD's target.
$(OUT)/uno_policy.cwasm: FORCE
	mkdir -p $(OUT)
	cd $(ROOT) && cargo rustc --release -p uno-policy --target wasm32-wasip1 --features module,predicates --crate-type cdylib
	cd $(ROOT) && cargo run --release -q -p uno-policy-host --bin uno-policy-aot -- \
	    $(CARGO_TARGET_DIR)/wasm32-wasip1/release/uno_policy.wasm $(POLICY_CWASM) --target $(RUST_TARGET)

# --- the guardian's disk: the Storage PD + the NVMe blk subsystem (SPARK_STORAGE=1; owner: foundation) ------------
# foundation/nvme builds them (its pinned, patched sDDF; sdfgen renders the system) and leaves the ELFs, their config
# sections and fragment.xml in $(OUT)/blk; gen_system.py splices the fragment in, microkit finds the ELFs there.
$(BLK_DIR)/fragment.xml: FORCE
	mkdir -p $(BLK_DIR)
	$(MAKE) -C ../foundation/nvme fragment FRAG_OUT=$(abspath $(BLK_DIR)) SDK=$(SDK) CONFIG=$(CONFIG) \
	    FND_DOMAIN=$(SPARK_NVME_DOMAIN) FND_NVME_BDF=$(SPARK_NVME_BDF) FND_NVME_BAR0=$(SPARK_NVME_BAR0) \
	    FND_PARTITION_NAME='$(SPARK_NVME_PARTITION)' FND_META_EXTRA='--pci-ecam $(SPARK_NVME_ECAM)' \
	    FND_SEG_BLOCKS=$(SPARK_FND_SEG_BLOCKS) FND_MIRROR_BLOCKS=$(SPARK_FND_MIRROR_BLOCKS)

# --- hardware batch 1: the watchdog PD of the cells spike and the bench module ---------------------
$(OUT)/b1wdog.elf: ../cells/manager/b1wdog.c ../cells/manager/b1.h ../cells/manager/b1_fields.def ../cells/manager/fbcon.h
	mkdir -p $(OUT)
	$(CC) $(CFLAGS) $(B1_CFLAGS) -c ../cells/manager/b1wdog.c -o $(OUT)/b1wdog.o
	$(LD) -L$(BOARD_DIR)/lib $(OUT)/b1wdog.o -lmicrokit -Tmicrokit.ld -o $@

$(OUT)/module.cwasm: $(SPARK_B1_MODULE)
	mkdir -p $(OUT)
	cp $(SPARK_B1_MODULE) $@

# The demo node (docs/DEMO_NODE.md section 2.2): SPARK_DEMO_PACK=FILE (tools: spark-demo-pack) - the apps of a node
# without a gateway, a prefilled read-only region of the manager (gen_system.py pack=, manager/src/pack.rs).
ifneq ($(SPARK_DEMO_PACK),)
DEMO_SYS := pack=demo.pack
DEMO_IMAGES := $(OUT)/demo.pack
# by content, not by time: an older pack given after a newer one (another build in the same directory) must replace it
$(OUT)/demo.pack: $(SPARK_DEMO_PACK) FORCE
	mkdir -p $(OUT)
	cmp -s $(SPARK_DEMO_PACK) $@ || cp $(SPARK_DEMO_PACK) $@
endif

# The node's watchdog (docs/DEMO_NODE.md §2.5; uno-vmm docs/DEMO_NODE_WATCHDOG.md §2): SPARK_WDOG=1 adds the PD wdog
# (wdog/, a copy of uno-vmm node/tco-watchdog eecee34 + 3111c06, P0-3) on the chipset's TCO timer; the manager is its client on its
# channel 56: alive while the edge's status lines come (engine.c console_poll), healthy once after the boot pack.
# SPARK_WDOG_TCO = PMBASE + 0x60: 0x460 on the demo node's hardware, 0x660 on QEMU q35 (run it with -global ICH9-LPC.noreboot=false).
# 0x70 is the manager's (its clock) and 0xcf9 netlog's: wdog has neither (--no-cmos, --no-cfg-ioport).
# SPARK_WDOG_TEST=1: the manager's feeding limits made short (engine.c, before wdog_tick) for the emulator's reset
# checks (docs/DEMO_NODE.md §2.8); its own directory, ...-wdogtest; never an image for the hardware.
SPARK_WDOG ?= 0
SPARK_WDOG_TEST ?= 0
SPARK_WDOG_TCO ?= 0x660
ifeq ($(SPARK_WDOG),1)
  ifneq ($(SPARK_EDGE),1)
    $(error SPARK_WDOG=1 needs SPARK_EDGE=1: the edge's status lines are the manager's alive)
  endif
WDOG_SYS := wdog=$(OUT)/wdog_fragment.xml
WDOG_IMAGES := $(OUT)/wdog.elf
MGR_WDOG_CFLAGS := -DSPARK_WDOG=1 -DSPARK_WDOG_TEST=$(if $(filter 1,$(SPARK_WDOG_TEST)),1,0)
$(OUT)/wdog.elf: wdog/wdog.c wdog/tco.c wdog/tco.h wdog/wdog_if.h wdog/wdog_config.h wdog/wdog_print.h wdog/wdog_cfg.py FORCE
	mkdir -p $(OUT)
	python3 -I wdog/wdog_cfg.py --client cellmgr --client-id 56 --tco-base $(SPARK_WDOG_TCO) --no-cmos --no-cfg-ioport --out $(OUT)
	$(CC) $(CFLAGS) -DWDOG_NO_SDDF -Wno-unused-parameter -Iwdog -c wdog/wdog.c -o $(OUT)/wdog.o
	$(CC) $(CFLAGS) -DWDOG_NO_SDDF -Wno-unused-parameter -Iwdog -c wdog/tco.c -o $(OUT)/wdog_tco.o
	$(LD) -L$(BOARD_DIR)/lib $(OUT)/wdog.o $(OUT)/wdog_tco.o -lmicrokit -Tmicrokit.ld -o $(OUT)/wdog.raw.elf
	$(ROOT)/tools/llvm-objcopy --update-section .wdog_config=$(OUT)/wdog_config.data $(OUT)/wdog.raw.elf $@
endif

$(OUT)/loader.img: $(OUT)/manager.elf $(OUT)/cell.elf $(BROKER_IMAGES) $(B1_IMAGES) $(NET_IMAGES) $(GUARDIAN_IMAGES) $(STORAGE_IMAGES) $(DEMO_IMAGES) $(WDOG_IMAGES) gen_system.py $(SDK)/bin/microkit
	python3 -I gen_system.py $(ARCH) $(COM_ARG) store=$(STORE_BITS) $(B1_SYS) $(NET_SYS) $(NET_FB_SYS) $(GUARDIAN_SYS) $(STORAGE_SYS) $(EDGE_SYS) $(DEMO_SYS) $(WDOG_SYS) > $(OUT)/cells-system.system
	cd $(OUT) && MICROKIT_SDK=$(SDK) $(SDK)/bin/microkit cells-system.system --search-path . $(STORAGE_SEARCH) \
	    --board $(BOARD) --config $(CONFIG) -o loader.img -r report.txt
ifeq ($(SPARK_LINK),net)
	chmod go-rwx $(OUT) $(OUT)/loader.img   # the image holds the link key and the console key
endif
ifeq ($(ARCH),x86_64)
	cp $(BOARD_DIR)/elf/sel4_32.elf $(OUT)/sel4_32.elf
endif

run: all
	$(if $(filter 31 32,$(STORE_BITS)),QEMU_MEM=$${QEMU_MEM:-6G}) scripts/run-qemu.sh $(OUT) $(ARCH) $(PORT)

clean:
	rm -rf out $(CARGO_TARGET_DIR)/$(RUST_TARGET)/release/libspark_cell.a $(CARGO_TARGET_DIR)/$(RUST_TARGET)/release/libspark_manager.a \
	    $(CARGO_TARGET_DIR)/$(RUST_TARGET)/release/libspark_broker.a

# --- host checks of the manager without the SDK (docs/SHARED_RUNTIME.md §5) ------------------------
# region-test: the region bookkeeping (manager/region.h) through the hackathon's numbers;
# engine-check: engine.c compiles (-fsyntax-only) against host stand-ins of the seL4/Microkit names.
region-test:
	@mkdir -p out/host
	$(HOST_CC_PLAIN) -O1 -g -Wall -Wextra -Werror manager/hostcheck/test_region.c -o out/host/test_region
	out/host/test_region
engine-check:
	$(HOST_CC_PLAIN) -fsyntax-only -ffreestanding -Wall -Wextra -Werror -Wno-unused-function -DSYS_UT_BITS=$(STORE_BITS) \
	    -Imanager/hostcheck -Iinclude -I../cells/manager -I../netlog manager/engine.c && echo "engine-check: ok (STORE_BITS=$(STORE_BITS))"
# wait-test: the manager's two waits (eng_broker_wait_until, eng_cell_run) with a scripted kernel —
# a cell's fault that comes while the manager waits for the rings is answered (GAPS D4, 11.11).
wait-test:
	@mkdir -p out/host
	$(HOST_CC_PLAIN) -O1 -g -Wall -Wextra -Werror -Wno-unused-function -Wno-clobbered -DSYS_UT_BITS=$(STORE_BITS) \
	    -Imanager/hostcheck -Iinclude -I../cells/manager -I../netlog manager/hostcheck/test_wait.c -o out/host/test_wait \
	    -no-pie -Wl,--unresolved-symbols=ignore-all
	out/host/test_wait
# wdog-test: engine.c watchdog + maintenance CMOS transitions with mocked I/O ports and wdog ppcalls
# (maintenance before healthy keeps CMOS 0x5a for GRUB -> Ubuntu; single CMOS readback miss retries).
wdog-test:
	@mkdir -p out/host
	$(HOST_CC_PLAIN) -O1 -g -Wall -Wextra -Werror -Wno-unused-function -Wno-clobbered -DSYS_UT_BITS=$(STORE_BITS) \
	    -Imanager/hostcheck -Iinclude -I../cells/manager -I../netlog manager/hostcheck/test_wdog.c -o out/host/test_wdog \
	    -no-pie -Wl,--unresolved-symbols=ignore-all
	out/host/test_wdog
HOST_CC_PLAIN ?= cc
.PHONY: region-test engine-check wait-test wdog-test
