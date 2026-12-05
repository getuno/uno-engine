# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Spark S0 build. Usage:
#   source env.sh && make CONFIG=debug        (or CONFIG=release)
#   make run CONFIG=release
#   make check-all | make check-fast     every suite, built from a clean tree, with a PASS/FAIL table
#                                        (scripts/check-all.sh; SETUP.md)
# Host-dependent paths (toolchains on macOS / on Linux): scripts/host.mk.
include scripts/host.mk
CONFIG ?= debug
BOARD  ?= qemu_virt_aarch64
SDK    ?= $(or $(MICROKIT_SDK),$(SPARK_MICROKIT_SDK))
BOARD_DIR := $(SDK)/board/$(BOARD)/$(CONFIG)
BUILD  := build/$(BOARD)-$(CONFIG)
ifeq ($(BOARD),x86_64_generic)
  RUST_TARGET ?= x86_64-unknown-none
  # TSC frequency for the PD's clock, provided by the CapDL initialiser from bootinfo
  ARCH_MR  := <memory_region name="tsc" prefill_bootinfo="x86_tsc_freq" />
  ARCH_MAP := <map mr="tsc" vaddr="0x60000000" perms="r" setvar_vaddr="tsc_info_base" />
  RUN = scripts/run-qemu-x86.sh $(BUILD)
else
  RUST_TARGET ?= aarch64-unknown-none
  ARCH_MR  :=
  ARCH_MAP :=
  RUN = scripts/run-qemu.sh $(BUILD)/loader.img
endif
GUEST_WASM := guest/hello/target/wasm32-unknown-unknown/release/spark_guest_hello.wasm
PD_LIB := target/$(RUST_TARGET)/release/libspark_pd.a
# RUNTIME=wasmi (interpreter only) or RUNTIME=wasmtime (wasmi suite + wasmtime AOT suite)
RUNTIME ?= wasmi
WASMTIME_CLI ?= $(SPARK_WASMTIME_CLI)
# Must match spark_core::wt::engine(): no signals, no virtual memory tricks.
WT_FLAGS := --target $(RUST_TARGET) -O signals-based-traps=n -O memory-reservation=0 \
            -O memory-guard-size=0 -O memory-reservation-for-growth=0 \
            -O memory-init-cow=n -W concurrency-support=n -W threads=n -W shared-everything-threads=n -W component-model=n -W gc-support=n -W gc=n -W function-references=n -W exceptions=n -W stack-switching=n
ifeq ($(RUNTIME),wasmtime)
  PD_FEATURES := --features wasmtime
  BUILD := $(BUILD)-wasmtime
  CODE_MR  := <memory_region name="code" prefill_path="code.cwasm" page_size="0x1000" /><memory_region name="code_fuel" prefill_path="code_fuel.cwasm" page_size="0x1000" />
  CODE_MAP := <map mr="code" vaddr="0x50000000" perms="rx" setvar_vaddr="code_base" setvar_prefill_size="code_size" /><map mr="code_fuel" vaddr="0x58000000" perms="rx" setvar_vaddr="code_fuel_base" setvar_prefill_size="code_fuel_size" />
else
  PD_FEATURES :=
  CODE_MR  :=
  CODE_MAP :=
endif

ifneq ($(filter debug,$(CONFIG))$(filter x86_64_generic,$(BOARD)),)
  UART_MR  :=
  UART_MAP :=
else
  # Release kernel does not print: give the PD the PL011 UART directly.
  UART_MR  := <memory_region name="uart" size="0x1000" phys_addr="0x9000000" />
  UART_MAP := <map mr="uart" vaddr="0x20000000" perms="rw" cached="false" setvar_vaddr="uart_base" />
endif

.PHONY: all guest pd run clean sign-keys deploy-tool iommu-gate-check s1-guest s1-langs-guests s1-comp-guests FORCE \
        sel4-image check-all check-fast
all: $(BUILD)/loader.img

guest: FORCE
	cd guest/hello && cargo build --release

pd: FORCE
	cargo build --release -p spark-pd --target $(RUST_TARGET) $(PD_FEATURES)

$(BUILD)/runtime.elf: pd
	mkdir -p $(BUILD)
	ld.lld --gc-sections -L$(BOARD_DIR)/lib -T pd/spark.ld $(PD_LIB) -lmicrokit -o $@

$(BUILD)/spark.system: system/spark.system.in Makefile FORCE
	mkdir -p $(BUILD)
	sed -e 's|@UART_MR@|$(UART_MR)|' -e 's|@UART_MAP@|$(UART_MAP)|' \
	    -e 's|@CODE_MR@|$(CODE_MR)|' -e 's|@CODE_MAP@|$(CODE_MAP)|' \
	    -e 's|@ARCH_MR@|$(ARCH_MR)|' -e 's|@ARCH_MAP@|$(ARCH_MAP)|' $< > $@

$(BUILD)/loader.img: $(BUILD)/runtime.elf $(BUILD)/spark.system guest
	cp $(GUEST_WASM) $(BUILD)/module.wasm
ifeq ($(RUNTIME),wasmtime)
	$(WASMTIME_CLI) compile $(WT_FLAGS) $(GUEST_WASM) -o $(BUILD)/code.cwasm
	$(WASMTIME_CLI) compile $(WT_FLAGS) -W fuel=1 $(GUEST_WASM) -o $(BUILD)/code_fuel.cwasm
endif
	cd $(BUILD) && $(SDK)/bin/microkit spark.system --search-path . --board $(BOARD) --config $(CONFIG) -o loader.img -r report.txt

run: all
	$(RUN) 300 "BENCH total_since_reset_us"

clean:
	rm -rf build target guest/*/target

# Same suites natively on the host for comparison (wasmtime artifacts compiled for the host triple).
native: guest
	cargo build --release -p spark-native --features wasmtime
	mkdir -p build/native
	$(WASMTIME_CLI) compile $(subst --target $(RUST_TARGET),,$(WT_FLAGS)) $(GUEST_WASM) -o build/native/code.cwasm
	$(WASMTIME_CLI) compile $(subst --target $(RUST_TARGET),,$(WT_FLAGS)) -W fuel=1 $(GUEST_WASM) -o build/native/code_fuel.cwasm
	./target/release/spark-native $(GUEST_WASM) build/native/code.cwasm build/native/code_fuel.cwasm

# ---------------------------------------------------------------------------
# Network demo: sDDF virtio-net + lwIP client PD + Spark runtime PD (HTTP -> WASM -> HTTP)
#   source env.sh && make net && make net-test
NET_BUILD := $(abspath build/net)
HTTP_WASM := guest/http/target/wasm32-unknown-unknown/release/spark_guest_http.wasm
SDDF_DIR ?= $(SPARK_SDDF)
SDF_PYTHON ?= $(SPARK_SDF_PYTHON)

net: FORCE
	cd guest/http && cargo build --release
	mkdir -p $(NET_BUILD)
	$(WASMTIME_CLI) compile $(WT_FLAGS) $(HTTP_WASM) -o $(NET_BUILD)/http.cwasm
	SPARK_EMBED_CWASM=$(NET_BUILD)/http.cwasm cargo build --release -p spark-pd --target $(RUST_TARGET) --features net-service
	ld.lld --gc-sections -L$(SDK)/board/$(BOARD)/$(CONFIG)/lib -T pd/spark.ld $(PD_LIB) -lmicrokit -o $(NET_BUILD)/spark_runtime.elf
	$(MAKE) -C net BUILD_DIR=$(NET_BUILD) MICROKIT_SDK=$(SDK) MICROKIT_BOARD=$(BOARD) MICROKIT_CONFIG=$(CONFIG) \
	    SDDF=$(SDDF_DIR) PYTHON=$(SDF_PYTHON) TOOLCHAIN=clang

net-test: FORCE
	. scripts/qemu-lock.sh; python3 -I scripts/net-echo-test.py $(NET_BUILD)/loader.img "HTTP->WASM listening" 10.0.2.15 8080 "GET /?n=5000 HTTP/1.1\r\nHost: spark\r\n\r\n" 20

# --- Signed artifacts (docs/ARTIFACT_SIGNING.md): the suites' TEST signing key -------------------
# build/sign/test-signing.key (mode 600) and build/sign/trusted.keys, the keyset every build of this
# tree bakes in (gateway, native model, cell manager). Made once, outside git, kept if already there;
# `rm -rf build/sign` and the next build makes a new one. Never for a production image: that one is
# built with SPARK_SIGN_PUBKEYS=<its keyset> SPARK_SIGN_PROD=1, which refuses a test key.
sign-keys: FORCE
	cargo run -q -p spark-signer -- keygen build/sign

# --- S1: host functions + CPU metering in the native dev gateway (no seL4, no hardware) ---
# Guests build into their own target/ (the paths below), whatever CARGO_TARGET_DIR the
# workspace build uses (e.g. target-e2e).
S1_GUEST := guest/hostfns/target/wasm32-unknown-unknown/release/spark_guest_hostfns.wasm
# The deploy front (crates/spark-deploy, docs/DEPLOY_CHECK.md): every artifact a gateway loads is
# made by `spark-deploy build` — the deploy check (no start function), then the pinned compiler
# with the cell's engine flags. It has no option that skips the check.
DEPLOY = $(abspath $(or $(CARGO_TARGET_DIR),target))/debug/spark-deploy
deploy-tool: FORCE
	cargo build -q -p spark-deploy

s1-guest: deploy-tool FORCE
	cd guest/hostfns && CARGO_TARGET_DIR=target cargo build --release
	mkdir -p build/native
	cp $(S1_GUEST) build/native/hostfns.wasm
	$(DEPLOY) build build/native/hostfns.wasm -o build/native/hostfns.cwasm
	# Start-up fixtures (guest/start-loop): binaries for the deploy-check rows of the suites, and a
	# reactor with an endless _initialize (guest code: the deploy path accepts it).
	for g in start-loop nested-start heavy-start init-loop; do $(DEPLOY) wat2wasm guest/start-loop/$$g.wat build/native/$$g.wasm || exit 1; done
	$(DEPLOY) build build/native/init-loop.wasm -o build/native/init-loop.cwasm
	# TEST FIXTURE ONLY, around the deploy check: the module with an endless start function, compiled
	# with the bare compiler (`spark-deploy build` refuses it). The suites load it to prove that the
	# start-up allowance stops a start function that got through anyway. Nothing else may be built so.
	$(NATIVE_WT) build/native/start-loop.wasm -o build/native/unchecked-start-loop.cwasm

# --- S1 languages: Rust, C and Go guests over WASI preview 1 + ABI spark v1 (native dev gateway) ---
# Toolchains: Rust target wasm32-wasip1 (rustup), wasi-sdk in vendor/ and Go >= 1.24 (see SETUP.md).
WASI_SDK ?= $(SPARK_WASI_SDK)
GO ?= $(SPARK_GO)
NATIVE_WT = $(WASMTIME_CLI) compile $(subst --target $(RUST_TARGET),,$(WT_FLAGS)) -W epoch-interruption=y
# Go: no network, no toolchain switching, build cache inside build/ (cleaned with it).
GO_ENV := GOOS=wasip1 GOARCH=wasm GOTOOLCHAIN=local GOPROXY=off GOFLAGS=-mod=mod GOWORK=off GOCACHE=$(abspath build/gocache)

s1-langs-guests: deploy-tool FORCE
	mkdir -p build/native
	cd guest/rust-hello && CARGO_TARGET_DIR=target cargo build --release --target wasm32-wasip1
	cp guest/rust-hello/target/wasm32-wasip1/release/spark_guest_rust_hello.wasm build/native/rust-hello.wasm
	$(WASI_SDK)/bin/clang --target=wasm32-wasip1 -mexec-model=reactor -O2 -Wall -Wextra -Werror -Isdk/c \
	    -Wl,--strip-debug guest/c-hello/hello.c -o build/native/c-hello.wasm
	cd guest/go-hello && $(GO_ENV) $(GO) vet . github.com/getuno/uno-engine/spark/sdk/go/spark && \
	    $(GO_ENV) $(GO) build -buildmode=c-shared -trimpath -ldflags=-s -o $(abspath build/native/go-hello.wasm) .
	$(WASI_SDK)/bin/clang --target=wasm32-wasip1 -mexec-model=reactor -O2 -Isdk/c -DUNKNOWN_WASI guest/c-hello/reject.c -o build/native/reject-wasi.wasm
	$(WASI_SDK)/bin/clang --target=wasm32-wasip1 -mexec-model=reactor -O2 -Isdk/c -DENV_IMPORT -Wl,--allow-undefined \
	    guest/c-hello/reject.c -o build/native/reject-env.wasm
	$(WASI_SDK)/bin/clang --target=wasm32-wasip1 -O2 -Isdk/c -DCOMMAND guest/c-hello/reject.c -o build/native/reject-command.wasm
	for g in rust-hello c-hello go-hello reject-wasi reject-env reject-command; do \
	    $(DEPLOY) build build/native/$$g.wasm -o build/native/$$g.cwasm || exit 1; done

# --- S1 components: JS (componentize-js / StarlingMonkey) and Python (componentize-py / CPython)
# over WASI 0.2 + uno:spark, plus the Javy (QuickJS) baseline on the core path. docs/COMPONENTS.md.
# Toolchains (SETUP.md): tools/js/node_modules (npm ci --ignore-scripts), vendor/py-comp, vendor/javy.
COMP_DIR := build/comp
PY_COMP ?= $(SPARK_PY_COMP)/bin/componentize-py
JAVY ?= $(SPARK_JAVY)
NODE ?= $(SPARK_NODE)
# CPython 3.14 for tools/py/build.py (bytecode for the component's CPython 3.14)
PY314 ?= $(SPARK_PY314)

s1-comp-guests: deploy-tool FORCE
	mkdir -p $(COMP_DIR)
	$(NODE) tools/js/build.mjs guest/js-hello/index.js $(COMP_DIR)/js-hello.wasm
	$(NODE) tools/js/build.mjs guest/js-hello/index.js $(COMP_DIR)/js-hello-aot.wasm --aot
	$(PY314) -I tools/py/build.py guest/py-hello/src app $(COMP_DIR)/py-hello.wasm --files guest/py-hello/files
	$(PY_COMP) -q -d wit -d guest/comp-reject -w spark-test:reject/evil-import componentize reject_evil -p guest/comp-reject -o $(COMP_DIR)/reject-evil.wasm
	$(PY_COMP) -q -d wit -d guest/comp-reject -w spark-test:reject/no-handler componentize reject_nohandler -p guest/comp-reject -o $(COMP_DIR)/reject-nohandler.wasm
	$(NODE) guest/javy-hello/make-work.mjs $(COMP_DIR)
	$(JAVY) build -J javy-stream-io=y -J text-encoding=y -o $(COMP_DIR)/javy-hello.wasm guest/javy-hello/index.js
	$(JAVY) build -J javy-stream-io=y -J text-encoding=y -o $(COMP_DIR)/javy-work.wasm $(COMP_DIR)/javy-work.js
	# Same engine flags as the cell; spark-deploy turns the component model on for a component.
	for g in js-hello js-hello-aot py-hello reject-evil reject-nohandler javy-hello javy-work; do \
	    $(DEPLOY) build $(COMP_DIR)/$$g.wasm -o $(COMP_DIR)/$$g.cwasm || exit 1; done

# The seL4 image of the cell system for one architecture (the gateway's suites, gw.mk, run against it):
#   make sel4-image ARCH=aarch64|x86_64 [LINK=serial|net]
ARCH ?= aarch64
SEL4_BOARD := $(if $(filter x86_64,$(ARCH)),x86_64_generic,qemu_virt_aarch64)
LINK ?= serial
NETCHECK_PORT ?= 41500
SEL4_OUT := cell-system/out/$(SEL4_BOARD)-release$(if $(filter net,$(LINK)),-net,)
SEL4_ART := build/sel4-$(ARCH)
sel4-image: sign-keys
	$(MAKE) -C cell-system BOARD=$(SEL4_BOARD) SPARK_LINK=$(LINK) SPARK_LINK_PORT=$(NETCHECK_PORT)

# docs/IOMMU_GATE.md: the cell system with the gateway on the network, started on machines where the kernel runs
# without an IOMMU - one that has none, and one with a working IOMMU whose firmware reports a reserved region
# above 4 GiB (seL4 then drops the IOMMU by itself). The manager must refuse to start; the image built with the
# development key must start, without the NIC. x86_64 only; local ports NETCHECK_PORT and +1.
#   make iommu-gate-check [QEMU_ACCEL=kvm]
GATE_OUT := cell-system/out/x86_64_generic-release-net
GATECHECK = python3 -I cell-system/scripts/netcheck.py gate
iommu-gate-check:
	$(MAKE) -C cell-system BOARD=x86_64_generic SPARK_LINK=net SPARK_LINK_PORT=$(NETCHECK_PORT)
	$(MAKE) -C cell-system BOARD=x86_64_generic SPARK_LINK=net SPARK_LINK_PORT=$(NETCHECK_PORT) SPARK_ALLOW_NO_IOMMU=1
	NETCHECK_IOMMU=none $(GATECHECK) $(GATE_OUT) --port $(NETCHECK_PORT) --expect refuse
	python3 -I -c 'import struct, sys; open(sys.argv[1], "wb").write(struct.pack("<BB10x", 38, 0) + struct.pack("<HHHHQQBBHBBBB", 1, 32, 0, 0, 0x100000000, 0x100000fff, 1, 8, 0, 0, 0, 0x1d, 0))' $(GATE_OUT)/dmar-rmrr-above-4g.bin
	NETCHECK_QEMU_EXTRA="-acpitable sig=DMAR,rev=1,oem_id=SPARK,oem_table_id=RMRR4G,data=$(GATE_OUT)/dmar-rmrr-above-4g.bin" \
	    $(GATECHECK) $(GATE_OUT) --port $(NETCHECK_PORT) --expect refuse
	NETCHECK_IOMMU=none $(GATECHECK) $(GATE_OUT)-noiommu-ok --port $(NETCHECK_PORT) --expect devkey

# --- everything: set up, build from a clean tree, run every suite, print a PASS/FAIL table ---
#   make check-all                 all suites (JS/Python included; about @CHECK_ALL_MIN@ min on a 16-core machine)
#   make check-fast                without the JS/Python toolchains and suites
#   CHECK_ONLY='<regex>' CHECK_JOBS=6 nohup make check-all > check.log 2>&1 &
check-all: FORCE
	scripts/check-all.sh
check-fast: FORCE
	scripts/check-all.sh --fast

# --- Network console on the Intel I350 (netlog PD, docs/NET_I350_PLAN.md): x86_64, patched SDK of the cells ---
#   make netlog-check              cells spike with SPARK_NET=1 in QEMU (q35 + intel-iommu + igb): netlog/client.py
#                                  reads the whole console over UDP (13/13), RESET ends QEMU
#   QEMU_ACCEL=kvm make netlog-check   the same under KVM
#   make netlog-check-all          + host tests, hello, the wire with the server's addresses, dead-man, IOMMU, MSI-X
netlog-check netlog-check-all netlog-test: FORCE
	$(MAKE) -C netlog $(patsubst netlog-%,%,$@)

# --- targets of files that live next to the tree, not in every checkout: gw.mk (the gateway, the preview
# front and their suites against the cell system), hw/ (offline checks of the hardware scripts: make
# hw-tests) and fuzz/ (the parsers' fuzz targets: make fuzz-smoke)
-include gw.mk hw/targets.mk fuzz/targets.mk
