# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# The gateway (spark-gw), the preview front (spark-serve) and the suites that need them: S1/S2 natively,
# against the native model of the cell system, and against seL4 in QEMU. Included by the top Makefile
# when present (-include gw.mk); the guests, the signing key, the seL4 image and the shared variables
# (ARCH, LINK, NETCHECK_PORT, SEL4_OUT, SEL4_ART, COMP_DIR, ...) are defined there.
.PHONY: demo-pack serve-test serve-smoke s1-test s1-langs s1-comp s2-console e2e-tools sim-test sim-langs sim-comp sel4check sel4comp \
        sel4cpu coldwarm linkcheck
# --- Spark preview without seL4 (docs/PREVIEW.md, docs/PREVIEW_RUNBOOK.md) -------------------------
# serve-test: the front's tests (API, names, KV, limits, switches, restart, HTTP) with the TEST key.
# serve-smoke: scripts/preview-smoke.sh --local (a DEV build on a free port, temporary state).
# A preview binary is built on the node with its own keyset:
#   SPARK_SIGN_PUBKEYS=<the node's trusted.keys> SPARK_SIGN_PROD=1 cargo build --release -p spark-serve (docs/PREVIEW_RUNBOOK.md §2)
serve-test: sign-keys
	cargo test -p spark-serve

serve-smoke: sign-keys
	scripts/preview-smoke.sh --local

s1-test: s1-guest sign-keys
	cargo test -p spark-proto -p spark-core -p spark-gw -p spark-deploy
	cargo run -q -p spark-gw -- selftest build/native/hostfns.cwasm

# --- S2: the gateway's link to the product console (docs/S2_CONSOLE_LINK.md) ---
# Quota leases and usage batches against a mock console on 127.0.0.1 that follows the contract
# literally and misbehaves on request: outages, lost answers, garbage, a kill -9 of the gateway.
s2-console: s1-guest sign-keys
	cargo test -p spark-gw
	cargo run -q -p spark-gw -- console build/native/hostfns.cwasm

s1-langs: s1-langs-guests sign-keys
	cargo test -p spark-proto -p spark-core -p spark-gw
	cargo run -q -p spark-gw -- langs build/native

s1-comp: s1-comp-guests sign-keys
	cargo test -p spark-proto -p spark-core -p spark-gw
	cargo run -q -p spark-gw -- components $(COMP_DIR)

# --- S1-D/E: the same suites against a cell system over spark-proto (docs/S1D_E2E.md) ---------------
# The gateway and the native model of the cell system. Built into the workspace target directory
# (CARGO_TARGET_DIR if exported, else target/).
E2E_BIN := $(abspath $(or $(CARGO_TARGET_DIR),target))/debug
e2e-tools: sign-keys
	cargo build -p spark-gw -p spark-cell-sim -p spark-deploy

# Native model (spark-cell-sim) through `--cell remote`: protocol + gateway, no seL4.
#   SPARK_SIM_PORT=<port on 127.0.0.1> (default 47811)
sim-test: s1-guest e2e-tools
	SPARK_BIN=$(E2E_BIN) scripts/sim-check.sh selftest build/native/hostfns.cwasm
sim-langs: s1-langs-guests e2e-tools
	SPARK_BIN=$(E2E_BIN) scripts/sim-check.sh langs build/native
sim-comp: s1-comp-guests e2e-tools
	SPARK_BIN=$(E2E_BIN) scripts/sim-check.sh components $(COMP_DIR)

# Spark through seL4 in QEMU: gateway (host) -> cell manager -> a cell per customer -> host calls.
#   make sel4check ARCH=aarch64          upstream kernel, TCG; rust, c, go
#   make sel4check ARCH=x86_64           our kernel, TCG; rust, c (SPARK_LANGS to change)
#   make sel4check ARCH=x86_64 QEMU_ACCEL=kvm    under VT-x on the Linux server (-cpu host: TSC-deadline)
#   make sel4comp  ARCH=aarch64          JS (StarlingMonkey) and Python (CPython) components
#   make sel4comp  ARCH=x86_64 [QEMU_ACCEL=kvm] [LINK=net]   the same on our kernel (docs/X86_COMPONENTS.md);
#                                        SEL4COMP_LANGS=js,python,js-aot adds JS with weval AOT, SEL4COMP_NUMS=1
#                                        the table of a bot's calls at Free's exact CPU limit
#   make sel4check ARCH=x86_64 LINK=net [QEMU_ACCEL=kvm]   the same suite with the gateway connecting over TCP
#                                        through the emulated Intel NIC (q35 + intel-iommu + igb; netlog PD,
#                                        lwIP in the broker PD: docs/NET_PHASE2.md); local ports NETCHECK_PORT, +1
# Needs the patched SDK (cells/scripts/make-sdk.sh). Guests are built here; the Go guest and the
# components only if their toolchains are needed for the chosen languages.
# Guards against a hung run, not checks (counted from the moment QEMU starts). The Mac needed
# < 900 s (aarch64) / < 1500 s (x86_64) for sel4check and < 1700 s for sel4comp; aarch64 under TCG on
# the x86_64 build server is slower (sel4check 655 s, sel4comp about 1 h: 116 MB of artifacts go
# through the emulated UART).
SEL4CHECK_TIMEOUT ?= 2400
SEL4COMP_TIMEOUT ?= 5400
ifeq ($(ARCH),x86_64)
  SEL4_LANGS ?= rust,c
else
  SEL4_LANGS ?=
endif
sel4check: s1-guest s1-langs-guests e2e-tools sel4-image
	SPARK_COMP=0 cell-system/scripts/make-artifacts.sh $(ARCH)
ifeq ($(LINK),net)
	SPARK_GW=$(E2E_BIN)/spark-gw $(if $(SEL4_LANGS),SPARK_LANGS=$(SEL4_LANGS)) python3 -I cell-system/scripts/netcheck.py gw $(SEL4_OUT) \
	    --port $(NETCHECK_PORT) --timeout $(SEL4CHECK_TIMEOUT) -- sel4check $(SEL4_ART)
else
	SPARK_GW=$(E2E_BIN)/spark-gw $(if $(SEL4_LANGS),SPARK_LANGS=$(SEL4_LANGS)) cell-system/scripts/check.sh $(SEL4_OUT) $(ARCH) sock \
	    $(SEL4CHECK_TIMEOUT) sel4check $(SEL4_ART)
endif

# Cold against warm, per language (a table, not checks; docs/X86_COMPONENTS.md):
#   make coldwarm ARCH=x86_64 QEMU_ACCEL=kvm [LINK=net] [COLDWARM_LANGS=rust,js,python,js-aot]
# the first answer of a bot nobody has called yet against its next ones, and what its warm cell holds.
COLDWARM_LANGS ?=
COLDWARM_ENV = SPARK_GW=$(E2E_BIN)/spark-gw $(if $(COLDWARM_LANGS),SPARK_LANGS=$(COLDWARM_LANGS))
coldwarm: s1-guest $(if $(filter-out rust,$(or $(COLDWARM_LANGS),all)),s1-comp-guests) e2e-tools sel4-image
	SPARK_SKIP_GO=1 SPARK_COMP_AOT=$(if $(findstring js-aot,$(COLDWARM_LANGS)),1,0) cell-system/scripts/make-artifacts.sh $(ARCH)
ifeq ($(LINK),net)
	$(COLDWARM_ENV) python3 -I cell-system/scripts/netcheck.py gw $(SEL4_OUT) \
	    --port $(NETCHECK_PORT) --timeout $(SEL4COMP_TIMEOUT) -- coldwarm $(SEL4_ART) $(COMP_DIR)
else
	$(COLDWARM_ENV) cell-system/scripts/check.sh $(SEL4_OUT) $(ARCH) sock $(SEL4COMP_TIMEOUT) coldwarm $(SEL4_ART) $(COMP_DIR)
endif

# An x86_64 cell executes only code compiled for SSE3..SSE4.2 (docs/X86_COMPONENTS.md). On a CPU without them:
#   make sel4cpu
# QEMU TCG with a CPU model from before SSSE3 / SSE4.1 (SEL4CPU_MODEL) and `spark-gw sel4cpu`: the cell's engine
# asks CPUID, refuses to load the artifact and names the missing feature; the node stays in order.
SEL4CPU_MODEL ?= qemu64,+fsgsbase,+pdpe1gb,+xsaveopt,+xsave
sel4cpu: s1-guest e2e-tools sign-keys
	$(MAKE) -C cell-system BOARD=x86_64_generic SPARK_LINK=serial SPARK_LINK_PORT=$(NETCHECK_PORT)
	SPARK_COMP=0 SPARK_SKIP_GO=1 cell-system/scripts/make-artifacts.sh x86_64
	QEMU_ACCEL=tcg QEMU_CPU=$(SEL4CPU_MODEL) SPARK_GW=$(E2E_BIN)/spark-gw cell-system/scripts/check.sh \
	    cell-system/out/x86_64_generic-release x86_64 sock 900 sel4cpu build/sel4-x86_64

# What the gateway link does when things go wrong (docs/NET_PHASE2.md section 7), x86_64 only:
#   make linkcheck ARCH=x86_64 [QEMU_ACCEL=kvm]
# a test image (its broker can be told to fault or hang: cell-system SPARK_LINK_TEST=1, directory ...-nettest,
# never for hardware) in the same QEMU machine, and `spark-gw linkcheck`: the link dropped in the middle of an
# invocation and of an upload, clients without the key, garbage, a replayed session, two gateways, a silent
# path, the broker PD dying. Local ports NETCHECK_PORT, +1 and +2.
LINKCHECK_TIMEOUT ?= 1800
linkcheck: s1-guest s1-langs-guests e2e-tools
	$(MAKE) -C cell-system BOARD=x86_64_generic SPARK_LINK=net SPARK_LINK_TEST=1 SPARK_LINK_PORT=$(NETCHECK_PORT)
	SPARK_COMP=0 cell-system/scripts/make-artifacts.sh x86_64
	SPARK_GW=$(E2E_BIN)/spark-gw python3 -I cell-system/scripts/netcheck.py faults cell-system/out/x86_64_generic-release-nettest \
	    --port $(NETCHECK_PORT) --timeout $(LINKCHECK_TIMEOUT) -- build/sel4-x86_64

# JS/Python components in a cell (the comment above sel4check). SEL4COMP_LANGS: empty = js,python.
SEL4COMP_LANGS ?=
SEL4COMP_NUMS ?= 0
SEL4COMP_ENV = SPARK_GW=$(E2E_BIN)/spark-gw $(if $(SEL4COMP_LANGS),SPARK_LANGS=$(SEL4COMP_LANGS)) $(if $(filter 1,$(SEL4COMP_NUMS)),SPARK_COMP_NUMS=1)
sel4comp: s1-comp-guests e2e-tools sel4-image
	SPARK_COMP_AOT=$(if $(findstring js-aot,$(SEL4COMP_LANGS)),1,0) cell-system/scripts/make-artifacts.sh $(ARCH)
ifeq ($(LINK),net)
	$(SEL4COMP_ENV) python3 -I cell-system/scripts/netcheck.py gw $(SEL4_OUT) \
	    --port $(NETCHECK_PORT) --timeout $(SEL4COMP_TIMEOUT) -- sel4comp $(SEL4_ART) $(COMP_DIR)
else
	$(SEL4COMP_ENV) cell-system/scripts/check.sh $(SEL4_OUT) $(ARCH) sock $(SEL4COMP_TIMEOUT) sel4comp $(SEL4_ART) $(COMP_DIR)
endif

# --- The demo node's apps as run.uno.place runs them -----------------------------------------------
# demo-pack: the apps of apps/ built by the production builder (crates/spark-builder) into the boot pack
# the demo node replays at start (DEMO_PACK), signed with this tree's test key (DEMO_SIGN_KEY: another
# key made by `spark-signer keygen`, e.g. the demo's own on the machine that holds it). For every app it prints
# `[pack] <app>: sha256 code <hex> bundle <hex> files <hex>`. `files` is the bundle with its build time zeroed:
# the same from any clean clone, so it is the line to set against another build. `bundle` is what the signed
# manifest names and carries the build time; `code` is the shared runtime, which componentize-js/-py do not
# build bit for bit (compare their pinned versions instead).
# Needs the builder's pinned tools once: crates/spark-builder/setup-tools.sh [SPARK_TOOLS_PREFIX], or the
# full scripts/setup-linux.sh (without --core), whose vendor/linux-x86_64 has the same layout and is used if present.
# LEAN=<dir with sort.wasm fastfib.wasm primes.wasm> (examples/lean) and VERUS=<verus-search.wasm>
# (examples/verus) add the proof examples as the node has them.
DEMO_PACK ?= build/demo.pack
SPARK_TOOLS_PREFIX ?= $(if $(wildcard $(CURDIR)/vendor/linux-x86_64/py-comp/bin/componentize-py),$(CURDIR)/vendor/linux-x86_64,$(HOME)/.cache/spark-tools)
DEMO_LEAN_IDS ?= sort fastfib primes
DEMO_SIGN_KEY ?= $(CURDIR)/build/sign/test-signing.key
DEMO_PACK_BIN := $(abspath $(or $(CARGO_TARGET_DIR),target))/release/spark-demo-pack
demo-pack: sign-keys
	cargo build --release -p spark-bench --bin spark-demo-pack
	SPARK_TOOLS_PREFIX=$(SPARK_TOOLS_PREFIX) . crates/spark-builder/env-local.sh && \
	SPARK_BUILD_NETWORK=allow SPARK_BENCH_TARGET=x86_64-unknown-none SPARK_DEMO_SIGN_KEY=$(DEMO_SIGN_KEY) \
	    $(DEMO_PACK_BIN) $(DEMO_PACK) run-js=js:apps/demo-run-js/app.js run-python=python:apps/demo-run-python/app.py \
	    www=js:apps/demo-www/app.js wall=js:apps/demo-wall/app.js@kv draw=js:apps/demo-draw/app.js@kv \
	    $(if $(LEAN),$(foreach id,$(DEMO_LEAN_IDS),run-lean-$(id)=wasm:$(LEAN)/$(id).wasm)) \
	    $(if $(VERUS),run-verus-search=wasm:$(VERUS))
