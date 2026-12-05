# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Host-dependent paths for the Makefiles: the values of scripts/host.sh (the one place that knows
# where toolchains live on a macOS host and on a Linux build host), read once per make run.
#   include <path to repo>/scripts/host.mk
# Gives SPARK_HOST, SPARK_VENDOR_HOST, SPARK_MICROKIT_SDK, SPARK_CELLS_SDK, SPARK_WASMTIME_CLI,
# SPARK_WASI_SDK, SPARK_GO, SPARK_NODE, SPARK_PY314, SPARK_PY_COMP, SPARK_JAVY, SPARK_WEVAL,
# SPARK_SDDF, SPARK_SDF_PYTHON as make variables, and puts tools/ (ld.lld, llvm-*) plus the
# directories host.sh adds (node, rustup, qemu-system-aarch64 on Linux) in front of PATH, so the
# targets also work without `source env.sh`.
SPARK_REPO := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))..)
SPARK_HOST_VARS := SPARK_HOST SPARK_VENDOR_HOST SPARK_MICROKIT_SDK SPARK_CELLS_VENDOR SPARK_CELLS_SDK SPARK_WASMTIME_CLI \
                   SPARK_WASI_SDK SPARK_GO SPARK_NODE SPARK_PY314 SPARK_PY_COMP SPARK_JAVY SPARK_WEVAL SPARK_SDDF \
                   SPARK_SDF_PYTHON SPARK_PATH_PREPEND
$(foreach kv,$(shell ROOT='$(SPARK_REPO)' sh -c '. "$$ROOT/scripts/host.sh" && for v in $(SPARK_HOST_VARS); do eval "echo $$v:=\$$$$v"; done'),$(eval $(kv)))
ifeq ($(SPARK_HOST),)
  $(error scripts/host.sh failed)
endif
SPARK_PATH_PREPEND := $(if $(findstring :$(SPARK_REPO)/tools:,:$(PATH):),,$(SPARK_REPO)/tools:)$(if $(SPARK_PATH_PREPEND),$(SPARK_PATH_PREPEND):,)
export PATH := $(SPARK_PATH_PREPEND)$(PATH)
export $(SPARK_HOST_VARS)
