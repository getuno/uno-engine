# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Included by the top-level Makefile on Linux hosts (uname -s = Linux).
# Everything lives under $(UNO_OPT) (default ~/opt) and under vendor/ in the repo; nothing system-wide.
UNO_OPT        ?= $(HOME)/opt
QEMU_VER       := 11.1.2
export UNO_OPT
export RUSTUP_HOME  ?= $(UNO_OPT)/rustup
export CARGO_HOME   ?= $(UNO_OPT)/cargo
export PATH         := $(UNO_OPT)/qemu-$(QEMU_VER)/bin:$(UNO_OPT)/bin:$(CARGO_HOME)/bin:$(PATH)
# Microkit SDK 2.3.1 linux-x86-64 (PGP-verified by scripts/linux/install-microkit-sdk.sh)
MICROKIT_SDK   ?= $(ROOT)/vendor/microkit/microkit-sdk-2.3.1
export MICROKIT_SDK
# Spark's patches and patched Microkit tree: vendor/spark, built from scripts/linux/spark-patches
# by scripts/linux/make-spark-mirror.sh (make deps).
export SPARK_ENGINE := $(ROOT)/vendor/spark
export SPARK        := $(ROOT)/vendor/spark
# The mirror's copy of Spark's kernel patches follows scripts/linux/spark-patches on every make (cheap, idempotent;
# does nothing until make deps has created vendor/spark). Without it a vendor/ copied from an older worktree keeps
# an old patch set, and the SDK stamp (ksrc-stamp.sh) agrees with it because it reads the same mirror.
$(shell $(ROOT)/scripts/linux/sync-spark-patches.sh >&2)
# libclang for bindgen (rust-sel4 initialiser)
export LIBCLANG_PATH ?= /usr/lib/llvm-18/lib
# Shared server: tests bind their host-side HTTP server to 127.0.0.1 inside this port range only.
export UNO_VMM_PORT_RANGE ?= 42000-42999
JOBS           ?= 8
export CARGO_BUILD_JOBS ?= 8
