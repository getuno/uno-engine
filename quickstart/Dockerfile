# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# The container `make up` builds and runs the engine in: Ubuntu 24.04 with the packages of
# spark/SETUP.md section 1. The toolchains (Rust, the Microkit SDK, Wasmtime, Node, ...) are not
# in the image: spark/scripts/setup-linux.sh and spark/crates/spark-builder/setup-tools.sh install
# them, pinned by sha256, into the mounted cache and the checkout on first use.
FROM ubuntu:24.04
ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential cmake ninja-build clang lld git curl ca-certificates xz-utils gnupg dirmngr \
      python3 python3-venv qemu-system-x86 grub-common grub-efi-amd64-bin xorriso mtools e2fsprogs ovmf \
      device-tree-compiler libxml2-utils socat perl patch dpkg util-linux procps file \
    && rm -rf /var/lib/apt/lists/*
# The engine runs as your own uid (files in the checkout stay yours); the tools also want a passwd entry
# for it (wasmtime finds its cache directory through it), so the image gets one: up.sh passes UID and GID.
ARG UID=1000
ARG GID=1000
RUN getent group "$GID" >/dev/null || groupadd -g "$GID" engine; \
    getent passwd "$UID" >/dev/null || useradd -u "$UID" -g "$GID" -d /cache/home -M -s /bin/bash engine
ENV LANG=C.UTF-8
