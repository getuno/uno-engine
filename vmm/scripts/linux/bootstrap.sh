#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# One-shot setup of the Linux stand, as the unprivileged user. Run once, after the apt packages
# (docs/LINUX_HOST.md) are installed by root:  scripts/linux/bootstrap.sh && make deps
# Installs into $UNO_OPT (default ~/opt): QEMU 11.1.2 (from source), rustup + Rust 1.99.0, uv + Python 3.14.
# `make deps` then fetches libvmm/sDDF/guest images, the Microkit SDK and builds vendor/spark (Spark's patched Microkit).
set -eu
D=$(cd "$(dirname "$0")" && pwd)
nice -n 10 "$D/install-python.sh"
nice -n 10 "$D/install-rust.sh"
nice -n 10 "$D/install-qemu.sh"
