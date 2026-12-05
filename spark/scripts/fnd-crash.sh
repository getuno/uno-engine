#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# M1_SPEC §18 "Failures": N crashes under a load of transfers, a full check after each (scripts/fnd-crash.py --help).
#   scripts/fnd-crash.sh [--crashes 1000] [--store log:|pdsim:|file]          host N, SIGKILL
#   scripts/fnd-crash.sh --backend cmd --base URL --key K --crash-cmd '…'    any node (QEMU: system_reset)
# Binaries: $CARGO_TARGET_DIR/release/{uno-foundation-serve,uno-ticket} unless --serve/--ticket are given.
set -euo pipefail
cd "$(dirname "$0")/.."
B=${CARGO_TARGET_DIR:-target}/release
exec python3 scripts/fnd-crash.py --serve "$B/uno-foundation-serve" --ticket "$B/uno-ticket" "$@"
