#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Re-check the RingBlk proofs (./check.sh --extract: regenerate the extraction first). See ../check.sh.
exec "$(cd "$(dirname "$0")/.." && pwd)/check.sh" RingBlk "$@"
