# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# source ./env.sh — paths for the Spark S0 stand (macOS arm64, or Linux x86_64)
SPARK_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
export SPARK_ROOT
. "$SPARK_ROOT/scripts/host.sh"
export MICROKIT_SDK="$SPARK_MICROKIT_SDK"
export MICROKIT_BOARD="${MICROKIT_BOARD:-qemu_virt_aarch64}"
export MICROKIT_CONFIG="${MICROKIT_CONFIG:-debug}"
export PATH="$SPARK_ROOT/tools:$PATH"
