# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Toolchain paths of the preview builder on a machine set up with
# crates/spark-builder/setup-tools.sh [PREFIX] (default ~/.cache/spark-tools). Source it.
: "${SPARK_TOOLS_PREFIX:=$HOME/.cache/spark-tools}"
export SPARK_WASMTIME_CLI="$SPARK_TOOLS_PREFIX/wasmtime-cli/wasmtime-v49.0.2-x86_64-linux/wasmtime"
export SPARK_PY314="$SPARK_TOOLS_PREFIX/python/cpython-3.14.4+20260414/python/bin/python3.14"
export SPARK_PY_COMP="$SPARK_TOOLS_PREFIX/py-comp"
# The pinned Node if setup-tools.sh installed it, else the system's (Node 22 works too).
if [ -x "$SPARK_TOOLS_PREFIX/node/node-v26.5.0-linux-x64/bin/node" ]; then
    export SPARK_NODE="$SPARK_TOOLS_PREFIX/node/node-v26.5.0-linux-x64/bin/node"
else
    export SPARK_NODE="${SPARK_NODE:-$(command -v node)}"
fi
