#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Installs what the preview builder needs on a Linux x86_64 node (docs/PREVIEW_BUILDER.md §4),
# without root, everything pinned by sha256 (the same pins as scripts/setup-linux.sh):
#   wasmtime CLI 49.0.2 (the pinned compiler), CPython 3.14.4 (python-build-standalone),
#   componentize-py 0.25.1 in a venv, Node 26.5.0, and tools/js/node_modules (npm ci, lock file,
#   no package scripts).
# Usage: crates/spark-builder/setup-tools.sh [PREFIX]   (default ~/.cache/spark-tools)
# Then: SPARK_TOOLS_PREFIX=PREFIX . crates/spark-builder/env-local.sh
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
P=${1:-$HOME/.cache/spark-tools}
DL=$P/dl
mkdir -p "$DL"
case "$(uname -s)-$(uname -m)" in Linux-x86_64) ;; *) echo "only Linux x86_64 is supported" >&2; exit 1 ;; esac
for c in curl tar xz sha256sum prlimit timeout nice; do
    command -v $c >/dev/null || { echo "missing $c (curl, xz-utils, coreutils, util-linux)" >&2; exit 1; }
done
fetch() { # <url> <file> <sha256>
    [ -f "$2" ] || { curl -sSL --fail -o "$2.part" "$1"; mv "$2.part" "$2"; }
    echo "$3  $2" | sha256sum -c --quiet
}
WT=wasmtime-v49.0.2-x86_64-linux
WT_SHA=a4d6e9e3a5a60f527cf7793d674c48930c80c2e8977995b8a275cad3254b9322
PY_TAG=20260414
PY=cpython-3.14.4+$PY_TAG
PY_SHA=e17275eaf95ceb5877aa6816e209b7733f41fee401d39c3921b88fb73fc4a4ba
NODE=node-v26.5.0-linux-x64
NODE_SHA=9f619528f1db5ddc41dccf54211066fb42228d69a156733c69cb9d6cc92e358c

if [ ! -x "$P/wasmtime-cli/$WT/wasmtime" ]; then
    fetch "https://github.com/bytecodealliance/wasmtime/releases/download/v49.0.2/$WT.tar.xz" "$DL/$WT.tar.xz" $WT_SHA
    mkdir -p "$P/wasmtime-cli" && tar -xJf "$DL/$WT.tar.xz" -C "$P/wasmtime-cli" && rm "$DL/$WT.tar.xz"
fi
"$P/wasmtime-cli/$WT/wasmtime" --version

if [ ! -x "$P/python/$PY/python/bin/python3.14" ]; then
    fetch "https://github.com/astral-sh/python-build-standalone/releases/download/$PY_TAG/$PY-x86_64-unknown-linux-gnu-install_only.tar.gz" "$DL/$PY.tar.gz" $PY_SHA
    mkdir -p "$P/python/$PY" && tar -xzf "$DL/$PY.tar.gz" -C "$P/python/$PY" && rm "$DL/$PY.tar.gz"
fi
"$P/python/$PY/python/bin/python3.14" --version

if [ ! -x "$P/py-comp/bin/componentize-py" ]; then
    rm -rf "$P/py-comp"
    "$P/python/$PY/python/bin/python3.14" -m venv "$P/py-comp"
    "$P/py-comp/bin/pip" install -q --disable-pip-version-check --no-cache-dir --only-binary :all: --require-hashes -r "$ROOT/tools/py/requirements.txt"
fi
"$P/py-comp/bin/componentize-py" --version

if [ ! -x "$P/node/$NODE/bin/node" ]; then
    fetch "https://nodejs.org/dist/v26.5.0/$NODE.tar.xz" "$DL/$NODE.tar.xz" $NODE_SHA
    mkdir -p "$P/node" && tar -xJf "$DL/$NODE.tar.xz" -C "$P/node" && rm "$DL/$NODE.tar.xz"
fi
PATH="$P/node/$NODE/bin:$PATH"
node --version
if [ ! -f "$ROOT/tools/js/node_modules/.package-lock.json" ] || [ "$ROOT/tools/js/package-lock.json" -nt "$ROOT/tools/js/node_modules/.package-lock.json" ]; then
    (cd "$ROOT/tools/js" && npm ci --ignore-scripts --no-audit --no-fund)
fi
rmdir "$DL" 2>/dev/null || true
du -sh "$P/wasmtime-cli" "$P/python" "$P/py-comp" "$P/node" "$ROOT/tools/js/node_modules"
echo "ok: SPARK_TOOLS_PREFIX=$P . $ROOT/crates/spark-builder/env-local.sh"
