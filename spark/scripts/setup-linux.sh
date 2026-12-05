#!/bin/bash
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# One-time setup of the Spark build stand on Linux x86_64 (a build/test server, user
# `spark`): Rust toolchain, upstream Microkit SDK, Wasmtime CLI, and the guest toolchains of the
# S1 suites (wasi-sdk, Go, Node + componentize-js, CPython 3.14 + componentize-py, Javy, weval),
# qemu-system-aarch64 if the distribution's is not installed, sDDF + sdfgen for the network demo.
# The same versions as on macOS. Everything is pinned by sha256; host binaries go
# under vendor/linux-x86_64/ (scripts/host.sh). Idempotent. Never needs root: missing apt packages
# are only reported.
#   scripts/setup-linux.sh            everything (about 0.6 GB of downloads, 2.3 GB unpacked)
#   scripts/setup-linux.sh --core     without the JS/Python toolchains (Node, CPython, Javy, weval)
#   then: make check-all | make check-fast      (SETUP.md, "Linux server")
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
[ "$(uname -s)-$(uname -m)" = Linux-x86_64 ] || { echo "setup-linux.sh is for Linux x86_64 (macOS: scripts/host.sh)" >&2; exit 1; }
. "$ROOT/scripts/host.sh"
CORE=0
case "${1:-}" in --core) CORE=1 ;; "") ;; *) echo "usage: scripts/setup-linux.sh [--core]" >&2; exit 2 ;; esac
DL=$SPARK_VENDOR_HOST/_downloads
mkdir -p "$DL"

RUSTUP_VER=1.29.1
RUSTUP_SHA=dda7234360b7f578ca8b0ddcb80145646fa61a67c1720a5abc7051b35c9fcb71
MK=microkit-sdk-2.3.1-linux-x86-64
MK_SHA=b1b285b8785db7557eba6d0665dd4fbf2f265ea5c0b39d6f91ae3dcc43d2c424
MK_KEY=FE91486443B0F4EB9ECC36524D868A34EDF3FDCA   # gitleaks:allow — the public PGP fingerprint of the Microkit release signer (UNSW)
WT=wasmtime-v49.0.2-x86_64-linux
WT_SHA=a4d6e9e3a5a60f527cf7793d674c48930c80c2e8977995b8a275cad3254b9322
# S1 languages. The sha256 values are the ones the publishers list (GitHub release asset digests,
# go.dev/dl JSON, nodejs.org SHASUMS256.txt, PyPI), fetched when pinned.
WASI=wasi-sdk-34.0-x86_64-linux
WASI_SHA=b761e3a0721dbae9c09a0059e5fdb2bf917d1b4a8a7b430fb3b5aafb0984b2c4
GO_VER=go1.27.1
GO_SHA=63d339f0da5ab53635a56f2490a7984dfe12dfcff22ad749f63edaf590168445
# hw/tests: their static checks of the shell scripts are skipped without shellcheck
SHCK=shellcheck-v0.11.0
SHCK_SHA=8c3be12b05d5c177a04c29e3c78ce89ac86f1595681cab149b65b97c4e227198
# S1 components
NODE=node-v26.5.0-linux-x64
NODE_SHA=9f619528f1db5ddc41dccf54211066fb42228d69a156733c69cb9d6cc92e358c
PY_TAG=20260414                      # python-build-standalone release carrying CPython 3.14.4
PY=cpython-3.14.4+$PY_TAG
PY_SHA=e17275eaf95ceb5877aa6816e209b7733f41fee401d39c3921b88fb73fc4a4ba
JAVY_VER=v9.1.0
JAVY_SHA=a68b122d48eb3dfc1b801d4e14c39271fde3638243d3272d206e376ac9189e39
WEVAL=weval-v0.5.0-x86_64-linux
WEVAL_SHA=2f1746e7babe6e4436a401ceb1a2a0685ab620ead99fd544b7de23ad356e18ab
# qemu-system-aarch64: Ubuntu 24.04's qemu-system-arm, the same build as the installed
# qemu-system-x86 (sha256 from the signed apt index). Only unpacked, and only if root has not
# installed the package.
QEMU_ARM=qemu-system-arm_8.2.2+ds-0ubuntu1.18
QEMU_ARM_SHA=06184a21b9c8dc573ab6d255e9826cc4732df90e56bd65c52e92ad640af4d60a
# Network demo (make net): sDDF sources and sdfgen
SDDF_REV=94d0101b51328a0cf46c7c3ab82313c4724c1bff
SDDF_SHA=fcf3417c2a5364b88c820af8fc1c41bbbca40938014ee2f021315b0950972374   # codeload tarball of that commit
SDFGEN_REQ="sdfgen==0.35.1 --hash=sha256:d88237e242fc50db01d218be7af5d965d08367dca0ba6f042b696bc661ca6179"   # cp314 manylinux x86_64

# 1. distribution packages (root installs them: apt-get install -y <list>)
missing=""
for c in gcc:build-essential cmake:cmake ninja:ninja-build clang:clang ld.lld:lld git:git curl:curl xz:xz-utils gpg:gnupg \
         qemu-system-x86_64:qemu-system-x86 grub-mkrescue:grub-common xorriso:xorriso mformat:mtools mke2fs:e2fsprogs \
         dtc:device-tree-compiler xmllint:libxml2-utils socat:socat shasum:perl patch:patch dpkg-deb:dpkg flock:util-linux; do
    command -v "${c%%:*}" >/dev/null || missing="$missing ${c#*:}"
done
python3 -c 'import venv, ensurepip' 2>/dev/null || missing="$missing python3-venv"
[ -d /usr/lib/grub/x86_64-efi ] || missing="$missing grub-efi-amd64-bin"
[ -f /usr/share/OVMF/OVMF_CODE_4M.fd ] || missing="$missing ovmf"
if [ -n "$missing" ]; then
    echo "missing packages, install as root: DEBIAN_FRONTEND=noninteractive apt-get install -y$missing" >&2
    exit 1
fi

fetch() { # <url> <file> <sha256>
    if [ ! -f "$2" ]; then
        curl -sSL --fail -o "$2.part" "$1"
        mv "$2.part" "$2"
    fi
    echo "$3  $2" | sha256sum -c --quiet
}

# 2. Rust: rustup for this user, then the toolchain pinned in rust-toolchain.toml
if ! command -v rustup >/dev/null; then
    fetch "https://static.rust-lang.org/rustup/archive/$RUSTUP_VER/x86_64-unknown-linux-gnu/rustup-init" \
        "$DL/rustup-init-$RUSTUP_VER" "$RUSTUP_SHA"
    chmod +x "$DL/rustup-init-$RUSTUP_VER"
    "$DL/rustup-init-$RUSTUP_VER" -y --no-modify-path --default-toolchain none --profile minimal
    PATH="$HOME/.cargo/bin:$PATH"
fi
CHANNEL=$(sed -n 's/^channel = "\(.*\)"/\1/p' "$ROOT/rust-toolchain.toml")
rustup toolchain install "$CHANNEL" --profile minimal --component llvm-tools \
    --target aarch64-unknown-none --target x86_64-unknown-none --target wasm32-unknown-unknown --target wasm32-wasip1
(cd "$ROOT" && rustc --version)

# 3. upstream Microkit SDK (board files: loader, monitor, libmicrokit; the cells SDK is built over it)
if [ ! -x "$SPARK_MICROKIT_SDK/bin/microkit" ]; then
    base=https://github.com/seL4/microkit/releases/download/2.3.1
    fetch "$base/$MK.tar.gz" "$DL/$MK.tar.gz" "$MK_SHA"
    [ -f "$DL/$MK.tar.gz.asc" ] || curl -sSL --fail -o "$DL/$MK.tar.gz.asc" "$base/$MK.tar.gz.asc"
    # the release signature, checked in a keyring of its own with exactly this one key
    G=$(mktemp -d "${TMPDIR:-/tmp}/spark-gpg.XXXXXX"); chmod 700 "$G"
    if gpg --homedir "$G" --batch -q --keyserver hkps://keys.openpgp.org --recv-keys "$MK_KEY" 2>/dev/null; then
        gpg --homedir "$G" --batch -q --trust-model always --verify "$DL/$MK.tar.gz.asc" "$DL/$MK.tar.gz" 2>"$G/out" \
            && grep -q "Good signature" "$G/out" || { cat "$G/out" >&2; rm -rf "$G"; echo "Microkit SDK: BAD SIGNATURE" >&2; exit 1; }
        echo "Microkit SDK: PGP signature good (key $MK_KEY)"
    else
        echo "warning: could not fetch key $MK_KEY from keys.openpgp.org; SDK checked by sha256 only" >&2
    fi
    rm -rf "$G"
    mkdir -p "$SPARK_VENDOR_HOST/microkit"
    tar -xzf "$DL/$MK.tar.gz" -C "$SPARK_VENDOR_HOST/microkit"
fi
cat "$SPARK_MICROKIT_SDK/VERSION"

# 4. Wasmtime CLI (AOT compiler on the host; the cells get the precompiled module)
if [ ! -x "$SPARK_WASMTIME_CLI" ]; then
    fetch "https://github.com/bytecodealliance/wasmtime/releases/download/v49.0.2/$WT.tar.xz" "$DL/$WT.tar.xz" "$WT_SHA"
    mkdir -p "$SPARK_VENDOR_HOST/wasmtime-cli"
    tar -xJf "$DL/$WT.tar.xz" -C "$SPARK_VENDOR_HOST/wasmtime-cli"
fi
"$SPARK_WASMTIME_CLI" --version

# 5. S1 languages: wasi-sdk (C guests), Go (Go guests)
if [ ! -x "$SPARK_WASI_SDK/bin/clang" ]; then
    fetch "https://github.com/WebAssembly/wasi-sdk/releases/download/wasi-sdk-34/$WASI.tar.gz" "$DL/$WASI.tar.gz" "$WASI_SHA"
    mkdir -p "$SPARK_VENDOR_HOST/wasi-sdk"
    tar -xzf "$DL/$WASI.tar.gz" -C "$SPARK_VENDOR_HOST/wasi-sdk"
    rm "$DL/$WASI.tar.gz"
fi
"$SPARK_WASI_SDK/bin/clang" --version | head -1
if [ ! -x "$SPARK_GO" ]; then
    fetch "https://go.dev/dl/$GO_VER.linux-amd64.tar.gz" "$DL/$GO_VER.linux-amd64.tar.gz" "$GO_SHA"
    rm -rf "$SPARK_VENDOR_HOST/go/$GO_VER"; mkdir -p "$SPARK_VENDOR_HOST/go/$GO_VER"
    tar -xzf "$DL/$GO_VER.linux-amd64.tar.gz" -C "$SPARK_VENDOR_HOST/go/$GO_VER"
    rm "$DL/$GO_VER.linux-amd64.tar.gz"
fi
"$SPARK_GO" version

# 6. qemu-system-aarch64 (the aarch64 suites run under TCG)
if ! command -v qemu-system-aarch64 >/dev/null; then
    Q=$SPARK_VENDOR_HOST/qemu/$QEMU_ARM
    fetch "https://launchpad.net/ubuntu/+archive/primary/+files/${QEMU_ARM}_amd64.deb" "$DL/${QEMU_ARM}_amd64.deb" "$QEMU_ARM_SHA"
    rm -rf "$Q"; mkdir -p "$Q"
    dpkg-deb -x "$DL/${QEMU_ARM}_amd64.deb" "$Q"
    PATH="$Q/usr/bin:$PATH"
fi
qemu-system-aarch64 --version | head -1

# 7. network demo: sDDF sources at the pinned commit, sdfgen in a venv (needs the CPython of step 8)
if [ ! -d "$SPARK_SDDF/network" ]; then
    fetch "https://codeload.github.com/au-ts/sddf/tar.gz/$SDDF_REV" "$DL/sddf-$SDDF_REV.tar.gz" "$SDDF_SHA"
    rm -rf "$SPARK_SDDF"; mkdir -p "$SPARK_SDDF"
    tar -xzf "$DL/sddf-$SDDF_REV.tar.gz" -C "$SPARK_SDDF" --strip-components=1
fi

if ! command -v shellcheck >/dev/null; then
    fetch "https://github.com/koalaman/shellcheck/releases/download/v0.11.0/$SHCK.linux.x86_64.tar.xz" "$DL/$SHCK.linux.x86_64.tar.xz" "$SHCK_SHA"
    mkdir -p "$SPARK_VENDOR_HOST/shellcheck"
    tar -xJf "$DL/$SHCK.linux.x86_64.tar.xz" -C "$SPARK_VENDOR_HOST/shellcheck"
    rm "$DL/$SHCK.linux.x86_64.tar.xz"
    PATH="$SPARK_VENDOR_HOST/shellcheck/$SHCK:$PATH"
fi
shellcheck --version | sed -n 2p

if [ "$CORE" = 1 ]; then
    echo "ok (core only: no Node, CPython 3.14, Javy, weval, sdfgen). next: make check-fast"
    exit 0
fi

# 8. S1 components: CPython 3.14 (tools/py/build.py needs 3.14 bytecode and compression.zstd; Ubuntu
#    24.04 has 3.12) from python-build-standalone, componentize-py in a venv, sdfgen in another
if [ ! -x "$SPARK_PY314" ]; then
    fetch "https://github.com/astral-sh/python-build-standalone/releases/download/$PY_TAG/$PY-x86_64-unknown-linux-gnu-install_only.tar.gz" \
        "$DL/$PY.tar.gz" "$PY_SHA"
    rm -rf "$SPARK_VENDOR_HOST/python/$PY"; mkdir -p "$SPARK_VENDOR_HOST/python/$PY"
    tar -xzf "$DL/$PY.tar.gz" -C "$SPARK_VENDOR_HOST/python/$PY"
    rm "$DL/$PY.tar.gz"
fi
"$SPARK_PY314" --version
if [ ! -x "$SPARK_PY_COMP/bin/componentize-py" ]; then
    rm -rf "$SPARK_PY_COMP"
    "$SPARK_PY314" -m venv "$SPARK_PY_COMP"
    "$SPARK_PY_COMP/bin/pip" install -q --disable-pip-version-check --no-cache-dir --only-binary :all: --require-hashes -r "$ROOT/tools/py/requirements.txt"
fi
"$SPARK_PY_COMP/bin/componentize-py" --version
if [ ! -x "$SPARK_SDF_PYTHON" ] || ! "$SPARK_SDF_PYTHON" -c 'import sdfgen' 2>/dev/null; then
    V=$(dirname "$(dirname "$SPARK_SDF_PYTHON")")
    rm -rf "$V"
    "$SPARK_PY314" -m venv "$V"
    echo "$SDFGEN_REQ" > "$DL/sdfgen-requirements.txt"
    "$V/bin/pip" install -q --disable-pip-version-check --no-cache-dir --only-binary :all: --require-hashes -r "$DL/sdfgen-requirements.txt"
fi

# 9. Node + the JS toolchain (componentize-js/StarlingMonkey, Wizer, esbuild from the lock file;
#    package scripts are not run), Javy, weval
if [ ! -x "$SPARK_NODE" ]; then
    fetch "https://nodejs.org/dist/v26.5.0/$NODE.tar.xz" "$DL/$NODE.tar.xz" "$NODE_SHA"
    mkdir -p "$SPARK_VENDOR_HOST/node"
    tar -xJf "$DL/$NODE.tar.xz" -C "$SPARK_VENDOR_HOST/node"
    rm "$DL/$NODE.tar.xz"
fi
PATH="$(dirname "$SPARK_NODE"):$PATH"
node --version
if [ ! -f "$ROOT/tools/js/node_modules/.package-lock.json" ] || [ "$ROOT/tools/js/package-lock.json" -nt "$ROOT/tools/js/node_modules/.package-lock.json" ]; then
    (cd "$ROOT/tools/js" && npm ci --ignore-scripts --no-audit --no-fund)
fi
if [ ! -x "$SPARK_JAVY" ]; then
    fetch "https://github.com/bytecodealliance/javy/releases/download/$JAVY_VER/javy-x86_64-linux-$JAVY_VER.gz" "$DL/javy-x86_64-linux-$JAVY_VER.gz" "$JAVY_SHA"
    mkdir -p "$(dirname "$SPARK_JAVY")"
    gunzip -c "$DL/javy-x86_64-linux-$JAVY_VER.gz" > "$SPARK_JAVY"
    chmod +x "$SPARK_JAVY"
    rm "$DL/javy-x86_64-linux-$JAVY_VER.gz"
fi
"$SPARK_JAVY" --version
if [ ! -x "$SPARK_WEVAL" ]; then
    fetch "https://github.com/bytecodealliance/weval/releases/download/v0.5.0/$WEVAL.tar.xz" "$DL/$WEVAL.tar.xz" "$WEVAL_SHA"
    mkdir -p "$SPARK_VENDOR_HOST/weval"
    tar -xJf "$DL/$WEVAL.tar.xz" -C "$SPARK_VENDOR_HOST/weval"
    rm "$DL/$WEVAL.tar.xz"
fi
"$SPARK_WEVAL" --version

echo "ok. next: make check-all   (or: source env.sh && cells/scripts/make-sdk.sh && (cd cells && make run BOARD=x86_64_generic CONFIG=release WASM=1))"
