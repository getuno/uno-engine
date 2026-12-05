# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Host-dependent paths of the Spark stand. Sourced (sh/bash/zsh) by env.sh and the build scripts
# after they set ROOT (or SPARK_ROOT).
#
#   macOS arm64 (the original host): everything directly under vendor/, as before.
#   Linux x86_64 (the build/test server):       host binaries under vendor/linux-x86_64/, so that a
#     plain `rsync` of the repo from a macOS host (which carries its own vendor/) never overwrites them.
#
# Sets: SPARK_HOST, SPARK_VENDOR_HOST, SPARK_MICROKIT_SDK (upstream SDK), SPARK_CELLS_VENDOR,
#       SPARK_WASMTIME_CLI, SPARK_PYTHON (for the seL4 build venv), SPARK_X86_CROSS (kernel gcc prefix),
#       guest toolchains: SPARK_WASI_SDK, SPARK_GO, SPARK_NODE, SPARK_PY314 (CPython 3.14 for
#       tools/py/build.py), SPARK_PY_COMP (componentize-py venv), SPARK_JAVY, SPARK_WEVAL,
#       network demo: SPARK_SDDF (sDDF sources), SPARK_SDF_PYTHON (venv with sdfgen),
#       SPARK_PATH_PREPEND (directories this file put in front of PATH; scripts/host.mk does the
#       same for make). The Makefiles read all of these through scripts/host.mk.
# On Linux everything is installed by scripts/setup-linux.sh (pinned by sha256).
_spark_root="${ROOT:-${SPARK_ROOT:?scripts/host.sh needs ROOT or SPARK_ROOT}}"
_spark_prepend() { # <dir>: put it in front of PATH once, if it exists
  [ -d "$1" ] || return 0
  case ":$PATH:" in *":$1:"*) ;; *) PATH="$1:$PATH"; SPARK_PATH_PREPEND="$1${SPARK_PATH_PREPEND:+:$SPARK_PATH_PREPEND}" ;; esac
}
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64)
    SPARK_HOST=linux-x86_64
    SPARK_VENDOR_HOST="$_spark_root/vendor/linux-x86_64"
    SPARK_WASMTIME_CLI="$SPARK_VENDOR_HOST/wasmtime-cli/wasmtime-v49.0.2-x86_64-linux/wasmtime"
    SPARK_PYTHON=python3
    SPARK_X86_CROSS=x86_64-linux-gnu-
    SPARK_WASI_SDK="$SPARK_VENDOR_HOST/wasi-sdk/wasi-sdk-34.0-x86_64-linux"
    SPARK_GO="$SPARK_VENDOR_HOST/go/go1.27.1/go/bin/go"
    SPARK_NODE="$SPARK_VENDOR_HOST/node/node-v26.5.0-linux-x64/bin/node"
    SPARK_PY314="$SPARK_VENDOR_HOST/python/cpython-3.14.4+20260414/python/bin/python3.14"
    SPARK_WEVAL="$SPARK_VENDOR_HOST/weval/weval-v0.5.0-x86_64-linux/weval"
    SPARK_SDDF="$SPARK_VENDOR_HOST/sddf-src/sddf"
    SPARK_PATH_PREPEND=
    # node/npm (componentize-js spawns `node` itself)
    _spark_prepend "$SPARK_VENDOR_HOST/node/node-v26.5.0-linux-x64/bin"
    # qemu-system-aarch64: the distribution's if root installed qemu-system-arm, else the same
    # package unpacked by setup-linux.sh
    command -v qemu-system-aarch64 >/dev/null 2>&1 || _spark_prepend "$SPARK_VENDOR_HOST/qemu/qemu-system-arm_8.2.2+ds-0ubuntu1.18/usr/bin"
    # shellcheck for hw/tests (the distribution's if installed)
    command -v shellcheck >/dev/null 2>&1 || _spark_prepend "$SPARK_VENDOR_HOST/shellcheck/shellcheck-v0.11.0"
    # rustup installs into ~/.cargo/bin, which a non-interactive ssh shell does not have in PATH
    _spark_prepend "$HOME/.cargo/bin"
    ;;
  *)
    SPARK_HOST=macos-aarch64
    SPARK_VENDOR_HOST="$_spark_root/vendor"
    SPARK_WASMTIME_CLI="$SPARK_VENDOR_HOST/wasmtime-cli/wasmtime-v49.0.2-aarch64-macos/wasmtime"
    SPARK_PYTHON=python3.14
    SPARK_X86_CROSS=x86_64-elf-
    SPARK_WASI_SDK="$SPARK_VENDOR_HOST/wasi-sdk/wasi-sdk-34.0-arm64-macos"
    SPARK_GO=go                 # Homebrew
    SPARK_NODE=node             # Homebrew
    SPARK_PY314=python3         # Homebrew python3 is 3.14 (tools/py/build.py checks)
    SPARK_WEVAL="$SPARK_VENDOR_HOST/weval/weval-v0.5.0-aarch64-macos/weval"
    SPARK_SDDF="$SPARK_VENDOR_HOST/sddf-src/sddf"
    SPARK_PATH_PREPEND=
    ;;
esac
SPARK_MICROKIT_SDK="$SPARK_VENDOR_HOST/microkit/microkit-sdk-2.3.1"
SPARK_CELLS_VENDOR="$SPARK_VENDOR_HOST/cells"
SPARK_CELLS_SDK="$SPARK_CELLS_VENDOR/sdk/microkit-sdk-2.3.1-cells"
SPARK_PY_COMP="$SPARK_VENDOR_HOST/py-comp"
SPARK_JAVY="$SPARK_VENDOR_HOST/javy/javy"
SPARK_SDF_PYTHON="$SPARK_VENDOR_HOST/venv/bin/python"
export SPARK_HOST SPARK_VENDOR_HOST SPARK_MICROKIT_SDK SPARK_CELLS_VENDOR SPARK_CELLS_SDK SPARK_WASMTIME_CLI SPARK_PYTHON SPARK_X86_CROSS \
       SPARK_WASI_SDK SPARK_GO SPARK_NODE SPARK_PY314 SPARK_PY_COMP SPARK_JAVY SPARK_WEVAL SPARK_SDDF SPARK_SDF_PYTHON SPARK_PATH_PREPEND PATH
unset _spark_root
unset -f _spark_prepend
