#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Build the patched Microkit SDK used by the cells spike ("our kernel", docs/KERNEL_PATCHES.md):
#   - seL4 6e7c3b7 (16.0.0, the commit pinned by Microkit 2.3.1's manifest) + cells/patches/sel4-*.patch,
#     built from source for x86_64_generic (debug, release) with x86_64-elf-gcc, as upstream does;
#   - Microkit 2.3.1 tool + capDL initialiser (rust-sel4 dbe6445) with cells/patches/{microkit,rust-sel4}-*.patch.
# aarch64 keeps the signed upstream kernel: none of our kernel patches touch Arm code.
# Loader, monitor and libmicrokit are the signed upstream SDK binaries (the kernel ABI they use is unchanged).
# Output: vendor/cells/sdk/microkit-sdk-2.3.1-cells (board dirs for qemu_virt_aarch64, x86_64_generic).
# CELLS_VENDOR / CARGO_TARGET_DIR override where sources, the SDK and build files go.
# Needs: cmake, the repo's Rust toolchain, and
#   macOS:  python3.14, Homebrew x86_64-elf-gcc (+ x86_64-elf-binutils)
#   Linux x86_64 (the build server, scripts/setup-linux.sh): python3 + venv, the distribution's gcc
#     (x86_64-linux-gnu-, the prefix upstream's own SDK build uses), ninja-build
# Host-dependent defaults (vendor directory, Python, compiler prefix) come from scripts/host.sh.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/scripts/host.sh"
V=${CELLS_VENDOR:-$SPARK_CELLS_VENDOR}
UPSTREAM=$SPARK_MICROKIT_SDK
RS_REV=dbe6445d56059ed9a757e53c7137892aece1d179
RS=$V/rust-sel4/rust-sel4-$RS_REV
MK=$V/microkit-src/microkit
SEL4_REV=6e7c3b733d296cfd88d5fbf635c96e447a882374
SEL4=$V/sel4-src/seL4-$SEL4_REV
OUT=$V/sdk/microkit-sdk-2.3.1-cells
TGT=${CARGO_TARGET_DIR:-$ROOT/target-cells}
X86_CROSS=${X86_CROSS:-$SPARK_X86_CROSS}
if [ "$SPARK_HOST" = macos-aarch64 ]; then
  export LIBCLANG_PATH=${LIBCLANG_PATH:-/Library/Developer/CommandLineTools/usr/lib}
  REQS=$ROOT/cells/scripts/sel4-build-requirements.txt
  HINT="brew install x86_64-elf-gcc"
else
  REQS=$ROOT/cells/scripts/sel4-build-requirements-$SPARK_HOST.txt
  HINT="apt-get install build-essential"
fi
# Same pinned toolchain as the rest of the repo (has aarch64/x86_64-unknown-none), even when
# CELLS_VENDOR points outside the repo.
export RUSTUP_TOOLCHAIN=$(sed -n 's/^channel = "\(.*\)"/\1/p' "$ROOT/rust-toolchain.toml")
command -v "${X86_CROSS}gcc" >/dev/null || { echo "need ${X86_CROSS}gcc: $HINT" >&2; exit 1; }
[ -d "$UPSTREAM/board/x86_64_generic" ] || { echo "no upstream Microkit SDK in $UPSTREAM (SETUP.md; on Linux: scripts/setup-linux.sh)" >&2; exit 1; }

# Patches are applied once per tree and recorded in <tree>/.spark-patches/, so that a patch added
# to the repo later also reaches a tree unpacked earlier. A tree unpacked by the first version of
# this script has no record and carries exactly the patches in LEGACY. No fuzz (-F0): a patch that
# does not apply exactly stops the build.
LEGACY="rust-sel4-capdl-control-caps rust-sel4-x86-execute-never microkit-2.3.1-cells microkit-2.3.1-x86-execute-never
        sel4-0001-pr1729-vtd-invalidate-iommu-caches sel4-0002-pr1729-vtd-register-field-name
        sel4-0003-vtd-caching-mode-check-fix sel4-0004-x86_64-execute-never sel4-0005-x86-mcs-apic-timer-ratio"
apply_patch() { # <tree> <patch name without .patch>
  if [ ! -d "$1/.spark-patches" ]; then
    mkdir "$1/.spark-patches"
    for l in $LEGACY; do touch "$1/.spark-patches/$l"; done
  fi
  [ -f "$1/.spark-patches/$2" ] && return 0
  (cd "$1" && patch -p1 -F0 -s < "$ROOT/cells/patches/$2.patch")
  touch "$1/.spark-patches/$2"
  echo "applied $2"
}

mkdir -p "$V/_downloads" "$V/rust-sel4" "$V/microkit-src" "$V/sel4-src"
if [ ! -d "$RS" ]; then
  curl -sSL -o "$V/_downloads/rust-sel4-dbe6445.tar.gz" "https://codeload.github.com/seL4/rust-sel4/tar.gz/$RS_REV"
  echo "34e8d94b54bc68c0bff4eef035ae8fc498f2e5f356f6261e8a86ab086300e1d2  $V/_downloads/rust-sel4-dbe6445.tar.gz" | shasum -a 256 -c
  tar -xzf "$V/_downloads/rust-sel4-dbe6445.tar.gz" -C "$V/rust-sel4"
  mkdir "$RS/.spark-patches"
fi
for p in rust-sel4-capdl-control-caps rust-sel4-x86-execute-never rust-sel4-capdl-iommu-status; do
  apply_patch "$RS" "$p"
done
if [ ! -d "$MK" ]; then
  git clone -q --depth 1 --branch 2.3.1 https://github.com/seL4/microkit.git "$MK"
  # the tag is pinned to its commit: a moved tag stops the build (nothing unpinned gets built)
  test "$(git -C "$MK" rev-parse HEAD)" = ec86afdcd662b5976d11d4994acf1b11a2979882 || {
    echo "microkit tag 2.3.1 is not commit ec86afd any more: $(git -C "$MK" rev-parse HEAD)" >&2; rm -rf "$MK"; exit 1; }
  mkdir "$MK/.spark-patches"
  # Use the patched local rust-sel4 instead of the git dependency.
  python3 -I - "$MK/Cargo.toml" "$RS" <<'EOF'
import sys
p, rs = sys.argv[1], sys.argv[2]
s = open(p).read()
git = 'git = "https://github.com/seL4/rust-sel4"\nrev = "dbe6445d56059ed9a757e53c7137892aece1d179"'
for name, sub in (("sel4-capdl-initializer", ""), ("sel4-capdl-initializer-types", "/types")):
    s = s.replace('[workspace.dependencies.%s]\n%s' % (name, git),
                  '[workspace.dependencies.%s]\npath = "%s/crates/sel4-capdl-initializer%s"' % (name, rs, sub))
assert git not in s
open(p, 'w').write(s)
EOF
fi
for p in microkit-2.3.1-cells microkit-2.3.1-x86-execute-never microkit-2.3.1-iommu-status; do
  apply_patch "$MK" "$p"
done
if [ ! -d "$SEL4" ]; then
  T=$V/_downloads/seL4-$SEL4_REV.tar.gz
  [ -f "$T" ] || curl -sSL -o "$T" "https://codeload.github.com/seL4/seL4/tar.gz/$SEL4_REV"
  echo "80cece739ca4f59139299e732d44b058344fff2f9430d8f4dee6bd62e9c8b0d4  $T" | shasum -a 256 -c
  tar -xzf "$T" -C "$V/sel4-src"
  mkdir "$SEL4/.spark-patches"
fi
for p in "$ROOT"/cells/patches/sel4-*.patch; do
  apply_patch "$SEL4" "$(basename "$p" .patch)"
done
# Kernel build tools: the Python modules of seL4's generators, hash-pinned per host, and ninja
# (from the same venv on macOS, the distribution's ninja-build on Linux).
if [ ! -f "$V/sel4-venv/.spark-ok" ]; then
  # a venv made by an earlier version of this script (macOS) is complete once it has ninja
  if [ "$SPARK_HOST" != macos-aarch64 ] || [ ! -x "$V/sel4-venv/bin/ninja" ]; then
    rm -rf "$V/sel4-venv"
    "$SPARK_PYTHON" -m venv "$V/sel4-venv"
    "$V/sel4-venv/bin/pip" install -q --no-cache-dir --only-binary :all: --require-hashes -r "$REQS"
  fi
  PATH="$V/sel4-venv/bin:$PATH" command -v ninja >/dev/null || { echo "need ninja (Linux: apt-get install ninja-build)" >&2; exit 1; }
  touch "$V/sel4-venv/.spark-ok"
fi

# Host tool
(cd "$MK/tool/microkit" && CARGO_TARGET_DIR=$TGT/mk-tool cargo build --release)
mkdir -p "$OUT/bin"
cp "$TGT/mk-tool/release/microkit" "$OUT/bin/microkit"

# seL4 for x86_64_generic, configured exactly like Microkit 2.3.1's build_sdk.py does.
build_kernel() { # <board dir to fill> <debug|release>
  dest=$1; cfg=$2; B=$TGT/sel4/x86_64_generic-$cfg
  rm -rf "$B"
  opts="-DKernelIsMCS=ON -DKernelRootCNodeSizeBits=17 -DLibSel4UseThreadLocals=OFF -DKernelNumDomains=16
        -DKernelNumDomainSchedules=100 -DKernelSel4Arch=x86_64 -DKernelPlatform=pc99 -DKernelX86MicroArch=generic
        -DKernelIOMMU=ON -DKernelSupportPCID=OFF -DKernelVTX=OFF"
  [ "$cfg" = debug ] && opts="$opts -DKernelDebugBuild=ON -DKernelPrinting=ON -DKernelVerificationBuild=OFF -DHardwareDebugAPI=ON"
  # shellcheck disable=SC2086
  PATH="$V/sel4-venv/bin:$PATH" cmake -GNinja -DCMAKE_INSTALL_PREFIX="$B/install" -DPYTHON3="$V/sel4-venv/bin/python3" \
    -DCROSS_COMPILER_PREFIX="$X86_CROSS" $opts -S "$SEL4" -B "$B/build" >/dev/null
  PATH="$V/sel4-venv/bin:$PATH" cmake --build "$B/build" >/dev/null
  cmake --install "$B/build" >/dev/null
  rm -f "$dest/elf/sel4.elf" "$dest/elf/sel4_32.elf"
  cp "$B/install/bin/kernel.elf" "$dest/elf/sel4.elf"
  # QEMU's -kernel takes only a 32-bit ELF (same conversion as build_sdk.py).
  "${X86_CROSS}objcopy" -O elf32-i386 "$dest/elf/sel4.elf" "$dest/elf/sel4_32.elf"
  cp "$B/build/generated/invocations_all.json" "$dest/invocations_all.json"
  cp -R "$B/install/libsel4/include/." "$dest/include/"
  # Object sizes and address-space constants for the tool, as build_sdk.py derives them.
  python3 -I - "$MK/tool/microkit" "$dest" "${X86_CROSS}cpp" <<'EOF'
import json, subprocess, sys
tool, dest, cpp = sys.argv[1:4]
for kind in ("object_sizes", "address_space_constants"):
    out = subprocess.run([cpp, "-E", "-P", "-I%s/include" % dest, "%s/%s.h" % (tool, kind)],
                         check=True, capture_output=True, text=True).stdout
    sizes = {}
    for l in out.split("\n"):
        if ": " in l:
            name, size = l.split(": ")
            if "-" in size:
                lhs, rhs = size.strip("( )").split("-", 1)
                size = str(int(lhs.strip(), 0) - int(rhs.strip(), 0))
            sizes[name] = int(size, 0)
    json.dump(sizes, open("%s/%s.json" % (dest, kind), "w"))
EOF
  rm -rf "$B"
}

# Initialiser per board/config (its sel4 crate is generated from that kernel's headers)
for bc in qemu_virt_aarch64:aarch64-unknown-none x86_64_generic:x86_64-unknown-none; do
  board=${bc%%:*}; triple=${bc#*:}
  for cfg in debug release; do
    mkdir -p "$OUT/board/$board"
    rm -rf "$OUT/board/$board/$cfg"
    cp -R "$UPSTREAM/board/$board/$cfg" "$OUT/board/$board/$cfg"
    chmod -R u+w "$OUT/board/$board/$cfg"
    [ "$board" = x86_64_generic ] && build_kernel "$OUT/board/$board/$cfg" "$cfg"
    (cd "$MK" && RUSTC_BOOTSTRAP=1 SEL4_INCLUDE_DIRS="$OUT/board/$board/$cfg/include" \
       CARGO_TARGET_DIR=$TGT/mk-init cargo build --target "$triple" --release -p initialiser)
    cp "$TGT/mk-init/$triple/release/initialiser" "$OUT/board/$board/$cfg/elf/initialiser.elf"
  done
done
# What this SDK was built from: scripts/check-all.sh rebuilds it when the patches or this script change.
cat "$ROOT"/cells/patches/*.patch "$ROOT/cells/scripts/make-sdk.sh" | shasum -a 256 | cut -d' ' -f1 > "$OUT/.spark-built-from"
echo "patched SDK: $OUT"
