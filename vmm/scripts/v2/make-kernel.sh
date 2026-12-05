#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Build "our" seL4 for the V2 snapshot spike and assemble a Microkit SDK around it:
#   seL4 6e7c3b7 (16.0.0, the commit pinned by Microkit 2.3.1) + kernel-patches/snapshot/*.patch,
#   built for qemu_virt_aarch64 (hypervisor/EL2, MCS, GICv2) in debug and release with exactly the
#   kernel options of Microkit 2.3.1's build_sdk.py, with Apple clang + ld.lld (build_sdk.py --llvm).
# The new invocations are appended after every existing label, so the signed SDK tool, loader,
# monitor, libmicrokit and capDL initialiser are used unchanged; the script checks that.
# Output: build/v2/sdk (use as MICROKIT_SDK). Needs: cmake, python3.14, clang, qemu (seL4 dumps the
# QEMU virt DTB at configure time), rustup 1.99.0 llvm-tools (tools/ld.lld etc.).
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
SHARED_SDK=${SHARED_SDK:-${MICROKIT_SDK:-$ROOT/vendor/microkit/microkit-sdk-2.3.1}}
SEL4_REV=6e7c3b733d296cfd88d5fbf635c96e447a882374
SEL4_SHA=80cece739ca4f59139299e732d44b058344fff2f9430d8f4dee6bd62e9c8b0d4
PYFDT_SHA=61601c2005ff394a25a6c84c6da2088bbf888328038400d27e4eeb1b04b9f4f0
W=$ROOT/build/v2
OUT=$W/sdk
BOARD=qemu_virt_aarch64
export PATH="$ROOT/tools:$W/sel4-venv/bin:$PATH"

say() { printf '[make-kernel] %s\n' "$*"; }

# --- seL4 source (fetched once into vendor/_downloads) ----------------------------------------------
mkdir -p "$ROOT/vendor/_downloads/sel4"
TGZ=$ROOT/vendor/_downloads/sel4/seL4-$SEL4_REV.tar.gz
[ -f "$TGZ" ] || curl -sSfL -o "$TGZ" "https://codeload.github.com/seL4/seL4/tar.gz/$SEL4_REV"
echo "$SEL4_SHA  $TGZ" | shasum -a 256 -c --status || { say "sha256 mismatch: $TGZ"; exit 1; }
SRC=$W/kernel-src/seL4-$SEL4_REV
rm -rf "$W/kernel-src"
mkdir -p "$W/kernel-src"
tar -xzf "$TGZ" -C "$W/kernel-src"
for p in "$ROOT"/kernel-patches/snapshot/sel4-*.patch; do
  say "apply $(basename "$p")"
  (cd "$SRC" && patch -p1 -F0 -s < "$p")   # no fuzz: a patch that does not apply exactly stops here
done

# --- Python for the kernel generators: hash-pinned wheels + pyfdt (sdist, used unpacked) ---------
if [ ! -x "$W/sel4-venv/bin/ninja" ]; then
  python3.14 -m venv "$W/sel4-venv"
  REQ=$ROOT/scripts/v2/sel4-build-requirements.txt
  [ "$(uname -s)" = Linux ] && REQ=$ROOT/scripts/linux/sel4-build-requirements.txt
  "$W/sel4-venv/bin/pip" install -q --no-cache-dir --only-binary :all: --require-hashes -r "$REQ"
fi
if ! "$W/sel4-venv/bin/python3" -c 'import pyfdt.pyfdt' 2>/dev/null; then
  mkdir -p "$W/pydeps"
  T=$W/pydeps/pyfdt-0.3.tar.gz
  [ -f "$T" ] || curl -sSfL -o "$T" https://files.pythonhosted.org/packages/source/p/pyfdt/pyfdt-0.3.tar.gz
  echo "$PYFDT_SHA  $T" | shasum -a 256 -c --status || { say "sha256 mismatch: $T"; exit 1; }
  tar -xzf "$T" -C "$W/pydeps"
  SP=$("$W/sel4-venv/bin/python3" -c 'import site; print(site.getsitepackages()[0])')
  echo "$W/pydeps/pyfdt-0.3" > "$SP/uno-pyfdt.pth"
fi

# --- SDK skeleton: signed upstream binaries, our kernel and libsel4 headers ----------------------
rm -rf "$OUT"
mkdir -p "$OUT/bin" "$OUT/board/$BOARD"
cp "$SHARED_SDK/bin/microkit" "$OUT/bin/microkit"
cp "$SHARED_SDK/VERSION" "$OUT/VERSION"

build() { # debug|release
  cfg=$1; B=$W/kernel-build/$cfg; D=$OUT/board/$BOARD/$cfg
  rm -rf "$B"
  mkdir -p "$B"
  # Same option set as build_sdk.py: DEFAULT_KERNEL_OPTIONS + AARCH64 + config + board.
  # One deliberate difference from build_sdk.py: the initial task's CNode has 2^18 slots, not 2^17.
  # The capDL initialiser needs a slot per object and per mapping cap; 256 MiB of guest RAM in
  # 4 KiB frames (lazy restore) mapped into the VMM needs ~150k. Tool and initialiser read the
  # size at run time (gen_config.json, bootinfo), so nothing else changes.
  opts="-DKernelIsMCS=ON -DKernelRootCNodeSizeBits=18 -DLibSel4UseThreadLocals=OFF -DKernelNumDomains=16
        -DKernelNumDomainSchedules=100 -DKernelSel4Arch=aarch64 -DKernelArmExportPCNTUser=ON
        -DKernelArmHypervisorSupport=ON -DKernelArmVtimerUpdateVOffset=OFF -DKernelAllowSMCCalls=ON
        -DKernelPlatform=qemu-arm-virt -DQEMU_MEMORY=2048 -DKernelArmExportPTMRUser=ON"
  [ "$cfg" = debug ] && opts="$opts -DKernelDebugBuild=ON -DKernelPrinting=ON -DKernelVerificationBuild=OFF -DHardwareDebugAPI=ON"
  # shellcheck disable=SC2086
  cmake -GNinja -DCMAKE_INSTALL_PREFIX="$B/install" -DPYTHON3="$W/sel4-venv/bin/python3" $opts \
    -DTRIPLE=aarch64-none-elf -S "$SRC" -B "$B/build" > "$B.configure.log" 2>&1 || { tail -20 "$B.configure.log"; exit 1; }
  cmake --build "$B/build" -j"${JOBS:-4}" > "$B.build.log" 2>&1 || { tail -30 "$B.build.log"; exit 1; }
  cmake --install "$B/build" > /dev/null
  cp -R "$SHARED_SDK/board/$BOARD/$cfg" "$D"
  chmod -R u+w "$D"
  # The kernel configuration must be exactly the SDK's, and no existing label may move.
  "$W/sel4-venv/bin/python3" -I - "$SHARED_SDK/board/$BOARD/$cfg" "$B" <<'EOF'
import json, sys
sdk, b = sys.argv[1], sys.argv[2]
a = json.load(open(sdk + "/include/kernel/gen_config.json"))
c = json.load(open(b + "/install/libsel4/include/kernel/gen_config.json"))
diff = sorted(k for k in set(a) | set(c) if a.get(k) != c.get(k))
assert diff == ["ROOT_CNODE_SIZE_BITS"] and c["ROOT_CNODE_SIZE_BITS"] == "18", \
    "kernel config differs from the SDK beyond ROOT_CNODE_SIZE_BITS=18: %s" % diff
la = json.load(open(sdk + "/invocations_all.json"))
lc = json.load(open(b + "/build/generated/invocations_all.json"))
bad = {k: (v, lc.get(k)) for k, v in la.items() if lc.get(k) != v}
assert not bad, "invocation labels moved: %s" % bad
new = {k: v for k, v in lc.items() if k not in la}
assert new and min(new.values()) > max(la.values()), new
print("[make-kernel] config == SDK except ROOT_CNODE_SIZE_BITS=18, %d labels unchanged, new: %s" % (len(la), new))
EOF
  cp "$B/install/bin/kernel.elf" "$D/elf/sel4.elf"
  rm -rf "$D/include.sdk" && mv "$D/include" "$D/include.sdk"
  cp -R "$B/install/libsel4/include" "$D/include"
  cp "$D/include.sdk/microkit.h" "$D/include/microkit.h"
  rm -rf "$D/include.sdk"
  cp "$B/build/generated/invocations_all.json" "$D/invocations_all.json"
  rm -rf "$B"
  say "$cfg: $(du -sh "$D/elf/sel4.elf" | cut -f1) kernel -> $D"
}
build debug
build release
rm -rf "$W/kernel-build" "$W/kernel-src"
say "SDK with our kernel: $OUT"
