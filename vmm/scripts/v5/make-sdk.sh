#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# V5a: a Microkit 2.3.1 SDK with an AMD SVM board, x86_64_generic_svm, in build/v5/sdk.
#
#   kernel      seL4 16.0.0 + Spark's kernel patches (../spark/cells/patches) + kernel-patches/svm (SVM backend),
#               configured exactly like Microkit 2.3.1's x86_64_generic_vtx (build_sdk.py options;
#               same as scripts/svm/build-kernel.sh) plus KernelX86SVM=ON
#   include/    libsel4 + kernel config of that kernel, microkit.h of Microkit 2.3.1
#   monitor, libmicrokit   rebuilt from the Microkit 2.3.1 source against these headers (gcc)
#   initialiser upstream SDK x86_64_generic_vtx binary, reused only after checking that every
#               invocation number it knows is identical in our kernel (kernel patch 0004)
#   bin/microkit  upstream SDK tool (x86 VMs are keyed on the kernel config VTX=ON, not the name)
#
# Inputs are read-only: upstream SDK (MICROKIT_SDK), Microkit source tree under vendor/spark (MICROKIT_SRC)
# (monitor/, libmicrokit/, tool/microkit/*.h are copied out first). Nothing in vendor/spark changes.
# Usage: make-sdk.sh [debug|release ...]     (default: debug release)
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
SPARK=${SPARK_ENGINE:-$ROOT/vendor/spark}
UP=${MICROKIT_SDK:-$SPARK/vendor/microkit/microkit-sdk-2.3.1}
MKSRC=${MICROKIT_SRC:-$SPARK/vendor/cells/microkit-src/microkit}
# Overrides (P1 builds an SDK whose kernel has the AMD IOMMU backend; defaults = V5a, unchanged):
#   SDK_WORK   work/output dir (default build/v5)
#   SDK_PREPARE  script that prepares the kernel source (default scripts/svm/prepare-src.sh)
#   SDK_KOPTS  extra kernel -D options (default none)
W=${SDK_WORK:-$ROOT/build/v5}
SDK=$W/sdk
BOARD=x86_64_generic_svm
UPBOARD=x86_64_generic_vtx
if [ "$(uname -s)" = Linux ]; then X86_CROSS=${X86_CROSS:-x86_64-linux-gnu-}; else X86_CROSS=${X86_CROSS:-x86_64-elf-}; fi
CONFIGS=${*:-debug release}
say() { printf '[v5-sdk] %s\n' "$*"; }

[ "$(cat "$UP/VERSION" 2>/dev/null)" = 2.3.1 ] || { say "need the Microkit 2.3.1 SDK at $UP"; exit 1; }
[ -f "$MKSRC/libmicrokit/include/microkit.h" ] && [ -f "$MKSRC/tool/microkit/object_sizes.h" ] || {
  say "need the Microkit 2.3.1 source at $MKSRC"; exit 1; }
grep -q '^Release 2.3.1\|2.3.1' "$MKSRC/VERSION" || { say "Microkit source is not 2.3.1"; exit 1; }
command -v "${X86_CROSS}gcc" >/dev/null || { say "need ${X86_CROSS}gcc (macOS: brew install x86_64-elf-gcc; Linux: gcc-x86-64-linux-gnu)"; exit 1; }

# Microkit pieces we build, copied out of the shared tree
rm -rf "$W/mk-src"
mkdir -p "$W/mk-src/tool/microkit"
cp -R "$MKSRC/monitor" "$MKSRC/libmicrokit" "$W/mk-src/"
cp "$MKSRC/tool/microkit/object_sizes.h" "$MKSRC/tool/microkit/address_space_constants.h" "$W/mk-src/tool/microkit/"

say "kernel source"
"${SDK_PREPARE:-$ROOT/scripts/svm/prepare-src.sh}" "$W/sel4-src" | sed 's/^/[v5-sdk]   /'

mkdir -p "$SDK/bin"
cp "$UP/bin/microkit" "$SDK/bin/microkit"
cp "$UP/VERSION" "$SDK/VERSION"

for cfg in $CONFIGS; do
  K=$W/kernel-$cfg
  D=$SDK/board/$BOARD/$cfg
  U=$UP/board/$UPBOARD/$cfg
  say "kernel $cfg (KernelVTX + KernelX86_64VTX64BitGuests + KernelX86SVM)"
  JOBS=${JOBS:-4} "$ROOT/scripts/svm/build-kernel.sh" "$W/sel4-src" "$K" "$cfg" \
    -DKernelVTX=ON -DKernelX86_64VTX64BitGuests=ON -DKernelX86SVM=ON ${SDK_KOPTS:-} | grep -E 'X86_SVM|VTX |AMDVI|IOMMU ' | sed 's/^/[v5-sdk]   /'
  rm -rf "$D"
  mkdir -p "$D/elf" "$D/lib" "$D/include"
  cp "$K/install/bin/kernel.elf" "$D/elf/sel4.elf"
  cp "$K/sel4_32.elf" "$D/elf/sel4_32.elf"
  cp "$W/sel4-src/.ksrc-stamp" "$D/.ksrc-stamp"   # which kernel patches: scripts/svm/ksrc-stamp.sh
  cp -R "$K/install/libsel4/include/." "$D/include/"
  cp "$W/mk-src/libmicrokit/include/microkit.h" "$D/include/microkit.h"
  cp "$K/build/generated/invocations_all.json" "$D/invocations_all.json"

  # Object sizes and address-space constants for the tool, derived as build_sdk.py does.
  python3 -I - "$W/mk-src/tool/microkit" "$D" "${X86_CROSS}cpp" <<'EOF'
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

  # The upstream initialiser may only be reused if it cannot call a wrong method, and the
  # object sizes / address-space layout the tool and initialiser assume are unchanged.
  python3 -I - "$U" "$D" <<'EOF'
import json, sys
up, ours = sys.argv[1:3]
a = json.load(open(up + "/invocations_all.json")); b = json.load(open(ours + "/invocations_all.json"))
bad = {k: (v, b.get(k)) for k, v in a.items() if b.get(k) != v}
if bad:
    sys.exit("invocation numbers differ from the VMX SDK: %s" % bad)
extra = sorted(set(b) - set(a))
for kind in ("object_sizes", "address_space_constants"):
    if json.load(open("%s/%s.json" % (up, kind))) != json.load(open("%s/%s.json" % (ours, kind))):
        sys.exit("%s differ from the VMX SDK" % kind)
print("[v5-sdk]   %d invocation numbers identical to %s, new: %s; object sizes identical"
      % (len(a), up.split("/board/")[1], ", ".join(extra)))
EOF
  cp "$U/elf/initialiser.elf" "$D/elf/initialiser.elf"

  say "monitor + libmicrokit $cfg"
  for comp in monitor libmicrokit; do
    mkdir -p "$W/mk-build/$cfg/$comp"
    make -s -C "$W/mk-src/$comp" ARCH=x86_64 BOARD=$BOARD BUILD_DIR="$W/mk-build/$cfg/$comp" SEL4_SDK="$D" \
      TARGET_TRIPLE="${X86_CROSS%-}" LLVM=False GCC_CPU=generic >/dev/null
  done
  cp "$W/mk-build/$cfg/monitor/monitor.elf" "$D/elf/monitor.elf"
  cp "$W/mk-build/$cfg/libmicrokit/libmicrokit.a" "$D/lib/libmicrokit.a"
  cp "$W/mk-src/libmicrokit/microkit.ld" "$D/lib/microkit.ld"
  rm -rf "$K/build" "$W/mk-build/$cfg"
  grep -q '"X86_SVM": true' "$D/include/kernel/gen_config.json" || { say "SVM missing in $D"; exit 1; }
  say "board $BOARD/$cfg ready"
done
rm -rf "$W/mk-src" "$W/mk-build"
say "SDK: $SDK"
