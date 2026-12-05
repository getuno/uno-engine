#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# X1: a Microkit 2.3.1 SDK for Intel VT-x around OUR kernel, board x86_64_generic_vtx, in build/x1/sdk.
# Derived from scripts/v5/make-sdk.sh (the AMD SVM one): same recipe, same kernel source, the kernel
# is configured without KernelX86SVM. Why not the upstream SDK board: its kernel lacks our fixes of
# the VT-x VCPU code (kernel-patches/svm/0001 use-after-free on TCB deletion, 0002 null EPT root).
#
#   kernel      seL4 16.0.0 + Spark's kernel patches (../spark/cells/patches) + kernel-patches/svm (all of them: with
#               KernelX86SVM=OFF patches 0003-0005 compile to nothing) + kernel-patches/vtx
#               (VT-x fixes of this stream), configured exactly like
#               Microkit 2.3.1's x86_64_generic_vtx (the script checks gen_config.h against upstream's)
#   include/    libsel4 + kernel config of that kernel, microkit.h of Microkit 2.3.1
#   monitor, libmicrokit   rebuilt from the Microkit 2.3.1 source against these headers (gcc)
#   initialiser upstream SDK x86_64_generic_vtx binary, reused only after checking that every
#               invocation number it knows is identical in our kernel and object sizes match
#   bin/microkit  upstream SDK tool
#
# Inputs are read-only: upstream SDK (MICROKIT_SDK), Microkit source tree under vendor/spark (MICROKIT_SRC).
# Usage: make-sdk.sh [debug|release ...]     (default: debug release)
#   X1_BUILD=<dir>   work dir (default build/x1)
#   X1_KOPTS='-D…'   extra kernel cmake options (hardware variants, docs/X1_G1_HW.md); with them the
#                    "same config as upstream" check only reports the difference instead of failing
#   KPATCH_SKIP='svm/0013 vtx/0012'  leave these kernel patches out (mutant kernels)
#   X1_KPATCH_EXTRA='<file.patch> …' apply these after kernel-patches (debug aids)
#   X1_DEADLINE=1    kernel with KernelX86VTXDeadline (kernel-patches/vtx/0013, VMEnter with a guest
#                    deadline; the Makefile's default for x1-intel / x2-vmx). Default here 0: the kernel
#                    without the option (the one of every script that calls this one directly)
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
SPARK=${SPARK_ENGINE:-$ROOT/vendor/spark}
UP=${MICROKIT_SDK:-$SPARK/vendor/microkit/microkit-sdk-2.3.1}
MKSRC=${MICROKIT_SRC:-$SPARK/vendor/cells/microkit-src/microkit}
W=${X1_BUILD:-$ROOT/build/x1}
SDK=$W/sdk
BOARD=x86_64_generic_vtx
UPBOARD=x86_64_generic_vtx
KOPTS=${X1_KOPTS:-}
DLOPT=
[ "${X1_DEADLINE:-0}" = 1 ] && DLOPT=-DKernelX86VTXDeadline=ON
if [ "$(uname -s)" = Linux ]; then X86_CROSS=${X86_CROSS:-x86_64-linux-gnu-}; else X86_CROSS=${X86_CROSS:-x86_64-elf-}; fi
CONFIGS=${*:-debug release}
say() { printf '[x1-sdk] %s\n' "$*"; }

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
"$ROOT/scripts/svm/prepare-src.sh" "$W/sel4-src" | sed 's/^/[x1-sdk]   /'
# + fixes of the VT-x path found by this stream (kernel-patches/vtx; VMX-only code, no -F fuzz)
# vtx/0018 amends vtx/0012: leaving out 0012 leaves out 0018 too
case " ${KPATCH_SKIP:-} " in *" vtx/0012 "*) KPATCH_SKIP="$KPATCH_SKIP vtx/0018";; esac
for p in "$ROOT"/kernel-patches/vtx/*.patch; do
  case " ${KPATCH_SKIP:-} " in *" vtx/$(basename "$p" | cut -c1-4) "*) say "  left out: vtx/$(basename "$p")"; continue;; esac
  (cd "$W/sel4-src" && patch -p1 -F0 -s < "$p"); say "  + $(basename "$p")"
done
# X1_KPATCH_EXTRA="file.patch ...": debug aids applied last (scripts/mc/diag-schedule.patch)
for p in ${X1_KPATCH_EXTRA:-}; do
  (cd "$W/sel4-src" && patch -p1 -F0 -s < "$p"); say "  + $p (extra)"
done

mkdir -p "$SDK/bin"
cp "$UP/bin/microkit" "$SDK/bin/microkit"
cp "$UP/VERSION" "$SDK/VERSION"

for cfg in $CONFIGS; do
  K=$W/kernel-$cfg
  D=$SDK/board/$BOARD/$cfg
  U=$UP/board/$UPBOARD/$cfg
  say "kernel $cfg (KernelVTX + KernelX86_64VTX64BitGuests, no SVM) $DLOPT $KOPTS"
  # shellcheck disable=SC2086
  JOBS=${JOBS:-4} "$ROOT/scripts/svm/build-kernel.sh" "$W/sel4-src" "$K" "$cfg" \
    -DKernelVTX=ON -DKernelX86_64VTX64BitGuests=ON -DKernelX86SVM=OFF $DLOPT $KOPTS | grep -E 'X86_SVM|VTX |MAX_NUM_NODES' | sed 's/^/[x1-sdk]   /'
  rm -rf "$D"
  mkdir -p "$D/elf" "$D/lib" "$D/include"
  cp "$K/install/bin/kernel.elf" "$D/elf/sel4.elf"
  cp "$K/sel4_32.elf" "$D/elf/sel4_32.elf"
  cp "$W/sel4-src/.ksrc-stamp" "$D/.ksrc-stamp"   # the svm part only (scripts/svm/ksrc-stamp.sh); vtx patches are Makefile prerequisites
  cp -R "$K/install/libsel4/include/." "$D/include/"
  cp "$W/mk-src/libmicrokit/include/microkit.h" "$D/include/microkit.h"
  cp "$K/build/generated/invocations_all.json" "$D/invocations_all.json"

  # The kernel configuration must be the upstream x86_64_generic_vtx one (comments aside; our
  # source has more options, KernelX86SVM and KernelX86SVMDeadline (kernel-patches/svm/0012), which
  # must be reported as disabled, and KernelX86VTXDeadline (kernel-patches/vtx/0013), on exactly
  # when X1_DEADLINE=1 - checked below; KernelX86VTXSnapshot (vtx/0014) is off unless X1_KOPTS turns it on,
  # and so is KernelVTDIntRemap (vtx/0015; its "disabled" line was missing here, step K2),
  # KernelVTDGuestDMA (vtx/0017, step P3), KernelX86SVMTSCRatio (svm/0014) and KernelX86VTXTSCScaling
  # (vtx/0019, step S5), and KernelX86VTXMitProbe (vtx/0020, G1 day 3).
  # KernelVerificationBuild is left out of the comparison: scripts/svm/build-kernel.sh (shared with
  # V5a and the same as Spark's SDK script) turns it off in release, upstream's release has it on.
  grep -v '^//' "$U/include/kernel/gen_config.h" | grep -v 'CONFIG_VERIFICATION_BUILD' > "$W/gen_config-$cfg.upstream"
  grep -v '^//' "$D/include/kernel/gen_config.h" | grep -v -x -e '/\* disabled: CONFIG_X86_SVM \*/' \
    -e '/\* disabled: CONFIG_X86_SVM_DEADLINE \*/' -e '/\* disabled: CONFIG_X86_VTX_DEADLINE \*/' \
    -e '/\* disabled: CONFIG_X86_VTX_SNAPSHOT \*/' -e '/\* disabled: CONFIG_VTD_INTREMAP \*/' -e '/\* disabled: CONFIG_VTD_GUEST_DMA \*/' \
    -e '/\* disabled: CONFIG_X86_SVM_TSC_RATIO \*/' -e '/\* disabled: CONFIG_X86_VTX_TSC_SCALING \*/' \
    -e '/\* disabled: CONFIG_X86_VTX_MIT_PROBE \*/' \
    | grep -v -x -E '#define CONFIG_X86_VTX_DEADLINE +1' \
    | grep -v 'CONFIG_VERIFICATION_BUILD' > "$W/gen_config-$cfg.ours"
  if diff "$W/gen_config-$cfg.upstream" "$W/gen_config-$cfg.ours" > "$W/gen_config-$cfg.diff" 2>&1; then
    say "  kernel gen_config.h identical to upstream $UPBOARD/$cfg (KernelVerificationBuild aside)"
  elif [ -n "$KOPTS" ]; then
    say "  kernel gen_config.h differs from upstream $UPBOARD/$cfg (X1_KOPTS given):"; sed 's/^/[x1-sdk]     /' "$W/gen_config-$cfg.diff"
  else
    say "kernel gen_config.h differs from upstream $UPBOARD/$cfg:"; cat "$W/gen_config-$cfg.diff"; exit 1
  fi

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
    sys.exit("invocation numbers differ from the upstream VMX SDK: %s" % bad)
extra = sorted(set(b) - set(a))
for kind in ("object_sizes", "address_space_constants"):
    if json.load(open("%s/%s.json" % (up, kind))) != json.load(open("%s/%s.json" % (ours, kind))):
        sys.exit("%s differ from the upstream VMX SDK" % kind)
print("[x1-sdk]   %d invocation numbers identical to %s, new: %s; object sizes identical"
      % (len(a), up.split("/board/")[1], ", ".join(extra) or "none"))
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
  grep -q '"VTX": true' "$D/include/kernel/gen_config.json" || { say "VTX missing in $D"; exit 1; }
  if grep -q '"X86_SVM": true' "$D/include/kernel/gen_config.json"; then say "SVM must be off in $D"; exit 1; fi
  if grep -q '"X86_VTX_DEADLINE": true' "$D/include/kernel/gen_config.json"; then dl=1; else dl=0; fi
  [ "$dl" = "${X1_DEADLINE:-0}" ] || { say "KernelX86VTXDeadline is $dl in $D, X1_DEADLINE=${X1_DEADLINE:-0}"; exit 1; }
  say "board $BOARD/$cfg ready"
done
rm -rf "$W/mk-src" "$W/mk-build"
say "SDK: $SDK"
