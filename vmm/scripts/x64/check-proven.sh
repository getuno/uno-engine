#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# VERIFICATION_MAP item 4: "the proven X64 kernel is untouched".
# seL4 16.0.0 (6e7c3b7) in the verified X64 configuration (configs/X64_verified.cmake of the kernel:
# KernelVerificationBuild, one core, no MCS, and therefore no VT-x, no SVM, no IOMMU) is built three
# times from the SAME directory (paths end up in the binary):
#   pristine  the upstream tarball as is
#   spark     + Spark's cells/patches/sel4-*.patch (vendor/spark or SPARK_ENGINE; VT-d fixes; VT-d is off in X64)
#   ours      + kernel-patches/svm, vtx, mcs — the VT-x kernel line (Spark, X1, G1, U1)
#   ours_amd  + kernel-patches/svm, amdvi — the AMD-Vi kernel line (P1)
# and compared: the preprocessed kernel (kernel_all_pp.c, the text l4v's C parser reads; the
# `# <line> "<file>"` markers, comments and blank lines are dropped so that lines added elsewhere
# in a file do not count), the compiler command lines, the symbol sizes, kernel.elf and the
# generated config. Empty diff and equal hashes = our patches add
# nothing to the proven configuration; the proof of X64 (functional correctness, integrity,
# confidentiality) applies to the kernel we build in that configuration unchanged.
# Usage: check-proven.sh <work dir>            exit 0 = identical (up to the known residue), 1 = something else differs
#   dev machine (Docker): JOBS=6 scripts/linux/docker/run.sh sh scripts/x64/check-proven.sh build/x64-proven
# Leaves <work dir>/REPORT.txt, out.<tree>/ (kernel.elf, kernel_all_pp.c, gen_config.h) and the diffs.
set -eu
W=$1
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
VENV=${SEL4_VENV:-$ROOT/vendor/sel4-venv}
JOBS=${JOBS:-4}
if [ "$(uname -s)" = Linux ]; then X86_CROSS=${X86_CROSS:-x86_64-linux-gnu-}; else X86_CROSS=${X86_CROSS:-x86_64-elf-}; fi
REV=6e7c3b733d296cfd88d5fbf635c96e447a882374
mkdir -p "$W"; W=$(cd "$W" && pwd)
R="$W/REPORT.txt"
say() { printf '%s\n' "$*" | tee -a "$R" >&2; }
rm -rf "$W/pristine" "$W/spark" "$W/ours" "$W/ours_amd" "$W/b" "$W/k" "$W"/out.* "$W"/*.diff "$R"
: > "$R"
say "== check-proven $(date -u +%Y-%m-%dT%H:%MZ) · seL4 $REV · X64_verified · $(${X86_CROSS}gcc --version | head -1)"
# Ubuntu's binutils 2.42-4ubuntu2.11 (noble-security, Dec 2026) refuses a call from a section declared without
# flags (seL4's head.S: `.section .boot.text`): "relocation R_X86_64_PLT32 ... in non-alloc section"; older ld
# merged it into the code section .boot.text of the C objects. Probe the linker once; if it refuses, head.S.obj
# gets that section's flags (alloc, code, readonly) before the link, the same in every tree — no source changes.
FIXBOOT=; pr=$(mktemp -d)
printf '.section .boot.text\ncall foo\n' > "$pr/a.s"
printf '.section .boot.text,"ax"\n.globl foo\nfoo: ret\n.text\n.globl _start\n_start: ret\n' > "$pr/b.s"
if "${X86_CROSS}as" "$pr/a.s" -o "$pr/a.o" && "${X86_CROSS}as" "$pr/b.s" -o "$pr/b.o" \
   && ! "${X86_CROSS}ld" "$pr/b.o" "$pr/a.o" -o "$pr/x" 2>/dev/null; then FIXBOOT=1; fi
rm -rf "$pr"
[ -z "$FIXBOOT" ] || say "linker: ${X86_CROSS}ld refuses seL4's head.S (.boot.text without flags) — head.S.obj gets .boot.text=alloc,code,readonly in every tree"

# spark tree via the usual preparation (tarball, sha256, venv, Spark's patches), svm patches left out;
# the patches come from where prepare-src.sh takes them: SPARK_ENGINE, else vendor/spark (made by make deps)
SPARK=${SPARK_ENGINE:-$ROOT/vendor/spark}
KPATCH_SKIP="$(ls "$ROOT"/kernel-patches/svm/*.patch | sed 's|.*/\(....\).*|svm/\1|' | tr '\n' ' ')" "$ROOT/scripts/svm/prepare-src.sh" "$W/spark" >/dev/null
grep -q KernelX86SVM "$W/spark/src/arch/x86/config.cmake" && { say "spark tree carries svm patches — KPATCH_SKIP did not apply"; exit 2; }
rm -f "$W/spark/.ksrc-stamp"
# pristine: the tarball alone
T=$ROOT/vendor/_downloads/seL4-$REV.tar.gz
rm -rf "$W/pristine.tmp"; mkdir -p "$W/pristine.tmp"; tar -xzf "$T" -C "$W/pristine.tmp"
mv "$W/pristine.tmp/seL4-$REV" "$W/pristine"; rmdir "$W/pristine.tmp"
# ours: spark + the uno-vmm kernel patches. Two trees, as the kernels are built: the VT-x line
# (svm, vtx, mcs — the Spark / X1 / G1 / U1 kernels) and the AMD-Vi line (svm, amdvi — the P1 kernel);
# vtx and amdvi do not apply on top of each other (both touch the IOMMU code), no kernel carries both.
apply_dirs() { # tree dirs...
  t=$1; shift; n=0
  for d in "$@"; do
    for p in "$ROOT"/kernel-patches/$d/*.patch; do
      (cd "$W/$t" && patch -p1 -F0 -s < "$p") || { say "patch does not apply on the X64 tree: $d/$(basename "$p")"; exit 2; }
      n=$((n + 1))
    done
  done
  echo $n
}
cp -a "$W/spark" "$W/ours"; n1=$(apply_dirs ours svm vtx mcs)
cp -a "$W/spark" "$W/ours_amd"; n2=$(apply_dirs ours_amd svm amdvi)
say "trees: pristine (tarball), spark (+$(ls "$SPARK"/cells/patches/sel4-*.patch | wc -l | tr -d ' ') spark patches from $SPARK), ours (+$n1 patches: svm, vtx, mcs), ours_amd (+$n2 patches: svm, amdvi)"

build() { # tree -> out.<tree>/
  rm -rf "$W/b" "$W/k"; cp -a "$W/$1" "$W/b"; mkdir -p "$W/k" "$W/out.$1"
  PATH="$VENV/bin:$PATH" cmake -GNinja -C "$W/b/configs/X64_verified.cmake" -DCROSS_COMPILER_PREFIX="$X86_CROSS" \
    -DCMAKE_EXPORT_COMPILE_COMMANDS=ON -DPYTHON3="$VENV/bin/python3" -S "$W/b" -B "$W/k" > "$W/$1.cmake.log" 2>&1 || { cat "$W/$1.cmake.log"; exit 1; }
  PATH="$VENV/bin:$PATH" cmake --build "$W/k" -j "$JOBS" --target kernel.elf kernel_all_pp_wrapper > "$W/$1.build.log" 2>&1 \
    || { [ -n "$FIXBOOT" ] && ho="$W/k/CMakeFiles/kernel.elf.dir/src/arch/x86/64/head.S.obj" && [ -f "$ho" ] \
         && "${X86_CROSS}objcopy" --set-section-flags .boot.text=alloc,code,readonly "$ho" \
         && PATH="$VENV/bin:$PATH" cmake --build "$W/k" -j "$JOBS" --target kernel_all_pp_wrapper >> "$W/$1.build.log" 2>&1 \
         && (cd "$W/k" && eval "$(PATH="$VENV/bin:$PATH" ninja -t commands kernel.elf | tail -1)") >> "$W/$1.build.log" 2>&1; } \
    || { grep -E -B2 -A12 "error|Error" "$W/$1.build.log" | head -80; exit 1; }
  cp "$W/k/kernel.elf" "$W/k/kernel_all_pp.c" "$W/k/gen_config/kernel/gen_config.h" "$W/out.$1/"
  grep -v '^# [0-9][0-9]* "' "$W/k/kernel_all_pp.c" > "$W/out.$1/kernel_all_pp.nolines.c"
  # normalised: comments (the pp rule keeps them), trailing blanks and empty lines dropped — the C the compiler sees
  "${X86_CROSS}cpp" -fpreprocessed -P -x c "$W/out.$1/kernel_all_pp.nolines.c" 2>/dev/null | sed -e 's/[[:space:]]*$//' -e '/^$/d' > "$W/out.$1/kernel_all_pp.norm.c"
  # the compiler command lines (flags) and the symbol sizes: what else than the C text could change the binary
  python3 -c 'import json,sys; [print(e.get("command") or " ".join(e["arguments"])) for e in json.load(open(sys.argv[1]))]' "$W/k/compile_commands.json" \
    | sed "s|$W/[bk]/||g" | LC_ALL=C sort > "$W/out.$1/compile_commands.txt"
  "${X86_CROSS}nm" -S "$W/out.$1/kernel.elf" | awk '{print $2, $3, $4}' | LC_ALL=C sort -k3 > "$W/out.$1/symbols.txt"
  say "built $1: kernel.elf $(sha256sum "$W/out.$1/kernel.elf" | cut -c1-16)…  pp $(wc -l < "$W/out.$1/kernel_all_pp.nolines.c") lines  $(grep -cE '^#define CONFIG_' "$W/out.$1/gen_config.h") CONFIG_ defines"
  rm -rf "$W/b" "$W/k"
}
for t in pristine spark ours ours_amd; do build $t; done
say "config: $(grep -E '^#define CONFIG_(VTX|X86_SVM|IOMMU|KERNEL_MCS|MAX_NUM_NODES|VERIFICATION_BUILD|AMDVI) ' "$W/out.pristine/gen_config.h" | tr '\n' ';')"
for t in ours ours_amd; do grep -qE '^#define CONFIG_(VTX|X86_SVM|IOMMU|KERNEL_MCS|AMDVI) ' "$W/out.$t/gen_config.h" && { say "$t: a virtualisation/IOMMU/MCS option is ON in the X64 config — not the verified configuration"; exit 2; }; done

# Known, documented residue: kernel-patches/vtx/0002 (a multiboot module below the end of the kernel)
# changes boot_sys() in every x86 kernel, 4 lines of boot code — x86 boot is outside the l4v proofs.
# X64_ALLOW_SYMS lists the symbols that may differ between spark and ours for that reason.
ALLOW=${X64_ALLOW_SYMS:-boot_sys}
rc=0
pair() { # a b -> 0 identical, 1 differs; the files of the comparison in $W/<a>-vs-<b>.*
  r=identical
  for f in kernel_all_pp.norm.c compile_commands.txt symbols.txt; do
    if ! diff -u "$W/out.$1/$f" "$W/out.$2/$f" > "$W/$1-vs-$2.$f.diff"; then
      r="$r DIFFERENT ($f: $(grep -c '^[-+][^-+]' "$W/$1-vs-$2.$f.diff") lines)"; r=${r#identical}
    else rm -f "$W/$1-vs-$2.$f.diff"; fi
  done
  if cmp -s "$W/out.$1/kernel.elf" "$W/out.$2/kernel.elf"; then e=same; else e=DIFFERENT; fi
  c=same; cmp -s "$W/out.$1/kernel_all_pp.nolines.c" "$W/out.$2/kernel_all_pp.nolines.c" || { diff -u "$W/out.$1/kernel_all_pp.nolines.c" "$W/out.$2/kernel_all_pp.nolines.c" > "$W/$1-vs-$2.kernel_all_pp.nolines.c.diff" || true; c="differ (comments/blank lines only, if the code is identical)"; }
  g=same; cmp -s "$W/out.$1/gen_config.h" "$W/out.$2/gen_config.h" || g="differ ($(diff "$W/out.$1/gen_config.h" "$W/out.$2/gen_config.h" | grep -c '^[<>]') lines: new options, listed as disabled)"
  say "$1 -> $2: kernel C (normalised) $r · kernel.elf $e · raw text $c · gen_config.h $g"
  case "$r$e" in identicalsame) return 0;; *) return 1;; esac
}
# symbols whose size or address changed between a and b, as a list
changed_syms() { grep '^[-+][^-+]' "$W/$1-vs-$2.symbols.txt.diff" 2>/dev/null | awk '{print $3}' | sort -u | tr '\n' ' '; }

# 1. Spark's own kernel patches against upstream: reported, not judged here (Spark's decision;
#    docs/VERIFICATION_MAP.md item 4). 2. ours against spark: the verdict of this script.
pair pristine spark || say "   Spark's patches change the X64_verified kernel: symbols $(changed_syms pristine spark)"
ours_ok=0
pair spark ours || {
  syms=$(changed_syms spark ours); bad=""
  for sy in $syms; do case " $ALLOW " in *" $sy "*) ;; *) bad="$bad $sy";; esac; done
  if [ -z "$bad" ] && [ ! -s "$W/spark-vs-ours.compile_commands.txt.diff" ]; then
    say "   only the known residue (symbols: $syms; X64_ALLOW_SYMS=$ALLOW):"
    grep '^[-+][^-+]' "$W/spark-vs-ours.kernel_all_pp.norm.c.diff" | sed 's/^/   | /' | tee -a "$R" >&2
  else ours_ok=1; say "   UNEXPECTED: symbols [$bad ] / compiler flags differ"; fi
}
pair spark ours_amd || ours_ok=1
pair pristine ours >/dev/null 2>&1 || true
pair pristine ours_amd >/dev/null 2>&1 || true
rc=$ours_ok
if [ $rc = 0 ]; then say "RESULT: the uno-vmm kernel patches leave the X64_verified kernel identical (AMD-Vi line byte for byte; VT-x line except the known boot_sys residue of vtx/0002)"
else say "RESULT: the uno-vmm kernel patches CHANGE the X64_verified kernel beyond the known residue — see $W/*.diff"; fi
rm -rf "$W/pristine" "$W/spark" "$W/ours" "$W/ours_amd"
exit $rc
