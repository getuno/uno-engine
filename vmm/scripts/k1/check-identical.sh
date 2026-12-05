#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Which kernels do the step-K1 patches change (docs/K1_HARDENING_REPORT.md)? The patches are applied
# one at a time, in order, and after each one these kernels are rebuilt in the SAME directories
# (paths end up in the binary) and compared (sha256 of kernel.elf and of the installed libsel4
# headers) with the step before:
#   svm    the SVM spike / V5a kernel: seL4 + Spark patches + kernel-patches/svm, KernelX86SVM
#   spark  the Spark kernel: the same source, no virtualisation (scripts/svm/build-kernel.sh alone)
#   vmx    the X1/G1 kernel: + kernel-patches/vtx, KernelVTX without SVM (one node)
# debug and release each. Base: svm/0001-0007 and vtx/0001-0007 as on main (vtx/0003 left out: it
# moved to svm/0008).
# K1_EXPECTED lists, per patch, the kernels it may change; a change elsewhere fails the script unless
# only debug kernels change (line numbers of assertions move when a patch adds lines).
# For the vtx steps the svm/spark tree also gets vtx/0001-0007 first (they are what vtx/0008+ apply to).
# One more check: the vmx kernels after svm/0008 must be identical to vmx kernels built with main's
# kernel-patches/vtx (including the old vtx/0003): the move changes nothing for X1/G1.
# Usage: check-identical.sh <work dir>
set -eu
W=$1
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
EXPECTED=${K1_EXPECTED:-"svm/0008:svm,vmx svm/0009:svm,vmx svm/0010:svm svm/0011:svm vtx/0008:vmx vtx/0009:vmx vtx/0010:vmx vtx/0011:vmx"}
NEW="svm/0008 svm/0009 svm/0010 svm/0011 vtx/0008 vtx/0009 vtx/0010 vtx/0011"
SVM_OPTS="-DKernelVTX=ON -DKernelX86_64VTX64BitGuests=ON -DKernelX86SVM=ON"
VMX_OPTS="-DKernelVTX=ON -DKernelX86_64VTX64BitGuests=ON -DKernelX86SVM=OFF"
rm -rf "$W"; mkdir -p "$W"
patchfile() { ls "$ROOT/kernel-patches/$(dirname "$1")/$(basename "$1")"-*.patch; }

# base trees: s (svm, spark) and v (vmx)
"$ROOT/scripts/svm/prepare-src.sh" "$W/s" >/dev/null
for n in 0011 0010 0009 0008; do # prepare-src.sh applies every svm patch: undo the new ones
  (cd "$W/s" && patch -p1 -R -F0 -s < "$(patchfile svm/$n)")
done
cp -a "$W/s" "$W/v"
for p in "$ROOT"/kernel-patches/vtx/000[1-7]-*.patch; do
  (cd "$W/v" && patch -p1 -F0 -s < "$p")
done
# reference: main's vtx set on the same base
mkdir -p "$W/ref"
git -C "$ROOT" archive main kernel-patches/vtx | tar -x -C "$W/ref"
cp -a "$W/s" "$W/r"
for p in "$W"/ref/kernel-patches/vtx/*.patch; do
  (cd "$W/r" && patch -p1 -F0 -s < "$p")
done

build() { # tree, name, cfg -> prints "<kernel sha> <headers sha>"
  opts=""
  [ "$2" = svm ] && opts=$SVM_OPTS
  [ "$2" = vmx ] && opts=$VMX_OPTS
  # shellcheck disable=SC2086
  JOBS=${JOBS:-4} "$ROOT/scripts/svm/build-kernel.sh" "$W/$1" "$W/k" "$3" $opts >/dev/null
  printf '%s %s\n' "$(sha256sum "$W/k/install/bin/kernel.elf" | cut -d' ' -f1)" \
    "$(cd "$W/k/install/libsel4/include" && find . -type f | LC_ALL=C sort | xargs sha256sum | sha256sum | cut -d' ' -f1)"
  rm -rf "$W/k" "$W/k.cmake.log" "$W/k.build.log"
}
# the tree is always built from the same path ($W/b) so that paths in the binary agree
hash_all() { # step -> $W/<step>.<name>-<cfg>
  for cfg in debug release; do
    for name in svm spark vmx; do
      t=s; [ $name = vmx ] && t=v
      rm -rf "$W/b"; cp -a "$W/$t" "$W/b"
      build b $name $cfg > "$W/$1.$name-$cfg"
    done
  done
}
hash_ref() {
  for cfg in debug release; do
    rm -rf "$W/b"; cp -a "$W/r" "$W/b"
    build b vmx $cfg > "$W/ref.vmx-$cfg"
  done
}

hash_all base
hash_ref
prev=base
rc=0
for n in $NEW; do
  p=$(patchfile "$n")
  if [ "$n" = vtx/0008 ]; then
    # vtx patches build on vtx/0001-0007: give the svm/spark tree those too (as scripts/vtx/check-identical.sh
    # does) and take that as the reference of the vtx steps
    for q in "$ROOT"/kernel-patches/vtx/000[1-7]-*.patch; do
      (cd "$W/s" && patch -p1 -F0 -s < "$q")
    done
    hash_all vtxbase
    prev=vtxbase
  fi
  (cd "$W/s" && patch -p1 -F0 -s < "$p")
  (cd "$W/v" && patch -p1 -F0 -s < "$p")
  hash_all "$(echo "$n" | tr / _)"
  cur=$(echo "$n" | tr / _)
  allowed=$(for e in $EXPECTED; do case $e in "$n":*) echo "${e#*:}";; esac; done | tr , ' ')
  line="$n"
  for name in svm spark vmx; do
    d=same; r=same
    cmp -s "$W/$prev.$name-debug" "$W/$cur.$name-debug" || d=CHANGED
    cmp -s "$W/$prev.$name-release" "$W/$cur.$name-release" || r=CHANGED
    verdict=""
    if [ $d = CHANGED ] || [ $r = CHANGED ]; then
      case " $allowed " in
        *" $name "*) verdict=" (expected)";;
        *) if [ $r = same ]; then verdict=" (debug only)"; else verdict=" UNEXPECTED"; rc=1; fi;;
      esac
    fi
    line="$line  $name: debug $d, release $r$verdict"
  done
  echo "$line"
  if [ "$n" = svm/0008 ]; then
    for cfg in debug release; do
      if cmp -s "$W/ref.vmx-$cfg" "$W/$cur.vmx-$cfg"; then
        echo "svm/0008 = main's vtx/0003: vmx $cfg identical to the kernel with main's kernel-patches/vtx  $(cut -c1-16 "$W/$cur.vmx-$cfg")"
      else
        echo "svm/0008 = main's vtx/0003: vmx $cfg DIFFERENT from the kernel with main's kernel-patches/vtx"; rc=1
      fi
    done
  fi
  prev=$cur
done
# Spark: the svm patches of K1 (steps base -> svm_0010) and the vtx ones (vtxbase -> last)
for cfg in debug release; do
  for pair in "base svm_0011" "vtxbase $prev"; do
    set -- $pair
    a=$(cut -d' ' -f1 "$W/$1.spark-$cfg"); b=$(cut -d' ' -f1 "$W/$2.spark-$cfg")
    if [ "$a" = "$b" ]; then echo "K1 patches $1 -> $2: Spark kernel $cfg identical  $a"
    elif [ $cfg = debug ]; then echo "K1 patches $1 -> $2: Spark kernel debug differs (line numbers; release decides)"
    else echo "K1 patches $1 -> $2: Spark kernel release DIFFERENT"; rc=1; fi
  done
done
rm -rf "$W/s" "$W/v" "$W/r" "$W/b" "$W/ref"
exit $rc
