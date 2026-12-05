#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# uno-vmm 8.1: build the libFuzzer harnesses of libvmm's virtio-blk and virtio-net (as the cell VMM ships them:
# x86_64, PCI transport, debug build = asserts trap) with ASan + UBSan, in the uno-fuzz:1 container (clang-18
# with compiler-rt; the stand image uno-vmm-stand:1 has no libFuzzer runtime).
#
#   v13/fuzz/libvmm/build.sh                     # -> $OUT/fuzz_blk, $OUT/fuzz_net (ONLY=blk or ONLY=net: one)
#   LIBVMM=<patched libvmm tree> SDK_INC=<microkit board include dir> OUT=<dir> v13/fuzz/libvmm/build.sh
#
# LIBVMM: the libvmm tree with v13/patches/libvmm applied (default: this worktree's build, build/v13/libvmm in
#         the stand cache). SDK_INC: <microkit sdk>/board/x86_64_generic_svm/debug/include (the seL4 types and
#         CONFIG_DEBUG_BUILD). OUT: where the binaries go (default ~/.cache/uno-vmm-build/fuzz81/bin).
# Then run: v13/fuzz/libvmm/run.sh (fuzz) or v13/fuzz/libvmm/replay.sh (the regression inputs).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
WT=$(cd "$HERE/../../.." && pwd)
CACHE=${UNO_CACHE:-$HOME/.cache/uno-vmm-build}
LIBVMM=${LIBVMM:-$CACHE/fuzz81/libvmm}
SDK_INC=${SDK_INC:-$CACHE/fuzz81/sdk/include}
OUT=${OUT:-$CACHE/fuzz81/bin}
IMAGE=${UNO_FUZZ_IMAGE:-uno-fuzz:1}
for d in "$LIBVMM/src/virtio" "$SDK_INC/sel4"; do
  [ -d "$d" ] || { echo "build.sh: $d missing (set LIBVMM / SDK_INC)" >&2; exit 1; }
done
mkdir -p "$OUT"

# inside the container: /h = this directory, /l = libvmm, /s = SDK include, /r = manager/ring, /o = OUT
exec docker run --rm --entrypoint sh --user "$(id -u):$(id -g)" -e ONLY="${ONLY:-blk net}" \
  -v "$HERE:/h:ro" -v "$LIBVMM:/l:ro" -v "$SDK_INC:/s:ro" -v "$WT/manager/ring:/r:ro" -v "$OUT:/o" \
  "$IMAGE" -c '
set -eu
SAN=${SAN:-fuzzer,address,undefined}
CFLAGS="-g -O1 -fno-omit-frame-pointer -fsanitize=$SAN -fno-sanitize-recover=undefined
  -fno-sanitize=function,alignment -std=gnu11 -w
  -I/h/stub -I/s -I/l/include -I/l/dep/sddf/include -I/l/dep/sddf/include/microkit -I/r
  -DBOARD_x86_64_generic_svm -DSDDF_VIRTIO_PCI_TRANSPORT_SKIP_BUS_CHECK"
LIB="/l/src/virtio/virtio.c /l/src/virtio/iterator.c /l/src/virtio/pci.c /l/src/guest_ram.c /l/src/util/util.c
  /l/dep/sddf/util/fsmalloc.c /l/dep/sddf/util/bitarray.c /h/fuzz_common.c"
set -x
for h in $ONLY; do
  case $h in blk) dev=block ;; net) dev=net ;; *) echo "unknown harness $h" >&2; exit 1 ;; esac
  clang-18 $CFLAGS -o /o/fuzz_$h.new /h/fuzz_$h.c /l/src/virtio/$dev.c $LIB
  mv /o/fuzz_$h.new /o/fuzz_$h
done
'
