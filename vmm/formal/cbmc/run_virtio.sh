#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Bounded model checking of libvmm's guest-facing virtio walls with CBMC:
#   - virtio_pci:   src/virtio/pci.c + blk/net device_config (patched with v13 0006)
#   - virtio_ring:  src/virtio/virtio.c ring accessors + patched guest_ram.c (v13 0002 + 0007)
#   - virtio_chain: src/virtio/iterator.c + src/virtio/virtio.c scatter-gather copies (v13 0002 + 0007)
#   - virtio_mmio:  src/virtio/mmio.c (aarch64 transport, patched with v13 0014)
#   - wrap/indirect: unsigned-overflow checks of the copies (v13 0015) and the indirect walk's index (0014)
#
# Usage:
#   PATH=~/opt/cbmc/usr/bin:$PATH ./run_virtio.sh [all|pci|ring|iter|copy|mmio|wrap]
#   LIBVMM=/path/to/libvmm PATH=~/opt/cbmc/usr/bin:$PATH ./run_virtio.sh
set -u
cd "$(dirname "$0")" || exit 2

CBMC_BIN=${CBMC_BIN:-}
if [ -n "$CBMC_BIN" ]; then
    PATH="$CBMC_BIN:$PATH"
fi
command -v cbmc >/dev/null || { echo "cbmc not in PATH (set CBMC_BIN or add ~/opt/cbmc/usr/bin)"; exit 2; }

LIBVMM=${LIBVMM:-../../vendor/libvmm}
if [ ! -d "$LIBVMM/src/virtio" ]; then
    echo "libvmm source missing at $LIBVMM (run make deps or set LIBVMM=/path/to/libvmm)" >&2
    exit 2
fi

PATCH_DIR=../../v13/patches/libvmm
BUILD=build/virtio
rm -rf "$BUILD"
mkdir -p "$BUILD/patched" "$BUILD/unpatched"

# Prepare patched copy (v13/patches/libvmm/0002, 0006, 0007, 0014, 0015) and unpatched copy in build/virtio/.
cp -r "$LIBVMM/src" "$LIBVMM/include" "$BUILD/patched/"
cp -r "$LIBVMM/src" "$LIBVMM/include" "$BUILD/unpatched/"
for p in \
    "$PATCH_DIR/0002-guest_ram-refuse-a-region-whose-end-wraps-past-2-64-.patch" \
    "$PATCH_DIR/0006-virtio-pci-bound-the-guest-s-queue-index-and-size-an.patch" \
    "$PATCH_DIR/0007-virtio-a-queue-the-guest-did-not-set-up-or-set-up-ou.patch" \
    "$PATCH_DIR/0014-virtio-mmio-bound-the-guest-s-queue-index-size-and-notify.patch" \
    "$PATCH_DIR/0015-virtio-offset-length-and-descriptor-address-offset-m.patch"; do
    (cd "$BUILD/patched" && patch -s -p1 < "$OLDPWD/$p") || { echo "patch failed: $p" >&2; exit 2; }
done

prepare_dir() {
    dir=$1
    {
        printf '#include <stdbool.h>\n#include <stdint.h>\n'
        sed -n '/^bool ranges_overlap/,/^}/p' "$dir/src/util/util.c"
    } > "$dir/ranges_overlap_src.c"
    cp "$dir/src/guest_ram.c" "$dir/guest_ram_src.c"
    cp "$dir/src/virtio/pci.c" "$dir/virtio_pci_src.c"
    cp "$dir/src/virtio/virtio.c" "$dir/virtio_core_src.c"
    cp "$dir/src/virtio/iterator.c" "$dir/virtio_iter_src.c"
    cp "$dir/src/virtio/mmio.c" "$dir/virtio_mmio_src.c"
    sed -n '/^static inline bool virtio_blk_get_device_config/,/^}/p; /^static inline bool virtio_blk_set_device_config/,/^}/p' \
        "$dir/src/virtio/block.c" > "$dir/virtio_blk_cfg_src.c"
    sed -n '/^static bool virtio_net_get_device_config/,/^}/p; /^static bool virtio_net_set_device_config/,/^}/p' \
        "$dir/src/virtio/net.c" > "$dir/virtio_net_cfg_src.c"
}
prepare_dir "$BUILD/patched"
prepare_dir "$BUILD/unpatched"

# Unsigned arithmetic wrap in virtio.c (last_idx++, used_ring->idx++, and GPA offset checks) is
# standard C11 modulo-2^N; keep bounds, pointer, pointer-overflow, signed-overflow, div-by-zero,
# undefined-shift, and unwinding-assertions enabled on all runs.
BASE_CHECKS="--slice-formula --bounds-check --pointer-check --pointer-overflow-check --signed-overflow-check --div-by-zero-check --undefined-shift-check --unwinding-assertions"
INC_PATCHED="-I stubs_virtio -I $BUILD/patched -I $BUILD/patched/include"
INC_UNPATCHED="-I stubs_virtio -I $BUILD/unpatched -I $BUILD/unpatched/include"

rc=0
: > "$BUILD/summary.tsv"

run_case() {
    name=$1; want=$2; shift 2
    log="$BUILD/${name}.log"
    start=$(date +%s)
    cbmc "$@" $BASE_CHECKS > "$log" 2>&1
    end=$(date +%s)
    verdict=$(grep -E '^VERIFICATION (SUCCESSFUL|FAILED)$' "$log" | tail -1)
    summary=$(grep -E '^\*\* [0-9]+ of [0-9]+ failed|^\*\* 0 of' "$log" | tail -1)
    printf '%s\t%s\t%s\t%ss\n' "$name" "${verdict:-NO VERDICT}" "${summary:-$(tail -1 "$log")}" "$((end - start))" | tee -a "$BUILD/summary.tsv"
    if [ "$want" = "PASS" ]; then
        [ "$verdict" = "VERIFICATION SUCCESSFUL" ] || rc=1
    elif [ "$want" = "FAIL" ]; then
        [ "$verdict" = "VERIFICATION FAILED" ] || rc=1
    fi
}

sel=${1:-all}

if [ "$sel" = all ] || [ "$sel" = pci ]; then
    run_case virtio_pci PASS harness_virtio_pci.c $INC_PATCHED --unwind 5
    run_case virtio_pci_reach FAIL harness_virtio_pci.c $INC_PATCHED -DVP_EXPECT_FAIL --unwind 5
    run_case virtio_pci_unpatched FAIL harness_virtio_pci.c $INC_UNPATCHED --unwind 5
fi

VIRTIO_P_SRCS="$BUILD/patched/ranges_overlap_src.c $BUILD/patched/guest_ram_src.c $BUILD/patched/virtio_iter_src.c $BUILD/patched/virtio_core_src.c"
VIRTIO_U_SRCS="$BUILD/unpatched/ranges_overlap_src.c $BUILD/unpatched/guest_ram_src.c $BUILD/unpatched/virtio_iter_src.c $BUILD/unpatched/virtio_core_src.c"
COPY_P_SRCS="$BUILD/patched/ranges_overlap_src.c $BUILD/patched/guest_ram_src.c $BUILD/patched/virtio_core_src.c"
COPY_U_SRCS="$BUILD/unpatched/ranges_overlap_src.c $BUILD/unpatched/guest_ram_src.c $BUILD/unpatched/virtio_core_src.c"

if [ "$sel" = all ] || [ "$sel" = ring ]; then
    run_case virtio_ring PASS harness_virtio_ring.c $VIRTIO_P_SRCS $INC_PATCHED --unwind 6
    run_case virtio_ring_reach FAIL harness_virtio_ring.c $VIRTIO_P_SRCS $INC_PATCHED -DVR_EXPECT_FAIL --unwind 6
    run_case virtio_ring_unpatched FAIL harness_virtio_ring.c $VIRTIO_U_SRCS $INC_UNPATCHED --unwind 6
fi

if [ "$sel" = all ] || [ "$sel" = iter ]; then
    run_case virtio_iter PASS harness_virtio_iter.c $VIRTIO_P_SRCS $INC_PATCHED --unwind 9
    run_case virtio_iter_reach FAIL harness_virtio_iter.c $VIRTIO_P_SRCS $INC_PATCHED -DVI_EXPECT_FAIL --unwind 9
    run_case virtio_iter_unpatched FAIL harness_virtio_iter.c $VIRTIO_U_SRCS $INC_UNPATCHED --unwind 9
fi

if [ "$sel" = all ] || [ "$sel" = copy ]; then
    run_case virtio_payload_len PASS harness_virtio_copy.c $COPY_P_SRCS $INC_PATCHED -DVC_OP=0 --unwind 10
    run_case virtio_payload_len_reach FAIL harness_virtio_copy.c $COPY_P_SRCS $INC_PATCHED -DVC_OP=0 -DVC_EXPECT_FAIL --unwind 10
    run_case virtio_read_chain PASS harness_virtio_copy.c $COPY_P_SRCS $INC_PATCHED -DVC_OP=1 --unwind 10
    run_case virtio_read_chain_reach FAIL harness_virtio_copy.c $COPY_P_SRCS $INC_PATCHED -DVC_OP=1 -DVC_EXPECT_FAIL --unwind 10
    run_case virtio_read_chain_unpatched FAIL harness_virtio_copy.c $COPY_U_SRCS $INC_UNPATCHED -DVC_OP=1 --unwind 10
    run_case virtio_write_chain PASS harness_virtio_copy.c $COPY_P_SRCS $INC_PATCHED -DVC_OP=2 --unwind 10
    run_case virtio_write_chain_reach FAIL harness_virtio_copy.c $COPY_P_SRCS $INC_PATCHED -DVC_OP=2 -DVC_EXPECT_FAIL --unwind 10
    run_case virtio_write_chain_unpatched FAIL harness_virtio_copy.c $COPY_U_SRCS $INC_UNPATCHED -DVC_OP=2 --unwind 10
fi

if [ "$sel" = all ] || [ "$sel" = mmio ]; then
    run_case virtio_mmio PASS harness_virtio_mmio.c $INC_PATCHED --unwind 5
    # Upstream mmio.c without 0014: queue index, size and notify are not bounded.
    run_case virtio_mmio_unpatched FAIL harness_virtio_mmio.c $INC_UNPATCHED --unwind 5
fi

if [ "$sel" = all ] || [ "$sel" = wrap ]; then
    # The indirect walk rechecks its index (0014); the copies refuse a wrapping address (0015).
    run_case virtio_iter_indirect_recheck PASS harness_virtio_iter.c $VIRTIO_P_SRCS $INC_PATCHED -DVI_PROBE_SHRINK --unwind 9
    run_case virtio_read_wrap PASS harness_virtio_copy.c $COPY_P_SRCS $INC_PATCHED -DVC_OP=1 --unsigned-overflow-check --unwind 10
    run_case virtio_write_wrap PASS harness_virtio_copy.c $COPY_P_SRCS $INC_PATCHED -DVC_OP=2 --unsigned-overflow-check --unwind 10
fi

echo "---"
cat "$BUILD/summary.tsv"
echo "rc=$rc"
exit $rc
