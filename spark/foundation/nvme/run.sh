#!/bin/bash
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Boot the Foundation NVMe stand in QEMU q35 and judge it.
#   run.sh <build dir> [--no-iommu] [--timeout S] [--disk FILE] [--disk-mib N] [--fresh] [--kvm] [--expect-refuse|--expect-timeout|--expect-foreign|--expect-no-partition] [--partition-name NAME]
#          [--kill-after-ms N] [--expect-reset] [--expect-storage-failed] [--com2]
#   --expect-storm: an image built with FND_META_EXTRA=--fault-flush-all STORM=N: the FLUSH storm runs the controller into
#          3 resets in a row, the driver marks it failed, every request is still answered (fast-fail, no hang)
#   --expect-storage-failed: a storage image built with --fault-flush: the dropped FLUSH times out, the Storage PD
#          fails loudly (E_STORAGE_FAILED, sticky) and the Guardian reports it — no retry, no hang (M1_SPEC §13.5)
#   --expect-reset: the image has the dead-man PD; QEMU runs with -no-reboot and the run is good when the client
#   passed and the machine was then reset by the watchdog. --com2: the image was built for COM2 (FND_COM=0x2f8)
#   --kill-after-ms N: a power cut - kill -9 of QEMU N ms after the start (during the writes for small N); the run
#   is "killed", the next normal run on the same disk must find an intact marker and pass (M1_SPEC §13.8)
#   --expect-refuse: the run is good when the driver refuses to start ("NVME|FND: ... not starting") - for the
#   negative checks (wrong PCI address or BAR0, no IOMMU)
# QEMU: q35, TCG (or --kvm), 2 GiB, `-device intel-iommu,intremap=on` unless --no-iommu, the NVMe at 00:04.0
# over a raw 16 MiB GPT disk image (one FAT partition = the client's partition 0), cache=none so that a
# FLUSH reaches the file. Waits for the client's verdict line, then reads the marker block and the first
# data block back from the image on the host and checks them against what the client reported.
# Environment: SDK (Microkit SDK of the image, for the kernel ELF), CONFIG (debug|release).
set -u
DIR=${1:?build dir}; shift
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/scripts/host.sh"
CONFIG=${CONFIG:-debug}
# The SDK of the image: the patched one (our kernel) when built, else upstream - as the Makefile picks it
if [ -z "${SDK:-}" ]; then
  if [ -f "$SPARK_CELLS_SDK/board/x86_64_generic/$CONFIG/elf/sel4_32.elf" ]; then SDK=$SPARK_CELLS_SDK; else SDK=$SPARK_MICROKIT_SDK; fi
fi
STORE=0; IOMMU=1; INTREMAP=on; TMO=120; DISK=$DIR/disk.img; DISK_MIB=16; FRESH=0; ACCEL=tcg; EXPECT=pass; KILL_MS=0; COM=1; PNAME=uno-fnd
while [ $# -gt 0 ]; do
  case "$1" in
    --no-iommu) IOMMU=0 ;;
    --no-intremap) INTREMAP=off ;;
    --timeout) TMO=$2; shift ;;
    --disk) DISK=$2; shift ;;
    --disk-mib) DISK_MIB=$2; shift ;;                 # size of a new disk image (with --fresh or when it does not exist); default 16
    --fresh) FRESH=1 ;;
    --kvm) ACCEL=kvm ;;
    --expect-refuse) EXPECT=refused ;;
    --expect-timeout) EXPECT=timeout-path ;;
    --expect-foreign) EXPECT=foreign ;;
    --kill-after-ms) KILL_MS=$2; EXPECT=killed; shift ;;
    --expect-reset) EXPECT=reset ;;
    --expect-storage-failed) EXPECT=storage-failed ;;
    --expect-storm) EXPECT=storm ;;                    # --fault-flush-all + STORM=N: the controller is marked failed after 3 resets in a row, every request answered
    --com2) COM=2 ;;
    --partition-name) PNAME=$2; shift ;;              # what partition 1 of the test disk is called (default uno-fnd)
    --expect-no-partition) EXPECT=no-partition ;;
    --store) STORE=1 ;;                               # the Storage PD image: the verdict is FND-STORE: PASS|FAIL
    *) echo "run.sh: unknown option $1" >&2; exit 2 ;;
  esac
  shift
done
KERNEL=$SDK/board/x86_64_generic/$CONFIG/elf/sel4_32.elf
[ -f "$KERNEL" ] || { echo "no kernel $KERNEL" >&2; exit 2; }
[ -f "$DIR/loader.img" ] || { echo "no image in $DIR (make)" >&2; exit 2; }
command -v qemu-system-x86_64 >/dev/null || { echo "no qemu-system-x86_64 in PATH" >&2; exit 2; }

if [ "$FRESH" = 1 ] || [ ! -f "$DISK" ]; then
  rm -f "$DISK"
  # the pinned sDDF's tool: GPT, one partition from sector 2048, FAT12 inside (the client ignores the FS)
  (cd "$(dirname "$DISK")" && "$DIR/sddf/tools/mkvirtdisk" "$(basename "$DISK")" 1 512 $((DISK_MIB * 1048576)) GPT >/dev/null) \
    || { echo "mkvirtdisk failed (needs gdisk and mkfs.fat in PATH)" >&2; exit 2; }
  # wipe the FAT mkvirtdisk put into the partition: the client writes only a partition that is empty
  # (block 0 all zeros) or carries its marker - the guard for a real machine's disk
  P1=$(sgdisk -i 1 "$DISK" 2>/dev/null | sed -n 's/^First sector: \([0-9]*\).*/\1/p')
  P1END=$(sgdisk -i 1 "$DISK" 2>/dev/null | sed -n 's/^Last sector: \([0-9]*\).*/\1/p')
  [ -n "$P1" ] && [ -n "$P1END" ] || { echo "cannot read the partition table of the new $DISK (sgdisk)" >&2; exit 2; }
  dd if=/dev/zero of="$DISK" bs=512 seek="$P1" count=$((P1END - P1 + 1)) conv=notrunc status=none
  echo "[run] new disk image $DISK, $DISK_MIB MiB (partition 1 zeroed)"
fi
PSTART=$(sgdisk -i 1 "$DISK" 2>/dev/null | sed -n 's/^First sector: \([0-9]*\).*/\1/p')
[ -n "$PSTART" ] || { echo "cannot read the partition table of $DISK (sgdisk)" >&2; exit 2; }
# the client's partition by GPT name (patch 0007): name partition 1 of the test disk
if [ -n "$PNAME" ]; then sgdisk -c "1:$PNAME" "$DISK" >/dev/null 2>&1 || { echo "sgdisk -c 1:$PNAME failed" >&2; exit 2; }; fi

LOG=$DIR/run.log
part_hash() { python3 - "$DISK" "$PSTART" <<'EOF'
import sys, hashlib
disk, pstart = sys.argv[1], int(sys.argv[2])
with open(disk, "rb") as f:
    f.seek(pstart * 512); print(hashlib.sha256(f.read()).hexdigest())
EOF
}
PRE_HASH=$(part_hash)
IOMMU_DEV=
[ "$IOMMU" = 1 ] && IOMMU_DEV="-device intel-iommu,intremap=$INTREMAP"
# +rdrand: the Storage PD draws the disk uuid from it (the Rust Guardian its keys), as on the servers and in
# cell-system/scripts/netcheck.py; without it the PDs fall back to the TSC (and say so on the console)
if [ "$ACCEL" = kvm ]; then CPU=host; else CPU="qemu64,+fsgsbase,+pdpe1gb,+xsave,+xsaveopt,+rdrand"; fi
CACHE=${FND_QEMU_CACHE:-none}
# COM2: the second -serial is COM2; the debug kernel's own console follows the multiboot command line
if [ "$COM" = 2 ]; then SERIAL="-serial null -serial mon:stdio"; APPEND="-append console_port=0x2f8,debug_port=0x2f8"; else SERIAL="-serial mon:stdio"; APPEND=; fi
[ "$EXPECT" = reset ] && NOREBOOT=-no-reboot || NOREBOOT=
boot() {
  qemu-system-x86_64 -machine q35 -accel "$ACCEL" -cpu "$CPU" -m 2G -display none -nographic $SERIAL $NOREBOOT \
    -kernel "$KERNEL" -initrd "$DIR/loader.img" $APPEND \
    $IOMMU_DEV -device nvme,drive=hd,serial=FND_NVME_0001,addr=0x4.0 \
    -drive "file=$DISK,if=none,format=raw,id=hd,cache=$CACHE" -d guest_errors </dev/null >"$LOG" 2>&1 &
  QPID=$!
}
START=$(date +%s.%N)
boot
sleep 0.5
if ! kill -0 $QPID 2>/dev/null && grep -q "O_DIRECT\|cache=none\|Invalid argument" "$LOG"; then
  echo "[run] cache=none not possible on this file system, using writeback"
  CACHE=writeback; START=$(date +%s.%N); boot
fi
END=$(( $(date +%s) + TMO ))
RESULT=timeout
KILL_AT=$(python3 -c "print($START + $KILL_MS / 1000.0)")
while kill -0 $QPID 2>/dev/null; do
  if [ "$KILL_MS" != 0 ] && python3 -c "import time,sys; sys.exit(0 if time.time() >= $KILL_AT else 1)"; then
    kill -9 $QPID; RESULT=killed; break
  fi
  if [ "$STORE" = 1 ]; then
    if grep -q -E "FND-(STORE|GUARD): PASS" "$LOG"; then RESULT=pass; break; fi
    if grep -q -E "FND-(STORE|GUARD): FAIL|STORAGE\|FND: PANIC|GUARDIAN\|FND: PANIC|GUARDIAN\|FAIL" "$LOG"; then
      RESULT=fail
      # the Guardian saw E_STORAGE_FAILED (code 1) and the driver's timeout ran: the failure arrived the honest way
      if grep -q -E "storage error 1 at lsn" "$LOG" && { [ "$CONFIG" != debug ] || grep -q "has no completion after" "$LOG"; }; then RESULT=storage-failed; fi
      break
    fi
  fi
  if [ "$EXPECT" != reset ] && grep -q "FND-NVME: PASS" "$LOG"; then RESULT=pass; break; fi
  if grep -q "NVME|FND: .*not starting" "$LOG"; then RESULT=refused; break; fi
  if grep -q "BLK_VIRT|ERROR: FND: no GPT partition named" "$LOG"; then RESULT=no-partition; break; fi
  if grep -q "FND-NVME: FAIL" "$LOG" && grep -q "writes 15/15, flush 1/2, reads 15/15, error paths answered 4/4, verify mismatches 0" "$LOG"; then
    # the timeout path (0003 + 0006): exactly the dropped FLUSH failed, the controller was reset and served everything
    # after it (the driver's own lines are only on the debug kernel; the client's summary tells the same on release)
    if [ "$CONFIG" != debug ] || { grep -q "has no completion after" "$LOG" && grep -q "controller reset 1 done: ready again" "$LOG"; }; then RESULT=timeout-path; else RESULT=timeout-no-recovery; fi
    break
  fi
  if grep -q "FND-NVME: FAIL" "$LOG" && grep -q "controller marked failed" "$LOG" && grep -q -E "storm answered [0-9]+/[0-9]+ \(all\)" "$LOG"; then RESULT=storm; break; fi
  if grep -q "FND-NVME: FAIL" "$LOG" && grep -q "has no completion after" "$LOG"; then RESULT=timeout-no-recovery; break; fi
  if grep -q "FND-NVME: FAIL" "$LOG" && grep -q "not our partition, refusing to write" "$LOG"; then RESULT=foreign; break; fi
  if grep -q -E "FND-NVME: FAIL|CLIENT\|ERROR|MON\|ERROR|panicked|Error: " "$LOG"; then RESULT=fail; break; fi
  [ "$(date +%s)" -ge "$END" ] && break
  [ "$KILL_MS" != 0 ] && sleep 0.01 || sleep 0.2
done
STOP=$(date +%s.%N)
if [ "$EXPECT" = reset ] && ! kill -0 $QPID 2>/dev/null && grep -q "FND-NVME: PASS" "$LOG" && grep -q "resetting the machine" "$LOG"; then RESULT=reset; fi
sleep 0.3
kill $QPID 2>/dev/null; wait $QPID 2>/dev/null

grep -v '^\s*$' "$LOG" | grep -v "Create VTD context table" | grep -E "IOMMU|DMAR|iommu|FND|CLIENT|MON\||Error|error|fault|FAULT|panicked|qemu-system" | tail -40
WALL=$(python3 -c "print('%.1f' % ($STOP-$START))")
echo "[run] result: $RESULT (expected $EXPECT), wall ${WALL} s from QEMU start (accel $ACCEL, iommu $IOMMU intremap $INTREMAP, cache $CACHE)"
if [ "$RESULT" = killed ]; then
  echo "[run] killed at ${KILL_MS} ms; last client line: $(grep 'FND|' "$LOG" | tail -1)"
  python3 - "$DISK" "$PSTART" <<'EOF'
import struct, sys
disk, pstart = sys.argv[1], int(sys.argv[2])
with open(disk, "rb") as f:
    f.seek(pstart * 512 + 100 * 4096); magic, gen, seed, blocks, check = struct.unpack("<8sIIII", f.read(24))
    f.seek(pstart * 512); b0 = f.read(4096)
ok = magic == b"FNDNVME1" and check == (gen ^ seed ^ blocks ^ 0x464e4421)
# the data were written before the marker: block 0 carries the marker's seed, or the next one if the kill
# came between the data of the next cycle and its marker
def matches(s): return all(b0[j] == ((j * 7 + s * 17 + 1) & 0xff) for j in range(4096))
if matches(seed): data = "pattern of seed %d (the committed cycle)" % seed
elif matches(seed + 1): data = "pattern of seed %d (the next cycle, cut before its marker)" % (seed + 1)
else: data = "NEITHER seed %d NOR %d: INCONSISTENT" % (seed, seed + 1); ok = False
print("[host] after the kill: marker %s gen=%d seed=%d -> %s; data block 0: %s" % (magic, gen, seed, "intact" if ok else "DAMAGED", data))
sys.exit(0 if ok else 1)
EOF
  exit $?
fi
if [ "$EXPECT" != pass ]; then
  [ "$RESULT" = "$EXPECT" ] && exit 0
  exit 1
fi

# Phase times: the client's TSC cycles over the frequency the debug kernel prints (emulator numbers under TCG)
MHZ=$(grep -o "TSC Mhz [0-9]*" "$LOG" | head -1 | awk '{print $3}')
if [ -n "$MHZ" ] && grep -q "kcycles" "$LOG"; then
  echo "[run] phase times (TSC $MHZ MHz; TCG: emulator numbers, not hardware):"
  grep -o "FND|phase [a-z-]*: [0-9]* kcycles" "$LOG" | awk -v mhz="$MHZ" '{ printf "[run]   %-14s %8.1f ms\n", $2, $3 * 1000 / mhz / 1000 }'
fi

# Host-side check: the marker block and data block 0 as the file has them now.
if [ "$STORE" = 1 ]; then
  grep -o -E "FND-(STORE|GUARD): .*" "$LOG" | tail -1
  grep -E "STORAGE\|FND:|GUARDIAN\|" "$LOG" | sed 's/^/    /' | tail -14
  echo "[host] storage image: persistence is judged by the next boot's replay (generation), not by the host"
  [ "$RESULT" = pass ] && exit 0
  exit 1
fi
VERDICT=$(grep -o "FND-NVME: [A-Z]* .*" "$LOG" | tail -1)
case "$VERDICT" in *mode=read-only*)
  POST_HASH=$(part_hash)
  if [ "$PRE_HASH" = "$POST_HASH" ]; then echo "[host] read-only run: the partition's SHA-256 is unchanged ($PRE_HASH)"; exit 0; fi
  echo "[host] read-only run but the partition CHANGED: $PRE_HASH -> $POST_HASH"; exit 1 ;;
esac
python3 - "$DISK" "$PSTART" "$VERDICT" <<'EOF'
import struct, sys, re
disk, pstart, verdict = sys.argv[1], int(sys.argv[2]), sys.argv[3]
m = re.search(r"gen=(\d+) seed=(\d+) blocks=(\d+)", verdict)
if not m:
    print("[host] no verdict with gen/seed in the log, skipping the disk check"); sys.exit(1)
gen, seed, blocks = map(int, m.groups())
base = pstart * 512
with open(disk, "rb") as f:
    f.seek(base + 100 * 4096); magic, mgen, mseed, mblocks, check = struct.unpack("<8sIIII", f.read(24))
    f.seek(base); b0 = f.read(4096)
ok = magic == b"FNDNVME1" and mgen == gen and mseed == seed and mblocks == blocks
bad = sum(1 for j in range(4096) if b0[j] != ((0 * 131 + j * 7 + seed * 17 + 1) & 0xff))
print("[host] marker in the image: %s gen=%d seed=%d blocks=%d -> %s; data block 0: %d bytes differ -> %s"
      % (magic, mgen, mseed, mblocks, "matches" if ok else "DOES NOT MATCH", bad, "matches" if bad == 0 else "DOES NOT MATCH"))
sys.exit(0 if ok and bad == 0 else 1)
EOF
HOST=$?
[ "$RESULT" = pass ] && [ "$HOST" = 0 ] && exit 0
exit 1
