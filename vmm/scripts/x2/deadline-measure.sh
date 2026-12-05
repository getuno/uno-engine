#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Kernel entries per guest timer tick in the X2 system (Linux guest with several VCPUs on SVM, QEMU
# TCG): guest timers through the sDDF timer driver (X2_DEADLINE=0, the X2 VMM as before
# x2/patches/libvmm/0002) against a deadline on the VMEnter of every VCPU thread (X2_DEADLINE=1).
# One debug kernel for both modes, with KernelX86SVMDeadline and tests/svm/count-entries.patch
# (kernel entry counters; MEASUREMENT ONLY), in its own SDK under <work dir>. The usual x2-smp-run
# steps run first (so each run is also an x2-smp-run), then two windows: every CPU of the guest
# busy for 5 s (one awk loop per CPU), then idle for 5 s (sleep). The VMM prints its counters and
# the kernel's at the start and end of each window (status port 'T' / 'U').
# Emulator figures (QEMU TCG, nested SVM, all VCPUs on one host core), NOT hardware.
# Usage: deadline-measure.sh <work dir>     (RUNS=2 runs per mode; MODES="0 1"; VCPUS=4;
#                                             TICK_MIN_US=20000, the X2 emulation aid)
set -eu
W=$1
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
RUNS=${RUNS:-2}
MODES=${MODES:-0 1}
VCPUS=${VCPUS:-4}
TICK_MIN_US=${TICK_MIN_US:-20000}
JOBS=${JOBS:-4}
CFG=debug
mkdir -p "$W"

# --- the counting kernel, once: an SDK the X2 builds of both modes copy their board from ----------
K=$W/v5
if [ ! -f "$K/sdk/board/x86_64_generic_svm/$CFG/elf/sel4_32.elf" ]; then
  echo "[x2-measure] counting kernel (SDK in $K)"
  rm -rf "$K"; mkdir -p "$K"
  SDK_WORK=$K SDK_PREPARE=$ROOT/scripts/svm/prepare-src-count.sh SDK_KOPTS=-DKernelX86SVMDeadline=ON JOBS=$JOBS \
    "$ROOT/scripts/v5/make-sdk.sh" $CFG > "$W/sdk.log" 2>&1 || { echo "[x2-measure] SDK failed, see $W/sdk.log"; tail -20 "$W/sdk.log"; exit 1; }
fi

# --- the steps: x2-smp-run, then the two windows -------------------------------------------------
python3 -I "$ROOT/scripts/x2/steps.py" --name smp --vcpus "$VCPUS" --config $CFG -o "$W/base-steps.json"
python3 -I - "$W/base-steps.json" "$W/steps.json" "$VCPUS" <<'EOF'
import json, sys
steps = json.load(open(sys.argv[1]))
n = int(sys.argv[3])
port = "dd of=/dev/port bs=1 seek=1504 count=1 2>/dev/null"
loop = "awk 'BEGIN{srand(); t=srand(); while (srand() - t < 5) n++; print \"BUSY_\" (n > 0)}'"
busy = ("echo -n T | %s; for i in %s; do %s & done; wait; echo -n U | %s; echo TICKW_$((2+2))\n"
        % (port, " ".join(str(i) for i in range(n)), loop, port))
idle = "echo -n T | %s; sleep 5; echo -n U | %s; echo TICKW_$((3+3))\n" % (port, port)
assert "send" not in steps[-1]
steps[-1]["send"] = busy
steps.append({"name": "tick window: every CPU busy 5 s", "expect": "TICK_WINDOW end[^\\n]*\\n(.*\\n)*?.*TICKW_4",
              "timeout": 240, "send": idle})
steps.append({"name": "tick window: guest idle 5 s", "expect": "TICK_WINDOW end[^\\n]*\\n(.*\\n)*?.*TICKW_6", "timeout": 240})
json.dump(steps, open(sys.argv[2], "w"), indent=1)
EOF

rc=0
for mode in $MODES; do
  B=$W/build-$mode
  O=$W/out-$mode
  echo "[x2-measure] X2_DEADLINE=$mode: building"
  rm -rf "$B" "$O"
  mkdir -p "$B/v5"
  # the X2 SDK rule depends on the V5a kernel: this copy (older stamp first) counts as up to date
  touch "$B/v5/.kernel-deadline-1"
  sleep 1
  cp -a "$K/sdk" "$B/v5/sdk"
  find "$B/v5/sdk" -exec touch {} +
  X2_SDK_DIR=$B/x2/sdk X2_BOARD_SRC=$B/v5/sdk make -s -C "$ROOT" x2-smp BUILD="$B" X2_OUT="$O" \
    X2_VCPUS="$VCPUS" X2_ONLINE="$VCPUS" X2_DEADLINE="$mode" X2_TICK_MIN_US="$TICK_MIN_US" X2_CONFIG=$CFG \
    V5_DEADLINE=1 JOBS="$JOBS" > "$W/build-$mode.log" 2>&1 ||
    { echo "[x2-measure] build failed, see $W/build-$mode.log"; tail -20 "$W/build-$mode.log"; exit 1; }
  img=$(ls "$O"/loader-smp*.img | head -1)
  r=1
  while [ $r -le "$RUNS" ]; do
    disk=$O/blk_storage
    rm -f "$disk" && "$B/x2/libvmm/dep/sddf/tools/mkvirtdisk" "$disk" 1 512 16777216 GPT >/dev/null
    if python3 -I "$ROOT/scripts/v5/run_amd.py" --img "$img" --kernel "$O/sel4_32.elf" --cpu 'EPYC,+svm,+npt' \
         --steps "$W/steps.json" --timeout 1200 --http --log "$W/console-$mode-$r.log" --result "$W/run-$mode-$r.json" \
         --post-cmd "MTOOLS_SKIP_CHECK=1 mtype -i $disk@@1M ::/x2.txt | grep -q \"UNO_X2_DISK_2_\$TOKEN\"" \
         -- -drive file="$disk",format=raw,if=none,id=hd -device virtio-blk-pci,drive=hd,addr=0x3.0 \
            -device virtio-net-pci,netdev=netdev0,addr=0x2.0 -netdev user,id=netdev0 \
         > "$W/run-$mode-$r.out" 2>&1; then
      echo "[x2-measure] X2_DEADLINE=$mode run $r: x2-smp-run steps + windows PASS"
    else
      echo "[x2-measure] X2_DEADLINE=$mode run $r: FAIL (see $W/run-$mode-$r.out)"; rc=1
    fi
    r=$((r + 1))
  done
done

python3 -I - "$W" "$VCPUS" "$TICK_MIN_US" $MODES <<'EOF' | tee "$W/result.txt"
import glob, re, sys
W, vcpus, tick_min, modes = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4:]
win_re = re.compile(r"TICK_WINDOW (begin|end) tsc (\d+) timer_irqs (\d+) deadline_exits (\d+) timer_ntfns (\d+) "
                    r"driver_arms (\d+) deadline_mode (\d)")
ke_re = re.compile(r"KENTRY cpu 0 syscall (\d+) vmenter (\d+) vmexit (\d+) vmexit_intr (\d+) irq (\d+)")
mhz_re = re.compile(r"TSC Mhz (\d+)")
print("Kernel entries per guest timer tick, X2 (%s VCPUs, local APIC timers at most every %s us), QEMU TCG"
      % (vcpus, tick_min))
print("(emulator, not hardware); mode: 0 = guest timers through the sDDF timer driver, 1 = a deadline on the")
print("VMEnter of every VCPU thread (svm/0012 + x2/patches/libvmm/0002)")
print("%-4s %-4s %-5s %6s %7s %8s %9s %8s %8s %8s %8s %8s %7s %7s %8s" % (
    "mode", "run", "win", "ticks", "ticks/s", "entries", "entries/s", "per_tick", "syscall", "vmenter", "vmexit",
    "intr", "irq", "dl_exit", "ntfn"))
for mode in modes:
    for log in sorted(glob.glob("%s/console-%s-*.log" % (W, mode))):
        run = log.rsplit("-", 1)[1].split(".")[0]
        text = open(log, errors="replace").read()
        m = mhz_re.search(text)
        mhz = int(m.group(1)) if m else 0
        points = []
        for wm in win_re.finditer(text):
            km = ke_re.search(text, wm.end())
            points.append((wm.group(1), [int(x) for x in wm.groups()[1:]], [int(x) for x in km.groups()] if km else None))
        names = ["busy", "idle"]
        for i in range(0, len(points) - 1, 2):
            (b, vb, kb), (e, ve, ke) = points[i], points[i + 1]
            if b != "begin" or e != "end" or kb is None or ke is None:
                print("%-4s %-4s window %d incomplete" % (mode, run, i // 2)); continue
            dv = [y - x for x, y in zip(vb, ve)]
            dk = [y - x for x, y in zip(kb, ke)]
            ticks = dv[1]
            entries = dk[0] + dk[2] + dk[4]
            secs = dv[0] / (mhz * 1e6) if mhz else 0
            print("%-4s %-4s %-5s %6d %7.0f %8d %9.0f %8.1f %8d %8d %8d %8d %8d %7d %7d" % (
                mode, run, names[i // 2] if i // 2 < 2 else i // 2, ticks, ticks / secs if secs else 0, entries,
                entries / secs if secs else 0, entries / ticks if ticks else float("nan"), dk[0], dk[1], dk[2], dk[3],
                dk[4], dv[2], dv[3]))
print("entries = syscalls + VM exits + interrupts from user mode, all threads of the core (VMM PD thread and")
print("VCPU threads, timer and other drivers); ticks = timer interrupts injected into all VCPUs; intr = VM exits")
print("taken by the kernel (INTR); dl_exit = deadline exits; ntfn = timer notifications to the VMM. The window")
print("includes the measurement's own port writes (2 exits).")
EOF
exit $rc
