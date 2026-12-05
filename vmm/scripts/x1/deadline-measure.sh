#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Kernel entries per guest timer tick in the X1 system (Linux guest on Intel VT-x, QEMU + nested KVM):
# the VMM writes the VMX-preemption timer with WriteVMCS after VM exits (X1_DEADLINE=0, as before
# kernel-patches/vtx/0013) against guest deadlines on VMEnter (X1_DEADLINE=1, kernel
# KernelX86VTXDeadline + libvmm x1/patches/libvmm/0009). Both kernels are debug builds of the same
# source with tests/vtx/count-entries.patch (kernel entry counters; MEASUREMENT ONLY), each in its own
# X1 build directory under <work dir>. The usual x1-intel-run steps run first (so each run is also an
# x1-intel-run), then two windows: the guest busy for 5 s (awk loop), then idle for 5 s (sleep). The
# VMM prints its counters and the kernel's at the start and end of each window (status port 'T' / 'U').
# Emulator figures (nested KVM), NOT hardware.
# Usage: deadline-measure.sh <work dir>     (RUNS=2 runs per mode; MODES="0 1")
set -eu
W=$1
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
RUNS=${RUNS:-2}
MODES=${MODES:-0 1}
mkdir -p "$W"

python3 -I - "$ROOT/scripts/x1/steps/intel.json" "$W/steps.json" <<'EOF'
import json, sys
steps = json.load(open(sys.argv[1]))
port = "dd of=/dev/port bs=1 seek=1504 count=1 2>/dev/null"
busy = ("echo -n T | %s; awk 'BEGIN{srand(); t=srand(); while (srand() - t < 5) n++; print \"BUSY_\" (n > 0)}'; "
        "echo -n U | %s; echo TICKW_$((2+2))\n") % (port, port)
idle = "echo -n T | %s; sleep 5; echo -n U | %s; echo TICKW_$((3+3))\n" % (port, port)
assert "send" not in steps[-1]
steps[-1]["send"] = busy
steps.append({"name": "tick window: guest busy 5 s", "expect": "TICK_WINDOW end[^\\n]*\\n(.*\\n)*?.*TICKW_4",
              "timeout": 180, "send": idle})
steps.append({"name": "tick window: guest idle 5 s", "expect": "TICK_WINDOW end[^\\n]*\\n(.*\\n)*?.*TICKW_6", "timeout": 180})
json.dump(steps, open(sys.argv[2], "w"), indent=1)
EOF

rc=0
for mode in $MODES; do
  B=$W/x1-$mode
  O=$W/out-$mode
  echo "[measure] X1_DEADLINE=$mode: building (X1 SDK with the counting kernel in $B)"
  rm -rf "$B" "$O" # the counting patch is not a make dependency: always from scratch
  X1_KPATCH_EXTRA=$ROOT/tests/vtx/count-entries.patch \
    make -s -C "$ROOT" x1-intel X1_CONFIG=debug X1_BUILD="$B" X1_OUT="$O" X1_DEADLINE="$mode" JOBS="${JOBS:-4}" \
    > "$W/build-$mode.log" 2>&1 ||
    { echo "[measure] build failed, see $W/build-$mode.log"; tail -20 "$W/build-$mode.log"; exit 1; }
  r=1
  while [ $r -le "$RUNS" ]; do
    if make -s -C "$ROOT" x1-intel-run X1_CONFIG=debug X1_BUILD="$B" X1_OUT="$O" X1_DEADLINE="$mode" \
         X1_STEPS="$W/steps.json" X1_TIMEOUT=900 > "$W/run-$mode-$r.out" 2>&1; then
      echo "[measure] X1_DEADLINE=$mode run $r: x1-intel-run steps + windows PASS"
    else
      echo "[measure] X1_DEADLINE=$mode run $r: FAIL (see $W/run-$mode-$r.out)"; rc=1
    fi
    cp "$O/run-intel.log" "$W/console-$mode-$r.log"
    r=$((r + 1))
  done
done

python3 -I - "$W" $MODES <<'EOF' | tee "$W/result.txt"
import glob, re, sys
W, modes = sys.argv[1], sys.argv[2:]
win_re = re.compile(r"TICK_WINDOW (begin|end) tsc (\d+) timer_irqs (\d+) timer_exits (\d+) timer_vmcs_writes (\d+) "
                    r"deadline_mode (\d)")
ke_re = re.compile(r"KENTRY cpu 0 syscall (\d+) vmenter (\d+) vmexit (\d+) vmexit_intr (\d+) irq (\d+) vmexit_ptimer (\d+)")
mhz_re = re.compile(r"TSC Mhz (\d+)")
print("Kernel entries per guest timer tick, X1, QEMU + nested KVM (emulator, not hardware)")
print("mode: 0 = the VMM writes the VMX-preemption timer (WriteVMCS), 1 = deadline on VMEnter (vtx/0013)")
print("%-4s %-4s %-5s %6s %7s %8s %9s %8s %8s %8s %8s %7s %6s %7s %7s %7s" % (
    "mode", "run", "win", "ticks", "ticks/s", "entries", "entries/s", "per_tick", "syscall", "vmenter", "vmexit",
    "intr", "irq", "ptimer", "t_exit", "t_vmcs"))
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
            print("%-4s %-4s %-5s %6d %7.0f %8d %9.0f %8.1f %8d %8d %8d %7d %6d %7d %7d %7d" % (
                mode, run, names[i // 2] if i // 2 < 2 else i // 2, ticks, ticks / secs if secs else 0, entries,
                entries / secs if secs else 0, entries / ticks if ticks else float("nan"), dk[0], dk[1], dk[2], dk[3],
                dk[4], dk[5], dv[2], dv[3]))
print("entries = syscalls + VM exits + interrupts from user mode, all threads of the core (VMM and drivers);")
print("intr = VM exits taken by the kernel (INTR); ptimer = VMX-preemption timer exits seen by the kernel (also")
print("early ones it resumes the guest after); t_exit = timer exits handed to the VMM; t_vmcs = WriteVMCS calls")
print("for the timer. The window includes the measurement's own port writes (2 exits) and the counters' printing.")
EOF
exit $rc
