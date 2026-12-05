#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Run the acceptance goals one after another on the Linux stand, with nice, one QEMU at a time.
# Logs: ~/log/<name>.log ; summary with wall seconds at the end.   Usage: scripts/linux/run-all.sh
# Steps 0-4 run in QEMU TCG. Steps 5-9 (Intel VT-x: X1, the G1 bench, the hardware variants and
# their rehearsal) need QEMU+KVM with nested VT-x; where that is not available they are marked
# SKIP, not FAIL. Steps 8-9 (boot through OVMF and GRUB, result read from the screen) also need
# the packages ovmf, grub-efi-amd64-bin, mtools, gdisk; without them: SKIP.
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
mkdir -p "$HOME/log"
rc=0
step() { # name, make targets...
  n=$1; shift
  s=$(date +%s)
  nice -n 10 make "$@" > "$HOME/log/$n.log" 2>&1; r=$?
  e=$(date +%s)
  printf '%-14s %-5s %4s s   make %s\n' "$n" "$([ $r = 0 ] && echo PASS || echo FAIL)" "$((e - s))" "$*" | tee -a "$HOME/log/run-all.summary"
  [ $r = 0 ] || rc=1
}
: > "$HOME/log/run-all.summary"
step 0-deps    deps
step 1-v0      v0 v0-run
step 2-svm     svm-spike svm-spike-run
step 3-v5      v5-amd v5-amd-run
step 4-v2      v2-kernel v2-snap v2-snap-run
# Intel VT-x under nested KVM (docs/X1_G1_HW.md): /dev/kvm must be usable and kvm_intel nested
kvm_why=
if [ ! -r /dev/kvm ] || [ ! -w /dev/kvm ]; then
  kvm_why="no read/write access to /dev/kvm"
else
  case "$(cat /sys/module/kvm_intel/parameters/nested 2>/dev/null)" in
    Y|1) ;;
    *) kvm_why="kvm_intel nested virtualisation is not on" ;;
  esac
fi
step_kvm() { # name, make targets...
  if [ -z "$kvm_why" ]; then
    step "$@"
  else
    n=$1; shift
    printf '%-14s %-5s %4s s   make %s   (%s)\n' "$n" SKIP 0 "$*" "$kvm_why" | tee -a "$HOME/log/run-all.summary"
  fi
}
step_kvm 5-x1  x1-intel x1-intel-run
step_kvm 6-g1  g1-bench g1-bench-run
# the SMP kernel: the big kernel lock under three loads (4 nodes: QEMU -smp 4)
step_kvm 7-g1-smp4  g1-bench g1-bench-run G1_NODES=4
# the hardware variants, booted the way the test server boots them (hw/README.md)
if [ -z "$kvm_why" ]; then
  for t in grub-mkstandalone mformat sgdisk; do
    command -v "$t" >/dev/null || kvm_why="$t not installed (rehearsal of the hardware variants)"
  done
  [ -f /usr/share/OVMF/OVMF_CODE_4M.fd ] || kvm_why="OVMF not installed (rehearsal of the hardware variants)"
fi
step_kvm 8-hw-g1  hw-check g1-hw hw-rehearsal-g1
step_kvm 9-hw-x1  x1-hw hw-rehearsal-x1
exit $rc
