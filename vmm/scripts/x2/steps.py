#!/usr/bin/env python3
# Copyright 2026, Uno (uno-vmm)
# SPDX-License-Identifier: GPL-3.0-or-later
"""uno-vmm X2: the steps of a run (scripts/v5/run_amd.py format) for a given guest.

  steps.py --name smp --vcpus N --config debug|release -o FILE
      the guest boots with N VCPUs, all online (N = 1 is the single-VCPU path of the VMM: the
      VCPU on the PD's own thread, no VCPU threads)
  steps.py --name hotplug --config ... -o FILE
      scripts/x2/steps/hotplug.json (8 possible, 2 online at boot)

With --config release the steps that wait for output of the seL4 kernel or the VMM are left out
(a release build prints nothing on the debug console); they are marked "vmm": true.

With --backend vmx the same steps for the guest on Intel VT-x (make x2-vmx-smp, x2-vmx-hotplug):
the kernel's SVM line is replaced by the VMM's "Intel VT-x" line, and the guest must see neither
VMX nor SVM.
"""
import argparse
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))


def cpu_list(n):
    return "0" if n == 1 else "0-%d" % (n - 1)


def smp_steps(n):
    mask = "0x%x" % ((1 << n) - 1)
    s = [
        {"name": "seL4 kernel up (SVM enabled)", "expect": r"svm: rev \d+, \d+ ASIDs", "vmm": True},
        {"name": "seL4 boot finished", "expect": "Booting all finished", "vmm": True},
        {"name": "VMM starts the guest (AMD SVM)",
         "expect": r"starting guest in long mode at 0x[0-9a-f]+ \(AMD SVM\)", "vmm": True},
    ]
    if n > 1:
        s.append({"name": "VMM: %d VCPUs, one thread each" % n,
                  "expect": "%d VCPUs, one thread each: VCPU 0 runs, %d wait for a SIPI" % (n, n - 1),
                  "vmm": True})
    s += [
        {"name": "guest sees virtio-blk disk", "expect": r"virtio_blk virtio\d+: \[vda\]"},
        {"name": "guest mounted the disk", "expect": "/dev/vda successfully mounted"},
        {"name": "guest got DHCP lease (virtio-net)", "expect": r"lease of 10\.0\.2\.15 obtained"},
        {"name": "login prompt", "expect": "login: ", "send": "root\n"},
        {"name": "shell prompt", "expect": "# ",
         "send": "dmesg | grep 'smp: Brought up'; /root/x2load cpus; echo NPROC_$(nproc)_$((6*7))\n"},
        {"name": "guest booted with %d CPUs: possible, present, online, nproc" % n,
         "expect": r"smp: Brought up 1 node, %d CPUs?\r?\n(.*\n)*?X2CPUS possible=%s present=%s online=%s nproc=%d "
                   r"[^\n]*\r?\nNPROC_%d_42" % (n, cpu_list(n), cpu_list(n), cpu_list(n), n, n),
         "timeout": 30,
         "send": "grep -c -w svm /proc/cpuinfo; grep -m1 -o 'vendor_id.*' /proc/cpuinfo; echo CPU_CHECK_$((6*7))\n"},
        {"name": "guest sees no SVM/VMX (masked)",
         "expect": r"\n0\r?\nvendor_id\s*: GenuineIntel\r?\nCPU_CHECK_42", "timeout": 30,
         "send": "ping -c 3 -W 3 10.0.2.2 && echo NET_PING_OK_$((40+2))\n"},
        {"name": "ping to host gateway 10.0.2.2", "expect": "NET_PING_OK_42", "timeout": 60,
         "send": "wget -q -T 10 -O - http://10.0.2.2:{HTTP_PORT}/x2\n"},
        {"name": "HTTP GET to host server", "expect": "UNO_V0_HTTP_{TOKEN}", "timeout": 60,
         "send": "echo UNO_X2_DISK_$((1+1))_{TOKEN} > /mnt/x2.txt && sync && umount /mnt && mount /dev/vda /mnt "
                 "&& cat /mnt/x2.txt\n"},
        {"name": "disk write + remount + read", "expect": "UNO_X2_DISK_2_{TOKEN}", "timeout": 60,
         "send": "umount /mnt && echo UMOUNT_OK_$((2+3))\n"},
        {"name": "disk unmounted cleanly", "expect": "UMOUNT_OK_5", "timeout": 60, "send": "/root/x2load load\n"},
        {"name": "load test on %d CPUs, results checked" % n, "expect": "X2LOAD_OK cpus=%d mask=%s " % (n, mask),
         "timeout": 240, "send": "grep -E 'CPU|LOC:|RES:|CAL:' /proc/interrupts; /root/x2load irq\n"},
        {"name": "timer%s on every online CPU (/proc/interrupts)" % (" and IPIs" if n > 1 else ""),
         "expect": "X2IRQ_OK cpus=%d" % n, "timeout": 30,
         "send": "echo -n x | dd of=/dev/port bs=1 seek=1504 count=1 2>/dev/null; echo STATS_$((3+4))\n"},
    ]
    rx = r"VM exits: \d+ total[^\n]*\n"
    for v in range(n):
        rx += r"(.*\n)*?[^\n]*X2 VCPU %d: allowed, started[^\n]*, [1-9]\d* VM exits on its thread[^\n]*\n" % v
    rx += r"(.*\n)*?.*STATS_7"
    s.append({"name": "VMM: every started VCPU handled VM exits", "expect": rx, "timeout": 30, "vmm": True})
    return s


def to_vmx(steps):
    out = []
    for st in steps:
        st = dict(st)
        if st.get("name") == "seL4 kernel up (SVM enabled)":
            continue
        if "(AMD SVM)" in st.get("name", ""):
            st["name"] = st["name"].replace("(AMD SVM)", "(Intel VT-x)")
            st["expect"] = st["expect"].replace(r" \(AMD SVM\)", "")
        if "send" in st:
            st["send"] = st["send"].replace("grep -c -w svm /proc/cpuinfo", "grep -c -w -E 'vmx|svm' /proc/cpuinfo")
        if st.get("name") == "guest sees no SVM/VMX (masked)":
            # as scripts/x1/steps/intel.json: kernel messages may come in between
            st["expect"] = (r"\n0\r?\n(\[[^\n]*\n)*vendor_id\s*: GenuineIntel\r?\n(\[[^\n]*\n)*CPU_CHECK_42")
        out.append(st)
        if st.get("name") == "seL4 boot finished":
            out.append({"name": "VMM up on Intel VT-x, several VCPUs",
                        "expect": r'starting "CLIENT_VMM" \(Intel VT-x[^)]*, \d+ VCPUs, \d+ online at boot\)',
                        "vmm": True})
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", required=True, choices=("smp", "hotplug"))
    ap.add_argument("--vcpus", type=int, default=4)
    ap.add_argument("--config", default="debug")
    ap.add_argument("--backend", default="svm", choices=("svm", "vmx"))
    ap.add_argument("-o", "--output", required=True)
    a = ap.parse_args()
    if a.name == "smp":
        steps = smp_steps(a.vcpus)
    else:
        with open(os.path.join(HERE, "steps", "hotplug.json")) as f:
            steps = json.load(f)
    if a.backend == "vmx":
        steps = to_vmx(steps)
    if a.config != "debug":
        dropped = [st for st in steps if st.get("vmm")]
        assert not any("send" in st for st in dropped), "a kernel/VMM step must not send anything"
        steps = [st for st in steps if not st.get("vmm")]
    with open(a.output, "w") as f:
        json.dump(steps, f, indent=1)
        f.write("\n")


if __name__ == "__main__":
    main()
