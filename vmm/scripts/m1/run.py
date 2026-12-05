#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""uno-vmm M1: boot the VM manager stand in QEMU TCG (AMD SVM model) and follow its console.

The V5a runner (scripts/v5/run_amd.py: QEMU command line, step file format, timeouts, result
JSON) with the manager's own failure markers added. Usage and options are the same.
"""
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "v5"))
import run_amd  # noqa: E402

# "CTL|RESULT <suite>: FAIL": the controller's verdict, no need to wait for the timeout.
# "Out of untypeds": the capDL initializer could not lay the system out in this QEMU's RAM (-m too small
# for the untypeds asked for, M1S_UNTYPED); "UNO_C5 FAIL": a restored guest did not continue (C5.1); "UNO_F5 FAIL":
# a guest of a FORK lost a beat (its RAM is not its own: gap 5.1 step 5)
run_amd.FATAL = re.compile(run_amd.FATAL.pattern + rb"|MGR\|FAIL|MGR\|PANIC|MGR\|TEST [^\n]*: FAIL|CTL\|FAIL"
                           rb"|Out of untypeds|CTL\|RESULT \w+: FAIL|UNO_C5 FAIL|UNO_F5 FAIL"
                           rb"|UNO_PAUSE FAIL|UNO_GUEST busy load failed"
                           rb"|UNO_G41\|TEST [^\n]*: FAIL")  # gap 4.1: a product-kernel check in a guest (M1S_G41=1)


class _AllowVirtioMemAllocWarn:
    """B3 (--allow-virtio-mem-alloc-warn): a guest that will not give memory back makes the guest
    kernel's virtio-mem worker fail to allocate pages to move the guest's data to, and Linux prints
    that warning with a "Call Trace" (no crash: virtio-mem gives up and tries later). Such a Call
    Trace is not fatal; any other is. scripts/b3/console_check.py counts them."""

    def __init__(self, fatal):
        self.fatal = fatal

    def search(self, buf):
        pos = 0
        while True:
            m = self.fatal.search(buf, pos)
            if not m or m.group(0) != b"Call Trace":
                return m
            head = buf[max(0, m.start() - 600):m.start()]
            if b"page allocation failure" not in head or b"virtio_mem_run_wq" not in head:
                return m
            pos = m.end()


if __name__ == "__main__":
    # --tsc-refusal (docs/TSC_TOLERANCE.md, the stand's M1S_TSC_SKEW_PPM beyond its tolerance): every RESTORE of the
    # service VM's R5 and of uno-engine-check is refused by TSC, so their checks fail by design. A step with a
    # "tsc_refusal" list is replaced by that list (the refusal lines, the expected FAILs), and the service VM's and
    # the engine's "RESULT …: FAIL" are not fatal: the stand goes on to the engine's typed refusal. Others stay fatal.
    tsc_refusal = "--tsc-refusal" in sys.argv
    if tsc_refusal:
        sys.argv.remove("--tsc-refusal")
        run_amd.FATAL = re.compile(run_amd.FATAL.pattern.replace(rb"CTL\|RESULT \w+: FAIL",
                                                                 rb"CTL\|RESULT (?!svm: |engine: )\w+: FAIL"))
        assert b"(?!svm: " in run_amd.FATAL.pattern
    if "--allow-virtio-mem-alloc-warn" in sys.argv:
        sys.argv.remove("--allow-virtio-mem-alloc-warn")
        run_amd.FATAL = _AllowVirtioMemAllocWarn(run_amd.FATAL)
    # --steps a.json,b.json: the step lists one after the other
    if "--steps" in sys.argv:
        i = sys.argv.index("--steps") + 1
        files = sys.argv[i].split(",")
        if len(files) > 1 or tsc_refusal:
            import json
            import tempfile
            steps = []
            for st in (st for f in files for st in json.load(open(f))):
                if "tsc_refusal" not in st:
                    steps.append(st)
                elif tsc_refusal:
                    steps.extend(st["tsc_refusal"])
                else:
                    steps.append({k: v for k, v in st.items() if k != "tsc_refusal"})
            tmp = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
            json.dump(steps, tmp)
            tmp.close()
            sys.argv[i] = tmp.name
    sys.exit(run_amd.main())
