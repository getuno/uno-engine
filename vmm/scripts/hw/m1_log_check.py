#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""Gap 1.1 on hardware (docs/M1_HW.md): check a whole console log of the M1 stand after the fact, the way
scripts/m1/run.py follows it live: every step of the steps files in order (each "expect" searched in the
output after the previous match), and no fatal marker anywhere (scripts/m1/run.py's list).

For a log that was not taken by run.py: the serial log of the rehearsal (COM2, make hw-rehearsal-m1), or an
SOL capture of the test server. Steps that "send" text are refused: a hardware image has no one typing.

  m1_log_check.py --log <file> --steps a.json[,b.json]
Exit status 0 when every step is there and nothing fatal; 1 otherwise, with the first missing step.
"""
import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "m1"))
sys.path.insert(0, os.path.join(HERE, "..", "v5"))
import run  # noqa: E402  (scripts/m1/run.py: extends run_amd.FATAL on import)
import run_amd  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--log", required=True)
    ap.add_argument("--steps", required=True, help="comma-separated step files (scripts/m1/steps/*.json)")
    a = ap.parse_args()
    out = open(a.log, "rb").read()
    steps = [st for f in a.steps.split(",") for st in json.load(open(f))]
    fm = run_amd.FATAL.search(out)
    if fm:
        line_start = out.rfind(b"\n", 0, fm.start()) + 1
        line_end = out.find(b"\n", fm.end())
        print("[m1-log] FAIL: fatal marker %r in: %s" % (fm.group(0).decode(errors="replace"),
              out[line_start:line_end if line_end >= 0 else len(out)].decode(errors="replace")[:300]))
        return 1
    pos = 0
    for i, st in enumerate(steps):
        if "send" in st:
            print("[m1-log] FAIL: step %d (%s) types into the console: not a step of a hardware image" % (i, st.get("name")))
            return 1
        m = re.compile(st["expect"].encode()).search(out, pos)
        if not m:
            print("[m1-log] FAIL: step %d of %d not in the log after the previous one: %s" % (i + 1, len(steps), st.get("name", st["expect"])))
            return 1
        pos = m.end()
    print("[m1-log] PASS: %d of %d steps in order, no fatal marker (%s, %d bytes)" % (len(steps), len(steps), a.log, len(out)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
