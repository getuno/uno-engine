#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""The numbers the VMM (C) and the manager (Rust) both use, compared (docs/FFI_SEAMS_1110.md, X2 and X3).

  check-consts.py CELL_H RUST_SRC_DIR
  check-consts.py svm/uctl_dev.h RUST_SRC_DIR   (R1 of gap 2.3: where the manager maps the uno-ctl window)
  check-consts.py --strip UNO_RING_ manager/ring/uno_ring.h manager/ring/src   (R2: the ring window's layout;
      every #define of the header, its name without the prefix = the Rust name)

Every `#define` of manager/sys/cell.h whose name starts with one of PREFIXES must have a Rust
`const` of the same name (or the name in ALIASES) in RUST_SRC_DIR/*.rs, with the same value.
An operation, report, error, capability or channel added or renumbered on one side only fails
`make m1-test` and the M1 build. Exit 0 and one line per checked name count; 1 and the mismatches.
"""
import pathlib
import re
import sys

PREFIXES = ("VMM_OP_", "VMM_REPORT_", "VMM_E_", "VMM_OK", "VMM_SNAP_", "CELL_CAP_", "CELL_CH_",
            "CELL_SNAP_", "CELL_MAGIC", "CELL_RING_", "UCTL_DEV_GPA", "UCTL_DEV_REQ_OFF", "UCTL_DEV_RSP_OFF",
            "UCTL_RING_", "UCTL_SNAP_", "CELL_VMEM_", "KBD_RING_")
# C name -> (Rust file, Rust name) where the Rust side names it differently
ALIASES = {
    "VMM_SNAP_DONE_FAILED": ("snaprep.rs", "FAILED"),
    "CELL_SNAP_TOTAL_SIZE_OFF": ("backend.rs", "SNAP_TOTAL_SIZE_OFF"),
}


def c_value(text):
    text = re.sub(r"(?<=[0-9a-fA-F])(ull|ul|u|ll)\b", "", text, flags=re.I)
    return eval_int(text)


def rust_value(text):
    m = re.fullmatch(r'u64::from_le_bytes\(\*b"(.{8})"\)', text)
    if m:
        return int.from_bytes(m.group(1).encode(), "little")
    return eval_int(text.replace("_", ""))


def eval_int(text):
    if not re.fullmatch(r"[0-9a-fA-FxX()<<>>|+\-* ]+", text):
        raise ValueError(f"not a plain integer expression: {text!r}")
    return int(eval(text, {"__builtins__": {}}))


def c_defines(path, strip=None):
    src = re.sub(r"/\*.*?\*/", "", path.read_text(), flags=re.S)
    out = {}
    for m in re.finditer(r"^#define[ \t]+([A-Z0-9_]+)[ \t]+(.+?)\s*$", src, re.M):
        if strip is not None:
            if m.group(1).startswith(strip):
                out[m.group(1)[len(strip):]] = c_value(m.group(2).strip())
        elif m.group(1).startswith(PREFIXES):
            out[m.group(1)] = c_value(m.group(2).strip())
    return out


def rust_consts(src_dir):
    out = {}
    for f in sorted(src_dir.glob("*.rs")):
        for m in re.finditer(r"^\s*(?:pub(?:\([a-z]+\))?\s+)?const\s+([A-Z0-9_]+)\s*:\s*\w+\s*=\s*(.+?);",
                             f.read_text(), re.M):
            try:
                out.setdefault((f.name, m.group(1)), rust_value(m.group(2).strip()))
            except ValueError:
                pass  # not a number shared with C (a size_of, a struct, ...)
    return out


def main(argv):
    strip = None
    if len(argv) == 5 and argv[1] == "--strip":
        strip, argv = argv[2], argv[:1] + argv[3:]
    if len(argv) != 3:
        sys.exit(__doc__)
    header = pathlib.Path(argv[1]).name
    cdefs = c_defines(pathlib.Path(argv[1]), strip)
    rust = rust_consts(pathlib.Path(argv[2]))
    by_name = {}
    for (fname, name), v in rust.items():
        by_name.setdefault(name, []).append((fname, v))
    bad = []
    for name, cv in sorted(cdefs.items()):
        if name in ALIASES:
            fname, rname = ALIASES[name]
            found = [(fname, rust[(fname, rname)])] if (fname, rname) in rust else []
        else:
            rname, found = name, by_name.get(name, [])
        if not found:
            bad.append(f"{name} = {cv:#x} in {header}, no Rust const {rname}")
        for fname, rv in found:
            if rv != cv:
                bad.append(f"{name}: {header} {cv:#x}, {fname} {rname} {rv:#x}")
    if bad or not cdefs:
        print("check-consts: FAIL\n  " + "\n  ".join(bad or [f"no constants found in {header}"]))
        return 1
    print(f"check-consts: {len(cdefs)} constants of {header} equal on the Rust side")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
