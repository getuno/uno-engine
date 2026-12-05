#!/usr/bin/env python3
# Copyright 2026, Uno (uno-vmm)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host tests for the demo-node GRUB watchdog generators (44_uno_tco, 45_uno_demo).

Runs the generators directly without root or QEMU and checks:
- every TCO1_CNT write uses a 3-argument masked RMW with mask 0x0900 (preserves NMI2SMI_EN and TCO_LOCK);
- SMI_EN and GCS are only written from values read back via inl/read_dword (never raw constants),
  and GCS is read back to verify NO_REBOOT cleared before starting the timer;
- every chipset register write is gated on a PMBASE/RCBA match, and valid mismatching PMBASE/RCBA
  settings still emit a complete menu with a safe fallback to Ubuntu;
- invalid settings exit 0 with empty stdout (never break update-grub);
- the fragment rendered on the demo server (internal, not in the public tree) satisfies the same
  register-write invariants; the test is skipped where the file is absent.
"""
import os
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
GEN_TCO = os.path.join(ROOT, "hw", "demo-node", "44_uno_tco")
GEN_DEMO = os.path.join(ROOT, "hw", "demo-node", "45_uno_demo")
FRAG_DEMO_SERVER = os.path.join(ROOT, "hw", "demo-node", "demo-server-grub-fragment.cfg")  # internal only


def run_tco(conf_text, tmpdir):
    conf = os.path.join(tmpdir, "tco.conf")
    with open(conf, "w", encoding="utf-8") as f:
        f.write(conf_text)
    env = dict(
        os.environ,
        UNO_TCO_CONF=conf,
        UNO_TCO_TEST_ROOT=tmpdir,
        UNO_TCO_TEST_UBUNTU="\techo 'ubuntu-test'\n\thalt",
    )
    return subprocess.run(
        ["sh", GEN_TCO],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )


def run_demo(conf_text, tmpdir, create_image=True):
    conf = os.path.join(tmpdir, "boot.conf")
    with open(conf, "w", encoding="utf-8") as f:
        f.write(conf_text)
    demo_dir = os.path.join(tmpdir, "uno-demo")
    os.makedirs(demo_dir, exist_ok=True)
    if create_image:
        for name in ("sel4_32.elf", "loader.img"):
            with open(os.path.join(demo_dir, name), "wb") as f:
                f.write(b"stub")
    env = dict(
        os.environ,
        UNO_DEMO_CONF=conf,
        UNO_DEMO_DIR=demo_dir,
        UNO_DEMO_TEST_ROOT=tmpdir,
    )
    return subprocess.run(
        ["sh", GEN_DEMO],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )


def code_lines(text):
    out = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        out.append((lineno, stripped))
    return out


def ports_for(pmbase_hex, rcba_hex):
    pm = int(pmbase_hex, 16) & 0xFF80
    rc = int(rcba_hex, 16) & 0xFFFFC000
    tco = pm + 0x60
    return {
        "t_rld": f"0x{tco:x}",
        "t_sts1": f"0x{tco + 4:x}",
        "t_sts2": f"0x{tco + 6:x}",
        "t_cnt1": f"0x{tco + 8:x}",
        "t_tmr": f"0x{tco + 0x12:x}",
        "smi_en": f"0x{pm + 0x30:x}",
        "gcs": f"0x{rc + 0x3410:x}",
    }


def extract_block(text, start_marker, end_marker=None):
    lines = text.splitlines()
    start = None
    for idx, line in enumerate(lines):
        if start_marker in line:
            start = idx
            break
    if start is None:
        return None
    depth = 0
    block = []
    for line in lines[start:]:
        block.append(line)
        s = line.strip()
        if end_marker is not None:
            if s.startswith("if "):
                depth += 1
            if re.search(r"(^|[;\s])fi$", s):
                depth -= 1
                if depth == 0:
                    break
        else:
            if s.endswith("{"):
                depth += 1
            elif s == "}":
                depth -= 1
                if depth == 0:
                    break
    return "\n".join(block)


def check_tco1_cnt_writes(tc, text, t_cnt1, min_count):
    lines = code_lines(text)
    tco_writes = []
    for lineno, line in lines:
        m = re.match(r"^(out[bwl])\s+(\S+)(.*)$", line)
        if not m:
            continue
        op, port, rest = m.group(1), m.group(2), m.group(3).strip()
        if port.lower() == t_cnt1.lower():
            tco_writes.append((lineno, op, port, rest.split()))
    tc.assertGreaterEqual(
        len(tco_writes),
        min_count,
        f"expected at least {min_count} writes to TCO1_CNT ({t_cnt1}), found {len(tco_writes)}",
    )
    for lineno, op, port, args in tco_writes:
        tc.assertEqual(op, "outw", f"line {lineno}: TCO1_CNT write must use outw, got {op}")
        tc.assertEqual(
            len(args),
            2,
            f"line {lineno}: TCO1_CNT write `{op} {port} {' '.join(args)}` must pass VALUE and MASK 0x0900",
        )
        val, mask = args
        tc.assertIn(
            val.lower(),
            ("0x0800", "0x0000"),
            f"line {lineno}: unexpected TCO1_CNT value {val}",
        )
        tc.assertEqual(
            mask.lower(),
            "0x0900",
            f"line {lineno}: TCO1_CNT mask must be 0x0900, got {mask}",
        )


def check_smi_en_rmw(tc, text, smi_en):
    lines = code_lines(text)
    reads = [lineno for lineno, l in lines if re.match(rf"^inl\s+-v\s+\w+\s+{re.escape(smi_en)}\b", l)]
    writes = [(lineno, l) for lineno, l in lines if re.match(rf"^out[bwl]\s+{re.escape(smi_en)}\b", l)]
    tc.assertGreaterEqual(len(writes), 1, f"expected SMI_EN ({smi_en}) write in 44_uno_tco")
    tc.assertGreaterEqual(len(reads), 1, f"expected inl -v read of SMI_EN ({smi_en}) before write")
    first_read = reads[0]
    for lineno, line in writes:
        tc.assertGreater(lineno, first_read, f"line {lineno}: SMI_EN written before reading it")
        parts = line.split()
        tc.assertEqual(parts[0], "outl", f"line {lineno}: SMI_EN must be written with outl")
        val = parts[2]
        tc.assertIn("$", val, f"line {lineno}: SMI_EN must be written from read value, not constant {val}")
        tc.assertNotRegex(
            val,
            r"^0x[0-9a-fA-F]+$",
            f"line {lineno}: SMI_EN must not be written with a hardcoded literal {val}",
        )
    # Ensure SMI_EN write is gated by TCO_LOCK check
    tc.assertIn("locked-on", text, "44_uno_tco must detect TCO_LOCK before clearing SMI_EN.TCO_EN")


def check_gcs_rmw(tc, text, gcs, t_cnt1):
    lines = code_lines(text)
    reads = [(lineno, l) for lineno, l in lines if re.match(rf"^read_dword\s+-v\s+\w+\s+{re.escape(gcs)}\b", l)]
    writes = [(lineno, l) for lineno, l in lines if re.match(rf"^write_dword\s+{re.escape(gcs)}\b", l)]
    run_writes = [
        lineno
        for lineno, l in lines
        if re.match(rf"^outw\s+{re.escape(t_cnt1)}\s+0x0000\s+0x0900\b", l)
    ]
    tc.assertEqual(len(writes), 1, f"expected exactly 1 write_dword to GCS ({gcs}), found {len(writes)}")
    tc.assertGreaterEqual(
        len(reads), 2, f"expected read-modify-write + verify read_dword on GCS ({gcs}), found {len(reads)}"
    )
    tc.assertEqual(len(run_writes), 1, f"expected exactly 1 timer-start write to TCO1_CNT ({t_cnt1})")

    w_line, w_text = writes[0]
    first_read = reads[0][0]
    verify_read = reads[1][0]
    run_line = run_writes[0]

    tc.assertLess(first_read, w_line, "GCS must be read before write_dword")
    tc.assertLess(w_line, verify_read, "GCS must be read back after write_dword")
    tc.assertLess(verify_read, run_line, "GCS NO_REBOOT verify read must happen before starting timer")

    val = w_text.split()[2]
    tc.assertIn("$", val, f"line {w_line}: GCS must be written from read value, not constant {val}")
    tc.assertNotRegex(
        val,
        r"^0x[0-9a-fA-F]+$",
        f"line {w_line}: GCS must not be written with a hardcoded literal {val}",
    )


def check_pmbase_rcba_guard(tc, text, pmbase, rcba, ports):
    guard = f'if [ "$uno_pm" = "{pmbase}" -a "$uno_rc" = "{rcba}" ]; then'
    tc.assertIn(guard, text, f"missing PMBASE/RCBA guard: {guard}")
    # PCI config reads must happen before the guard
    tc.assertIn("outl 0xcf8 0x8000f840", text)
    tc.assertIn("inl -v uno_pm 0xcfc", text)
    tc.assertIn("outl 0xcf8 0x8000f8f0", text)
    tc.assertIn("inl -v uno_rc 0xcfc", text)

    guarded = extract_block(text, guard, end_marker="fi")
    tc.assertIsNotNone(guarded, "failed to extract PMBASE/RCBA guarded block")

    # Every write to T_RLD, T_STS1, T_STS2, T_TMR, SMI_EN, GCS must reside inside the guard.
    # (T_CNT1 halt writes also exist outside in failure fallbacks ONLY after uno_tco_ok/uno_ok == 1.)
    for key in ("t_rld", "t_sts1", "t_sts2", "t_tmr", "smi_en", "gcs"):
        addr = ports[key]
        for lineno, line in code_lines(text):
            if re.match(rf"^(out[bwl]|write_dword)\s+{re.escape(addr)}\b", line):
                tc.assertIn(
                    line,
                    guarded,
                    f"line {lineno}: register write `{line}` outside PMBASE/RCBA guard",
                )

    # Timer-start write (0x0000 0x0900) MUST reside inside the guard.
    start_cmd = f"outw {ports['t_cnt1']} 0x0000 0x0900"
    tc.assertIn(start_cmd, guarded, "timer-start write must be inside PMBASE/RCBA guard")


def check_balanced_syntax(tc, text):
    if_depth = 0
    brace_depth = 0
    for lineno, line in code_lines(text):
        # Handle single-line `if ...; then ...; fi` as well as multi-line blocks.
        if re.match(r"^if\b", line):
            if_depth += 1
        if re.search(r"(^|[;\s])fi$", line):
            if_depth -= 1
            tc.assertGreaterEqual(if_depth, 0, f"line {lineno}: unmatched fi")
        if line.endswith("{"):
            brace_depth += 1
        elif line == "}":
            brace_depth -= 1
            tc.assertGreaterEqual(brace_depth, 0, f"line {lineno}: unmatched }}")
    tc.assertEqual(if_depth, 0, f"unclosed if blocks: {if_depth}")
    tc.assertEqual(brace_depth, 0, f"unclosed brace blocks: {brace_depth}")

    checker = shutil.which("grub-script-check")
    if checker:
        r = subprocess.run([checker], input=text, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        tc.assertEqual(r.returncode, 0, f"grub-script-check failed:\n{r.stderr}")


class TestGrubGenerators(unittest.TestCase):
    def test_44_uno_tco_sample_demo_server(self):
        with tempfile.TemporaryDirectory() as tmp:
            conf = (
                "UNO_TCO_PMBASE=401\n"
                "UNO_TCO_RCBA=fed1c001\n"
                "UNO_TCO_ARM_S=1200\n"
                "UNO_TCO_TEST_S=180\n"
                "UNO_TCO_UBUNTU=gnulinux-simple-test\n"
            )
            r = run_tco(conf, tmp)
            self.assertEqual(r.returncode, 0, r.stderr)
            out = r.stdout
            self.assertIn("--id 'uno-tco-arm'", out)
            self.assertIn("--id 'uno-tco-ubuntu-test'", out)
            self.assertIn("uno_tco_arm 0x3e8", out)
            self.assertIn("uno_tco_arm 0x96", out)

            ports = ports_for("401", "fed1c001")
            check_tco1_cnt_writes(self, out, ports["t_cnt1"], min_count=5)
            check_smi_en_rmw(self, out, ports["smi_en"])
            check_gcs_rmw(self, out, ports["gcs"], ports["t_cnt1"])
            check_pmbase_rcba_guard(self, out, "401", "fed1c001", ports)
            check_balanced_syntax(self, out)

            # One-shot guard: clear uno_tco_then and check next_entry before arming
            arm_entry = extract_block(out, "--id 'uno-tco-arm'")
            self.assertIsNotNone(arm_entry)
            self.assertLess(arm_entry.index("save_env uno_tco_then"), arm_entry.index("uno_tco_arm 0x3e8"))
            self.assertLess(arm_entry.index('if [ -n "${next_entry}" ]'), arm_entry.index("uno_tco_arm 0x3e8"))

    def test_44_uno_tco_mismatched_pmbase_rcba_builds_menu_safely(self):
        with tempfile.TemporaryDirectory() as tmp:
            conf = (
                "UNO_TCO_PMBASE=1801\n"
                "UNO_TCO_RCBA=fed18001\n"
                "UNO_TCO_ARM_S=600\n"
                "UNO_TCO_TEST_S=60\n"
                "UNO_TCO_UBUNTU=ubuntu-fallback\n"
            )
            r = run_tco(conf, tmp)
            self.assertEqual(r.returncode, 0, r.stderr)
            out = r.stdout
            self.assertIn("--id 'uno-tco-arm'", out)
            self.assertIn("--id 'uno-tco-ubuntu-test'", out)
            self.assertIn("set uno_tco_go='ubuntu-fallback'", out)

            ports = ports_for("1801", "fed18001")
            self.assertEqual(ports["t_cnt1"], "0x1868")
            self.assertEqual(ports["smi_en"], "0x1830")
            self.assertEqual(ports["gcs"], "0xfed1b410")

            check_tco1_cnt_writes(self, out, ports["t_cnt1"], min_count=5)
            check_smi_en_rmw(self, out, ports["smi_en"])
            check_gcs_rmw(self, out, ports["gcs"], ports["t_cnt1"])
            check_pmbase_rcba_guard(self, out, "1801", "fed18001", ports)
            check_balanced_syntax(self, out)

            # When PMBASE/RCBA mismatch, uno_tco_ok remains 0 and uno_tco_ubuntu is invoked.
            arm_fn = extract_block(out, "function uno_tco_arm")
            self.assertIsNotNone(arm_fn)
            self.assertIn("set uno_tco_ok=0", arm_fn)
            self.assertIn("watchdog NOT armed", arm_fn)
            arm_entry = extract_block(out, "--id 'uno-tco-arm'")
            self.assertIn("uno_tco_ubuntu", arm_entry)

    def test_45_uno_demo_sample_demo_server(self):
        with tempfile.TemporaryDirectory() as tmp:
            conf = (
                "UNO_DEMO_PMBASE=401\n"
                "UNO_DEMO_RCBA=fed1c001\n"
                "UNO_DEMO_CMOS=0x6c\n"
                "UNO_DEMO_GRUB_TIMEOUT_S=600\n"
                "UNO_DEMO_UBUNTU=gnulinux-simple-test\n"
                "UNO_DEMO_TRIES=3\n"
            )
            r = run_demo(conf, tmp)
            self.assertEqual(r.returncode, 0, r.stderr)
            out = r.stdout
            self.assertIn("--id 'uno-demo-sel4'", out)
            self.assertIn("multiboot2 /uno-demo/sel4_32.elf", out)
            self.assertIn("module2 /uno-demo/loader.img", out)
            self.assertIn("set timeout=5", out)

            ports = ports_for("401", "fed1c001")
            check_tco1_cnt_writes(self, out, ports["t_cnt1"], min_count=4)
            check_gcs_rmw(self, out, ports["gcs"], ports["t_cnt1"])
            check_pmbase_rcba_guard(self, out, "401", "fed1c001", ports)
            check_balanced_syntax(self, out)

            # Attempt counter must be written and read back before choosing seL4
            self.assertIn("save_env uno_tries", out)
            self.assertIn('if [ -n "$uno_want" -a "$uno_tries" = "$uno_want" ]; then', out)

    def test_45_uno_demo_mismatched_pmbase_rcba_builds_menu_safely(self):
        with tempfile.TemporaryDirectory() as tmp:
            conf = (
                "UNO_DEMO_PMBASE=1801\n"
                "UNO_DEMO_RCBA=fed18001\n"
                "UNO_DEMO_CMOS=0x6c\n"
                "UNO_DEMO_GRUB_TIMEOUT_S=300\n"
                "UNO_DEMO_UBUNTU=ubuntu-fallback\n"
                "UNO_DEMO_TRIES=2\n"
            )
            r = run_demo(conf, tmp)
            self.assertEqual(r.returncode, 0, r.stderr)
            out = r.stdout
            self.assertIn("--id 'uno-demo-sel4'", out)
            self.assertIn("set default='ubuntu-fallback'", out)

            ports = ports_for("1801", "fed18001")
            check_tco1_cnt_writes(self, out, ports["t_cnt1"], min_count=4)
            check_gcs_rmw(self, out, ports["gcs"], ports["t_cnt1"])
            check_pmbase_rcba_guard(self, out, "1801", "fed18001", ports)
            check_balanced_syntax(self, out)

            # On PMBASE/RCBA mismatch, uno_ok stays 0 -> tries set to max and configfile falls back to Ubuntu.
            sel4_entry = extract_block(out, "--id 'uno-demo-sel4'")
            self.assertIsNotNone(sel4_entry)
            self.assertIn("watchdog NOT armed", sel4_entry)
            self.assertIn("set uno_tries=2", sel4_entry)
            self.assertIn("configfile $prefix/grub.cfg", sel4_entry)

    def test_invalid_configs_never_break_update_grub(self):
        bad_tco_confs = [
            "UNO_TCO_PMBASE=400\nUNO_TCO_RCBA=fed1c001\n",  # I/O space bit 0 unset
            "UNO_TCO_PMBASE=401\nUNO_TCO_RCBA=fed1c000\n",  # RCBA enable bit 0 unset
            "UNO_TCO_PMBASE=401\nUNO_TCO_RCBA=fed1c01\n",   # RCBA wrong length
            "UNO_TCO_PMBASE=0x401\nUNO_TCO_RCBA=fed1c001\n",  # 0x prefix rejected
            "UNO_TCO_PMBASE=401\nUNO_TCO_RCBA=fed1c001\nUNO_TCO_ARM_S=29\n",  # < 30
            "UNO_TCO_PMBASE=401\nUNO_TCO_RCBA=fed1c001\nUNO_TCO_ARM_S=1228\n",  # > 1227
            "UNO_TCO_PMBASE=401\nUNO_TCO_RCBA=fed1c001\nUNO_TCO_UBUNTU=bad;cmd\n",  # injection
        ]
        for conf in bad_tco_confs:
            with tempfile.TemporaryDirectory() as tmp:
                r = run_tco(conf, tmp)
                self.assertEqual(r.returncode, 0, f"44_uno_tco failed on {conf!r}: {r.stderr}")
                self.assertEqual(r.stdout.strip(), "", f"44_uno_tco emitted menu for bad conf {conf!r}")

        bad_demo_confs = [
            "UNO_DEMO_PMBASE=400\nUNO_DEMO_RCBA=fed1c001\nUNO_DEMO_CMOS=0x6c\n",
            "UNO_DEMO_PMBASE=401\nUNO_DEMO_RCBA=fed1c001\nUNO_DEMO_CMOS=0x3f\n",  # below 0x40
            "UNO_DEMO_PMBASE=401\nUNO_DEMO_RCBA=fed1c001\nUNO_DEMO_CMOS=0x80\n",  # above 0x7f
            "UNO_DEMO_PMBASE=401\nUNO_DEMO_RCBA=fed1c001\nUNO_DEMO_CMOS=0x6c\nUNO_DEMO_TRIES=4\n",
            "UNO_DEMO_PMBASE=401\nUNO_DEMO_RCBA=fed1c001\nUNO_DEMO_CMOS=0x6c\nUNO_DEMO_GRUB_TIMEOUT_S=1201\n",
        ]
        for conf in bad_demo_confs:
            with tempfile.TemporaryDirectory() as tmp:
                r = run_demo(conf, tmp)
                self.assertEqual(r.returncode, 0, f"45_uno_demo failed on {conf!r}: {r.stderr}")
                self.assertEqual(r.stdout.strip(), "", f"45_uno_demo emitted menu for bad conf {conf!r}")

        # Missing image files: 45_uno_demo must exit 0 with empty stdout
        with tempfile.TemporaryDirectory() as tmp:
            conf = "UNO_DEMO_PMBASE=401\nUNO_DEMO_RCBA=fed1c001\nUNO_DEMO_CMOS=0x6c\n"
            r = run_demo(conf, tmp, create_image=False)
            self.assertEqual(r.returncode, 0)
            self.assertEqual(r.stdout.strip(), "")

    @unittest.skipUnless(os.path.exists(FRAG_DEMO_SERVER), "the demo server's rendered fragment is internal")
    def test_demo_server_reference_fragment_invariants(self):
        with open(FRAG_DEMO_SERVER, "r", encoding="utf-8") as f:
            text = f.read()
        ports = ports_for("401", "fed1c001")
        check_tco1_cnt_writes(self, text, ports["t_cnt1"], min_count=5)
        check_smi_en_rmw(self, text, ports["smi_en"])
        check_gcs_rmw(self, text, ports["gcs"], ports["t_cnt1"])
        check_pmbase_rcba_guard(self, text, "401", "fed1c001", ports)
        check_balanced_syntax(self, text)


if __name__ == "__main__":
    unittest.main()
