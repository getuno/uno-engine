#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""D1 identity check without snapshots (docs/CLONE_IDENTITY.md §6 item 0, §7 preface).

Boots the D1 stand (QEMU TCG), records the guest's identity (machine-id, SSH host key fingerprint, MAC),
then from the VMM console runs `I 0xe` (machine-id + DHCP + SSH keys) and `I 0xf <mac>` (everything incl. MAC)
and checks the `UNO_ID DONE` line and what changed in the guest. Emulator only. Result: <out>/identity.json.

    python3 scripts/d1/d1_identity_check.py --img out/d1/loader.img --kernel out/d1/sel4_32.elf \
        --disk out/d1/blk_storage --mkdisk .../mkvirtdisk --out out/d1/identity
"""
import argparse, json, os, re, subprocess, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from d1_run import Machine, Fail, boot_login, check, log  # noqa: E402

DONE_RX = (r"UNO_ID DONE code=(\d+) applied=0x([0-9a-f]+) ms=(\d+) result=(\S+) agent_kind=(-?\d+) "
           r"agent_code=(-?\d+) out_len=(\d+) err_len=(\d+)")
NEW_MAC = "02:00:0a:1e:00:63"


def identity(m):
    out, _ = m.sh("echo MID=$(cat /etc/machine-id 2>/dev/null); "
                  "echo KEY=$(ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub 2>/dev/null | cut -d' ' -f2); "
                  "echo NKEYS=$(ls /etc/ssh/ssh_host_*_key 2>/dev/null | wc -l); "
                  "ifc=$(ls /sys/class/net | grep -v lo | head -1); echo IFC=$ifc; echo MAC=$(cat /sys/class/net/$ifc/address); "
                  "echo TOOLS=$(command -v ssh-keygen >/dev/null && echo keygen)$(command -v ip >/dev/null && echo ,ip); "
                  "echo AGENT=$(pidof uno-agent)", 60)
    return dict(re.findall(r"^([A-Z]+)=(\S*)$", out, re.M))


def run_i(m, line, res, key):
    t0 = time.monotonic()
    m.esc("I", line)
    r = m.expect(DONE_RX, 60, "UNO_ID DONE after I %s" % line)
    d = dict(code=int(r.group(1)), applied=int(r.group(2), 16), ms=int(r.group(3)), result=r.group(4).decode(),
             agent_kind=int(r.group(5)), agent_code=int(r.group(6)), wall_s=round(time.monotonic() - t0, 2))
    log("I %s -> %s" % (line, d))
    res[key] = d
    return d


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--img", required=True)
    ap.add_argument("--kernel", required=True)
    ap.add_argument("--cpu", default="EPYC,+svm,+npt")
    ap.add_argument("--qemu", default="qemu-system-x86_64")
    ap.add_argument("--disk", required=True)
    ap.add_argument("--mkdisk", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--boot-timeout", type=int, default=400)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    if os.path.exists(a.disk):
        os.unlink(a.disk)
    subprocess.run([a.mkdisk, a.disk, "1", "512", "16777216", "GPT"], check=True, stdout=subprocess.DEVNULL)
    res = dict(started=time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()))
    problems = []
    m = Machine(a, "d1id")
    try:
        res["first_login_s"] = round(boot_login(m, a.boot_timeout), 1)
        g0 = identity(m)
        res["before"] = g0
        log("before: %s" % g0)
        check(g0.get("AGENT", ""), "no uno-agent in the guest", problems)
        # 1. I 0xe: machine-id + DHCP + SSH host keys, MAC untouched
        d = run_i(m, "0xe", res, "i_0xe")
        g1 = identity(m)
        res["after_0xe"] = g1
        log("after 0xe: %s" % g1)
        check(d["code"] == 0 and d["applied"] == 0xe, "I 0xe: expected code=0 applied=0xe", problems)
        check(g1.get("MID") and g1.get("MID") != g0.get("MID"), "machine-id did not change after I 0xe", problems)
        if "keygen" in g0.get("TOOLS", ""):
            check(g1.get("KEY") and g1.get("KEY") != g0.get("KEY"), "SSH host key did not change after I 0xe", problems)
        else:
            res["note_keys"] = "no ssh-keygen in the guest: SSH host key check skipped"
        check(g1.get("MAC") == g0.get("MAC"), "MAC changed after I 0xe (must stay)", problems)
        # 2. I 0xf <mac>: everything, including the MAC
        d = run_i(m, "0xf " + NEW_MAC, res, "i_0xf")
        g2 = identity(m)
        res["after_0xf"] = g2
        log("after 0xf: %s" % g2)
        check(d["code"] == 0 and d["applied"] == 0xf, "I 0xf: expected code=0 applied=0xf", problems)
        check(g2.get("MAC") == NEW_MAC, "guest MAC is %s, expected %s" % (g2.get("MAC"), NEW_MAC), problems)
        check(g2.get("MID") and g2.get("MID") != g1.get("MID"), "machine-id did not change after I 0xf", problems)
        # 3. refused masks: bit 0 without a MAC, bits above 3
        m.esc("I", "0x1")
        m.expect(r"UNO_ID: refused mask=0x1", 10, "refusal of I 0x1 without MAC")
        m.esc("I", "0x10")
        m.expect(r"UNO_ID: refused mask=0x10", 10, "refusal of I 0x10")
        res["refusals"] = "ok"
    except Fail as e:
        problems.append(str(e))
        log("FAIL: %s" % e)
    finally:
        m.stop()
    res["problems"] = problems
    res["pass"] = not problems
    with open(os.path.join(a.out, "identity.json"), "w") as f:
        json.dump(res, f, indent=1)
    print("[d1-identity] %s%s" % ("PASS" if not problems else "FAIL", "" if not problems else ": " + "; ".join(problems)))
    sys.exit(0 if not problems else 1)


if __name__ == "__main__":
    main()
