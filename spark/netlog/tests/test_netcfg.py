#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""netcfg.py's TESTS ONLY fetch_dev_shift (README row 123, the Intel stand without root): a default build's netlog.json
and headers carry nothing of it - its resolver and ports are as before the option - and a shifted test build moves only
the test pairs (netlog: on the wire; the fetch PD: as named, plus the shift). Run: python3 -I netlog/tests/test_netcfg.py"""
import json
import os
import subprocess
import sys
import tempfile

NETCFG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "netcfg.py")
# as netlog.mk passes them: every option named, the unset ones empty
BASE = ["ip=10.0.2.15", "prefix=24", "gw=10.0.2.2", "port=41100", "fwd=41500", "pub=443", "pub_http=80", "fetch=1",
        "fetch_ports=80,443,8080,8443", "fetch_deny="]
PROD = BASE + ["fetch_dns=10.0.2.3", "fetch_dev_allow=", "fetch_dev_shift="]
DEV = "10.0.2.2:80,10.0.2.2:443,10.0.2.2:8443,10.0.2.2:8080"
TEST = BASE + ["fetch_dns=10.0.2.2", "fetch_dev_allow=" + DEV]
fails = 0


def check(ok, what):
    global fails
    print("%s %s" % ("ok  " if ok else "FAIL", what))
    fails += 0 if ok else 1


def run(d, args):
    """(rc, netlog.json, netlog header without the key line, fetch header) for these options."""
    cfg = os.path.join(d, "netlog.json")
    if os.path.exists(cfg):
        os.remove(cfg)
    r = subprocess.run([sys.executable, "-I", NETCFG, "json", cfg, "key=" + os.path.join(d, "k")] + args, capture_output=True, text=True)
    if r.returncode:
        return r.returncode, r.stderr, "", ""
    nl = subprocess.run([sys.executable, "-I", NETCFG, "header", cfg], capture_output=True, text=True, check=True).stdout
    ft = subprocess.run([sys.executable, "-I", NETCFG, "fetch-header", cfg], capture_output=True, text=True, check=True).stdout
    return 0, open(cfg).read(), "\n".join(x for x in nl.splitlines() if "NL_CFG_KEY" not in x), ft


with tempfile.TemporaryDirectory() as d:
    rc, js, nl, ft = run(d, PROD)
    check(rc == 0 and "fetch_dev_shift" not in json.loads(js), "default build: netlog.json has no fetch_dev_shift")
    check("DNS_PORT" not in nl and "DEV_SHIFT" not in ft, "default build: no shift lines in the netlog and fetch headers")
    check("#define NL_CFG_FETCH_DNS { { 10, 0, 2, 3 } }" in nl and "#define NL_CFG_FETCH_DPORTS { 80, 443, 8080, 8443 }" in nl
          and "#define NL_CFG_FETCH_NDEV 0" in nl, "default build: resolver 10.0.2.3, ports 80/443/8080/8443, no test pairs")
    check(run(d, PROD[:-1])[1:] == (js, nl, ft), "default build: the same as without the option at all")
    rc, js0, nl0, ft0 = run(d, TEST + ["fetch_dev_shift="])
    check(rc == 0 and "DNS_PORT" not in nl0 and "{ { 10, 0, 2, 2 }, 443 }" in nl0, "test build without a shift: the pairs as named")
    rc, js, nl, ft = run(d, TEST + ["fetch_dev_shift=40000"])
    check(rc == 0 and json.loads(js).get("fetch_dev_shift") == "40000", "shifted test build: netlog.json names the shift (fetchcheck.py reads it)")
    check("{ { 10, 0, 2, 2 }, 40443 }" in nl and "{ { 10, 0, 2, 2 }, 48080 }" in nl and "#define NL_CFG_FETCH_DNS_PORT 40053" in nl,
          "shifted: netlog passes the pairs and the resolver at their wire ports")
    check("{ { 10, 0, 2, 2 }, 443 }" in ft and "#define FT_CFG_FETCH_DEV_SHIFT 40000" in ft and "DNS_PORT" not in ft,
          "shifted: the fetch PD checks the pairs as named and gets the shift")
    check("#define NL_CFG_FETCH_DPORTS { 80, 443, 8080, 8443 }" in nl, "shifted: the public ports are untouched")
    check(run(d, PROD[:-1] + ["fetch_dev_shift=40000"])[0] != 0, "a shift without test pairs is refused")
    check(run(d, TEST + ["fetch_dev_shift=60000"])[0] != 0, "a shift past port 65535 is refused")
    check(run(d, ["fetch=", "fetch_dev_shift=1000"])[0] != 0, "a shift without fetch is refused")
print("netcfg: %s" % ("ALL PASS" if not fails else "%d FAILED" % fails))
sys.exit(1 if fails else 0)
