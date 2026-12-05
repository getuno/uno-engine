#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""Uno Spark edge image in QEMU (docs/EDGE_SEL4.md): the machine of netlog/check.py (q35 + intel-iommu + igb
at 02:00.0), QEMU user networking forwards 127.0.0.1:PORT to the edge's TCP 443. Then, from this host:

  1. one HTTPS request (TLS 1.3, the test CA, name x.spark.test) - the answer must come from the seL4 edge;
  2. CLIENTS clients at once, REQS requests each on one keep-alive connection, every answer checked;
  3. rubbish: plain HTTP on the TLS port, random bytes, a client that connects and says nothing, a bad
     request inside TLS (400) - and afterwards a normal request must still work;
  4. the edge's own counters (its status line on COM1) must agree.

  check.py OUT_DIR [--port N] [--clients N] [--reqs N] [--accel tcg|kvm]
Prints EDGECHECK PASS/FAIL. Numbers under TCG say nothing about speed (emulator)."""
import os
import random
import re
import socket
import ssl
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "netlog"))
import check as nlcheck  # noqa: E402

CA_DER = os.path.join(HERE, "..", "spike", "tls-nostd", "src", "testcert", "ca.der")


def opt(name, default):
    a = sys.argv
    return type(default)(a[a.index(name) + 1]) if name in a else default


def ctx():
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.minimum_version = ssl.TLSVersion.TLSv1_3
    c.load_verify_locations(cadata=ssl.DER_cert_to_PEM_cert(open(CA_DER, "rb").read()))
    return c


def read_answer(s):
    """One HTTP/1.1 answer with content-length from an ssl socket: (status, headers text, body)."""
    buf = b""
    while b"\r\n\r\n" not in buf:
        d = s.recv(65536)
        if not d:
            raise IOError("closed before the header: %r" % buf)
        buf += d
    head, rest = buf.split(b"\r\n\r\n", 1)
    text = head.decode()
    n = int(re.search(r"content-length: (\d+)", text, re.I).group(1))
    while len(rest) < n:
        d = s.recv(65536)
        if not d:
            raise IOError("closed in the body")
        rest += d
    return int(text.split(" ")[1]), text, rest[:n]


def https(port, host, reqs, timeout):
    """`reqs` requests on one connection; the bodies."""
    c = ctx()
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as raw:
        with c.wrap_socket(raw, server_hostname=host) as s:
            out = []
            for i in range(reqs):
                last = i == reqs - 1
                s.sendall(("GET /r%d HTTP/1.1\r\nHost: %s\r\n%s\r\n" % (i, host, "Connection: close\r\n" if last else "")).encode())
                st, head, body = read_answer(s)
                out.append((st, s.version(), body.decode()))
            return out


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    d = sys.argv[1]
    port = opt("--port", 41443)
    clients = opt("--clients", 50)
    reqs = opt("--reqs", 3)
    accel = opt("--accel", os.environ.get("QEMU_ACCEL", "tcg"))
    if accel == "tcg":
        os.environ.setdefault("QEMU_CPU", "qemu64,+fsgsbase,+pdpe1gb,+xsaveopt,+xsave,+rdrand,+sse3,+ssse3,+sse4.1,+sse4.2")
    netdev = "user,id=n0,hostfwd=tcp:127.0.0.1:%d-10.0.2.15:443" % port
    run = nlcheck.Run(d, "edge", accel, netdev, 900)
    checks = []
    try:
        t_end = time.monotonic() + 240
        while "EDGE: listening" not in run.serial_text():
            if time.monotonic() > t_end or run.proc.poll() is not None:
                print(run.serial_text()[-3000:])
                sys.exit("EDGECHECK FAIL: the edge did not start")
            time.sleep(0.3)
        line = [l for l in run.serial_text().splitlines() if "EDGE: listening" in l][0]
        print(line)
        # C2: the node's own key and its certificate request (verified with openssl where there is one)
        m = re.search(r"EDGE: node key ready, csr (\d+) bytes ([A-Za-z0-9+/=]+)", run.serial_text())
        csr_ok, csr_detail = False, "no request on COM1"
        if m:
            import base64
            import shutil
            import subprocess
            der = base64.b64decode(m.group(2))
            path = os.path.join(run.work, "node.csr.der")
            open(path, "wb").write(der)
            csr_ok = len(der) == int(m.group(1)) and der[0] == 0x30 and b"*.spark.test" in der
            csr_detail = "%d bytes, %s" % (len(der), path)
            if shutil.which("openssl"):
                v = subprocess.run(["openssl", "req", "-inform", "DER", "-in", path, "-noout", "-verify", "-text"],
                                   capture_output=True, text=True)
                good = v.returncode == 0 and "DNS:*.spark.test" in v.stdout and "prime256v1" in v.stdout
                csr_ok = csr_ok and good
                csr_detail += ", openssl: " + ("signature ok, P-256, DNS:*.spark.test" if good else (v.stderr or v.stdout)[-300:])
            else:
                csr_detail += ", no openssl here: structure only"
        checks.append(("the node made its own key and a certificate request for *.spark.test", csr_ok, csr_detail))
        # the NIC and the ARP entry of the gateway take a moment after the PD says it listens
        to = 60 if accel == "tcg" else 15
        first, err = None, None
        for _ in range(30):
            try:
                t0 = time.monotonic()
                first = https(port, "x.spark.test", 1, to)
                t_first = time.monotonic() - t0
                break
            except Exception as e:  # noqa: BLE001
                err = e
                time.sleep(2)
        ok1 = bool(first) and first[0][0] == 200 and "hello from the seL4 edge" in first[0][2] and first[0][1] == "TLSv1.3"
        checks.append(("one HTTPS request answered by the edge (TLS 1.3, test CA, x.spark.test)", ok1,
                       ("%.2f s, %r" % (t_first, first[0][2].splitlines()[:3])) if first else repr(err)))

        # many at once
        res, errs = {}, []

        def one(i):
            try:
                res[i] = https(port, "app%d.spark.test" % i, reqs, to * 4)
            except Exception as e:  # noqa: BLE001
                errs.append("%d: %r" % (i, e))

        t0 = time.monotonic()
        th = [threading.Thread(target=one, args=(i,)) for i in range(clients)]
        for t in th:
            t.start()
        for t in th:
            t.join()
        dt = time.monotonic() - t0
        good = sum(1 for i, r in res.items()
                   if len(r) == reqs and all(st == 200 and "host: app%d.spark.test" % i in b and "path: /r%d" % k in b
                                             for k, (st, _, b) in enumerate(r)))
        checks.append(("%d clients at once, %d requests each on one connection" % (clients, reqs), good == clients,
                       "%d/%d good in %.1f s%s" % (good, clients, dt, (", errors: " + "; ".join(errs[:3])) if errs else "")))

        # rubbish
        def plain(data, wait=3.0):
            s = socket.create_connection(("127.0.0.1", port), timeout=to)
            try:
                if data:
                    s.sendall(data)
                s.settimeout(wait)
                got = b""
                try:
                    while True:
                        x = s.recv(4096)
                        if not x:
                            break
                        got += x
                except (socket.timeout, ConnectionResetError):
                    pass
                return got
            finally:
                s.close()

        g1 = plain(b"GET / HTTP/1.1\r\nHost: x.spark.test\r\n\r\n")
        rnd = random.Random(1109)
        g2 = plain(bytes(rnd.randrange(256) for _ in range(5000)))
        silent = socket.create_connection(("127.0.0.1", port), timeout=to)
        bad = None
        try:
            c = ctx()
            with socket.create_connection(("127.0.0.1", port), timeout=to) as raw:
                with c.wrap_socket(raw, server_hostname="x.spark.test") as s:
                    s.sendall(b"GET / HTTP/1.1\r\n\r\n")
                    bad = read_answer(s)[0]
        except Exception as e:  # noqa: BLE001
            bad = repr(e)
        checks.append(("plain HTTP and random bytes on the TLS port get no HTTP answer", b"HTTP/" not in g1 and b"HTTP/" not in g2,
                       "%d and %d bytes back (TLS alerts at most)" % (len(g1), len(g2))))
        checks.append(("a request without Host inside TLS gets 400", bad == 400, str(bad)))
        after = https(port, "x.spark.test", 2, to)
        checks.append(("after the rubbish a normal client is served", all(a[0] == 200 for a in after) and len(after) == 2, ""))
        silent.close()

        # the edge's counters: wait for the next status line (every 5 s)
        n0 = run.serial_text().count("EDGE: ")
        t_end = time.monotonic() + (60 if accel == "tcg" else 15)
        while run.serial_text().count("EDGE: ") < n0 + 2 and time.monotonic() < t_end:
            time.sleep(0.5)
        stat = [l for l in run.serial_text().splitlines() if re.match(r"EDGE: \d+ s:", l)]
        last = stat[-1] if stat else ""
        print(last)
        vals = dict(re.findall(r"(\w+) (\d+)", last.split(":", 1)[1])) if last else {}
        want_hs = 1 + clients + 1 + 1  # first, the crowd, the 400, the one after
        want_req = 1 + clients * reqs + 1 + 2
        checks.append(("edge counters: handshakes %d, answered %d, TLS failures >= 2, nothing lost in the rings" % (want_hs, want_req - 1),
                       vals.get("handshakes") == str(want_hs) and vals.get("answered") == str(want_req - 1)
                       and int(vals.get("tls_fail", 0)) >= 2 and vals.get("ring_bad") == "0" and "PANIC" not in run.serial_text(),
                       last.split(":", 1)[1].strip() if last else "no status line"))
    finally:
        run.close()
    sys.exit(0 if print_result(checks, run) else 1)


def print_result(checks, run):
    ok = all(c[1] for c in checks)
    for what, good, detail in checks:
        print("  %s %s%s" % ("ok  " if good else "FAIL", what, (": " + detail) if detail else ""))
    print("EDGECHECK (%s, cpu %s): %s  [%d/%d checks, %.1f s, logs %s]" % (
        run.accel, run.cpu, "PASS" if ok else "FAIL", sum(1 for c in checks if c[1]), len(checks), time.monotonic() - run.t0, run.work))
    return ok


if __name__ == "__main__":
    main()
