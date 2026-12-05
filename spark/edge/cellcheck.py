#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""The internet's side of `spark-gw edgecheck` (docs/EDGE_CELLS.md): HTTPS to the seL4 node's edge PD, answered
by a cell, with no gateway on the path. The gateway has deployed `hostfns` (guest/hostfns: a list of operations
in, their results out) before it runs this.

  cellcheck.py HOST:PORT            the checks below
  cellcheck.py HOST:PORT off|on     one request to hostfns: 403 `disabled` (the gateway switched it off at the
                                    node's entry) or 200 (on again)
Exit 0 if every check passed. Under TCG the numbers say nothing about speed (emulator).

  cellcheck.py HOST:PORT cert NEW_CA [OLD_CA]  the node's new certificate (docs/EDGE_CELLS.md, certificate): a
                                    connection opened with the certificate it serves now (OLD_CA; default the
                                    built-in test certificate), then "READY" on stdout; after a line on stdin (the
                                    gateway has installed the chain) that connection still answers, a new one
                                    verifies against NEW_CA only, and OLD_CA no longer does. CAs are DER or PEM.

  cellcheck.py HOST:PORT many APP N P  N requests to APP (hostfns' code), each on a new connection, P at once;
                                    prints one JSON line {"codes": {"200": n, "429 rate_limited": n, ...},
                                    "retry_after": [...]}: the gateway's `edgecheck` checks the entry's limits
                                    (docs/EDGE_CELLS.md, limits) and its meter against it

  cellcheck.py HOST:PORT http HTTP_HOST:PORT  the plain HTTP port (80): GET and POST there are sent to the same
                                    address over HTTPS (301 / 308, connection closed), and the address it gives
                                    answers over HTTPS (HOST:PORT)

  cellcheck.py HOST:PORT req APP [BEARER] < body
One POST / to APP.spark.test (APP.$CELLCHECK_DOMAIN when set; `Authorization: Bearer BEARER` if given, extra headers from $CELLCHECK_HEADERS as
`name: value` lines), the body from stdin (with $CELLCHECK_CHUNKED=N: `Transfer-Encoding: chunked` in chunks of N
bytes, no Content-Length, sending stopped by an answer that comes before the end); prints one JSON line {"status", "body", "ms"} - the driver of
`servecheck`'s edge part (crates/uno-foundation-serve/examples/servecheck.rs) calls it per request."""
import json
import os
import select
import socket
import ssl
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
CA_DER = os.path.join(HERE, "..", "spike", "tls-nostd", "src", "testcert", "ca.der")
# the apps' domain: the node's SPARK_EDGE_DOMAIN (a hardware image: SPARK_HW_EDGE_DOMAIN); the suites' spark.test
DOMAIN = os.environ.get("CELLCHECK_DOMAIN") or "spark.test"


def ctx(ca=None):
    # $CELLCHECK_CA: the CA the node's certificate is from now (after a switch), PEM or DER
    ca = ca or os.environ.get("CELLCHECK_CA") or CA_DER
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.minimum_version = ssl.TLSVersion.TLSv1_3
    b = open(ca, "rb").read()
    c.load_verify_locations(cadata=b.decode() if b.startswith(b"-----") else ssl.DER_cert_to_PEM_cert(b))
    return c


def read_answer(s, buf=b""):
    while b"\r\n\r\n" not in buf:
        d = s.recv(65536)
        if not d:
            raise IOError("closed before the header: %r" % buf[:200])
        buf += d
    head, rest = buf.split(b"\r\n\r\n", 1)
    lines = head.decode("latin-1").split("\r\n")
    if lines[0].split(" ")[1].startswith("1"):
        return read_answer(s, rest)  # 100 Continue: the answer follows
    hdrs = {}
    for l in lines[1:]:
        k, _, v = l.partition(":")
        hdrs[k.strip().lower()] = v.strip()
    n = int(hdrs.get("content-length", "0"))
    while len(rest) < n:
        d = s.recv(65536)
        if not d:
            raise IOError("closed in the body")
        rest += d
    return int(lines[0].split(" ")[1]), hdrs, rest[:n]


def send_chunked(s, body, n, timeout):
    """The body as chunks of n bytes and the last chunk; what the edge has answered before the end (413 as soon as
    the sizes named go over its bound, 400 for the framing), or b"" if it has not: the rest is not sent."""
    early = b""

    def answered():
        nonlocal early
        s.setblocking(False)
        try:
            # readable: an answer, or only TLS records with no data (a session ticket)
            while s.pending() or select.select([s], [], [], 0)[0]:
                try:
                    d = s.recv(65536)
                except (ssl.SSLWantReadError, BlockingIOError):
                    break
                if not d:
                    break
                early += d
        finally:
            s.settimeout(timeout)
        return early and not early.startswith(b"HTTP/1.1 100 ")

    for i in list(range(0, len(body), n)) + [len(body)]:
        part = body[i:i + n]
        if answered():
            return early
        try:
            s.sendall(b"%x\r\n%s\r\n" % (len(part), part) if part else b"0\r\n\r\n")
        except OSError:
            break  # refused and closed: its answer may be in already
    answered()
    return early


def request(addr, host, reqs, timeout, extra="", ca=None, chunk=None):
    """reqs: [(method, path, body bytes)] on one connection; [(status, headers, body)]. extra: header lines.
    chunk: send the bodies with `Transfer-Encoding: chunked`, chunks of this many bytes."""
    h, p = addr.rsplit(":", 1)
    with socket.create_connection((h, int(p)), timeout=timeout) as raw:
        with ctx(ca).wrap_socket(raw, server_hostname=host) as s:
            out = []
            for i, (m, path, body) in enumerate(reqs):
                last = i == len(reqs) - 1
                big = len(body) > (1 << 20)
                length = "Transfer-Encoding: chunked\r\n" if chunk else "Content-Length: %d\r\n" % len(body)
                head = ("%s %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\n%s%s%s%s\r\n"
                        % (m, path, host, length, extra, "Expect: 100-continue\r\n" if big else "",
                           "Connection: close\r\n" if last else "")).encode()
                if chunk and not big:
                    s.sendall(head)
                    out.append(read_answer(s, send_chunked(s, body, chunk, timeout)))
                    continue
                if big:
                    # a large body: the head first with Expect: 100-continue; the body goes on the
                    # edge's 100 Continue (its room taken, the app's plan passed), and not at all if
                    # it answers instead (404/413 by the head, 503 for want of room after its wait of
                    # up to 10 s). No word in 12 s (an edge without 100-continue): the body goes.
                    s.sendall(head)
                    early, until = b"", time.monotonic() + 12.0
                    s.setblocking(False)
                    while b"\r\n\r\n" not in early and time.monotonic() < until:
                        # readable: an answer, or only TLS records with no data (a session ticket)
                        if s.pending() or select.select([s], [], [], max(0.0, until - time.monotonic()))[0]:
                            try:
                                d = s.recv(65536)
                                if not d:
                                    break
                                early += d
                            except (ssl.SSLWantReadError, BlockingIOError):
                                pass
                    s.settimeout(timeout)
                    if early and not early.startswith(b"HTTP/1.1 100 "):
                        out.append(read_answer(s, early))
                        return out
                    if chunk:
                        early = send_chunked(s, body, chunk, timeout) or b""
                    else:
                        s.sendall(body)
                    out.append(read_answer(s, early))
                    continue
                else:
                    s.sendall(head + body)
                out.append(read_answer(s))
            return out


def ops(*o):
    return json.dumps({"ops": list(o)}).encode()


def one_request(addr, app, bearer):
    extra = "".join("%s\r\n" % l.strip() for l in os.environ.get("CELLCHECK_HEADERS", "").splitlines() if l.strip())
    if bearer:
        extra += "Authorization: Bearer %s\r\n" % bearer
    body = sys.stdin.buffer.read()
    t0 = time.monotonic()
    try:
        chunk = int(os.environ.get("CELLCHECK_CHUNKED") or 0) or None
        st, _, b = request(addr, "%s.%s" % (app, DOMAIN), [("POST", "/", body)], 120, extra, chunk=chunk)[0]
    except Exception as e:  # noqa: BLE001
        st, b = 0, repr(e).encode()
    print(json.dumps({"status": st, "body": b.decode("utf-8", "replace"), "ms": round((time.monotonic() - t0) * 1000, 1)}), flush=True)


def many(addr, app, n, p, to=120):
    codes, retry, lock = {}, [], threading.Lock()
    todo = list(range(n))

    def worker():
        while True:
            with lock:
                if not todo:
                    return
                i = todo.pop()
            try:
                st, hdrs, _ = request(addr, "%s.%s" % (app, DOMAIN), [("POST", "/many/%d" % i, ops({"op": "log", "msg": "m"}))], to)[0]
                key = "%d %s" % (st, hdrs.get("x-uno-spark-error", "")) if st != 200 else "200"
                ra = hdrs.get("retry-after")
            except Exception as e:  # noqa: BLE001
                key, ra = "error %s" % type(e).__name__, None
            with lock:
                codes[key.strip()] = codes.get(key.strip(), 0) + 1
                if ra is not None:
                    retry.append(ra)
    th = [threading.Thread(target=worker) for _ in range(p)]
    for t in th:
        t.start()
    for t in th:
        t.join()
    print(json.dumps({"codes": codes, "retry_after": retry}), flush=True)


def cert_switch(addr, new_ca, old_ca, to):
    h, p = addr.rsplit(":", 1)
    host = "hostfns." + DOMAIN
    B = ops({"op": "log", "msg": "cert"})

    def one(path):
        return ("POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % (path, host, len(B))).encode() + B
    checks = []
    raw = socket.create_connection((h, int(p)), timeout=to)
    a = ctx(old_ca).wrap_socket(raw, server_hostname=host)
    a.sendall(one("/before"))
    st = read_answer(a)[0]
    checks.append(("a connection with the certificate served now answers", st == 200, "%d" % st))
    print("READY", flush=True)
    sys.stdin.readline()
    try:
        a.sendall(one("/after"))
        st = read_answer(a)[0]
        checks.append(("that connection still answers after the switch (not dropped)", st == 200, "%d" % st))
    except Exception as e:  # noqa: BLE001
        checks.append(("that connection still answers after the switch (not dropped)", False, repr(e)))
    a.close()
    try:
        st, _, body = request(addr, host, [("POST", "/new", B)], to, ca=new_ca)[0]
        checks.append(("a new connection verifies against the new CA only and answers", st == 200, "%d %s" % (st, body[:80])))
    except Exception as e:  # noqa: BLE001
        checks.append(("a new connection verifies against the new CA only and answers", False, repr(e)))
    try:
        request(addr, host, [("POST", "/old", B)], to, ca=old_ca)
        checks.append(("the old certificate is no longer served", False, "the old CA still verifies"))
    except ssl.SSLCertVerificationError as e:
        checks.append(("the old certificate is no longer served", True, e.verify_message))
    except Exception as e:  # noqa: BLE001
        checks.append(("the old certificate is no longer served", False, repr(e)))
    for what, good, detail in checks:
        print("  %s %s: %s" % ("ok  " if good else "FAIL", what, detail), flush=True)
    sys.exit(0 if all(c[1] for c in checks) else 1)


def plain_redirect(addr, http_addr, to):
    h, p = http_addr.rsplit(":", 1)
    checks = []

    def plain(req):
        with socket.create_connection((h, int(p)), timeout=to) as s:
            s.sendall(req)
            st, hdrs, body = read_answer(s)
            closed = s.recv(1) == b""
            return st, hdrs, closed
    host = "hostfns." + DOMAIN
    st, hdrs, closed = None, {}, False
    for _ in range(10):
        try:
            st, hdrs, closed = plain(("GET /edge?x=2 HTTP/1.1\r\nHost: %s\r\n\r\n" % host).encode())
            break
        except Exception as e:  # noqa: BLE001
            hdrs = {"error": repr(e)}
            time.sleep(2)
    want = "https://%s/edge?x=2" % host
    checks.append(("GET on port 80: 301 to the same address over HTTPS, then closed", st == 301 and hdrs.get("location") == want and closed,
                   "%s %s closed=%s" % (st, hdrs.get("location") or hdrs, closed)))
    try:
        st2, hdrs2, _ = plain(("POST /form HTTP/1.1\r\nHost: %s\r\nContent-Length: 2\r\n\r\nhi" % host).encode())
        checks.append(("POST on port 80: 308 (method kept)", st2 == 308 and hdrs2.get("location") == "https://%s/form" % host, "%s %s" % (st2, hdrs2.get("location"))))
    except Exception as e:  # noqa: BLE001
        checks.append(("POST on port 80: 308 (method kept)", False, repr(e)))
    try:
        loc = hdrs.get("location", "")
        path = "/" + loc.split("/", 3)[3] if loc.count("/") >= 3 else "/"
        st3, _, body = request(addr, host, [("POST", path, ops({"op": "log", "msg": "after the redirect"}))], to, ca=os.environ.get("CELLCHECK_CA") or CA_DER)[0]
        checks.append(("the address it gives answers over HTTPS", st3 == 200, "%d %s" % (st3, body[:80])))
    except Exception as e:  # noqa: BLE001
        checks.append(("the address it gives answers over HTTPS", False, repr(e)))
    for what, good, detail in checks:
        print("  %s %s: %s" % ("ok  " if good else "FAIL", what, detail), flush=True)
    sys.exit(0 if all(c[1] for c in checks) else 1)


def main():
    if len(sys.argv) in (4, 5) and sys.argv[2] == "cert":
        return cert_switch(sys.argv[1], sys.argv[3], sys.argv[4] if len(sys.argv) == 5 else CA_DER, 120)
    if len(sys.argv) == 4 and sys.argv[2] == "http":
        return plain_redirect(sys.argv[1], sys.argv[3], 60)
    if len(sys.argv) == 6 and sys.argv[2] == "many":
        return many(sys.argv[1], sys.argv[3], int(sys.argv[4]), int(sys.argv[5]))
    if len(sys.argv) in (4, 5) and sys.argv[2] == "req":
        return one_request(sys.argv[1], sys.argv[3], sys.argv[4] if len(sys.argv) == 5 else None)
    if len(sys.argv) not in (2, 3):
        sys.exit(__doc__)
    addr = sys.argv[1]
    to = 120
    if len(sys.argv) == 3:
        want = {"off": 403, "on": 200}[sys.argv[2]]
        st, hdrs, body = request(addr, "hostfns." + DOMAIN, [("POST", "/switch", ops({"op": "log", "msg": "x"}))], to)[0]
        ok = st == want and (want == 200 or hdrs.get("x-uno-spark-error") == "disabled")
        print("  %s switched %s at the entry: %d %s" % ("ok  " if ok else "FAIL", sys.argv[2], st, body[:100]), flush=True)
        sys.exit(0 if ok else 1)
    checks = []

    first, err = None, None
    for _ in range(20):
        try:
            t0 = time.monotonic()
            first = request(addr, "hostfns." + DOMAIN, [("POST", "/edge?x=1", ops({"op": "log", "msg": "from the edge"}, {"op": "kv_get", "key": "a"}, {"op": "env", "name": "GREETING"}))], to)[0]
            dt = time.monotonic() - t0
            break
        except Exception as e:  # noqa: BLE001
            err = e
            time.sleep(3)
    ok, detail = False, repr(err)
    if first:
        st, hdrs, body = first
        try:
            j = json.loads(body)
            r = j.get("results", [])
            # kv_get: `unavailable` on an image without the guardian; with it the app's KV is the node's
            # (node KV) and the key is simply not there.
            ok = st == 200 and j.get("path") == "/edge?x=1" and len(r) == 3 and r[1] in ({"err": "unavailable"}, {"ok": None}) and r[2] == {"ok": "hi"} and "json" in hdrs.get("content-type", "")
        except ValueError:
            pass
        detail = "%d in %.1f s, %s, %s" % (st, dt, hdrs.get("content-type"), body[:200])
    checks.append(("a request over HTTPS answered by the cell, no gateway on the path (env from the gateway's policy; KV: the node's guardian or unavailable; other host calls: unavailable)", ok, detail))

    # the CPU limit is the deploy's tariff from the gateway's policy (phase 1b), not a fixed one: the same
    # work fits hostfns (TCG allowance) and is stopped in `tight` (300 ms). The work is sized for the machine:
    # 10^8 rounds take seconds under TCG but ~0.12 s under KVM (wasmtime 49 on the Intel stand host, 12.11) -
    # inside 300 ms, so on KVM (netcheck's NETCHECK_ACCEL) 10^9 (~1.2 s; hostfns' allowance is 60 s)
    burn = ops({"op": "burn", "n": 1000000000 if os.environ.get("NETCHECK_ACCEL") == "kvm" else 100000000})
    a = request(addr, "hostfns." + DOMAIN, [("POST", "/burn", burn)], to)[0]
    b = request(addr, "tight." + DOMAIN, [("POST", "/burn", burn)], to)[0]
    checks.append(("the CPU limit is each deploy's own (policy): the same work 200 in hostfns, 503 cpu_limit in tight",
                   a[0] == 200 and b[0] == 503 and b[1].get("x-uno-spark-error") == "cpu_limit", "%d / %d %s" % (a[0], b[0], b[2][:80])))

    rr = request(addr, "nosuch." + DOMAIN, [("GET", "/", b"")], to)[0]
    checks.append(("an app this node does not have: 404", rr[0] == 404, "%d %s" % (rr[0], rr[2][:100])))
    rr = request(addr, "hostfns." + DOMAIN, [("POST", "/p", ops({"op": "panic"}))], to)[0]
    checks.append(("the guest traps: 500, and the next request gets a fresh cell", rr[0] == 500, "%d %s" % (rr[0], rr[2][:100])))

    res, errs = {}, []
    n, k = 10, 3

    def one(i):
        try:
            res[i] = request(addr, "hostfns." + DOMAIN, [("POST", "/c%d/%d" % (i, j), ops({"op": "log", "msg": "c%d" % i})) for j in range(k)], to * 3)
        except Exception as e:  # noqa: BLE001
            errs.append("%d: %r" % (i, e))

    t0 = time.monotonic()
    th = [threading.Thread(target=one, args=(i,)) for i in range(n)]
    for t in th:
        t.start()
    for t in th:
        t.join()
    good = sum(1 for i, r in res.items() if len(r) == k and all(st == 200 and json.loads(b).get("path") == "/c%d/%d" % (i, j) for j, (st, _, b) in enumerate(r)))
    checks.append(("%d clients at once, %d requests each, every answer from the cell and for its own request" % (n, k), good == n,
                   "%d/%d in %.1f s%s" % (good, n, time.monotonic() - t0, (", " + "; ".join(errs[:3])) if errs else "")))

    for what, good, detail in checks:
        print("  %s %s%s" % ("ok  " if good else "FAIL", what, (": " + detail) if detail else ""), flush=True)
    ok = all(c[1] for c in checks)
    print("CELLCHECK: %s [%d/%d]" % ("PASS" if ok else "FAIL", sum(1 for c in checks if c[1]), len(checks)), flush=True)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
