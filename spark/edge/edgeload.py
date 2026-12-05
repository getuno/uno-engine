#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""Load on the node's entry (the edge PD, HTTPS 443) from a test host: stage B4 "the node over the network"
(docs/NODE_ACCEPTANCE.md section 5 B4, docs/HW_STAGE_B_SPLIT.md section 1). The node is reached at HOST:PORT, the
TLS name is APP.DOMAIN (CELLCHECK_DOMAIN, default spark.test), the CA the one of cellcheck.py (CELLCHECK_CA,
default the built-in test CA). Prints human lines on stderr and ONE JSON line on stdout (servecheck's load part
reads it, crates/uno-foundation-serve/examples/servecheck_parts/load.rs).

  edgeload.py HOST:PORT clients APP N R [C]
        N clients, each ONE TLS connection with R requests `GET /` on it (keep-alive, the last one with
        `Connection: close`), at most C of them at once (default N: all at once). Per client: TCP connect and
        TLS handshake times; per request: the round trip and the status. JSON: {"mode", "clients", "requests",
        "codes": {"200": n, ...}, "errors": {"connect TimeoutError": n, ...}, "wall_s", "rps", "req_ms":
        {"p50", "p90", "p99", "max"}, "tls_ms": {...}, "tcp_ms": {...}, "client_cpu": share of this host's
        cores the client processes used}. "rps" is the 200s over the whole wall time, handshakes included (C1, T9).
  edgeload.py HOST:PORT handshakes P SECONDS
        P connections at a time for SECONDS: TCP connect, a full TLS 1.3 handshake (no session resumption), close;
        no request. JSON: {"mode", "handshakes", "per_s", "errors", "tls_ms", "tcp_ms", "client_cpu"} (T8: the
        node's handshakes a second; its edge PD runs on one core).
  edgeload.py HOST:PORT rtt [K]
        K plain TCP connects (no TLS, closed at once): the round trip to the node, median and min (JSON "rtt_ms").
  edgeload.py selftest
        the three modes above against a local TLS server of this script (127.0.0.1, the built-in test
        certificate): the driver works; says nothing about any node.

The node's entry takes at most 64 connections from ONE address at once (edge/core IP_CONNS) and 512 in all (its
sockets, edge/core SOCKETS; an image built with SPARK_EDGE_SOCKETS=N: N); past that its SYNs are dropped unanswered, so a client waits (TCP retries SYN after 1 s, 3 s, ...) and
that wait shows in "tcp_ms". To have more than 64 at once, give this host several source addresses
(EDGELOAD_SRC=ip1,ip2,...: the clients are spread over them) or run it from several hosts.

Environment: EDGELOAD_PROCS (worker processes, default min(16, cores); the clients are spread over them so that
one Python does not limit the load), EDGELOAD_SRC, EDGELOAD_BEARER (sent as `Authorization: Bearer`),
EDGELOAD_TIMEOUT (s, per socket operation, default 60), EDGELOAD_HOLD_S (clients: hold every connection open
until S s after the start - one keep-alive request every 5 s past the R-1 first, the last one at the end - so that
all N are open at the entry at once, not only started together; JSON "held": the clients open at the end of the hold,
PASS needs all N; 0 = off), EDGELOAD_LABEL (the figures' label in the human lines:
"bare-metal", "KVM", "emulator"; default "emulator"). A "client_cpu" above ~0.8 means this host, not the node, was
the limit."""
import json
import os
import resource
import socket
import ssl
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import cellcheck  # noqa: E402  (ctx(): the CA; read_answer(): one HTTP/1.1 answer)

IP_CONNS = 64  # edge/core/src/edge.rs IP_CONNS
SOCKETS = 512  # edge/core/src/edge.rs SOCKETS (the image's SPARK_EDGE_SOCKETS)


def say(msg):
    sys.stderr.write("[edgeload] %s\n" % msg)
    sys.stderr.flush()


def pct(v):
    if not v:
        return {"n": 0, "p50": None, "p90": None, "p99": None, "max": None}
    v = sorted(v)
    at = lambda q: round(v[min(len(v) - 1, int(round(q * (len(v) - 1))))], 2)  # noqa: E731
    return {"n": len(v), "p50": at(0.5), "p90": at(0.9), "p99": at(0.99), "max": round(v[-1], 2)}


def domain():
    return os.environ.get("CELLCHECK_DOMAIN") or "spark.test"


def connect(addr, src, timeout):
    h, p = addr.rsplit(":", 1)
    t0 = time.monotonic()
    raw = socket.create_connection((h.strip("[]"), int(p)), timeout=timeout, source_address=(src, 0) if src else None)
    raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return raw, (time.monotonic() - t0) * 1000


def handshake(ctx, raw, host):
    t0 = time.monotonic()
    s = ctx.wrap_socket(raw, server_hostname=host, do_handshake_on_connect=False)
    s.do_handshake()
    return s, (time.monotonic() - t0) * 1000


class Tally:
    def __init__(self):
        self.lock = threading.Lock()
        self.codes, self.errors = {}, {}
        self.req_ms, self.tls_ms, self.tcp_ms = [], [], []
        self.done = 0
        self.held = 0  # clients open at the end of the hold (EDGELOAD_HOLD_S)

    def err(self, phase, e):
        k = "%s %s" % (phase, type(e).__name__)
        with self.lock:
            self.errors[k] = self.errors.get(k, 0) + 1

    def out(self):
        return {"codes": self.codes, "errors": self.errors, "req_ms": self.req_ms, "tls_ms": self.tls_ms,
                "tcp_ms": self.tcp_ms, "done": self.done,
                "held": self.held}


def worker_clients(spec, t):
    ctx = cellcheck.ctx()
    host = "%s.%s" % (spec["app"], domain())
    extra = "Authorization: Bearer %s\r\n" % spec["bearer"] if spec.get("bearer") else ""
    todo = list(range(spec["n"]))
    lock = threading.Lock()
    srcs = spec.get("src") or [None]

    def one(i):
        try:
            raw, tcp = connect(spec["addr"], srcs[(spec["base"] + i) % len(srcs)], spec["timeout"])
        except Exception as e:  # noqa: BLE001
            return t.err("connect", e)
        try:
            s, tls = handshake(ctx, raw, host)
        except Exception as e:  # noqa: BLE001
            raw.close()
            return t.err("handshake", e)
        with t.lock:
            t.tcp_ms.append(tcp)
            t.tls_ms.append(tls)
        # the hold: the last request (`Connection: close`) waits for its end; meanwhile one more keep-alive
        # request every 5 s, so that the entry's idle timeout (30 s) does not close the connection
        open_at_hold = time.time() < hold_until

        def ask(s, j, last):
            req = ("GET /load/%d/%d HTTP/1.1\r\nHost: %s\r\n%s%s\r\n" % (i, j, host, extra, "Connection: close\r\n" if last else "")).encode()
            t0 = time.monotonic()
            s.sendall(req)
            st, _, _ = cellcheck.read_answer(s)
            ms = (time.monotonic() - t0) * 1000
            with t.lock:
                t.req_ms.append(ms)
                t.codes[str(st)] = t.codes.get(str(st), 0) + 1

        try:
            with s:
                j = 0
                while j < spec["r"] - 1:
                    ask(s, j, False)
                    j += 1
                while time.time() < hold_until:
                    time.sleep(min(5.0, max(0.0, hold_until - time.time())))
                    if time.time() < hold_until:
                        ask(s, j, False)
                        j += 1
                if open_at_hold:
                    with t.lock:
                        t.held += 1
                ask(s, j, True)
        except Exception as e:  # noqa: BLE001
            return t.err("request", e)
        with t.lock:
            t.done += 1

    def run():
        while True:
            with lock:
                if not todo:
                    return
                i = todo.pop(0)
            one(i)

    hold_until = spec["start_at"] + spec.get("hold_s", 0)
    wait_start(spec)
    th = [threading.Thread(target=run, daemon=True) for _ in range(max(1, min(spec["c"], spec["n"])))]
    for x in th:
        x.start()
    for x in th:
        x.join()


def worker_handshakes(spec, t):
    ctx = cellcheck.ctx()
    host = "%s.%s" % (spec.get("app") or "hs", domain())
    srcs = spec.get("src") or [None]
    wait_start(spec)
    end = time.monotonic() + spec["seconds"]

    def run(k):
        n = 0
        while time.monotonic() < end:
            n += 1
            try:
                raw, tcp = connect(spec["addr"], srcs[(spec["base"] + k + n) % len(srcs)], spec["timeout"])
            except Exception as e:  # noqa: BLE001
                t.err("connect", e)
                continue
            try:
                s, tls = handshake(ctx, raw, host)
                s.close()
            except Exception as e:  # noqa: BLE001
                raw.close()
                t.err("handshake", e)
                continue
            with t.lock:
                t.tcp_ms.append(tcp)
                t.tls_ms.append(tls)
                t.done += 1

    th = [threading.Thread(target=run, args=(k,), daemon=True) for k in range(max(1, spec["c"]))]
    for x in th:
        x.start()
    for x in th:
        x.join()


def wait_start(spec):
    d = spec["start_at"] - time.time()
    if d > 0:
        time.sleep(d)


def worker_main():
    spec = json.loads(sys.stdin.read())
    t = Tally()
    (worker_clients if spec["mode"] == "clients" else worker_handshakes)(spec, t)
    sys.stdout.write(json.dumps(t.out()) + "\n")


def spread(total, parts):
    return [total // parts + (1 if k < total % parts else 0) for k in range(parts)]


def run_workers(addr, mode, n, c, extra):
    """n clients (clients) or c connections at a time (handshakes) over the worker processes; their merged tally."""
    procs = int(os.environ.get("EDGELOAD_PROCS") or min(16, os.cpu_count() or 1))
    procs = max(1, min(procs, c))
    src = [x.strip() for x in os.environ.get("EDGELOAD_SRC", "").split(",") if x.strip()]
    timeout = float(os.environ.get("EDGELOAD_TIMEOUT") or 60)
    start_at = time.time() + 0.5 + 0.05 * procs
    ns, cs = spread(n, procs), spread(c, procs)
    ps, base = [], 0
    for k in range(procs):
        if cs[k] == 0:
            continue
        spec = dict(extra, addr=addr, mode=mode, n=ns[k], c=cs[k], base=base, src=src, timeout=timeout, start_at=start_at,
                    bearer=os.environ.get("EDGELOAD_BEARER", ""))
        base += ns[k] or cs[k]
        p = subprocess.Popen([sys.executable, "-I", os.path.abspath(__file__), "--worker"], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, text=True)
        p.stdin.write(json.dumps(spec))
        p.stdin.close()
        ps.append(p)
    r0 = resource.getrusage(resource.RUSAGE_CHILDREN)
    tot = Tally()
    for p in ps:
        line = p.stdout.read().strip().splitlines()
        p.wait()
        if not line:
            tot.err("worker", RuntimeError("exit %d" % p.returncode))
            continue
        o = json.loads(line[-1])
        for k, v in o["codes"].items():
            tot.codes[k] = tot.codes.get(k, 0) + v
        for k, v in o["errors"].items():
            tot.errors[k] = tot.errors.get(k, 0) + v
        tot.req_ms += o["req_ms"]
        tot.tls_ms += o["tls_ms"]
        tot.tcp_ms += o["tcp_ms"]
        tot.done += o["done"]
        tot.held += o.get("held", 0)
    wall = max(1e-6, time.time() - start_at)
    r1 = resource.getrusage(resource.RUSAGE_CHILDREN)
    cpu = (r1.ru_utime - r0.ru_utime) + (r1.ru_stime - r0.ru_stime)
    share = round(cpu / (wall * (os.cpu_count() or 1)), 3)
    return tot, wall, share, procs, src


def limits_note(c, src):
    addrs = max(1, len(src))
    if c > IP_CONNS * addrs or c > SOCKETS:
        say("note: %d at once from %d address(es); the node's entry takes %d from one address and %d in all - the rest "
            "wait for a slot (SYNs dropped, TCP retries), which shows in tcp_ms" % (c, addrs, IP_CONNS, SOCKETS))


def label():
    return os.environ.get("EDGELOAD_LABEL") or "emulator"


def fmt(p):
    return "p50 %s / p90 %s / p99 %s / max %s ms (n %d)" % (p["p50"], p["p90"], p["p99"], p["max"], p["n"])


def mode_clients(addr, app, n, r, c):
    hold = float(os.environ.get("EDGELOAD_HOLD_S") or 0)
    if hold > 0 and c < n:
        say("EDGELOAD_HOLD_S with %d of %d clients at once: the rest wait for a free one past the hold" % (c, n))
    t, wall, share, procs, src = run_workers(addr, "clients", n, c, {"app": app, "r": r, "hold_s": hold})
    limits_note(c, src)
    ok = t.codes.get("200", 0)
    out = {"mode": "clients", "addr": addr, "app": app, "clients": n, "per_client": r, "at_once": c, "procs": procs,
           "sources": len(src) or 1, "clients_done": t.done, "requests": sum(t.codes.values()), "ok": ok, "codes": t.codes,
           "errors": t.errors, "wall_s": round(wall, 2), "rps": round(ok / wall, 1), "req_ms": pct(t.req_ms),
           "tls_ms": pct(t.tls_ms), "tcp_ms": pct(t.tcp_ms), "client_cpu": share, "label": label(), "hold_s": hold, "held": t.held}
    say("clients [%s]: %d clients x %d requests (%d at once, %d processes) -> %d answered %s, errors %s, %.1f s, %.1f ok/s"
        % (label(), n, r, c, procs, out["requests"], t.codes, t.errors or 0, wall, out["rps"]))
    say("  request %s; TLS handshake %s; TCP connect %s; client CPU %.0f%% of %d cores"
        % (fmt(out["req_ms"]), fmt(out["tls_ms"]), fmt(out["tcp_ms"]), share * 100, os.cpu_count() or 1))
    if hold > 0:
        say("  hold %.0f s: %d of %d clients had their connection open at its end, all at once" % (hold, t.held, n))
    print(json.dumps(out), flush=True)
    full = ok == n * r if hold <= 0 else (ok == out["requests"] >= n * r and t.done == n and t.held == n)
    return 0 if full and not t.errors else 1


def mode_handshakes(addr, p, seconds):
    t, wall, share, procs, src = run_workers(addr, "handshakes", 0, p, {"seconds": seconds})
    limits_note(p, src)
    out = {"mode": "handshakes", "addr": addr, "at_once": p, "procs": procs, "seconds": seconds, "handshakes": t.done,
           "per_s": round(t.done / wall, 1), "errors": t.errors, "wall_s": round(wall, 2), "tls_ms": pct(t.tls_ms),
           "tcp_ms": pct(t.tcp_ms), "client_cpu": share, "label": label()}
    say("handshakes [%s]: %d at once for %d s -> %d full TLS 1.3 handshakes, %.1f a second, errors %s"
        % (label(), p, seconds, t.done, out["per_s"], t.errors or 0))
    say("  TLS handshake %s; TCP connect %s; client CPU %.0f%% of %d cores" % (fmt(out["tls_ms"]), fmt(out["tcp_ms"]), share * 100, os.cpu_count() or 1))
    print(json.dumps(out), flush=True)
    return 0 if t.done > 0 and not t.errors else 1


def mode_rtt(addr, k):
    ms, errs = [], {}
    for _ in range(k):
        try:
            raw, tcp = connect(addr, None, 10)
            raw.close()
            ms.append(tcp)
        except Exception as e:  # noqa: BLE001
            errs[type(e).__name__] = errs.get(type(e).__name__, 0) + 1
        time.sleep(0.05)
    out = {"mode": "rtt", "addr": addr, "rtt_ms": pct(ms), "min_ms": round(min(ms), 2) if ms else None, "errors": errs, "label": label()}
    say("rtt [%s]: TCP connect to %s %s, min %s ms, errors %s" % (label(), addr, fmt(out["rtt_ms"]), out["min_ms"], errs or 0))
    print(json.dumps(out), flush=True)
    return 0 if ms else 1


def selftest():
    """The modes against a local TLS server with the built-in test certificate (x.spark.test, *.spark.test)."""
    import base64
    import socketserver
    import tempfile
    cert = os.path.join(HERE, "..", "spike", "tls-nostd", "src", "testcert")
    tmp = tempfile.mkdtemp(prefix="edgeload-")
    pem = os.path.join(tmp, "ee.pem")
    with open(pem, "w") as f:
        f.write(ssl.DER_cert_to_PEM_cert(open(os.path.join(cert, "ee.der"), "rb").read()))
        k = base64.encodebytes(open(os.path.join(cert, "ee.key.pk8.der"), "rb").read()).decode()
        f.write("-----BEGIN PRIVATE KEY-----\n%s-----END PRIVATE KEY-----\n" % k)
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.minimum_version = ssl.TLSVersion.TLSv1_3
    sctx.load_cert_chain(pem)
    os.remove(pem)
    os.rmdir(tmp)

    class H(socketserver.BaseRequestHandler):
        def handle(self):
            try:
                with sctx.wrap_socket(self.request, server_side=True) as s:
                    buf = b""
                    while True:
                        while b"\r\n\r\n" not in buf:
                            d = s.recv(65536)
                            if not d:
                                return
                            buf += d
                        head, buf = buf.split(b"\r\n\r\n", 1)
                        close = b"connection: close" in head.lower()
                        s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n%s\r\nhello" % (b"Connection: close\r\n" if close else b""))
                        if close:
                            return
            except (OSError, ssl.SSLError):
                return

    class S(socketserver.ThreadingTCPServer):
        daemon_threads = True
        allow_reuse_address = True
        request_queue_size = 256

    srv = S(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    addr = "127.0.0.1:%d" % srv.server_address[1]
    os.environ.setdefault("EDGELOAD_PROCS", "2")
    os.environ["CELLCHECK_DOMAIN"] = "spark.test"
    os.environ.pop("CELLCHECK_CA", None)
    fails = 0
    os.environ["EDGELOAD_HOLD_S"] = "3"
    held = mode_clients(addr, "hello", 30, 2, 30)
    os.environ.pop("EDGELOAD_HOLD_S")
    for name, rc in [("clients 40 x 5, 20 at once", mode_clients(addr, "hello", 40, 5, 20)),
                     ("clients 30 x 2, all held open together for 3 s (EDGELOAD_HOLD_S)", held),
                     ("handshakes 4 at once for 2 s", mode_handshakes(addr, 4, 2)),
                     ("rtt 5", mode_rtt(addr, 5))]:
        say("%s selftest: %s" % ("ok  " if rc == 0 else "FAIL", name))
        fails += rc != 0
    srv.shutdown()
    say("EDGELOAD SELFTEST %s (a local server: says nothing about any node)" % ("PASS" if fails == 0 else "FAIL"))
    return 0 if fails == 0 else 1


def main():
    a = sys.argv[1:]
    if a == ["--worker"]:
        return worker_main()
    if a == ["selftest"]:
        return selftest()
    try:
        if len(a) in (5, 6) and a[1] == "clients":
            n, r = int(a[3]), int(a[4])
            return mode_clients(a[0], a[2], n, r, int(a[5]) if len(a) == 6 else n)
        if len(a) == 4 and a[1] == "handshakes":
            return mode_handshakes(a[0], int(a[2]), int(a[3]))
        if len(a) in (2, 3) and a[1] == "rtt":
            return mode_rtt(a[0], int(a[2]) if len(a) == 3 else 20)
    except ValueError as e:
        say("bad number: %s" % e)
        return 2
    sys.stderr.write(__doc__ + "\n")
    return 2


if __name__ == "__main__":
    sys.exit(main())
