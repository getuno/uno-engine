#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: MIT
# The demo node's abuse checks of audit 4.12 (docs/DEMO_NODE.md §2.7), against a running node — the
# emulator (`netcheck.py hold`, every visitor is one address there) — over HTTPS as a visitor would.
#
#   python3 -I scripts/demo/abuse-node.py --port 41604 [--domain spark.test] [--admin demo-admin] [--only probe,pool]
#
# Each check prints PASS/FAIL and what it saw; the exit status is the number of FAILs. A FAIL on the image
# before the fix and a PASS after is the audit's evidence. `probe` needs an image built with demo-img.sh PROBE
# (the app run-probe: a guest past the runner's wrapper). Never against the hardware with --only pool.
import argparse
import concurrent.futures as cf
import json
import socket
import ssl
import sys
import time

A = None


def req(method, path, body=b"", headers=None, host=None, timeout=30, raw_head=None):
    """One request on its own connection: (status, headers dict, body bytes); status 0 = no answer."""
    host = host or A.domain
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    h = {"Host": host, "Connection": "close"}
    h.update(headers or {})
    if raw_head is None:
        h["Content-Length"] = str(len(body))
        head = "%s %s HTTP/1.1\r\n%s\r\n" % (method, path, "".join("%s: %s\r\n" % kv for kv in h.items()))
    else:
        head = raw_head
    try:
        s = socket.create_connection((A.addr, A.port), timeout=timeout)
        t = ctx.wrap_socket(s, server_hostname="x." + A.domain)
        t.sendall(head.encode() + body)
        data = b""
        while True:
            try:
                d = t.recv(65536)
            except (socket.timeout, ssl.SSLError, ConnectionError):
                break
            if not d:
                break
            data += d
            # one answer with its length whole: done (the node may keep the connection)
            if b"\r\n\r\n" in data:
                hd, _, rest = data.partition(b"\r\n\r\n")
                n = [int(l.split(b":")[1]) for l in hd.split(b"\r\n") if l.lower().startswith(b"content-length:")]
                if n and len(rest) >= n[0]:
                    break
        t.close()
    except OSError as e:
        return 0, {}, str(e).encode()
    if not data:
        return 0, {}, b""
    hd, _, rest = data.partition(b"\r\n\r\n")
    lines = hd.decode("latin-1").split("\r\n")
    st = int(lines[0].split()[1])
    hs = {l.split(":", 1)[0].lower(): l.split(":", 1)[1].strip() for l in lines[1:] if ":" in l}
    return st, hs, rest


def run(lang, code, headers=None, **kw):
    h = {"Content-Type": "application/json"}
    h.update(headers or {})
    b = json.dumps({"lang": lang, "code": code}).encode()
    st, hs, body = req("POST", "/run", b, h, **kw)
    try:
        v = json.loads(body)
    except ValueError:
        v = {"raw": body[:200].decode("latin-1")}
    return st, v


def example(lang, ex, inp):
    b = json.dumps({"lang": lang, "example": ex, "input": inp}).encode()
    st, _, body = req("POST", "/run", b, {"Content-Type": "application/json"})
    try:
        return st, json.loads(body)
    except ValueError:
        return st, {"raw": body[:200].decode("latin-1")}


def admin(method, path):
    st, _, body = req(method, path, b"", {"Authorization": "Bearer " + A.admin})
    try:
        return st, json.loads(body)
    except ValueError:
        return st, {}


FAILS = []


def verdict(name, ok, said):
    print("%s %s: %s" % ("PASS" if ok else "FAIL", name, said), flush=True)
    if not ok:
        FAILS.append(name)


def wait_minute():
    # the address's 10 runs a minute: a fresh minute before a check that runs
    time.sleep(A.pause)


def c_probe():
    """P0-1: a guest in account 1 reaches the Guardian's KV and the node's timers. `node`: its app's __UNO_NODE is
    empty; `bare`: the app has no __UNO_NODE at all — a node without a gateway gives it nothing either."""
    for ex in ("node", "bare"):
        st, v = example("probe", ex, "")
        out = (v.get("output") or {}).get("stdout") or ""
        try:
            o = json.loads(out)
        except ValueError:
            o = {}
        off = lambda k: str(o.get(k, "")).startswith("403") and "off" in str(o.get(k, ""))
        denied = lambda k: str(o.get(k, "")).startswith("error") or str(o.get(k, "")) in ("", "undefined")
        ok = st == 200 and off("kv") and off("timers") and off("timers_set") and denied("env_kv") and denied("env_timers")
        verdict("P0-1 probe %s: KV, timers off for account 1" % ex, ok, "%s %s" % (st, json.dumps(o)[:600] if o else v))


def c_day():
    """P0-4: requests that run nothing do not spend the node's day."""
    _, s0 = admin("GET", "/admin/stats")
    for _ in range(5):
        req("GET", "/run")
    req("GET", "/admin/nope", headers={"Authorization": "Bearer wrong"})
    _, s1 = admin("GET", "/admin/stats")
    a, b = s0.get("runs_today"), s1.get("runs_today")
    verdict("P0-4 day: GET /run and a bad admin token spend nothing", a is not None and a == b, "runs_today %s -> %s, day_cap %s" % (a, b, s1.get("day_cap")))


def c_bodies():
    """P0-2: a run of 20 KiB runs; www refuses a 10 MiB body by its head."""
    wait_minute()
    # the entry's part: a run of 20 KiB reaches the runner (ok, or a limit of the runner's — not 404 / no answer)
    st, v = run("js", "/*" + "x" * 20000 + "*/ 7")
    verdict("P0-2 run of 20 KiB reaches the runner", st == 200 and v.get("status") in ("ok", "limit"), "%s %s %s" % (st, v.get("status"), v.get("error")))
    for n in (2000, 8000, 20000, 60000):  # what code of this size costs the runner (CPU of 50 ms)
        st, v = run("js", "/*" + "x" * n + "*/ 7")
        print("  info: js code of %d bytes: %s %s %s" % (n, st, v.get("status"), v.get("error") or ""), flush=True)
    head = "POST / HTTP/1.1\r\nHost: www.%s\r\nContent-Length: 10485760\r\nConnection: close\r\n\r\n" % A.domain
    t0 = time.time()
    st, _, body = req("POST", "/", b"z" * 32768, raw_head=head, timeout=20)
    verdict("P0-2 www body of 10 MiB refused by its head", st == 413 and time.time() - t0 < 10, "%s in %.1f s %s" % (st, time.time() - t0, body[:120]))


def c_pool():
    """P0-3: runs that take all the memory they may, at once, while visitors load www."""
    wait_minute()
    # near the runners' 64 MiB, held while waiting (no CPU: the wall's 5 s): the pool's worst case is 4 such runs
    # at once — an image with SPARK_DEMO_IP_RUNS=4 (one address here; with 1 an address, one runs, the rest 503 busy)
    js = "const a = new Uint8Array(52 << 20); for (let i = 0; i < a.length; i += 4096) a[i] = 1; await new Promise(r => setTimeout(r, %d)); a[4096]" % A.hold_ms
    py = "import time\na = bytearray(44 << 20)\nfor i in range(0, len(a), 4096): a[i] = 1\ntime.sleep(%g)\nprint(a[4096])" % (A.hold_ms / 1000)
    jobs = [("js", js), ("python", py)] * 5
    with cf.ThreadPoolExecutor(40) as ex:
        runs = [ex.submit(run, l, c) for l, c in jobs]
        time.sleep(0.5)
        pages = [ex.submit(req, "GET", "/", b"", None, "www." + A.domain) for _ in range(20)]
        rs = [f.result() for f in runs]
        ps = [f.result()[0] for f in pages]
    kinds = {}
    for st, v in rs:
        k = "%s %s" % (st, v.get("error") or v.get("status"))
        kinds[k] = kinds.get(k, 0) + 1
    www_ok = sum(1 for p in ps if p == 200)
    verdict("P0-3 pool: www answers while runs take their memory", www_ok == len(ps), "www %d/%d 200 (%s); runs %s" % (www_ok, len(ps), sorted(set(ps)), kinds))
    wait_minute()
    st, v = run("js", "const a = new Uint8Array(100 << 20); a.fill(1); a.length")
    # stopped by the cell's 64 MiB: killed (memory_limit) or the engine's allocation refused inside (out of memory)
    oom = "out of memory" in str(((v.get("output") or {}).get("error") or {}).get("message", "")).lower()
    verdict("P0-3 a run over its memory stops", st == 200 and (v.get("error") == "memory_limit" or oom), "%s %s" % (st, str(v)[:200]))


def c_origin():
    """Another site's page may not run code here; a form neither."""
    wait_minute()
    a = run("js", "1", {"Origin": "https://evil.example"})[0]
    b = run("js", "1", {"Sec-Fetch-Site": "cross-site"})[0]
    c = req("POST", "/run", json.dumps({"lang": "js", "code": "1"}).encode(), {"Content-Type": "text/plain"})[0]
    d = run("js", "1", {"Origin": "https://" + A.domain + ":%d" % A.port, "Sec-Fetch-Site": "same-origin"})[0]
    verdict("origin: cross-site 403, form 415, own page 200", (a, b, c, d) == (403, 403, 415, 200), "%s" % ((a, b, c, d),))


def c_pages():
    """P1-5: pages a minute from one address."""
    with cf.ThreadPoolExecutor(16) as ex:
        sts = list(ex.map(lambda i: req("GET", "/" if i % 2 else "/wall/api/state", b"", None, A.domain if i % 2 == 0 else "www." + A.domain)[0], range(300)))
    n = {s: sts.count(s) for s in set(sts)}
    verdict("P1-5 pages: 300 at once from one address, the rest 429", n.get(429, 0) > 0 and n.get(200, 0) >= 200, "%s" % n)


def c_wall():
    """P1-5: the admin freezes and unfreezes the wall."""
    time.sleep(A.pause)  # the pages' minute
    put = lambda c: req("POST", "/wall/api/px", json.dumps({"x": 1, "y": 1, "c": c}).encode(), {"Content-Type": "application/json", "Origin": "https://" + A.domain})
    w0 = put(4)  # the wall keeps its KV (__UNO_NODE=kv): a pixel is placed
    st, v = admin("POST", "/admin/wall/freeze")
    px = put(5)
    st2, v2 = admin("POST", "/admin/wall/unfreeze")
    w1 = put(6)
    verdict("P1-5 wall: writes (KV), freeze refuses them, unfreeze", w0[0] == 200 and b"seq" in w0[2] and st == 200 and v.get("wall_frozen") is True and px[0] == 403 and b"wall_frozen" in px[2] and st2 == 200 and w1[0] == 200,
            "write %s %s, freeze %s %s, write %s %s, unfreeze %s, write %s" % (w0[0], w0[2][:60], st, v.get("wall_frozen"), px[0], px[2][:60], st2, w1[0]))
    cl = admin("POST", "/admin/wall/clear")
    print("  info: /admin/wall/clear -> %s %s (the wall's /wall/api/admin/clear is the wall app's)" % cl, flush=True)


def c_draw():
    """/draw/ (4.12): a board is made, takes strokes (its own KV); the admin's freeze refuses them, unfreeze."""
    time.sleep(A.pause)  # the pages' minute
    page = {"Content-Type": "application/json", "Origin": "https://" + A.domain, "Sec-Fetch-Site": "same-origin"}
    g = req("GET", "/draw/")
    r = req("POST", "/draw/api/room", b"{}", page)
    try:
        room = json.loads(r[2]).get("room", "")
    except ValueError:
        room = ""
    s = json.dumps({"s": [{"c": 3, "w": 4, "p": [100, 100, 120, 110, 140, 120]}]}).encode()
    put = lambda: req("POST", "/draw/api/strokes?room=" + room, s, page)
    w0 = put()
    st, v = admin("POST", "/admin/draw/freeze")
    px = put()
    st2, v2 = admin("POST", "/admin/draw/unfreeze")
    w1 = put()
    verdict("draw: page, board, strokes (KV), freeze refuses them, unfreeze", g[0] == 200 and r[0] == 201 and len(room) == 16 and w0[0] == 200 and st == 200 and v.get("draw_frozen") is True and px[0] == 403 and b"draw_frozen" in px[2] and st2 == 200 and v2.get("draw_frozen") is False and w1[0] == 200,
            "page %s, room %s %s, write %s %s, freeze %s %s, write %s %s, unfreeze %s, write %s" % (g[0], r[0], room, w0[0], w0[2][:60], st, v.get("draw_frozen"), px[0], px[2][:60], st2, w1[0]))


def c_langs():
    """The languages still run with the runners' 64 MiB (Lean, Verus examples too)."""
    wait_minute()
    got = []
    for l, c in (("js", "6 * 7"), ("python", "print(6 * 7)")):
        st, v = run(l, c)
        got.append(("%s %s" % (l, v.get("status")), st == 200 and v.get("status") == "ok"))
    _, s = admin("GET", "/admin/stats")
    for l in s.get("langs", []):
        if l in ("lean", "verus"):
            for ex in {"lean": ("sort", "fastfib", "primes"), "verus": ("search",)}[l]:
                time.sleep(A.pause)  # 3 runs an example: the address's 10 a minute
                tries = []
                for _ in range(3):  # cold, then warm
                    st, v = example(l, ex, "30")
                    tries.append("%s%s" % (v.get("status"), "/" + v["error"] if v.get("error") else ""))
                got.append(("%s/%s %s" % (l, ex, " ".join(tries)), st == 200 and v.get("status") == "ok"))
    verdict("languages run with 64 MiB", all(ok for _, ok in got), "; ".join(g for g, _ in got))


CHECKS = {"probe": c_probe, "day": c_day, "bodies": c_bodies, "origin": c_origin, "pool": c_pool, "langs": c_langs, "pages": c_pages, "wall": c_wall, "draw": c_draw}


def main():
    global A
    ap = argparse.ArgumentParser()
    ap.add_argument("--addr", default="127.0.0.1")
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--domain", default="spark.test")
    ap.add_argument("--admin", default="demo-admin")
    ap.add_argument("--pause", type=float, default=61, help="seconds to wait for an address's fresh minute")
    ap.add_argument("--hold-ms", type=int, default=3000, help="how long a pool run holds its memory")
    ap.add_argument("--only", default=",".join(CHECKS))
    A = ap.parse_args()
    for n in A.only.split(","):
        try:
            CHECKS[n]()
        except Exception as e:  # a check that broke is a FAIL, the others still run
            verdict(n, False, "check broke: %r" % e)
    print("FAILS: %d %s" % (len(FAILS), FAILS))
    sys.exit(len(FAILS))


if __name__ == "__main__":
    main()
