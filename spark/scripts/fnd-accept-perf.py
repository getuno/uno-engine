#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""The §18 numbers on host N (M1_SPEC §18 "Measurements"): op latency with FLUSH, ops/s, recovery of a
1 GB tail. Host N with FND_STORE=log: on the machine's disk (pwrite + fdatasync per group commit).

    scripts/fnd-accept-perf.py --bin $CARGO_TARGET_DIR/release --work ~/.cache/…/perf [--tail-gib 1]

Latency/throughput: crates/uno-foundation-serve/examples/accept_load (one JSON line per config).
Recovery: a node with checkpoints pushed out of the way (FND_CHECKPOINT_MIB / _BATCHES huge) takes
updates in --fill-step slices, killed (SIGKILL) and started again after each, until the journal it
walks at the start ("… walked" line of the node) holds --tail-gib GiB: the time to the first answer of
that last start is the number.
"""
import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
DEMO = os.path.join(HERE, "..", "foundation", "demo")


def free_port():
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def http(method, url, ticket=None, body=None):
    h = {"content-type": "application/json"}
    if ticket:
        h["authorization"] = "Bearer " + ticket
    r = urllib.request.Request(url, method=method, headers=h, data=None if body is None else json.dumps(body).encode())
    try:
        with urllib.request.urlopen(r, timeout=60) as resp:
            return resp.status, json.loads(resp.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


class Node:
    def __init__(self, a, name, env_extra):
        self.dir = os.path.join(a.work, name)
        shutil.rmtree(self.dir, ignore_errors=True)
        os.makedirs(os.path.join(self.dir, "state"))
        self.port = free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        self.env = dict(os.environ, FND_ROOT_PUBKEY=a.pubkey, FND_STATE=os.path.join(self.dir, "state"),
                        FND_STORE="log:" + os.path.join(self.dir, "journal.img"), FND_ADDR=f"127.0.0.1:{self.port}", **env_extra)
        self.serve = os.path.join(a.bin, "uno-foundation-serve")
        self.log = os.path.join(self.dir, "node.log")
        self.p = None

    def start(self, wait=600):
        t0 = time.time()
        self.p = subprocess.Popen([self.serve], env=self.env, stdout=open(self.log, "ab"), stderr=subprocess.STDOUT)
        while time.time() - t0 < wait:
            try:
                urllib.request.urlopen(self.base + "/v1/whoami", timeout=2)
            except urllib.error.HTTPError:
                return time.time() - t0  # any HTTP answer: listening
            except Exception:
                time.sleep(0.02)
                continue
            return time.time() - t0
        raise SystemExit(f"node {self.dir} did not start")

    def kill(self):
        self.p.send_signal(signal.SIGKILL)
        self.p.wait()

    def stop(self):
        if self.p and self.p.poll() is None:
            self.p.terminate()
            self.p.wait(30)


def ticket(a, user, space, rights):
    args = [os.path.join(a.bin, "uno-ticket"), "issue", "--key", a.key, "--user", user, "--app", "bank", "--space", space,
            "--expires", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 86400))]
    for r in rights:
        args += ["--right", r]
    return subprocess.check_output(args, text=True).strip()


def setup_bank(a, node, space, accounts):
    admin = ticket(a, "admin", space, ["read", "op", "admin"])
    body = json.loads(subprocess.check_output([sys.executable, os.path.join(DEMO, "assemble.py"), os.path.join(DEMO, "bank")]))
    st, j = http("PUT", f"{node.base}/v1/spaces/{space}", admin, body)
    assert st == 200, (st, j)
    users = [f"u{i}" for i in range(accounts)]
    for u in users:
        st, j = http("POST", f"{node.base}/v1/spaces/{space}/op", admin,
                     {"op": "insert", "args": {"table": "accounts", "id": u, "row": {"owner": u, "balance": 10 ** 9}}, "id": f"seed-{u}"})
        assert st == 200, (st, j)
    upd = os.path.join(node.dir, f"tickets-update-{space}.tsv")
    with open(upd, "w") as f:
        for u in users:
            f.write(f"{u}\t{admin}\n")
    tr = os.path.join(node.dir, f"tickets-transfer-{space}.tsv")
    with open(tr, "w") as f:
        for u in users:
            f.write(f"{u}\t{ticket(a, u, space, ['read', 'op'])}\n")
    return upd, tr


def load(a, node, tickets, space, kind, threads, secs):
    out = subprocess.check_output([os.path.join(a.bin, "examples", "accept_load"), node.base, tickets, space, kind, str(threads), str(secs)], text=True)
    r = json.loads(out.strip().splitlines()[-1])
    print(json.dumps(r), flush=True)
    return r


def load_many(a, node, setups, kind, threads, secs):
    """One accept_load per space at once, threads split between them; the sum of ops/s and the
    worst p50/p99 of the spaces."""
    per = max(1, threads // len(setups))
    ps = [subprocess.Popen([os.path.join(a.bin, "examples", "accept_load"), node.base, tk[0] if kind == "update" else tk[1], sp, kind, str(per), str(secs)],
                           stdout=subprocess.PIPE, text=True) for sp, tk in setups]
    rs = [json.loads(p.communicate()[0].strip().splitlines()[-1]) for p in ps]
    r = {"kind": kind, "spaces": len(setups), "threads": per * len(setups), "ok": sum(x["ok"] for x in rs),
         "ops_per_s": sum(x["ops_per_s"] for x in rs), "p50_us_worst": max(x["p50_us"] for x in rs),
         "p99_us_worst": max(x["p99_us"] for x in rs), "max_us": max(x["max_us"] for x in rs),
         "other": [x["other"] for x in rs if x["other"]]}
    print(json.dumps(r), flush=True)
    return r


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--bin", required=True, help="cargo release dir (uno-foundation-serve, uno-ticket, examples/accept_load)")
    p.add_argument("--work", required=True)
    p.add_argument("--secs", type=float, default=15)
    p.add_argument("--threads", default="1,8,32,128")
    p.add_argument("--tail-gib", type=float, default=1.0)
    p.add_argument("--skip-latency", action="store_true")
    p.add_argument("--kinds", default="update,transfer")
    p.add_argument("--spaces", type=int, default=1, help="latency/throughput over this many bank spaces at once")
    p.add_argument("--skip-recovery", action="store_true")
    p.add_argument("--fill-step", type=float, default=20, help="seconds of load between the restarts of the recovery fill")
    p.add_argument("--out")
    a = p.parse_args()
    os.makedirs(a.work, exist_ok=True)
    a.key = os.path.join(a.work, "root.key")
    if not os.path.exists(a.key):
        subprocess.check_call([os.path.join(a.bin, "uno-ticket"), "keygen", a.key], stdout=subprocess.DEVNULL)
    a.pubkey = subprocess.check_output([os.path.join(a.bin, "uno-ticket"), "pubkey", "--key", a.key], text=True).strip()
    res = {"latency": [], "recovery": None}
    if not a.skip_latency:
        node = Node(a, "lat", {"FND_STORE_SIZE": "1024"})
        node.start()
        try:
            setups = [(f"bank:perf{i}", setup_bank(a, node, f"bank:perf{i}", 128)) for i in range(a.spaces)]
            for kind in a.kinds.split(","):
                for t in [int(x) for x in a.threads.split(",")]:
                    if a.spaces == 1:
                        sp, (upd, tr) = setups[0]
                        r = load(a, node, upd if kind == "update" else tr, sp, kind, t, a.secs)
                    else:
                        r = load_many(a, node, setups, kind, t, a.secs)
                    res["latency"].append(r)
        finally:
            node.stop()
            shutil.rmtree(node.dir, ignore_errors=True)
    if not a.skip_recovery:
        size_mib = int(a.tail_gib * 1024 * 3)  # ring half > the tail: no checkpoint by ring
        node = Node(a, "rec", {"FND_STORE_SIZE": str(size_mib), "FND_CHECKPOINT_MIB": "1000000", "FND_CHECKPOINT_BATCHES": "1000000000000"})
        node.start()
        try:
            upd, _ = setup_bank(a, node, "bank:rec", 128)
            target = a.tail_gib * (1 << 30)
            t0 = time.time()
            done, steps = 0, []
            # load, kill, start again and read the node's own "walked" line, until the journal it walks
            # reaches the target: the last start is the measurement (no estimate of the bytes per op)
            while True:
                r = load(a, node, upd, "bank:rec", "update", 64, a.fill_step)
                done += r["ok"]
                node.kill()
                dt = node.start(wait=1800)
                w = parse_walked(node.log)
                steps.append({"ops": done, "mib_walked": round(w[1] / 2**20, 1), "start_to_listen_s": round(dt, 2)})
                print(json.dumps(steps[-1]), flush=True)
                if w[1] >= target:
                    break
                # the node writes its own snapshot before the tail gets there (the walk stops growing):
                # stop after 20 starts without a new longest walk and report the plateau, not loop forever
                best = max(range(len(steps)), key=lambda i: steps[i]["mib_walked"])
                if len(steps) - 1 - best >= 20:
                    res["recovery_plateau"] = {"note": "the walk stopped growing: the node snapshots before the target", "best": steps[best]}
                    break
            fill_s = time.time() - t0
            res["recovery"] = {"ops": done, "fill_s": round(fill_s), "records_walked": w[0], "mib_walked": round(w[1] / 2**20, 1),
                               "start_to_listen_s": round(dt, 2), "line": w[2], "steps": steps}
            print(json.dumps(res["recovery"]), flush=True)
        finally:
            node.stop()
            shutil.rmtree(node.dir, ignore_errors=True)
    s = json.dumps(res, indent=1)
    if a.out:
        open(a.out, "w").write(s + "\n")
    print(s)


def parse_walked(path):
    import re
    last = None
    for line in open(path, errors="replace"):
        m = re.search(r"(\d+) records \((\d+) KiB\) walked", line)
        if m:
            last = (int(m.group(1)), int(m.group(2)) * 1024, line.strip())
    if not last:
        raise SystemExit("no 'walked' line in " + path)
    return last


if __name__ == "__main__":
    main()
