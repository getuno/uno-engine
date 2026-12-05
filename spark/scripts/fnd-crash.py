#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""fnd-crash: M1_SPEC §18 "Failures" — N crashes of a guardian under a load of bank transfers, a full
check after each one.

Every round: workers send `transfer` ops (each with its own retry id) to K bank spaces; at a random
moment the node is crashed (host N: SIGKILL; QEMU: the monitor's `system_reset`); the node comes
back; then, for every space:

  1. `GET verify` is ok (the journal is an unbroken hash chain);
  2. the entry at the last position checked before is still there with the same hash (nothing
     already checked was rewritten), and the new entries replayed on the model give exactly the
     rows the space answers now (a transfer is in the journal whole — both rows — or not at all);
  3. the sum of the balances has not changed;
  4. every op answered 200 is in the journal at the position it was answered with (no
     acknowledged op lost);
  5. every op "in flight" at the crash (sent, no answer) is either in the journal or not, and its
     retry with the same id answers 200 — at the same position when it was in, or commits now;
  6. a sample of older acknowledged ids, retried, answers the same position (the id table survives).

Backends:
  --backend hostn   starts uno-foundation-serve itself (FND_STORE log:/pdsim:/file), crash = SIGKILL
  --backend cmd     a node someone else runs: --base URL, --crash-cmd (e.g. a QEMU monitor
                    `system_reset`), optional --ready-timeout; the tickets are signed with --key,
                    which the node must trust.

Exit 0 = every round passed. A JSON summary goes to --out (and stdout).
"""
import argparse
import http.client
import json
import os
import random
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
DEMO = os.path.join(HERE, "..", "foundation", "demo")
START_BALANCE = 1_000_000


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


class Api:
    """A tiny JSON client; one connection per thread."""

    def __init__(self, base, host_header=None, timeout=10.0):
        u = urllib.parse.urlparse(base.rstrip("/"))
        self.scheme, self.netloc, self.prefix = u.scheme, u.netloc, u.path.rstrip("/")
        if not self.prefix.endswith("/v1"):
            self.prefix += "/v1"
        self.host_header = host_header
        self.timeout = timeout
        self.local = threading.local()

    def _conn(self):
        c = getattr(self.local, "c", None)
        if c is None:
            cls = http.client.HTTPSConnection if self.scheme == "https" else http.client.HTTPConnection
            c = cls(self.netloc, timeout=self.timeout)
            self.local.c = c
        return c

    def drop(self):
        c = getattr(self.local, "c", None)
        if c is not None:
            c.close()
        self.local.c = None

    def call(self, method, path, ticket=None, body=None):
        """(status, json body, headers). Raises OSError/HTTPException on transport failure."""
        h = {"content-type": "application/json"}
        if ticket:
            h["authorization"] = "Bearer " + ticket
        if self.host_header:
            h["host"] = self.host_header
        data = None if body is None else json.dumps(body).encode()
        c = self._conn()
        try:
            c.request(method, self.prefix + path, body=data, headers=h)
            r = c.getresponse()
            raw = r.read()
        except Exception:
            self.drop()
            raise
        try:
            j = json.loads(raw) if raw else None
        except ValueError:
            j = raw.decode("utf-8", "replace")
        return r.status, j, dict((k.lower(), v) for k, v in r.getheaders())

    def raw(self, method, path, data=None):
        """(status, raw body, headers): the bridge's /v1/kv takes and gives the value's bytes as they are."""
        h = {"content-type": "application/octet-stream"} if data is not None else {}
        if self.host_header:
            h["host"] = self.host_header
        c = self._conn()
        try:
            c.request(method, self.prefix + path, body=data, headers=h)
            r = c.getresponse()
            raw = r.read()
        except Exception:
            self.drop()
            raise
        return r.status, raw, dict((k.lower(), v) for k, v in r.getheaders())


# workload kv: value sizes (mostly small; 1 MiB = the largest value KV takes, GAPS D1b)
KV_SIZES = [100] * 4 + [64 << 10] * 3 + [512 << 10] * 2 + [1 << 20]


def kv_value(key, seq, n):
    """The value of write `seq` to `key`: a header naming it, then bytes only it has."""
    head = f"{key}|{seq}|{n}|".encode()
    return head + random.Random(f"{key}:{seq}").randbytes(n - len(head))


def kv_parse(v):
    """(key, seq, n) the value says it is, or None."""
    try:
        key, seq, n, _ = v[:96].split(b"|", 3)
        return key.decode(), int(seq), int(n)
    except ValueError:
        return None


class Tickets:
    def __init__(self, tk, key, hours=48):
        self.tk, self.key = tk, key
        self.exp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + hours * 3600))

    def issue(self, user, app, space, rights):
        args = [self.tk, "issue", "--key", self.key, "--user", user, "--app", app, "--space", space, "--expires", self.exp]
        for r in rights:
            args += ["--right", r]
        return subprocess.check_output(args, text=True).strip()


class Space:
    def __init__(self, name, accounts):
        self.name = name
        self.accounts = accounts
        self.admin = None
        self.user = {}  # account -> ticket
        self.balance = {}  # the model, from the journal
        self.checked_pos = None  # (pos, hash) of the last entry checked
        self.ids = {}  # transfer / ledger id -> pos, from the journal
        self.ledger = {}  # round -> {id: amount}, from the journal (workload insert)
        self.lock = threading.Lock()


class HostN:
    def __init__(self, a, work):
        self.a = a
        self.work = work
        self.port = a.port or free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        self.proc = None
        self.env = dict(os.environ)
        self.env.update(FND_ROOT_PUBKEY=a.pubkey, FND_STATE=os.path.join(work, "state"), FND_STORE=a.store,
                        FND_ADDR=f"127.0.0.1:{self.port}")
        if a.store_size:
            self.env["FND_STORE_SIZE"] = str(a.store_size)
        os.makedirs(self.env["FND_STATE"], exist_ok=True)
        self.out = open(os.path.join(work, "node.log"), "ab")

    def start(self):
        self.proc = subprocess.Popen([self.a.serve], env=self.env, stdout=self.out, stderr=subprocess.STDOUT)

    def crash(self):
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGKILL)
            self.proc.wait()

    def restart(self):
        self.start()

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()


class Cmd:
    def __init__(self, a):
        self.a = a
        self.base = a.base

    def start(self):
        if self.a.start_cmd:
            subprocess.check_call(self.a.start_cmd, shell=True)

    def crash(self):
        subprocess.check_call(self.a.crash_cmd, shell=True)

    def restart(self):
        if self.a.restart_cmd:
            subprocess.check_call(self.a.restart_cmd, shell=True)

    def stop(self):
        if self.a.stop_cmd:
            subprocess.call(self.a.stop_cmd, shell=True)


def free_port():
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Run:
    def __init__(self, a, node, api, tickets):
        self.a, self.node, self.api, self.tk = a, node, api, tickets
        self.rng = random.Random(a.seed)
        self.spaces = [Space(f"{a.prefix}{i}", [f"u{j}" for j in range(a.accounts)]) for i in range(a.spaces)]
        self.acked = {}  # id -> (space, pos)
        self.cur_round = 0
        self.fails = []
        self.stats = dict(rounds=0, sent=0, acked=0, refused=0, in_flight=0, in_flight_in=0, in_flight_out=0,
                          never_reached=0, retried_old=0, recover_s=[], entries=0, http_5xx=0)
        if a.workload == "kv":
            self.kv_ns = re.sub(r"[^a-z0-9_-]", "-", ("crash-" + a.prefix).lower())[:64]
            # one writer per key: key -> last acknowledged seq, seqs sent and never answered, next seq
            self.kv = {f"k{i}": dict(acked=None, flights=set(), next=0) for i in range(a.kv_keys)}
            self.stats.update(kv_bytes_acked=0, kv_values_checked=0, kv_bytes_checked=0)

    def fail(self, what):
        self.fails.append(what)
        log("FAIL", what)

    # --- setup ---------------------------------------------------------------------------------
    def wait_ready(self, timeout):
        t0 = time.time()
        if self.a.workload == "kv":  # ready = the node's KV answers through the bridge
            while time.time() - t0 < timeout:
                try:
                    st, _, _ = self.api.raw("GET", f"/kv/{self.kv_ns}/k0")
                    if st in (200, 404):
                        return time.time() - t0
                except Exception:
                    pass
                time.sleep(0.1)
            return None
        s = self.spaces[0]
        while time.time() - t0 < timeout:
            try:
                st, j, _ = self.api.call("GET", "/whoami", s.admin)
                if st == 200:
                    if s.checked_pos is None:
                        return time.time() - t0
                    st, j, _ = self.api.call("GET", f"/spaces/{s.name}/head", s.admin)
                    if st == 200:
                        return time.time() - t0
            except Exception:
                pass
            time.sleep(0.05)
        return None

    def setup_call(self, method, path, ticket, body, wait=60.0):
        """A setup call; 503 copy_unavailable is retried as the node asks (the same id is safe): right after boot a
        fresh keeper with a long stream can take more than the node's 1 s to confirm the first write (a keeper check,
        chunks 6-8 on Intel). A PUT of a space that went in meanwhile shows as its head answering 200."""
        end = time.time() + wait
        while True:
            st, j, _ = self.api.call(method, path, ticket, body)
            if not (st == 503 and isinstance(j, dict) and j.get("error") == "copy_unavailable") or time.time() > end:
                return st, j
            log(f"setup: {method} {path}: 503 copy_unavailable, retrying")
            time.sleep(1.0)
            if method == "PUT":
                hs, hj, _ = self.api.call("GET", path + "/head", ticket)
                if hs == 200:
                    return 200, hj

    def setup(self):
        if self.a.workload == "kv":  # no spaces: values under one KV namespace
            if self.wait_ready(self.a.ready_timeout) is None:
                raise SystemExit("node not ready")
            for k in self.kv:
                st, body, _ = self.kv_get(k)
                if st != 404:
                    raise SystemExit(f"kv {self.kv_ns}/{k} exists already ({st}): use another --prefix")
            log(f"setup: kv namespace {self.kv_ns}, {len(self.kv)} keys, {self.a.workers} writers")
            return
        body = json.loads(subprocess.check_output([sys.executable, os.path.join(DEMO, "assemble.py"), os.path.join(DEMO, "bank")]))
        if self.a.permit_all:  # a node behind fndbridge: one vouched function, no user tickets
            body["policy"] = "permit(principal, action, resource);"
        if self.a.workload == "insert":
            body["tables"]["ledger"] = {"invariants": ["required owner", "required amount", "required round"]}
        for s in self.spaces:
            s.admin = self.tk.issue("admin", "bank", s.name, ["read", "op", "admin"])
            for u in s.accounts:
                s.user[u] = self.tk.issue(u, "bank", s.name, ["read", "op"])
        if self.wait_ready(self.a.ready_timeout) is None:
            raise SystemExit("node not ready")
        for s in self.spaces:
            st, j, _ = self.api.call("GET", f"/spaces/{s.name}/head", s.admin)
            if st == 200:
                raise SystemExit(f"{s.name} exists already: use a fresh node or another --prefix")
            st, j = self.setup_call("PUT", f"/spaces/{s.name}", s.admin, body)
            if st != 200:
                raise SystemExit(f"PUT {s.name}: {st} {j}")
            for u in s.accounts:
                op = {"op": "insert", "args": {"table": "accounts", "id": u, "row": {"owner": u, "balance": START_BALANCE}}, "id": f"seed-{u}"}
                st, j = self.setup_call("POST", f"/spaces/{s.name}/op", s.admin, op)
                if st != 200:
                    raise SystemExit(f"seed {s.name}/{u}: {st} {j}")
            s.checked_pos = None
            if self.a.no_log:
                s.balance = {u: START_BALANCE for u in s.accounts}
            self.read_journal(s, first=True)
            self.check_rows(s)
        log(f"setup: {len(self.spaces)} spaces × {self.a.accounts} accounts, {START_BALANCE} each")

    # --- the journal and the model ------------------------------------------------------------
    def read_journal(self, s, first=False):
        """Reads from the last checked position to the head; applies new entries to the model."""
        st, h, _ = self.checked("GET", f"/spaces/{s.name}/head", s.admin)
        if st != 200:
            self.fail(f"{s.name}: head {st} {h}")
            return False
        if self.a.no_log:
            # no journal on this surface: the head must cover every acknowledged position, never go back
            top = max(s.ids.values(), default=0)
            if h["pos"] < top or (s.checked_pos is not None and h["pos"] < s.checked_pos[0]):
                self.fail(f"{s.name}: head {h['pos']} behind an acknowledged op at {top} / the last head {s.checked_pos}")
                return False
            s.checked_pos = (h["pos"], h.get("hash"))
            return True
        frm = 0 if s.checked_pos is None else s.checked_pos[0]
        new = []
        while True:
            st, j, _ = self.api.call("GET", f"/spaces/{s.name}/log?from={frm}&limit=1000", s.admin)
            if st != 200:
                self.fail(f"{s.name}: log from {frm}: {st} {j}")
                return False
            es = j["entries"]
            new += es
            if not es or es[-1]["pos"] >= h["pos"]:
                break
            frm = es[-1]["pos"] + 1
        if s.checked_pos is not None:
            if not new or new[0]["pos"] != s.checked_pos[0] or new[0]["hash"] != s.checked_pos[1]:
                got = (new[0]["pos"], new[0]["hash"]) if new else None
                self.fail(f"{s.name}: the entry checked before {s.checked_pos} is now {got}")
                return False
            new = new[1:]
        prev = s.checked_pos[1] if s.checked_pos else None
        for e in new:
            if prev is not None and e.get("prev") != prev:
                self.fail(f"{s.name}: entry {e['pos']} prev {e.get('prev')} != {prev}")
                return False
            prev = e["hash"]
            self.apply(s, e)
        if new:
            s.checked_pos = (new[-1]["pos"], new[-1]["hash"])
        elif s.checked_pos is None:
            self.fail(f"{s.name}: empty journal")
            return False
        if s.checked_pos[0] != h["pos"] or s.checked_pos[1] != h["hash"]:
            self.fail(f"{s.name}: head {h} but the journal ends at {s.checked_pos}")
            return False
        self.stats["entries"] += len(new)
        return True

    def apply(self, s, e):
        op, a = e.get("op"), e.get("args") or {}
        if op == "insert" and a.get("table") == "accounts":
            s.balance[a["id"]] = a["row"]["balance"]
        elif op == "insert" and a.get("table") == "ledger":
            if e.get("id") in s.ids:
                self.fail(f"{s.name}: id {e.get('id')} twice in the journal ({s.ids[e['id']]} and {e['pos']})")
            s.ids[e.get("id")] = e["pos"]
            s.ledger.setdefault(a["row"]["round"], {})[a["id"]] = a["row"]["amount"]
        elif op == "transfer":
            if e.get("id") in s.ids:
                self.fail(f"{s.name}: id {e.get('id')} twice in the journal ({s.ids[e['id']]} and {e['pos']})")
            s.ids[e.get("id")] = e["pos"]
            s.balance[a["from"]] -= a["amount"]
            s.balance[a["to"]] += a["amount"]
            # the diff carries both rows (atomic entry)
            touched = {c.get("id") for c in e.get("diff", [])}
            if touched != {a["from"], a["to"]}:
                self.fail(f"{s.name}: transfer {e.get('id')} at {e['pos']} touched {touched}")
        elif op in ("genesis", "schema"):
            pass
        else:
            self.fail(f"{s.name}: unexpected entry {op} at {e['pos']}")

    def model_ack(self, s, op, pos):
        """--no-log: the model is what the client was told (acknowledged ops), not the journal."""
        if not self.a.no_log:
            return
        a = op["args"]
        if op["op"] == "insert" and a.get("table") == "ledger":
            s.ids[op["id"]] = pos
            s.ledger.setdefault(a["row"]["round"], {})[a["id"]] = a["row"]["amount"]
        elif op["op"] == "transfer":
            s.ids[op["id"]] = pos
            s.balance[a["from"]] -= a["amount"]
            s.balance[a["to"]] += a["amount"]

    def ledger_rows(self, s, r):
        """All rows of round r, a page of 1000 (the query's limit) at a time."""
        out, last = {}, None
        while True:
            where = {"round": r} if last is None else {"round": r, "id": {"gt": last}}
            st, j, _ = self.checked("POST", f"/spaces/{s.name}/query", s.admin, {"table": "ledger", "where": where, "order": ["id"], "limit": 1000})
            if st != 200:
                self.fail(f"{s.name}: query ledger round {r}: {st} {j}")
                return None
            for x in j["rows"]:
                out[x["id"]] = x["amount"]
            if len(j["rows"]) < 1000:
                return out
            last = j["rows"][-1]["id"]

    def check_rows(self, s):
        st, j, _ = self.checked("POST", f"/spaces/{s.name}/query", s.admin, {"table": "accounts", "limit": 1000})
        if st != 200:
            self.fail(f"{s.name}: query {st} {j}")
            return
        rows = {r["id"]: r["balance"] for r in j["rows"]}
        if rows != s.balance:
            diff = {k: (rows.get(k), s.balance.get(k)) for k in set(rows) | set(s.balance) if rows.get(k) != s.balance.get(k)}
            self.fail(f"{s.name}: rows differ from the journal replayed (row, model): {diff}")
        if self.a.workload == "insert":
            rounds = {self.cur_round}
            if s.ledger:
                rounds.add(self.rng.choice(sorted(s.ledger)))
            for r in rounds:
                got = self.ledger_rows(s, r)
                if got is None:
                    continue
                if got != s.ledger.get(r, {}):
                    self.fail(f"{s.name}: ledger rows of round {r} differ from the journal: rows {len(got)}, journal {len(s.ledger.get(r, {}))}")
        total = sum(rows.values())
        if total != START_BALANCE * len(s.accounts):
            self.fail(f"{s.name}: sum of balances {total} != {START_BALANCE * len(s.accounts)}")

    # --- load ----------------------------------------------------------------------------------
    def worker(self, w, rnd, stop, flight, lock):
        rng = random.Random(self.a.seed * 7919 + rnd * 131 + w)
        seq = 0
        while not stop.is_set():
            s = self.spaces[rng.randrange(len(self.spaces))]
            fr, to = rng.sample(s.accounts, 2)
            i = f"r{rnd}-w{w}-{seq}"
            if self.a.workload == "insert":
                op = {"op": "insert", "args": {"table": "ledger", "id": i, "row": {"owner": fr, "amount": rng.randint(1, 9), "round": rnd}}, "id": i}
            else:
                op = {"op": "transfer", "args": {"from": fr, "to": to, "amount": rng.randint(1, 9)}, "id": i}
            seq += 1
            with lock:
                flight[op["id"]] = (s, op)
                self.stats["sent"] += 1
            try:
                st, j, _ = self.api.call("POST", f"/spaces/{s.name}/op", s.user[fr], op)
            except ConnectionRefusedError:
                with lock:
                    del flight[op["id"]]
                    self.stats["never_reached"] += 1
                time.sleep(0.05)
                continue
            except Exception:
                time.sleep(0.05)  # stays in flight
                continue
            with lock:
                if st == 200:
                    del flight[op["id"]]
                    self.acked[op["id"]] = (s, j["pos"], op)
                    self.model_ack(s, op, j["pos"])
                    self.stats["acked"] += 1
                elif st == 422:
                    del flight[op["id"]]
                    self.stats["refused"] += 1
                elif st >= 500:
                    self.stats["http_5xx"] += 1  # the node may or may not have it: in flight
                else:
                    del flight[op["id"]]
                    self.fail(f"{s.name}: op {op['id']}: {st} {j}")
            if self.a.pause:
                time.sleep(self.a.pause)

    # --- workload kv: large values across resets -----------------------------------------------
    def kv_worker(self, w, rnd, stop, lock):
        rng = random.Random(self.a.seed * 7919 + rnd * 131 + w)
        mine = [k for i, k in enumerate(self.kv) if i % self.a.workers == w]
        j = 0
        while mine and not stop.is_set():
            k = mine[j % len(mine)]
            j += 1
            st_k = self.kv[k]
            seq = st_k["next"]
            st_k["next"] += 1
            n = rng.choice(KV_SIZES)
            with lock:
                st_k["flights"].add(seq)
                self.stats["sent"] += 1
            try:
                st, body, _ = self.api.raw("PUT", f"/kv/{self.kv_ns}/{k}", kv_value(k, seq, n))
            except ConnectionRefusedError:
                with lock:
                    st_k["flights"].discard(seq)
                    self.stats["never_reached"] += 1
                time.sleep(0.05)
                continue
            except Exception:
                time.sleep(0.05)  # stays in flight
                continue
            with lock:
                if st == 200:
                    st_k["flights"].discard(seq)
                    st_k["acked"] = seq
                    self.stats["acked"] += 1
                    self.stats["kv_bytes_acked"] += n
                elif st >= 500:
                    self.stats["http_5xx"] += 1  # the node may or may not have it: in flight
                else:
                    st_k["flights"].discard(seq)
                    self.fail(f"kv {k} seq {seq} ({n} B): {st} {body[:200]!r}")
            if self.a.pause:
                time.sleep(self.a.pause)

    def kv_get(self, k):
        for _ in range(5):
            try:
                st, body, hs = self.api.raw("GET", f"/kv/{self.kv_ns}/{k}")
            except Exception:
                st, body, hs = 0, b"", {}
            if not (st == 0 or (st == 503 and body.startswith(b'{"error":"link_'))):
                return st, body, hs
            self.stats["check_unavailable"] = self.stats.get("check_unavailable", 0) + 1
            log("node unavailable during the checks: waiting for it again")
            self.wait_ready(self.a.ready_timeout)
        return st, body, hs

    def kv_check(self, rnd):
        """Every key holds its last acknowledged value or one sent and never answered — whole; a key
        never acknowledged may be absent. What it holds becomes the key's acknowledged state."""
        for k, st_k in self.kv.items():
            fl = st_k["flights"]
            self.stats["in_flight"] += len(fl)
            st, body, _ = self.kv_get(k)
            seen = None
            if st == 404:
                if st_k["acked"] is not None:
                    self.fail(f"round {rnd}: kv {k}: acknowledged seq {st_k['acked']} lost (404)")
            elif st == 200:
                who = kv_parse(body)
                if who is None or who[0] != k or kv_value(k, who[1], who[2]) != body:
                    self.fail(f"round {rnd}: kv {k}: {len(body)} B that no write sent whole (head {body[:48]!r})")
                    seen = st_k["acked"]
                else:
                    seen = who[1]
                    self.stats["kv_values_checked"] += 1
                    self.stats["kv_bytes_checked"] += len(body)
                    if seen != st_k["acked"] and seen not in fl:
                        self.fail(f"round {rnd}: kv {k}: holds seq {seen}, acknowledged {st_k['acked']}, in flight {sorted(fl)}")
            else:
                self.fail(f"round {rnd}: kv {k}: GET {st} {body[:200]!r}")
                seen = st_k["acked"]
            for q in fl:
                self.stats["in_flight_in" if q == seen else "in_flight_out"] += 1
            st_k["acked"], st_k["flights"] = seen, set()

    def round_kv(self, rnd):
        self.cur_round = rnd
        stop, lock = threading.Event(), threading.Lock()
        ts = [threading.Thread(target=self.kv_worker, args=(w, rnd, stop, lock), daemon=True) for w in range(self.a.workers)]
        for t in ts:
            t.start()
        time.sleep(self.rng.uniform(self.a.min_load, self.a.max_load))
        t_crash = time.time()
        self.node.crash()
        stop.set()
        for t in ts:
            t.join(self.api.timeout + 5)
        if self.a.between_cmd:
            subprocess.call(self.a.between_cmd, shell=True)
        self.node.restart()
        if self.wait_ready(self.a.ready_timeout) is None:
            self.fail(f"round {rnd}: node not ready after {self.a.ready_timeout} s")
            return False
        self.stats["recover_s"].append(round(time.time() - t_crash, 3))
        self.kv_check(rnd)
        self.stats["rounds"] += 1
        return True

    def round(self, rnd):
        if self.a.workload == "kv":
            return self.round_kv(rnd)
        self.cur_round = rnd
        stop, lock, flight = threading.Event(), threading.Lock(), {}
        acked_before = set(self.acked)
        ts = [threading.Thread(target=self.worker, args=(w, rnd, stop, flight, lock), daemon=True) for w in range(self.a.workers)]
        for t in ts:
            t.start()
        time.sleep(self.rng.uniform(self.a.min_load, self.a.max_load))
        t_crash = time.time()
        self.node.crash()
        stop.set()
        for t in ts:
            t.join(self.api.timeout + 5)
        if self.a.between_cmd:  # e.g. damage the disk on purpose, to see the check catch it
            subprocess.call(self.a.between_cmd, shell=True)
        self.node.restart()
        dt = self.wait_ready(self.a.ready_timeout)
        if dt is None:
            self.fail(f"round {rnd}: node not ready after {self.a.ready_timeout} s")
            return False
        self.stats["recover_s"].append(round(time.time() - t_crash, 3))  # from the crash: the workers' join may overlap a reboot
        new_acked = {i: v for i, v in self.acked.items() if i not in acked_before}
        present = {}  # --no-log: the in-flight ids found as rows before their retry
        for s in self.spaces:
            if not self.a.no_log:
                st, j, _ = self.api.call("GET", f"/spaces/{s.name}/verify", s.admin)
                if st != 200 or not (isinstance(j, dict) and j.get("ok") is True):
                    self.fail(f"round {rnd}: {s.name} verify {st} {j}")
            if not self.read_journal(s):
                return False
            if not self.a.no_log:
                self.check_rows(s)
                continue
            # acknowledged rows of this round all there, the only others are in flight, whole
            got = self.ledger_rows(s, rnd)
            if got is None:
                return False
            want = s.ledger.get(rnd, {})
            lost = [i for i in want if got.get(i) != want[i]]
            if lost:
                self.fail(f"round {rnd}: {s.name}: {len(lost)} acknowledged rows lost or changed, e.g. {lost[:3]} {[(got.get(i), want[i]) for i in lost[:3]]}")
            fl = {i: op for i, (sp, op) in flight.items() if sp is s}
            for i, amount in got.items():
                if i in want:
                    continue
                if i not in fl or fl[i]["args"]["row"]["amount"] != amount:
                    self.fail(f"round {rnd}: {s.name}: row {i}={amount} was never sent or acknowledged as such")
                else:
                    present[i] = True
        # 4. acknowledged ops are where they were acknowledged
        for i, (s, pos, _) in new_acked.items():
            if s.ids.get(i) != pos:
                self.fail(f"round {rnd}: acknowledged {i} at {pos} in {s.name}: journal has {s.ids.get(i)}")
        # 5. in flight: whole or absent; the retry answers 200 at the same position or commits now
        self.stats["in_flight"] += len(flight)
        for i, (s, op) in flight.items():
            was = s.ids.get(i) if not self.a.no_log else (True if i in present else None)
            self.stats["in_flight_in" if was is not None else "in_flight_out"] += 1
            head_before = s.checked_pos[0]
            st, j, hs = self.retry(s, op)
            if st != 200:
                if st == 422 and was is None:
                    self.stats["refused"] += 1
                    continue
                self.fail(f"round {rnd}: retry of in-flight {i}: {st} {j}")
                continue
            if self.a.no_log:
                replay = hs.get("x-uno-replay") == "1"
                if was and not (replay and j["pos"] <= head_before):
                    self.fail(f"round {rnd}: in-flight {i} was in the rows, its retry is not a replay of it: pos {j['pos']} (head {head_before}), replay {replay}")
                if not was and (replay or j["pos"] <= head_before):
                    self.fail(f"round {rnd}: in-flight {i} was not in the rows, its retry answers an old commit: pos {j['pos']} (head {head_before}), replay {replay}")
                self.model_ack(s, op, j["pos"])
            elif was is not None and j["pos"] != was:
                self.fail(f"round {rnd}: retry of in-flight {i} answered pos {j['pos']}, journal has it at {was}")
            self.acked[i] = (s, j["pos"], op)
        # 6. older acknowledged ids still answer the same position — those the node still holds:
        #    a retry id is recognised for the last --history entries of its space (docs/M6_LITE.md)
        def held(i):
            s, pos, _ = self.acked[i]
            return self.a.history == 0 or s.checked_pos is None or pos + self.a.history - 64 > s.checked_pos[0]
        old = [i for i in acked_before if held(i)]
        for i in self.rng.sample(old, min(len(old), self.a.retry_old)):
            s, pos, op = self.acked[i]
            st, j, hs = self.retry(s, op)
            self.stats["retried_old"] += 1
            if st != 200 or j.get("pos") != pos:
                self.fail(f"round {rnd}: old {i} at {pos} retried: {st} {j}")
            elif self.a.no_log and hs.get("x-uno-replay") != "1":
                self.fail(f"round {rnd}: old {i} at {pos} retried: not a replay")
        # the retries above are in the journal now: read them, check the rows again
        for s in self.spaces:
            if not self.read_journal(s):
                return False
            self.check_rows(s)
        for i, (s, op) in flight.items():
            if not self.a.no_log and i in self.acked and s.ids.get(i) != self.acked[i][1]:
                self.fail(f"round {rnd}: retried {i} answered {self.acked[i][1]}, journal has {s.ids.get(i)}")
        self.stats["rounds"] += 1
        return True

    def checked(self, method, path, ticket, body=None):
        """A check's call after the crash: a node that is gone again (503 link_*, e.g. the machine reset by
        itself) is waited for and asked again — counted, never taken as an answer."""
        for _ in range(5):
            try:
                st, j, hs = self.api.call(method, path, ticket, body)
            except Exception:
                st, j, hs = 0, None, {}
            if not (st == 0 or (st == 503 and isinstance(j, dict) and str(j.get("error", "")).startswith("link_"))):
                return st, j, hs
            self.stats["check_unavailable"] = self.stats.get("check_unavailable", 0) + 1
            log("node unavailable during the checks: waiting for it again")
            self.wait_ready(self.a.ready_timeout)
        return st, j, hs

    def retry(self, s, op):
        for _ in range(3):
            try:
                return self.checked("POST", f"/spaces/{s.name}/op", s.user[op["args"].get("from") or op["args"]["row"]["owner"]], op)
            except Exception as e:
                last = e
                time.sleep(0.5)
        return 0, repr(last), {}


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--backend", choices=["hostn", "cmd"], default="hostn")
    p.add_argument("--crashes", type=int, default=1000)
    p.add_argument("--spaces", type=int, default=3)
    p.add_argument("--accounts", type=int, default=6)
    p.add_argument("--workers", type=int, default=4)
    p.add_argument("--min-load", type=float, default=0.05, help="seconds of load before the crash, at least")
    p.add_argument("--max-load", type=float, default=1.5)
    p.add_argument("--pause", type=float, default=0.0, help="seconds between a worker's ops")
    p.add_argument("--retry-old", type=int, default=20, help="older acknowledged ids retried per round")
    p.add_argument("--history", type=int, default=256, help="entries (and retry ids) the node keeps per space at least "
                   "(its window shrinks with the number of spaces down to history_min = 256); 0: all")
    p.add_argument("--seed", type=int, default=1030)
    p.add_argument("--prefix", default="bank:crash")
    p.add_argument("--kv-keys", type=int, default=16, help="workload kv: keys, one writer each")
    p.add_argument("--workload", choices=["transfer", "insert", "kv"], default="transfer",
                   help="transfer: the bank op (needs ops: host N, or a node with ops in cells); insert: builtin inserts into a ledger table")
    p.add_argument("--no-log", action="store_true",
                   help="the node has no log/verify routes (the guardian PD's space calls: head, query, op): the model is the "
                        "acknowledged ops, rows via query, head never behind an acknowledged position, retries checked by x-uno-replay")
    p.add_argument("--permit-all", action="store_true",
                   help="Cedar `permit(principal, action, resource);` instead of the bank policy (a node behind fndbridge, image with SPARK_POLICY=1)")
    p.add_argument("--timeout", type=float, default=10.0, help="per request")
    p.add_argument("--ready-timeout", type=float, default=60.0)
    p.add_argument("--key", help="root private key (uno-ticket); hostn makes one when not given")
    p.add_argument("--ticket", default="uno-ticket", help="uno-ticket binary")
    p.add_argument("--work", help="work directory (hostn: state, journal, log)")
    p.add_argument("--out", help="JSON summary file")
    p.add_argument("--between-cmd", help="shell command run between the crash and the restart (sabotage checks)")
    # hostn
    p.add_argument("--serve", default="uno-foundation-serve")
    p.add_argument("--store", default="log:", help="FND_STORE; log:/pdsim: without a path = <work>/journal.img")
    p.add_argument("--store-size", type=int, default=64, help="FND_STORE_SIZE MiB")
    p.add_argument("--port", type=int, default=0)
    # cmd
    p.add_argument("--base", help="the node's base URL (…/v1)")
    p.add_argument("--host-header")
    p.add_argument("--start-cmd")
    p.add_argument("--crash-cmd")
    p.add_argument("--restart-cmd")
    p.add_argument("--stop-cmd")
    a = p.parse_args()
    if a.no_log and a.workload == "transfer":
        p.error("--no-log checks rows of the ledger: use it with --workload insert")

    work = a.work or tempfile.mkdtemp(prefix="fnd-crash-")
    os.makedirs(work, exist_ok=True)
    if a.workload == "kv":  # the bridge's /v1/kv: no tickets
        a.pubkey = None
    else:
        if not a.key:
            a.key = os.path.join(work, "root.key")
            if not os.path.exists(a.key):
                subprocess.check_call([a.ticket, "keygen", a.key], stdout=subprocess.DEVNULL)
        a.pubkey = subprocess.check_output([a.ticket, "pubkey", "--key", a.key], text=True).strip()
    if a.backend == "hostn":
        if a.store in ("log:", "pdsim:"):
            a.store += os.path.join(work, "journal.img")
        node = HostN(a, work)
    else:
        if not (a.base and a.crash_cmd):
            p.error("--backend cmd needs --base and --crash-cmd")
        node = Cmd(a)
    api = Api(node.base, a.host_header, a.timeout)
    run = Run(a, node, api, Tickets(a.ticket, a.key))
    t0 = time.time()
    node.start()
    ok = True
    try:
        run.setup()
        for r in range(a.crashes):
            if not run.round(r):
                ok = False
                break
            if (r + 1) % max(1, a.crashes // 20) == 0 or r + 1 == a.crashes:
                rs = run.stats["recover_s"]
                log(f"round {r + 1}/{a.crashes}: acked {run.stats['acked']}, in flight {run.stats['in_flight']} "
                    f"({run.stats['in_flight_in']} in / {run.stats['in_flight_out']} out), fails {len(run.fails)}, "
                    f"recover p50 {sorted(rs)[len(rs) // 2]:.2f} s")
            if len(run.fails) >= 20:
                break
    finally:
        node.stop()
    rs = sorted(run.stats.pop("recover_s"))
    q = lambda f: rs[min(len(rs) - 1, int(f * len(rs)))] if rs else None
    summary = dict(backend=a.backend, store=a.store if a.backend == "hostn" else a.base, crashes_asked=a.crashes,
                   spaces=a.spaces, accounts=a.accounts, workers=a.workers, seed=a.seed, elapsed_s=round(time.time() - t0, 1),
                   recover_s=dict(p50=q(0.5), p99=q(0.99), max=rs[-1] if rs else None), **run.stats,
                   fails=len(run.fails), first_fails=run.fails[:20], work=work)
    s = json.dumps(summary, indent=1, ensure_ascii=False)
    print(s)
    if a.out:
        with open(a.out, "w") as f:
            f.write(s + "\n")
    ok = ok and not run.fails and run.stats["rounds"] == a.crashes
    print("FND-CRASH", "PASS" if ok else "FAIL")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
