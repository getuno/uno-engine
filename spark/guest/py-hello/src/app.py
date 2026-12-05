# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: MIT
"""Selftest guest for `spark-gw components` (same scenarios as guest/js-hello)."""

import hashlib
import json
import math
import os
import sys
import time
from urllib.parse import parse_qs, urlsplit

import spark
from spark import Response, SparkError

# Imported at build time and snapshotted: this module-level work costs nothing per request.
GREETING_TABLE = {i: f"row {i}" for i in range(1000)}


def work(text):
    """Same as `work` in guest/js-hello: parse an update batch, aggregate, answer JSON."""
    updates = json.loads(text)
    by_user = {}
    words = 0
    for u in updates:
        m = u["message"]
        key = m["from"]["username"].lower()
        by_user[key] = by_user.get(key, 0) + 1
        words += len(m["text"].split())
    top = sorted(by_user.items(), key=lambda kv: (-kv[1], kv[0]))[:3]
    return Response.json({"updates": len(updates), "words": words, "top": [list(t) for t in top]})


def report(request, env, url):
    mock = request.headers.get("x-mock")
    q = parse_qs(url.query)
    out = {"lang": "python", "method": request.method, "path": url.path, "q": q.get("q", [None])[0], "header": request.headers.get("x-test")}
    out["body"] = request.text()
    out["greeting"] = env.GREETING
    out["missing"] = env.get("NOPE") is None
    out["hits"] = env.KV.incr("hits")
    env.KV.put("greeting", "héllo")
    out["kv_text"] = env.KV.get("greeting")
    out["kv_none"] = env.KV.get("nope", type="json")
    env.KV.put("bin", b"\x01\x02\xff")
    out["kv_bin"] = ",".join(str(b) for b in env.KV.get("bin", type="bytes"))
    out["kv_list"] = ",".join(k["key"] for k in env.KV.list(prefix="gr")["keys"])
    env.STORAGE.put("x/y.txt", "hello storage", "text/plain")
    out["storage"] = env.STORAGE.get("x/y.txt").decode()
    out["ai"] = env.AI.chat([{"role": "user", "content": "héllo"}])["choices"][0]["message"]["content"]
    try:
        env.db("shop").query("select 1")
        out["db"] = "allowed"
    except SparkError as e:
        out["db"] = e.code
    try:
        env.kv("other").get("x")
        out["kv_other"] = "allowed"
    except SparkError as e:
        out["kv_other"] = e.code
    out["utf8_len"] = len("é€".encode())
    out["sha256"] = hashlib.sha256(b"abc").hexdigest()
    out["random"] = os.urandom(16).hex()
    out["now_ms"] = int(time.time() * 1000)
    r = spark.fetch(f"{mock}/echo", method="POST", body="ping", headers={"x-a": "b"})
    out["fetch_status"] = r.status
    out["fetch_body"] = r.text()
    out["fetch_encoded"] = spark.fetch(f"{mock}/echo path?q=a b").text()
    try:
        spark.fetch(f"{mock}/echo", headers={"Host": "evil.example"})
        out["fetch_bad_header"] = "sent"
    except SparkError as e:
        out["fetch_bad_header"] = e.code
    tok = env.TG_TOKEN
    out["secret_placeholder"] = tok.startswith("__UNO_SECRET_TG_TOKEN_") and "123:ABC" not in tok
    out["secret_fetch"] = spark.fetch(f"{mock}/bot{tok}/sendMessage").text()
    try:
        spark.fetch(f"http://example.com/bot{tok}/x")
        out["secret_other_host"] = "sent"
    except SparkError:
        out["secret_other_host"] = "refused"
    try:
        spark.fetch("http://169.254.169.254/latest/meta-data/")
        out["metadata"] = "reached"
    except SparkError:
        out["metadata"] = "refused"
    out["secret_equals"] = env.HOOK_SECRET.equals("s3cr3t")
    out["secret_equals_wrong"] = env.HOOK_SECRET.equals("guess")
    out["secret_hmac"] = env.HOOK_SECRET.hmac("sha256", "body")
    out["env_keys"] = sorted(os.environ)
    with open("data/hello.txt") as f:
        out["file"] = f.read()
    out["dir"] = sorted(os.listdir("data"))
    try:
        open("data/new.txt", "w")
        out["write_error"] = None
    except OSError as e:
        out["write_error"] = e.strerror
    try:
        open("/../etc/passwd")
        out["escape_error"] = None
    except OSError as e:
        out["escape_error"] = e.strerror
    import fractions  # first imported here, not at build time

    out["late_import"] = str(fractions.Fraction(3, 6))
    return Response.json(out, headers={"x-spark": "python"})


def fetch(request, env):
    url = urlsplit(request.url)
    op = parse_qs(url.query).get("op", [None])[0]
    if op == "ping":
        return Response("pong")
    if op == "burn":
        x = 0
        for i in range(10**10):
            x = (x * 31 + i) & 0xFFFFFFFF
        return Response(str(x))
    if op == "alloc":
        keep = [bytearray(1 << 20) for _ in range(int(parse_qs(url.query)["mb"][0]))]
        return Response(str(len(keep)))
    if op == "sleep":
        t0 = time.monotonic()
        time.sleep(int(parse_qs(url.query)["ms"][0]) / 1000)
        return Response.json({"slept_ms": int((time.monotonic() - t0) * 1000)})
    if op == "slow_fetch":
        return Response(spark.fetch(request.headers.get("x-mock") + "/slow").text())
    if op == "log":
        print("hello from python")
        print("stderr line from python", file=sys.stderr)
        spark.log("warn", "warn line from python")
        return Response("logged")
    if op == "throw":
        raise RuntimeError("boom from python")
    if op == "recurse":
        def depth(n):
            return 0 if n == 0 else 1 + depth(n - 1)

        try:
            return Response(str(depth(int(parse_qs(url.query)["n"][0]))))
        except RecursionError as e:
            return Response(f"caught: {e}", status=500)
    if op == "round":
        # Rounding of floats by the interpreter and through its C library: the gateway's suites know
        # the answers (crates/spark-gw, ROUND_PY).
        def f(v):
            xs = [math.floor(v), math.ceil(v), math.trunc(v), round(v), round(v, 1), int(v), v // 1, v % 1, math.fmod(v, 1), math.sqrt(abs(v)), divmod(v, 2), "%.0f" % v]
            return " ".join(repr(x) for x in xs)

        return Response.json([f(v) for v in (2.5, -2.5, 0.5, -0.5, 1.5, -1.5, 0.49999999999999994, 7.9, -7.9, 123456.789, 4294967295.5, 1e21)])
    if op == "work":
        return work(request.text())
    if op == "hoard":
        # Outgoing bodies live in host memory, not in this instance's linear memory: they must
        # still count against the plan's memory limit.
        from wit_world.imports import wasi_http_types as h

        keep = []
        chunk = b"x" * (1 << 20)
        for _ in range(200):
            req = h.OutgoingRequest(h.Fields())
            body = req.body()
            stream = body.write()
            for _ in range(8):
                stream.check_write()
                stream.write(chunk)
            keep.append((req, body, stream))
        return Response(f"hoarded {len(keep) * 8} MB")
    if op == "ladder":
        # Nine deadlines inside one millisecond must become ready together: readiness may not
        # reveal time finer than the 1 ms clock.
        from wit_world.imports import monotonic_clock as mc

        base = mc.now()
        ps = [mc.subscribe_instant(base + k * 100_000) for k in range(1, 10)]
        while not ps[0].ready():
            pass
        return Response.json({"together": all(p.ready() for p in ps), "quantized": mc.now() % 1_000_000 == 0})
    return report(request, env, url)
