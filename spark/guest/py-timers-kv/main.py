# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: MIT
# Python: env.TIMERS and env.KV.batch (spark SDK) on a real build.
from urllib.parse import urlsplit

import spark


def fetch(request, env):
    path = urlsplit(request.url).path
    if path == "/set":
        t = env.TIMERS.after(0, path="/tick", body={"job": 9}, id="pytick")
        versions = env.KV.batch([{"op": "put", "key": "py/state", "value": "p1", "if_version": None}, {"op": "put", "key": "py/bin", "value": b"\x00\xff"}])
        return spark.Response.json({"timer": t, "versions": versions, "list": env.TIMERS.list()})
    if path == "/tick":
        env.KV.put("py/tick", request.headers.get("x-uno-spark-timer") + ":" + request.text())
        return spark.Response("ok")
    if path == "/seen":
        try:
            env.KV.batch([{"op": "put", "key": "py/state", "value": "p2", "if_version": 999999}])
            code = "passed"
        except spark.SparkError as e:
            code = e.code
        state = env.KV.get_with_version("py/state")
        b = env.KV.get_with_version("py/bin", "bytes")
        return spark.Response.json({"tick": env.KV.get("py/tick"), "stale": code, "state": list(state), "bin": list(b[0])})
    return spark.Response("?", status=404)
