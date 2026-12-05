# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: MIT
"""Uno Spark SDK for Python (docs/COMPONENTS.md).

A Spark is a module with a handler, Workers style::

    import spark

    def fetch(request, env):
        n = env.KV.incr("hits")
        rows = env.space("tracker:acme").query({"table": "tasks"})["rows"]
        r = spark.fetch(f"https://api.telegram.org/bot{env.TG_TOKEN}/getMe")
        return spark.Response.json({"n": n, "ok": r.ok})

`async def fetch` works too (platform calls finish synchronously; waiting is I/O, not CPU).
`print` goes to the Spark's log, `open()` reads the deploy bundle, `time`, `random` and
`hashlib` work; there are no sockets: use `spark.fetch` (it goes through the gateway: SSRF
guard, secret placeholders, plan limits). `tools/py/build.py` wraps the module with `serve()`.
"""

import json as _json

# Imported now so they are in the build-time snapshot: CPython formats an uncaught exception with
# these, and importing them at request time (≈ 10 ms of CPU) would turn every crash on Free into
# a CPU-limit stop that hides the traceback.
import linecache as _linecache  # noqa: F401
import traceback as _traceback  # noqa: F401
# At import, not in `fetch`: an app with its own engine is snapshotted after its imports, and a
# first import inside a call costs more than Free's 10 ms of CPU.
from urllib.parse import quote as _quote, urlsplit as _urlsplit

from componentize_py_types import Err, Ok
from wit_world import exports as _exports
from wit_world.imports import ai as _ai
from wit_world.imports import db as _db
from wit_world.imports import env as _env
from wit_world.imports import kv as _kv
from wit_world.imports import log as _log
from wit_world.imports import outgoing_handler as _outgoing
from wit_world.imports import secrets as _secrets
from wit_world.imports import space as _space
from wit_world.imports import storage as _storage
from wit_world.imports import wasi_http_types as _h
from wit_world.imports.streams import StreamError_Closed as _Closed

# Every binding module of the world, imported at build time on purpose: componentize-py creates
# them only inside the snapshot, so one first imported at request time would not exist. Apps may
# use any of them directly (`from wit_world.imports import monotonic_clock`).
from wit_world.imports import error as _error  # noqa: F401,E402
from wit_world.imports import monotonic_clock as _monotonic_clock  # noqa: F401,E402
from wit_world.imports import poll as _poll  # noqa: F401,E402
from wit_world.imports import random as _random  # noqa: F401,E402
from wit_world.imports import stderr as _stderr  # noqa: F401,E402
from wit_world.imports import stdin as _stdin  # noqa: F401,E402
from wit_world.imports import stdout as _stdout  # noqa: F401,E402
from wit_world.imports import streams as _streams  # noqa: F401,E402
from wit_world.imports import uno_spark_types as _uno_spark_types  # noqa: F401,E402
from wit_world.imports import wall_clock as _wall_clock  # noqa: F401,E402

__all__ = ["Request", "Response", "Headers", "SparkError", "SpaceError", "Space", "fetch", "fetch_all", "serve", "log"]

_CHUNK = 4096  # blocking-write-and-flush takes at most 4096 bytes per call
_READ = 1 << 20


class SparkError(Exception):
    """A platform call failed. `code`: not-found, bad-arg, denied, limit, too-large, timeout,
    unavailable, conflict, internal."""

    def __init__(self, op, code, detail=None):
        self.code = code
        super().__init__(f"{op}: {code}" + (f" ({detail})" if detail else ""))


def _call(op, f, *args):
    try:
        return f(*args)
    except Err as e:
        v = e.value
        code = v.name.lower().replace("_", "-") if hasattr(v, "name") else str(v)
        raise SparkError(op, code) from None


def _bytes(v, op):
    if v is None:
        return b""
    if isinstance(v, str):
        return v.encode()
    if isinstance(v, (bytes, bytearray, memoryview)):
        return bytes(v)
    raise SparkError(op, "bad-arg", "expected str or bytes")


class Headers:
    """Case-insensitive, multi-valued HTTP headers (names are kept lowercase)."""

    def __init__(self, init=None):
        self._items = []
        if isinstance(init, Headers):
            self._items = list(init._items)
        elif isinstance(init, dict):
            for k, v in init.items():
                self.append(k, v)
        elif init:
            for k, v in init:
                self.append(k, v)

    def append(self, name, value):
        self._items.append((name.lower(), str(value)))

    def set(self, name, value):
        self.delete(name)
        self.append(name, value)

    def delete(self, name):
        n = name.lower()
        self._items = [(k, v) for k, v in self._items if k != n]

    def get(self, name, default=None):
        n = name.lower()
        vals = [v for k, v in self._items if k == n]
        return ", ".join(vals) if vals else default

    def get_all(self, name):
        n = name.lower()
        return [v for k, v in self._items if k == n]

    def items(self):
        return list(self._items)

    def __contains__(self, name):
        return self.get(name) is not None

    def __getitem__(self, name):
        v = self.get(name)
        if v is None:
            raise KeyError(name)
        return v

    def __setitem__(self, name, value):
        self.set(name, value)

    def __iter__(self):
        return iter(self._items)

    def __repr__(self):
        return f"Headers({self._items!r})"


class _Body:
    def text(self):
        return self.body.decode()

    def json(self):
        return _json.loads(self.body)


class Request(_Body):
    """The incoming request: `method`, `url` (absolute), `headers`, `body` (bytes)."""

    def __init__(self, method, url, headers=None, body=b""):
        self.method = method
        self.url = url
        self.headers = Headers(headers)
        self.body = _bytes(body, "request")


class _Json:
    """`Response.json(data, status, headers)` builds a JSON response; `resp.json()` parses one."""

    def __get__(self, obj, cls):
        if obj is None:
            return lambda data, status=200, headers=None: cls._json(data, status, headers)
        return lambda: _json.loads(obj.body)


class Response(_Body):
    def __init__(self, body=b"", status=200, headers=None):
        self.status = status
        self.headers = Headers(headers)
        self.body = _bytes(body, "response")
        if isinstance(body, str) and "content-type" not in self.headers:
            self.headers.set("content-type", "text/plain;charset=utf-8")

    json = _Json()

    @property
    def ok(self):
        return 200 <= self.status < 300

    @classmethod
    def _json(cls, data, status, headers):
        h = Headers(headers)
        h.set("content-type", "application/json")
        return cls(_json.dumps(data, ensure_ascii=False).encode(), status, h)


# --------------------------------------------------------------------------- wasi:http glue

_METHODS = {
    "GET": _h.Method_Get(),
    "HEAD": _h.Method_Head(),
    "POST": _h.Method_Post(),
    "PUT": _h.Method_Put(),
    "DELETE": _h.Method_Delete(),
    "OPTIONS": _h.Method_Options(),
    "PATCH": _h.Method_Patch(),
}


_FETCH_CODES = {
    "HttpRequestDenied": "denied",
    "HttpResponseTimeout": "timeout",
    "DestinationUnavailable": "unavailable",
    "HttpResponseBodySize": "too-large",
    "HttpRequestBodySize": "too-large",
    "HttpRequestUriInvalid": "bad-arg",
    "HttpRequestMethodInvalid": "bad-arg",
    "HttpProtocolError": "bad-arg",
}


def _method_name(m):
    return m.value if isinstance(m, _h.Method_Other) else type(m).__name__.split("_", 1)[1].upper()


def _read_all(incoming_body):
    out = bytearray()
    with incoming_body.stream() as s:
        while True:
            try:
                out += s.blocking_read(_READ)
            except Err as e:
                if isinstance(e.value, _Closed):
                    break
                raise
    _h.IncomingBody.finish(incoming_body)
    return bytes(out)


def _write_all(outgoing_body, data):
    with outgoing_body.write() as s:
        for i in range(0, len(data), _CHUNK):
            s.blocking_write_and_flush(data[i : i + _CHUNK])


def _fields(headers):
    return _h.Fields.from_list([(k, v.encode()) for k, v in headers.items()])


def _start(url, method="GET", headers=None, body=None, stream=False):
    """Hand one request to the gateway; returns its `future-incoming-response`. The gateway starts
    it at once and the answer is collected when the future is waited for, so requests started
    one after another run side by side (docs/PARALLEL_FETCH_PLAN.md)."""
    u = _urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname or u.username or u.password:
        raise SparkError("fetch", "bad-arg", f"not an absolute http(s) URL without credentials: {url}")
    m = _METHODS.get(method.upper())
    if m is None:
        raise SparkError("fetch", "bad-arg", f"method {method}")
    data = _bytes(body, "fetch")
    # Percent-encode what may not appear raw in a request target (spaces, controls), as browsers do.
    target = _quote(u.path or "/", safe="/%:@!$&'()*+,;=-._~") + (f"?{_quote(u.query, safe='/?%:@!$&()*+,;=-._~')}" if u.query else "")
    try:
        h = Headers(headers)
        if stream:
            h.set("x-uno-spark-stream", "1")
        req = _h.OutgoingRequest(_fields(h))
        req.set_method(m)
        req.set_scheme(_h.Scheme_Https() if u.scheme == "https" else _h.Scheme_Http())
        req.set_authority(u.netloc)
        req.set_path_with_query(target)
    except Err as e:
        # Forbidden or malformed header (e.g. `Host`), or an authority the runtime refuses.
        raise SparkError("fetch", "bad-arg", type(e.value).__name__ if e.value is not None else "request") from None
    out_body = req.body()
    _write_all(out_body, data)
    _h.OutgoingBody.finish(out_body, None)
    return _outgoing.handle(req, None)


def _response(fut):
    """The answer of a ready future as a Response; SparkError if the gateway refused or failed."""
    r = fut.get()
    if r is None or isinstance(r, Err):
        raise SparkError("fetch", "internal")
    r = r.value
    if isinstance(r, Err):
        name = type(r.value).__name__.split("_", 1)[-1]
        detail = getattr(r.value, "value", None)
        code = "limit" if isinstance(detail, str) and detail.startswith("spark: limit") else _FETCH_CODES.get(name, "internal")
        raise SparkError("fetch", code, detail or name)
    resp = r.value
    status, rh = resp.status(), [(k, v.decode()) for k, v in resp.headers().entries()]
    data = _read_all(resp.consume())
    return Response(data, status, rh)


def fetch(url, method="GET", headers=None, body=None, stream=False):
    """Outgoing HTTP through the gateway. Returns a Response (`status`, `headers`, `body`,
    `text()`, `json()`); raises SparkError("fetch", ...) if the gateway refuses or fails.

    `stream=True`: the body is not read here — return this Response from the handler and the
    client gets the body as it arrives (an LLM's answer token by token, up to 120 s); its `body`
    here is empty. Several requests at once: `fetch_all`."""
    fut = _start(url, method, headers, body, stream)
    with fut.subscribe() as p:
        p.block()
    return _response(fut)


def fetch_all(requests, *, raise_on_error=False):
    """Several outgoing requests at once: they run side by side, so the call waits about as long
    as the slowest one, not the sum. `requests`: URLs or dicts of `fetch` arguments
    (`{"url": ..., "method": "POST", "headers": {...}, "body": ...}`). Returns a list in the same
    order: a Response, or the SparkError that request ran into (`raise_on_error=True`: raise the
    first one instead, after all have finished).

    The plan limits how many requests one call may have in flight (4 on Free, 8 on paid plans):
    the ones over it get SparkError("fetch", "limit"). Each one is a subrequest of the plan.
    `async def` handlers have no event loop here, so `asyncio.gather` does not run requests in
    parallel; use this.

        a, b = spark.fetch_all(["https://api.example.com/a", {"url": "https://api.example.com/b", "method": "POST", "body": "x"}])
    """
    results = [None] * len(requests)
    pending = {}  # index -> (future, pollable)
    for i, r in enumerate(requests):
        kw = {"url": r} if isinstance(r, str) else dict(r)
        try:
            fut = _start(**kw)
        except SparkError as e:
            results[i] = e
            continue
        except TypeError as e:
            results[i] = SparkError("fetch", "bad-arg", str(e))
            continue
        pending[i] = (fut, fut.subscribe())
    while pending:
        order = list(pending)
        for k in _poll.poll([pending[i][1] for i in order]):
            i = order[k]
            fut, p = pending.pop(i)
            p.__exit__(None, None, None)  # the pollable is the future's child: drop it first
            try:
                results[i] = _response(fut)
            except SparkError as e:
                results[i] = e
    if raise_on_error:
        for r in results:
            if isinstance(r, SparkError):
                raise r
    return results


# --------------------------------------------------------------------------- Uno APIs


class KV:
    """A KV namespace (strongly consistent). `env.KV` is the namespace "default"."""

    def __init__(self, ns):
        self.ns = ns

    def get(self, key, type="text"):
        v = _call("kv.get", _kv.get, self.ns, key)
        if v is None:
            return None
        return {"text": lambda: v.decode(), "json": lambda: _json.loads(v), "bytes": lambda: v}[type]()

    def put(self, key, value, ttl=None, if_version=None):
        """Returns the new version. `ttl` in seconds (≥ 60); `if_version`: compare-and-swap."""
        return _call("kv.put", _kv.put, self.ns, key, _bytes(value, "kv.put"), _kv.PutOptions(ttl, if_version))

    def delete(self, key):
        _call("kv.delete", _kv.delete, self.ns, key)

    def list(self, prefix=None, cursor=None, limit=None):
        return _json.loads(_call("kv.list", _kv.list, self.ns, _kv.ListOptions(prefix, cursor, limit)))

    def incr(self, key, delta=1):
        return _call("kv.incr", _kv.incr, self.ns, key, delta)

    def get_with_version(self, key, type="text"):
        """Uno: `(value, version)` for `if_version`, or None if there is none."""
        try:
            r = _KvBinding()._call("kv.get_with_version", "POST", "/v1/get", {"ns": self.ns, "key": key})
        except SparkError as e:
            if e.code == "not-found":
                return None
            raise
        v = _b64decode(r["value_b64"]) if "value_b64" in r else r["value"].encode()
        return {"text": lambda: v.decode(), "json": lambda: _json.loads(v), "bytes": lambda: v}[type](), r["version"]

    def batch(self, ops):
        """Uno: all of `ops` or none — dicts `{"op": "put"|"delete"|"check", "key", "value"?, "ttl"?,
        "if_version"?}`; `if_version` None or 0 in a check: the key must not exist. Returns the
        versions given, in order (0 for a delete or a check). A condition that does not hold raises
        SparkError code "conflict" and nothing is written. Up to 128 operations."""
        out = []
        for o in ops:
            w = {"op": o["op"], "key": o["key"]}
            if "if_version" in o:
                w["if_version"] = o["if_version"] or 0
            if o.get("ttl") is not None:
                w["ttl"] = int(o["ttl"])
            if o["op"] == "put":
                v = o["value"]
                if isinstance(v, str):
                    w["value"] = v
                else:
                    w["value_b64"] = _b64encode(_bytes(v, "kv.batch")).decode()
            out.append(w)
        return _KvBinding()._call("kv.batch", "POST", "/v1/batch", {"ns": self.ns, "ops": out})["versions"]


class Storage:
    """The account's Cloud storage under `sparks/<name>/`."""

    def get(self, path):
        return _call("storage.get", _storage.get, path)

    def put(self, path, data, content_type="application/octet-stream"):
        _call("storage.put", _storage.put, path, _bytes(data, "storage.put"), content_type)

    def delete(self, path):
        _call("storage.delete", _storage.delete, path)

    def list(self, prefix="", limit=None):
        return _json.loads(_call("storage.list", _storage.list, prefix, limit))["objects"]

    def signed_url(self, path, method="GET", ttl=None):
        return _call("storage.signed-url", _storage.signed_url, path, method, ttl)


class Database:
    def __init__(self, name):
        self.name = name

    def query(self, sql, params=()):
        return _json.loads(_call("db.query", _db.query, self.name, sql, _json.dumps(list(params))))

    def batch(self, statements):
        stmts = [{"sql": s, "params": []} if isinstance(s, str) else {"sql": s[0], "params": list(s[1])} for s in statements]
        return _json.loads(_call("db.batch", _db.batch, self.name, _json.dumps(stmts)))


class AI:
    def chat(self, messages=None, model=None, **extra):
        req = {"messages": messages or [], **extra}
        if model:
            req["model"] = model
        r = _json.loads(_call("ai.chat", _ai.chat, _json.dumps(req)))
        # stream=True: the model's events go straight to the client — return this Response from
        # the handler (its body is empty here; a token in its headers claims the stream).
        if req.get("stream") is True and isinstance(r, dict) and isinstance(r.get("stream"), str):
            return Response(b"", r["status"], [tuple(h) for h in r["headers"]])
        return r


class _Binding:
    """A call to a reserved origin the gateway answers itself (`env.UNO`, `env.TIMERS`)."""

    _ORIGIN = ""

    def _call(self, op, method, path, body=None):
        headers = {"accept": "application/json"}
        data = None
        if body is not None:
            headers["content-type"] = "application/json"
            data = _json.dumps(body)
        r = fetch(self._ORIGIN + path, method=method, headers=headers, body=data)
        try:
            v = r.json() if r.body else {}
        except ValueError:
            v = {"error": "unavailable", "message": r.text()}
        if r.status == 202:
            v.setdefault("status", "running")
            v["accepted"] = True
            return v
        if 200 <= r.status < 300:
            return v
        raise SparkError(op, v.get("code", "unavailable"), v.get("message", str(r.status)))


def _b64encode(b):
    from base64 import b64encode  # only when a batch has bytes

    return b64encode(b)


def _b64decode(s):
    from base64 import b64decode

    return b64decode(s)


class _KvBinding(_Binding):
    _ORIGIN = "https://kv.uno.invalid"


class UNO(_Binding):
    """Uno machines (docs/RUN_LINUX.md): a Linux command on a machine of the account that owns
    this Spark, paid from its Uno balance under the machine limits it set — the same call as the
    API's `POST /v1/run` with `cmd`. `run("ls")` or `run(cmd=..., size="micro", ttl=300, env={},
    machine="job-1", timeout=60, wait_s=8)` returns a dict `{id, run_id, status, exit_code, stdout,
    stderr, ...}` (status "running" and `accepted: True`: the command outlived the call's time —
    `result(id, run_id)` later). An app gets the base image only. A refusal raises SparkError."""

    _ORIGIN = "https://machines.uno.invalid"
    _ALIASES = {"ttl": "expires_in_s", "timeout": "timeout_s", "machine": "instance_key"}

    def run(self, cmd=None, **opts):
        o = dict(opts)
        if cmd is not None:
            o["cmd"] = cmd
        for short, long in self._ALIASES.items():
            if short in o:
                o[long] = o.pop(short)
        return self._call("UNO.run", "POST", "/v1/run", o)

    def get(self, id):
        return self._call("UNO.get", "GET", f"/v1/machines/{id}")

    def result(self, id, run):
        return self._call("UNO.result", "GET", f"/v1/machines/{id}/runs/{run}")

    def stop(self, id):
        return self._call("UNO.stop", "DELETE", f"/v1/machines/{id}")


class TIMERS(_Binding):
    """Timers and schedules: the gateway calls this app later by itself — an ordinary request of
    the app (`path`, `method`, `body`), counted like any other. Kept across restarts of the
    gateway, delivered at least once: the request carries `x-uno-spark-timer` (the id),
    `x-uno-spark-timer-at` (the moment, unix ms) and `x-uno-spark-attempt`, so a repeat can be
    told. Free: up to 10 timers an app and a call by them at most once a minute.

        env.TIMERS.after(60, path="/tick", body={"job": 7})      # in a minute
        env.TIMERS.at(1793400000000, path="/remind", id="r1")   # at a moment (unix ms)
        env.TIMERS.cron("*/5 * * * *", path="/poll", id="poll") # every five minutes, UTC
        env.TIMERS.list(); env.TIMERS.cancel("poll")

    The same `id` replaces a timer. A refusal raises SparkError."""

    _ORIGIN = "https://timers.uno.invalid"

    def _set(self, op, when, path, method, body, id):
        o = dict(when, path=path, method=method)
        if body is not None:
            o["body"] = body if isinstance(body, str) else _json.dumps(body)
        if id is not None:
            o["id"] = id
        return self._call(op, "POST", "/v1/timers", o)

    def after(self, seconds, path="/", method="POST", body=None, id=None):
        return self._set("TIMERS.after", {"in_s": seconds}, path, method, body, id)

    def at(self, unix_ms, path="/", method="POST", body=None, id=None):
        return self._set("TIMERS.at", {"at": int(unix_ms)}, path, method, body, id)

    def cron(self, expr, path="/", method="POST", body=None, id=None):
        return self._set("TIMERS.cron", {"cron": expr}, path, method, body, id)

    def list(self):
        return self._call("TIMERS.list", "GET", "/v1/timers")["timers"]

    def get(self, id):
        return self._call("TIMERS.get", "GET", f"/v1/timers/{id}")

    def cancel(self, id):
        return self._call("TIMERS.cancel", "DELETE", f"/v1/timers/{id}")


class SpaceError(Exception):
    """The Guardian refused a space call: `code` is its machine code (`ticket_invalid`,
    `denied_by_policy`, `invariant_failed`, `check_failed`, `id_reused`, `conflict`, ...), `status`
    its HTTP status, `answer` the whole JSON. The call itself failing (no ceiling for spaces in
    the manifest, the Guardian down) is a `SparkError` (`denied`, `unavailable`)."""

    def __init__(self, op, answer):
        self.code = answer.get("error")
        self.status = answer.get("status")
        self.answer = answer
        msg = answer.get("message")
        super().__init__(f"{op}: {self.code}" + (f" ({msg})" if msg else ""))


def _space_answer(op, f, *args):
    v = _json.loads(_call(op, f, *args))
    if isinstance(v, dict) and isinstance(v.get("error"), str):
        raise SpaceError(op, v)
    return v


class Space:
    """A space of Uno Foundation, guarded by the Guardian: `env.space("bank:main")`. The
    function's rights are the user's ticket of the request ∩ its ceiling (the manifest's `ticket`
    line), or a service ticket for this one call; the space's policy decides."""

    def __init__(self, space_id):
        self.id = str(space_id)

    def query(self, req=None):
        """`{"table", "where"?, "order"?, "limit"?}` → `{"rows", "pos"}`."""
        return _space_answer("space.query", _space.query, self.id, _json.dumps(req or {}))

    def op(self, name, args=None, id=None, if_pos=None):
        """An operation or a builtin (`insert`, `update`, `delete`) → `{"ok", "pos", "hash"}`.
        `id`: your retry id (the same id with the same call is done once); without one a random
        id is used (no protection against a retry)."""
        req = {"op": name, "args": args or {}, "id": id or bytes(_random.get_random_bytes(16)).hex()}
        if if_pos is not None:
            req["if"] = {"pos": if_pos}
        return _space_answer("space.op", _space.op, self.id, _json.dumps(req))

    def head(self):
        """`{"pos", "hash"}`: poll it to see changes."""
        return _space_answer("space.head", _space.head, self.id)


class _SpaceCalls:
    """`env.SPACE`: the same calls by space id, requests as the Guardian's HTTP API takes them."""

    def query(self, space_id, req=None):
        return Space(space_id).query(req)

    def op(self, space_id, req):
        return _space_answer("space.op", _space.op, str(space_id), _json.dumps(req))

    def head(self, space_id):
        return Space(space_id).head()


class Secret(str):
    """A secret as code sees it: the placeholder (the gateway substitutes the value only in
    outgoing HTTP to the secret's hosts), plus comparison and signing without the value."""

    def __new__(cls, name, placeholder):
        s = super().__new__(cls, placeholder)
        s._name = name
        return s

    def equals(self, data):
        return _call("secrets.equals", _secrets.equals, self._name, _bytes(data, "secrets.equals"))

    def hmac(self, algorithm, data, hex=True):
        mac = _call("secrets.hmac", _secrets.hmac, self._name, algorithm, _bytes(data, "secrets.hmac"))
        return mac.hex() if hex else mac


class Env:
    """`env.KV`, `env.kv(name)`, `env.STORAGE`, `env.DB`, `env.db(name)`, `env.AI`, `env.UNO`, `env.TIMERS`,
    `env.secret(name)`, `env.space(id)`, `env.SPACE`; any other NAME is a public variable or a Secret (a `str` subclass holding
    the placeholder; AttributeError if neither)."""

    def __init__(self):
        self._cache = {}

    def kv(self, ns):
        return KV(ns)

    def db(self, name):
        return Database(name)

    def space(self, space_id):
        return Space(space_id)

    def secret(self, name):
        """The secret `name` as a `Secret` (same API as in JS: `env.secret(name).equals(...)`)."""
        v = getattr(self, name)
        return v if isinstance(v, Secret) else Secret(name, v)

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        cache = self.__dict__["_cache"]
        if name not in cache:
            fixed = {"KV": lambda: KV("default"), "STORAGE": Storage, "DB": lambda: Database("default"), "AI": AI, "UNO": UNO, "TIMERS": TIMERS, "SPACE": _SpaceCalls}
            if name in fixed:
                cache[name] = fixed[name]()
            else:
                v = _call("env.get", _env.get, name)
                cache[name] = None if v is None else Secret(name, v) if v.startswith("__UNO_SECRET_") else v
        v = cache[name]
        if v is None:
            raise AttributeError(f"{name}: no such variable or secret")
        return v

    def get(self, name, default=None):
        try:
            return getattr(self, name)
        except AttributeError:
            return default


def log(level, *parts):
    """`level`: "debug", "info", "warn", "error" (print → info, stderr → error)."""
    lv = {"debug": _log.Level.DEBUG, "info": _log.Level.INFO, "warn": _log.Level.WARN, "error": _log.Level.ERROR}[level]
    _log.write(lv, " ".join(str(p) for p in parts))


env = Env()

# --------------------------------------------------------------------------- the handler


def _run(result):
    """Drive an `async def` handler: every await inside resolves synchronously here."""
    if not hasattr(result, "send"):
        return result
    try:
        while True:
            result.send(None)
    except StopIteration as stop:
        return stop.value


def serve(module):
    """The `wasi:http/incoming-handler` export for a module with `fetch(request, env)`."""
    handler = getattr(module, "fetch", None)
    if not callable(handler):
        raise TypeError("the Spark module must define fetch(request, env)")

    class IncomingHandler(_exports.IncomingHandler):
        def handle(self, request, response_out):
            scheme = request.scheme()
            scheme = "https" if isinstance(scheme, _h.Scheme_Https) else "http" if isinstance(scheme, _h.Scheme_Http) else "https"
            url = f"{scheme}://{request.authority() or ''}{request.path_with_query() or '/'}"
            with request.headers() as hf:
                headers = [(k, v.decode()) for k, v in hf.entries()]
            body = _read_all(request.consume())
            resp = _run(handler(Request(_method_name(request.method()), url, headers, body), env))
            if not isinstance(resp, Response):
                raise TypeError("fetch() must return a spark.Response")
            out = _h.OutgoingResponse(_fields(resp.headers))
            out.set_status_code(resp.status)
            out_body = out.body()
            _h.ResponseOutparam.set(response_out, Ok(out))
            _write_all(out_body, resp.body)
            _h.OutgoingBody.finish(out_body, None)

    return IncomingHandler
