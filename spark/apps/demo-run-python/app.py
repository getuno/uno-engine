# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: MIT
# Spark on seL4 — the Python runner `run-python` (docs/DEMO_APPS.md §1, contract docs/DEMO_NODE.md §1.3).
#
# A visitor's code comes in the request body and runs once, in this cell's fresh instance: the
# shared Python runtime creates a new instance for every request (docs/SHARED_RUNTIME.md §1), so
# nothing a visitor does survives into the next request. The cell's CPU, memory and wall limits stop
# a runaway; the node's entry checks size, language and rate; this file only runs the code and
# shapes the answer.
#
#   POST /run (or any path)  body: the code, text/plain (as the entry sends it)
#                            or JSON {"code": "..."} / {"example": "<id>"} (local tries)
#   GET  /examples           the examples: [{id, title, code}]
#   GET  /?example=<id>      runs one example
#
# Answer: 200 JSON {ok, stdout, stderr, result, error, truncated, phases_us} once the code was run,
# even if it raised (DEMO_NODE.md §1.3):
#   stdout/stderr — print()/sys.stdout and sys.stderr; together at most 64 KiB as they stand in the
#                   answer's JSON (UTF-8, escapes counted), the rest cut
#   result        — repr() of the last line if it is an expression (as in a REPL), else of a variable
#                   `result` the code set; at most 4 KiB
#   error         — null or {type, message, line, column}: line/column in the visitor's code
#   phases_us     — {load: parsing and compiling the code, exec: running it}; the cell's clock ticks in ms

import ast
import builtins
import io
import json
import re
import sys
import time
import types
from urllib.parse import parse_qs, urlsplit

from spark import Response

MAX_CODE = 65536  # bytes of code (the entry checks it first)
MAX_OUT = 64 * 1024  # bytes of stdout + stderr
MAX_RESULT = 4 * 1024  # bytes of the result
SRC = "<sandbox>"

EXAMPLES = [
    {
        "id": "hello",
        "title": "Hello from a seL4 cell",
        "code": """import sys, datetime
print(f"Hello from a seL4 cell! Python {sys.version.split()[0]}")
print("This instance was created for this request and is gone after it.")
datetime.datetime.now(datetime.timezone.utc).isoformat()""",
    },
    {
        "id": "primes",
        "title": "Primes below 100 000 (sieve)",
        "code": """n = 100_000
sieve = bytearray([1]) * (n + 1)
sieve[0] = sieve[1] = 0
for i in range(2, int(n ** 0.5) + 1):
    if sieve[i]:
        sieve[i * i :: i] = bytes(len(range(i * i, n + 1, i)))
primes = [i for i, p in enumerate(sieve) if p]
print(f"{len(primes)} primes below {n}, the largest is {primes[-1]}")
len(primes)""",
    },
    {
        "id": "words",
        "title": "Word frequency with collections.Counter",
        "code": """from collections import Counter
import re
text = '''The kernel is small. The kernel is proven.
Every cell gets only the capabilities it is given, and the kernel checks every one.'''
words = re.findall(r"[a-z']+", text.lower())
for word, n in Counter(words).most_common(5):
    print(f"{word:12} {'#' * n} {n}")
len(words)""",
    },
    {
        "id": "fractions",
        "title": "Exact arithmetic: Fraction and Decimal",
        "code": """from fractions import Fraction
from decimal import Decimal, getcontext
# Harmonic number H(30), exactly
h = sum(Fraction(1, k) for k in range(1, 31))
print("H(30) =", h)
getcontext().prec = 50
print("sqrt(2) to 50 digits:", Decimal(2).sqrt())
float(h)""",
    },
]


# What the wrapper needs once the visitor's code has run, taken at import, before any of it runs. The
# visitor's code runs in this interpreter: it can replace json.dumps, spark.Response, builtins… The wrapper
# keeps its own references, gives the code a copy of the builtins whose __import__ refuses the platform's
# modules (KV, storage, the runtime) and measures the output as it will stand in the answer. In Python this
# only raises the bar — one interpreter has no wall inside (frames, gc, `print.__self__`): the node must hold
# its limits itself and give the runners no KV (docs/DEMO_APPS.md §1.1).
_dumps = json.dumps
_Resp = Response
_perf = time.perf_counter
_repr = repr
_len = len
_sys = sys
_settrace, _setprofile = sys.settrace, sys.setprofile
# Characters JSON escapes: as two characters, and as \u00XX. Bound methods of compiled patterns: the
# visitor's code cannot change them (str.translate with a table cost 3 ms per 64 KiB of output [host]).
_short = re.compile('["\\\\\n\t\r\b\f]').findall
_ctrl = re.compile("[\x00-\x07\x0b\x0e-\x1f]").findall
BLOCKED = ("wit_world", "spark", "componentize_py_types", "componentize_py_runtime", "componentize_py_async_support",
           "poll_loop", "importlib", "gc", "ctypes", __name__)


def _clean(s):
    """Lone surrogates (print("\\ud800")) cannot go out as UTF-8: U+FFFD instead."""
    try:
        s.encode()
        return s
    except UnicodeEncodeError:
        return s.encode("utf-16", "surrogatepass").decode("utf-16", "replace")


def _width(s):
    """Bytes `s` takes inside the answer's JSON (UTF-8, with `"`, `\\` and control characters escaped)."""
    return _len(s.encode()) + _len(_short(s)) + 5 * _len(_ctrl(s))


def _cut(s, limit):
    """At most `limit` bytes of the answer's JSON of `s`, on a character boundary: (part, cut, its width)."""
    s = _clean(s)
    w = _width(s)
    if w <= limit:
        return s, False, w
    # a character takes 1 to 6 bytes (a lone surrogate is U+FFFD by now): the cut is between limit/6 and limit
    lo, hi = min(_len(s), limit // 6), min(_len(s) - 1, limit)
    if _width(s[:hi]) <= limit:  # plain text: one byte a character, no search
        lo = hi
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if _width(s[:mid]) <= limit:
            lo = mid
        else:
            hi = mid - 1
    return s[:lo], True, _width(s[:lo])


def _guarded_import(name, globals=None, locals=None, fromlist=(), level=0):
    top = name.split(".")[0]
    if level == 0 and top in BLOCKED:
        raise ImportError(f"import of {name} is off in the sandbox: it has no network, storage or platform modules")
    if level == 0 and top == "builtins":
        return _guest_builtins  # the visitor's copy: `builtins.len = …` changes the visitor's names only
    return _import(name, globals, locals, fromlist, level)


_import = builtins.__import__
_guest_builtins = None


def _new_guest_builtins():
    global _guest_builtins
    _guest_builtins = types.ModuleType("builtins")
    _guest_builtins.__dict__.update(builtins.__dict__)
    _guest_builtins.__import__ = _guarded_import
    return _guest_builtins.__dict__


class _Budget:
    """The 64 KiB both streams share."""

    def __init__(self):
        self.used = 0
        self.cut = False


class _Out(io.TextIOBase):
    def __init__(self, budget):
        self.parts = []
        self.budget = budget

    def writable(self):
        return True

    def write(self, s):
        if not isinstance(s, str):
            raise TypeError(f"write() argument must be str, not {type(s).__name__}")
        bud = self.budget
        if bud.cut:
            return len(s)
        part, cut, w = _cut(s, MAX_OUT - bud.used)
        self.parts.append(part)
        if cut:
            bud.used, bud.cut = MAX_OUT, True
        else:
            bud.used += w
        return _len(s)

    def text(self):
        return "".join(self.parts)


def _column(tb):
    """1-based column of the instruction a traceback frame stopped at (CPython 3.11+), or None."""
    try:
        c = list(tb.tb_frame.f_code.co_positions())[tb.tb_lasti // 2][2]
        return None if c is None else c + 1
    except Exception:  # noqa: BLE001
        return None


def _position(exc):
    """(line, column) in the visitor's code: a SyntaxError's own, or the last traceback frame in SRC."""
    if isinstance(exc, SyntaxError) and exc.filename == SRC:
        return exc.lineno, exc.offset
    tb, pos = exc.__traceback__, (None, None)
    while tb is not None:
        if tb.tb_frame.f_code.co_filename == SRC:
            pos = (tb.tb_lineno, _column(tb))
        tb = tb.tb_next
    return pos


def _error(exc):
    try:
        msg = exc.msg if isinstance(exc, SyntaxError) else str(exc)
    except BaseException:  # noqa: BLE001 — a hostile __str__
        msg = "[unprintable]"
    line, column = _position(exc)
    return {"type": _cut(type(exc).__name__, 200)[0], "message": _cut(str(msg), 2048)[0], "line": line, "column": column}


def _no_network(*_a, **_k):
    raise OSError("the sandbox has no network")


def run(code):
    bud = _Budget()
    out, err = _Out(bud), _Out(bud)
    t0 = time.perf_counter()
    result, error = None, None
    try:
        tree = ast.parse(code, SRC, "exec")
        last = None
        if tree.body and isinstance(tree.body[-1], ast.Expr):
            last = compile(ast.Expression(tree.body.pop().value), SRC, "eval")
        body = compile(tree, SRC, "exec")
    except (SyntaxError, ValueError) as e:  # ValueError: a NUL byte in the code
        load = round((time.perf_counter() - t0) * 1e6)
        return {"ok": False, "stdout": "", "stderr": "", "result": None, "error": _error(e), "truncated": False,
                "phases_us": {"load": load, "exec": 0}}
    t1 = time.perf_counter()
    g = {"__name__": "__main__", "__builtins__": _new_guest_builtins()}
    # The node has no network at all; this only makes the message plain. The instance is the
    # visitor's and dies after the answer: replacing these is enough.
    import spark

    spark.fetch = spark.fetch_all = _no_network
    old = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = out, err
    try:
        exec(body, g)
        if last is not None:
            v = eval(last, g)
            if v is not None:
                result = _repr(v)
        # Python has no top-level `return`: a variable `result` the code set is the result too (the last
        # expression wins if it has a value).
        if result is None and g.get("result") is not None:
            result = _repr(g["result"])
        if result is not None and not isinstance(result, str):
            result = None  # a hostile __repr__
    except SystemExit as e:
        if e.code not in (None, 0):
            error = {"type": "SystemExit", "message": str(e.code), "line": None, "column": None}
    except BaseException as e:  # noqa: BLE001 — everything the visitor raises is the answer
        error = _error(e)
    finally:
        _settrace(None)
        _setprofile(None)
        _sys.stdout, _sys.stderr = old
    t2 = _perf()
    rcut = False
    if result is not None:
        result, rcut, _ = _cut(result, MAX_RESULT)
    return {
        "ok": error is None,
        "stdout": "".join(out.parts),
        "stderr": "".join(err.parts),
        "result": result,
        "error": error,
        "truncated": bud.cut or rcut,
        "phases_us": {"load": round((t1 - t0) * 1e6), "exec": round((t2 - t1) * 1e6)},
    }


def _json(v, status=200):
    return _Resp(
        _dumps(v, ensure_ascii=False),
        status=status,
        headers={"content-type": "application/json; charset=utf-8", "cache-control": "no-store"},
    )


def _refuse(message, status):
    return _json({"error": "code_too_large" if status == 413 else "bad_request", "message": message}, status)


def _example(i):
    for x in EXAMPLES:
        if x["id"] == i:
            return x
    return None


def _code_from(request):
    raw = request.text()
    code = raw
    ct = (request.headers.get("content-type") or "").lower()
    if "application/json" in ct:
        try:
            body = json.loads(raw)
        except ValueError:
            return None, "the body is not valid JSON"
        if isinstance(body, dict) and isinstance(body.get("example"), str):
            ex = _example(body["example"])
            return (ex["code"], None) if ex else (None, f'no example "{body["example"]}"')
        if not isinstance(body, dict) or not isinstance(body.get("code"), str):
            return None, 'send {"code": "..."} or the code as text'
        code = body["code"]
    n = len(code.encode())
    if n > MAX_CODE:
        return None, f"Code is limited to {MAX_CODE} bytes; yours is {n}."
    return code, None


def fetch(request, env):
    u = urlsplit(request.url)
    path = u.path.rstrip("/") or "/"
    if request.method == "GET" and path == "/examples":
        return _json(EXAMPLES)
    if request.method == "GET":
        i = (parse_qs(u.query).get("example") or [None])[0]
        ex = _example(i) if i else None
        if ex:
            return _json(run(ex["code"]))
        return _json({
            "about": "Python runner of the Spark demo on seL4. POST the code; it runs once in a fresh instance.",
            "examples": [x["id"] for x in EXAMPLES],
        }, 404 if i else 200)
    if request.method != "POST":
        return _refuse("POST the code", 405)
    code, err = _code_from(request)
    if err:
        return _refuse(err, 413 if err.startswith("Code is limited") else 400)
    return _json(run(code))
