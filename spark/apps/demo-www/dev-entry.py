#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: MIT
"""A stand-in for the node's entry on the local stand (apps/demo-local.sh), to try `www` end to end:
routes like docs/DEMO_NODE.md §1.1 and answers /run like §1.4, with Server-Timing `edge`, `cell`, `total`
measured here. Not the entry: no TLS, no rate limits, no journal; times are of this proxy [host].

    python3 -I apps/demo-www/dev-entry.py /tmp/demo-local/env [PORT=8799]

Apps on the stand: demo-www (www is reserved there; WWW_APP), wall, run-js → sbx-js, run-python → sbx-python, lean <id> → lean-<id>,
verus <id> → verus-<id>.
"""
import hashlib, hmac, json, os, secrets, sys, time, urllib.error, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

env = dict(l.strip().split("=", 1) for l in open(sys.argv[1]) if "=" in l)
UP, DOMAIN = env["DEMO_URL"], env["DEMO_DOMAIN"]
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 8799
NODE_SECRET = secrets.token_bytes(32)  # per run of this proxy, like the node's per-boot secret
APP = {"js": "sbx-js", "python": "sbx-python"}
WWW = os.environ.get("WWW_APP", "demo-www")  # "www" is a reserved name on spark-serve
LIMITS = "cpu_ms=50 wall_ms=5000 mem_mb=128 out_kb=64"
MESSAGES = {"cpu_limit": "Stopped: your code used up its CPU time (50 ms).",
            "wall_limit": "Stopped: your code ran longer than 5 s.",
            "memory_limit": "Stopped: your code used more than its memory (128 MB)."}


def upstream(app, method, path, body=None, headers=None):
    req = urllib.request.Request(UP + path, data=body, method=method, headers={"Host": f"{app}.{DOMAIN}", **(headers or {})})
    try:
        r = urllib.request.urlopen(req, timeout=30)
        return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


class H(BaseHTTPRequestHandler):
    def send(self, code, body, ctype, extra=()):
        self.send_response(code)
        self.send_header("content-type", ctype)
        self.send_header("content-length", str(len(body)))
        self.send_header("x-dev-entry", "1")
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def proxy(self, app):
        n = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(n) if n else None
        hdr = {"content-type": self.headers.get("content-type", "")}
        # The browser's word on where a request comes from, as the node passes it. This proxy's own origin
        # (http://127.0.0.1:PORT) stands for the node's https://D: the apps compare it with their host.
        for k in ("origin", "sec-fetch-site"):
            if self.headers.get(k) is not None:
                hdr[k] = self.headers[k]
        if hdr.get("origin") == f"http://127.0.0.1:{PORT}":
            hdr["origin"] = f"https://{DOMAIN}"
        if app == "wall":
            hdr["x-demo-client"] = hmac.new(NODE_SECRET, self.client_address[0].encode(), hashlib.sha256).hexdigest()
        code, h, data = upstream(app, self.command, self.path, body, hdr)
        self.send(code, data, h.get("content-type", h.get("Content-Type", "text/plain")))

    def run(self):
        t0 = time.perf_counter()
        raw = self.rfile.read(int(self.headers.get("content-length") or 0))
        run_id = secrets.token_hex(8)
        try:
            req = json.loads(raw)
            lang = req["lang"]
        except Exception:
            return self.answer(400, {"status": "refused", "error": "bad_request", "message": "Send JSON {lang, code}."}, t0)
        if lang in APP:
            app, payload = APP[lang], str(req.get("code", "")).encode()
            if len(payload) > 65536:
                return self.answer(413, {"status": "refused", "error": "code_too_large",
                                         "message": f"Code is limited to 65536 bytes; yours is {len(payload)}."}, t0)
        elif lang in ("lean", "verus") and isinstance(req.get("example"), str) and req["example"].isalnum():
            app, payload = f"{lang}-{req['example']}", str(req.get("input", "")).encode()[:4096]
        else:
            return self.answer(400, {"status": "refused", "error": "bad_lang", "message": "Unknown language or example."}, t0)
        t1 = time.perf_counter()
        code, _, data = upstream(app, "POST", "/run", payload,
                                 {"content-type": "text/plain; charset=utf-8", "x-demo-run": run_id, "x-demo-limits": LIMITS})
        t2 = time.perf_counter()
        cell_us = round((t2 - t1) * 1e6)
        try:
            out = json.loads(data)
        except Exception:
            out = None
        base = {"run": run_id, "lang": lang}
        if code == 200 and isinstance(out, dict):
            res = {**base, "status": "ok", "output": out}
        elif isinstance(out, dict) and out.get("error") in MESSAGES:
            res = {**base, "status": "limit", "error": out["error"], "message": MESSAGES[out["error"]]}
        else:
            res = {**base, "status": "failed", "error": "runner", "message": "The runner did not answer properly."}
        runner = (out or {}).get("phases_us") if code == 200 and isinstance(out, dict) else None
        return self.answer(200 if res["status"] in ("ok", "limit") else 502, res, t0, cell_us, runner)

    def answer(self, code, res, t0, cell_us=None, runner=None):
        total_us = round((time.perf_counter() - t0) * 1e6)
        steps = []
        if cell_us is not None:
            steps = [{"name": "edge", "us": total_us - cell_us, "where": "edge"}, {"name": "cell", "us": cell_us, "where": "cell"}]
        res["trace"] = {"clock": "host (dev entry)", "steps": steps, "total_us": total_us, **({"runner": runner} if runner else {})}
        st = ", ".join(f"{s['name']};dur={s['us'] / 1000:.2f}" for s in steps + [{"name": "total", "us": total_us}])
        self.send(code, json.dumps(res).encode(), "application/json", [("server-timing", st)])

    def do_POST(self):
        if self.path == "/run":
            return self.run()
        self.route()

    def do_GET(self):
        self.route()

    def route(self):
        self.proxy("wall" if self.path == "/wall" or self.path.startswith("/wall/") else WWW)

    def log_message(self, *a):
        pass


print(f"dev entry on 127.0.0.1:{PORT} → {UP} (*.{DOMAIN})", flush=True)
ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
