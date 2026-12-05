#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""The outgoing fetch of the entry's requests on the seL4 node (docs/FETCH_NODE.md), checked in the emulator with
no internet: this script plays the sites the guest fetches from, on the emulator's host side (QEMU's user network
sends the guest's 10.0.2.2 to this machine's 127.0.0.1), and a resolver for them.

  fetchcheck.py ca DIR              a test CA and a certificate for *.fetch.test signed by it (DIR/ca.der: what a
                                    SPARK_FETCH_TEST=1 image trusts besides the public roots; DIR/server.pem,
                                    DIR/server.key: what the HTTPS server here serves). Kept if already there.
  fetchcheck.py client HOST:PORT [ARGS...]
                                    SPARK_EDGE_CLIENT for `spark-gw edgecheck`: with ARGS, edge/cellcheck.py with
                                    them, nothing else; without, edge/cellcheck.py's checks and then the fetch
                                    checks below, through the node's edge to `hostfns` (op `fetch`). The servers
                                    run in this process for that time only, on 127.0.0.1: DNS :53, HTTP :80,
                                    HTTPS :443 (the image's TESTS-ONLY exceptions allow exactly 10.0.2.2:80/443
                                    and the resolver 10.0.2.2). $FETCHCHECK_DIR: the DIR of `ca`. An image built
                                    with SPARK_FETCH_TEST_PORT_SHIFT=N dials each at port + N (and the resolver
                                    at 53 + N): $FETCHCHECK_PORT_SHIFT, which netcheck.py sets from the image.
                                    The apps' secrets are among the checks: `hostfns` deployed with
                                    SITE_KEY / OPEN_KEY for s.fetch.test (`spark-gw edgecheck`); the node
                                    puts them in only there, refuses other hosts, answers SecretEq/Hmac.
                                    $FETCHCHECK_SECRETS=0: without them.
                                    Large bodies last, FETCHCHECK-BIG: up to the plan's 10 MiB both
                                    ways, 16 × 4 MiB at once, a slow site and a slow cell, the limit; the
                                    fetch PD's heap from the console ($SERVECHECK_SERIAL, netcheck.py gw).
                                    $FETCHCHECK_BIG=0: without them (and edgecheck deploys no hostbig1..3).
  fetchcheck.py client HOST:PORT secrets
                                    the secrets checks alone, with the servers (edgecheck: after a new
                                    gateway session the node has the secrets again).
Exit 0 if every check passed. Under TCG the times say nothing about speed (emulator)."""
import base64
import http.client
import json
import os
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
CELLCHECK = os.path.join(HERE, "..", "edge", "cellcheck.py")
sys.path.insert(0, os.path.join(HERE, "..", "edge"))

SITE = "10.0.2.2"  # the emulator's host, as the guest sees it
NAMES = {
    "fetch.test": SITE,
    "private.fetch.test": "10.1.2.3",  # a name that resolves to a private address: refused after the lookup
    "meta.fetch.test": "169.254.169.254",  # the cloud metadata address
}


def make_ca(d):
    os.makedirs(d, exist_ok=True)
    if all(os.path.exists(os.path.join(d, f)) for f in ("ca.der", "server.pem", "server.key")):
        return 0
    run = lambda *a: subprocess.run(a, cwd=d, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)  # noqa: E731
    run("openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "ca.key")
    run("openssl", "req", "-x509", "-new", "-key", "ca.key", "-sha256", "-days", "3650", "-subj", "/CN=fetchcheck test CA",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", "ca.pem")
    run("openssl", "x509", "-in", "ca.pem", "-outform", "DER", "-out", "ca.der")
    run("openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "server.key")
    run("openssl", "req", "-new", "-key", "server.key", "-subj", "/CN=a.fetch.test", "-out", "server.csr")
    with open(os.path.join(d, "ext.cnf"), "w") as f:
        f.write("subjectAltName=DNS:*.fetch.test,DNS:fetch.test\nbasicConstraints=critical,CA:FALSE\n"
                "keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n")
    run("openssl", "x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-days", "825",
        "-sha256", "-extfile", "ext.cnf", "-out", "server.pem")
    return 0


# ------------------------------------------------------------------ the servers
SEEN = []  # what the servers saw: ("dns", name, qtype) / ("http"|"https", method, path, headers)
LOCK = threading.Lock()


# TESTS ONLY image option SPARK_FETCH_TEST_PORT_SHIFT (netcfg.py fetch_dev_shift; a stand host without root, where
# 53/80/443 are not a user's): the servers below listen at port + SHIFT, the image dials them there. netcheck.py sets
# FETCHCHECK_PORT_SHIFT from the image's netlog.json; 0 = the usual ports.
SHIFT = int(os.environ.get("FETCHCHECK_PORT_SHIFT") or 0)


def seen(*x):
    with LOCK:
        SEEN.append(x)


def resolve(name):
    name = name.lower().rstrip(".")
    if name in NAMES:
        return NAMES[name]
    if name.endswith(".fetch.test"):
        return SITE
    return None


class Dns(socketserver.BaseRequestHandler):
    def handle(self):
        q, sock = self.request
        if len(q) < 12:
            return
        qid, flags, qd = struct.unpack(">HHH", q[:6])
        if qd != 1 or flags & 0x8000:
            return
        i, labels = 12, []
        while i < len(q) and q[i]:
            labels.append(q[i + 1:i + 1 + q[i]].decode("ascii", "replace"))
            i += 1 + q[i]
        if i + 5 > len(q):
            return
        question = q[12:i + 5]
        qtype = struct.unpack(">H", q[i + 1:i + 3])[0]
        name = ".".join(labels)
        seen("dns", name, qtype)
        ip = resolve(name)
        if ip is None:
            sock.sendto(struct.pack(">HHHHHH", qid, 0x8183, 1, 0, 0, 0) + question, self.client_address)
            return
        ans = b""
        if qtype == 1:
            ans = struct.pack(">HHHIH", 0xC00C, 1, 1, 60, 4) + socket.inet_aton(ip)
        sock.sendto(struct.pack(">HHHHHH", qid, 0x8180, 1, 1 if ans else 0, 0, 0) + question + ans, self.client_address)


# Clean exit IP: `spark-gw edgecheck` seals hostpro (exit_ip DE) a route to Uno's shared address in DE,
# 10.0.2.2:80 with these credentials: the HTTP server on :80 is also that proxy (CONNECT for https, absolute
# form for http), the way a provider's is; it reaches the sites here as the guest does (*.fetch.test).
EXIT_AUTH = "Basic " + base64.b64encode(b"exit:pw-123").decode()
VIA = "1.1 fetchcheck-exit-de"


def pipe(read, sock):
    try:
        while True:
            b = read(65536)
            if not b:
                break
            sock.sendall(b)
    except OSError:
        pass
    finally:
        try:
            sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass


class Site(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    scheme = "http"

    def log_message(self, *a):
        pass

    def proxy_refuse(self, st, why):
        self.send_response(st, why)
        if st == 407:
            self.send_header("Proxy-Authenticate", 'Basic realm="exit"')
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True

    def do_CONNECT(self):
        auth = self.headers.get("proxy-authorization")
        host, _, port = self.path.rpartition(":")
        seen("proxy", "CONNECT", self.path, auth == EXIT_AUTH, dict((k.lower(), v) for k, v in self.headers.items()))
        if self.server.port != 80:
            return self.proxy_refuse(405, "not a proxy")
        if auth != EXIT_AUTH:
            return self.proxy_refuse(407, "Proxy Authentication Required")
        if resolve(host) != SITE or port not in ("443", "8443"):
            return self.proxy_refuse(403, "Forbidden")
        try:
            up = socket.create_connection(("127.0.0.1", int(port) + SHIFT), timeout=30)
        except OSError:
            return self.proxy_refuse(502, "Bad Gateway")
        self.wfile.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        t = threading.Thread(target=pipe, args=(self.rfile.read1, up), daemon=True)
        t.start()
        pipe(up.recv, self.connection)
        t.join(30)
        up.close()
        self.close_connection = True

    def proxy_http(self):
        auth = self.headers.get("proxy-authorization")
        u = urllib.parse.urlsplit(self.path)
        n = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(n) if n else b""
        seen("proxy", self.command, self.path, auth == EXIT_AUTH, dict((k.lower(), v) for k, v in self.headers.items()))
        if auth != EXIT_AUTH:
            return self.proxy_refuse(407, "Proxy Authentication Required")
        if resolve(u.hostname or "") != SITE:
            return self.proxy_refuse(403, "Forbidden")
        hdrs = {k: v for k, v in self.headers.items() if k.lower() not in ("proxy-authorization", "proxy-connection", "connection")}
        hdrs["Via"] = VIA
        try:
            c = http.client.HTTPConnection("127.0.0.1", (u.port or 80) + SHIFT, timeout=30)
            c.request(self.command, (u.path or "/") + ("?" + u.query if u.query else ""), body=body, headers=hdrs)
            r = c.getresponse()
            data = r.read()
            c.close()
        except OSError:
            return self.proxy_refuse(502, "Bad Gateway")
        self.send_response(r.status, r.reason)
        for k, v in r.getheaders():
            if k.lower() not in ("connection", "content-length", "transfer-encoding", "date", "server"):
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)
        self.close_connection = True

    def answer(self):
        if self.path.startswith("http://") and self.server.port == 80 and self.scheme == "http":
            return self.proxy_http()
        if self.path.startswith(("/fill", "/sink")):
            return self.big()
        n = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(n) if n else b""
        tls = self.connection.cipher() if hasattr(self.connection, "cipher") else None  # (name, version, bits)
        seen(self.scheme, self.command, self.path, dict((k.lower(), v) for k, v in self.headers.items()), self.server.port, tls)
        if self.path.startswith("/hang"):
            time.sleep(90)  # never answers in time: the fetch's timeout
            return
        if self.path == "/v1/chat/completions" and self.headers.get("host", "").split(":")[0] == AI_HOST:
            # the model gateway: the Spark's key, or 401 as the real one says
            try:
                req = json.loads(body)
            except ValueError:
                req = {}
            good = self.headers.get("authorization") == "Bearer " + AI_KEY
            last = ((req.get("messages") or [{}])[-1] or {}).get("content", "")
            if good and req.get("stream") is True:
                return self.ai_stream(req, last)
            out = json.dumps({"id": "node-ai", "object": "chat.completion", "model": req.get("model"),
                              "choices": [{"index": 0, "message": {"role": "assistant", "content": "node says: %s" % last}, "finish_reason": "stop"}]}
                             if good else {"error": {"message": "bad key"}}).encode()
            self.send_response(200 if good else 401)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(out)
            self.close_connection = True
            return
        if self.headers.get("host", "").split(":")[0] == UNO_HOST and self.path.startswith("/api/v1/"):
            st, out = uno_api(self.command, self.path, self.headers, body)
            out = json.dumps(out).encode()
            self.send_response(st)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(out)
            self.close_connection = True
            return
        if self.path.startswith("/echo"):
            out = json.dumps({"scheme": self.scheme, "method": self.command, "path": self.path, "body": body.decode("utf-8", "replace"),
                              "headers": dict((k.lower(), v) for k, v in self.headers.items())}).encode()
        else:
            out = ("hello over %s" % self.scheme).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(out)))
        self.send_header("X-Fetchcheck", self.scheme)
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(out)
        self.close_connection = True

    def ai_stream(self, req, last):
        """The model gateway's streamed answer (`stream: true`): server-sent events, one a word of the answer, chunked,
        `gap` s apart (`slow …`: 1.5 s), each one's time in AI_SENT; `break-mid …`: the connection ends after two
        events, without the last chunk; `flood N …`: N MiB of 4 KiB events as fast as the node takes them (a small send
        buffer: what is written is about what the node took), the bytes written so far in AI_FLOOD."""
        AI_STREAMS.append((req, dict((k.lower(), v) for k, v in self.headers.items())))
        words = last.split()
        brk, gap = words[:1] == ["break-mid"], 1.5 if words[:1] == ["slow"] else 0.2
        self.protocol_version = "HTTP/1.1"
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        try:
            if words[:1] == ["flood"]:
                self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 16 << 10)
                self.wfile.flush()
                with LOCK:
                    AI_FLOOD[last] = 0
                for e in ai_flood(last):
                    self.wfile.write(b"%x\r\n%s\r\n" % (len(e), e))
                    self.wfile.flush()
                    with LOCK:
                        AI_FLOOD[last] += len(e)
                self.wfile.write(b"0\r\n\r\n")
                return
            for i, e in enumerate(ai_events(last)):
                if brk and i == 2:
                    return
                self.wfile.write(b"%x\r\n%s\r\n" % (len(e), e))
                self.wfile.flush()
                with LOCK:
                    AI_SENT.setdefault(last, []).append(time.monotonic())
                time.sleep(gap)
            self.wfile.write(b"0\r\n\r\n")
        except OSError:
            pass  # the node gave the stream up

    def big(self):
        """Large bodies (`big_checks`): `/fill?n=N` answers N bytes of hostfns's `fill` (`&chunked=1`:
        chunked, no length; `&pace=MS`: 64 KiB every MS ms); `/sink` reads the body (`?pace=MS`: 64 KiB every MS ms,
        a slow site) and answers its length, how much of it is `fill`, and the rest (the tail)."""
        u = urllib.parse.urlsplit(self.path)
        q = dict(urllib.parse.parse_qsl(u.query))
        pace = int(q.get("pace", "0")) / 1000.0
        host = self.headers.get("host", "").split(":")[0]
        seen(self.scheme, self.command, self.path, dict((k.lower(), v) for k, v in self.headers.items()), self.server.server_address[1], None)
        self.close_connection = True
        try:
            if u.path == "/sink":
                n = int(self.headers.get("content-length") or 0)
                got = bytearray()
                while len(got) < n:
                    b = self.rfile.read(min(65536, n - len(got)))
                    if not b:
                        break
                    got += b
                    if pace:
                        time.sleep(pace)
                i = max(0, len(got) - 4096)
                ok_fill = bytes(got[:i]) == fill(i)
                while i < len(got) and got[i] == 97 + i % 26:
                    i += 1
                tail = bytes(got[i:]).decode("utf-8", "replace")
                with LOCK:
                    SINKS.append((self.scheme, self.path, host, n, len(got), i if ok_fill else -1, tail))
                out = json.dumps({"cl": n, "len": len(got), "fill": i if ok_fill else -1, "tail": tail}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(out)
                return
            n = int(q.get("n", "0"))
            chunked = q.get("chunked") == "1"
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Transfer-Encoding" if chunked else "Content-Length", "chunked" if chunked else str(n))
            self.send_header("Connection", "close")
            self.end_headers()
            at = 0
            while at < n and self.command != "HEAD":
                k = min(65536, n - at)
                piece = FILL_BLOCK[at % 26:at % 26 + k]
                self.wfile.write(b"%x\r\n%s\r\n" % (k, piece) if chunked else piece)
                at += k
                if pace:
                    time.sleep(pace)
            if chunked and self.command != "HEAD":
                self.wfile.write(b"0\r\n\r\n")
        except (OSError, ValueError):
            pass  # the node gave it up (over the limit, refused)

    do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = answer


class SiteTls(Site):
    scheme = "https"


class Threaded(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class Udp(socketserver.ThreadingUDPServer):
    daemon_threads = True
    allow_reuse_address = True


class Quiet(Threaded):
    def handle_error(self, request, client_address):
        pass  # a refused handshake (the CBC-only server) is what that check wants


def serve(d):
    """DNS :53, HTTP :80, HTTPS :443 (TLS 1.3 and 1.2, OpenSSL's choice), and two TLS-1.2-only HTTPS servers
    (OpenSSL: a TLS implementation that is not the node's): :8443 with one ECDHE + AEAD suite, :8080 with CBC
    suites only (the node must refuse it)."""
    servers = [Udp(("127.0.0.1", 53 + SHIFT), Dns), Threaded(("127.0.0.1", 80 + SHIFT), Site), Threaded(("127.0.0.1", 443 + SHIFT), SiteTls),
               Threaded(("127.0.0.1", 8443 + SHIFT), SiteTls), Quiet(("127.0.0.1", 8080 + SHIFT), SiteTls)]
    for srv in servers:
        srv.port = srv.server_address[1] - SHIFT  # the port the node's URLs name (the checks speak of it)
    for srv, ciphers in ((servers[2], None), (servers[3], "ECDHE-ECDSA-AES128-GCM-SHA256"), (servers[4], "ECDHE-ECDSA-AES128-SHA256:ECDHE-ECDSA-AES128-SHA:ECDHE-ECDSA-AES256-SHA")):
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        c.load_cert_chain(os.path.join(d, "server.pem"), os.path.join(d, "server.key"))
        if ciphers:
            c.maximum_version = ssl.TLSVersion.TLSv1_2
            c.set_ciphers(ciphers)
        srv.socket = c.wrap_socket(srv.socket, server_side=True)
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    return servers


# ------------------------------------------------------------------ the checks
def runner(addr, to=180, host="hostfns.spark.test"):
    """run(path, *ops) -> (status, results, the body's start, seconds): one request to `hostfns` through the edge."""
    import cellcheck  # edge/cellcheck.py: HTTPS to the node's edge

    def run(path, *ops):
        t0 = time.monotonic()
        print("  [fetchcheck] %s at %.1f" % (path, time.time()), flush=True)
        try:
            st, _, body = cellcheck.request(addr, host, [("POST", path, cellcheck.ops(*ops))], to)[0]
        except Exception as e:  # noqa: BLE001
            return 0, [], repr(e), time.monotonic() - t0
        try:
            res = json.loads(body).get("results", [])
        except ValueError:
            res = []
        return st, res, body[:300].decode("utf-8", "replace"), time.monotonic() - t0
    return run


def ok(r, i=0):
    return r[1][i].get("ok") if len(r[1]) > i and isinstance(r[1][i], dict) else None


def err(r, i=0):
    return r[1][i].get("err") if len(r[1]) > i and isinstance(r[1][i], dict) else None


def report(name, checks):
    for what, good, detail in checks:
        print("  %s %s%s" % ("ok  " if good else "FAIL", what, (": " + detail) if detail else ""), flush=True)
    good = all(c[1] for c in checks)
    print("%s: %s [%d/%d]" % (name, "PASS" if good else "FAIL", sum(1 for c in checks if c[1]), len(checks)), flush=True)
    return good


# The apps' secrets at the node. `spark-gw edgecheck` deploys `hostfns` with these
# besides its usual ones (TG_TOKEN, HOOK_SECRET = "s3cr3t"); the fetch PD holds them, the manager never sees
# SITE_KEY's value. Only s.fetch.test may get them.
SECRET_HOST = "s.fetch.test"
SITE_KEY = "k-site-123"
OPEN_KEY = "open-456"
HOOK_SECRET = b"s3cr3t"


def secret_checks(addr):
    """What an app's secrets do at the node's entry: (a) a placeholder becomes the value in a request to the secret's
    host; (b) to another host — refused («denied»), and no placeholder and no value reaches any other server;
    (c) a readable secret is its value in env, another one a placeholder of this call; (d) SecretEq and
    SecretHmac answer as the gateway's."""
    import hashlib
    import hmac
    import re
    run = runner(addr)
    checks = []
    n0 = len(SEEN)
    r = run("/s/env", {"op": "env", "name": "OPEN_KEY"}, {"op": "env", "name": "SITE_KEY"}, {"op": "env", "name": "NO_SUCH"})
    ph = ok(r, 1) or ""
    r2 = run("/s/env2", {"op": "env", "name": "SITE_KEY"})
    ph2 = ok(r2) or ""
    pat = re.compile(r"^__UNO_SECRET_SITE_KEY_[0-9a-f]{32}__$")
    checks.append(("secrets: a readable secret is its value in env; another is a placeholder of this call (32 hex digits), a new one each call",
                   r[0] == 200 and ok(r) == OPEN_KEY and bool(pat.match(ph)) and SITE_KEY not in ph and bool(pat.match(ph2)) and ph2 != ph
                   and ok(r, 2) is None,
                   "%d: %s; then %s" % (r[0], r[1], r2[1])))
    r = run("/s/fetch", {"op": "fetch_with_secret", "secret": "SITE_KEY", "url": "http://%s/sec/{SECRET}?q=1" % SECRET_HOST},
            {"op": "fetch_with_secret", "secret": "SITE_KEY", "url": "https://%s/sec/{SECRET}" % SECRET_HOST})
    got = [x for x in SEEN[n0:] if x[0] in ("http", "https") and x[2].startswith("/sec/")]
    checks.append(("secrets: the placeholder is the value in a request to the secret's host (http and https)",
                   r[0] == 200 and (ok(r) or {}).get("status") == 200 and (ok(r, 1) or {}).get("status") == 200
                   and sorted((x[0], x[2]) for x in got) == [("http", "/sec/%s?q=1" % SITE_KEY), ("https", "/sec/%s" % SITE_KEY)],
                   "%d: %s; the server saw %s" % (r[0], r[1], [(x[0], x[2]) for x in got])))
    r = run("/s/deny", {"op": "fetch_with_secret", "secret": "SITE_KEY", "url": "http://a.fetch.test/sec/{SECRET}"},
            {"op": "fetch_with_secret", "secret": "SITE_KEY", "url": "https://b.fetch.test/sec/{SECRET}"},
            {"op": "fetch_with_secret", "secret": "SITE_KEY", "url": "http://{SECRET}.fetch.test/"},
            {"op": "fetch_with_secret", "secret": "TG_TOKEN", "url": "http://%s/tg/{SECRET}" % SECRET_HOST})
    errs = [err(r, i) for i in range(4)]
    checks.append(("secrets: to another host «denied» — in the path, over https, a placeholder in the host name, another secret's host list",
                   r[0] == 200 and errs == ["denied"] * 4, "%d: %s" % (r[0], errs)))
    leak = []
    for x in SEEN[n0:]:
        if x[0] in ("http", "https"):
            text = x[2] + json.dumps(x[3])
            if "__UNO_SECRET_" in text.upper() or ((SITE_KEY in text or "123:ABC" in text) and x[3].get("host", "").split(":")[0] != SECRET_HOST):
                leak.append((x[0], x[2], x[3].get("host")))
        elif x[0] == "dns" and "uno_secret" in x[1].lower():
            leak.append(x)
    checks.append(("secrets: no placeholder and no value reached any other server (paths, headers, DNS names)", not leak, "%s" % leak))
    mac = hmac.new(HOOK_SECRET, b"body", hashlib.sha256).hexdigest()
    r = run("/s/ops", {"op": "secret_eq", "name": "HOOK_SECRET", "data": "s3cr3t"}, {"op": "secret_eq", "name": "HOOK_SECRET", "data": "s3cr3T"},
            {"op": "secret_eq", "name": "HOOK_SECRET", "data": "s3cr3"}, {"op": "secret_hmac", "name": "HOOK_SECRET", "data": "body"},
            {"op": "secret_eq", "name": "NO_SUCH", "data": "x"})
    checks.append(("secrets: SecretEq (equal, one byte off, shorter) and SecretHmac (HMAC-SHA256) as the gateway; an unknown name «not_found»",
                   r[0] == 200 and [ok(r, i) for i in range(4)] == [True, False, False, mac] and err(r, 4) == "not_found",
                   "%d: %s (want %s)" % (r[0], r[1], mac)))
    return checks


# env.AI at the node: `spark-gw edgecheck` gives hostfns this key for the model gateway
# https://ai.fetch.test (default model test-default); `tight` has no env.AI.
AI_HOST = "ai.fetch.test"
AI_KEY = "unollm_test_node_key"
# the streamed requests the model gateway got: (request JSON, headers); when each event of a prompt went; the bytes a
# `flood` prompt's stream has written
AI_STREAMS = []
AI_SENT = {}
AI_FLOOD = {}
# What the node's edge may hold of one stream not yet written to its client (edge/core `cells::OPEN_AHEAD` + a part
# of `spark_bmsg::OPEN_PART_MAX` + framing): its `EDGE:` line's `open_peak` stays within it.
AI_OPEN_PEAK_KIB = 132


def ai_events(last):
    """The events of the model gateway's streamed answer to `last`: a delta a word, then [DONE]."""
    ev = [("data: %s\n\n" % json.dumps({"object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {"content": w + " "}}]})).encode()
          for w in ("node says: %s" % last).split()]
    return ev + [b"data: [DONE]\n\n"]


def ai_flood(last):
    """`flood N`: N MiB of 4 KiB events."""
    n = int(last.split()[1]) << 8
    return [(b"data: %06d " % i).ljust(4094, b"x") + b"\n\n" for i in range(n)]


def ai_open(addr, host, prompt, to=120, rcvbuf=None, pause=None):
    """One streamed answer read as it comes: (status, headers, raw head, body (chunks decoded), [(time, event)],
    how it ended — "last" (the last chunk), "eof" (the connection's end without it) or the error, start time).
    rcvbuf: the socket's receive buffer (a client that stops reading stops the node's sending soon); pause: once the
    first event is in, this is called (it may sleep: nothing is read meanwhile)."""
    import cellcheck  # edge/cellcheck.py
    h, p = addr.rsplit(":", 1)
    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if rcvbuf:
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
    raw.settimeout(to)
    t0 = time.monotonic()
    status, hd, head, body, events, end = 0, {}, b"", b"", [], "no answer"
    try:
        raw.connect((h, int(p)))
        s = cellcheck.ctx().wrap_socket(raw, server_hostname=host)
        req = json.dumps({"ai_stream": prompt}).encode()
        s.sendall(("POST /a/stream HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n"
                   % (host, len(req))).encode() + req)
        buf = b""
        while b"\r\n\r\n" not in buf:
            d = s.recv(65536)
            if not d:
                raise IOError("closed before the head: %r" % buf[:200])
            buf += d
        head, buf = buf.split(b"\r\n\r\n", 1)
        lines = head.decode("latin-1").split("\r\n")
        status = int(lines[0].split(" ")[1])
        for l in lines[1:]:
            k, _, v = l.partition(":")
            hd[k.strip().lower()] = v.strip()
        chunked = hd.get("transfer-encoding", "").lower() == "chunked"
        n = None if chunked else int(hd.get("content-length", "-1"))
        part = b""  # the event being read

        def more():
            d = s.recv(65536)
            if not d:
                raise EOFError
            return d
        try:
            while True:
                if chunked:
                    while b"\r\n" not in buf:
                        buf += more()
                    line, buf = buf.split(b"\r\n", 1)
                    size = int(line.split(b";")[0], 16)
                    if size == 0:
                        while not buf.startswith(b"\r\n") and b"\r\n\r\n" not in buf:
                            buf += more()
                        end = "last"
                        break
                    while len(buf) < size + 2:
                        buf += more()
                    data, buf = buf[:size], buf[size + 2:]
                else:
                    if n is not None and n >= 0 and len(body) + len(buf) >= n:
                        data, buf = buf, b""
                        body += data
                        end = "length"
                        break
                    data, buf = buf or more(), b""
                body += data
                part += data
                while b"\n\n" in part:
                    e, part = part.split(b"\n\n", 1)
                    events.append((time.monotonic(), e + b"\n\n"))
                    if pause and len(events) == 1:
                        pause()
                        pause = None
        except (EOFError, ssl.SSLEOFError):
            end = "eof"
        s.close()
    except Exception as e:  # noqa: BLE001
        end = repr(e)
    return status, hd, head, body, events, end, t0


def edge_open_peak():
    """The node's edge: `open_peak` (KiB) of its last `EDGE:` line on the console ($SERVECHECK_SERIAL, netcheck sets
    it; one every 5 s), and its `open` counters; None without one."""
    import re
    p = os.environ.get("SERVECHECK_SERIAL")
    if not p or not os.path.isfile(p):
        return None
    last = None
    with open(p, "rb") as f:
        for l in f:
            m = re.search(rb"EDGE: .* open (\d+)/(\d+)/(\d+)/(\d+) open_peak (\d+) KiB", l)
            if m:
                last = tuple(int(x) for x in m.groups())
    return last


def ai_checks(addr):
    """env.AI of a cell at the node's entry: the node calls the model gateway itself, with the Spark's key that only
    the fetch PD holds; the app sees neither the key nor its placeholder; an app without env.AI is refused."""
    run = runner(addr)
    checks = []
    n0 = len(SEEN)
    r = run("/a/chat", {"op": "ai", "prompt": "hello from the node"})
    got = [x for x in SEEN[n0:] if x[0] == "https" and x[2] == "/v1/chat/completions"]
    msg = (((ok(r) or {}).get("choices") or [{}])[0].get("message") or {}).get("content") if isinstance(ok(r), dict) else None
    h = got[0][3] if got else {}
    checks.append(("ai: env.AI from a cell at the entry — the node's own POST to the model gateway, the answer back to the app",
                   r[0] == 200 and msg == "node says: hello from the node" and len(got) == 1, "%d: %s; gateway saw %d" % (r[0], r[1], len(got))))
    checks.append(("ai: the request as the gateway makes it — the Spark's key, X-Uno-App spark:hostfns, the default model filled in",
                   h.get("authorization") == "Bearer " + AI_KEY and h.get("x-uno-app") == "spark:hostfns" and (ok(r) or {}).get("model") == "test-default",
                   "auth %s, app %s, model %s" % ("the key" if h.get("authorization") == "Bearer " + AI_KEY else repr(h.get("authorization", ""))[:40],
                                                h.get("x-uno-app"), (ok(r) or {}).get("model") if isinstance(ok(r), dict) else None)))
    r = run("/a/env", {"op": "env", "name": "__UNO_AI"}, {"op": "env", "name": "__UNO_AI_BASE"}, {"op": "env", "name": "__UNO_AI_MODEL"},
            {"op": "fetch_with_secret", "secret": "__UNO_AI", "url": "https://%s/v1/models/{SECRET}" % AI_HOST})
    checks.append(("ai: the key, its placeholder and the gateway's URL are not the app's (env → none; the key's name in a fetch → no value)",
                   r[0] == 200 and [ok(r, i) for i in range(3)] == [None] * 3 and AI_KEY not in r[2],
                   "%d: %s" % (r[0], r[1])))
    r = runner(addr, host="tight.spark.test")("/a/off", {"op": "ai", "prompt": "x"})
    checks.append(("ai: an app without env.AI (tight) → denied, nothing sent", r[0] == 200 and err(r) == "denied", "%d: %s" % (r[0], r[1])))
    leak = [(x[0], x[2], x[3].get("host")) for x in SEEN[n0:] if x[0] in ("http", "https")
            and (AI_KEY in x[2] + json.dumps(x[3]) or "__UNO_SECRET_" in (x[2] + json.dumps(x[3])).upper())
            and not (x[2] == "/v1/chat/completions" and x[3].get("host", "").split(":")[0] == AI_HOST)]
    checks.append(("ai: the key went to the model gateway alone", not leak, "%s" % leak))
    return checks


def ai_stream_checks(addr):
    """env.AI with `stream: true` at the node's entry (docs/AI_NODE.md, docs/STREAMING.md): the cell gets the head with
    the stream's token, passes it on in its answer, and the model's events are the answer's body — as on the gateway.
    The entry passes it on as it comes: chunked, no length, each event when the model gateway sends it; a
    break mid-stream ends the connection without the last chunk; a client that stops reading holds the node's edge to
    a bounded backlog. hostfns is on Free: 2 streams at once, the third 429 `streams`."""
    host = "hostfns.spark.test"

    def stream(prompt, **kw):
        print("  [fetchcheck] ai_stream %r at %.1f" % (prompt, time.time()), flush=True)
        return ai_open(addr, host, prompt, **kw)

    checks = []
    n0 = len(AI_STREAMS)
    # (1) and (2): 9 events 1.5 s apart (12 s), read as they come
    prompt = "slow a b c d e"
    st, hd, head, body, evs, end, t0 = stream(prompt)
    want = ai_events(prompt)
    sent = AI_SENT.get(prompt, [])
    first, last = (evs[0][0], evs[-1][0]) if evs else (0, 0)
    checks.append(("ai stream: the events reach the client as the model gateway sends them — the first long before the last "
                   "(9 events 1.5 s apart: the first > 6 s before the last, and before the gateway sent its last)",
                   st == 200 and len(evs) == len(want) and last - first > 6 and len(sent) == len(want) and first < sent[-1],
                   "%d: %d events, first at %.1f s, last at %.1f s; the gateway sent %d, its last at %.1f s"
                   % (st, len(evs), first - t0, last - t0, len(sent), (sent[-1] - t0) if sent else -1)))
    raw = head.decode("latin-1").lower()
    checks.append(("ai stream: HTTP/1.1 chunked, no length, the events whole and in order, the last chunk at the end; text/event-stream, "
                   "Cache-Control no-cache, X-Accel-Buffering no, no x-uno-spark-stream",
                   st == 200 and hd.get("transfer-encoding", "").lower() == "chunked" and "content-length" not in hd and end == "last"
                   and body == b"".join(want) and hd.get("content-type", "").startswith("text/event-stream") and hd.get("cache-control") == "no-cache"
                   and hd.get("x-accel-buffering") == "no" and "x-uno-spark-stream" not in raw,
                   "%d, end %s, %d bytes of %d; %s" % (st, end, len(body), len(b"".join(want)), sorted(hd.items()))))
    got = AI_STREAMS[n0:]
    checks.append(("ai stream: the node's request as the gateway's — stream: true, the Spark's key, X-Uno-App, the default model",
                   len(got) == 1 and got[0][0].get("stream") is True and got[0][0].get("model") == "test-default" and got[0][1].get("authorization") == "Bearer " + AI_KEY
                   and got[0][1].get("x-uno-app") == "spark:hostfns", "%d requests: %s" % (len(got), [g[0] for g in got])))
    # (3) a break mid-stream
    prompt = "break-mid one two three"
    st, hd, head, body, evs, end, t0 = stream(prompt)
    want = b"".join(ai_events(prompt)[:2])
    checks.append(("ai stream: a model gateway that breaks off mid-stream — the client has 200 and the two events that came, then the "
                   "connection's end without the last chunk",
                   st == 200 and body == want and end == "eof", "%d, end %s: %r" % (st, end, body[:200])))
    # (4) three at once on Free
    got = {}

    def bg(i):
        got[i] = stream("slow a b c d", to=90)
    ts = [threading.Thread(target=bg, args=(i,), daemon=True) for i in range(3)]
    for t in ts:
        t.start()
        time.sleep(0.5)
    for t in ts:
        t.join(120)
    codes = sorted(r[0] for r in got.values())
    want = b"".join(ai_events("slow a b c d"))
    refused = [r for r in got.values() if r[0] == 429]
    checks.append(("ai stream: Free — 2 streams of the account at once, the third 429 streams with Retry-After 5 (spark-serve's)",
                   codes == [200, 200, 429] and all(r[3] == want and r[5] == "last" for r in got.values() if r[0] == 200)
                   and all(r[1].get("x-uno-spark-error") == "streams" and r[1].get("retry-after") == "5" and b'"streams"' in r[3] for r in refused),
                   "%s; %s" % (codes, [(r[0], r[5], r[3][:80]) for r in got.values()])))
    # (5) a client that stops reading a stream that comes as fast as it is taken: 7 s (the edge forgives a client a
    # pause of up to 10 s, `slow_ms`), then it reads on
    prompt = "flood 16"
    seen = {}

    def hold():
        time.sleep(6.5)
        with LOCK:
            seen["written"] = AI_FLOOD.get(prompt, 0)
        time.sleep(0.5)
    st, hd, head, body, evs, end, t0 = stream(prompt, to=300, rcvbuf=16 << 10, pause=hold)
    time.sleep(6)  # the console's next EDGE: line (every 5 s); open_peak is the most since the start
    peak = edge_open_peak()
    whole = b"".join(ai_flood(prompt))
    checks.append(("ai stream: a client that stops reading for 7 s — the edge holds at most %d KiB of a stream (EDGE: open_peak), the "
                   "model gateway is held back (under half of 16 MiB written meanwhile), then all of it comes intact" % AI_OPEN_PEAK_KIB,
                   st == 200 and end == "last" and body == whole and peak is not None and peak[4] <= AI_OPEN_PEAK_KIB
                   and seen.get("written", len(whole)) < len(whole) // 2,
                   "%d, end %s, %d of %d bytes in %.1f s; written while held %s; EDGE open/opened/ended/short, open_peak KiB: %s"
                   % (st, end, len(body), len(whole), time.monotonic() - t0, seen.get("written"), peak if peak else "no EDGE: line ($SERVECHECK_SERIAL)")))
    return checks


# env.UNO at the node: `spark-gw edgecheck` gives account 1 (hostfns, tight) this machine
# key for the Uno API https://uno.fetch.test, the gateway's default ceilings (small, 900 s, 300 s, 10 runs a minute).
UNO_HOST = "uno.fetch.test"
UNO_KEY = "uno_test_machine_key"
UNO_SEEN = []  # (method, path, headers, body as JSON)
UNO_NEXT = [101]


def uno_api(method, path, headers, body):
    """The Uno API's four routes as `spark_gw::uno_machines` calls them; 401 for any other key. Its answers carry fields
    of its own (internal_ip, host) that the app must not get."""
    try:
        req = json.loads(body) if body else None
    except ValueError:
        req = None
    h = dict((k.lower(), v) for k, v in headers.items())
    with LOCK:
        UNO_SEEN.append((method, path, h, req))
    if h.get("authorization") != "Bearer " + UNO_KEY:
        return 401, {"error": "UNAUTHORIZED"}
    parts = path.split("?")[0].strip("/").split("/")[2:]  # after api/v1
    if method == "POST" and parts == ["machines", "run"]:
        with LOCK:
            n = UNO_NEXT[0]
            UNO_NEXT[0] += 1
        base = {"box_id": n, "run_id": "r-%d" % n, "box_created": True, "internal_ip": "10.9.9.9", "instance_key": (req or {}).get("instance_key")}
        if (req or {}).get("wait_s") == 0:
            return 202, dict(base, status="running")
        return 200, dict(base, status="done", exit_code=0, stdout="ran: %s" % (req or {}).get("cmd"), duration_ms=5)
    if method == "GET" and len(parts) == 4 and parts[0] == "boxes" and parts[2] == "runs":
        return 200, {"box_id": int(parts[1]), "run_id": parts[3], "status": "done", "exit_code": 0, "stdout": "later", "internal_ip": "10.9.9.9"}
    if method == "GET" and len(parts) == 2 and parts[0] == "boxes":
        return 200, {"id": int(parts[1]), "status": "running", "ram_mb": 1024, "vcpu": 1, "host": "internal-host-7"}
    if method == "DELETE" and len(parts) == 2 and parts[0] == "boxes":
        return 200, {"ok": True}
    return 404, {"error": "NOT_FOUND"}


def uno_checks(addr):
    """env.UNO of a cell at the node's entry: the node calls the Uno API itself, with the owner's machine key that only
    the fetch PD holds; the gateway's rules (ceilings, base image, fields kept) on the node; one-off machines deleted
    after the app's answer; the app never sees the key."""
    run = runner(addr)
    checks = []
    n0 = len(UNO_SEEN)
    s0 = len(SEEN)

    def uno(path, method="POST", body=None):
        r = run(path, {"op": "fetch", "method": method, "url": "https://machines.uno.invalid" + path,
                       "headers": [["content-type", "application/json"]] if body is not None else [], "body": json.dumps(body) if body is not None else ""})
        x = ok(r) or {}
        try:
            j = json.loads(x.get("body") or "null")
        except ValueError:
            j = None
        return r, x.get("status"), j

    def deleted(mid, within):
        t = time.monotonic() + within
        while time.monotonic() < t:
            if any(m == "DELETE" and p == "/api/v1/boxes/%d" % mid for m, p, _, _ in UNO_SEEN[n0:]):
                return True
            time.sleep(0.5)
        return False

    r, st, j = uno("/v1/run", body={"cmd": "echo hi"})
    j = j if isinstance(j, dict) else {}
    got = [x for x in UNO_SEEN[n0:] if x[0] == "POST" and x[1] == "/api/v1/machines/run"]
    h, req = (got[0][2], got[0][3] or {}) if got else ({}, {})
    checks.append(("uno: env.UNO.run from a cell at the entry — the node's own POST to the Uno API, the run's answer to the app, without the API's own fields",
                   st == 200 and j.get("exit_code") == 0 and j.get("stdout") == "ran: echo hi" and isinstance(j.get("id"), int) and "internal_ip" not in j and len(got) == 1,
                   "%s %s; API saw %d" % (st, j, len(got))))
    checks.append(("uno: the request as the gateway makes it — the owner's key, X-Uno-App spark:hostfns, size micro, expires_in_s 300, wait_s inside the call",
                   h.get("authorization") == "Bearer " + UNO_KEY and h.get("x-uno-app") == "spark:hostfns" and req.get("size") == "micro"
                   and req.get("expires_in_s") == 300 and isinstance(req.get("wait_s"), int) and 1 <= req["wait_s"] <= 25 and req.get("cmd") == "echo hi",
                   "auth %s, app %s, body %s" % ("the key" if h.get("authorization") == "Bearer " + UNO_KEY else repr(h.get("authorization", ""))[:40], h.get("x-uno-app"), req)))
    one = j.get("id")
    checks.append(("uno: the one-off machine is deleted by the node right after the app's answer (DELETE /api/v1/boxes/<id>)",
                   isinstance(one, int) and deleted(one, 15), "machine %s" % one))
    r, st, j = uno("/v1/run", body={"cmd": "sleep 60", "wait_s": 0})
    j = j if isinstance(j, dict) else {}
    long_id, run_id = j.get("id"), j.get("run_id")
    early = isinstance(long_id, int) and deleted(long_id, 2)
    r2, st2, j2 = uno("/v1/machines/%s/runs/%s" % (long_id, run_id), method="GET")
    j2 = j2 if isinstance(j2, dict) else {}
    checks.append(("uno: wait_s 0 → 202 running, kept; a look at its run that sees the end → the result, then the machine deleted",
                   st == 202 and j.get("status") == "running" and not early and st2 == 200 and j2.get("stdout") == "later" and "internal_ip" not in j2
                   and deleted(long_id, 15), "%s %s; then %s %s; deleted early %s" % (st, j, st2, j2, early)))
    r, st, j = uno("/v1/run", body={"cmd": "true", "instance_key": "k1"})
    j = j if isinstance(j, dict) else {}
    named = j.get("id")
    kept = isinstance(named, int) and not deleted(named, 3)
    r2, st2, j2 = uno("/v1/machines/%s" % named, method="GET")
    r3, st3, j3 = uno("/v1/machines/%s" % named, method="DELETE")
    checks.append(("uno: a named machine (instance_key) is not deleted; get keeps the machine's fields only; stop → {id, stopped}",
                   st == 200 and kept and st2 == 200 and isinstance(j2, dict) and j2.get("ram_mb") == 1024 and "host" not in j2
                   and st3 == 200 and j3 == {"id": named, "stopped": True},
                   "%s kept %s; get %s %s; stop %s %s" % (st, kept, st2, j2, st3, j3)))
    m0 = len(UNO_SEEN)
    refused = []
    for body, want in [({"cmd": "x", "size": "large"}, (403, "size_limit")), ({"cmd": "x", "image": "7"}, (403, "image_not_allowed")),
                       ({"cmd": "x", "ram_mb": 64}, (400, "bad_request")), ({"cmd": "x", "expires_in_s": 7200}, (403, "ttl_limit"))]:
        r, st, j = uno("/v1/run", body=body)
        refused.append(((st, (j or {}).get("error") if isinstance(j, dict) else None), want))
    r, st, j = uno("/v1/nothing", body={})
    refused.append(((st, (j or {}).get("error") if isinstance(j, dict) else None), (404, "not_found")))
    checks.append(("uno: the gateway's refusals on the node — size above small, an image of the owner's, ram_mb, a lifetime above 900 s, an unknown route — and nothing sent",
                   all(a == b for a, b in refused) and len(UNO_SEEN) == m0, "%s; API saw %d" % (refused, len(UNO_SEEN) - m0)))
    r = run("/u/env", {"op": "env", "name": "__UNO_MACHINES"}, {"op": "env", "name": "__UNO_MACHINES_BASE"}, {"op": "env", "name": "__UNO_MACHINES_CAPS"},
            {"op": "fetch_with_secret", "secret": "__UNO_MACHINES", "url": "https://%s/echo/{SECRET}" % UNO_HOST})
    checks.append(("uno: the machine key, its placeholder, the API's URL and ceilings are not the app's (env → none; the key's name in a fetch → no value)",
                   r[0] == 200 and [ok(r, i) for i in range(3)] == [None] * 3 and UNO_KEY not in r[2], "%d: %s" % (r[0], r[1])))
    leak = [(x[0], x[2], x[3].get("host")) for x in SEEN[s0:] if x[0] in ("http", "https")
            and (UNO_KEY in x[2] + json.dumps(x[3]) or "__UNO_SECRET_" in (x[2] + json.dumps(x[3])).upper())
            and not (x[2].startswith("/api/v1/") and x[3].get("host", "").split(":")[0] == UNO_HOST)]
    checks.append(("uno: the key went to the Uno API alone", not leak, "%s" % leak))
    return checks


def exit_checks(addr):
    """Clean exit IP at the node: hostpro (Pro, exit_ip DE) holds the route to the shared address in DE
    the gateway sealed (the proxy on :80 here); the node's fetch goes there, the manager keeps the guard."""
    checks = []
    pro = runner(addr, host="hostpro.spark.test")
    proxied = lambda n0, what: [x for x in SEEN[n0:] if x[0] == "proxy" and what in x[2]]  # noqa: E731
    # http: absolute form to the proxy with its credentials; the site gets the request from the proxy, without them
    s0 = len(SEEN)
    r = pro("/f/exit-http", {"op": "fetch", "url": "http://a.fetch.test/echo?exit=pool", "headers": [["x-test", "3"]]})
    o = ok(r) or {}
    try:
        h = json.loads(o.get("body", "")).get("headers", {})
    except ValueError:
        h = {}
    px = proxied(s0, "exit=pool")
    checks.append(("exit_ip DE, http: through the exit proxy (absolute form, its credentials), the site saw the proxy and no credentials",
                   r[0] == 200 and o.get("status") == 200 and h.get("via") == VIA and h.get("x-test") == "3" and "proxy-authorization" not in h
                   and "x-uno-exit-ip" not in h and len(px) == 1 and px[0][1] == "GET" and px[0][3] and px[0][2].startswith("http://a.fetch.test/"),
                   "%d: %s; proxy %s" % (r[0], h, [(x[1], x[2], x[3]) for x in px])))
    # https: a CONNECT tunnel, TLS to the site inside it (the site's certificate, not the proxy's)
    s0 = len(SEEN)
    r = pro("/f/exit-https", {"op": "fetch", "method": "HEAD", "url": "https://b.fetch.test/ok?exit=tunnel"}, {"op": "fetch", "url": "https://b.fetch.test/echo?exit=tunnel"})
    o = ok(r, 1) or {}
    try:
        e = json.loads(o.get("body", ""))
    except ValueError:
        e = {}
    px = [x for x in SEEN[s0:] if x[0] == "proxy"]
    site = [x for x in SEEN[s0:] if x[0] == "https" and "exit=tunnel" in x[2]]
    checks.append(("exit_ip DE, https: HEAD and GET each through a CONNECT b.fetch.test:443 tunnel with the credentials, TLS to the site inside",
                   r[0] == 200 and (ok(r) or {}).get("status") == 200 and o.get("status") == 200 and e.get("scheme") == "https"
                   and [(x[1], x[2], x[3]) for x in px] == [("CONNECT", "b.fetch.test:443", True)] * 2 and len(site) == 2,
                   "%d: %s; proxy %s; site %d" % (r[0], r[2][:160], [(x[1], x[2], x[3]) for x in px], len(site))))
    # the shared address only reads: a POST is refused at the node, nothing to the proxy or the site
    s0 = len(SEEN)
    r = pro("/f/exit-post", {"op": "fetch", "method": "POST", "url": "http://a.fetch.test/echo?exit=post", "body": "form"})
    sent = [x for x in SEEN[s0:] if "exit=post" in str(x[2])]
    checks.append(("exit_ip DE through the shared address: a POST is refused «denied» at the node (reading only), nothing sent anywhere",
                   r[0] == 200 and err(r) == "denied" and not sent, "%d: %s; sent %d" % (r[0], r[1], len(sent))))
    # `X-Uno-Exit-IP: off` on hostpro: from the node's own address, the header not sent on
    s0 = len(SEEN)
    r = pro("/f/exit-off-pro", {"op": "fetch", "method": "POST", "url": "http://a.fetch.test/echo?exit=offpro", "body": "x", "headers": [["X-Uno-Exit-IP", "off"]]})
    got = [x for x in SEEN[s0:] if x[0] == "http" and "exit=offpro" in x[2]]
    checks.append(("exit_ip DE with X-Uno-Exit-IP: off — from the node's own address (no proxy), the header not sent on",
                   r[0] == 200 and (ok(r) or {}).get("status") == 200 and len(got) == 1 and got[0][3].get("via") is None and "x-uno-exit-ip" not in got[0][3]
                   and not proxied(s0, "exit=offpro"), "%d: %s" % (r[0], [x[3] for x in got])))
    # another country than its exit_ip: refused, nothing sent
    s0 = len(SEEN)
    r = pro("/f/exit-fr", {"op": "fetch", "url": "http://a.fetch.test/echo?exit=fr", "headers": [["X-Uno-Exit-IP", "FR"]]})
    checks.append(("exit_ip DE asking X-Uno-Exit-IP: FR — «denied» (only its own exit_ip country or off), nothing sent",
                   r[0] == 200 and err(r) == "denied" and not [x for x in SEEN[s0:] if "exit=fr" in str(x[2])], "%d: %s" % (r[0], r[1])))
    return checks


def parallel_checks(addr):
    """The manager does not wait with a cell for its fetch: while request A on hostfns
    waits for a site that never answers (the node's 25 s cap), other requests are answered at once — the same app
    (a second cell of hostfns), a quick fetch of the same app, another app (hostpro) — and A still ends «timeout»."""
    run = runner(addr)
    pro = runner(addr, host="hostpro.spark.test")
    got = {}

    def bg(key, fn, *a):
        def go():
            r = fn(*a)
            got[key] = (r, time.monotonic())
        t = threading.Thread(target=go, daemon=True)
        t.start()
        return t

    ta = bg("a", run, "/f/par-hang", {"op": "fetch", "url": "http://a.fetch.test/hang"}, {"op": "log", "msg": "after the hang"})
    time.sleep(3)  # A is in its cell, parked on its fetch
    t1 = time.monotonic()
    others = [bg("same", run, "/f/par-log", {"op": "log", "msg": "while A waits"}),
              bg("fetch", run, "/f/par-ok", {"op": "fetch", "url": "http://a.fetch.test/ok"}),
              bg("pro", pro, "/f/par-pro", {"op": "log", "msg": "another app while A waits"})]
    for t in others:
        t.join(60)
    ta.join(60)
    a, a_end = got.get("a", ((0, [], "no answer", 0), 0))
    checks = []
    for key, what, good in (("same", "the same app (a second cell of hostfns)", lambda r: ok(r) is None and len(r[1]) == 1),
                            ("fetch", "the same app's quick fetch", lambda r: (ok(r) or {}).get("status") == 200 and (ok(r) or {}).get("body") == "hello over http"),
                            ("pro", "another app (hostpro)", lambda r: ok(r) is None and len(r[1]) == 1)):
        r, end = got.get(key, ((0, [], "no answer", 0), 0))
        took, before = end - t1 if end else -1, a_end - end if end and a_end else -1
        checks.append(("while A waits for its fetch (25 s), %s answers within seconds, long before A ends" % what,
                       r[0] == 200 and good(r) and 0 <= took < 10 and before > 5, "%d in %.1f s, %.1f s before A ended: %s" % (r[0], took, before, r[2][:120])))
    checks.append(("and A itself ends with «timeout» within the node's cap, before the edge's 504 (30 s)",
                   a[0] == 200 and err(a) == "timeout" and len(a[1]) == 2 and a[3] < 30, "%d in %.1f s: %s" % (a[0], a[3], a[1])))
    return checks


# Large fetch bodies at the node: up to the plan's `body_max` (Free:
# 10 MiB) both ways, in parts — never whole in the fetch PD or the manager. `spark-gw edgecheck` deploys three more
# copies of hostfns for it (no secrets): 16 fetches at once need 16 cells, the node gives a deploy 4.
MIB = 1 << 20
BIG_APPS = ["hostfns", "hostbig1", "hostbig2", "hostbig3"]
SINKS = []  # what /sink got: (scheme, path, host, Content-Length, bytes read, bytes of `fill` (-1: not fill), tail)
FNVS = {}


def fill(n):
    """hostfns's `fill`: `n` bytes a..z over and over."""
    return (bytes(range(97, 123)) * (n // 26 + 1))[:n]


FILL_BLOCK = fill(65536 + 26)  # any 64 KiB of `fill` is a slice of it from (offset % 26)


def fill_fnv(n):
    """FNV-1a 64 of `fill(n)`, as hostfns's `fnv` (hex)."""
    if n not in FNVS:
        h = 0xcbf29ce484222325
        for x in fill(n):
            h = ((h ^ x) * 0x100000001b3) & 0xFFFFFFFFFFFFFFFF
        FNVS[n] = "%016x" % h
    return FNVS[n]


def fetch_status():
    """The fetch PD's status lines on the console ($SERVECHECK_SERIAL, netcheck.py gw): [(heap KiB, bigs, ups,
    up_starts, up_parts)], in order; None without a console."""
    import re
    path = os.environ.get("SERVECHECK_SERIAL", "")
    if not path or not os.path.isfile(path):
        return None
    pat = re.compile(r"FETCH: \d+ s: .*? heap (\d+) KiB, .*? bigs (\d+) ups (\d+) up_starts (\d+) up_parts (\d+)")
    with open(path, "rb") as f:
        text = f.read().decode("utf-8", "replace")
    return [tuple(int(x) for x in m.groups()) for m in pat.finditer(text)]


def big_checks(addr):
    """16 downloads of 4 MiB at once (the PD's heap stays within its budget); 8 MiB down (http, https chunked) and up
    (once without secrets, twice with them) with checksums; a slow site taking an upload; a slow cell reading a
    download; the plan's limit (10 MiB) passes and one byte more is «too_large» as at the gateway, nothing sent; a
    secret's placeholder in a large body is its value at its host and «denied» elsewhere."""
    run = {a: runner(addr, host="%s.spark.test" % a) for a in BIG_APPS}
    checks = []
    console = fetch_status() is not None

    def settle():
        # the PD writes its line every 5 s if something changed, the manager copies it to its console
        time.sleep(7)
        lines = fetch_status() or []
        return lines, max([x[0] for x in lines] or [0])

    def fetched(r, i, n, f=None):
        x = ok(r, i) or {}
        return x.get("status") == 200 and x.get("len") == n and x.get("fnv") == (f or fill_fnv(n))

    def sunk(r, i, n, tail):
        x = ok(r, i) or {}
        try:
            s = json.loads(x.get("head") or "")
        except ValueError:
            return False, x
        return x.get("status") == 200 and s == {"cl": n + len(tail), "len": n + len(tail), "fill": n, "tail": tail}, s

    def parallel(jobs):
        out, th = {}, []
        for k, (app, path, ops) in jobs.items():
            def go(k=k, app=app, path=path, ops=ops):
                t0 = time.monotonic()
                out[k] = (run[app](path, *ops), t0, time.monotonic())
            th.append(threading.Thread(target=go, daemon=True))
        for t in th:
            t.start()
        for t in th:
            t.join(120)
        return out

    fill_fnv(4 * MIB), fill_fnv(8 * MIB), fill_fnv(10 * MIB)
    lines0, h0 = settle()

    # a slow cell: three cells of hostfns burn CPU while the fourth takes an 8 MiB download from a fast site; the
    # PD may not read ahead of the cell (its heap does not grow by the body)
    got = parallel(dict([("dl", ("hostfns", "/big/slow-cell", [{"op": "fetch_fill", "url": "http://a.fetch.test/fill?n=%d" % (8 * MIB)}]))]
                        + [("burn%d" % i, ("hostfns", "/big/burn%d" % i, [{"op": "burn", "n": 100000000}])) for i in range(3)]))
    lines1, h1 = settle()
    r, t0, t1 = got.get("dl", ((0, [], "no answer", 0), 0, 0))
    burns = ["%d in %.1f s" % (got[k][0][0], got[k][2] - got[k][1]) for k in sorted(got) if k.startswith("burn")]
    checks.append(("a slow cell (3 cells of its app burn CPU beside it) takes an 8 MiB download intact (FNV); the PD's heap grows by less than half of it",
                   r[0] == 200 and fetched(r, 0, 8 * MIB) and console and h1 - h0 < 4096,
                   "%d in %.1f s: %s; burners %s; heap %d → %d KiB" % (r[0], t1 - t0, str(ok(r))[:120], burns, h0, h1) if console else "no console ($SERVECHECK_SERIAL)"))

    # 16 at once: 4 cells in each of 4 apps, 4 MiB each from a site that paces them (64 KiB every 40 ms), so they overlap
    jobs = {i: (BIG_APPS[i % 4], "/big/par%d" % i, [{"op": "fetch_fill", "url": "http://a.fetch.test/fill?n=%d&pace=40" % (4 * MIB)}]) for i in range(16)}
    got = parallel(jobs)
    lines2, h2 = settle()
    good = [i for i in range(16) if i in got and got[i][0][0] == 200 and fetched(got[i][0], 0, 4 * MIB)]
    spans = [(got[i][1], got[i][2]) for i in got]
    overlap = max([sum(1 for a, b in spans if a <= t < b) for t, _ in spans] or [0])
    bigs = max([x[1] for x in lines2[len(lines1):]] or [0])
    bad = ["%d: %d %s" % (i, got[i][0][0], str(got[i][0][1])[:80]) for i in sorted(got) if i not in good]
    checks.append(("16 downloads of 4 MiB at once (4 apps × 4 cells), all intact (length, FNV), overlapping",
                   len(good) == 16 and overlap >= 12, "%d/16 intact, up to %d at once, %.1f s in all; %s" % (len(good), overlap, max([b for _, b in spans] or [0]) - min([a for a, _ in spans] or [0]), bad[:3])))
    checks.append(("and the fetch PD's heap stays within its budget: grew by < 16 MiB for them (whole bodies: 64 MiB), at most 58 MiB in all",
                   console and h2 - h1 < 16384 and h2 <= 58 * 1024, "heap %d → %d KiB, up to %d large answers in the PD at once" % (h1, h2, bigs) if console else "no console ($SERVECHECK_SERIAL)"))

    # 8 MiB down: plain with a length, TLS chunked; then up: without secrets (hostbig1, once) and with them (hostfns:
    # read twice, the PD counts its placeholders first)
    r = run["hostfns"]("/big/down", {"op": "fetch_fill", "url": "http://a.fetch.test/fill?n=%d" % (8 * MIB)},
                       {"op": "fetch_fill", "url": "https://b.fetch.test/fill?n=%d&chunked=1" % (8 * MIB)})
    checks.append(("8 MiB downloads intact (length, FNV): http with Content-Length, https chunked",
                   r[0] == 200 and fetched(r, 0, 8 * MIB) and fetched(r, 1, 8 * MIB), "%d in %.1f s: %s" % (r[0], r[3], [str(ok(r, i))[:100] for i in range(2)] if r[1] else r[2][:200])))
    r1 = run["hostbig1"]("/big/up", {"op": "fetch_fill", "url": "http://a.fetch.test/sink?tag=up1", "len": 8 * MIB, "tail": "|end-1"})
    r2 = run["hostfns"]("/big/up-sec", {"op": "fetch_fill", "url": "https://c.fetch.test/sink?tag=up2", "len": 8 * MIB, "tail": "|end-2"})
    (g1, s1), (g2, s2) = sunk(r1, 0, 8 * MIB, "|end-1"), sunk(r2, 0, 8 * MIB, "|end-2")
    checks.append(("8 MiB uploads arrive intact (Content-Length, every byte): http from an app without secrets, https from one with them",
                   r1[0] == 200 and g1 and r2[0] == 200 and g2, "%d in %.1f s: %s; %d in %.1f s: %s" % (r1[0], r1[3], s1, r2[0], r2[3], s2)))

    # a slow site: it reads 64 KiB every 50 ms, the cell's parts wait for it
    r = run["hostbig2"]("/big/up-slow", {"op": "fetch_fill", "url": "http://a.fetch.test/sink?tag=slow&pace=50", "len": 4 * MIB, "tail": "|slow"})
    g, s = sunk(r, 0, 4 * MIB, "|slow")
    lines3, h3 = settle()
    checks.append(("a slow site (64 KiB per 50 ms) takes a 4 MiB upload intact, as slowly as it reads; the PD's heap does not grow by it",
                   r[0] == 200 and g and r[3] >= 3 and console and h3 - h2 < 2048, "%d in %.1f s: %s; heap %d → %d KiB" % (r[0], r[3], s, h2, h3)))

    # the plan's limit (Free: 10 MiB), as at the gateway: the limit itself passes, a byte more is «too_large» either way
    n0 = len(SINKS)
    r = run["hostfns"]("/big/limit", {"op": "fetch_fill", "url": "http://a.fetch.test/fill?n=%d" % (10 * MIB)},
                       {"op": "fetch_fill", "url": "http://a.fetch.test/fill?n=%d" % (10 * MIB + 1)},
                       {"op": "fetch_fill", "url": "https://b.fetch.test/fill?n=%d&chunked=1" % (11 * MIB)},
                       {"op": "fetch_fill", "url": "http://a.fetch.test/sink?tag=over", "len": 10 * MIB + 1})
    over = [x for x in SINKS[n0:] if "tag=over" in x[1]]
    checks.append(("the plan's limit (10 MiB) as at the gateway: a 10 MiB answer passes; 10 MiB + 1 (length), 11 MiB (chunked, https) and a 10 MiB + 1 upload «too_large»; nothing of that upload reached the site",
                   r[0] == 200 and fetched(r, 0, 10 * MIB) and [err(r, i) for i in (1, 2, 3)] == ["too_large"] * 3 and not over,
                   "%d in %.1f s: %s; %s; the site got %s" % (r[0], r[3], str(ok(r))[:100], [err(r, i) for i in (1, 2, 3)], over)))

    # a secret's placeholder at the end of a 2 MiB body (in parts): its value at its host, «denied» elsewhere, nothing sent
    n0 = len(SINKS)
    r = run["hostfns"]("/big/secret", {"op": "fetch_fill", "url": "http://%s/sink?tag=sec" % SECRET_HOST, "len": 2 * MIB, "tail_env": "SITE_KEY"},
                       {"op": "fetch_fill", "url": "http://a.fetch.test/sink?tag=secdeny", "len": 2 * MIB, "tail_env": "SITE_KEY"})
    g, s = sunk(r, 0, 2 * MIB, SITE_KEY)
    deny = [x for x in SINKS[n0:] if "tag=secdeny" in x[1]]
    checks.append(("a secret's placeholder at the end of a 2 MiB body: its value at its host (Content-Length counted with it); to another host «denied», nothing sent",
                   r[0] == 200 and g and err(r, 1) == "denied" and not deny, "%d: %s; %s; the other host got %s" % (r[0], s, err(r, 1), deny)))

    lines4, h4 = settle()
    last = lines4[-1] if lines4 else None
    checks.append(("the fetch PD's status: request bodies in parts (up_starts, up_parts), at most 58 MiB of heap",
                   bool(last) and last[3] >= 4 and last[4] > last[3] and h4 <= 58 * 1024,
                   "heap peak %d KiB; last line: bigs %s ups %s up_starts %s up_parts %s" % ((h4,) + (last[1:] if last else ("?",) * 4))))
    return checks


def fetch_checks(addr):
    run = runner(addr)
    checks = []

    # http, a name through the resolver, a body and a header there and back, the app's mark
    r = run("/f/http", {"op": "fetch", "method": "POST", "url": "http://a.fetch.test/echo?q=1", "body": "ping", "headers": [["x-test", "1"]]})
    o = ok(r) or {}
    try:
        e = json.loads(o.get("body", ""))
    except ValueError:
        e = {}
    h = e.get("headers", {})
    checks.append(("http: a name through the node's resolver, POST with a body and a header, the answer back to the cell",
                   r[0] == 200 and o.get("status") == 200 and e.get("method") == "POST" and e.get("body") == "ping" and e.get("path") == "/echo?q=1"
                   and h.get("x-test") == "1" and h.get("host", "").startswith("a.fetch.test"),
                   "%d in %.1f s: %s" % (r[0], r[3], r[2][:200])))
    checks.append(("the request carries the app's mark (X-Uno-Spark: hostfns)", h.get("x-uno-spark") == "hostfns", "x-uno-spark=%r" % h.get("x-uno-spark")))

    # Clean exit IP on hostfns (no exit_ip): `X-Uno-Exit-IP: off` is taken out and the request goes;
    # a country it has no route for is refused with «denied», nothing sent from the node's own address
    r = run("/f/exit-off", {"op": "fetch", "method": "POST", "url": "http://a.fetch.test/echo?exit=off", "body": "x", "headers": [["X-Uno-Exit-IP", "off"], ["x-test", "2"]]})
    o = ok(r) or {}
    try:
        h = json.loads(o.get("body", "")).get("headers", {})
    except ValueError:
        h = {}
    checks.append(("X-Uno-Exit-IP: off — the request goes from the node, the header is not sent on",
                   r[0] == 200 and o.get("status") == 200 and h.get("x-test") == "2" and "x-uno-exit-ip" not in h, "%d: %s" % (r[0], h)))
    s0 = len(SEEN)
    r = run("/f/exit-de", {"op": "fetch", "url": "http://a.fetch.test/echo?exit=de", "headers": [["X-Uno-Exit-IP", "de"]]})
    sent = [x for x in SEEN[s0:] if x[0] in ("http", "https") and "exit=de" in x[2]]
    checks.append(("X-Uno-Exit-IP: DE on an app without exit_ip — «denied» (no route sealed for it), nothing reached the site",
                   r[0] == 200 and err(r) == "denied" and not sent, "%d: %s; sent %d" % (r[0], r[1], len(sent))))
    checks += exit_checks(addr)

    # https: TLS to the site with a certificate from the test CA the image trusts, the clock from the gateway
    r = run("/f/https", {"op": "fetch", "url": "https://b.fetch.test/ok"})
    o = ok(r) or {}
    checks.append(("https: TLS (the test CA, certificate time checked against the gateway's clock), 200 and the body",
                   r[0] == 200 and o.get("status") == 200 and o.get("body") == "hello over https", "%d in %.1f s: %s" % (r[0], r[3], r[2][:200])))

    # TLS 1.2: a server that speaks only 1.2 with one ECDHE + AEAD suite answers;
    # one that offers CBC suites only is refused and gets no request
    r = run("/f/tls12", {"op": "fetch", "method": "POST", "url": "https://t12.fetch.test:8443/echo", "body": "x" * 30000},
            {"op": "fetch", "url": "https://cbc.fetch.test:8080/ok"})
    o = ok(r) or {}
    try:
        e = json.loads(o.get("body", ""))
    except ValueError:
        e = {}
    used = [s[5] for s in SEEN if s[0] == "https" and s[4] == 8443]
    checks.append(("https to a TLS-1.2-only server (OpenSSL, ECDHE-ECDSA-AES128-GCM-SHA256), a 30 KB body there and back",
                   r[0] == 200 and o.get("status") == 200 and e.get("body") == "x" * 30000 and bool(used) and used[-1][1] == "TLSv1.2",
                   "%d in %.1f s: server saw %s; %s" % (r[0], r[3], used[-1:] if used else None, r[2][:160])))
    cbc = [s for s in SEEN if s[0] == "https" and s[4] == 8080]
    checks.append(("a server with CBC suites only (TLS 1.2): refused, no request reached it", r[0] == 200 and err(r, 1) == "unavailable" and not cbc,
                   "%s; %d requests there" % (r[1][1:], len(cbc))))

    # private destinations: refused (Denied), by name after the lookup and by address before any packet
    deny = [("http://private.fetch.test/", "a name that resolves to 10.1.2.3"), ("http://meta.fetch.test/latest/", "a name that resolves to 169.254.169.254"),
            ("http://192.168.1.1/", "the address 192.168.1.1"), ("http://169.254.169.254/latest/meta-data/", "the metadata address"),
            ("http://10.0.2.3/", "the emulator's resolver address (private, no test exception)"), ("http://127.0.0.1/", "loopback")]
    r = run("/f/deny", *[{"op": "fetch", "url": u} for u, _ in deny])
    errs = [err(r, i) for i in range(len(deny))]
    checks.append(("private destinations are refused with «denied»: " + "; ".join(w for _, w in deny),
                   r[0] == 200 and errs == ["denied"] * len(deny), "%d: %s" % (r[0], errs)))
    hits = [s for s in SEEN if s[0] in ("http", "https") and s[2].startswith("/latest")]
    checks.append(("nothing refused reached a server here", not hits, "%d hits" % len(hits)))

    # a name the resolver does not know
    r = run("/f/nx", {"op": "fetch", "url": "http://nosuch.example.invalid/"})
    checks.append(("a name that does not exist: an error to the cell, not a hang", r[0] == 200 and err(r) in ("unavailable", "not_found"), "%d in %.1f s: %s" % (r[0], r[3], r[1])))

    # the per-call limit of subrequests (the Free plan's 50): the 51st fetch of one request is refused
    r = run("/f/limit", *([{"op": "fetch", "url": "not a url"}] * 50 + [{"op": "fetch", "url": "http://a.fetch.test/ok"}]))
    errs = [err(r, i) for i in range(len(r[1]))]
    checks.append(("51 fetches in one request: the first 50 go to the fetch PD (here refused there: «bad_arg»), the 51st «limit»",
                   r[0] == 200 and errs[:50] == ["bad_arg"] * 50 and errs[50:] == ["limit"], "%d in %.1f s: %s" % (r[0], r[3], errs[48:])))

    # a paid plan's limit (Pro: 1000 a call), from the deploy's policy: the 51st is not «limit»; hostpro
    # also has exit_ip DE: all 51 go out through its exit address (the shared one: GET, one at a time)
    pro = runner(addr, host="hostpro.spark.test")
    s0 = len(SEEN)
    r = pro("/f/limit-pro", *([{"op": "fetch", "url": "http://a.fetch.test/echo?pro=1"}] * 51))
    oks = [(ok(r, i) or {}).get("status") for i in range(len(r[1]))]
    sent = [x for x in SEEN[s0:] if x[0] in ("http", "https") and "pro=1" in x[2]]
    direct = [x for x in sent if x[3].get("via") != VIA]
    checks.append(("the same 51 on a Pro deploy with exit_ip DE: none «limit» (its plan's 1000 a call), all 200 through its exit address, none from the node's own",
                   r[0] == 200 and oks == [200] * 51 and len(sent) == 51 and not direct,
                   "%d in %.1f s: %s; at the site %d, direct %d" % (r[0], r[3], [err(r, i) or o for i, o in enumerate(oks)][48:], len(sent), len(direct))))

    # a site that never answers: the fetch's timeout (the node's cap, below the edge's 504), then the next request works
    r = run("/f/hang", {"op": "fetch", "url": "http://a.fetch.test/hang"}, {"op": "log", "msg": "after the hang"})
    checks.append(("a site that never answers: «timeout» within the node's cap (25 s), before the edge's 504 (30 s); the request goes on",
                   r[0] == 200 and err(r) == "timeout" and ok(r, 1) is None and len(r[1]) == 2 and r[3] < 30, "%d in %.1f s: %s %s" % (r[0], r[3], r[1], r[2][:200])))
    r = run("/f/again", {"op": "fetch", "url": "https://c.fetch.test/ok"})
    checks.append(("and right after it https answers again", r[0] == 200 and (ok(r) or {}).get("status") == 200, "%d in %.1f s: %s" % (r[0], r[3], r[2][:120])))
    checks += parallel_checks(addr)

    names = sorted(set(s[1] for s in SEEN if s[0] == "dns"))
    checks.append(("the node asked this resolver (10.0.2.2:53) for the names", "a.fetch.test" in names and "private.fetch.test" in names, "%s" % names))
    if os.environ.get("FETCHCHECK_SECRETS", "1") != "0":
        checks += secret_checks(addr)
    return report("FETCHCHECK", checks)


def client(argv):
    addr, rest = argv[0], argv[1:]
    d = os.environ.get("FETCHCHECK_DIR", "")
    # The CA of the certificate the node serves now: after edgecheck's `cert` step it is that step's new CA. The
    # gateway tells the later steps so only with ACME (SPARK_ACME_ROOT); without, this wrapper remembers it.
    now_ca = os.path.join(d, "node-ca-now.der") if d else ""
    if rest and rest[0] == "secrets":
        # the apps' secrets again (after a new gateway session: `spark-gw edgecheck`), with the servers
        if not d or not os.path.exists(os.path.join(d, "server.pem")):
            print("FETCHCHECK-SECRETS: FAIL [FETCHCHECK_DIR=%r has no server.pem]" % d, flush=True)
            return 1
        if now_ca and os.path.exists(now_ca) and not os.environ.get("CELLCHECK_CA"):
            os.environ["CELLCHECK_CA"] = now_ca
        servers = serve(d)
        try:
            good = report("FETCHCHECK-SECRETS", secret_checks(addr))
            good = report("FETCHCHECK-AI", ai_checks(addr)) and good
            good = report("FETCHCHECK-UNO", uno_checks(addr)) and good
        finally:
            for s in servers:
                s.shutdown()
                s.server_close()
        return 0 if good else 1
    if rest:
        env = dict(os.environ)
        if now_ca and os.path.exists(now_ca) and not env.get("CELLCHECK_CA"):
            env["CELLCHECK_CA"] = now_ca
        rc = subprocess.call([sys.executable, "-I", CELLCHECK, addr] + rest, env=env)
        if rc == 0 and rest[0] == "cert" and len(rest) >= 2 and now_ca:
            with open(rest[1], "rb") as f, open(now_ca, "wb") as g:
                g.write(f.read())
        return rc
    if now_ca and os.path.exists(now_ca):
        os.remove(now_ca)  # a new run: the node serves its built-in test certificate again
    if not d or not os.path.exists(os.path.join(d, "server.pem")):
        print("FETCHCHECK: FAIL [FETCHCHECK_DIR=%r has no server.pem: `fetchcheck.py ca DIR` first]" % d, flush=True)
        return 1
    servers = serve(d)
    try:
        rc = subprocess.call([sys.executable, "-I", CELLCHECK, addr])
        good = fetch_checks(addr)
        good = report("FETCHCHECK-AI", ai_checks(addr)) and good
        if os.environ.get("FETCHCHECK_AI_STREAM", "1") != "0":
            good = report("FETCHCHECK-AI-STREAM", ai_stream_checks(addr)) and good
        good = report("FETCHCHECK-UNO", uno_checks(addr)) and good
        if os.environ.get("FETCHCHECK_BIG", "1") != "0":
            good = report("FETCHCHECK-BIG", big_checks(addr)) and good
    finally:
        for s in servers:
            s.shutdown()
            s.server_close()
    return 0 if rc == 0 and good else 1


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "ca":
        sys.exit(make_ca(sys.argv[2]))
    if len(sys.argv) >= 3 and sys.argv[1] == "client":
        sys.exit(client(sys.argv[2:]))
    sys.exit(__doc__)


if __name__ == "__main__":
    main()
