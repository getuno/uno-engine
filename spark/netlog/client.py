#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""Uno Spark netlog client: read the seL4 console over UDP and reset the machine remotely.

The server side is the netlog PD (netlog.c, proto.c in this directory). This side always asks and the
server only answers to the asker's address and port, so it works from behind NAT. Every request and
every reply carries an HMAC-SHA256 over a shared key; the key file is created when the image is
built (64 hex digits, mode 600) and must be copied here by hand - it is never in git.

  client.py --host 192.0.2.10 --key-file ~/netlog.key --status
  client.py --host 192.0.2.10 --key-file ~/netlog.key --follow          # like tail -f, Ctrl-C to stop
  client.py --host ... --key-file ... --follow --until 'CELLS SPIKE DONE' --timeout 600 --out run.log
  client.py --host ... --key-file ... --reset                             # read what there is, then reset
  client.py --host ... --key-file ... --no-read --reset                   # just reset

Exit status: 0 done; 1 bad arguments or key; 2 the server never answered; 3 --until did not appear
before --timeout; 4 --reset was not acknowledged, or the server kept answering after it.
Only the Python standard library.
"""
import argparse
import hashlib
import hmac
import os
import re
import secrets
import socket
import struct
import sys
import time

MAGIC = b"UNL1"
T_HELLO, T_READ, T_RESET = 1, 2, 3
S_OK, S_STALE = 0, 1
F_LINK, F_GW, F_RESETTING, F_DEADMAN = 1, 2, 4, 8
REQ_LEN, HDR_LEN, TAG_LEN, MAX_DATA = 128, 80, 32, 1024
REQ_FMT = "!4sBBHQ8s16sQH46x"       # magic type version zero req_id boot_id cookie offset max_len pad
REP_FMT = "!4sBBHQ8s16sQQQQIHH"     # magic type version status req_id boot_id cookie start end offset uptime flags len zero
assert struct.calcsize(REQ_FMT) == REQ_LEN - TAG_LEN and struct.calcsize(REP_FMT) == HDR_LEN


class NoAnswer(Exception):
    pass


class Reply:
    def __init__(self, raw):
        (self.magic, self.type, self.version, self.status, self.req_id, self.boot_id, self.cookie,
         self.log_start, self.log_end, self.offset, self.uptime_ms, self.flags, n, _) = struct.unpack(REP_FMT, raw[:HDR_LEN])
        self.data = raw[HDR_LEN:HDR_LEN + n]


class Client:
    def __init__(self, host, port, key, bind_port=0, verbose=False):
        self.addr = (host, port)
        self.key = key
        self.verbose = verbose
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("", bind_port))
        self.boot_id = bytes(8)
        self.cookie = bytes(16)
        self.sent = self.received = self.rejected = 0

    def note(self, msg):
        if self.verbose:
            sys.stderr.write("[netlog] %s\n" % msg)
            sys.stderr.flush()

    def _request(self, rtype, offset=0, max_len=0):
        req_id = secrets.randbits(64)
        body = struct.pack(REQ_FMT, MAGIC, rtype, 1, 0, req_id, self.boot_id, self.cookie, offset, max_len)
        return req_id, body + hmac.new(self.key, body, hashlib.sha256).digest()

    def _check(self, raw, rtype, req_id):
        """A reply counts only if it is well formed, authentic and answers exactly this request."""
        if len(raw) < HDR_LEN + TAG_LEN or len(raw) > HDR_LEN + MAX_DATA + TAG_LEN:
            return None
        body, tag = raw[:-TAG_LEN], raw[-TAG_LEN:]
        if not hmac.compare_digest(hmac.new(self.key, body, hashlib.sha256).digest(), tag):
            return None
        r = Reply(body)
        if r.magic != MAGIC or r.version != 1 or r.type != (rtype | 0x80) or r.req_id != req_id:
            return None
        if len(body) != HDR_LEN + len(r.data):
            return None
        return r

    def transact(self, rtype, offset=0, max_len=0, deadline=None, tries=None):
        """One request with retransmission (0.25 s, doubling to 2 s). STALE replies (the server
        rebooted or the cookie aged out) are handled here: take the new boot id and cookie and
        ask again. Raises NoAnswer when the deadline or the number of tries is used up."""
        rto, n, stale = 0.25, 0, 0
        while True:
            req_id, pkt = self._request(rtype, offset, max_len)
            self.sock.sendto(pkt, self.addr)
            self.sent += 1
            n += 1
            end = time.monotonic() + rto
            reply = None
            while reply is None:
                left = end - time.monotonic()
                if left <= 0:
                    break
                self.sock.settimeout(left)
                try:
                    raw, src = self.sock.recvfrom(4096)
                except socket.timeout:
                    break
                except OSError:      # e.g. ICMP port unreachable surfaced by the OS
                    time.sleep(min(left, 0.05))
                    continue
                reply = self._check(raw, rtype, req_id) if src[1] == self.addr[1] else None
                if reply is None:
                    self.rejected += 1
            if reply is not None:
                self.received += 1
                changed = reply.boot_id != self.boot_id
                self.boot_id, self.cookie = reply.boot_id, reply.cookie
                reply.new_boot = changed
                if reply.status == S_STALE and rtype != T_HELLO and stale < 3:
                    stale += 1
                    reply.stale_retry = True
                    if rtype == T_READ:
                        return reply   # the caller decides where to read from in a new boot
                    continue
                return reply
            if (tries is not None and n >= tries) or (deadline is not None and time.monotonic() >= deadline):
                raise NoAnswer()
            rto = min(rto * 2, 2.0)


def flags_text(f):
    return ", ".join(t for bit, t in ((F_LINK, "link up"), (F_GW, "gateway known"), (F_RESETTING, "RESETTING"),
                                      (F_DEADMAN, "dead-man timer armed")) if f & bit) or "-"


def load_key(path):
    try:
        st = os.stat(path)
        text = open(path).read().strip()
    except OSError as e:
        sys.exit("client.py: key file: %s" % e)
    if st.st_mode & 0o077:
        sys.exit("client.py: %s is readable by group or others: chmod 600 it" % path)
    if not re.fullmatch(r"[0-9a-f]{64}", text):
        sys.exit("client.py: %s is not a netlog key (64 hex digits)" % path)
    return bytes.fromhex(text)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default="127.0.0.1", help="server address (default 127.0.0.1: QEMU port forward)")
    ap.add_argument("--port", type=int, default=41100)
    ap.add_argument("--key-file", required=True)
    ap.add_argument("--bind-port", type=int, default=0, help="local UDP port (default: any)")
    ap.add_argument("--status", action="store_true", help="only ask who is there, print the state")
    ap.add_argument("--follow", action="store_true", help="keep polling for new output")
    ap.add_argument("--until", metavar="REGEX", help="stop once the log matches (implies --follow)")
    ap.add_argument("--timeout", type=float, default=None, help="give up after this many seconds overall")
    ap.add_argument("--connect-timeout", type=float, default=15.0, help="how long to wait for the first answer")
    ap.add_argument("--interval", type=float, default=0.2, help="polling interval once caught up")
    ap.add_argument("--from", dest="start", type=int, default=None, help="start at this log position (default: oldest)")
    ap.add_argument("--out", help="also append the log to this file")
    ap.add_argument("--no-read", action="store_true", help="do not read the log (with --reset)")
    ap.add_argument("--reset", action="store_true", help="after reading: reset the machine and check that it went")
    ap.add_argument("--verbose", "-v", action="store_true")
    a = ap.parse_args()
    key = load_key(a.key_file)
    c = Client(a.host, a.port, key, a.bind_port, a.verbose)
    t0 = time.monotonic()
    overall = t0 + a.timeout if a.timeout is not None else None
    first = t0 + a.connect_timeout
    if overall is not None:
        first = min(first, overall) if not (a.follow or a.until) else overall
    until = re.compile(a.until.encode()) if a.until else None
    out = open(a.out, "ab") if a.out else None
    rc = 0

    try:
        r = c.transact(T_HELLO, deadline=first)
    except NoAnswer:
        sys.stderr.write("client.py: no answer from %s:%d (%d requests sent, %d datagrams rejected)\n"
                         % (a.host, a.port, c.sent, c.rejected))
        return 2
    info = ("boot id %s, up %.1f s, log %d..%d (%d bytes), %s"
            % (r.boot_id.hex(), r.uptime_ms / 1000.0, r.log_start, r.log_end, r.log_end - r.log_start, flags_text(r.flags)))
    if a.status:
        print("netlog %s:%d: %s" % (a.host, a.port, info))
        return 0
    c.note(info)

    pos = r.log_start if a.start is None else a.start
    seen = b""            # tail kept for --until matches that span two replies
    matched = False
    try:
        while not a.no_read:
            try:
                r = c.transact(T_READ, pos, MAX_DATA, deadline=overall, tries=None if (a.follow or until) else 8)
            except NoAnswer:
                sys.stderr.write("\nclient.py: the server stopped answering at log position %d\n" % pos)
                rc = 3 if until else 2
                break
            if r.new_boot and r.status == S_STALE:
                sys.stderr.write("\n[netlog] the server rebooted (boot id %s): reading its log from the start\n" % r.boot_id.hex())
                pos, seen = r.log_start, b""
                continue
            if r.status == S_STALE:
                if overall is not None and time.monotonic() >= overall:
                    rc = 3 if until else 2
                    break
                continue          # cookie refreshed, ask again
            if r.offset > pos:
                sys.stderr.write("\n[netlog] %d bytes lost: overwritten before they were read\n" % (r.offset - pos))
            if r.data:
                sys.stdout.buffer.write(r.data)
                sys.stdout.buffer.flush()
                if out:
                    out.write(r.data)
                    out.flush()
                if until is not None:
                    seen = (seen + r.data)[-65536:]
                    if until.search(seen):
                        matched = True
            pos = r.offset + len(r.data)
            if matched and pos >= r.log_end:
                break
            if pos >= r.log_end:           # caught up
                if not (a.follow or until):
                    break
                if overall is not None and time.monotonic() >= overall:
                    rc = 3 if until else 0
                    break
                time.sleep(a.interval)
        if until is not None and not matched and rc == 0:
            rc = 3
        if rc == 3:
            sys.stderr.write("client.py: '%s' did not appear in the log within the timeout\n" % a.until)
    except KeyboardInterrupt:
        sys.stderr.write("\n")
        return 130
    c.note("read up to position %d; %d requests, %d replies, %d datagrams rejected" % (pos, c.sent, c.received, c.rejected))

    if a.reset:
        try:
            r = c.transact(T_RESET, tries=6)
        except NoAnswer:
            sys.stderr.write("client.py: RESET was not acknowledged\n")
            return 4
        if r.status != S_OK or not r.flags & F_RESETTING:
            sys.stderr.write("client.py: RESET refused (status %d, %s)\n" % (r.status, flags_text(r.flags)))
            return 4
        sys.stderr.write("[netlog] reset accepted by boot %s\n" % r.boot_id.hex())
        time.sleep(1.0)
        old = c.boot_id
        try:
            r = c.transact(T_HELLO, tries=3)
            if r.boot_id == old:
                sys.stderr.write("client.py: the server still answers with the same boot id after RESET\n")
                return 4
            sys.stderr.write("[netlog] a new boot answers already (boot id %s)\n" % r.boot_id.hex())
        except NoAnswer:
            sys.stderr.write("[netlog] the server no longer answers: reset confirmed\n")
    return rc


if __name__ == "__main__":
    sys.exit(main())
