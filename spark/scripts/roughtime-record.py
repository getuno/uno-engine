#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""Records real Roughtime answers as fixtures for crates/uno-roughtime (docs/NODE_CLOCK.md «Roughtime»).

One request per server, built byte for byte as uno_roughtime::request builds it (the crate's tests check
that), sent over UDP from this machine; the request, the answer and this machine's clock around them go to
OUT/<name>.req, .resp, .t ("<sent unix us> <received unix us>"). A few UDP packets, no third-party code:

    python3 -I scripts/roughtime-record.py crates/uno-roughtime/tests/fixtures [SERVERS]

SERVERS - the image's list (cell-system/Makefile SPARK_TIME_SERVERS): name:ip:port:version:base64key,...
"""
import base64, hashlib, os, socket, struct, sys, time

DEFAULT = ("cloudflare:162.159.200.1:2003:0x8000000b:0GD7c3yP8xEc4Zl2zeuN2SlLvDVVocjsPSL8/Rl/7zg=,"
           "int08h:51.81.57.55:2002:0x8000000c:AW5uAoTSTDfG5NfY1bTh08GUnOqlRb+HVhbJ3ODJvsE=,"
           "roughtime.se:192.36.143.134:2002:0x8000000c:S3AzfZJ5CjSdkJ21ZJGbxqdYP/SoE8fXKY0+aicsehI=,"
           "txryan:149.56.214.17:2002:1:iBVjxg/1j7y1+kQUTBYdTabxCppesU/07D4PMDJk2WA=")
DRAFT11 = 0x8000000b


def tag(s):
    return struct.unpack('<I', s.encode().ljust(4, b'\0'))[0]


def message(pairs):
    pairs = sorted(pairs)
    offs, o = [], 0
    for _, v in pairs[:-1]:
        o += len(v)
        offs.append(o)
    return (struct.pack('<I', len(pairs)) + b''.join(struct.pack('<I', x) for x in offs)
            + b''.join(struct.pack('<I', t) for t, _ in pairs) + b''.join(v for _, v in pairs))


def request(version, key, nonce):
    pairs = [(tag('VER'), struct.pack('<I', version)), (tag('NONC'), nonce)]
    if version != DRAFT11:
        pairs += [(tag('TYPE'), struct.pack('<I', 0)), (tag('SRV'), hashlib.sha512(b'\xff' + key).digest()[:32])]
    bare = message(pairs + [(tag('ZZZZ'), b'')])
    m = message(pairs + [(tag('ZZZZ'), b'\0' * (1024 - 12 - len(bare)))])
    return b'ROUGHTIM' + struct.pack('<I', len(m)) + m


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    for entry in (sys.argv[2] if len(sys.argv) > 2 else DEFAULT).split(','):
        name, ip, port, ver, key = entry.split(':')
        req = request(int(ver, 0), base64.b64decode(key), os.urandom(32))
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(3)
        t0 = time.time_ns() // 1000
        s.sendto(req, (ip, int(port)))
        try:
            resp, src = s.recvfrom(2048)
        except socket.timeout:
            print('%s: no answer' % name)
            continue
        t1 = time.time_ns() // 1000
        for ext, data in (('req', req), ('resp', resp), ('t', b'%d %d\n' % (t0, t1))):
            with open(os.path.join(out, '%s.%s' % (name, ext)), 'wb') as f:
                f.write(data)
        print('%s: %d bytes from %s:%d in %d ms' % (name, len(resp), src[0], src[1], (t1 - t0) // 1000))


main()
