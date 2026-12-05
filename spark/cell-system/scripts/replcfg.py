#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""The guardian PD's `.fnd_repl_config` (crates/uno-guardian-pd/src/data.rs `ReplConfig`, 256 bytes): the copy's
keys and policy, packed from a key file that is never in git (the same file host N uses, `FND_REPL_KEY_FILE`:
`REPL_PSK=<64 hex>`, `REPL_NODE_KEY=<64 hex: the node's ed25519 seed>`, `REPL_KEEPER_PUB=<64 hex>`).

    python3 -I replcfg.py KEYFILE [stream=fnd-node] [policy=strict|degrade] [timeout_ms=1000] [window=4096]
                          [window_mib=64] [read_timeout_ms=10000] [backoff_max_ms=2000] [seed_timeout_ms=120000] > repl_cfg.data
    llvm-objcopy --update-section .fnd_repl_config=repl_cfg.data guardian.elf

The output holds the secrets: write it with umask 077 into the image directory (chmod go-rwx, as link.key).
`replcfg.py --check` prints the layout and exits 0 (self-test). Owner: foundation (docs/DATA_LINK.md §5.2 (2)).
"""
import re
import struct
import sys

MAGIC = b"FNDREPLCFG01"
LAYOUT = "<12sIIII32s32s32s64sIII56x"
SIZE = 256
STRICT = 1
assert struct.calcsize(LAYOUT) == SIZE


def unhex(name, s):
    s = s.strip()
    if not re.fullmatch(r"[0-9a-fA-F]{64}", s):
        sys.exit(f"replcfg: {name}: want 64 hex digits")
    return bytes.fromhex(s)


def read_keys(path):
    keys = {}
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            keys[k.strip()] = v.strip().strip('"').strip("'")
    for k in ("REPL_PSK", "REPL_NODE_KEY", "REPL_KEEPER_PUB"):
        if k not in keys:
            sys.exit(f"replcfg: {path}: {k} missing")
    return keys


def pack(keys, opts):
    stream = opts.get("stream", "fnd-node")
    if not re.fullmatch(r"[a-z0-9_-][a-z0-9._-]{0,63}", stream):
        sys.exit("replcfg: stream: lower-case letters, digits, '-', '_', '.'; up to 64; not starting with '.'")
    policy = opts.get("policy", "strict")
    if policy not in ("strict", "degrade"):
        sys.exit("replcfg: policy: strict or degrade")
    num = lambda k, d: int(str(opts.get(k, d)), 0)
    return struct.pack(
        LAYOUT, MAGIC, STRICT if policy == "strict" else 0, num("timeout_ms", 1000), num("window", 4096), num("window_mib", 64),
        unhex("REPL_PSK", keys["REPL_PSK"]), unhex("REPL_NODE_KEY", keys["REPL_NODE_KEY"]), unhex("REPL_KEEPER_PUB", keys["REPL_KEEPER_PUB"]),
        stream.encode(), num("read_timeout_ms", 10000), num("backoff_max_ms", 2000), num("seed_timeout_ms", 120000))


def unpack(data):
    f = struct.unpack(LAYOUT, data)
    return dict(magic=f[0], flags=f[1], timeout_ms=f[2], window=f[3], window_mib=f[4], psk=f[5], node_seed=f[6], keeper_pub=f[7],
                stream=f[8].split(b"\0", 1)[0].decode(), read_timeout_ms=f[9], backoff_max_ms=f[10], seed_timeout_ms=f[11])


def main(argv):
    if argv[1:] == ["--check"]:
        offs = [0, 12, 16, 20, 24, 28, 60, 92, 124, 188, 192, 196, 200]
        print(f"size {SIZE}; offsets magic {offs[0]} flags {offs[1]} timeout_ms {offs[2]} window {offs[3]} window_mib {offs[4]} psk {offs[5]} node_seed {offs[6]} keeper_pub {offs[7]} stream {offs[8]} read_timeout_ms {offs[9]} backoff_max_ms {offs[10]} seed_timeout_ms {offs[11]} pad {offs[12]}")
        return 0
    if len(argv) < 2:
        sys.exit(__doc__)
    opts = dict(a.split("=", 1) for a in argv[2:])
    sys.stdout.buffer.write(pack(read_keys(argv[1]), opts))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
