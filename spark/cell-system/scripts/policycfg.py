#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""Packs the guardian PD's `.fnd_policy_config` (crates/uno-guardian-pd/src/data.rs PolicyConfig, 128 bytes):
the tickets' root public key and the policy module's limits. Nothing here is secret (the key is public).

  policycfg.py <root-pubkey-hex | @file> [required=1|0] [spaces=N] [memory_mib=N] > out.data
  policycfg.py --check            # prints the layout

@file: a file whose first non-comment line is the hex key, or `FND_ROOT_PUBKEY=<hex>` (uno-ticket keygen,
host N's .env). The ELF gets it with: llvm-objcopy --update-section .fnd_policy_config=out.data guardian.elf
"""
import struct, sys

MAGIC = b"FNDPOLICYCF1"
FMT = "<12sIII64s40x"
REQUIRED = 1


def read_key(arg):
    if not arg.startswith("@"):
        return arg.strip()
    with open(arg[1:]) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" in line:
                k, _, v = line.partition("=")
                if k.strip() != "FND_ROOT_PUBKEY":
                    continue
                line = v.strip().strip('"').strip("'")
            return line
    sys.exit(f"{arg[1:]}: no key in it")


def main():
    if len(sys.argv) >= 2 and sys.argv[1] == "--check":
        print(f"size {struct.calcsize(FMT)}: magic 0, flags 12, max_spaces 16, max_memory_mib 20, root_hex 24 (64), pad 88 (40)")
        return
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    key = read_key(sys.argv[1]).lower()
    if len(key) != 64 or any(c not in "0123456789abcdef" for c in key):
        sys.exit("root key: 64 hex characters (ed25519 public key, `uno-ticket keygen`)")
    opts = dict(a.split("=", 1) for a in sys.argv[2:])
    for k in opts:
        if k not in ("required", "spaces", "memory_mib"):
            sys.exit(f"unknown option {k}")
    required = int(str(opts.get("required", "1")), 0)
    spaces = int(str(opts.get("spaces", "0")), 0)
    memory = int(str(opts.get("memory_mib", "0")), 0)
    if required not in (0, 1) or not (0 <= spaces < 1024) or not (0 <= memory < 4096):
        sys.exit("required=0|1, spaces<1024, memory_mib<4096")
    blob = struct.pack(FMT, MAGIC, REQUIRED if required else 0, spaces, memory, key.encode())
    assert len(blob) == 128
    sys.stdout.buffer.write(blob)


if __name__ == "__main__":
    main()
