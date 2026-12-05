#!/bin/bash
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# End-to-end check of uno-image-sign (docs/IMAGE_SIGNING.md §3). Everything in a temp dir; only a TEST key.
# Usage: image/tests/cli.sh <path to uno-image-sign>
set -euo pipefail
BIN=$(readlink -f "$1")
D=$(mktemp -d); trap 'rm -rf "$D"' EXIT
cd "$D"
pass=0
ok()   { "$@" >/dev/null || { echo "FAIL (should pass): $*"; exit 1; }; pass=$((pass+1)); }
no()   { if "$@" >/dev/null 2>err; then echo "FAIL (should refuse): $*"; exit 1; fi; grep -q "$WANT" err || { echo "FAIL: $* — want '$WANT', got: $(cat err)"; exit 1; }; pass=$((pass+1)); }

head -c 70001 /dev/urandom > kernel.elf; head -c 300000 /dev/urandom > system.img; printf 'x' > data.bin
ok "$BIN" keygen-test keys --label qemu-test
[ "$(stat -c %a keys/test-image.key)" = 600 ] || { echo "FAIL: key file mode"; exit 1; }
WANT="exists" no "$BIN" keygen-test keys
ok "$BIN" pack --target x86_64-uefi-laptop --version 7 --epoch 1 --build "test 1" --kernel kernel.elf --system system.img --data data.bin --out u.img
ok "$BIN" show u.img
# the second kernel for x2APIC firmware (docs/BOOT_DIAG.md): packed, shown by name
head -c 50001 /dev/urandom > kernel-x2.elf
ok "$BIN" pack --target x86_64-uefi-laptop --version 7 --epoch 1 --build "test x2" --kernel kernel.elf --system system.img --data data.bin --kernel-x2apic kernel-x2.elf --out x2.img
"$BIN" show x2.img | grep -q "kernel-x2apic" || { echo "FAIL: kernel-x2apic not shown"; exit 1; }
pass=$((pass+1))
WANT="unknown key" no "$BIN" verify --keys keys/trusted.keys --target x86_64-uefi-laptop u.img
ok "$BIN" sign-test --key keys/test-image.key --in u.img --out s.img
ok "$BIN" verify --keys keys/trusted.keys --target x86_64-uefi-laptop --min-version 7 s.img
"$BIN" verify --keys keys/trusted.keys --target x86_64-uefi-laptop s.img | grep -q "(TEST)" || { echo "FAIL: TEST not reported"; exit 1; }
WANT="another target" no "$BIN" verify --keys keys/trusted.keys --target aarch64-rpi4 s.img
WANT="older than"     no "$BIN" verify --keys keys/trusted.keys --target x86_64-uefi-laptop --min-version 8 s.img
WANT="revoked"        no "$BIN" verify --keys keys/trusted.keys --target x86_64-uefi-laptop --min-epoch 2 s.img
# one byte of the system component, one byte of the header
python3 -I - s.img <<'PY'
import sys; b=bytearray(open(sys.argv[1],'rb').read())
c=bytearray(b); c[4096*19+5]^=1; open('bad-comp.img','wb').write(c)
h=bytearray(b); h[72+16]^=1; open('bad-hdr.img','wb').write(h)
PY
WANT="hash mismatch"  no "$BIN" verify --keys keys/trusted.keys --target x86_64-uefi-laptop bad-comp.img
WANT="signature"      no "$BIN" verify --keys keys/trusted.keys --target x86_64-uefi-laptop bad-hdr.img
# the gate path: header → signature made elsewhere → attach (here the signature is taken from s.img)
ok "$BIN" header --in u.img --out h.bin
[ "$(stat -c %s h.bin)" = 384 ] || { echo "FAIL: header size"; exit 1; }
dd if=s.img of=sig.bin bs=1 skip=8 count=64 status=none
PUB=$(awk '/^ed25519/{print $2}' keys/trusted.keys)
ok "$BIN" attach --in u.img --pubkey "$PUB" --sig sig.bin --out a.img
cmp -s a.img s.img || { echo "FAIL: attach differs from sign-test"; exit 1; }
printf '\x01' | dd of=sig.bin bs=1 seek=3 conv=notrunc status=none
WANT="does not verify" no "$BIN" attach --in u.img --pubkey "$PUB" --sig sig.bin --out a2.img
[ ! -e a2.img ] || { echo "FAIL: attach wrote a bad image"; exit 1; }
# a key file not marked TEST is never loaded by sign-test
sed '1s/.*/uno-vmm-image-key-v1/' keys/test-image.key > prod-like.key
WANT="TEST image key" no "$BIN" sign-test --key prod-like.key --in u.img --out p.img
WANT="unknown flag"   no "$BIN" pack --target x --version 1 --kernel kernel.elf --system system.img --out z.img --slot A
WANT="layout"         no "$BIN" pack --target x86_64-uefi-laptop --version 1 --kernel kernel.elf --system /dev/null --out z.img
echo "uno-image-sign cli: $pass checks PASS"
