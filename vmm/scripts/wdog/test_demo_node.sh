#!/bin/sh
# Copyright 2026, Uno (uno-vmm)
# SPDX-License-Identifier: GPL-3.0-or-later
# uno-demo-node.sh deploy/sel4 on the node itself, as root, without touching the real /boot, /etc or grubenv:
# a 96 MiB tmpfs plays /boot/uno-demo, a temp grubenv and boot.conf. It writes the real CMOS mark byte (00 only).
# Checks: SHA256SUMS required and matched; /boot too small refused with no *.new left; a good deploy installs the
# pair, sets uno_mode=sel4 uno_tries=0 and the mark byte 00 (from a5); sel4 clears the mark too.
#   sudo sh scripts/wdog/test_demo_node.sh
set -u
HERE=$(cd "$(dirname "$0")/../../hw/demo-node" && pwd)
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }
T=$(mktemp -d /tmp/udn-test.XXXXXX)
mkdir -p "$T/boot" "$T/etc" "$T/img"
mount -t tmpfs -o size=96m udn-test "$T/boot" || exit 2
trap 'umount "$T/boot"; rm -rf "$T"' EXIT
export UNO_DEMO_DIR="$T/boot/uno-demo" UNO_DEMO_CONF_DIR="$T/etc" UNO_DEMO_GRUBENV="$T/grubenv"
grub-editenv "$T/grubenv" create
echo "UNO_DEMO_CMOS=$(cat "$HERE/cmos-index")" > "$T/etc/boot.conf"
idx=$(cat "$HERE/cmos-index")
cmos_set() { printf "\\$(printf '%03o' "$idx")" | dd of=/dev/port bs=1 seek=112 count=1 status=none; printf "\\$(printf '%03o' "$1")" | dd of=/dev/port bs=1 seek=113 count=1 status=none; }
cmos_get() { printf "\\$(printf '%03o' "$idx")" | dd of=/dev/port bs=1 seek=112 count=1 status=none; dd if=/dev/port bs=1 skip=113 count=1 status=none | od -An -tx1 | tr -d ' \n'; }
fails=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fails=$((fails + 1)); }
S="$HERE/uno-demo-node.sh"
refused() { # <what> <stderr pattern>: deploy must fail with that message
	if out=$(sh "$S" deploy "$T/img/sel4_32.elf" "$T/img/loader.img" 2>&1); then bad "$1 accepted"
	elif printf '%s' "$out" | grep -q "$2"; then ok "$1: refused"
	else bad "$1: refused for another reason: $out"; fi
}
head -c 1048576 /dev/urandom > "$T/img/sel4_32.elf"
head -c 8388608 /dev/urandom > "$T/img/loader.img"

refused "no SHA256SUMS" "no .*SHA256SUMS"
(cd "$T/img" && sha256sum sel4_32.elf > SHA256SUMS)
refused "loader.img not in SHA256SUMS" "loader.img is not in"
(cd "$T/img" && sha256sum sel4_32.elf loader.img > SHA256SUMS && printf x >> loader.img)
refused "checksum mismatch" "sha256 .* says"
[ -e "$UNO_DEMO_DIR/loader.img" ] && bad "image installed after refusal" || ok "nothing installed"

head -c 40000000 /dev/urandom > "$T/img/loader.img"
(cd "$T/img" && sha256sum sel4_32.elf loader.img > SHA256SUMS)
refused "/boot too small" "MiB free, need"
ls "$UNO_DEMO_DIR"/*.new >/dev/null 2>&1 && bad ".new files left" || ok "no .new files left"

head -c 8388608 /dev/urandom > "$T/img/loader.img"
(cd "$T/img" && sha256sum *.elf loader.img > SHA256SUMS)
cmos_set 0xa5
grub-editenv "$T/grubenv" set uno_mode=ubuntu uno_tries=3
if sh "$S" deploy "$T/img/sel4_32.elf" "$T/img/loader.img" >/dev/null 2>&1; then ok "good deploy"; else bad "good deploy refused"; fi
cmp -s "$T/img/loader.img" "$UNO_DEMO_DIR/loader.img" && cmp -s "$T/img/sel4_32.elf" "$UNO_DEMO_DIR/sel4_32.elf" && ok "pair installed" || bad "pair not installed"
[ "$(grub-editenv "$T/grubenv" list | grep '^uno_' | sort | tr '\n' ' ')" = "uno_mode=sel4 uno_tries=0 " ] && ok "grubenv sel4/0" || bad "grubenv: $(grub-editenv "$T/grubenv" list | tr '\n' ' ')"
[ "$(cmos_get)" = 00 ] && ok "deploy: CMOS a5 -> 00" || bad "deploy: CMOS reads $(cmos_get)"
cmos_set 0x5a
grub-editenv "$T/grubenv" set uno_mode=ubuntu uno_tries=3
sh "$S" sel4 >/dev/null 2>&1 && ok "sel4" || bad "sel4 refused"
[ "$(cmos_get)" = 00 ] && ok "sel4: CMOS 5a -> 00" || bad "sel4: CMOS reads $(cmos_get)"
cmos_set 0
[ "$(cmos_get)" = 00 ] || bad "CMOS left at $(cmos_get)"
[ $fails = 0 ] && echo "PASS test_demo_node" || echo "FAIL test_demo_node ($fails)"
[ $fails = 0 ]
