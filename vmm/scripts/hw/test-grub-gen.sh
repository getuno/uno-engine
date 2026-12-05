#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Test hw/43_uno_vmm without root: run it on a temporary tree that plays the /boot filesystem and
# check what it prints. Needs grub-script-check (grub-common). Usage: scripts/hw/test-grub-gen.sh
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
fail() { echo "[test-grub-gen] FAIL: $*" >&2; exit 1; }

mk() { # variant, video, args
	mkdir -p "$T/boot/uno-vmm/$1"
	: > "$T/boot/uno-vmm/$1/sel4_32.elf"
	: > "$T/boot/uno-vmm/$1/loader.img"
	printf 'UNO_VIDEO=%s\nUNO_KERNEL_ARGS=%s\n' "$2" "$3" > "$T/boot/uno-vmm/$1/variant.conf"
}
mk x1-hw 1024x768x32 ''
mk g1-debug '' 'debug_port=0x3f8 console_port=0x3f8'
mk bad-video '1024x768x32; reboot' ''
mk bad-args 1024x768x32 'a=b; halt'
mk 'bad name' 1024x768x32 ''
mkdir -p "$T/boot/uno-vmm/no-files"
printf 'UNO_VMM_FALLBACK_ENTRY=ubuntu-test\n' > "$T/boot.conf"

out=$T/out.cfg
UNO_VMM_BOOT_DIR=$T/boot/uno-vmm UNO_VMM_TEST_ROOT=$T/boot UNO_VMM_CONF=$T/boot.conf \
	sh "$ROOT/hw/43_uno_vmm" > "$out" 2> "$T/err" || fail "generator exited with an error"
grub-script-check "$out" || fail "grub-script-check rejects the output"
[ "$(grep -c '^menuentry ' "$out")" = 2 ] || fail "expected exactly 2 entries, got: $(grep '^menuentry ' "$out")"
grep -q "^menuentry 'uno-vmm-x1-hw' --id 'uno-vmm-x1-hw' {" "$out" || fail "entry uno-vmm-x1-hw missing"
grep -q "^menuentry 'uno-vmm-g1-debug' --id 'uno-vmm-g1-debug' {" "$out" || fail "entry uno-vmm-g1-debug missing"
# the x1-hw entry: video before multiboot2, gfxpayload after module2, paths relative to the /boot filesystem
awk "/--id 'uno-vmm-x1-hw'/,/^}/" "$out" > "$T/x1"
grep -n -E 'insmod all_video|multiboot2 |module2 |set gfxpayload=|boot$' "$T/x1" | sed 's/^[0-9]*://; s/^[[:space:]]*//' > "$T/x1.seq"
printf '%s\n' 'insmod all_video' 'multiboot2 /uno-vmm/x1-hw/sel4_32.elf' 'module2 /uno-vmm/x1-hw/loader.img' \
	'set gfxpayload=1024x768x32' 'boot' > "$T/x1.want"
cmp -s "$T/x1.seq" "$T/x1.want" || { diff "$T/x1.want" "$T/x1.seq" || true; fail "x1-hw entry: wrong boot sequence"; }
grep -q "set fallback='ubuntu-test'" "$T/x1" || fail "fallback entry not taken from the settings file"
grep -q 'load_env next_entry' "$T/x1" || fail "one-shot guard missing"
awk "/--id 'uno-vmm-g1-debug'/,/^}/" "$out" > "$T/g1"
grep -q 'multiboot2 /uno-vmm/g1-debug/sel4_32.elf debug_port=0x3f8 console_port=0x3f8$' "$T/g1" || fail "kernel arguments missing"
if grep -q 'gfxpayload\|all_video' "$T/g1"; then fail "a variant without UNO_VIDEO must not set a video mode"; fi
for w in "bad-video" "bad-args" "bad name" "no-files"; do
	grep -q "skipping '$w'" "$T/err" || fail "variant '$w' was not skipped: $(cat "$T/err")"
done
if grep -q 'reboot\|halt' "$out"; then fail "text from a bad variant.conf leaked into the output"; fi
# no variants at all, no directory: silent success (must never break update-grub)
UNO_VMM_BOOT_DIR=$T/nothing sh "$ROOT/hw/43_uno_vmm" > "$T/empty" 2>&1 || fail "generator fails without a boot directory"
[ ! -s "$T/empty" ] || fail "generator prints something without a boot directory"
echo "[test-grub-gen] PASS: 2 entries generated, 4 bad variants skipped, grub-script-check ok"
