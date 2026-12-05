#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Make the directory of one hardware variant: what later becomes /boot/uno-vmm/<variant>/ on the
# test server (copied there by 'hw/uno-vmm-hw.sh install', as root) and what the rehearsal in
# QEMU boots through the same GRUB menu entry (scripts/hw/rehearse.py). Needs no root.
#
# Usage: hw/mkvariant.sh <variant> <kernel sel4_32.elf> <boot module> <out dir>
#                        [--video WxHx32] [--args '<seL4 command line>'] [--note '<text>']
#                        [--autoreset <seconds>]   the image resets the machine that long after
#                                                  its result (recorded in BUILD.txt; 0: never)
#                        [--files-guid <uuid>]     v4 (docs/V4_USB_FILES.md): the unique GUID of the stick's
#                                                  UNO-FILES partition; UNO_FILES_GUID= in variant.conf
#                                                  (hw/mkusb.sh makes partition 2 with it) and BUILD.txt
# Result: <out dir>/<variant>/{sel4_32.elf,loader.img,variant.conf,BUILD.txt,SHA256SUMS}
set -eu
[ $# -ge 4 ] || { sed -n '2,11p' "$0"; exit 2; }
variant=$1; kernel=$2; module=$3; out=$4
shift 4
video=; args=; note=; autoreset=0; files_guid=
while [ $# -gt 0 ]; do
	case $1 in
		--video) video=$2; shift 2 ;;
		--args) args=$2; shift 2 ;;
		--note) note=$2; shift 2 ;;
		--autoreset) autoreset=$2; shift 2 ;;
		--files-guid) files_guid=$(echo "$2" | tr 'A-F' 'a-f'); shift 2 ;;
		*) echo "mkvariant: unknown option $1" >&2; exit 2 ;;
	esac
done
case "$variant" in
	''|.*|*[!A-Za-z0-9._-]*) echo "mkvariant: bad variant name '$variant'" >&2; exit 2 ;;
esac
case "$video" in
	'') ;;
	*[!0-9x]*|x*|*x) echo "mkvariant: bad --video '$video' (want e.g. 1024x768x32)" >&2; exit 2 ;;
esac
case "$args" in
	*[!A-Za-z0-9_=,.\ -]*) echo "mkvariant: bad character in --args" >&2; exit 2 ;;
esac
case "$autoreset" in
	''|*[!0-9]*) echo "mkvariant: bad --autoreset '$autoreset' (seconds)" >&2; exit 2 ;;
esac
case "$files_guid" in
	'') ;;
	[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ;;
	*) echo "mkvariant: bad --files-guid '$files_guid' (want 8-4-4-4-12 hex)" >&2; exit 2 ;;
esac
[ -f "$kernel" ] || { echo "mkvariant: no kernel $kernel" >&2; exit 1; }
[ -f "$module" ] || { echo "mkvariant: no boot module $module" >&2; exit 1; }
# GRUB loads a multiboot2 kernel only if the header is in the first 32 KiB
head -c 32768 "$kernel" | od -An -v -tx1 | tr -d '\n' | grep -q 'd6 50 52 e8' \
	|| { echo "mkvariant: $kernel has no multiboot2 header in its first 32 KiB" >&2; exit 1; }

root=$(cd "$(dirname "$0")/.." && pwd)
d=$out/$variant
rm -rf "$d"
mkdir -p "$d"
cp "$kernel" "$d/sel4_32.elf"
cp "$module" "$d/loader.img"
{
	echo "# uno-vmm hardware variant '$variant' (hw/mkvariant.sh); read by /etc/grub.d/43_uno_vmm"
	echo "UNO_VIDEO=$video"
	echo "UNO_KERNEL_ARGS=$args"
	[ -z "$files_guid" ] || echo "UNO_FILES_GUID=$files_guid"
} > "$d/variant.conf"
{
	echo "variant: $variant"
	echo "built:   $(date -u +%Y-%m-%dT%H:%M:%SZ) on $(uname -n)"
	echo "commit:  $(git -C "$root" rev-parse --short HEAD 2>/dev/null || echo unknown)$(git -C "$root" diff --quiet 2>/dev/null || echo ' (+ uncommitted changes)')"
	echo "kernel:  $kernel"
	echo "module:  $module"
	[ -z "$note" ] || echo "note:    $note"
	[ "$autoreset" = 0 ] || echo "autoreset: $autoreset s after the result the image resets the machine (0xCF9, then the keyboard controller)"
	[ -z "$files_guid" ] || echo "files-guid: $files_guid (the stick's UNO-FILES partition, docs/V4_USB_FILES.md; the usb PD writes only there)"
} > "$d/BUILD.txt"
(cd "$d" && sha256sum sel4_32.elf loader.img variant.conf BUILD.txt > SHA256SUMS)
echo "[mkvariant] $d: kernel $(stat -c %s "$d/sel4_32.elf") bytes, module $(stat -c %s "$d/loader.img") bytes${video:+, video $video}${files_guid:+, UNO-FILES $files_guid}"
