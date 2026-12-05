#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# scripts/m1/mkstick.sh OUT BOOTX64.EFI uno.img
# The installer's stick for the stand (docs/AB_STAND.md §3 step 0): GPT, one ESP (FAT, label UNOBOOT) with our EFI
# loader at \EFI\BOOT\BOOTX64.EFI and the signed installer image at \uno\uno.img — the layout of hw/mkusb.sh --efi,
# without a variant directory. No root: mtools, sgdisk, truncate.
set -eu
out=$1; efi=$2; image=$3
[ -f "$efi" ] && [ -f "$image" ] || { echo "mkstick: $efi and $image must exist" >&2; exit 1; }
for t in mformat mmd mcopy sgdisk truncate; do command -v "$t" > /dev/null || { echo "mkstick: $t not found" >&2; exit 1; }; done
need_k=$(( $(du -sk "$image" | awk '{print $1}') + $(du -sk "$efi" | awk '{print $1}') ))
size_mb=$(( need_k / 1024 + 48 ))
work=$(mktemp -d "${TMPDIR:-/tmp}/mkstick.XXXXXX")
trap 'rm -rf "$work"' EXIT INT TERM
esp=$work/esp.img
truncate -s "${size_mb}M" "$esp"
mformat -i "$esp" -F -v UNOBOOT ::
mmd -i "$esp" ::/EFI ::/EFI/BOOT ::/uno
mcopy -i "$esp" "$efi" ::/EFI/BOOT/BOOTX64.EFI
mcopy -i "$esp" "$image" ::/uno/uno.img
rm -f "$out"
truncate -s "$((size_mb + 3))M" "$out"
sgdisk -n "1:2048:+${size_mb}M" -t 1:ef00 -c 1:UNOBOOT "$out" > /dev/null
dd if="$esp" of="$out" bs=1M seek=1 conv=notrunc status=none
sgdisk -v "$out" > /dev/null
echo "stick: $out ($((size_mb + 3)) MiB, GPT, one ESP: $(basename "$efi") at /EFI/BOOT/BOOTX64.EFI, $(basename "$image") at /uno/uno.img)"
