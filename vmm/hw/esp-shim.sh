#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# hw/esp-shim.sh <esp.img> --shim <dir> --loader <signed uno-efi-loader.efi> --mok-cert <uno-mok.der> [--fallback]
# Puts the Secure Boot chain (docs/USB_BOOT.md §4) into an existing FAT image (mtools, no root):
#     /EFI/BOOT/BOOTX64.EFI   shim (<dir>/shimx64.efi.signed, the distribution's Microsoft-signed binary)
#     /EFI/BOOT/grubx64.efi   our loader, Authenticode-signed by the MOK key (the name shim loads)
#     /EFI/BOOT/mmx64.efi     MokManager
#     /uno-mok.der            the certificate to enrol ("Enroll key from disk")
# --fallback (the installed disk, C's installer; not a stick): /EFI/BOOT/fbx64.efi and
#     /EFI/uno/{shimx64.efi,grubx64.efi,mmx64.efi,BOOTX64.CSV} — shim started from the removable path runs
#     fallback, which writes the Boot#### entry from the CSV and resets; afterwards the firmware boots \EFI\uno.
# Used by hw/mkusb.sh --shim; scripts/m1/mkesp.sh (C) can call it the same way on the installer's ESP image.
set -eu
[ $# -ge 1 ] || { sed -n '2,11p' "$0"; exit 2; }
esp=$1; shift
shim=; loader=; mok_cert=; fallback=
while [ $# -gt 0 ]; do
	case $1 in
		--shim) shim=$2; shift 2 ;;
		--loader) loader=$2; shift 2 ;;
		--mok-cert) mok_cert=$2; shift 2 ;;
		--fallback) fallback=1; shift ;;
		*) echo "esp-shim: unknown option $1" >&2; exit 2 ;;
	esac
done
[ -f "$esp" ] || { echo "esp-shim: $esp: no such FAT image" >&2; exit 1; }
[ -n "$shim" ] && [ -n "$loader" ] && [ -n "$mok_cert" ] || { echo "esp-shim: --shim, --loader and --mok-cert are all needed" >&2; exit 2; }
for f in shimx64.efi.signed mmx64.efi.signed ${fallback:+fbx64.efi.signed}; do
	[ -f "$shim/$f" ] || { echo "esp-shim: $shim/$f missing (make shim-fetch)" >&2; exit 1; }
done
[ -f "$loader" ] || { echo "esp-shim: $loader missing (make efi-sign)" >&2; exit 1; }
[ -f "$mok_cert" ] || { echo "esp-shim: $mok_cert missing (the DER certificate)" >&2; exit 1; }
for t in mmd mcopy mdir; do command -v "$t" > /dev/null || { echo "esp-shim: $t not found (mtools)" >&2; exit 1; }; done
# the loader must carry a signature: shim refuses an unsigned second stage under Secure Boot
if command -v sbverify > /dev/null; then
	sbverify --list "$loader" 2>/dev/null | grep -q 'signature 1' || { echo "esp-shim: $loader carries no Authenticode signature (make efi-sign)" >&2; exit 1; }
fi
mdir -i "$esp" ::/EFI > /dev/null 2>&1 || mmd -i "$esp" ::/EFI
mdir -i "$esp" ::/EFI/BOOT > /dev/null 2>&1 || mmd -i "$esp" ::/EFI/BOOT
mcopy -o -i "$esp" "$shim/shimx64.efi.signed" ::/EFI/BOOT/BOOTX64.EFI
mcopy -o -i "$esp" "$loader" ::/EFI/BOOT/grubx64.efi
mcopy -o -i "$esp" "$shim/mmx64.efi.signed" ::/EFI/BOOT/mmx64.efi
mcopy -o -i "$esp" "$mok_cert" ::/uno-mok.der
if [ -n "$fallback" ]; then
	work=$(mktemp -d "${TMPDIR:-/tmp}/espshim.XXXXXX")
	trap 'rm -rf "$work"' EXIT INT TERM
	mcopy -o -i "$esp" "$shim/fbx64.efi.signed" ::/EFI/BOOT/fbx64.efi
	mdir -i "$esp" ::/EFI/uno > /dev/null 2>&1 || mmd -i "$esp" ::/EFI/uno
	mcopy -o -i "$esp" "$shim/shimx64.efi.signed" ::/EFI/uno/shimx64.efi
	mcopy -o -i "$esp" "$loader" ::/EFI/uno/grubx64.efi
	mcopy -o -i "$esp" "$shim/mmx64.efi.signed" ::/EFI/uno/mmx64.efi
	# fallback reads \EFI\<dir>\BOOTX64.CSV (UCS-2 with BOM): loader,label,options,description
	printf 'shimx64.efi,uno-vmm,,UNO boot entry made by shim fallback\n' | iconv -f UTF-8 -t UTF-16 > "$work/BOOTX64.CSV"
	mcopy -o -i "$esp" "$work/BOOTX64.CSV" ::/EFI/uno/BOOTX64.CSV
fi
echo "esp-shim: shim $(sha256sum "$shim/shimx64.efi.signed" | cut -c1-16)… as /EFI/BOOT/BOOTX64.EFI, loader as grubx64.efi, mmx64.efi, /uno-mok.der${fallback:+, fallback + /EFI/uno/BOOTX64.CSV}"
