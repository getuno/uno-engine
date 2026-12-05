#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# scripts/m1/mkesp.sh OUT MIB [BOOTX64.EFI] [shimx64.efi]      env ESP_SHIM_DIR, ESP_MOK_DER: the Secure Boot chain (below)
# The ESP image the installer copies to the start of the EFI system partition (docs/INSTALLER.md step 4): FAT32 of
# MIB MiB with \EFI\BOOT\BOOTX64.EFI (the firmware's default path: B's loader) and \EFI\uno\shimx64.efi. Without the
# files, placeholders — the stand checks the copy, not the boot. mkfs.vfat and mtools, no root, no loop device.
set -eu
out=$1
mib=$2
bootx64=${3:-}
shim=${4:-}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
if [ -z "$bootx64" ]; then
    printf 'UNO installer stand: a placeholder for the loader (B), not a program\n' > "$tmp/BOOTX64.EFI"
    bootx64=$tmp/BOOTX64.EFI
fi
if [ -z "$shim" ]; then
    printf 'UNO installer stand: a placeholder for shim, not a program\n' > "$tmp/shimx64.efi"
    shim=$tmp/shimx64.efi
fi
rm -f "$out.tmp"
truncate -s "${mib}M" "$out.tmp"
mkfs.vfat -F 32 -n UNO-ESP "$out.tmp" > /dev/null
mmd -i "$out.tmp" ::/EFI ::/EFI/BOOT ::/EFI/uno
mcopy -i "$out.tmp" "$bootx64" ::/EFI/BOOT/BOOTX64.EFI
mcopy -i "$out.tmp" "$shim" ::/EFI/uno/shimx64.efi
# the Secure Boot chain (docs/USB_BOOT.md §4): \EFI\BOOT\BOOTX64.EFI becomes the distribution shim, the signed
# loader goes to grubx64.efi next to it, MokManager and the MOK certificate alongside; --fallback adds fbx64.efi
# and \EFI\uno with BOOTX64.CSV, which writes the disk's Boot#### entry on the first boot
if [ -n "${ESP_SHIM_DIR:-}" ]; then
    [ -n "${ESP_MOK_DER:-}" ] || { echo "mkesp: ESP_SHIM_DIR needs ESP_MOK_DER (the MOK certificate, DER)" >&2; exit 1; }
    "$(dirname "$0")/../../hw/esp-shim.sh" "$out.tmp" --shim "$ESP_SHIM_DIR" --loader "$bootx64" --mok-cert "$ESP_MOK_DER" --fallback
fi
mv -f "$out.tmp" "$out"
mdir -i "$out" ::/EFI/BOOT ::/EFI/uno | grep -E 'BOOTX64|shimx64|SHIMX64|grubx64|mmx64|fbx64' | sed 's/^/[mkesp] /'
