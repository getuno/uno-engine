#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# N0 (B): a bootable USB stick image of one hardware variant for a UEFI
# laptop. One GPT partition, the ESP (FAT), with everything on it:
#     /EFI/BOOT/BOOTX64.EFI       GRUB standalone (removable-media path: no NVRAM entry needed; the
#                                 embedded grub.cfg boots our variant and nothing else, no menu, no shell)
#     /uno/<variant>/sel4_32.elf  the kernel (multiboot2), loader.img the boot module, BUILD.txt, SHA256SUMS
#     /uno/boot.cfg               the generated entry, for reading (GRUB boots the embedded copy)
# The screen is the UEFI GOP framebuffer GRUB sets (gfxpayload, UNO_VIDEO of variant.conf): there is
# no COM2 on a laptop. GRUB here is temporary: our own EFI loader (B step 2) takes its place; the
# layout of the stick stays. Needs no root (mtools, sgdisk, grub-mkstandalone).
#
# Usage: hw/mkusb.sh <variant dir> <out usb.img> [--size <MiB>] [--extra-args '<seL4 args appended>']
#                    [--efi <uno-efi-loader.efi> --image <signed uno.img>]
#                    [--shim <dir> --mok-cert <uno-mok.der>] [--fallback]
# With --efi/--image (B step 2, docs/USB_BOOT.md §3) our loader is /EFI/BOOT/BOOTX64.EFI and boots the
# signed image /uno/uno.img (kernel, system and variant.conf inside it); no GRUB, no loose files.
# With --shim (docs/USB_BOOT.md §4, Secure Boot) /EFI/BOOT/BOOTX64.EFI is shim (<dir>/shimx64.efi.signed,
# the distribution's Microsoft-signed binary), our loader (Authenticode-signed by the MOK key) is
# /EFI/BOOT/grubx64.efi (the name shim loads), MokManager is /EFI/BOOT/mmx64.efi, and the DER certificate
# to enrol ("Enroll key from disk") is /uno-mok.der. --fallback adds shim's fallback (/EFI/BOOT/fbx64.efi) with
# /EFI/uno/{shimx64.efi,grubx64.efi,mmx64.efi,BOOTX64.CSV}: the first boot writes the Boot#### entry and
# resets (the installed disk's way; a stick does not need it).
# v4 (docs/V4_USB_FILES.md): when variant.conf has UNO_FILES_GUID= (hw/mkvariant.sh --files-guid, make m1-hw M1HW_FILES=1)
# the stick gets partition 2 after the ESP: GPT type Basic Data (0700), name UNO-FILES, that unique GUID (sgdisk -u),
# a FAT32 volume labelled UNO-FILES with a README.txt, --files-size <MiB> (default 256). The system's usb PD writes
# files there and nowhere else (usb/lba_guard.c arms on the GUID + type + name + label). Without the key: one ESP, as before.
# Check in QEMU (OVMF): scripts/hw/rehearse.py --image <usb.img> --attach usb|nvme|ahci|ide ...
set -eu
[ $# -ge 2 ] || { sed -n '2,13p' "$0"; exit 2; }
vdir=$1; out=$2
shift 2
size_mb=; extra_args=; efi=; image=; shim=; mok_cert=; fallback=; files_mb=256
while [ $# -gt 0 ]; do
	case $1 in
		--size) size_mb=$2; shift 2 ;;
		--files-size) files_mb=$2; shift 2 ;;
		--extra-args) extra_args=$2; shift 2 ;;
		--efi) efi=$2; shift 2 ;;
		--image) image=$2; shift 2 ;;
		--shim) shim=$2; shift 2 ;;
		--mok-cert) mok_cert=$2; shift 2 ;;
		--fallback) fallback=1; shift ;;
		*) echo "mkusb: unknown option $1" >&2; exit 2 ;;
	esac
done
case "$extra_args" in
	*[!A-Za-z0-9_=,.\ -]*) echo "mkusb: bad character in --extra-args" >&2; exit 2 ;;
esac
variant=$(basename "$(cd "$vdir" && pwd)")
case "$variant" in
	''|.*|*[!A-Za-z0-9._-]*) echo "mkusb: bad variant name '$variant'" >&2; exit 2 ;;
esac
for f in sel4_32.elf loader.img variant.conf BUILD.txt SHA256SUMS; do
	[ -f "$vdir/$f" ] || { echo "mkusb: $vdir/$f missing (make the variant with hw/mkvariant.sh)" >&2; exit 1; }
done
(cd "$vdir" && sha256sum -c --quiet SHA256SUMS) || { echo "mkusb: $vdir: SHA256SUMS does not match" >&2; exit 1; }
if [ -n "$efi$image" ]; then
	[ -f "$efi" ] && [ -f "$image" ] || { echo "mkusb: --efi and --image go together and must exist" >&2; exit 1; }
	[ -z "$extra_args" ] || { echo "mkusb: --extra-args is GRUB's; with --efi the args are in the image's variant.conf" >&2; exit 1; }
	grub_tools=
else
	[ -z "$shim" ] || { echo "mkusb: --shim needs --efi/--image" >&2; exit 1; }
	grub_tools='grub-mkstandalone grub-script-check'
fi
if [ -n "$shim" ]; then
	for f in shimx64.efi.signed mmx64.efi.signed ${fallback:+fbx64.efi.signed}; do
		[ -f "$shim/$f" ] || { echo "mkusb: $shim/$f missing (make shim-fetch)" >&2; exit 1; }
	done
	[ -n "$mok_cert" ] && [ -f "$mok_cert" ] || { echo "mkusb: --shim needs --mok-cert <DER certificate>" >&2; exit 1; }
else
	[ -z "$fallback" ] || { echo "mkusb: --fallback needs --shim" >&2; exit 1; }
fi
for t in $grub_tools mformat mmd mcopy sgdisk truncate; do
	command -v "$t" > /dev/null || { echo "mkusb: $t not found" >&2; exit 1; }
done

conf_get() { sed -n "s/^$2=//p" "$1" | tail -n 1 | sed -e "s/^[\"']//" -e "s/[\"']\$//"; }
video=$(conf_get "$vdir/variant.conf" UNO_VIDEO)
args=$(conf_get "$vdir/variant.conf" UNO_KERNEL_ARGS)
case "$video" in
	'') ;;
	*[!0-9x]*|x*|*x) echo "mkusb: bad UNO_VIDEO '$video' in variant.conf" >&2; exit 1 ;;
esac
case "$args" in
	*[!A-Za-z0-9_=,.\ -]*) echo "mkusb: bad UNO_KERNEL_ARGS in variant.conf" >&2; exit 1 ;;
esac
[ -z "$extra_args" ] || args="$args $extra_args"
files_guid=$(conf_get "$vdir/variant.conf" UNO_FILES_GUID | tr 'A-F' 'a-f')
case "$files_guid" in
	'') ;;
	[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ;;
	*) echo "mkusb: bad UNO_FILES_GUID '$files_guid' in variant.conf" >&2; exit 1 ;;
esac
case "$files_mb" in
	''|*[!0-9]*) echo "mkusb: bad --files-size '$files_mb' (MiB)" >&2; exit 2 ;;
esac
[ -z "$files_guid" ] || [ "$files_mb" -ge 36 ] || { echo "mkusb: --files-size $files_mb MiB is too small for FAT32 (want >= 36)" >&2; exit 2; }

work=$(mktemp -d "${TMPDIR:-/tmp}/mkusb.XXXXXX")
trap 'rm -rf "$work"' EXIT INT TERM
kernel=/uno/$variant/sel4_32.elf
loader=/uno/$variant/loader.img
# The entry, in the shape of hw/43_uno_vmm's (known to boot seL4 on the test server), without the
# one-shot guard and the fallback: a stick has nothing else to boot. Under EFI GRUB hands a
# framebuffer to a multiboot2 kernel only with a video driver loaded and gfxpayload set.
if [ -n "$video" ]; then vid_pre='insmod all_video'; vid_post="set gfxpayload=$video"; else vid_pre=true; vid_post=true; fi
cat > "$work/grub.cfg" <<GRUB_CFG
set timeout=0
set default=0
insmod part_gpt
insmod fat
search --no-floppy --file --set=root $kernel
menuentry 'uno-vmm-$variant' --id 'uno-vmm-$variant' {
	$vid_pre
	echo 'uno-vmm: booting seL4 variant $variant from the stick'
	multiboot2 $kernel${args:+ $args}
	module2 $loader
	$vid_post
	boot
}
GRUB_CFG
if [ -n "$shim" ]; then
	cp "$shim/shimx64.efi.signed" "$work/BOOTX64.EFI"
	need_k=$(( $(du -sk "$image" | awk '{print $1}') + $(du -sk "$efi" | awk '{print $1}') + 4096 ))
elif [ -n "$efi" ]; then
	cp "$efi" "$work/BOOTX64.EFI"
	need_k=$(du -sk "$image" | awk '{print $1}')
else
grub-script-check "$work/grub.cfg"
# standalone: every module inside one EFI binary, the config embedded (memdisk); nothing is read from
# the stick but our two files
grub-mkstandalone -O x86_64-efi -o "$work/BOOTX64.EFI" --locales= --themes= --fonts= \
	"boot/grub/grub.cfg=$work/grub.cfg"
need_k=$(du -sk "$vdir" | awk '{print $1}')
fi
efi_k=$(du -sk "$work/BOOTX64.EFI" | awk '{print $1}')
# FAT32 needs >= 33 MiB (mformat picks FAT16/32 by size; UEFI reads both), plus room
min_mb=$(( (need_k + efi_k) / 1024 + 48 ))
[ -n "$size_mb" ] || size_mb=$min_mb
[ "$size_mb" -ge "$min_mb" ] || { echo "mkusb: --size $size_mb MiB is too small (need $min_mb)" >&2; exit 1; }
esp=$work/esp.img
truncate -s "${size_mb}M" "$esp"
mformat -i "$esp" -F -v UNOBOOT ::
mmd -i "$esp" ::/EFI ::/EFI/BOOT ::/uno
mcopy -i "$esp" "$work/BOOTX64.EFI" ::/EFI/BOOT/BOOTX64.EFI
if [ -n "$efi" ]; then
	mcopy -i "$esp" "$image" ::/uno/uno.img
	mcopy -i "$esp" "$vdir/BUILD.txt" ::/uno/BUILD.txt
	if [ -n "$shim" ]; then
		# the Secure Boot chain on top (hw/esp-shim.sh; the same call serves the installer's ESP)
		"$(dirname "$0")/esp-shim.sh" "$esp" --shim "$shim" --loader "$efi" --mok-cert "$mok_cert" ${fallback:+--fallback}
		mcopy -i "$esp" "$mok_cert" ::/uno/uno-mok.der
	fi
else
mmd -i "$esp" "::/uno/$variant"
for f in sel4_32.elf loader.img variant.conf BUILD.txt SHA256SUMS; do
	mcopy -i "$esp" "$vdir/$f" "::/uno/$variant/$f"
done
mcopy -i "$esp" "$work/grub.cfg" ::/uno/boot.cfg
fi

rm -f "$out"
total_mb=$((size_mb + 3))
[ -z "$files_guid" ] || total_mb=$((total_mb + files_mb))
truncate -s "${total_mb}M" "$out"
# GPT: the ESP from 1 MiB, type ef00; UNO-FILES right after it (v4); the backup GPT in the last MiB
sgdisk -n "1:2048:+${size_mb}M" -t 1:ef00 -c 1:UNOBOOT "$out" > /dev/null
dd if="$esp" of="$out" bs=1M seek=1 conv=notrunc status=none
files_line=
if [ -n "$files_guid" ]; then
	# the volume: FAT32 forced (mformat picks FAT16 below 512 MiB otherwise), the label the guard checks, one README;
	# sparse until dd'd: the image stays small on disk, the stick gets the zeros
	files=$work/files.img
	truncate -s "${files_mb}M" "$files"
	mformat -i "$files" -F -v UNO-FILES ::
	cat > "$work/README.txt" <<README
UNO-FILES: the files the Uno system saves while it runs from this stick (reports, pages, screenshots).
Nothing else is written here; the boot partition next to it is never written. Plug the stick into any
computer to read them. Made $(date -u +%Y-%m-%dT%H:%M:%SZ) for variant $variant.
README
	mcopy -i "$files" "$work/README.txt" ::/README.txt
	sgdisk -n "2:0:+${files_mb}M" -t 2:0700 -c 2:UNO-FILES -u "2:$files_guid" "$out" > /dev/null
	files_first=$(sgdisk -i 2 "$out" | sed -n 's/^First sector: \([0-9]*\).*/\1/p')
	[ -n "$files_first" ] || { echo "mkusb: sgdisk -i 2 gave no first sector" >&2; exit 1; }
	dd if="$files" of="$out" bs=512 seek="$files_first" conv=notrunc,sparse status=none
	# the GUID really landed, the type is Basic Data, the volume says UNO-FILES
	sgdisk -i 2 "$out" | grep -q -i "^Partition unique GUID: $files_guid" || { echo "mkusb: partition 2 GUID differs" >&2; exit 1; }
	sgdisk -i 2 "$out" | grep -q -i '^Partition GUID code: EBD0A0A2-B9E5-4433-87C0-68B6B72699C7' || { echo "mkusb: partition 2 is not Basic Data" >&2; exit 1; }
	[ "$(dd if="$out" bs=512 skip="$files_first" count=1 status=none | dd bs=1 skip=71 count=11 status=none)" = 'UNO-FILES  ' ] \
		|| { echo "mkusb: the UNO-FILES volume label is not in the boot sector" >&2; exit 1; }
	if command -v fsck.fat > /dev/null; then
		fsck.fat -n "$files" > /dev/null || { echo "mkusb: fsck.fat -n on UNO-FILES failed" >&2; exit 1; }
	fi
	files_line="files:   partition 2 UNO-FILES, $files_mb MiB FAT32 (Basic Data), GUID $files_guid, from sector $files_first; the system writes only there"
fi
sgdisk -v "$out" > /dev/null || { echo "mkusb: sgdisk -v failed on $out" >&2; exit 1; }
{
	echo "stick:   $out ($total_mb MiB, GPT, ESP FAT label UNOBOOT${files_guid:+ + UNO-FILES $files_mb MiB})"
	[ -z "$files_line" ] || echo "$files_line"
	echo "variant: $variant ($(sed -n 's/^commit: *//p' "$vdir/BUILD.txt"))"
if [ -n "$shim" ]; then
	echo "loader:  shim at /EFI/BOOT/BOOTX64.EFI ($(sha256sum "$shim/shimx64.efi.signed" | cut -c1-16)…), uno-efi-loader as /EFI/BOOT/grubx64.efi, MokManager mmx64.efi${fallback:+, fallback fbx64.efi + /EFI/uno/BOOTX64.CSV}"
	echo "mok:     /uno-mok.der $(openssl x509 -inform DER -in "$mok_cert" -noout -subject 2>/dev/null | sed 's/^subject=//'), signed image /uno/uno.img ($(basename "$image"))"
elif [ -n "$efi" ]; then
	echo "loader:  uno-efi-loader at /EFI/BOOT/BOOTX64.EFI, signed image /uno/uno.img ($(basename "$image"))"
else
	echo "loader:  GRUB standalone $(grub-mkstandalone --version | awk '{print $NF}') at /EFI/BOOT/BOOTX64.EFI (temporary, until our EFI loader)"
fi
	echo "kernel:  $kernel${args:+ $args}"
	echo "module:  $loader"
	echo "video:   ${video:-none (no framebuffer!)}"
	echo "built:   $(date -u +%Y-%m-%dT%H:%M:%SZ) on $(uname -n)"
	echo "sha256:  $(sha256sum "$out" | cut -c1-16)…"
} | tee "$out.txt"
