#!/usr/bin/env bash
# Copyright 2026, Uno (uno-vmm)
# SPDX-License-Identifier: GPL-3.0-or-later
#
# usb_files_host.sh — docs/V4_USB_FILES.md steps 3 and 4 against the real tools: images made with sgdisk and mformat
# (as hw/mkusb.sh makes the stick), files written by our FAT32 writer through the LBA guard (usb/test/usb_files_tool.c),
# then checked by sgdisk -v, fsck.fat -n and mtype. Needs: sgdisk, mformat, mcopy, mtype, mdir, fsck.fat, sha256sum, cc.
# Runs on a Linux machine with mtools; work dir under $TMPDIR or /tmp, ~100 MB, removed at the end.
#   usb/test/usb_files_host.sh [OUT_DIR]      OUT_DIR: where the tool binary goes (default: a temp dir)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
usb=$(cd "$here/.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/usb-files-host.XXXXXX")
out=${1:-$work}
mkdir -p "$out"
trap 'rm -rf "$work"' EXIT
for t in sgdisk mformat mcopy mtype mdir fsck.fat sha256sum cc; do
    command -v "$t" >/dev/null || { echo "missing: $t"; exit 2; }
done
fails=0
check() { if "$@"; then echo "  ok: ${*:1}" >/dev/null; else echo "  FAIL: $*"; fails=$((fails + 1)); fi; }
say() { echo "== $*"; }

say "build the tool"
cc -std=gnu11 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -I "$usb" -o "$out/usb_files_tool" \
    "$here/usb_files_tool.c" "$here/disk_model.c" "$usb/lba_guard.c" "$usb/fat32w.c"
tool=$out/usb_files_tool
GUID=6067c6df-38b8-446b-a008-58b531441fa8

# the payloads: text, html, png-like bytes, 4 MiB, 4 MiB + 1
printf 'hello from the engine\r\n' > "$work/a.txt"
printf '<html><body>%s</body></html>\n' "$(head -c 3000 /dev/zero | tr '\0' 'x')" > "$work/a.html"
head -c 70001 /dev/urandom > "$work/a.png"
head -c $((4 * 1024 * 1024)) /dev/urandom > "$work/big.png"
head -c $((4 * 1024 * 1024 + 1)) /dev/urandom > "$work/toobig.png"

# ---- A. a plain mformat volume (no GPT): the writer against mtools and fsck.fat ----
say "A. mformat volume 64 MiB, files by our writer, fsck.fat -n and mtype"
vol=$work/vol.img
truncate -s 64M "$vol"
mformat -i "$vol" -F -v UNO-FILES ::
mcopy -i "$vol" "$work/a.txt" ::README.TXT   # an 8.3-only file from another system
nsec=$((64 * 1024 * 1024 / 512))
check "$tool" raw "$vol" 0 $((nsec - 1)) report txt "$work/a.txt"
check "$tool" raw "$vol" 0 $((nsec - 1)) report txt "$work/a.txt"           # → report-2.txt
check "$tool" raw "$vol" 0 $((nsec - 1)) readme txt "$work/a.txt"           # README.TXT exists → readme-2.txt
check "$tool" raw "$vol" 0 $((nsec - 1)) page html "$work/a.html"
check "$tool" raw "$vol" 0 $((nsec - 1)) screenshot-of-the-desktop-2026-12-03 png "$work/a.png"
check "$tool" raw "$vol" 0 $((nsec - 1)) big png "$work/big.png"
if "$tool" raw "$vol" 0 $((nsec - 1)) toobig png "$work/toobig.png" >/dev/null; then echo "  FAIL: 4 MiB + 1 accepted"; fails=$((fails + 1)); fi
echo "-- fsck.fat -n:"
check fsck.fat -n -v "$vol"
echo "-- mdir:"
mdir -i "$vol" ::
for f in report.txt report-2.txt readme-2.txt; do
    mtype -i "$vol" "::$f" > "$work/back" && check cmp "$work/back" "$work/a.txt"
done
mtype -i "$vol" ::page.html > "$work/back" && check cmp "$work/back" "$work/a.html"
mtype -i "$vol" ::screenshot-of-the-desktop-2026-12-03.png > "$work/back" && check cmp "$work/back" "$work/a.png"
mtype -i "$vol" ::big.png > "$work/back" && check cmp "$work/back" "$work/big.png"
# a file mcopy writes after ours is still fine (the directory and FAT we left are what mtools expects)
mcopy -i "$vol" "$work/a.html" ::after.html
check fsck.fat -n "$vol"

# ---- B. the stick layout: GPT with the ESP and UNO-FILES, as hw/mkusb.sh will make it ----
say "B. GPT image: ESP (ef00) + UNO-FILES (0700, -u GUID), guard, sweep, writes, sgdisk -v, fsck.fat -n"
img=$work/stick.img
truncate -s 160M "$img"
sgdisk -o "$img" >/dev/null
sgdisk -n 1:2048:+32M -t 1:ef00 -c 1:UNOBOOT "$img" >/dev/null
sgdisk -n 2:0:+96M -t 2:0700 -c 2:UNO-FILES -u 2:$GUID "$img" >/dev/null
read -r p2_first p2_last < <(sgdisk -i 2 "$img" | awk '/First sector/ {f=$3} /Last sector/ {l=$3} END {print f, l}')
read -r p1_first p1_last < <(sgdisk -i 1 "$img" | awk '/First sector/ {f=$3} /Last sector/ {l=$3} END {print f, l}')
echo "   ESP $p1_first..$p1_last, UNO-FILES $p2_first..$p2_last"
# the ESP: a FAT volume with a file (as the real one), UNO-FILES: mformat with the label
esp=$work/esp.img
truncate -s 32M "$esp"
mformat -i "$esp" -F -v UNOBOOT ::
mcopy -i "$esp" "$work/a.png" ::loader.efi
dd if="$esp" of="$img" bs=512 seek="$p1_first" conv=notrunc status=none
files=$work/files.img
truncate -s 96M "$files"
mformat -i "$files" -F -v UNO-FILES ::
mcopy -i "$files" "$work/a.txt" ::README.TXT
dd if="$files" of="$img" bs=512 seek="$p2_first" conv=notrunc status=none
check sgdisk -v "$img"
esp_sha_before=$(dd if="$img" bs=512 skip="$p1_first" count=$((p1_last - p1_first + 1)) status=none | sha256sum | cut -d' ' -f1)
gpt_sha_before=$(dd if="$img" bs=512 count="$p2_first" status=none | sha256sum | cut -d' ' -f1) # MBR, GPT, ESP: everything before UNO-FILES
tail_sha_before=$(dd if="$img" bs=512 skip=$((p2_last + 1)) status=none | sha256sum | cut -d' ' -f1)

echo "-- arm:"
check "$tool" arm "$img" $GUID
"$tool" arm "$img" $GUID | grep -q "armed: LBA $p2_first..$p2_last " || { echo "  FAIL: range differs from sgdisk -i"; fails=$((fails + 1)); }
echo "-- sweep (one write per LBA, the same bytes):"
check "$tool" sweep "$img" $GUID
echo "-- writes:"
check "$tool" write "$img" $GUID report txt "$work/a.txt" 3
check "$tool" write "$img" $GUID readme txt "$work/a.txt"
check "$tool" write "$img" $GUID page html "$work/a.html"
check "$tool" write "$img" $GUID shot png "$work/a.png"
check "$tool" write "$img" $GUID big png "$work/big.png" 2
echo "-- the GPT, the ESP and the tail are byte for byte as before:"
check test "$(dd if="$img" bs=512 count="$p2_first" status=none | sha256sum | cut -d' ' -f1)" = "$gpt_sha_before"
check test "$(dd if="$img" bs=512 skip="$p1_first" count=$((p1_last - p1_first + 1)) status=none | sha256sum | cut -d' ' -f1)" = "$esp_sha_before"
check test "$(dd if="$img" bs=512 skip=$((p2_last + 1)) status=none | sha256sum | cut -d' ' -f1)" = "$tail_sha_before"
check sgdisk -v "$img"
echo "-- UNO-FILES extracted: fsck.fat -n, mdir, mtype:"
dd if="$img" of="$files" bs=512 skip="$p2_first" count=$((p2_last - p2_first + 1)) status=none
check fsck.fat -n -v "$files"
mdir -i "$files" ::
for f in report.txt report-2.txt report-3.txt readme-2.txt; do
    mtype -i "$files" "::$f" > "$work/back" && check cmp "$work/back" "$work/a.txt"
done
mtype -i "$files" ::page.html > "$work/back" && check cmp "$work/back" "$work/a.html"
mtype -i "$files" ::shot.png > "$work/back" && check cmp "$work/back" "$work/a.png"
mtype -i "$files" ::big.png > "$work/back" && check cmp "$work/back" "$work/big.png"
mtype -i "$files" ::big-2.png > "$work/back" && check cmp "$work/back" "$work/big.png"
dd if="$img" of="$esp" bs=512 skip="$p1_first" count=$((p1_last - p1_first + 1)) status=none
check fsck.fat -n "$esp"
mtype -i "$esp" ::loader.efi > "$work/back" && check cmp "$work/back" "$work/a.png"

echo "-- the wrong GUID, a damaged GPT: not armed, nothing written"
sha_all=$(sha256sum "$img" | cut -d' ' -f1)
if "$tool" write "$img" 6067c6df-38b8-446b-a008-58b531441fa9 x txt "$work/a.txt" >/dev/null; then echo "  FAIL: wrong GUID armed"; fails=$((fails + 1)); fi
cp "$img" "$work/bad.img"
printf '\x00' | dd of="$work/bad.img" bs=1 seek=$((512 + 16)) conv=notrunc status=none  # primary header CRC
if "$tool" write "$work/bad.img" $GUID x txt "$work/a.txt" >/dev/null; then echo "  FAIL: bad header CRC armed"; fails=$((fails + 1)); fi
check test "$(sha256sum "$img" | cut -d' ' -f1)" = "$sha_all"

echo "-- full volume: a clean refusal, fsck.fat -n still clean"
check "$tool" fill "$img" $GUID chunk png "$work/big.png"
dd if="$img" of="$files" bs=512 skip="$p2_first" count=$((p2_last - p2_first + 1)) status=none
check fsck.fat -n "$files"
check sgdisk -v "$img"
check test "$(dd if="$img" bs=512 count="$p2_first" status=none | sha256sum | cut -d' ' -f1)" = "$gpt_sha_before"

# ---- C. a bigger stick: the image dd'd onto a larger medium (backup GPT not at the end) ----
say "C. the image on a bigger medium: the guard still arms, sgdisk sees the moved backup"
big=$work/bigstick.img
truncate -s 400M "$big"
dd if="$img" of="$big" conv=notrunc status=none
check "$tool" arm "$big" $GUID
check "$tool" write "$big" $GUID late txt "$work/a.txt"

if [ "$fails" = 0 ]; then echo "PASS: usb_files_host.sh"; else echo "FAIL: usb_files_host.sh: $fails"; exit 1; fi
