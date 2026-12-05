#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# files_disk.sh <image> <guid> [size-mib] [files-mib]: a disk that looks like the boot stick for the files stand
# (docs/V4_USB_FILES.md step 2): GPT, partition 1 an ESP-like FAT16 (type ef00, label UNOBOOT, a filler file: what must
# never change), partition 2 Basic Data (0700) named UNO-FILES with the given unique GUID, FAT32 label UNO-FILES, a
# README.txt. Tools: sgdisk, mkfs.fat (>= 4.2 for --offset), mtools. Default 96 MiB with 64 MiB of files (FAT32 needs
# >= 33 MiB).
set -eu
img=$1 guid=$2 size=${3:-96} files=${4:-64}
for t in sgdisk mkfs.fat mcopy; do command -v $t >/dev/null || { echo "files_disk: $t missing"; exit 1; }; done
rm -f "$img"
truncate -s ${size}M "$img"
esp_end=$(( (size - files) * 2048 - 1 ))              # sectors: partition 1 from 2048 to the files partition
sgdisk -o -n 1:2048:$esp_end -t 1:ef00 -c 1:UNOBOOT -n 2:0:0 -t 2:0700 -u 2:"$guid" -c 2:UNO-FILES "$img" >/dev/null
p2=$(sgdisk -i 2 "$img" | awk '/First sector/{print $3}')
p2n=$(sgdisk -i 2 "$img" | awk '/First sector/{a=$3} /Last sector/{b=$3} END{print b-a+1}')
mkfs.fat -F 16 -n UNOBOOT --offset 2048 "$img" $(( (esp_end - 2048 + 1) / 2 )) >/dev/null
mkfs.fat -F 32 -n UNO-FILES --offset $p2 "$img" $(( p2n / 2 )) >/dev/null
tmp=$(mktemp -d)
head -c 200000 /dev/urandom > $tmp/filler.bin           # the "ESP": must come back byte for byte
printf 'UNO-FILES: files the device writes for you (docs/V4_USB_FILES.md).\n' > $tmp/README.txt
mcopy -i "$img@@$((2048 * 512))" $tmp/filler.bin ::/filler.bin
mcopy -i "$img@@$((p2 * 512))" $tmp/README.txt ::/README.txt
rm -rf $tmp
sgdisk -v "$img" | grep -q "No problems found" || { echo "files_disk: sgdisk -v not clean"; exit 1; }
echo "files_disk: $img ($size MiB): partition 1 UNOBOOT 2048..$esp_end, partition 2 UNO-FILES from $p2 ($p2n sectors), GUID $guid"
