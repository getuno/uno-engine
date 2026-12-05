#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# esp_gate.sh <before.img> <after.img>: the gate of docs/V4_USB_FILES.md "Interface with Spark" for a write run of the stick —
# the usb PD may change partition 2 (UNO-FILES) and nothing else:
#   1. the raw sectors outside partitions 1 and 2 (the protective MBR, both GPTs, the gaps) are sha256-equal;
#   2. the ESP (partition 1) is fsck.fat -n clean, and its files, one by one (mcopy to a tmp dir), are sha256-equal —
#      except \uno\boot.log (the loader appends to it on every boot: excluded) and \uno\device.key, which is compared only
#      with cmp and reported as «same» / «differs»: its bytes and its hash are never printed (the device key rule);
#   3. partition 2 is fsck.fat -n clean.
# «before» must be the image AFTER the first boot (the loader creates boot.log and device.key then).
set -eu
before=$1 after=$2
range() { sgdisk -i "$2" "$1" | awk '/First sector/{a=$3} /Last sector/{b=$3} END{print a, b}'; }
read -r a1 b1 <<<"$(range "$before" 1)"
read -r a2 b2 <<<"$(range "$before" 2)"
total=$(( $(stat -c %s "$before") / 512 ))
[ "$(stat -c %s "$after")" = "$(stat -c %s "$before")" ] || { echo "esp_gate: FAIL: image sizes differ"; exit 1; }
echo "esp_gate: partitions 1: $a1..$b1 (ESP), 2: $a2..$b2 (UNO-FILES), $total sectors"
fail=0
# 1. outside the partitions
outside() { # <img>: the sectors not in partition 1 or 2, in order
    local img=$1 lo=0 s
    for s in "$a1 $b1" "$a2 $b2"; do
        set -- $s
        if [ "$1" -gt "$lo" ]; then dd if="$img" bs=512 skip=$lo count=$(( $1 - lo )) status=none; fi
        lo=$(( $2 + 1 ))
    done
    if [ "$lo" -lt "$total" ]; then dd if="$img" bs=512 skip=$lo count=$(( total - lo )) status=none; fi
}
if [ "$a1" -lt "$a2" ]; then
    ob=$(outside "$before" | sha256sum | cut -c1-16); oa=$(outside "$after" | sha256sum | cut -c1-16)
    if [ "$ob" = "$oa" ]; then echo "esp_gate: outside partitions 1 and 2: same ($ob)"; else echo "esp_gate: FAIL: outside the partitions differs ($ob -> $oa)"; fail=1; fi
else
    echo "esp_gate: FAIL: partition 1 is not before partition 2"; exit 1
fi
# 2. the ESP, file by file
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
dd if="$before" of="$tmp/esp0.img" bs=512 skip=$a1 count=$(( b1 - a1 + 1 )) status=none
dd if="$after" of="$tmp/esp1.img" bs=512 skip=$a1 count=$(( b1 - a1 + 1 )) status=none
for i in 0 1; do
    fsck.fat -n "$tmp/esp$i.img" > "$tmp/fsck$i.txt" 2>&1 || { echo "esp_gate: FAIL: fsck.fat -n of the ESP ($i)"; cat "$tmp/fsck$i.txt"; fail=1; }
done
mkdir -p "$tmp/e0" "$tmp/e1"
mcopy -s -n -i "$tmp/esp0.img" ::/ "$tmp/e0" > /dev/null 2>&1
mcopy -s -n -i "$tmp/esp1.img" ::/ "$tmp/e1" > /dev/null 2>&1
dk=$(find "$tmp/e0" -ipath "$tmp/e0/uno/device.key" -type f | head -1)
[ -n "$dk" ] || { echo "esp_gate: FAIL: «before» has no \\uno\\device.key — it must be the image AFTER the first boot"; exit 1; }
n=0 same=0
while IFS= read -r -d '' f; do
    rel=${f#"$tmp/e0/"}
    lower=$(echo "$rel" | tr 'A-Z' 'a-z')
    case "$lower" in
    uno/boot.log) echo "esp_gate: ESP $rel: excluded (the loader's boot log)"; continue ;;
    uno/device.key)
        if [ -f "$tmp/e1/$rel" ] && cmp -s "$f" "$tmp/e1/$rel"; then echo "esp_gate: ESP $rel: same"; else echo "esp_gate: FAIL: ESP $rel differs or is missing"; fail=1; fi
        continue ;;
    esac
    n=$(( n + 1 ))
    if [ -f "$tmp/e1/$rel" ] && [ "$(sha256sum < "$f")" = "$(sha256sum < "$tmp/e1/$rel")" ]; then same=$(( same + 1 )); else echo "esp_gate: FAIL: ESP $rel differs or is missing"; fail=1; fi
done < <(find "$tmp/e0" -type f -print0 | sort -z)
extra=$(cd "$tmp/e1" && find . -type f | sort | grep -v -i -E '^\./uno/(boot\.log|device\.key)$' | while read -r f; do [ -f "$tmp/e0/$f" ] || echo "$f"; done)
[ -z "$extra" ] || { echo "esp_gate: FAIL: new files on the ESP: $extra"; fail=1; }
echo "esp_gate: ESP files sha256-equal: $same of $n (boot.log excluded, device.key by cmp)"
# 3. partition 2
dd if="$after" of="$tmp/p2.img" bs=512 skip=$a2 count=$(( b2 - a2 + 1 )) status=none
fsck.fat -n "$tmp/p2.img" > "$tmp/fsck2.txt" 2>&1 || { echo "esp_gate: FAIL: fsck.fat -n of UNO-FILES"; cat "$tmp/fsck2.txt"; fail=1; }
echo "esp_gate: UNO-FILES: $(tail -1 "$tmp/fsck2.txt")"
mdir -i "$tmp/p2.img" ::/ 2>/dev/null | grep -v -E "^ *(Volume|Directory)|bytes free|^$" | sed 's/^/esp_gate: UNO-FILES  /'
if [ "$fail" = 0 ]; then echo "esp_gate: PASS"; else echo "esp_gate: FAIL"; exit 1; fi
