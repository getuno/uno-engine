#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# files_check.sh <before.img> <after.img> <guid>: after the files stand ran (make usb-qemu-files) — on the host:
#   1. every byte outside partition 2 is as before (the GPT, partition 1 "ESP", the backup GPT),
#   2. sgdisk -v and fsck.fat -n of partition 2 are clean,
#   3. the files the PD wrote read back with the exact bytes (stand.txt: (i*7+1)&255 over 100000 bytes; stand-2.txt: A..Z
#      over 4096; report.html: the fixed line; ring.txt through the UFL1 ring: (i*3+7)&255 over 30000); README.txt untouched.
set -eu
before=$1 after=$2 guid=$3
p1=$(sgdisk -i 2 "$after" | awk '/First sector/{print $3}')
p2=$(sgdisk -i 2 "$after" | awk '/Last sector/{print $3}')
sgdisk -i 2 "$after" | grep -qi "$guid" || { echo "files_check: FAIL: partition 2 GUID is not $guid"; exit 1; }
echo "files_check: partition 2 LBA $p1..$p2"
outside=$(cmp -l "$before" "$after" 2>/dev/null | awk -v a=$p1 -v b=$p2 '{s=int(($1-1)/512); if (s<a || s>b) n++} END{print n+0}')
changed=$(cmp -l "$before" "$after" 2>/dev/null | awk '{print int(($1-1)/512)}' | sort -u | wc -l)
[ "$outside" = 0 ] || { echo "files_check: FAIL: $outside byte(s) changed outside partition 2"; exit 1; }
echo "files_check: outside partition 2 nothing changed; $changed sector(s) changed inside"
sgdisk -v "$after" | grep -q "No problems found" || { echo "files_check: FAIL: sgdisk -v"; sgdisk -v "$after"; exit 1; }
tmp=$(mktemp -d); trap 'rm -rf $tmp' EXIT
dd if="$after" of=$tmp/p2.img bs=512 skip=$p1 count=$((p2 - p1 + 1)) status=none
fsck.fat -n $tmp/p2.img > $tmp/fsck.txt 2>&1 || { echo "files_check: FAIL: fsck.fat -n"; cat $tmp/fsck.txt; exit 1; }
tail -1 $tmp/fsck.txt
python3 -I - "$tmp/p2.img" <<'PY'
import subprocess, sys
img = sys.argv[1]
def mtype(name):
    return subprocess.run(["mtype", "-i", img, "::/" + name], stdout=subprocess.PIPE, check=True).stdout
want = {
    "stand.txt": bytes((i * 7 + 1) & 255 for i in range(100000)),
    "stand-2.txt": bytes(ord('A') + i % 26 for i in range(4096)),
    "report.html": b"<html><body><p>UNO files stand</p></body></html>\n",
    "ring.txt": bytes((i * 3 + 7) & 255 for i in range(30000)),
    "README.txt": b"UNO-FILES: files the device writes for you (docs/V4_USB_FILES.md).\n",
}
listing = subprocess.run(["mdir", "-i", img, "::/"], stdout=subprocess.PIPE, text=True, check=True).stdout
bad = 0
for name, data in want.items():
    got = mtype(name)
    ok = got == data
    bad += not ok
    print("files_check: %-12s %6d bytes %s" % (name, len(got), "ok" if ok else "MISMATCH (want %d bytes)" % len(data)))
names = [l.split()[0] for l in listing.splitlines() if l.strip() and not l.startswith(" ") and "<DIR>" not in l]
print("files_check: root entries: " + ", ".join(l.strip() for l in listing.splitlines() if l.strip()[:1].isalnum() and "bytes" not in l and "Volume" not in l and "Directory" not in l))
sys.exit(1 if bad else 0)
PY
echo "files_check: PASS"
