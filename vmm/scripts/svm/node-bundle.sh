#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Gap 2.1, first piece (docs/SVM_NODE.md): the service VM's node bundle — mkfs.xfs (xfsprogs), nft
# (nftables) and GNU cp (coreutils, for cp --reflink) with the libraries they need beyond the base rootfs — as a
# directory tree laid over libvmm's Buildroot rootfs (manager/sys/m1.mk, NODE=1). sshd, ssh-keygen, ssh-keyscan and
# busybox ip come with that rootfs already.
#
#   scripts/svm/node-bundle.sh OUT_DIR BASE_ROOTFS        (on an Ubuntu 24.04 host, no root needed)
#
# Source: the Ubuntu 24.04 .debs pinned in svm/guest/node-debs.lock (package, version, sha256), fetched with
# apt-get download into vendor/_downloads/svm-node-debs (apt checks them against its signed index) and checked
# against the lock again; unpacked with dpkg-deb -x. Ubuntu's glibc is not taken: the binaries run on the base
# rootfs's (Buildroot glibc 2.43; noble's binaries need <= 2.39).
# Checks: every NEEDED library of every ELF in the bundle is in the bundle or in the base rootfs; no file of the
# bundle is already in the base rootfs (nothing of it is replaced).
# Result: OUT_DIR/root (the tree), OUT_DIR/manifest (sha256 of each file), OUT_DIR/.ok. Idempotent.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT=$1
BASE=$2
LOCK=$ROOT/svm/guest/node-debs.lock
DL=$ROOT/vendor/_downloads/svm-node-debs
if [ -f "$OUT/.ok" ] && [ "$OUT/.ok" -nt "$LOCK" ] && [ "$OUT/.ok" -nt "$0" ]; then
  echo "[svm-node] $OUT up to date"; exit 0
fi
command -v apt-get >/dev/null && command -v dpkg-deb >/dev/null && command -v readelf >/dev/null \
  || { echo "[svm-node] needs apt-get, dpkg-deb, readelf (Ubuntu 24.04 host)" >&2; exit 1; }
mkdir -p "$DL"
rm -rf "$OUT"
mkdir -p "$OUT/x" "$OUT/root/usr/sbin" "$OUT/root/usr/lib" "$OUT/root/usr/local/bin" "$OUT/root/usr/share/doc/uno-node"

grep -v '^#' "$LOCK" | while read -r pkg ver sha pool; do
  [ -n "$pkg" ] || continue
  deb=$DL/$(basename "$pool")
  if [ ! -f "$deb" ]; then
    (cd "$DL" && apt-get download "$pkg=$ver" >/dev/null 2>&1) || { echo "[svm-node] apt-get download $pkg=$ver failed" >&2; exit 1; }
    # apt names the file with the epoch's ':' as %3a; the pool's name has no epoch
    [ -f "$deb" ] || mv "$DL/${pkg}_$(echo "$ver" | sed 's/:/%3a/')_amd64.deb" "$deb"
  fi
  echo "$sha  $deb" | sha256sum -c --status || { echo "[svm-node] sha256 mismatch: $deb" >&2; exit 1; }
  dpkg-deb -x "$deb" "$OUT/x/$pkg"
  # the package's copyright (licences of what the image carries)
  cp "$OUT/x/$pkg/usr/share/doc/$pkg/copyright" "$OUT/root/usr/share/doc/uno-node/$pkg.copyright" 2>/dev/null || true
done

X=$OUT/x
R=$OUT/root
cp "$X/xfsprogs/sbin/mkfs.xfs" "$R/usr/sbin/"
cp "$X/nftables/usr/sbin/nft" "$R/usr/sbin/"
# GNU cp beside busybox's /bin/cp (which has no --reflink), not in its place
cp "$X/coreutils/usr/bin/cp" "$R/usr/local/bin/cp"
# libraries (Ubuntu's multiarch dirs) into /usr/lib, where the base rootfs's loader looks; sonames kept as links
for d in "$X"/*/usr/lib/x86_64-linux-gnu "$X"/*/lib/x86_64-linux-gnu; do
  [ -d "$d" ] || continue
  find "$d" -maxdepth 1 -name 'lib*.so.*' \( -type f -o -type l \) -exec cp -P {} "$R/usr/lib/" \;
done
chmod 0755 "$R/usr/sbin/"* "$R/usr/local/bin/cp"

# the base rootfs's files (paths without the leading ./)
zcat "$BASE" | cpio -t --quiet 2>/dev/null | sed 's#^\./##' > "$OUT/base.list"
bad=0
# nothing of the bundle replaces a file of the base
(cd "$R" && find . ! -type d | sed 's#^\./##') | while read -r f; do
  grep -qx "$f" "$OUT/base.list" && { echo "[svm-node] $f is already in the base rootfs" >&2; echo x; }
done | grep -q x && bad=1
# every NEEDED library is in the bundle's /usr/lib or the base's /lib, /usr/lib
for f in "$R/usr/sbin/"* "$R/usr/local/bin/cp" "$R/usr/lib/"*; do
  [ -L "$f" ] && continue
  for n in $(readelf -d "$f" 2>/dev/null | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p'); do
    [ -e "$R/usr/lib/$n" ] || grep -qx -e "lib/$n" -e "usr/lib/$n" "$OUT/base.list" \
      || { echo "[svm-node] $(basename "$f") needs $n: not in the bundle nor in the base rootfs" >&2; bad=1; }
  done
done
[ $bad = 0 ] || exit 1
rm -rf "$X"
(cd "$R" && find . -type f | sort | xargs sha256sum) > "$OUT/manifest"
echo "[svm-node] bundle: $(find "$R" -type f | wc -l) files, $(du -sk "$R" | cut -f1) KiB in $R"
touch "$OUT/.ok"
