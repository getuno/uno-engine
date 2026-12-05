#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# V5a: fetch the x86_64 guest images prebuilt by the libvmm project (Linux 7.1.0 bzImage +
# Buildroot rootfs, the defaults of libvmm d2e3716's x86 examples) into vendor/guest-images/x86_64,
# sha256-checked (pins in deps.lock). Idempotent. Only the two needed files are kept.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
V=$ROOT/vendor
URL=https://trustworthy.systems/Downloads/libvmm/images
mkdir -p "$V/guest-images/x86_64"
fetch() { # name tgz_sha inner inner_sha
  name=$1; tgz_sha=$2; inner=$3; inner_sha=$4
  out=$V/guest-images/x86_64/$name/$inner
  if [ -f "$out" ] && echo "$inner_sha  $out" | shasum -a 256 -c --status; then
    echo "[v5-fetch] $name/$inner: OK"; return
  fi
  dl=$V/_downloads/guest-images-x86_64
  mkdir -p "$dl"
  tgz=$dl/$name.tar.gz
  [ -f "$tgz" ] || curl -sSfL -o "$tgz" "$URL/$name.tar.gz"
  echo "$tgz_sha  $tgz" | shasum -a 256 -c --status || { echo "[v5-fetch] sha256 mismatch: $tgz" >&2; exit 1; }
  if tar -tzf "$tgz" | grep -E '(^/|\.\./)'; then echo "[v5-fetch] unsafe paths in $tgz" >&2; exit 1; fi
  tar -xzf "$tgz" -C "$V/guest-images/x86_64" "$name/$inner"
  echo "$inner_sha  $out" | shasum -a 256 -c --status || { echo "[v5-fetch] sha256 mismatch: $out" >&2; exit 1; }
  rm -f "$tgz"
  echo "[v5-fetch] $name/$inner: fetched and verified"
}
fetch ad68a1c839149465454d059b32fb2a3593404268-linux \
  953de199697df08da4379e8bee84891dffe7adf172a1984aced41901e6557e0d bzImage \
  c438701bc73f0b08241990cdd223dee631dc514baedf6ca31bba087339b65aff
fetch a0b53ecb5c7d68a1c89b843d3ad07508ba9af9a3-rootfs.cpio.gz \
  b7a849649f0e66b753d9ab0cd8093c4c1892e89e92fd6c1dcb46045c8d301670 rootfs.cpio.gz \
  78b2def2cfc30ded8663a6f89064af8b03253afcc4ddb4e03356f67bb57ee36f
command -v iasl >/dev/null || { echo "[v5-fetch] need iasl (ACPI compiler): brew install acpica" >&2; exit 1; }
