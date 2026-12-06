#!/bin/bash
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Fetch pinned third-party inputs for uno-vmm V0 into vendor/ (not in git). Idempotent.
# Pins and hashes: deps.lock. Each download lands in its own directory under vendor/_downloads.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
V="$ROOT/vendor"
mkdir -p "$V/_downloads/guest-images" "$V/guest-images/aarch64"

LIBVMM_URL=https://github.com/au-ts/libvmm.git
LIBVMM_REV=d2e37165285a28c7eae95501594d0807ea482c9c
SDDF_REV=1fb88897e84f3634e701c6e4a9fc9fe689ac7fbd
IMG_URL=https://trustworthy.systems/Downloads/libvmm/images
LINUX_NAME=8b1d3a8587c60428c79d3e1981e7b6a7c653e1f8-linux
LINUX_TGZ_SHA=eaa1832a4ed8a061764350e7f361d70eff67ed0bceae1eb52503f44c6aacc6c4
LINUX_IMG_SHA=97f5cdc699429928315b29b1f593849db0bd05bbce92901eddfd402ae8a4bb7a
ROOTFS_NAME=e800d52939b73281670df8598cb9c616dfd44f10-rootfs.cpio.gz
ROOTFS_TGZ_SHA=2a81b8845035c821187551f6a181a8d34c716fa24e23a3ab699d49a836ea1805
ROOTFS_SHA=4fe7456925c778497f918ae43f0ac7bcf6b466a3a8d49ab5f4ce256ac10f530d

say() { printf '[fetch-deps] %s\n' "$*"; }

# --- tools on the host -------------------------------------------------------------------------
missing=()
for t in qemu-system-aarch64 dtc mkfs.fat gdisk mtype cpio clang rustup python3.14; do
  command -v "$t" >/dev/null 2>&1 || missing+=("$t")
done
if [ ${#missing[@]} -gt 0 ]; then
  say "missing host tools: ${missing[*]}"
  if [ "$(uname -s)" = Linux ]; then
    say "  Linux stand: the apt packages of scripts/linux/docker/Dockerfile + scripts/linux/bootstrap.sh"
  else
    say "  brew install qemu dtc dosfstools gptfdisk mtools python@3.14   # dtc comes with qemu"
  fi
  exit 1
fi
rustup run 1.99.0 rustc --version >/dev/null 2>&1 || { say "need rust toolchain 1.99.0 + llvm-tools: rustup toolchain install 1.99.0 --profile minimal -c llvm-tools"; exit 1; }
RUST_HOST=$(rustup run 1.99.0 rustc -vV | sed -n 's/^host: //p')
[ -x "$(rustup run 1.99.0 rustc --print sysroot)/lib/rustlib/$RUST_HOST/bin/rust-lld" ] || { say "rust-lld missing in 1.99.0"; exit 1; }

# --- libvmm + sDDF at pinned commits -------------------------------------------------------------
if [ ! -d "$V/libvmm/.git" ]; then
  say "libvmm @ $LIBVMM_REV"
  git init -q "$V/libvmm"
  git -C "$V/libvmm" remote add origin "$LIBVMM_URL"
fi
if [ "$(git -C "$V/libvmm" rev-parse HEAD 2>/dev/null || true)" != "$LIBVMM_REV" ]; then
  git -C "$V/libvmm" fetch -q --depth 1 origin "$LIBVMM_REV"
  git -C "$V/libvmm" checkout -q --detach FETCH_HEAD
fi
git -C "$V/libvmm" submodule update --init --depth 1 dep/sddf >/dev/null 2>&1 || \
  git -C "$V/libvmm" submodule update --init dep/sddf
[ "$(git -C "$V/libvmm" rev-parse HEAD)" = "$LIBVMM_REV" ] || { say "libvmm not at pin"; exit 1; }
[ "$(git -C "$V/libvmm/dep/sddf" rev-parse HEAD)" = "$SDDF_REV" ] || { say "sddf not at pin"; exit 1; }
say "libvmm $LIBVMM_REV, sddf $SDDF_REV: OK"

# --- guest images (Linux 7.1.0 + Buildroot 2026.05.1 rootfs from the libvmm image server) --------
fetch_img() {  # name tgz_sha inner_file inner_sha
  local name=$1 tgz_sha=$2 inner=$3 inner_sha=$4
  local out="$V/guest-images/aarch64/$name/$inner"
  if [ -f "$out" ] && echo "$inner_sha  $out" | shasum -a 256 -c --status; then
    say "$name/$inner: OK"; return
  fi
  local tgz="$V/_downloads/guest-images/$name.tar.gz"
  [ -f "$tgz" ] || curl -sSfL -o "$tgz" "$IMG_URL/$name.tar.gz"
  echo "$tgz_sha  $tgz" | shasum -a 256 -c --status || { say "sha256 mismatch: $tgz"; exit 1; }
  # only the expected member; refuse absolute paths / ..
  tar -tzf "$tgz" | grep -E '(^/|\.\./)' && { say "unsafe paths in $tgz"; exit 1; }
  tar -xzf "$tgz" -C "$V/guest-images/aarch64" "$name/$inner"
  echo "$inner_sha  $out" | shasum -a 256 -c --status || { say "sha256 mismatch: $out"; exit 1; }
  rm -f "$tgz"    # keep only the extracted file (disk budget); re-downloaded and re-verified if needed
  say "$name/$inner: fetched and verified"
}
fetch_img "$LINUX_NAME" "$LINUX_TGZ_SHA" Image "$LINUX_IMG_SHA"
fetch_img "$ROOTFS_NAME" "$ROOTFS_TGZ_SHA" rootfs.cpio.gz "$ROOTFS_SHA"

# --- sdfgen (system description generator used by libvmm's virtio example) --------------------
if ! "$V/venv/bin/python" -c 'import sdfgen' >/dev/null 2>&1; then
  python3.14 -m venv "$V/venv"
  REQ=$ROOT/scripts/requirements-sdfgen.txt
  [ "$(uname -s)" = Linux ] && REQ=$ROOT/scripts/linux/requirements-sdfgen.txt
  "$V/venv/bin/pip" install -q --no-cache-dir --only-binary :all: --require-hashes -r "$REQ"
fi
say "sdfgen $("$V/venv/bin/python" -c 'from importlib.metadata import version; print(version("sdfgen"))'): OK"

# --- Microkit SDK 2.3.1 (deps.lock microkit-sdk-linux, PGP-checked) ------------------------------
SDK="${MICROKIT_SDK:-$ROOT/vendor/microkit/microkit-sdk-2.3.1}"
[ "$(cat "$SDK/VERSION" 2>/dev/null)" = "2.3.1" ] || "$ROOT/scripts/linux/install-microkit-sdk.sh"
[ "$(cat "$SDK/VERSION" 2>/dev/null)" = "2.3.1" ] || { say "Microkit SDK 2.3.1 not found at $SDK (scripts/linux/install-microkit-sdk.sh)"; exit 1; }
say "Microkit SDK $SDK: OK"

# --- vendor/spark: Spark's patched Microkit and kernel patches, built from scripts/linux/spark-patches ---
"$ROOT/scripts/linux/make-spark-mirror.sh"

# --- crates of the workspaces with external deps: image/ and boot/efi/ build with --locked --offline ---
for w in image boot/efi; do (cd "$ROOT/$w" && rustup run 1.99.0 cargo fetch --locked -q); done
say "cargo fetch (image, boot/efi): OK"
