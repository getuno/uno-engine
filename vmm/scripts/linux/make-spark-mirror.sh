#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Linux counterpart of the files uno-vmm reads from a Spark checkout on macOS (read-only there).
# Builds vendor/spark with the same layout (scripts get SPARK / SPARK_ENGINE = vendor/spark from
# scripts/linux/host.mk), so the macOS-oriented v2/v5/svm scripts need no path changes:
#   vendor/spark/cells/patches/*.patch                           copies of ../spark/cells/patches (sha256-checked)
#   vendor/spark/vendor/microkit/microkit-sdk-2.3.1              -> the PGP-verified linux-x86-64 SDK
#   vendor/spark/vendor/cells/microkit-src/microkit              Microkit 2.3.1 source + Spark cells patches
#   vendor/spark/vendor/cells/sdk/microkit-sdk-2.3.1-cells/      aarch64 boards with the patched capDL initialiser,
#                                                                built here from rust-sel4 dbe6445 + patches
# Same recipe as Spark's own SDK build (aarch64 part only; x86 uses the upstream initialiser).
# Needs: rustup 1.99.0 (install-rust.sh), Microkit SDK (install-microkit-sdk.sh), git, patch, libclang (apt libclang1-18).
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/scripts/linux/lib.sh"
S=$ROOT/vendor/spark
P=$ROOT/scripts/linux/spark-patches
UP=$ROOT/vendor/microkit/microkit-sdk-2.3.1
RS_REV=dbe6445d56059ed9a757e53c7137892aece1d179
RS_SHA=34e8d94b54bc68c0bff4eef035ae8fc498f2e5f356f6261e8a86ab086300e1d2
MK_REV=ec86afdcd662b5976d11d4994acf1b11a2979882
V=$S/vendor/cells
RS=$V/rust-sel4/rust-sel4-$RS_REV
MK=$V/microkit-src/microkit
OUT=$V/sdk/microkit-sdk-2.3.1-cells
export RUSTUP_HOME=${RUSTUP_HOME:-$UNO_OPT/rustup} CARGO_HOME=${CARGO_HOME:-$UNO_OPT/cargo}
export PATH=$CARGO_HOME/bin:$PATH
export RUSTUP_TOOLCHAIN=1.99.0
export LIBCLANG_PATH=${LIBCLANG_PATH:-/usr/lib/llvm-18/lib}
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-8}   # shared server: never more than -j10
TGT=$ROOT/build/cells-target
say() { printf '[spark-mirror] %s\n' "$*"; }

[ "$(cat "$UP/VERSION" 2>/dev/null)" = 2.3.1 ] || { say "run scripts/linux/install-microkit-sdk.sh first"; exit 1; }
(cd "$P" && if command -v sha256sum >/dev/null; then sha256sum -c --quiet SHA256SUMS; else shasum -a 256 -c --quiet SHA256SUMS; fi) \
  || { say "spark patches differ from SHA256SUMS"; exit 1; }
# drift check against a Spark checkout when SPARK_UPSTREAM names one (e.g. SPARK_UPSTREAM=/path/to/spark)
if [ -n "${SPARK_UPSTREAM:-}" ] && [ -d "$SPARK_UPSTREAM/cells/patches" ] && ! diff -rq -x SHA256SUMS "$P" "$SPARK_UPSTREAM/cells/patches" >/dev/null; then
  say "WARNING: scripts/linux/spark-patches differs from $SPARK_UPSTREAM/cells/patches"
fi

mkdir -p "$S/cells/patches" "$S/vendor/microkit" "$V/_downloads" "$V/rust-sel4" "$V/microkit-src" "$V/sdk" "$ROOT/build"
cp "$P"/*.patch "$S/cells/patches/"
ln -sfn "$UP" "$S/vendor/microkit/microkit-sdk-2.3.1"

if [ ! -d "$RS" ]; then
  T=$V/_downloads/rust-sel4-dbe6445.tar.gz
  [ -f "$T" ] || curl -sSfL -o "$T" "https://codeload.github.com/seL4/rust-sel4/tar.gz/$RS_REV"
  sha256_check "$RS_SHA" "$T" || { say "rust-sel4 sha256 mismatch"; exit 1; }
  tar -xzf "$T" -C "$V/rust-sel4"
  for p in rust-sel4-capdl-control-caps rust-sel4-x86-execute-never; do
    (cd "$RS" && patch -p1 -F0 -s < "$P/$p.patch")
  done
fi
if [ ! -d "$MK" ]; then
  git clone -q --depth 1 --branch 2.3.1 https://github.com/seL4/microkit.git "$MK"
  [ "$(git -C "$MK" rev-parse HEAD)" = "$MK_REV" ] || { say "microkit 2.3.1 tag is not $MK_REV"; rm -rf "$MK"; exit 1; }
  for p in microkit-2.3.1-cells microkit-2.3.1-x86-execute-never; do
    (cd "$MK" && patch -p1 -F0 -s < "$P/$p.patch")
  done
  python3 -I - "$MK/Cargo.toml" "$RS" <<'PY'
import sys
p, rs = sys.argv[1], sys.argv[2]
s = open(p).read()
git = 'git = "https://github.com/seL4/rust-sel4"\nrev = "dbe6445d56059ed9a757e53c7137892aece1d179"'
for name, sub in (("sel4-capdl-initializer", ""), ("sel4-capdl-initializer-types", "/types")):
    s = s.replace('[workspace.dependencies.%s]\n%s' % (name, git),
                  '[workspace.dependencies.%s]\npath = "%s/crates/sel4-capdl-initializer%s"' % (name, rs, sub))
assert git not in s
open(p, 'w').write(s)
PY
fi

for cfg in debug release; do
  D=$OUT/board/qemu_virt_aarch64/$cfg
  if [ -f "$D/elf/initialiser.elf" ]; then say "initialiser $cfg: already built"; continue; fi
  say "initialiser aarch64 $cfg (cargo)"
  rm -rf "$D"; mkdir -p "$OUT/board/qemu_virt_aarch64"
  cp -R "$UP/board/qemu_virt_aarch64/$cfg" "$D"
  chmod -R u+w "$D"
  (cd "$MK" && RUSTC_BOOTSTRAP=1 SEL4_INCLUDE_DIRS="$D/include" CARGO_TARGET_DIR=$TGT/mk-init \
     nice -n 10 cargo build --target aarch64-unknown-none --release -p initialiser > "$ROOT/build/cells-init-$cfg.log" 2>&1) \
     || { tail -30 "$ROOT/build/cells-init-$cfg.log"; exit 1; }
  cp "$TGT/mk-init/aarch64-unknown-none/release/initialiser" "$D/elf/initialiser.elf"
done
say "done: $S"
