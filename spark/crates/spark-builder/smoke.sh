#!/bin/bash
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Smoke test of the preview builder on this machine (docs/PREVIEW_BUILDER.md §6):
#   tests (cargo test -p spark-builder, toolchains required), then the CLI on hello in JS, Python
#   and Rust (3 builds each, times), then refusals through the CLI.
# Usage: crates/spark-builder/smoke.sh [--bomb]   (--bomb: also a compile bomb under the default
#   limits, ~90 s). Needs crates/spark-builder/setup-tools.sh done; SPARK_TOOLS_PREFIX as there.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
. crates/spark-builder/env-local.sh
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$HOME/.cache/spark-target}
CARGO="nice -n 10 ${CARGO:-$HOME/.cargo/bin/cargo}"
J=${JOBS:-6}
T=$(mktemp -d "${TMPDIR:-/tmp}/sb-smoke.XXXXXX")
trap 'rm -rf "$T"' EXIT

[ -f build/sign/test-signing.key ] || $CARGO run -q -j $J -p spark-signer -- keygen build/sign
$CARGO build -q -j $J -p spark-builder -p spark-deploy
(cd guest/hostfns && $CARGO build -q -j $J --release --target wasm32-unknown-unknown)
B=$CARGO_TARGET_DIR/debug/spark-builder
RUST_WASM=$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/spark_guest_hostfns.wasm

echo "== cargo test -p spark-builder"
SPARK_BUILDER_REQUIRE=1 SPARK_TEST_RUST_WASM=$RUST_WASM $CARGO test -q -j $J -p spark-builder 2>&1 | grep -E "^test result|FAILED|panicked" || true

echo "== hello, 3 builds each (this machine, not a node)"
cat > "$T/app.js" <<'EOF'
export default { async fetch(request, env) { return new Response('hello from js\n'); } };
EOF
cat > "$T/app.py" <<'EOF'
from spark import Response

def fetch(request, env):
    return Response("hello from python\n")
EOF
for k in js python wasm; do
    case $k in js) src=$T/app.js ;; python) src=$T/app.py ;; wasm) src=$RUST_WASM ;; esac
    for i in 1 2 3; do
        $B build --kind $k "$src" -o "$T/out-$k" --name hello-$k | sed -n 2p | sed "s/^/$k #$i: /"
    done
done

echo "== refusals"
refuse() { # <label> <expected text> <build args...>
    local label=$1 want=$2; shift 2
    local out
    if out=$($B build "$@" -o "$T/refused" 2>&1); then echo "FAIL $label: built"; return 1; fi
    if grep -qF -- "$want" <<<"$out"; then echo "ok   $label: $(head -c 300 <<<"$out" | tr '\n' ' ')"; else echo "FAIL $label: $out"; return 1; fi
}
printf 'export default { fetch(r) { return new Response("x" } };\n' > "$T/bot.js"
refuse "JS syntax error" 'bot.js:1:52' --kind js "$T/bot.js"
python3 - "$T/evil.tgz" <<'EOF'
import io, sys, tarfile
with tarfile.open(sys.argv[1], "w:gz") as t:
    for name in ("index.js", "../../../../tmp/evil.js"):
        data = b"export default {}\n"
        i = tarfile.TarInfo(name); i.size = len(data); t.addfile(i, io.BytesIO(data))
EOF
refuse "archive with ../" '`..` is not allowed' --kind js "$T/evil.tgz"
head -c 11000000 /dev/zero | tr '\0' ' ' > "$T/big.js"
refuse "source over 10 MiB" 'the limit is 10 MiB' --kind js "$T/big.js"
if [ "${1:-}" = --bomb ]; then
    python3 - "$T/bomb.wat" <<'EOF'
import sys
n = 9000
body = " ".join(f"(local.set {(i*13+5)%n+1} (i64.add (local.get {i%n+1}) (local.get {(i*7+3)%n+1})))" for i in range(n*10))
tail = " ".join(f"(local.set 0 (i64.xor (local.get 0) (local.get {j+1})))" for j in range(n))
open(sys.argv[1], "w").write(f'(module (func (export "f") (param i64) (result i64) (local{" i64"*n}) (loop $l {body} (br_if $l (i64.ne (local.get 0) (i64.const 0)))) {tail} (local.get 0)))')
EOF
    "$CARGO_TARGET_DIR/debug/spark-deploy" wat2wasm "$T/bomb.wat" "$T/bomb.wasm"
    echo "compile bomb: $(stat -c %s "$T/bomb.wasm") bytes of wasm, default limits"
    s=$(date +%s)
    refuse "compile bomb (default limits)" 'compiling the binary took' --kind wasm "$T/bomb.wasm"
    echo "     stopped after $(( $(date +%s) - s )) s"
fi
echo "done"
