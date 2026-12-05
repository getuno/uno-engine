#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Lose host N, keep the data (M1_SPEC §14): a node writes with its copy keeper (strict), its
# state and journal are deleted, a new node is restored from the keeper's copy (FND_RESTORE),
# the heads and journals match, the copy continues on the same stream.
#
#   scripts/fnd-repl-restore-demo.sh [file|log|pdsim] [fill]
#
# `fill`: extra transfers before the loss (default 2000), to time the restore of a bigger
# journal. Binaries from $B (default $CARGO_TARGET_DIR/release): uno-foundation-serve,
# uno-repl-recv, uno-ticket. Everything lives in a fresh 0700 temp dir, one-off keys, removed
# at the end (KEEP=1 keeps it). Uses bash, curl, python3.
set -euo pipefail

KIND="${1:-log}"
FILL="${2:-2000}"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
B="${B:-${CARGO_TARGET_DIR:-$HERE/target}/release}"
for x in uno-foundation-serve uno-repl-recv uno-ticket; do
  [ -x "$B/$x" ] || { echo "no $B/$x (cargo build --release -p uno-foundation-serve -p uno-ticket -p uno-repl --features uno-repl/std)" >&2; exit 2; }
done
L="$(mktemp -d /tmp/fnd-restore-demo.XXXXXX)"
chmod 700 "$L"
PIDS=()
cleanup() {
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  [ "${KEEP:-0}" = 1 ] && echo "kept $L" || rm -rf "$L"
}
trap cleanup EXIT
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
KP="$(free_port)"; NP="$(free_port)"
URL="http://127.0.0.1:$NP"

# One-off keys: node, keeper, link.
val() { sed -n "s/^$1=//p"; }
NODE="$("$B/uno-repl-recv" keygen)"; KEEPER="$("$B/uno-repl-recv" keygen)"; PSK="$("$B/uno-repl-recv" psk)"
( umask 077
  { echo "$PSK"; echo "REPL_KEEPER_KEY=$(val seed <<<"$KEEPER")"; echo "REPL_NODE_PUB=$(val public <<<"$NODE")"; } >"$L/keeper.env"
  { echo "$PSK"; echo "REPL_NODE_KEY=$(val seed <<<"$NODE")"; echo "REPL_KEEPER_PUB=$(val public <<<"$KEEPER")"; } >"$L/node.env" )
"$B/uno-ticket" keygen "$L/root.key" >/dev/null
ROOT_PUB="$("$B/uno-ticket" pubkey --key "$L/root.key")"
case "$KIND" in
  file) STORE=file ;;
  log | pdsim) STORE="$KIND:$L/state/journal.img" ;;
  *) echo "kind: file, log or pdsim" >&2; exit 2 ;;
esac

"$B/uno-repl-recv" serve --dir "$L/keeper" --addr "127.0.0.1:$KP" --key-file "$L/keeper.env" --quiet 2>"$L/keeper.log" &
PIDS+=($!)
node() { # extra env (e.g. FND_RESTORE=…) → starts host N, waits until it answers
  env FND_ROOT_PUBKEY="$ROOT_PUB" FND_STATE="$L/state" FND_STORE="$STORE" FND_STORE_SIZE=256 FND_ADDR="127.0.0.1:$NP" \
    FND_REPL="127.0.0.1:$KP" FND_REPL_KEY_FILE="$L/node.env" "$@" "$B/uno-foundation-serve" 2>>"$L/node.log" &
  NODE_PID=$!
  PIDS+=($NODE_PID)
  for _ in $(seq 1 600); do curl -s -o /dev/null "$URL/v1/whoami" && return 0; kill -0 $NODE_PID 2>/dev/null || break; sleep 0.05; done  # gitleaks:allow (no credentials: --user below is uno-ticket's own flag)
  echo "host N did not start:"; tail -3 "$L/node.log"; return 1
}
ticket() { "$B/uno-ticket" issue --key "$L/root.key" --user "${3:-admin}" --app "$2" --space "$1" --right read --right op --right admin --expires 2027-01-01T00:00:00Z; }
views() { # heads + whole journals + verify of both spaces, one line each
  for s in bank:main tracker:acme; do
    t="$(ticket "$s" "${s%%:*}")"
    for p in head "log?limit=100000" verify; do curl -sS -H "authorization: Bearer $t" "$URL/v1/spaces/$s/$p"; echo; done
  done
}
fill() { # $1 transfers alice <-> bob on bank:main over one keep-alive connection
  python3 - "$NP" "$1" "$(ticket bank:main bank alice)" "$(ticket bank:main bank bob)" <<'EOF'
import http.client, json, sys
port, n, ta, tb = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4]
c = http.client.HTTPConnection("127.0.0.1", port)
for i in range(n):
    a, b, t = ("alice", "bob", ta) if i % 2 == 0 else ("bob", "alice", tb)
    body = json.dumps({"op": "transfer", "args": {"from": a, "to": b, "amount": 1}, "id": f"fill-{port}-{i}"})
    c.request("POST", "/v1/spaces/bank:main/op", body, {"authorization": "Bearer " + t, "content-type": "application/json"})
    r = c.getresponse(); r.read()
    assert r.status == 200 and r.getheader("x-uno-durability") == "node+copy", (i, r.status, r.getheader("x-uno-durability"))
EOF
}
smoke() { FND_KEY="$L/root.key" UNO_TICKET="$B/uno-ticket" "$HERE/scripts/fnd-smoke.sh" "$URL" | tail -1; }

echo "== $KIND: node with its keeper (strict)"
node || exit 1
smoke
fill "$FILL"
views >"$L/before"
"$B/uno-repl-recv" status --dir "$L/keeper"

echo "== the node is lost: process killed, state and journal deleted"
kill -9 "$NODE_PID"; wait "$NODE_PID" 2>/dev/null || true
rm -rf "$L/state"
"$B/uno-repl-recv" export --dir "$L/keeper" --stream fnd-n --format copy --out "$L/fnd-n.copy"

echo "== a tampered copy is refused"
python3 -c 'import sys; p=sys.argv[1]; b=bytearray(open(p,"rb").read()); b[len(b)//2]^=1; open(p+".bad","wb").write(b)' "$L/fnd-n.copy"
if node FND_RESTORE="$L/fnd-n.copy.bad" >/dev/null; then echo "FAIL: restored from a tampered copy"; exit 1; fi
grep -m1 "does not verify" "$L/node.log" | cut -c1-200
[ ! -e "$L/state/journal.img" ] && [ ! -e "$L/state/store.log" ] && echo "nothing written"

echo "== a new node from the keeper's copy"
t0=$(date +%s%N)
node FND_RESTORE="$L/fnd-n.copy" || exit 1
echo "restore + start: $(( ($(date +%s%N) - t0) / 1000000 )) ms"
grep -m1 "FND_RESTORE:" "$L/node.log"
views >"$L/after"
cmp "$L/before" "$L/after" && echo "heads, journals and verify: identical to the lost node"
echo "spaces verifying: $(grep -c '"ok":true' "$L/after") of 2"
smoke
"$B/uno-repl-recv" verify --dir "$L/keeper" --stream fnd-n
"$B/uno-repl-recv" status --dir "$L/keeper"
grep -E "\[repl\].*synced" "$L/node.log" | tail -1
