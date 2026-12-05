#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Host N (uno-foundation-serve) end-to-end in every store mode — `file`, `log:` (uno-store-log),
# `pdsim:` (the Storage PD on its native harness) — each twice (fresh and after a restart), then the
# same three with the copy keeper (uno-repl-recv, strict) in front; the keeper's copy is verified.
# Usage: scripts/fnd-smoke-all.sh   (env: FND_STORE_SIZE MiB, default 64; FND_SMOKE_DIR; CARGO_TARGET_DIR)
# Expect seven lines "MODE …: passed 35, failed 0 | … passed 35, failed 0" (six without the op cell module) and "keeper verify …: ok".
export FND_STORE_SIZE=${FND_STORE_SIZE:-64} PATH=$HOME/.cargo/bin:$PATH CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$HOME/fnd-work/target-ds} CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-4}
cd "$(dirname "$0")/.."
cargo build -p uno-foundation-serve -p uno-ticket -p uno-repl --features uno-repl/std --bin uno-foundation-serve --bin uno-ticket --bin uno-repl-recv 2>&1 | grep -E '^error|Finished'
B=$CARGO_TARGET_DIR/debug; W=${FND_SMOKE_DIR:-/tmp/fnd-smoke-all}; rm -rf $W; mkdir -p $W; chmod 700 $W
$B/uno-ticket keygen $W/root.key >/dev/null 2>&1 || $B/uno-ticket keygen $W/root.key
PUB=$($B/uno-ticket pubkey --key $W/root.key)
# A free TCP port on 127.0.0.1 (other sessions on a shared machine park servers on 8xxx/9xxx).
free_port() {
  python3 - <<'PY'
import socket
s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()
PY
}
KEEPER_PORT=$(free_port)
run_mode() { # name store-spec extra-env...
  local name=$1 store=$2; shift 2
  local port; port=$(free_port)
  rm -rf $W/state-$name; mkdir -p $W/state-$name
  env FND_ROOT_PUBKEY=$PUB FND_STATE=$W/state-$name FND_STORE="$store" FND_ADDR=127.0.0.1:$port "$@" $B/uno-foundation-serve > $W/$name.log 2>&1 &
  local pid=$!
  for i in $(seq 1 200); do curl -s -o /dev/null http://127.0.0.1:$port/v1/whoami && break; sleep 0.2; done
  local out; out=$(FND_KEY=$W/root.key UNO_TICKET=$B/uno-ticket scripts/fnd-smoke.sh http://127.0.0.1:$port 2>&1)
  local tally; tally=$(echo "$out" | grep -E 'PASS|FAIL|passed|failed' | tail -1)
  echo "$out" > $W/$name.smoke.log
  # restart: heads must survive
  kill $pid; wait $pid 2>/dev/null
  env FND_ROOT_PUBKEY=$PUB FND_STATE=$W/state-$name FND_STORE="$store" FND_ADDR=127.0.0.1:$port "$@" $B/uno-foundation-serve >> $W/$name.log 2>&1 &
  pid=$!
  for i in $(seq 1 200); do curl -s -o /dev/null http://127.0.0.1:$port/v1/whoami && break; sleep 0.2; done
  local out2; out2=$(SMOKE_TRACKER=tracker:r$RANDOM SMOKE_BANK=bank:r$RANDOM FND_KEY=$W/root.key UNO_TICKET=$B/uno-ticket scripts/fnd-smoke.sh http://127.0.0.1:$port 2>&1)
  local tally2; tally2=$(echo "$out2" | grep -E 'PASS|FAIL|passed|failed' | tail -1)
  echo "$out2" > $W/$name.smoke2.log
  kill $pid; wait $pid 2>/dev/null
  echo "MODE $name [$store]: first: $tally | after restart (fresh spaces): $tally2"
}
run_mode file file
run_mode log "log:$W/journal-log.img"
run_mode pdsim "pdsim:$W/journal-pd.img"
# ops in their own cells (guest/fnd-oprun), when the module is built (scripts/fnd-oprun-build.sh or FND_OPRUN_WASM)
OPRUN=${FND_OPRUN_WASM:-$(ls guest/fnd-oprun/target/wasm32-wasip1/release/fnd_oprun.wasm $HOME/.cache/uno-vmm-build/fnd-ds/guest-oprun/wasm32-wasip1/release/fnd_oprun.wasm 2>/dev/null | head -1)}
if [ -n "$OPRUN" ] && [ -f "$OPRUN" ]; then run_mode cell file FND_RUNNER=cell:$OPRUN; else echo "MODE cell: skipped (no fnd_oprun.wasm; scripts/fnd-oprun-build.sh)"; fi
# keeper
mkdir -p $W/keeper; chmod 700 $W/keeper
NODE=$($B/uno-repl-recv keygen); KEEP=$($B/uno-repl-recv keygen); PSK=$($B/uno-repl-recv psk)
nseed=$(echo "$NODE" | grep -io 'seed[=: ]*[0-9a-f]*' | grep -o '[0-9a-f]\{64\}'); npub=$(echo "$NODE" | grep -io 'public[=: ]*[0-9a-f]*' | grep -o '[0-9a-f]\{64\}')
kseed=$(echo "$KEEP" | grep -io 'seed[=: ]*[0-9a-f]*' | grep -o '[0-9a-f]\{64\}'); kpub=$(echo "$KEEP" | grep -io 'public[=: ]*[0-9a-f]*' | grep -o '[0-9a-f]\{64\}')
psk=$(echo "$PSK" | grep -o '[0-9a-f]\{64\}' | head -1)
echo "keygen raw: $NODE | $KEEP | $PSK" > $W/keys.dbg
printf 'REPL_PSK=%s\nREPL_KEEPER_KEY=%s\nREPL_NODE_PUB=%s\n' "$psk" "$kseed" "$npub" > $W/keeper.env; chmod 600 $W/keeper.env
printf 'REPL_PSK=%s\nREPL_NODE_KEY=%s\nREPL_KEEPER_PUB=%s\n' "$psk" "$nseed" "$kpub" > $W/node.env; chmod 600 $W/node.env
$B/uno-repl-recv serve --dir $W/keeper --addr 127.0.0.1:$KEEPER_PORT --key-file $W/keeper.env > $W/keeper.log 2>&1 &
KPID=$!; sleep 0.5
for m in file "log:$W/journal-log-repl.img" "pdsim:$W/journal-pd-repl.img"; do
  n=repl-${m%%:*}
  run_mode $n "$m" FND_REPL=127.0.0.1:$KEEPER_PORT FND_REPL_KEY_FILE=$W/node.env FND_REPL_STREAM=$n
  echo "  keeper status: $($B/uno-repl-recv status --dir $W/keeper 2>&1 | tr '\n' ' ' | cut -c1-200)"
  echo "  keeper verify $n: $($B/uno-repl-recv verify --dir $W/keeper --stream $n 2>&1 | tail -1)"
done
kill $KPID; wait $KPID 2>/dev/null
echo SMOKE-ALL-DONE
