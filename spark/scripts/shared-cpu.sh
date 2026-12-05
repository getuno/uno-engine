#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Machine time per request, shared runtime vs an engine per app (docs/SHARED_RUNTIME.md §7).
#
#   scripts/shared-cpu.sh        hello and a typical bot (JSON body, URL query, date, regex), JS and
#                                Python, built by spark-serve in link mode over spark-cell-sim, first
#                                on the shared runtimes, then each app with its own engine (Wizer
#                                snapshot); CALLS calls each (default 40) after 3 warm-up calls
#
# The figure is the model's cell CPU per call (`cell_cpu_us` = start-up `instantiate_us`, which on
# a shared runtime includes loading the app's code, + the request's `cpu_us`), median and p90: the
# host's numbers (RELEASE=1, default: the model built with --release), not seL4's.
set -uo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
CALLS=${CALLS:-40}
: "${CARGO_TARGET_DIR:=$HOME/.cache/spark-target}"; export CARGO_TARGET_DIR
cargo=${CARGO:-$HOME/.cargo/bin/cargo}
die() { echo "shared-cpu: $*" >&2; exit 2; }
tmp=$(mktemp -d)
pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done; wait 2>/dev/null; [[ ${SHARED_KEEP:-} == 1 ]] || rm -rf "$tmp"; }
trap cleanup EXIT

. "$here/crates/spark-builder/env-local.sh" || die "no toolchains"
(cd "$here" && nice -n 10 "$cargo" build -q -j "${JOBS:-6}" -p spark-serve --features dev-builder) || die "build failed"
if [[ ${RELEASE:-1} == 1 ]]; then
  (cd "$here" && nice -n 10 "$cargo" build -q --release -j "${JOBS:-6}" -p spark-cell-sim) || die "build failed"
  sim_bin=$CARGO_TARGET_DIR/release/spark-cell-sim
else
  (cd "$here" && nice -n 10 "$cargo" build -q -j "${JOBS:-6}" -p spark-cell-sim) || die "build failed"
  sim_bin=$CARGO_TARGET_DIR/debug/spark-cell-sim
fi
bin=$CARGO_TARGET_DIR/debug/spark-serve
free_port() { python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])'; }
port=$(free_port); sim_port=$(free_port)
(umask 077; head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$tmp/link.key")
SPARK_SIM_USAGE_LOG=1 "$sim_bin" "127.0.0.1:$sim_port" --link "$tmp/link.key" >>"$tmp/sim.log" 2>&1 &
pids+=($!)
for _ in $(seq 1 100); do grep -q 'listening on' "$tmp/sim.log" && break; sleep 0.1; done

export SPARK_DOMAIN=cpu.test SPARK_LISTEN=127.0.0.1:$port SPARK_ACCESS_FILE=$tmp/access.conf
export SPARK_ALLOW_TEST_KEYS=1 SPARK_KV=memory SPARK_BUILDER=preview SPARK_SIGN_KEY=$here/build/sign/test-signing.key
export SPARK_BUILD_DIR=${SPARK_BUILD_DIR:-$tmp/build} SPARK_TOOLS_ROOT=${SPARK_TOOLS_ROOT:-$here}
export SPARK_CELL=link:127.0.0.1:$sim_port SPARK_LINK_KEY=$tmp/link.key SPARK_CELL_TARGET=host
: > "$SPARK_ACCESS_FILE"
tok=$("$bin" token --account 7 --apps 8 --label cpu --append "$SPARK_ACCESS_FILE" 2>/dev/null) || die token

mkdir -p "$tmp/src"
cat > "$tmp/src/hello.js" <<'EOF'
export default { async fetch() { return new Response('hello'); } };
EOF
cat > "$tmp/src/bot.js" <<'EOF'
const CMD = /^\/(\w+)(?:\s+(.*))?$/;
export default {
  async fetch(request) {
    const url = new URL(request.url);
    const update = await request.json();
    const text = (update.message && update.message.text) || '';
    const m = CMD.exec(text);
    const reply = {
      chat_id: update.message.chat.id,
      command: m ? m[1] : null,
      args: m && m[2] ? m[2].split(/\s+/) : [],
      lang: url.searchParams.get('lang') || 'en',
      at: new Date(update.message.date * 1000).toISOString(),
      text: m ? `You asked for ${m[1]}` : `Echo: ${text}`,
    };
    return Response.json(reply);
  },
};
EOF
cat > "$tmp/src/hello.py" <<'EOF'
from spark import Response

def fetch(request, env):
    return Response("hello")
EOF
cat > "$tmp/src/bot.py" <<'EOF'
import json, re, datetime, urllib.parse
from spark import Response

CMD = re.compile(r"^/(\w+)(?:\s+(.*))?$")

def fetch(request, env):
    query = urllib.parse.parse_qs(urllib.parse.urlparse(request.url).query)
    update = json.loads(request.text())
    text = update.get("message", {}).get("text", "")
    m = CMD.match(text)
    reply = {
        "chat_id": update["message"]["chat"]["id"],
        "command": m.group(1) if m else None,
        "args": m.group(2).split() if m and m.group(2) else [],
        "lang": query.get("lang", ["en"])[0],
        "at": datetime.datetime.fromtimestamp(update["message"]["date"], datetime.timezone.utc).isoformat(),
        "text": "You asked for " + m.group(1) if m else "Echo: " + text,
    }
    return Response(json.dumps(reply), headers={"content-type": "application/json"})
EOF
body='{"update_id":1,"message":{"message_id":5,"date":1792100000,"chat":{"id":42},"text":"/weather Berlin tomorrow"}}'

start() { SPARK_STATE_DIR=$tmp/state.$1 SPARK_SHARED_RUNTIME=$2 "$bin" run >>"$tmp/server.$1.log" 2>&1 & srv=$!; pids+=($srv)
  for _ in $(seq 1 300); do [[ $(curl -s -o /dev/null -w '%{http_code}' -H "Host: api.$SPARK_DOMAIN" "http://127.0.0.1:$port/healthz") == 200 ]] && return 0; sleep 0.2; done; die "spark-serve did not start"; }
measure() {  # mode label, app name, source, type
  local s; s=$(curl -sS -o "$tmp/out" -w '%{http_code}' -X PUT --max-time 900 -H "Host: api.$SPARK_DOMAIN" -H "Authorization: Bearer $tok" \
      --data-binary @"$3" "http://127.0.0.1:$port/v1/apps/$2?type=$4")
  [[ $s == 20[01] ]] || die "deploy $2 ($1): $s $(head -c 400 "$tmp/out")"
  call() { curl -sS -o "$tmp/out" -w '%{http_code}' --max-time 60 -X POST -H "Host: $2.$SPARK_DOMAIN" --data-binary "$body" "http://127.0.0.1:$port/hook?lang=de"; }
  for _ in 1 2 3; do [[ $(call "$@") == 200 ]] || die "call $2 ($1): $(head -c 400 "$tmp/out")"; done
  local from; from=$(wc -l < "$tmp/sim.log")
  for _ in $(seq 1 "$CALLS"); do call "$@" >/dev/null; done
  sleep 0.3
  tail -n +"$((from + 1))" "$tmp/sim.log" | grep 'usage deploy' | python3 -c '
import sys, statistics as st
rows = [l.split() for l in sys.stdin]
def col(name): return sorted(int(r[r.index(name) + 1]) for r in rows)
def p(v, q): return v[min(len(v) - 1, int(q * len(v)))]
c, i, t = col("cpu_us"), col("instantiate_us"), col("cell_cpu_us")
print("| %-6s | %-10s | %3d | %6.2f | %6.2f | %6.2f | %6.2f |" % (sys.argv[1], sys.argv[2], len(rows), st.median(i) / 1000, st.median(c) / 1000, st.median(t) / 1000, p(t, 0.9) / 1000))
' "$1" "$2"
}
echo "machine time per call, ms (host: spark-cell-sim$([[ ${RELEASE:-1} == 1 ]] && echo ' --release' || echo ' debug'), $(nproc) cores, $(uname -m))"
echo "| engine | app        |   n | start-up (incl. app load) | request | total median | total p90 |"
echo "|--------|------------|-----|------|------|------|------|"
for mode in shared own; do
  if [[ $mode == shared ]]; then start shared 1; else start own 0; fi
  measure "$mode" hello-js "$tmp/src/hello.js" js
  measure "$mode" bot-js "$tmp/src/bot.js" js
  measure "$mode" hello-py "$tmp/src/hello.py" python
  measure "$mode" bot-py "$tmp/src/bot.py" python
  kill "$srv"; wait "$srv" 2>/dev/null
done
