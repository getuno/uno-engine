#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# "300 small deploys fit" on the model of the seL4 cell system (docs/SHARED_RUNTIME.md §6).
#
#   scripts/shared-300.sh            N=300 apps (half JS, half Python) of 100 accounts, deployed to
#                                    spark-serve in link mode over spark-cell-sim, each called; then
#                                    REDEPLOY=2 more versions of every app, each called again
#
# What it shows: every app deploys and answers; the cell system stores each shared runtime once
# (the gateway's offers find them after a restart: OFFER check), a deploy uploads a bundle of a few
# KB, and the replaced versions' bundles are freed when the store is full (SIM_STORE_MB, default
# 1024 here so that the redeploys need freeing; the hackathon image has 2048). Prints the
# figures: deploy time, call time, the model's artifacts, frees and free store.
#
# Settings: N (300), REDEPLOY (2), PAR (4 deploys at once), SIM_STORE_MB (1024), SHARED_KEEP=1
# keeps the temporary folder. Needs the builder's toolchains (crates/spark-builder/env-local.sh).
#
# SHARED_CELL=link:HOST:PORT (and SPARK_LINK_KEY): against a running cell system instead of the
# model — the emulated seL4 image through cells/scripts/link-rehearse.sh (docs/SEL4_SATURDAY.md
# §3.3). The builder then compiles for x86_64-unknown-none unless SPARK_CELL_TARGET says otherwise.
# With STORE_BITS=31 (2 GiB) the frees begin with the fourth version: REDEPLOY=3.
set -uo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
N=${N:-300}; REDEPLOY=${REDEPLOY:-2}; PAR=${PAR:-4}
: "${CARGO_TARGET_DIR:=$HOME/.cache/spark-target}"; export CARGO_TARGET_DIR
die() { echo "shared-300: $*" >&2; exit 2; }
tmp=$(mktemp -d)
pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done; wait 2>/dev/null; [[ ${SHARED_KEEP:-} == 1 ]] || rm -rf "$tmp"; }
trap cleanup EXIT

[[ -f $here/build/sign/test-signing.key ]] || die "no TEST key (make sign-keys)"
. "$here/crates/spark-builder/env-local.sh" || die "no toolchains"
ext=${SHARED_CELL:-}
[[ -z $ext || $ext == link:* ]] || die "SHARED_CELL=$ext: use link:HOST:PORT"
[[ -z $ext || -n ${SPARK_LINK_KEY:-} ]] || die "SHARED_CELL needs SPARK_LINK_KEY (the system's link key)"
pkgs=(-p spark-serve --features dev-builder); [[ -n $ext ]] || pkgs+=(-p spark-cell-sim)
(cd "$here" && nice -n 10 "${CARGO:-$HOME/.cargo/bin/cargo}" build -q -j "${JOBS:-6}" "${pkgs[@]}") || die "build failed"
bin=$CARGO_TARGET_DIR/debug/spark-serve
free_port() { python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])'; }
port=$(free_port); sim_port=$(free_port)
if [[ -z $ext ]]; then
  (umask 077; head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$tmp/link.key")
  SPARK_SIM_STORE_MB=${SIM_STORE_MB:-1024} "$CARGO_TARGET_DIR/debug/spark-cell-sim" "127.0.0.1:$sim_port" --link "$tmp/link.key" >>"$tmp/sim.log" 2>&1 &
  pids+=($!)
  for _ in $(seq 1 100); do grep -q 'listening on' "$tmp/sim.log" && break; sleep 0.1; done
fi
touch "$tmp/sim.log"

export SPARK_DOMAIN=s300.test SPARK_LISTEN=127.0.0.1:$port SPARK_STATE_DIR=$tmp/state SPARK_ACCESS_FILE=$tmp/access.conf
export SPARK_ALLOW_TEST_KEYS=1 SPARK_KV=memory SPARK_BUILDER=preview SPARK_SIGN_KEY=$here/build/sign/test-signing.key
export SPARK_BUILD_DIR=${SPARK_BUILD_DIR:-$tmp/build} SPARK_TOOLS_ROOT=${SPARK_TOOLS_ROOT:-$here}
if [[ -z $ext ]]; then
  export SPARK_CELL=link:127.0.0.1:$sim_port SPARK_LINK_KEY=$tmp/link.key SPARK_CELL_TARGET=host
else
  export SPARK_CELL=$ext
  echo "cell system: $ext"
fi
export SPARK_MAX_LOADED=$((N + 50)) SPARK_MAX_BUILDS=$PAR SPARK_ACCOUNT_DEPLOYS_PER_MIN=100
# the three apps of an account are called side by side (xargs -P): above the link default of 2 calls at once
export SPARK_ACCOUNT_CONCURRENCY=${SPARK_ACCOUNT_CONCURRENCY:-$PAR}
: > "$SPARK_ACCESS_FILE"
accounts=$(( (N + 2) / 3 ))
for a in $(seq 0 $((accounts - 1))); do
  "$bin" token --account $((1000 + a)) --apps 3 --label "p$a" --append "$SPARK_ACCESS_FILE" > "$tmp/tok.$a" 2>/dev/null || die "token"
done
start() { "$bin" run >>"$tmp/server.log" 2>&1 & srv=$!; pids+=($srv)
  for _ in $(seq 1 300); do [[ $(curl -s -o /dev/null -w '%{http_code}' -H "Host: api.$SPARK_DOMAIN" "http://127.0.0.1:$port/healthz") == 200 ]] && return 0; sleep 0.2; done; die "spark-serve did not start"; }
start
# The shared runtimes are built (or taken from the cache) at start-up: wait for them.
for _ in $(seq 1 900); do (( $(grep -c 'shared .* runtime [0-9a-f]' "$tmp/server.log") >= 2 )) && break; sleep 1; done
grep 'shared .* runtime [0-9a-f]' "$tmp/server.log" | sed 's/^/  /'

mkdir -p "$tmp/src"
deploy_one() {  # app index, version
  local i=$1 v=$2 a=$(( $1 / 3 )) tok f type
  tok=$(cat "$tmp/tok.$a")
  if (( i % 2 == 0 )); then
    type=js; f=$tmp/src/a$i.v$v.js
    printf 'const greeting = "app %s version %s";\nexport default { async fetch(request) { return new Response(greeting + " " + new URL(request.url).pathname); } };\n' "$i" "$v" > "$f"
  else
    type=python; f=$tmp/src/a$i.v$v.py
    printf 'import json, re, datetime, urllib.parse\nfrom spark import Response\nGREETING = "app %s version %s"\n\ndef fetch(request, env):\n    return Response(GREETING + " " + urllib.parse.urlparse(request.url).path)\n' "$i" "$v" > "$f"
  fi
  local t0 s; t0=$(date +%s%3N)
  s=$(curl -sS -o "$tmp/out.d$i" -w '%{http_code}' -X PUT --max-time 600 -H "Host: api.$SPARK_DOMAIN" -H "Authorization: Bearer $tok" \
      --data-binary @"$f" "http://127.0.0.1:$port/v1/apps/app$i?type=$type")
  echo "$i $v $s $(( $(date +%s%3N) - t0 ))" >> "$tmp/deploys"
  [[ $s == 20[01] ]] || echo "  deploy app$i v$v: $s $(head -c 300 "$tmp/out.d$i")" >&2
}
call_one() {  # app index, version
  local i=$1 v=$2 t0 s; t0=$(date +%s%3N)
  s=$(curl -sS -o "$tmp/out.c$i" -w '%{http_code}' --max-time 120 -H "Host: app$i.$SPARK_DOMAIN" "http://127.0.0.1:$port/x")
  local want="app $i version $v /x"
  if [[ $s == 200 && $(cat "$tmp/out.c$i") == "$want" ]]; then echo "$i ok $(( $(date +%s%3N) - t0 ))" >> "$tmp/calls"; else echo "$i bad $s $(head -c 200 "$tmp/out.c$i")" >> "$tmp/calls"; fi
}
export -f deploy_one call_one; export tmp port SPARK_DOMAIN

summary() {  # label
  local n ok ms
  n=$(awk -v v="$2" '$2==v' "$tmp/deploys" | wc -l); ok=$(awk -v v="$2" '$2==v && ($3==201 || $3==200)' "$tmp/deploys" | wc -l)
  ms=$(awk -v v="$2" '$2==v && ($3==201 || $3==200) {s+=$4; n++} END {if (n) printf "%d", s/n}' "$tmp/deploys")
  local cok cms; cok=$(grep -c ' ok ' "$tmp/calls"); cms=$(awk '$2=="ok" {s+=$3; n++} END {if (n) printf "%d", s/n}' "$tmp/calls")
  echo "$1: deploys $ok/$n ok, ~${ms} ms each; calls $cok/$N right, ~${cms} ms each (first call of a version: cold)"
  [[ $ok == "$n" && $cok == "$N" ]]
}
fail=0
echo "1. $N apps ($accounts accounts), $PAR deploys at once"
t=$(date +%s)
seq 0 $((N - 1)) | xargs -P "$PAR" -I{} bash -c 'deploy_one {} 0'
: > "$tmp/calls"; seq 0 $((N - 1)) | xargs -P "$PAR" -I{} bash -c 'call_one {} 0'
summary "  version 0 ($(( $(date +%s) - t )) s)" 0 || fail=1
for v in $(seq 1 "$REDEPLOY"); do
  echo "2.$v every app deployed again"
  t=$(date +%s)
  seq 0 $((N - 1)) | xargs -P "$PAR" -I{} bash -c "deploy_one {} $v"
  : > "$tmp/calls"; seq 0 $((N - 1)) | xargs -P "$PAR" -I{} bash -c "call_one {} $v"
  summary "  version $v ($(( $(date +%s) - t )) s)" "$v" || fail=1
done
echo "3. restart spark-serve: the runtimes are offered, not sent again"
kill "$srv"; wait "$srv" 2>/dev/null
start
: > "$tmp/calls"; seq 0 $((N - 1)) | xargs -P "$PAR" -I{} bash -c "call_one {} $REDEPLOY"
cok=$(grep -c ' ok ' "$tmp/calls")
[[ $cok == "$N" ]] && echo "  all $N apps answer after the restart" || { echo "  after the restart: $cok/$N"; fail=1; }
echo "cell system and gateway:"
curl -s -H "Host: api.$SPARK_DOMAIN" "http://127.0.0.1:$port/healthz" > "$tmp/health"
python3 -c 'import json,sys; c=json.load(open(sys.argv[1]))["cells"]; print("  gateway: offers found %d, %d MB not sent again" % (c["offers_hit"], c["offer_bytes_saved"] >> 20))' "$tmp/health"
hits=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["cells"]["offers_hit"])' "$tmp/health")
(( hits >= 2 )) || { echo "  the runtimes were sent again after the restart"; fail=1; }
if [[ -z $ext ]]; then
  freed=$(grep -c 'spark-cell-sim: freed' "$tmp/sim.log"); found=$(grep -c 'spark-cell-sim: offer found' "$tmp/sim.log")
  echo "  model: $freed artifacts freed for room, $found offers found stored"
  (( REDEPLOY == 0 || freed > 0 || ${SIM_STORE_MB:-1024} > 1024 )) || echo "  (nothing needed freeing)"
else
  echo "  (the system's own figures — artifacts_freed, store_free_bytes — are in its console and stats)"
fi
du -sh "$tmp/state/code" 2>/dev/null | sed 's/^/  disk: shared runtimes /'
ls "$tmp/state/code" 2>/dev/null | wc -l | sed 's/^/  disk: runtime files (want 2): /'
(( fail == 0 )) && echo "shared-300: ALL PASS" || { echo "shared-300: FAILED (logs: $tmp, SHARED_KEEP=1 keeps them)"; exit 1; }
