#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Smoke test of the Spark preview front (crates/spark-serve) against a running server.
#
#   scripts/preview-smoke.sh            against a running server (settings below)
#   scripts/preview-smoke.sh --local    build spark-serve with the DEV builder, start it on a
#                                       free port with a temporary state, test it, stop it
#                                       (real JS/Python builds; SMOKE_BUILDER=dev without the
#                                       toolchains; SMOKE_CRASH=1: the restart is a kill -9;
#                                       SMOKE_CELL=sim | link:HOST:PORT: the apps run in a remote
#                                       cell system over the spark-link channel, see below)
#
# Checks: deploy hello, call it; KV there and back; a CPU overrun answers 503 cpu_limit; another
# account can neither take the name nor read the first one's KV; a disabled account is refused;
# after a restart the apps and the KV are still there; the plan's requests a second answer 429 with
# Retry-After. Prints timings. Exit code 0 = all passed.
#
# Calls to the apps keep to the account's rate like any client: a 429 is waited out (Retry-After,
# at most SMOKE_429_WAITS times per call, default 30) and the waits are reported apart from the
# timings. On Free (5 requests a second, bursts of 10, all the account's apps together) a run takes
# ~15 s longer than on a paid plan.
#
# Against a running server (the node, after docs/PREVIEW_RUNBOOK.md §5):
#   SPARK_DOMAIN       the preview domain (required)
#   SPARK_URL          where to send requests; default http://127.0.0.1:8787 with a Host header
#                      (behind Caddy: SPARK_URL=https, then https://<name>.<domain> is used)
#   SMOKE_TOKEN_A, SMOKE_TOKEN_B   tokens of two DIFFERENT test accounts (issue them for this)
#   SMOKE_LANG         js (default) | wasm-text (the DEV builder only)
#   SMOKE_ACCESS_FILE  the access file: if set, the disabled-account check appends
#                      `disable account <B>` and removes it again (SMOKE_RELOAD runs after each)
#   SMOKE_RELOAD       default: systemctl reload spark-serve
#   SMOKE_RESTART      e.g. "systemctl restart spark-serve": if set, the restart check runs
#   SMOKE_MAX_TIME     seconds one request may take (default 60; a deploy to a remote cell system
#                      uploads ~70 MB, give it 180)
#   SMOKE_CELL_DROP, SMOKE_CELL_UP, SMOKE_CELL_REBOOT   commands that cut the link to the cell
#                      system, restore it, and restart the system: if set, the link check runs
#                      (calls answer 503 unavailable at once while it is away, work again after
#                      it is back, and after a restart of the system without a redeploy;
#                      SMOKE_CELL_REBOOT_S: how long to wait for that, default 20)
# The apps it makes are called smoke-<random> and are deleted at the end.
#
# SMOKE_CELL=sim with --local: spark-cell-sim (the native model of the seL4 cell system) on a free
# port with a fresh spark-link key, behind a TCP relay the check cuts; spark-serve gets
# SPARK_CELL=link:127.0.0.1:<relay> and SPARK_LINK_KEY. The model runs the host's target, so the
# builder compiles for it (SPARK_CELL_TARGET=host); on the node it is x86_64-unknown-none.
# SMOKE_CELL=link:HOST:PORT with --local: the same against a running cell system (SPARK_LINK_KEY = its
# key; the builder compiles for x86_64-unknown-none unless SPARK_CELL_TARGET says otherwise), e.g.
# the seL4 image in QEMU (docs/SEL4_SATURDAY.md §3). No restart of the system there.
set -uo pipefail

here=$(cd "$(dirname "$0")/.." && pwd)
pass=0; fail=0; skipped=0
ok() { pass=$((pass+1)); printf '  ok    %s\n' "$*"; }
bad() { fail=$((fail+1)); printf '  FAIL  %s\n' "$*"; }
skip() { skipped=$((skipped+1)); printf '  skip  %s\n' "$*"; }
die() { echo "preview-smoke: $*" >&2; exit 2; }
jget() { python3 -c 'import json,sys
try:
  v=json.load(open(sys.argv[1]))
  for k in sys.argv[2].split("."): v=v[k]
  print(v if not isinstance(v,(dict,list)) else json.dumps(v))
except Exception: print("")' "$1" "$2"; }
ms() { date +%s%3N; }

tmp=$(mktemp -d)
local_pid=
cleanup() {
  [[ -n $local_pid ]] && kill "$local_pid" 2>/dev/null && wait "$local_pid" 2>/dev/null
  declare -F stop_cell >/dev/null && stop_cell
  [[ ${SMOKE_KEEP:-} == 1 ]] || rm -rf "$tmp"
}
trap cleanup EXIT

# ------------------------------------------------------------------ --local: own server
if [[ ${1:-} == --local ]]; then
  : "${CARGO_TARGET_DIR:=$HOME/.cache/spark-target}"; export CARGO_TARGET_DIR
  [[ -f $here/build/sign/test-signing.key ]] || (cd "$here" && make -s sign-keys) || die "no TEST key (make sign-keys)"
  echo "building spark-serve (DEV builder, debug) into $CARGO_TARGET_DIR"
  extra=(); [[ ${SMOKE_CELL:-} == sim ]] && extra=(-p spark-cell-sim)
  (cd "$here" && nice -n 10 "${CARGO:-$HOME/.cargo/bin/cargo}" build -q -j "${JOBS:-6}" -p spark-serve --features dev-builder "${extra[@]}") || die "build failed"
  bin=$CARGO_TARGET_DIR/debug/spark-serve
  port=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])')
  export SPARK_DOMAIN=smoke.test SPARK_URL=http://127.0.0.1:$port
  export SPARK_LISTEN=127.0.0.1:$port SPARK_STATE_DIR=$tmp/state SPARK_ACCESS_FILE=$tmp/access.conf
  export SPARK_ALLOW_TEST_KEYS=1 SPARK_KV=memory SPARK_KV_SNAPSHOT_S=1 SPARK_USAGE_S=2
  # The real builder (crates/spark-builder) with the TEST key, toolchains from
  # crates/spark-builder/env-local.sh (setup-tools.sh); without them SMOKE_BUILDER=dev: wasm text
  # compiled in process.
  export SPARK_BUILDER=${SMOKE_BUILDER:-preview}
  if [[ $SPARK_BUILDER == preview ]]; then
    . "$here/crates/spark-builder/env-local.sh" || die "no toolchains: crates/spark-builder/setup-tools.sh"
    # SPARK_SIGN_KEY may name another key the cell system trusts (the hardware image: the builder key)
    : "${SPARK_SIGN_KEY:=$here/build/sign/test-signing.key}"; export SPARK_SIGN_KEY SPARK_BUILD_DIR=$tmp/build
    : "${SPARK_TOOLS_ROOT:=$here}"; export SPARK_TOOLS_ROOT
    [[ -d $SPARK_TOOLS_ROOT/tools/js/node_modules ]] || die "no $SPARK_TOOLS_ROOT/tools/js/node_modules (setup-tools.sh, or SPARK_TOOLS_ROOT=<a tree that has it>)"
  fi
  if [[ ${SMOKE_CELL:-} == sim || ${SMOKE_CELL:-} == link:* ]]; then
    free_port() { python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])'; }
    relay_port=$(free_port)
    # A TCP relay: killing it cuts the link the way a network does (the system keeps running).
    cat > "$tmp/relay.py" <<'PY'
import socket, sys, threading
lp, th, tp = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(("127.0.0.1", lp)); srv.listen(8)
def pipe(a, b):
    try:
        while (d := a.recv(65536)):
            b.sendall(d)
    except OSError:
        pass
    for s in (a, b):
        try: s.shutdown(socket.SHUT_RDWR)
        except OSError: pass
while True:
    c, _ = srv.accept()
    try: u = socket.create_connection((th, tp), timeout=5); u.settimeout(None)
    except OSError: c.close(); continue
    for s in (c, u): s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    threading.Thread(target=pipe, args=(c, u), daemon=True).start()
    threading.Thread(target=pipe, args=(u, c), daemon=True).start()
PY
    sim_pid=; relay_pid=
    stop_cell() { [[ -n $relay_pid ]] && kill "$relay_pid" 2>/dev/null; [[ -n $sim_pid ]] && kill "$sim_pid" 2>/dev/null; }
    SMOKE_CELL_DROP='kill $relay_pid; wait $relay_pid 2>/dev/null'
    SMOKE_CELL_UP='start_relay'
  fi
  if [[ ${SMOKE_CELL:-} == link:* ]]; then
    # An outside cell system (the emulated seL4 image: cells/scripts/link-rehearse.sh with
    # SPARK_REHEARSE_GW, docs/SEL4_SATURDAY.md §3): its key in SPARK_LINK_KEY, the relay in front.
    [[ -n ${SPARK_LINK_KEY:-} ]] || die "SMOKE_CELL=$SMOKE_CELL needs SPARK_LINK_KEY (the image's link key)"
    target=${SMOKE_CELL#link:}
    start_relay() { python3 "$tmp/relay.py" "$relay_port" "${target%:*}" "${target##*:}" >>"$tmp/relay.log" 2>&1 & relay_pid=$!; sleep 0.3; }
    start_relay
    export SPARK_CELL=link:127.0.0.1:$relay_port
    echo "cell system: $SMOKE_CELL (spark-link) through the relay :$relay_port"
  fi
  if [[ ${SMOKE_CELL:-} == sim ]]; then
    sim_port=$(free_port)
    (umask 077; head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$tmp/link.key")
    sim_bin=$CARGO_TARGET_DIR/debug/spark-cell-sim
    start_sim() {
      local n0; n0=$(grep -c 'listening on' "$tmp/sim.log" 2>/dev/null || true)
      "$sim_bin" "127.0.0.1:$sim_port" --link "$tmp/link.key" >>"$tmp/sim.log" 2>&1 & sim_pid=$!
      for _ in $(seq 1 100); do (( $(grep -c 'listening on' "$tmp/sim.log") > ${n0:-0} )) && return 0; sleep 0.1; done
      die "spark-cell-sim did not start: $(tail -5 "$tmp/sim.log")"
    }
    start_relay() { python3 "$tmp/relay.py" "$relay_port" 127.0.0.1 "$sim_port" >>"$tmp/relay.log" 2>&1 & relay_pid=$!; sleep 0.3; }
    start_sim; start_relay
    export SPARK_CELL=link:127.0.0.1:$relay_port SPARK_LINK_KEY=$tmp/link.key SPARK_CELL_TARGET=host
    # SMOKE_SPARE=1: spare cells in the gateway while the link is cut (docs/FAILOVER.md), quick switches.
    [[ ${SMOKE_SPARE:-} == 1 ]] && export SPARK_CELL_FALLBACK=local SPARK_FALLBACK_AFTER_MS=${SPARK_FALLBACK_AFTER_MS:-1500} SPARK_FALLBACK_BACK_S=${SPARK_FALLBACK_BACK_S:-4}
    SMOKE_CELL_REBOOT='kill $sim_pid; wait $sim_pid 2>/dev/null; start_sim'
    echo "cell system: spark-cell-sim pid $sim_pid on 127.0.0.1:$sim_port (spark-link), relay :$relay_port, log $tmp/sim.log"
  fi
  : > "$SPARK_ACCESS_FILE"
  SMOKE_TOKEN_A=$("$bin" token --account 101 --apps 3 --label smoke-a --append "$SPARK_ACCESS_FILE" 2>/dev/null)
  SMOKE_TOKEN_B=$("$bin" token --account 102 --label smoke-b --append "$SPARK_ACCESS_FILE" 2>/dev/null)
  SMOKE_ACCESS_FILE=$SPARK_ACCESS_FILE
  [[ $SPARK_BUILDER == preview ]] && SMOKE_LANG=${SMOKE_LANG:-js}
  SMOKE_LANG=${SMOKE_LANG:-wasm-text}
  # SMOKE_AI_URL + SMOKE_AI_KEY: a model gateway (`/v1/chat/completions`, events for "stream": true)
  # and the key it takes; account 101 holds it as the console would have given it (src/ai.rs).
  if [[ -n ${SMOKE_AI_URL:-} ]]; then
    export SPARK_AI_URL=$SMOKE_AI_URL
    (umask 077; mkdir -p "$SPARK_STATE_DIR/ai"; printf '{"101":"%s"}' "${SMOKE_AI_KEY:?SMOKE_AI_URL needs SMOKE_AI_KEY}" > "$SPARK_STATE_DIR/ai/keys.json")
  fi
  start_local() { "$bin" run >>"$tmp/server.log" 2>&1 & local_pid=$!; }
  start_local
  SMOKE_RELOAD='kill -HUP $local_pid'
  # SMOKE_CRASH=1: kill -9 instead of a clean stop (what survives is the last KV snapshot).
  if [[ ${SMOKE_CRASH:-} == 1 ]]; then sig=KILL; else sig=TERM; fi
  SMOKE_RESTART='kill -$sig $local_pid; wait $local_pid; start_local'
  echo "server: pid $local_pid on $SPARK_URL, state $SPARK_STATE_DIR, log $tmp/server.log"
fi

: "${SPARK_DOMAIN:?SPARK_DOMAIN is required}"
: "${SMOKE_TOKEN_A:?SMOKE_TOKEN_A is required (a test account)}"
: "${SMOKE_TOKEN_B:?SMOKE_TOKEN_B is required (another test account)}"
SPARK_URL=${SPARK_URL:-http://127.0.0.1:8787}
SMOKE_LANG=${SMOKE_LANG:-js}
SMOKE_RELOAD=${SMOKE_RELOAD:-systemctl reload spark-serve}

# req <host label> <method> <path> [curl args...] -> body in $tmp/body, status on stdout
req() {
  local label=$1 method=$2 path=$3; shift 3
  local host=$label.$SPARK_DOMAIN
  if [[ $SPARK_URL == https ]]; then
    curl -sS -o "$tmp/body" -D "$tmp/head" -w '%{http_code}' -X "$method" --max-time "${SMOKE_MAX_TIME:-60}" "$@" "https://$host$path"
  else
    curl -sS -o "$tmp/body" -D "$tmp/head" -w '%{http_code}' -X "$method" --max-time "${SMOKE_MAX_TIME:-60}" -H "Host: $host" "$@" "$SPARK_URL$path"
  fi
}
api() { local tok=$1; shift; local m=$1 p=$2; shift 2; req api "$m" "$p" -H "Authorization: Bearer $tok" "$@"; }
# The Retry-After of the last answer, in seconds ("" if none).
retry_after() { tr -d '\r' < "$tmp/head" | awk -F': *' 'tolower($1)=="retry-after"{print $2; exit}'; }
# A call to an app as a polite client: a 429 (the account's rate) is waited out and tried again; the
# waits go to $tmp/waits (ms per line) so the timings can leave them out. raw_call does not wait.
raw_call() { req "$1" POST / --data-binary "$2"; }
call() {
  local s ra
  for _ in $(seq 0 "${SMOKE_429_WAITS:-30}"); do
    s=$(raw_call "$1" "$2")
    [[ $s == 429 ]] || { echo "$s"; return; }
    ra=$(retry_after); [[ $ra =~ ^[0-9]+$ ]] || ra=1
    # Retry-After is whole seconds, rounded up; the per-second bucket refills continuously, so a
    # quarter of a second is a token on Free. A longer one (the per-minute ceiling) is waited in full.
    if (( ra <= 1 )); then sleep 0.25; echo 250 >> "$tmp/waits"
    else (( ra > 60 )) && ra=60; sleep "$ra"; echo "$(( ra * 1000 ))" >> "$tmp/waits"; fi
  done
  echo "$s"
}
waited_ms() { [[ -s $tmp/waits ]] && awk '{t+=$1} END{print t+0}' "$tmp/waits" || echo 0; }
waits() { [[ -s $tmp/waits ]] && wc -l < "$tmp/waits" | tr -d ' ' || echo 0; }
body() { cat "$tmp/body"; }

wait_healthy() {
  for _ in $(seq 1 100); do
    [[ $(req api GET /healthz 2>/dev/null) == 200 ]] && return 0
    sleep 0.2
  done
  return 1
}

# The app: body `put:<v>` stores <v> under KV key k, `get` answers it (or `none`), `burn` loops.
write_app() {
  case $SMOKE_LANG in
    js) type=js; cat > "$tmp/app" <<'JS'
export default {
  async fetch(request, env) {
    const body = await request.text();
    if (body.startsWith('put:')) { await env.KV.put('k', body.slice(4)); return new Response('ok'); }
    if (body === 'get') { const v = await env.KV.get('k'); return new Response(v === null ? 'none' : v); }
    if (body === 'burn') { let x = 0; for (;;) { x = (x * 31 + 7) | 0; } }
    return new Response('hello');
  }
};
JS
    ;;
    wasm-text) type=wasm; python3 - "$here/crates/spark-serve/src/tests.rs" > "$tmp/app" <<'PY'
import re, sys
src = open(sys.argv[1]).read()
m = re.search(r'pub const APP: &str = r#"(.*?)"#;', src, re.S)
print(m.group(1))
PY
    ;;
    *) die "SMOKE_LANG=$SMOKE_LANG: js or wasm-text" ;;
  esac
}

wait_healthy || die "no healthy server at $SPARK_URL (Host api.$SPARK_DOMAIN)"
write_app
id=$(head -c 3 /dev/urandom | od -An -tx1 | tr -d ' \n')
app=smoke-$id
other=smoke-$id-b
echo "preview smoke: $SPARK_URL, domain $SPARK_DOMAIN, app $app ($SMOKE_LANG)"

[[ $(api "$SMOKE_TOKEN_A" GET /v1/whoami) == 200 ]] || die "token A is refused: $(body)"
acct_a=$(jget "$tmp/body" account)
[[ $(api "$SMOKE_TOKEN_B" GET /v1/whoami) == 200 ]] || die "token B is refused: $(body)"
acct_b=$(jget "$tmp/body" account)
[[ $acct_a != "$acct_b" ]] || die "SMOKE_TOKEN_A and SMOKE_TOKEN_B belong to the same account ($acct_a)"

echo "1. deploy and call"
t=$(ms); s=$(api "$SMOKE_TOKEN_A" PUT "/v1/apps/$app?type=$type" --data-binary @"$tmp/app"); deploy_ms=$(( $(ms) - t ))
if [[ $s == 201 ]]; then ok "deploy $app: 201 in $deploy_ms ms (build $(jget "$tmp/body" build_ms) ms)"; else bad "deploy $app: $s $(body)"; fi
t=$(ms); s=$(call "$app" hi); first_ms=$(( $(ms) - t ))
[[ $s == 200 && $(body) == hello ]] && ok "first call: 200 hello in $first_ms ms" || bad "first call: $s $(body)"
n=50; t=$(ms); w0=$(waited_ms); good=0
for _ in $(seq 1 $n); do [[ $(call "$app" hi) == 200 ]] && good=$((good+1)); done
avg=$(( ($(ms) - t - ($(waited_ms) - w0)) / n ))
[[ $good == "$n" ]] && ok "$n calls in a row: all 200, about $avg ms each (curl included, waits for the plan's rate left out)" || bad "$n calls: only $good were 200"

echo "1a. the plan's requests a second"
api "$SMOKE_TOKEN_A" GET /v1/whoami >/dev/null
rps=$(jget "$tmp/body" limits.requests_per_second); burst=$(jget "$tmp/body" limits.requests_burst)
if [[ $rps =~ ^[0-9]+$ && $burst =~ ^[0-9]+$ ]] && (( burst <= 60 )); then
  sleep $(( burst / rps + 1 ))   # a full bucket after the calls above
  # As fast as curl goes, without waiting: the bucket (burst, refilled at rps) runs out and the next
  # call is a 429 that says when to come back.
  got=""; for i in $(seq 1 $(( burst * 3 ))); do s=$(raw_call "$app" hi); [[ $s == 429 ]] && { got=$i; break; }; done
  if [[ -n $got ]] && grep -q rate_limited "$tmp/body" && [[ $(retry_after) =~ ^[0-9]+$ ]]; then
    ok "$rps a second, bursts of $burst: call $got answered 429 rate_limited, Retry-After $(retry_after) s"
  else bad "no 429 within $(( burst * 3 )) calls at full speed (rate $rps, burst $burst): last $s $(head -c 200 "$tmp/body")"; fi
  sleep $(( burst / rps + 1 ))
else skip "rate $rps a second, burst $burst: too high to run out with curl (paid plan)"; fi

types=$(api "$SMOKE_TOKEN_A" GET /v1/whoami >/dev/null; jget "$tmp/body" types)
if [[ $types == *python* ]]; then
  echo "1b. Python, and a syntax error"
  # KV belongs to the account, not the app: a key of this run, so an earlier run with the same token leaves nothing
  printf 'from spark import Response\n\ndef fetch(request, env):\n    v = env.KV.get("py-%s")\n    return Response("python sees " + (v or "none"))\n' "$id" > "$tmp/app.py"
  t=$(ms); s=$(api "$SMOKE_TOKEN_A" PUT "/v1/apps/$app-py?type=python" --data-binary @"$tmp/app.py"); py_ms=$(( $(ms) - t ))
  [[ $s == 201 ]] && ok "deploy Python: 201 in $py_ms ms" || bad "deploy Python: $s $(body)"
  s=$(call "$app-py" hi)
  [[ $s == 200 && $(body) == "python sees none" ]] && ok "Python call: $(body)" || bad "Python call: $s $(body)"
  s=$(api "$SMOKE_TOKEN_A" DELETE "/v1/apps/$app-py")
fi
if [[ $types == *js* ]]; then
  printf 'export default { fetch(r) { return new Response("x" } };\n' > "$tmp/bad.js"
  s=$(api "$SMOKE_TOKEN_A" PUT "/v1/apps/$app-bad?type=js" --data-binary @"$tmp/bad.js")
  [[ $s == 400 ]] && grep -q 'does not build' "$tmp/body" && ok "JS syntax error: 400 with the compiler's words" || bad "JS syntax error: $s $(head -c 300 "$tmp/body")"
  [[ $(call "$app-bad" hi) == 404 ]] && ok "nothing deployed under that name" || bad "after a failed build: $(body)"
fi

echo "2. KV"
v="value-$id"
[[ $(call "$app" "put:$v") == 200 && $(body) == ok ]] && ok "put" || bad "put: $(body)"
[[ $(call "$app" get) == 200 && $(body) == "$v" ]] && ok "get returns what was put" || bad "get: $(body)"

echo "3. CPU overrun"
t=$(ms); s=$(call "$app" burn); burn_ms=$(( $(ms) - t ))
grep -q cpu_limit "$tmp/body" && [[ $s == 503 ]] && ok "endless loop: 503 cpu_limit in $burn_ms ms" || bad "endless loop: $s $(body)"
[[ $(call "$app" hi) == 200 ]] && ok "the app answers again after it" || bad "after the overrun: $(body)"
api "$SMOKE_TOKEN_A" GET "/v1/apps/$app/logs?n=50" >/dev/null
grep -q 'error=cpu_limit' "$tmp/body" && ok "the owner sees the overrun in the logs" || bad "logs: $(head -c 300 "$tmp/body")"

echo "4. another account"
s=$(api "$SMOKE_TOKEN_B" PUT "/v1/apps/$app?type=$type" --data-binary @"$tmp/app")
[[ $s == 409 ]] && ok "cannot take the name: 409 $(jget "$tmp/body" error)" || bad "B deploying A's name: $s $(body)"
s=$(api "$SMOKE_TOKEN_B" DELETE "/v1/apps/$app")
[[ $s == 404 ]] && ok "cannot delete it: 404" || bad "B deleting A's app: $s"
s=$(api "$SMOKE_TOKEN_B" GET "/v1/apps/$app/logs")
[[ $s == 404 ]] && ok "cannot read its logs: 404" || bad "B reading A's logs: $s"
[[ $(call "$app" get) == 200 && $(body) == "$v" ]] && ok "A's app is untouched" || bad "A's app after B: $(body)"
s=$(api "$SMOKE_TOKEN_B" PUT "/v1/apps/$other?type=$type" --data-binary @"$tmp/app")
[[ $s == 201 ]] && ok "B deploys its own app" || bad "B's deploy: $s $(body)"
[[ $(call "$other" get) == 200 && $(body) == none ]] && ok "B's app does not see A's KV" || bad "B's app read: $(body)"
s=$(api "$SMOKE_TOKEN_A" PUT "/v1/apps/api?type=$type" --data-binary @"$tmp/app")
[[ $s == 400 ]] && ok "reserved name refused: 400" || bad "reserved name: $s"

echo "5. disabled account"
if [[ -n ${SMOKE_ACCESS_FILE:-} ]]; then
  line="disable account $acct_b"
  if grep -qxF "$line" "$SMOKE_ACCESS_FILE"; then skip "account $acct_b is already disabled in the file"
  else
    echo "$line" >> "$SMOKE_ACCESS_FILE"; eval "$SMOKE_RELOAD"; sleep 1
    s1=$(call "$other" hi); s2=$(api "$SMOKE_TOKEN_B" GET /v1/apps); s3=$(call "$app" hi)
    [[ $s1 == 403 && $s2 == 403 ]] && ok "disabled account: its app 403, its API 403" || bad "disabled account: app $s1, API $s2"
    [[ $s3 == 200 ]] && ok "other accounts keep working" || bad "A while B is disabled: $s3"
    python3 - "$SMOKE_ACCESS_FILE" "$line" <<'PY'
import sys
p, line = sys.argv[1], sys.argv[2]
ls = open(p).read().split('\n')
i = max(i for i, l in enumerate(ls) if l == line)
del ls[i]
open(p, 'w').write('\n'.join(ls))
PY
    eval "$SMOKE_RELOAD"; sleep 1
    [[ $(call "$other" hi) == 200 ]] && ok "enabled again on reload" || bad "re-enable: $(body)"
  fi
else skip "SMOKE_ACCESS_FILE not set"; fi

echo "6. restart"
if [[ -n ${SMOKE_RESTART:-} ]]; then
  sleep 1.5   # past one KV snapshot period, as a crash would be; a clean stop saves anyway
  t=$(ms); eval "$SMOKE_RESTART"; wait_healthy; restart_ms=$(( $(ms) - t ))
  [[ $(call "$app" hi) == 200 ]] && ok "the app is back after the restart ($restart_ms ms to healthy)" || bad "after restart: $(body)"
  [[ $(call "$app" get) == 200 && $(body) == "$v" ]] && ok "its KV is back" || bad "KV after restart: $(body)"
  [[ $(call "$other" get) == 200 && $(body) == none ]] && ok "B's app is back, still without A's KV" || bad "B after restart: $(body)"
else skip "SMOKE_RESTART not set"; fi

echo "7. the link to the cell system"
if [[ -n ${SMOKE_CELL_DROP:-} ]]; then
  # healthz.cells: up, connects, generation (a remote cell system only)
  cells() { req api GET /healthz >/dev/null; jget "$tmp/body" "cells.$1"; }
  until_ok() { # until_ok <seconds> <label>: call until 200, print the wait in ms
    local t0; t0=$(ms)
    for _ in $(seq 1 $(( $1 * 10 ))); do [[ $(call "$2" get) == 200 ]] && { echo $(( $(ms) - t0 )); return 0; }; sleep 0.1; done
    return 1
  }
  gen0=$(cells generation); con0=$(cells connects)
  [[ $(cells up) == True ]] && ok "healthz: the cell system is up (connects $con0, generation $gen0)" || bad "healthz cells: $(body)"
  if [[ ${SMOKE_SPARE:-} == 1 ]]; then
  # The gateway's spare cells take over while the link is cut, and hand back once it is steady.
  [[ $(cells spare.active) == False ]] && ok "healthz: spare cells ready, not in use" || bad "healthz spare before the cut: $(body)"
  sw0=$(cells spare.switches)   # a server that already switched before this run counts on from there
  eval "$SMOKE_CELL_DROP"
  if spare_ms=$(until_ok 60 "$app"); then
    [[ $(body) == "$v" ]] && ok "link cut: the spare cells answer after $spare_ms ms, KV intact" || bad "spare cells: $(body)"
  else bad "link cut: no answer from the spare cells after 60 s: $(body)"; fi
  [[ $(cells spare.active) == True && $(cells up) == False ]] && ok "healthz: spare cells in use, the cell system away" || bad "healthz while away: $(body)"
  t=$(ms); good=0; for _ in $(seq 1 10); do [[ $(call "$app" get) == 200 ]] && good=$((good+1)); done; down_ms=$(( ($(ms) - t) / 10 ))
  [[ $good == 10 ]] && ok "on the spare cells: 10 calls 200, about $down_ms ms each" || bad "on the spare cells: only $good of 10 were 200"
  s=$(api "$SMOKE_TOKEN_A" PUT "/v1/apps/$app?type=$type" --data-binary @"$tmp/app")
  [[ $s == 200 ]] && ok "a deploy while the link is cut: 200, runs on the spare cells" || bad "deploy on the spare cells: $s $(body)"
  [[ $(call "$app" get) == 200 && $(body) == "$v" ]] && ok "the new version answers on the spare cells, KV intact" || bad "after a deploy on the spare cells: $(body)"
  [[ $(call "$other" get) == 200 && $(body) == none ]] && ok "B's app on the spare cells too, its own KV" || bad "B on the spare cells: $(body)"
  eval "$SMOKE_CELL_UP"
  t=$(ms); back=
  for _ in $(seq 1 $(( (${SPARK_FALLBACK_BACK_S:-300} + 30) * 2 ))); do [[ $(cells spare.active) == False ]] && { back=$(( $(ms) - t )); break; }; sleep 0.5; done
  [[ -n $back ]] && ok "link back: the cell system takes the calls again after $back ms" || bad "spare cells still in use: $(body)"
  if back_ms=$(until_ok 30 "$app"); then
    [[ $(body) == "$v" ]] && ok "on the cell system again: the version deployed meanwhile answers, KV intact" || bad "after the hand-back: $(body)"
  else bad "after the hand-back: still $(body) after 30 s"; fi
  [[ $(cells up) == True && $(cells spare.switches) == $(( ${sw0:-0} + 1 )) ]] && ok "healthz: cell system up, one switch to the spare cells" || bad "healthz after the hand-back: $(body)"
  else
  eval "$SMOKE_CELL_DROP"
  t=$(ms); s=$(call "$app" get); first_down_ms=$(( $(ms) - t ))
  [[ $s == 503 ]] && grep -q unavailable "$tmp/body" && ok "link cut: the first call 503 unavailable in $first_down_ms ms" || bad "link cut, first call: $s $(body)"
  t=$(ms); good=0; for _ in $(seq 1 10); do [[ $(call "$app" get) == 503 ]] && good=$((good+1)); done; down_ms=$(( ($(ms) - t) / 10 ))
  [[ $good == 10 ]] && ok "while it is away: 10 calls 503, about $down_ms ms each" || bad "while away: only $good of 10 were 503"
  s=$(api "$SMOKE_TOKEN_A" PUT "/v1/apps/$app?type=$type" --data-binary @"$tmp/app")
  [[ $s == 503 ]] && ok "a deploy while it is away: 503 $(jget "$tmp/body" error)" || bad "deploy while away: $s $(body)"
  [[ $(cells up) == False ]] && ok "healthz says it is away" || bad "healthz while away: $(body)"
  eval "$SMOKE_CELL_UP"
  if back_ms=$(until_ok 15 "$app"); then
    [[ $(body) == "$v" ]] && ok "link back: the app answers again in $back_ms ms, KV intact" || bad "after the link is back: $(body)"
  else bad "link back: still $(body) after 15 s"; fi
  [[ $(cells generation) == "$gen0" ]] && ok "same system: nothing redeployed (generation $gen0)" || bad "generation after a link cut: $(cells generation) (was $gen0)"
  fi
  if [[ -n ${SMOKE_CELL_REBOOT:-} ]]; then
    eval "$SMOKE_CELL_REBOOT"
    if reboot_ms=$(until_ok "${SMOKE_CELL_REBOOT_S:-20}" "$app"); then
      [[ $(body) == "$v" ]] && ok "system restarted: the app answers again in $reboot_ms ms (redeployed from the state dir)" || bad "after the restart: $(body)"
    else bad "system restarted: still $(body) after ${SMOKE_CELL_REBOOT_S:-20} s"; fi
    [[ $(call "$other" get) == 200 && $(body) == none ]] && ok "B's app is back too" || bad "B after the system restart: $(body)"
    gen1=$(cells generation)
    (( gen1 > gen0 )) && ok "healthz: generation $gen0 -> $gen1, connects $(cells connects)" || bad "generation after the restart: $gen1 (was $gen0)"
  else skip "SMOKE_CELL_REBOOT not set (a restart of the cell system)"; fi
else skip "SMOKE_CELL_DROP not set (no remote cell system)"; fi

echo "7b. streamed answer"
# SMOKE_STREAM_URL: an event stream the apps may fetch (public address) that sends its events over
# a second or more, e.g. `data: N` every 300 ms. The client must get the head long before the end.
if [[ -n ${SMOKE_STREAM_URL:-} ]]; then
  stream_check() { # label app
    local t; t=$(req "$2" GET / -N -w '%{http_code} %{time_starttransfer} %{time_total}')
    local code=${t%% *} rest=${t#* }; local first=${rest% *} total=${rest#* }
    local events; events=$(grep -c '^data:' "$tmp/body" || true)
    if [[ $code == 200 ]] && (( events >= 2 )) && python3 -c "import sys; sys.exit(0 if float('$first') + 0.5 < float('$total') else 1)"; then
      ok "$1 streamed: $events events, first byte at ${first} s, end at ${total} s"
    else bad "$1 stream: $code, $events events, first byte ${first} s, end ${total} s: $(head -c 300 "$tmp/body")"; fi
  }
  printf 'export default { async fetch(r) { return fetch(%s, { stream: true }); } };\n' "\"$SMOKE_STREAM_URL\"" > "$tmp/stream.js"
  s=$(api "$SMOKE_TOKEN_A" PUT "/v1/apps/$app-sse?type=js" --data-binary @"$tmp/stream.js")
  [[ $s == 201 ]] && stream_check "JS" "$app-sse" || bad "deploy the JS stream app: $s $(body)"
  api "$SMOKE_TOKEN_A" DELETE "/v1/apps/$app-sse" >/dev/null
  if [[ $types == *python* ]]; then
    printf 'import spark\n\ndef fetch(request, env):\n    return spark.fetch(%s, stream=True)\n' "\"$SMOKE_STREAM_URL\"" > "$tmp/stream.py"
    s=$(api "$SMOKE_TOKEN_A" PUT "/v1/apps/$app-ssp?type=python" --data-binary @"$tmp/stream.py")
    [[ $s == 201 ]] && stream_check "Python" "$app-ssp" || bad "deploy the Python stream app: $s $(body)"
    api "$SMOKE_TOKEN_A" DELETE "/v1/apps/$app-ssp" >/dev/null
  fi
else skip "SMOKE_STREAM_URL not set (a streamed answer)"; fi

echo "7c. Uno AI"
# SMOKE_AI_URL (with --local, above): env.AI.chat answers with the account's key, whole and streamed.
if [[ -n ${SMOKE_AI_URL:-} ]]; then
  ai_check() { # label app
    local s; s=$(req "$2" GET /)
    [[ $s == 200 && -n $(body) ]] && ok "$1 env.AI.chat: $(body | head -c 60)" || bad "$1 env.AI.chat: $s $(body | head -c 300)"
    local t; t=$(req "$2" GET /stream -N -w '%{http_code} %{time_starttransfer} %{time_total}')
    local code=${t%% *} rest=${t#* }; local first=${rest% *} total=${rest#* }
    local events; events=$(grep -c '^data:' "$tmp/body" || true)
    if [[ $code == 200 ]] && (( events >= 2 )) && python3 -c "import sys; sys.exit(0 if float('$first') + 0.5 < float('$total') else 1)"; then
      ok "$1 env.AI.chat stream: $events events, first byte at ${first} s, end at ${total} s"
    else bad "$1 env.AI.chat stream: $code, $events events, first byte ${first} s, end ${total} s: $(head -c 300 "$tmp/body")"; fi
    grep -qi 'unollm_\|x-uno-spark-stream' "$tmp/body" && bad "$1: the key or the token reached the client" || true
  }
  cat > "$tmp/ai.js" <<'JS'
export default {
  async fetch(request, env) {
    const messages = [{ role: 'user', content: 'Say hi' }];
    if (new URL(request.url).pathname === '/stream') return env.AI.chat({ stream: true, messages });
    const a = await env.AI.chat({ messages });
    return new Response(a.choices[0].message.content);
  },
};
JS
  s=$(api "$SMOKE_TOKEN_A" PUT "/v1/apps/$app-ai?type=js" --data-binary @"$tmp/ai.js")
  [[ $s == 201 ]] && ai_check "JS" "$app-ai" || bad "deploy the JS AI app: $s $(body)"
  api "$SMOKE_TOKEN_A" DELETE "/v1/apps/$app-ai" >/dev/null
  if [[ $types == *python* ]]; then
    cat > "$tmp/ai.py" <<'PY'
import spark

def fetch(request, env):
    messages = [{"role": "user", "content": "Say hi"}]
    if request.url.endswith("/stream"):
        return env.AI.chat(messages, stream=True)
    a = env.AI.chat(messages)
    return spark.Response(a["choices"][0]["message"]["content"])
PY
    s=$(api "$SMOKE_TOKEN_A" PUT "/v1/apps/$app-aip?type=python" --data-binary @"$tmp/ai.py")
    [[ $s == 201 ]] && ai_check "Python" "$app-aip" || bad "deploy the Python AI app: $s $(body)"
    api "$SMOKE_TOKEN_A" DELETE "/v1/apps/$app-aip" >/dev/null
  fi
else skip "SMOKE_AI_URL not set (Uno AI)"; fi

echo "8. clean up"
[[ $(api "$SMOKE_TOKEN_A" DELETE "/v1/apps/$app") == 200 ]] && ok "deleted $app" || bad "delete $app: $(body)"
[[ $(api "$SMOKE_TOKEN_B" DELETE "/v1/apps/$other") == 200 ]] && ok "deleted $other" || bad "delete $other: $(body)"
[[ $(call "$app" hi) == 404 ]] && ok "a deleted app is 404" || bad "after delete: $(body)"

echo
echo "preview smoke: $pass passed, $fail failed, $skipped skipped"
(( $(waits) > 0 )) && echo "the plan's rate: $(waits) calls waited out a 429, $(waited_ms) ms in all (left out of the timings)"
echo "timings: deploy ${deploy_ms} ms${py_ms:+, Python deploy ${py_ms} ms}, first call ${first_ms} ms, warm call ~${avg} ms, overrun ${burn_ms} ms${restart_ms:+, restart ${restart_ms} ms}"
if [[ -n ${spare_ms:-} ]]; then echo "link: spare cells answer after a cut in ${spare_ms} ms, calls there ~${down_ms} ms, hand-back ${back:-?} ms, after a system restart ${reboot_ms:-?} ms"
elif [[ -n ${down_ms:-} ]]; then echo "link: refusal while away ~${down_ms} ms (first ${first_down_ms} ms), back after a cut ${back_ms:-?} ms, after a system restart ${reboot_ms:-?} ms"; fi
[[ $fail == 0 ]] && echo "preview smoke: ALL PASS"
[[ $fail == 0 ]]
