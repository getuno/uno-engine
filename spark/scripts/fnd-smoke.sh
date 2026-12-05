#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# End-to-end smoke of a Uno Foundation guardian (M1_SPEC §8): both demo spaces over HTTP.
#
#   FND_KEY=<root private key file> scripts/fnd-smoke.sh http://127.0.0.1:8790
#
# The guardian must trust FND_KEY's public key (FND_ROOT_PUBKEY of uno-foundation-serve; print
# it with `uno-ticket pubkey --key <file>`). Tickets are issued here with uno-ticket.
#
# Env:
#   FND_KEY          root private key file (required)
#   UNO_TICKET       uno-ticket binary (default: on PATH, else $CARGO_TARGET_DIR/{release,debug})
#   SMOKE_TRACKER    tracker space (default tracker:acme); SMOKE_BANK bank space (default bank:main)
#   SMOKE_PAUSE      seconds to sleep before each call (0.3 for a guardian on a Free Spark plan)
#   SMOKE_RUN_FETCH  1: the /v1/run code also calls the guardian itself (it must be reachable
#                    from where the code runs); default: the code returns its narrowed ticket
#                    and the smoke uses it.
#   SMOKE_STAND      1: the guardian PD on the seL4 stand behind spark-gw's examples/fndbridge
#                    (FNDBRIDGE_TICKETS=1): its internal route has no whoami, CORS, verify, log or
#                    /v1/run — those checks are skipped (counted), the rest of both apps runs as is.
# Uses: bash, curl, python3. Exit code 0 = every check passed.
set -euo pipefail

BASE="${1:?usage: FND_KEY=<key file> $0 <base-url>}"
BASE="${BASE%/}"
BASE="${BASE%/v1}"
API="$BASE/v1"
KEY="${FND_KEY:?set FND_KEY to the root private key file}"
TRACKER="${SMOKE_TRACKER:-tracker:acme}"
BANK="${SMOKE_BANK:-bank:main}"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
DEMO="$HERE/foundation/demo"
NONCE="$(date +%s)-$$"

if [ -n "${UNO_TICKET:-}" ]; then
  TK="$UNO_TICKET"
elif command -v uno-ticket >/dev/null; then
  TK=uno-ticket
else
  TK=""
  for d in "${CARGO_TARGET_DIR:-$HERE/target}/release" "${CARGO_TARGET_DIR:-$HERE/target}/debug"; do
    [ -x "$d/uno-ticket" ] && TK="$d/uno-ticket" && break
  done
  [ -n "$TK" ] || { echo "no uno-ticket: build it (cargo build -p uno-ticket) or set UNO_TICKET" >&2; exit 2; }
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
PASS=0
FAIL=0

ok() { PASS=$((PASS + 1)); echo "  ok   $*"; }
SKIP=0
stand() { [ "${SMOKE_STAND:-0}" = 1 ]; }
skip() { SKIP=$((SKIP + 1)); echo "  skip $* (not on the stand's internal route)"; }
bad() { FAIL=$((FAIL + 1)); echo "  FAIL $*"; }

EXP="$(python3 -c 'import datetime as d; print((d.datetime.now(d.timezone.utc)+d.timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ"))')"
ticket() { # ticket <user> <app> <space> <rights…>
  local u="$1" a="$2" s="$3"; shift 3
  local args=()
  for r in "$@"; do args+=(--right "$r"); done
  "$TK" issue --key "$KEY" --user "$u" --app "$a" --space "$s" "${args[@]}" --expires "$EXP"
}

# call <METHOD> <path under /v1> <ticket|-> [json body] → sets ST (status) and BODY (file)
call() {
  local m="$1" p="$2" t="$3" b="${4:-}"
  [ -n "${SMOKE_PAUSE:-}" ] && sleep "$SMOKE_PAUSE"   # Free Spark plan: 5 requests a second
  local h=(-H "content-type: application/json")
  [ "$t" != "-" ] && h+=(-H "authorization: Bearer $t")
  BODY="$TMP/body.$RANDOM"
  if [ -n "$b" ]; then
    ST="$(curl -sS -o "$BODY" -w '%{http_code}' -X "$m" "${h[@]}" --data-binary "$b" "$API$p")"
  else
    ST="$(curl -sS -o "$BODY" -w '%{http_code}' -X "$m" "${h[@]}" "$API$p")"
  fi
}

# j <python expression over d (the last JSON body)>
j() { python3 -c "import json,sys; d=json.load(open(sys.argv[1])); print($1)" "$BODY"; }

expect() { # expect <status> [error code] <label>
  local want="$1" code="" label
  if [ $# -eq 3 ]; then code="$2"; label="$3"; else label="$2"; fi
  local got_code
  got_code="$(j 'd.get("error","") if isinstance(d,dict) else ""' 2>/dev/null || echo '?')"
  if [ "$ST" = "$want" ] && { [ -z "$code" ] || [ "$got_code" = "$code" ]; }; then
    ok "$label ($ST${code:+ $code})"
  else
    bad "$label: want $want${code:+ $code}, got $ST $got_code: $(head -c 300 "$BODY")"
  fi
}

check() { # check <python bool expr over d> <label>
  if [ "$(j "bool($1)")" = "True" ]; then ok "$2"; else bad "$2: $(head -c 300 "$BODY")"; fi
}

setup() { # setup <space> <demo dir> <admin ticket>
  local s="$1" dir="$2" t="$3"
  call PUT "/spaces/$s" "$t" "$(python3 "$DEMO/assemble.py" "$dir")"
  expect 200 "PUT $s"
  python3 -c 'import json,sys; [print(json.dumps(x)) for x in json.load(open(sys.argv[1]))]' "$dir/seed.json" >"$TMP/seed"
  local n=0
  while IFS= read -r line; do
    call POST "/spaces/$s/op" "$t" "$line"
    [ "$ST" = 200 ] || { bad "seed $s: $ST $(cat "$BODY")"; return; }
    n=$((n + 1))
  done <"$TMP/seed"
  ok "seed $s ($n inserts)"
}

echo "Uno Foundation smoke against $API"
echo "-- tickets"
ADMIN_T="$(ticket admin tracker "$TRACKER" read op admin)"
ADMIN_B="$(ticket admin bank "$BANK" read op admin)"
ALICE_T="$(ticket alice tracker "$TRACKER" read op)"
BOB_T="$(ticket bob tracker "$TRACKER" read op)"
ALICE_B="$(ticket alice bank "$BANK" read op)"
BOB_B="$(ticket bob bank "$BANK" read op)"
if stand; then skip "whoami"; skip "CORS preflight"; else
call GET /whoami "$BOB_T"
expect 200 "whoami"
check 'd["user"] == "bob" and d["space"] == "'"$TRACKER"'" and sorted(d["rights"]) == ["op","read"]' "whoami says bob, $TRACKER, read+op"

echo "-- CORS"
code="$(curl -sS -o /dev/null -w '%{http_code}' -X OPTIONS -H 'origin: https://x.example' -H 'access-control-request-method: POST' \
  -H 'access-control-request-headers: authorization, content-type' -D "$TMP/h" "$API/spaces/$TRACKER/op")"
if [ "$code" = 204 ] && grep -qi '^access-control-allow-origin: \*' "$TMP/h" && grep -qi '^access-control-allow-headers:.*authorization' "$TMP/h"; then
  ok "preflight 204 with allow-origin * and authorization"
else bad "preflight: $code $(cat "$TMP/h")"; fi
fi

echo "-- tracker ($TRACKER)"
setup "$TRACKER" "$DEMO/tracker" "$ADMIN_T"
call POST "/spaces/$TRACKER/query" "$BOB_T" '{"table":"tasks"}'
expect 200 "bob queries tasks"
check '[r["id"] for r in d["rows"]] == ["T-1","T-2"] and all(r["project"] == "P1" for r in d["rows"])' "bob sees only P1 (T-1, T-2)"
call POST "/spaces/$TRACKER/query" "$ALICE_T" '{"table":"tasks","order":["project","id"]}'
check '[r["id"] for r in d["rows"]] == ["T-1","T-2","T-3"]' "alice (manager) sees T-1, T-2, T-3"
call POST "/spaces/$TRACKER/op" "$BOB_T" '{"op":"set_status","args":{"task":"T-1","status":"doing"},"id":"bob-T-1-'"$NONCE"'"}'
expect 200 "bob set_status on his T-1"
call POST "/spaces/$TRACKER/op" "$BOB_T" '{"op":"set_status","args":{"task":"T-2","status":"done"},"id":"bob-T-2-'"$NONCE"'"}'
expect 403 denied_by_policy "bob set_status on alice's T-2"
call POST "/spaces/$TRACKER/op" "$ALICE_T" '{"op":"set_status","args":{"task":"T-1","status":"lost"},"id":"alice-lost-'"$NONCE"'"}'
expect 422 invariant_failed "status outside the list"
call POST "/spaces/$TRACKER/query" "$ALICE_T" '{"table":"tasks","where":{"status":"doing"}}'
check '"T-1" in [r["id"] for r in d["rows"]]' "T-1 is doing"
if stand; then skip "tracker verify"; else
call GET "/spaces/$TRACKER/verify" "$ALICE_T"
check 'd["ok"] is True' "tracker verify ok"
fi

echo "-- bank ($BANK)"
setup "$BANK" "$DEMO/bank" "$ADMIN_B"
call POST "/spaces/$BANK/query" "$ALICE_B" '{"table":"accounts"}'
check '[r["id"] for r in d["rows"]] == ["alice"]' "alice sees only her account"
A0="$(j 'd["rows"][0]["balance"]')"
PAY='{"op":"transfer","args":{"from":"alice","to":"bob","amount":100},"id":"pay-'"$NONCE"'"}'
call POST "/spaces/$BANK/op" "$ALICE_B" "$PAY"
expect 200 "alice transfers 100 to bob"
P1="$(j 'd["pos"]')"
call POST "/spaces/$BANK/op" "$ALICE_B" "$PAY"
expect 200 "the same id again"
check 'd["pos"] == '"$P1" "same id twice -> same pos ($P1)"
call POST "/spaces/$BANK/query" "$ALICE_B" '{"table":"accounts"}'
check 'd["rows"][0]["balance"] == '"$A0"' - 100' "money moved once ($A0 -> $((A0 - 100)))"
call POST "/spaces/$BANK/op" "$ALICE_B" '{"op":"transfer","args":{"from":"alice","to":"bob","amount":99999999},"id":"big-'"$NONCE"'"}'
expect 422 invariant_failed "overdraft refused"
check 'd["message"] == "accounts/alice: balance >= 0"' "message names the row and the rule"
call POST "/spaces/$BANK/op" "$ALICE_B" '{"op":"transfer","args":{"from":"alice","to":"bob","amount":1},"id":"pay-'"$NONCE"'"}'
expect 409 id_reused "same id, other args"
call POST "/spaces/$BANK/op" "$BOB_B" '{"op":"transfer","args":{"from":"alice","to":"bob","amount":100},"id":"steal-'"$NONCE"'"}'
expect 403 denied_by_policy "bob's ticket on alice's account"
call POST "/spaces/$BANK/query" "$ALICE_T" '{"table":"accounts"}'
expect 403 wrong_space "tracker ticket on the bank"
if stand; then skip "bank verify"; skip "log chain"; skip "full log without admin"; skip "log?mine=1"; else
call GET "/spaces/$BANK/verify" "$ALICE_B"
check 'd["ok"] is True' "bank verify ok"
call GET "/spaces/$BANK/log?from=0&limit=1000" "$ADMIN_B"
check 'd["entries"][0]["op"] == "genesis" and all(e["prev"] == p["hash"] for p, e in zip(d["entries"], d["entries"][1:]))' "log is a chain from genesis"
call GET "/spaces/$BANK/log" "$ALICE_B"
expect 403 ticket_invalid "full log without admin"
call GET "/spaces/$BANK/log?mine=1" "$ALICE_B"
expect 200 "log?mine=1 with read"
check 'd["entries"] and all(e["by"] == "alice" for e in d["entries"]) and all(c["id"] == "alice" for e in d["entries"] for c in e["diff"])' "alice's own entries, bob's row hidden"
fi

echo "-- /v1/run with alice's rights"
if stand; then skip "/v1/run"; else
if [ "${SMOKE_RUN_FETCH:-0}" = 1 ]; then
  CODE='export default { async fetch(r) {
  const { input, ticket, api } = await r.json();
  const h = { authorization: `Bearer ${ticket}`, "content-type": "application/json" };
  const q = await fetch(`${api}/spaces/${input.space}/query`, { method: "POST", headers: h, body: JSON.stringify({ table: "accounts" }) });
  const o = await fetch(`${api}/spaces/${input.space}/op`, { method: "POST", headers: h,
    body: JSON.stringify({ op: "transfer", args: { from: "alice", to: "bob", amount: 1 }, id: input.id }) });
  return Response.json({ ticket, query: { status: q.status, body: await q.json() }, op: { status: o.status, body: await o.json() } });
} };'
else
  CODE='export default { async fetch(r) { const { input, ticket, api } = await r.json(); return Response.json({ ticket, api, input }); } };'
fi
RUNBODY="$(python3 -c 'import json,sys; print(json.dumps({"lang":"js","code":sys.argv[1],"input":{"space":sys.argv[2],"id":"ai-"+sys.argv[3]}}))' "$CODE" "$BANK" "$NONCE")"
call POST /run "$ALICE_B" "$RUNBODY"
expect 200 "/v1/run"
if [ "$ST" = 200 ]; then
  NARROW="$(j 'd["ticket"]')"
  if [ "${SMOKE_RUN_FETCH:-0}" = 1 ]; then
    check 'd["query"]["status"] == 200 and [r["id"] for r in d["query"]["body"]["rows"]] == ["alice"]' "code reads alice's account"
    check 'd["op"]["status"] == 403 and d["op"]["body"]["error"] == "ticket_invalid"' "code's op is refused (read-only ticket)"
  else
    check 'd["api"] == "'"$API"'" or d["api"].endswith("/v1")' "code got api ending in /v1"
  fi
  call POST "/spaces/$BANK/query" "$NARROW" '{"table":"accounts"}'
  expect 200 "the code's ticket reads"
  call POST "/spaces/$BANK/op" "$NARROW" '{"op":"transfer","args":{"from":"alice","to":"bob","amount":1},"id":"ai-op-'"$NONCE"'"}'
  expect 403 ticket_invalid "the code's ticket cannot op"
  call GET /whoami "$NARROW"
  check 'd["blocks"] == 2 and d["effective"]["read_only"] is True and d["effective"]["expires"] < d["expires"]' "whoami: the code's ticket is read-only and short-lived"
fi
fi

echo
echo "passed $PASS, failed $FAIL$([ "$SKIP" = 0 ] || echo ", skipped $SKIP")"
[ "$FAIL" = 0 ]
