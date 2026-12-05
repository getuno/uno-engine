#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# A local Spark front with timers (env.TIMERS) for building against it, e.g. the uno-agent host on Spark.
#
#   scripts/timers-stand.sh           build spark-serve (DEV builder, real JS/Python builds), start it
#                                     in the foreground on 127.0.0.1:${STAND_PORT:-8797}
#
# State (apps, KV, timers.json) and the two tokens stay in ${STAND_DIR:-~/.cache/spark-timers-stand}
# across restarts: tokens.env has STAND_TOKEN_FREE (account 101, Free: 10 timers, one call a minute)
# and STAND_TOKEN_PAID (account 102, plus: 100 timers, a call a second). Calls to an app:
#   curl -H "Host: <app>.stand.test" http://127.0.0.1:8797/...
# Control API: curl -H "Host: api.stand.test" -H "Authorization: Bearer $STAND_TOKEN_FREE" \
#   -X PUT --data-binary @index.js "http://127.0.0.1:8797/v1/apps/<app>?type=js"
#   .../v1/apps/<app>/timers (GET list, POST set, DELETE /<id>), .../v1/apps/<app>/logs?n=50
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
dir=${STAND_DIR:-$HOME/.cache/spark-timers-stand}; port=${STAND_PORT:-8797}
mkdir -p "$dir/state" "$dir/build"
: "${CARGO_TARGET_DIR:=$HOME/.cache/spark-target}"; export CARGO_TARGET_DIR
[[ -f $here/build/sign/test-signing.key ]] || (cd "$here" && make -s sign-keys)
(cd "$here" && nice -n 10 "${CARGO:-$HOME/.cargo/bin/cargo}" build -q -j "${JOBS:-6}" -p spark-serve --features dev-builder)
bin=$CARGO_TARGET_DIR/debug/spark-serve
. "$here/crates/spark-builder/env-local.sh"
export SPARK_DOMAIN=stand.test SPARK_LISTEN=127.0.0.1:$port SPARK_STATE_DIR=$dir/state SPARK_ACCESS_FILE=$dir/access.conf
export SPARK_ALLOW_TEST_KEYS=1 SPARK_BUILDER=preview SPARK_SIGN_KEY=$here/build/sign/test-signing.key SPARK_BUILD_DIR=$dir/build
: "${SPARK_TOOLS_ROOT:=$here}"; export SPARK_TOOLS_ROOT
[[ -d $SPARK_TOOLS_ROOT/tools/js/node_modules ]] || { echo "no $SPARK_TOOLS_ROOT/tools/js/node_modules (SPARK_TOOLS_ROOT=<a tree that has it>)" >&2; exit 1; }
if [[ ! -s $dir/tokens.env ]]; then
  : > "$SPARK_ACCESS_FILE"
  free=$("$bin" token --account 101 --label stand-free --append "$SPARK_ACCESS_FILE" 2>/dev/null)
  paid=$("$bin" token --account 102 --plan plus --label stand-paid --append "$SPARK_ACCESS_FILE" 2>/dev/null)
  (umask 077; printf 'STAND_TOKEN_FREE=%s\nSTAND_TOKEN_PAID=%s\n' "$free" "$paid" > "$dir/tokens.env")
fi
echo "stand: http://127.0.0.1:$port (Host: <app>.stand.test / api.stand.test), tokens in $dir/tokens.env, state $dir/state"
exec "$bin" run
