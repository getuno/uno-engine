#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# `make up` and friends (the top Makefile calls this). Needs Docker, nothing else on the host.
#   up.sh up       build the container image, build and boot the engine (quickstart/node.sh), deploy app/app.js
#   up.sh reload   deploy app/app.js again into the running engine and call it
#   up.sh down     stop the engine (the container); builds and caches stay
#   up.sh logs     where the logs are, and the last lines of each
# Environment: UP_PORT (8787, on 127.0.0.1 only), UP_APP (hello), UP_CACHE (~/.cache/uno-engine-up:
# toolchains and downloads shared by every checkout), UP_IMAGE (uno-engine-up:1), UP_NAME (uno-engine-up),
# UP_DOCKER_OPTS (extra docker run options, e.g. "--cpus 4").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
PORT=${UP_PORT:-8787}
APP=${UP_APP:-hello}
CACHE=${UP_CACHE:-$HOME/.cache/uno-engine-up}
IMAGE=${UP_IMAGE:-uno-engine-up:1}
NAME=${UP_NAME:-uno-engine-up}
DOMAIN=spark.localhost
say() { printf '[up] %s\n' "$*"; }
die() { printf '[up] %s\n' "$*" >&2; exit 1; }
running() { [ "$(docker inspect -f '{{.State.Running}}' "$NAME" 2>/dev/null)" = true ]; }
ready() { running && docker logs "$NAME" 2>&1 | grep -q '^\[up\] .* READY$'; }

deploy() {
  [ -f "$ROOT/app/app.js" ] || die "no app/app.js"
  ready || die "the engine is not running: make up"
  say "deploying app/app.js as '$APP' (built here, sent over the link to the seL4 node)"
  t=$(date +%s)
  docker exec "$NAME" sh -c 'curl -sS -o /tmp/up/deploy.json -w "%{http_code}" -X PUT --max-time 900 \
      -H "Host: api.'$DOMAIN'" -H "Authorization: Bearer $(cat /tmp/up/token)" \
      --data-binary @/src/app/app.js "http://127.0.0.1:8787/v1/apps/'"$APP"'?type=js"' > "$ROOT/spark/build/up/deploy.status" 2>&1 || true
  code=$(cat "$ROOT/spark/build/up/deploy.status")
  case $code in
    200|201) say "deployed in $(( $(date +%s) - t )) s" ;;
    *) docker exec "$NAME" cat /tmp/up/deploy.json 2>/dev/null | head -c 2000 >&2; echo >&2; die "deploy failed: HTTP $code" ;;
  esac
  url="http://$APP.$DOMAIN:$PORT/"
  say "your app answers on this machine:"
  echo
  echo "    curl $url"
  echo
  if command -v curl >/dev/null 2>&1; then
    body=$(curl -sS --max-time 120 "$url") || die "the call failed"
  else
    body=$(docker exec "$NAME" curl -sS --max-time 120 -H "Host: $APP.$DOMAIN" http://127.0.0.1:8787/) || die "the call failed"
  fi
  printf '%s\n' "$body" | sed 's/^/    /'
  echo
  say "that answer came from a WebAssembly cell on seL4 in QEMU (the front has no local fallback: if the node"
  say "is down, apps answer 503)"
  say "edit app/app.js, then: make reload   (stop the engine: make down)"
}

case ${1:-up} in
  up)
    command -v docker >/dev/null 2>&1 || die "Docker is needed (https://docs.docker.com/engine/install/)"
    docker info >/dev/null 2>&1 || die "Docker is installed but this user cannot use it (add yourself to the docker group)"
    T0=$(date +%s)
    say "container image $IMAGE (Ubuntu 24.04 + build packages; a few minutes the first time)"
    mkdir -p "$CACHE/home" "$ROOT/spark/build/up"
    docker build --build-arg "UID=$(id -u)" --build-arg "GID=$(id -g)" -t "$IMAGE" "$ROOT/quickstart" > "$ROOT/spark/build/up/docker-build.log" 2>&1 \
      || { tail -20 "$ROOT/spark/build/up/docker-build.log" >&2; die "docker build failed (spark/build/up/docker-build.log)"; }
    docker rm -f "$NAME" >/dev/null 2>&1 || true
    KVM=; [ -e /dev/kvm ] && [ -r /dev/kvm ] && [ -w /dev/kvm ] && KVM="--device /dev/kvm --group-add $(stat -c %g /dev/kvm)"
    # The checkout is mounted at /src with this user's uid, so everything built stays owned by you.
    # seccomp=unconfined: Docker's default profile forbids user namespaces, and the app builder runs every
    # build in one (no network, the signing key and the account file hidden from the build).
    # shellcheck disable=SC2086
    docker run -d --init --name "$NAME" -p "127.0.0.1:$PORT:8787" --security-opt seccomp=unconfined -u "$(id -u):$(id -g)" \
      -e HOME=/cache/home -e "JOBS=${JOBS:-}" -v "$ROOT:/src" -v "$CACHE:/cache" -w /src/spark \
      $KVM ${UP_DOCKER_OPTS:-} "$IMAGE" /src/quickstart/node.sh >/dev/null
    say "building and booting the engine; logs in spark/build/up/ (the first run takes a while)"
    n=0
    while :; do
      docker logs "$NAME" > "$ROOT/spark/build/up/node.out" 2>&1 || true
      m=$(wc -l < "$ROOT/spark/build/up/node.out")
      [ "$m" -gt "$n" ] && sed -n "$((n + 1)),${m}p" "$ROOT/spark/build/up/node.out"
      n=$m
      ready && break
      running || die "the engine stopped (see above and spark/build/up/)"
      sleep 3
    done
    deploy
    say "make up took $(( $(date +%s) - T0 )) s"
    ;;
  reload) deploy ;;
  down) docker rm -f "$NAME" >/dev/null 2>&1 && say "stopped" || say "not running" ;;
  logs)
    for f in "$ROOT"/spark/build/up/*.log; do [ -f "$f" ] && { echo "== $f"; tail -5 "$f"; }; done ;;
  *) die "usage: up.sh up|reload|down|logs" ;;
esac
