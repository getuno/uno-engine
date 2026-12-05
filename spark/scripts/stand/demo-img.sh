#!/bin/bash
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# The demo node's emulator image (docs/DEMO_NODE.md §2): no gateway, no disk, the apps from a boot pack,
# the demo entry on. On Intel under spark, from a tree of the branch (git archive, not the bench's tree).
#   bash scripts/stand/demo-img.sh pack   spark-demo-pack + the pack of RUNNERS (apps) and www
#   bash scripts/stand/demo-img.sh img    the image (STORAGE=0, no fetch PD), SPARK_DEMO=1, the pack a region of the manager; IMG_CONFIG=debug: the talking kernel
# EMULATOR ONLY: signed with the tree's test key (build/sign, the stand's — copied from SIGN_FROM); the
# hardware image takes the demo's own signing key (SIGN_FROM pointing at it; never in the tree) and is built on the server itself.
# Variables: CPUS (taskset, 0-7: off the bench's 8-11), APPS (dir with demo-run-js/app.js, demo-run-python/app.py),
#   WALL (apps/demo-wall/app.js: the wall in an account of its own with the Guardian's KV; unset: no wall),
#   DRAW (apps/demo-draw/app.js: the drawing boards at /draw/, like the wall: an account and KV of their own; unset: no board),
#   WWW (apps/demo-www/app.js, the page; unset: apps/demo-www/app.js of this tree), LEAN (a dir of Lean examples
#   <id>.wasm, apps run-lean-<id>; unset: no Lean), LEAN_IDS (sort fastfib primes), VERUS (verus-search.wasm,
#   app run-verus-search; unset: no Verus); LANGS (SPARK_DEMO_LANGS, made from those), JS_TOOLS (the builder's
#   tools/js/node_modules, ~/.cache/demo-js-tools/node_modules: `npm ci` of tools/js/package-lock.json),
#   PROBE (TESTS ONLY: JS apps run-probe-node (__UNO_NODE empty) and run-probe-bare (no __UNO_NODE), the
#   language `probe` with examples node, bare — scripts/demo/abuse-node.py's: what a guest reaches of the node;
#   never in an image for the hardware),
#   PACK (~/demo-bench/demo.pack), T (cargo target), D/L as nd-runs.sh, ADMIN_SHA256 (emulator: sha256 of "demo-admin"),
#   TLS + DOMAIN (img: the demo's key and chain built into the edge PD, see the img step; unset: the test certificate).
#   WDOG (img: the node's watchdog PD, Makefile SPARK_WDOG; its value is the TCO base: 0x660 the emulator (QEMU with
#   -global ICH9-LPC.noreboot=false), 0x460 the demo server; the image goes to ...-nofetch-wdog/; unset: no watchdog).
#   NET_ECAM, NET_BAR0 (img, the emulator only: the NIC's PCI layout of QEMU booted by OVMF + GRUB, as the demo server, instead of
#   SeaBIOS -kernel's: ECAM 0xe0000000, igb 02:00.0 BAR0 0x81020000 - the engine's grub_qemu.py spark-maint, post j2r9).
#   WDOG_TEST=1 (TESTS ONLY, with WDOG=0x660: the manager's feeding limits made short, engine.c SPARK_WDOG_TEST, for
#   the emulator's reset checks, DEMO_NODE.md §2.8; goes to ...-nofetch-wdogtest/; never an image for the hardware).
#   HW=1 (img: the image for the demo server itself): its NIC and addresses (HW_IP, HW_PREFIX, HW_GW, HW_GW_MAC, HW_PCI,
#   HW_BAR0, HW_ECAM: required, the server's own inventory; the hw-nodisk set,
#   nd-runs.sh hw), the console on COM2 and the screen; the link (the gateway's port) accepts TCP only from
#   192.0.2.1 (TEST-NET: nobody) - the demo has no gateway; netlog's console key in out/<dir>/netlog-hw.key (600,
#   made here, never leaves the host), no dead-man (the TCO watchdog is the node's own); goes to
#   out/x86_64_generic-release-com0x2f8-fb0xfa000000-net-guardian-edge-nofetch[-wdog]/. Needs TLS and WDOG=0x460.
set -u -o pipefail
R=$(cd "$(dirname "$0")/../.." && pwd); cd "$R" || exit 1
CPUS=${CPUS:-0-7}; APPS=${APPS:-$HOME/demo-bench/apps}; PACK=${PACK:-$HOME/demo-bench/demo.pack}
T=${T:-$HOME/.cache/demo-img-target}; SIGN_FROM=${SIGN_FROM:-$HOME/spark-ndwin/build/sign}
export PATH=$HOME/.cargo/bin:$PATH NATIVE=1 STAND_NICE=19 STAND_DATA=${D:-$HOME/.cache/spark-ndwin-data} JOBS=${JOBS:-6} CARGO_BUILD_JOBS=${JOBS:-6}
export EDGE_TGT=${EDGE_TGT:-$HOME/.cache/demo-img-edge-target}
L=${L:-$HOME/demo-bench/img-logs}; mkdir -p "$L"
ADMIN_SHA256=${ADMIN_SHA256:-$(printf demo-admin | sha256sum | cut -c1-64)}
JS_TOOLS=${JS_TOOLS:-$HOME/.cache/demo-js-tools/node_modules}
# Lean and Verus: built-in examples only, an app run-<lang>-<id> each (DEMO_NODE.md §1.2)
EXAMPLES=; LANGS=js,python
if [ -n "${LEAN:-}" ]; then
  ids=; for id in ${LEAN_IDS:-sort fastfib primes}; do EXAMPLES="$EXAMPLES run-lean-$id=wasm:$LEAN/$id.wasm"; ids="$ids${ids:++}$id"; done
  LANGS="$LANGS,lean:$ids"
fi
[ -n "${VERUS:-}" ] && { EXAMPLES="$EXAMPLES run-verus-search=wasm:$VERUS"; LANGS="$LANGS,verus:search"; }
[ -n "${PROBE:-}" ] && { [ "${HW:-}" = 1 ] && { echo "PROBE is for the emulator only"; exit 1; }; EXAMPLES="$EXAMPLES run-probe-node=js:$PROBE run-probe-bare=js:$PROBE"; LANGS="$LANGS,probe:node+bare"; }
[ -n "${SPARK_DEMO_IP_RUNS:-}" ] && [ "${HW:-}" = 1 ] && { echo "SPARK_DEMO_IP_RUNS is for the emulator only (its pool check)"; exit 1; }
run() { nice -n 19 taskset -c "$CPUS" "$@"; }
case ${1:-} in
  pack)
    mkdir -p build/sign && cp -a "$SIGN_FROM"/. build/sign/ || exit 1
    # the builder's JS toolchain (node_modules) as the stand has it
    ln -sfn "$JS_TOOLS" tools/js/node_modules
    run env CARGO_TARGET_DIR="$T" cargo build --release -p spark-bench --bin spark-demo-pack || exit 1
    . crates/spark-builder/env-local.sh > /dev/null 2>&1
    run env SPARK_BUILD_NETWORK=allow SPARK_BENCH_TARGET=x86_64-unknown-none SPARK_DEMO_SIGN_KEY="$R/build/sign/test-signing.key" \
      "$T/release/spark-demo-pack" "$PACK" run-js=js:"$APPS/demo-run-js/app.js" run-python=python:"$APPS/demo-run-python/app.py" \
      www=js:"${WWW:-$R/apps/demo-www/app.js}" ${WALL:+wall=js:"$WALL"@kv} ${DRAW:+draw=js:"$DRAW"@kv} $EXAMPLES || exit 1
    echo "$LANGS" > "$PACK.langs" ;;
  img)
    [ -s "$PACK" ] || { echo "no pack $PACK (run: $0 pack)"; exit 1; }
    # the manager maps the pack at 0x20000000 and the module at 0x30000000 (gen_system.py): 256 MiB at most
    [ "$(stat -c %s "$PACK")" -le $((256 << 20)) ] || { echo "pack $PACK over 256 MiB"; exit 1; }
    # vendor/ (Microkit SDK, sDDF sources, the patched wasmtime) is not in git: the reference tree's
    [ -d vendor/linux-x86_64 ] || cp -a "${VENDOR_FROM:-$HOME/spark-ndwin/vendor}" vendor || exit 1
    # the demo's own TLS (hardware, DEMO_NODE.md §2.3): TLS = the dir with tls-key.pem and tls-fullchain.pem
    # (scripts/demo/tls.sh), DOMAIN its name. The key goes into the edge PD and so into the image: the edge
    # target and the tree's out/build are closed to other users, and the image never leaves this host.
    if [ -n "${TLS:-}" ]; then
      [ -n "${DOMAIN:-}" ] && [ -s "$TLS/tls-key.pem" ] && [ -s "$TLS/tls-fullchain.pem" ] || { echo "TLS: needs DOMAIN, $TLS/tls-key.pem and tls-fullchain.pem"; exit 1; }
      export SPARK_DEMO_TLS_KEY=$TLS/tls-key.pem SPARK_DEMO_TLS_CHAIN=$TLS/tls-fullchain.pem SPARK_EDGE_DOMAIN=$DOMAIN
      mkdir -p "$EDGE_TGT" cell-system/out cell-system/build && chmod 700 "$EDGE_TGT" cell-system/out cell-system/build
    fi
    HWX=; O=x86_64_generic-${IMG_CONFIG:-release}-net-guardian-edge-nofetch${WDOG:+-wdog}
    EMUX=
    if [ -n "${NET_ECAM:-}${NET_BAR0:-}" ]; then
      [ "${HW:-0}" != 1 ] && [ -n "${NET_ECAM:-}" ] && [ -n "${NET_BAR0:-}" ] || { echo "NET_ECAM/NET_BAR0: both, the emulator only (HW=1 has HW_ECAM/HW_BAR0)"; exit 1; }
      EMUX="SPARK_NET_ECAM=$NET_ECAM SPARK_NET_BAR0=$NET_BAR0"
    fi
    if [ "${WDOG_TEST:-0}" = 1 ]; then
      [ "${HW:-0}" != 1 ] && [ "${WDOG:-}" = 0x660 ] || { echo "WDOG_TEST=1: the emulator only (WDOG=0x660, no HW=1)"; exit 1; }
      O=${O}test
    fi
    if [ "${HW:-0}" = 1 ]; then
      [ -n "${TLS:-}" ] && [ "${WDOG:-}" = 0x460 ] && [ -z "${IMG_CONFIG:-}" ] || { echo "HW=1: needs TLS, WDOG=0x460 and the release kernel"; exit 1; }
      # the emulator's admin token is in this repo: on the real node it would open the abuse journal (visitors' IPs)
      # and the wall's freeze/clear to anyone (only the real token's SHA-256 comes here; the token stays with the operator)
      [ "$ADMIN_SHA256" != "$(printf demo-admin | sha256sum | cut -c1-64)" ] || { echo "HW=1: ADMIN_SHA256 of the real admin token (DEMO_NODE.md §1.5), not the emulator's demo-admin"; exit 1; }
      # a typo (63 characters, a newline) would build an image whose edge has no admin at all
      [[ "$ADMIN_SHA256" =~ ^[0-9a-f]{64}$ ]] || { echo "HW=1: ADMIN_SHA256 must be 64 lowercase hex characters"; exit 1; }
      FB=0xfa000000; O=x86_64_generic-release-com0x2f8-fb$FB-net-guardian-edge-nofetch-wdog
      mkdir -p "cell-system/out/$O" && chmod 700 "cell-system/out/$O" || exit 1
      # the server's own inventory, no defaults (BAR0 as seL4 sees it: the firmware's, not the one Linux moves it to)
      for v in HW_IP HW_PREFIX HW_GW HW_PCI HW_BAR0 HW_ECAM; do [ -n "${!v:-}" ] || { echo "HW=1: set $v (the server's inventory)"; exit 1; }; done
      [ -n "${HW_GW_MAC+set}" ] || { echo "HW=1: set HW_GW_MAC (the gateway's MAC from ip neigh, or empty to learn it by ARP)"; exit 1; }
      HWX="SPARK_COM_PORT=0x2f8 SPARK_FB=$FB SPARK_VARIANT=demo-node SPARK_ALLOW_NO_IOMMU=0 SPARK_EDGE_TEST_IP_CONNS=
        SPARK_NET_IP=$HW_IP SPARK_NET_PREFIX=$HW_PREFIX SPARK_NET_GW=$HW_GW
        SPARK_NET_GW_MAC=$HW_GW_MAC SPARK_NET_PCI=$HW_PCI SPARK_NET_BAR0=$HW_BAR0
        SPARK_NET_ECAM=$HW_ECAM SPARK_NET_DEADMAN_S=0 SPARK_NET_KEY=$R/cell-system/out/$O/netlog-hw.key
        SPARK_LINK_PEER=192.0.2.1"
    fi
    # SPARK_EDGE_HEAP_MIB: heap_for(512) = 168 MiB had 15 MiB to spare on the host; the demo's three address tables and
    # its journal take 19-22 MiB full (edge/core/tests/abuse3_heap.rs, measured on the host): +32 MiB
    SPARK_DEMO=1 SPARK_DEMO_PACK=$PACK SPARK_DEMO_ADMIN_SHA256=$ADMIN_SHA256 SPARK_DEMO_LANGS=$(cat "$PACK.langs" 2>/dev/null || echo js,python) \
      STORAGE=0 REPL_POLICY=strict IMG_EXTRA="SPARK_LINK_GW_PUB=test SPARK_FETCH=0 SPARK_EDGE_HEAP_MIB=${EDGE_HEAP_MIB:-200}${IMG_CONFIG:+ CONFIG=$IMG_CONFIG}${WDOG:+ SPARK_WDOG=1 SPARK_WDOG_TCO=$WDOG}${WDOG_TEST:+ SPARK_WDOG_TEST=$WDOG_TEST}${EMUX:+ $EMUX}${HWX:+ $HWX}" run sh scripts/stand/img-build.sh "$L/img.log"
    # the deploy (uno-vmm uno-demo-node.sh) checks the files against this before it copies them (cutover review P1-3)
    (cd "cell-system/out/$O" && sha256sum loader.img sel4_32.elf > SHA256SUMS && cat SHA256SUMS) || exit 1
    ls -la "cell-system/out/$O/loader.img" ;;
  *) echo "usage: $0 pack|img"; exit 2 ;;
esac
