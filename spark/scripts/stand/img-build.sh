#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# The seL4 image for servecheck (net + guardian + storage + edge + policy + copy), inside the stand.
# usage: [REPL_POLICY=strict|degrade] [IMG_EXTRA="SPARK_LINK_GW_PUB=test …"] [STORAGE=0] img-build.sh [log]
# The copy policy defaults to strict: the prod mode, as `make` does.
# Output: cell-system/out/x86_64_generic-release-net-guardian-store-edge/loader.img (+ link keys of the test stand).
# STORAGE=0: the node without a disk (stage B-net, docs/HW_STAGE_B_SPLIT.md) - no Storage PD, no NVMe, the guardian's
#   store in memory only, no copy key in the image; output …-net-guardian-edge/ (the default image is unchanged).
# IMG_EXTRA="… SPARK_FETCH_TEST=1": the same image with the fetch PD's test exceptions (emulator only): …-edge-fetchtest/.
# Needs (unpack.sh): ~/.cache/spark-edge-data/repl/{root.pub,node.env} (test keys of the stand, not prod), ~/fnd-tools.
# STAND_DATA: another data dir for those keys and the edge PD's cargo target (EDGE_TGT, default $STAND_DATA/edge-target).
# NATIVE=1 (run.sh): build here without docker.
R=$(cd "$(dirname "$0")/../.." && pwd); D=${STAND_DATA:-$HOME/.cache/spark-edge-data}
L=${1:-$HOME/.cache/spark-stand-logs/img-make.log}; mkdir -p "$(dirname "$L")"
if [ "${STORAGE:-1}" = 0 ]; then
  DISK="SPARK_STORAGE=0 SPARK_REPL_KEY_FILE="; O=x86_64_generic-release-net-guardian-edge
else
  DISK="SPARK_STORAGE=1 SPARK_REPL_KEY_FILE=$D/repl/node.env"; O=x86_64_generic-release-net-guardian-store-edge
fi
# IMG_EXTRA with SPARK_FETCH_TEST=1 (TESTS ONLY, fetch/fetchcheck.py's stand for edgecheck): its own dir …-fetchtest
case " ${IMG_EXTRA:-} " in *" SPARK_FETCH_TEST=1 "*) O=$O-fetchtest ;; esac
sh "$R/scripts/stand/run.sh" make -C cell-system BOARD=x86_64_generic SPARK_LINK=net SPARK_GUARDIAN=1 $DISK SPARK_EDGE=1 SPARK_POLICY=1 \
  SPARK_POLICY_ROOT_PUBKEY=@$D/repl/root.pub \
  SPARK_REPL_POLICY=${REPL_POLICY:-strict} ${IMG_EXTRA:-} EDGE_TGT=${EDGE_TGT:-$D/edge-target} FND_SDDF=$HOME/fnd-tools/sddf \
  SPARK_SDF_PYTHON=$HOME/fnd-tools/sdf-venv/bin/python -j"${JOBS:-6}" > "$L" 2>&1
rc=$?; echo "image rc=$rc (log $L)"; ls -la "$R/cell-system/out/$O/loader.img"; exit $rc
