#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Rust -> LLBC -> Lean for manager/sel4/mgr/src/tsccal.rs (narrowest, rate, median: the manager's TSC
# calibration arithmetic). The file lives in uno-mgr (seL4 dependencies), so a wrapper crate (crate/)
# includes it unchanged. Source of the copy: the checkout's manager/sel4/mgr/src/tsccal.rs if it
# exists, else branch `tsccfg` (`TSC_REF=<ref>` to choose). The copy must be byte-identical to the
# product file (11.11: blob 099bc699, tsccfg 4e6d2fd).
# NOT RUN YET: the lemmas are written first, then run on the build machine.
set -e
A=$(cd "$(dirname "$0")/.." && pwd); . "$A/env.sh"
C=$A/tsccal/crate
P=$A/../../manager/sel4/mgr/src/tsccal.rs
if [ -z "$TSC_REF" ] && [ -f "$P" ]; then cp "$P" "$C/src/tsccal.rs"
else git -C "$A" show "${TSC_REF:-tsccfg}:manager/sel4/mgr/src/tsccal.rs" > "$C/src/tsccal.rs"; fi
echo "tsccal.rs blob: $(git -C "$A" hash-object "$C/src/tsccal.rs")"
mkdir -p "$A/llbc"
run_charon "$C" "$A/llbc/tsccal.llbc"
run_aeneas "$A/llbc/tsccal.llbc" "$A/tsccal/Tsccal"
