#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Rust -> LLBC -> Lean for manager/sel4/mgr/src/rtc.rs (days_from_civil, unix_seconds, bcd).
# The file lives in uno-mgr (seL4 dependencies), so a wrapper crate (crate/) includes it unchanged.
# Source of the copy: the checkout's manager/sel4/mgr/src/rtc.rs if it exists, else branch `rtc`
# (`RTC_REF=<ref>` to choose). The copy must be byte-identical to the product file.
set -e
A=$(cd "$(dirname "$0")/.." && pwd); . "$A/env.sh"
C=$A/rtc/crate
P=$A/../../manager/sel4/mgr/src/rtc.rs
if [ -z "$RTC_REF" ] && [ -f "$P" ]; then cp "$P" "$C/src/rtc.rs"
else git -C "$A" show "${RTC_REF:-rtc}:manager/sel4/mgr/src/rtc.rs" > "$C/src/rtc.rs"; fi
echo "rtc.rs blob: $(git -C "$A" hash-object "$C/src/rtc.rs")"
mkdir -p "$A/llbc"
run_charon "$C" "$A/llbc/rtc.llbc"
run_aeneas "$A/llbc/rtc.llbc" "$A/rtc/Rtc"
