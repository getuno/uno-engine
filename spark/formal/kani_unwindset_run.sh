#!/bin/bash
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
#
# One Kani harness with an --unwindset whose loop names carry this build's crate hash.
#
#   formal/kani_unwindset_run.sh CRATE HARNESS 'UNWINDSET'      (run from the crate's directory)
#
# In UNWINDSET, {C} stands for the crate hash in mangled names (`Cs…_<len><crate>`), and {P} for
# spark_proto's (a dependency whose generic code is instantiated there, e.g. drop glue). The hashes
# change with the crate's code, its set of #[kani::stub]s and the tree's directory, and CBMC
# silently ignores a loop name that does not match (the loop is then unrolled to the global bound),
# so both are read from this very build (a codegen-only pass first) rather than written down. The
# unwinding checks stay on: a bound that is too small is a failed check.
set -u
crate=$1 harness=$2 tmpl=$3
target=${CARGO_TARGET_DIR:-target}
cargo kani -Z stubbing -Z unstable-options --exact --harness "$harness" --only-codegen || exit 3
c=$(grep -aoh "Cs[0-9A-Za-z]*_${#crate}${crate}" -r "$target/kani/" --include='*.out' --include='*.json' 2>/dev/null \
    | sort | uniq -c | sort -rn | head -1 | awk '{print $2}')
[ -n "$c" ] || { echo "no crate hash for $crate in $target/kani" >&2; exit 4; }
p=$(grep -aoh "Cs[0-9A-Za-z]*_11spark_proto" -r "$target/kani/" --include='*.out' --include='*.json' 2>/dev/null \
    | sort | uniq -c | sort -rn | head -1 | awk '{print $2}')
case $tmpl in *'{P}'*) [ -n "$p" ] || { echo "no crate hash for spark_proto in $target/kani" >&2; exit 4; } ;; esac
u=${tmpl//\{C\}/$c}
u=${u//\{P\}/$p}
echo "UNWINDSET $u"
cargo kani -Z stubbing -Z unstable-options --exact --harness "$harness" --cbmc-args --unwindset "$u"
