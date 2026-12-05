#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Every formal check of formal/REGISTRY.toml: the normal run (expect PASS) and its mutant (expect FAIL),
# then the results back into the registry and the table. ONLY on a temporary machine: Kani, CBMC, TLC,
# Lean and Docker run here (forbidden on dev machine). Kani/CBMC at most 9.5 GB per process (ulimit -v).
#   formal/run_all_mutants.sh                 everything (hours: Kani uno-ctl response_* are the long ones)
#   formal/run_all_mutants.sh --tool cbmc     one tool; any option of formal/run_mutants.py --help
# Then: review `git diff formal/REGISTRY.toml`, commit formal/mutant-runs/<time>/ (results.tsv, *.log.gz),
# REGISTRY.toml and docs/FORMAL_PROVEN.md. A green FAIL of a proven check is a finding: report it, do not
# weaken the property. The reconciled commit is set by hand after comparing the model with the code.
set -u
cd "$(dirname "$0")/.." || exit 2
python3 formal/run_mutants.py --update "$@"; rc=$?
python3 formal/registry_check.py --write-table >/dev/null
python3 formal/registry_check.py | tail -3
exit $rc
