#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: MIT
# One Lean program -> a WASI module. The proofs in it are checked here, by
# `lean` itself: a theorem that does not hold fails the build, and so does `sorry` (unless
# LEAN_ALLOW_SORRY=1). setup.sh first. LEAN_FLAGS — extra flags of `lean` (e.g. `-j 2`).
#
#   examples/lean/build.sh [--spark] Prog.lean OUT.wasm
#
#   --spark   a Spark app (WASI reactor, `spark_handle`, spark_lean.c): each call runs `main` with
#             the body as stdin and answers the runner's JSON; GET /proof — the proof log, GET
#             /source — the program. Without it: a WASI command (`wasmtime run OUT.wasm`).
#
# Writes OUT.wasm and OUT.wasm.log (the proof log: what `lean` said, and `#print axioms` of every
# theorem). Exit 1 = the program or a proof was refused (the log says why), 2 = a fault of ours.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
: "${LEAN_WASM:=$HOME/.cache/demo-lean}"
: "${LEAN_TOOLCHAIN:=$HOME/.elan/toolchains/leanprover--lean4---v4.35.0}"
: "${WASI_SDK:=/opt/wasi-sdk}"
: "${SPARK_SDK_C:=$here/../../sdk/c}"
spark=0; [[ ${1:-} == --spark ]] && { spark=1; shift; }
in=$1; out=$2
T=$LEAN_TOOLCHAIN; W=$WASI_SDK; R=$LEAN_WASM/rt
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
ms() { echo $(( ($(date +%s%N) - $1) / 1000000 )); }

# The checked file: the program, then `#print axioms` of each of its theorems (outside every
# namespace, so the names are qualified by the namespaces they were declared in). Appended at the
# end: line numbers of the program stay as they are.
cp "$in" "$tmp/Prog.lean"
python3 -I - "$in" >> "$tmp/Prog.lean" <<'PY'
import re, sys
ns, names = [], []
for line in open(sys.argv[1], encoding="utf-8"):
    s = line.strip()
    m = re.match(r"namespace\s+([\w.]+)", s)
    if m:
        ns.append(m.group(1)); continue
    m = re.match(r"end\s+([\w.]+)\s*$", s)
    if m and ns and ns[-1] == m.group(1):
        ns.pop(); continue
    m = re.match(r"(?:@\[[^\]]*\]\s*)?(?:protected\s+)?(?:theorem|lemma)\s+([^\s:({\[]+)", s)
    if m:
        names.append(".".join(ns + [m.group(1)]))
print()
for n in names:
    print(f"#print axioms {n}")
PY
nthm=$(grep -c '^#print axioms' "$tmp/Prog.lean" || true)

t=$(date +%s%N)
set +e
(cd "$tmp" && "$T/bin/lean" ${LEAN_FLAGS:-} --root=. -c "$tmp/prog.c" Prog.lean) > "$tmp/lean.out" 2>&1
rc=$?
set -e
t_lean=$(ms "$t")
name=$(basename "$in")
sed -i "s|Prog\.lean|$name|g" "$tmp/lean.out"
own_errors=0; grep -qE "^$(printf '%s' "$name" | sed 's/[.[\*^$]/\\&/g'):[0-9]+:[0-9]+: error" "$tmp/lean.out" && own_errors=1
{
  echo "lean $("$T/bin/lean" --version | sed -n 's/^Lean (version \([^,]*\),.*/\1/p') checked $name in ${t_lean} ms: $nthm theorem(s)"
  if [[ $rc -eq 0 ]] && grep -q "sorryAx" "$tmp/lean.out" && [[ ${LEAN_ALLOW_SORRY:-0} != 1 ]]; then
    echo "REFUSED: a proof uses sorry"
  elif [[ $rc -eq 0 ]]; then
    echo "OK: every theorem is proven (axioms each one uses are below)"
  elif [[ $own_errors == 1 ]]; then
    echo "REFUSED: lean reported errors"
  else
    echo "STOPPED: lean did not finish (exit $rc)"
  fi
  echo
  cat "$tmp/lean.out"
} > "$out.log"
if [[ $rc -ne 0 && $own_errors == 0 ]]; then
  [[ $rc -ge 128 ]] && echo "lean was stopped by signal $((rc - 128))" >> "$out.log"
  cat "$out.log" >&2; exit 2   # lean failed without an error in the program: ours (memory, threads, crash)
fi
if [[ $rc -ne 0 ]] || { grep -q "sorryAx" "$tmp/lean.out" && [[ ${LEAN_ALLOW_SORRY:-0} != 1 ]]; }; then
  cat "$out.log" >&2; exit 1
fi

CC=("$W/bin/clang" --target=wasm32-wasip1 "--sysroot=$W/share/wasi-sysroot" -O2 -w)
t=$(date +%s%N)
if [[ $spark == 1 ]]; then
  "${CC[@]}" -I "$R/include" -Dmain=lean_program_main -c "$tmp/prog.c" -o "$tmp/prog.o"
  cp "$out.log" "$tmp/proof.txt"; cp "$in" "$tmp/source.lean"
  cat > "$tmp/embed.c" <<'C'
const char lean_proof_log[] = {
#embed "proof.txt" suffix(,)
0};
const unsigned lean_proof_log_len = sizeof(lean_proof_log) - 1;
const char lean_program_source[] = {
#embed "source.lean" suffix(,)
0};
const unsigned lean_program_source_len = sizeof(lean_program_source) - 1;
C
  (cd "$tmp" && "${CC[@]}" -std=c23 -c embed.c -o embed.o)
  "${CC[@]}" -I "$SPARK_SDK_C" -c "$here/spark_lean.c" -o "$tmp/driver.o"
  extra=("$tmp/driver.o" "$tmp/embed.o" -mexec-model=reactor)
else
  "${CC[@]}" -I "$R/include" -c "$tmp/prog.c" -o "$tmp/prog.o"
  extra=()
fi
t_cc=$(ms "$t")
t=$(date +%s%N)
"$W/bin/clang++" --target=wasm32-wasip1 -O2 "$tmp/prog.o" "${extra[@]}" "$R"/obj/*.o "$R/libInit.a" -Wl,--gc-sections \
  -Wl,--strip-all -Wl,-z,stack-size=8388608 -lwasi-emulated-signal -lwasi-emulated-process-clocks -lwasi-emulated-mman \
  -o "$out" 2> "$tmp/ld.err" || { cat "$tmp/ld.err" >&2; exit 2; }
grep -v 'signature mismatch\|defined as' "$tmp/ld.err" >&2 || true
t_ld=$(ms "$t")
echo "build: $in -> $out $(stat -c %s "$out") bytes; lean (elaborate + check proofs + C) ${t_lean} ms, clang ${t_cc} ms, link ${t_ld} ms [host]"
