<!--
SPDX-FileCopyrightText: 2026 Uno
SPDX-License-Identifier: MIT
-->
# Examples: programs with machine-checked proofs, as Spark apps

Two small examples of code whose properties are proven before it is built. The proofs are about the
code of these examples only: Lean and Verus check the source. They say nothing about the compiler,
the WebAssembly runtime, the node or the x86 build that runs the result.

| Folder | Language | What is proven |
|---|---|---|
| `lean/examples/FastFib.lean` | Lean 4 | the linear-time `fastFib n` equals the textbook `fib n` for every `n` |
| `lean/examples/Sort.lean` | Lean 4 | insertion sort returns a sorted permutation of its input |
| `lean/examples/Primes.lean` | Lean 4 | facts about primes below 100 (incl. Goldbach up to 100), checked by `decide` |
| `lean/examples/Fib.lean` | Lean 4 | a minimal program with one theorem (a smoke test of the toolchain) |
| `verus/src/lib.rs` | Rust + Verus | binary search: finds the key if present, reports absence correctly, no overflow, no out-of-bounds |

Each build writes the module (`OUT.wasm`) and a proof log (`OUT.wasm.log`). A proof that does not
hold fails the build; so does `sorry` in Lean. Built as Spark apps, the modules also answer
`GET /proof` (the proof log) and `GET /source` (the program).

## Lean 4 (`lean/`)

Needs Linux x86_64, `git`, `python3`, [elan](https://github.com/leanprover/elan) with Lean v4.35.0, and
[wasi-sdk](https://github.com/WebAssembly/wasi-sdk/releases) 34 unpacked at `/opt/wasi-sdk` (or set
`WASI_SDK`). [Wasmtime](https://wasmtime.dev) to run a module on its own.

```sh
elan toolchain install leanprover/lean4:v4.35.0
curl -LO https://github.com/WebAssembly/wasi-sdk/releases/download/wasi-sdk-34/wasi-sdk-34.0-x86_64-linux.tar.gz
sudo tar -xzf wasi-sdk-34.0-x86_64-linux.tar.gz -C /opt && sudo mv /opt/wasi-sdk-34.0-x86_64-linux /opt/wasi-sdk

examples/lean/setup.sh          # once per Lean version: the Lean runtime and Init for wasm32-wasip1
                                # into ~/.cache/demo-lean (LEAN_WASM), about a minute on 16 cores
examples/lean/build.sh examples/lean/examples/FastFib.lean /tmp/fastfib.wasm
wasmtime run /tmp/fastfib.wasm  # fib 10 = 55 ... fib 300 = ...
cat /tmp/fastfib.wasm.log       # what lean said, and `#print axioms` of every theorem

examples/lean/build.sh examples/lean/examples/Sort.lean /tmp/sort.wasm
echo '5 3 9 1' | wasmtime run /tmp/sort.wasm
```

`build.sh --spark Prog.lean OUT.wasm` makes a Spark app instead of a WASI command: each request runs
`main` once with the request body as stdin and answers with the runner's JSON (`spark_lean.c`).

Environment: `LEAN_TOOLCHAIN` (default `~/.elan/toolchains/leanprover--lean4---v4.35.0`), `WASI_SDK`,
`LEAN_WASM`, `JOBS` (setup), `LEAN_FLAGS`, `LEAN_ALLOW_SORRY=1` (build). `runtime-wasi.patch` is applied
to the Lean runtime sources by `setup.sh` (single thread, no libuv, no wasm exceptions); it is a
derivative of Lean 4 and keeps Lean's licence, Apache-2.0.

## Verus (`verus/`)

Needs Linux x86_64, `rustup`, `python3`, and the [Verus](https://github.com/verus-lang/verus/releases)
release whose `vstd` matches `verus/Cargo.toml` (`0.0.0-2026-11-29-0413`), unpacked anywhere. `build.sh`
reads the Rust toolchain from the release's `version.json`; that toolchain needs the `wasm32-wasip1`
target.

```sh
export VERUS_DIR=$HOME/verus-x86-linux          # the unpacked release (has version.json and cargo-verus)
rustup toolchain install "$(python3 -c 'import json;print(json.load(open("'$VERUS_DIR'/version.json"))["verus"]["toolchain"].split()[0])')" \
    --target wasm32-wasip1
examples/verus/build.sh /tmp/verus-search.wasm  # verify, then build the Spark app
cat /tmp/verus-search.wasm.log                  # "verification results:: N verified, 0 errors"
```

The module is a Spark app (a WASI reactor): `POST /run` with numbers and optionally `find K`
(`3 1 4 1 5 9 2 6 find 5`). Only the code inside `verus! { … }` is verified; the HTTP glue below it is
ordinary Rust.

## Licence

MIT (see the SPDX header of each file), except `lean/runtime-wasi.patch`: Apache-2.0, as Lean 4.
