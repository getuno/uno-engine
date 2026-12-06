<!--
SPDX-FileCopyrightText: 2026 Uno
SPDX-License-Identifier: GPL-3.0-or-later
-->
# Fuzzing

The fuzz targets live next to the code they test:

| Directory | Targets | Run with |
|---|---|---|
| `edge/core/fuzz` | the entry: TLS and plain HTTP framing, chunked bodies, packets, answers from a cell | `cargo +nightly fuzz` |
| `fetch/core/fuzz` | outbound fetch: responses, DNS and proxy answers, relayed bodies, secret placeholders | `cargo +nightly fuzz` |
| `crates/uno-repl/fuzz` | the keeper's copy of a store with its sidecar files, damaged every way the fuzzer finds | `cargo +nightly fuzz` |
| `crates/uno-store-log/fuzz` | the store log: parsing, images, recovery | `cargo +nightly fuzz` |
| `netlog/fuzz` | the network console's receive and transmit paths (C, libFuzzer) | `netlog/fuzz/run.sh` |

`scripts/fuzz-night.sh <seconds> [target]` runs the edge, fetch and sidecar targets one at a time
(needs nightly Rust and `cargo install cargo-fuzz`). `fuzz/docker/Dockerfile` is the `uno-fuzz:1` image
for a machine whose clang has no libFuzzer runtime; `netlog/fuzz/run.sh` uses it by itself:

```sh
../vmm/scripts/linux/docker/run.sh --build-image   # its base, the uno-vmm-stand:1 image (QEMU from source, 10-20 min)
docker build -t uno-fuzz:1 fuzz/docker
netlog/fuzz/run.sh build
```
