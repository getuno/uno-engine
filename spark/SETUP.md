<!--
SPDX-FileCopyrightText: 2026 Uno
SPDX-License-Identifier: GPL-3.0-or-later
-->
# Building Spark on Linux

Spark is the cell system that runs WebAssembly apps on seL4: a manager that creates one isolated cell
per app, a broker that owns the link to the outside, a network console, and the host crates around
them. This file sets up a Linux machine, builds the node and runs the test suites. Everything below
runs in an emulator (QEMU); no special hardware is needed.

## Host

- Ubuntu 24.04, x86_64. Other distributions work if they have the same packages.
- About 16 GB of free disk, 8 GB of RAM, more cores = faster builds (`CHECK_JOBS` limits them).
- Internet access during setup: the toolchains are downloaded and checked against pinned sha256 sums.
- KVM is optional. Without `/dev/kvm` every seL4 suite runs under QEMU TCG (slower, same checks).

## 1. Packages (root, once)

```sh
sudo apt-get update
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y \
    build-essential cmake ninja-build clang lld git curl xz-utils gnupg python3 python3-venv \
    qemu-system-x86 grub-common grub-efi-amd64-bin xorriso mtools e2fsprogs ovmf \
    device-tree-compiler libxml2-utils socat perl patch dpkg util-linux
```

`scripts/setup-linux.sh` checks for each of these and prints the `apt-get` line for anything missing.

## 2. Toolchains (your user, no root)

```sh
git clone https://github.com/getuno/uno-engine && cd uno-engine/spark
scripts/setup-linux.sh --core
```

This installs, pinned and into `vendor/linux-x86_64/` (or `~/.rustup`, `~/.cargo` for Rust):

| Tool | Version | Used for |
|---|---|---|
| Rust (rustup) | the channel in `rust-toolchain.toml` (1.99.0) with its targets `aarch64-unknown-none`, `x86_64-unknown-none`, `wasm32-unknown-unknown`; the setup script adds `wasm32-wasip1` | the node, cells, host crates, guests |
| Microkit SDK | 2.3.1 (PGP signature checked) | board files; the patched SDK is built over it |
| Wasmtime CLI | 49.0.2 | ahead-of-time compilation of the apps for the cells |
| wasi-sdk | 34 | C guests |
| Go | 1.27.1 | Go guests |
| qemu-system-aarch64 | Ubuntu's 8.2.2 package, unpacked | the aarch64 suites, if `qemu-system-arm` is not installed |
| sDDF | pinned commit | the network demo |
| shellcheck | 0.11.0 | static checks of the shell scripts |

`scripts/setup-linux.sh` without `--core` adds the JavaScript and Python toolchains (Node, CPython
3.14, componentize-js/-py, Javy, weval); `make check-fast` does not need them.

## 3. Check everything

```sh
CHECK_JOBS=6 make check-fast
```

From a fresh clone this builds the patched Microkit SDK (seL4 with the patches in `cells/patches/`,
`cells/scripts/make-sdk.sh`), the node and the test images, runs every suite and prints a PASS/FAIL
table (also in `build/check-all/summary.md`, one log per suite next to it). The first run takes most
of an hour on 6 cores under TCG, nearly all of it building; later runs reuse the builds. Exit status 0
means every suite passed.

| Suite | Where | What it checks |
|---|---|---|
| `unit` | host | the protocol, the cell runtime (spark-core), the gateway (spark-gw), manifests, signing, the deploy check |
| `s1-test`, `s1-langs` | host | the gateway runs guests in the cell runtime: the host functions, then a guest in each language |
| `s2-console` | host | quota leases and usage batches against a mock product console that fails on request |
| `sim-test`, `sim-langs` | host | the same suites through the native model of the cell system (spark-cell-sim): protocol + gateway, no seL4 |
| `core-no-std` | host | spark-core builds without `std`, as it runs inside a cell |
| `cells-aarch64`, `cells-x86_64` | QEMU | isolation between cells on seL4 (13 checks each) |
| `link-unit` | host | the authenticated link between the outside and the broker |
| `netlog-test` | host | the network console: SHA-256/HMAC vectors, rings, protocol, 3 million garbage frames |
| `broker-net-test` | host | the broker's TCP/IP path (lwIP) with sanitizers |
| `netlog-noiommu`, `iommu-gate` | QEMU | without a working IOMMU the NIC is never started and the manager refuses to run |
| `sel4check-x86_64`, `sel4check-aarch64` | QEMU | the gateway's suites end to end against the node on seL4, over the serial link |
| `sel4check-x86_64-net` | QEMU | the same over TCP through the emulated Intel NIC, the network console and the broker's TCP/IP |
| `sel4cpu-x86_64` | QEMU | on a CPU without SSE3..SSE4.2 a cell refuses the app's code and the node stays up |
| `linkcheck-x86_64` | QEMU | the link when things go wrong: dropped mid-call and mid-upload, no key, garbage, replay, a dead broker |
| `s0-*` | QEMU / host | the WebAssembly engines (wasmi, Wasmtime) in a seL4 protection domain, an isolation probe |

`CHECK_ONLY='<regex>'` runs only matching suites; `scripts/check-all.sh --list` lists them.

## 4. Build the node

```sh
cells/scripts/make-sdk.sh                       # once (check-fast has done it already)
make sel4-image ARCH=x86_64 LINK=net            # -> cell-system/out/x86_64_generic-release-net/loader.img
```

`LINK=net` gives the image the network console and a TCP link through an Intel I350/82576 NIC
(QEMU's `igb`); `LINK=serial` (the default) uses the serial port instead. `ARCH=aarch64` builds for
QEMU's `virt` board. The first build makes a TEST signing key in `build/sign` (the manager accepts
apps signed with it; a production image is built with its own keyset). Each image gets its own keys at build time, in its build directory: the console's
HMAC key (`netlog.key`) and the link key (`link.key`). They are never in git (`*.key` is ignored); the
console answers nothing to a request that is not signed with its key.

Other entry points: `make -C cells run BOARD=x86_64_generic CONFIG=release WASM=1` (the isolation
spike), `make -C netlog test` (console host tests), `make run` (the S0 demo, aarch64).

## 5. Rebuild the demo pack (run.uno.place)

```sh
crates/spark-builder/setup-tools.sh             # once, unless you ran scripts/setup-linux.sh without --core
make demo-pack                                  # -> build/demo.pack, one `[pack]` line of sha256 per app
```

This builds the apps in `apps/` with the production builder into the pack the demo node loads at
start. It needs the JavaScript and Python toolchains: `setup-tools.sh` installs them pinned into
`~/.cache/spark-tools` (another prefix: pass it as the argument and to make as `SPARK_TOOLS_PREFIX=`);
a full `scripts/setup-linux.sh` has already put them in `vendor/linux-x86_64/`, which `make demo-pack`
uses when it is there. The pack is signed with the local TEST key in `build/sign/test-signing.key`
(`DEMO_SIGN_KEY=` for another). To compare with another build, use the `files` hash of each `[pack]`
line: it is the same from any clean clone. `bundle` carries the build time, and `code` (the shared
JS/Python runtime) is not built bit for bit by componentize-js/-py.

## Proof examples

`examples/` holds Lean 4 and Verus programs with machine-checked proofs, built as Spark apps; see
`examples/README.md` for their own toolchains.
