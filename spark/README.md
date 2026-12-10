<!--
SPDX-FileCopyrightText: 2026 Uno
SPDX-License-Identifier: GPL-3.0-or-later
-->
# Spark: the cell engine

Spark runs each function in its own WebAssembly cell: a separate seL4 protection domain with its own memory
and a CPU budget the kernel enforces. Cells are created at run time by a cell manager, reach the network only
through the node's own entry and outbound gateway, and keep state through the Guardian. This folder is the
whole node: the seL4 patches, the protection domains, the runtime crates, the SDKs and the demo apps.

Build and test it on Ubuntu 24.04 (x86-64): [`SETUP.md`](SETUP.md), then `make check-fast` (pinned
toolchains, seL4 and the engine built from a clean tree and booted in QEMU, with the test suites).

What is checked by a model checker, what is tested, and what is outside the scope of verification:
[`VERIFICATION.md`](VERIFICATION.md).

## Layout

| Folder | What |
|---|---|
| `cells/` | the patches to seL4, Microkit and rust-sel4; the cell manager and the cells (dynamic seL4 protection domains) |
| `cell-system/` | the node's system: the manager, the cells and the broker between the transport and the manager |
| `edge/` | the TLS entry: TCP, TLS 1.3 and HTTP in Rust as a protection domain (vendored smoltcp) |
| `fetch/` | outbound HTTP(S) from a cell: DNS, address checks, TCP, TLS, HTTP/1.1 |
| `netlog/` | the node's console over UDP on an Intel NIC |
| `foundation/` | the NVMe storage driver (patched sDDF) and the demo spaces the Guardian serves |
| `crates/` | the runtime (`spark-core`), the message ring, the deploy checks, the Guardian and its policy engine, replication, clocks |
| `sdk/`, `wit/`, `guest/` | the SDKs for Rust, C, Go, JavaScript and Python; the WIT world; example and test apps |
| `apps/` | the apps of the live demo node |
| `examples/` | programs with machine-checked proofs (Lean 4, Verus) built as Spark apps |
| `hello/`, `net/`, `isolation/` | small seL4 systems: hello world, the network echo, the isolation probe |
| `pd/`, `system/` | the linker script and the system description template of a protection domain |
| `spike/` | the `no_std` TLS provider the entry and outbound gateway link |
| `scripts/`, `tools/` | the check driver and stand scripts (`scripts/fuzz-night.sh` runs the cargo-fuzz targets), toolchain wrappers |
| `fuzz/` | the libFuzzer container; the fuzz targets live next to their code, see `fuzz/README.md` |

## Licences

Every file names its licence in an SPDX header or in `REUSE.toml`; the texts are in [`LICENSES/`](LICENSES).

- The node, the protection domains and the crates: GPL-3.0-or-later ([`LICENSE`](LICENSE)).
- The SDKs, the WIT world, the guest and example apps, the demo apps and spaces: MIT.
- Patches to seL4: GPL-2.0-only. Patches to Microkit, rust-sel4 and sDDF: BSD-2-Clause. Patches to Wasmtime and
  the WASI interfaces in `wit/deps/`: Apache-2.0 WITH LLVM-exception.
- Derived from upstream examples, keeping their licence: `hello/`, `net/` (BSD-2-Clause, one lwIP header BSD-3-Clause).
- Vendored code keeps its licence: smoltcp (0BSD), biscuit-auth (Apache-2.0); the demo page's fonts: OFL-1.1.
