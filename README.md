# Uno Engine

**Runs code with no OS on bare metal, behind a tested border; parts of it are formally checked.¹**

Each function gets its own WebAssembly cell on the seL4 microkernel: no Linux, no hypervisor, no containers
underneath. Live demo on one bare-metal server: [run.uno.place](https://run.uno.place).

> ¹ **Proof scope.** seL4's machine-checked proofs do not cover x86 with virtualisation, several cores, MCS
> (the kernel-enforced CPU budgets) or an IOMMU, which is how our server runs, and they do not cover our own
> kernel patches. Most of the border is tested, not proved: property tests, fuzzing, Miri and review, with
> bounded model checking (CBMC, Kani) on a few parts. What is checked how, boundary by boundary:
> [`spark/VERIFICATION.md`](spark/VERIFICATION.md) and [`vmm/README.md`](vmm/README.md), "Assurance". Next: a
> proof pilot on ARM, where seL4's proofs exist.

## How it works

```text
HTTPS request ──▶ TLS entry ──▶ broker · cell manager ──▶ cell (Wasm) ──▶ Guardian (state)
                                                              │
                                                       outbound gateway
─────────────────────────────────────────────────────────────────────────────────────────────
seL4 microkernel   about 10,000 lines of C, plus our patches; the only kernel
hardware           an ordinary x86 server: no hypervisor, no host OS
```

Every box above seL4 is a separate process with its own memory and a CPU budget the kernel enforces. Cells
cannot open sockets, and their memory is fixed at build time. `spark/` is the cell engine (the fast path);
`vmm/` boots ordinary Linux VMs on the same seL4 for software that needs a whole OS.

## Numbers

Bare-metal server running seL4 unless noted. Firecracker and QEMU ran on the same 64 GiB server, on Ubuntu
with KVM; our cells were called over an 8 ms network link.

| What | Measured | Conditions |
|---|---|---|
| Warm Rust cell | **1.8 MiB** · first call **9 ms** p50 | includes ~8 ms of network. Firecracker: 14 MiB / 28 ms from a snapshot, 78 MiB / 0.81 s cold; QEMU microvm 3.21 s |
| JavaScript / Python cell | **12 / 20 MiB** | the language runtime (74–80 MiB) loads once per language |
| Our TLS 1.3 entry | **3,508 requests/s** · p99 **22 ms** | local test, test certificate |
| Guardian (state) | **~7 KiB** per idle customer | measured on a Linux host, not yet on seL4 |
| Linux VM (`vmm/`) | **146.6 MiB** per VM · **108 VMs** in a 16 GiB pool | measured under nested KVM |

**What we don't claim.** Many functions in one shared Linux process with Wasmtime use even less memory
(4.1 KiB each), but they share one process and one kernel; we compare with microVMs, which isolate customers
the way we do. Firecracker from a snapshot wins raw throughput: 6,366 Rust calls/s locally against our 935/s
over an 8 ms link (100 customers). Today's image caps the cell pool at 512 MiB and 256 warm cells;
Firecracker ran 1,000 VMs.

## Run your own code on it

On a Linux x86-64 machine with Docker, git and make (tested on Ubuntu 24.04):

```bash
git clone https://github.com/getuno/uno-engine && cd uno-engine && make up
```

`make up` builds the engine in a container (pinned toolchains, seL4 with our patches, the node image), boots
it on seL4 in QEMU, deploys [`app/app.js`](app/app.js) into a WebAssembly cell there and calls it. At the end
it prints the line to call your app with, `curl http://hello.spark.localhost:8787/`, and the answer. Edit
`app/app.js`, then `make reload` deploys the new version into the running engine in about a second; `make down`
stops it. The first run took 7 minutes on a 16-core machine without KVM, most of it building; the next
`make up` took 16 s. Without KVM, QEMU emulates the CPU (TCG): slower, the same code. The engine uses a TEST
signing key made on your machine and listens on 127.0.0.1 only. The container runs as your user, without
privileges, but with Docker's seccomp filter off: the app builder isolates every build in a user namespace. How it works: [`quickstart/up.sh`](quickstart/up.sh),
[`quickstart/node.sh`](quickstart/node.sh).

## Build and run in QEMU

Ubuntu 24.04 (x86-64). The two parts build separately.

```bash
git clone https://github.com/getuno/uno-engine
cd uno-engine/spark && make check-fast      # after the packages in spark/SETUP.md: pinned toolchains,
                                            # seL4 and the engine, booted in QEMU, with the tests
cd ../vmm && scripts/linux/bootstrap.sh && make deps   # after the apt packages of scripts/linux/docker/Dockerfile,
                                                       # or run it all in that stand: scripts/linux/docker/run.sh make deps
make x1-intel && make x1-intel-run          # Intel VT-x VMM with a Linux guest, in QEMU
```

Prerequisites and hardware targets: [`spark/SETUP.md`](spark/SETUP.md), [`vmm/README.md`](vmm/README.md).

## Rebuilding run.uno.place

This release carries all the code that builds [run.uno.place](https://run.uno.place): the engine, the node around
it (the TLS 1.3 entry `spark/edge/`, outbound `fetch`, the network console, the image scripts), the gateway block
with the app-pack builder (`spark/crates/spark-gw`, `spark-builder`, `spark-serve`), the demo apps and the Linux VMM.

`make demo-pack` in `spark/` builds the demo apps into the node's boot pack and prints three sha256 hashes for
every app. `files` is the bundle's contents with the build time zeroed. It is reproducible: a fresh clone builds
byte-identical app bundles on any machine (three independent builds matched). `bundle` is the hash the signed
manifest names, and it includes the build time. `code` is the shared JS or Python runtime. It is not bit-for-bit
reproducible, because componentize-js and componentize-py write temporary paths into what they build; check their
pinned versions instead. Since 5 December 2026 the live node runs a pack built from this public tree (commit `cab67d0`): its `files`
hashes match a fresh clone's for all five apps. Setup:
[`spark/SETUP.md`](spark/SETUP.md).

What a rebuild does not reproduce, by design: the operator's own keys (the node's TLS key, the pack signing key,
the admin token, the network console key) and the machine's own addresses. Each operator makes their own.

## Layout and licences

| Path | What | Licence |
|---|---|---|
| [`spark/`](spark/) | the cell engine: cell manager, broker, cells, the TLS entry (`spark/edge/`), outbound `fetch` (`spark/fetch/`), the network console (`spark/netlog/`), our seL4 patches (`spark/cells/patches/`); setup in [`spark/SETUP.md`](spark/SETUP.md) | GPL-3.0-or-later |
| [`spark/sdk/`](spark/sdk/), [`spark/examples/`](spark/examples/), [`spark/apps/`](spark/apps/) | SDK for Rust, JavaScript, Python, Go and C; examples; the demo apps of run.uno.place | MIT |
| [`vmm/`](vmm/) | our VMM for Linux guests on seL4: manager, VMMs, drivers, kernel patches | GPL-3.0-or-later |
| `vmm/` client and guest interfaces | the `uno-ctl` protocol, `uno_ring.h`, guest tools and agent | MIT |
| seL4 kernel patches | `spark/cells/patches/sel4-*`, `vmm/kernel-patches/` | GPL-2.0-only |
| files derived from libvmm and sDDF | marked in their SPDX headers | BSD-2-Clause |
| third-party code we carry | smoltcp (`spark/edge/smoltcp/`, 0BSD), biscuit-auth (`spark/crates/uno-policy/third_party/`, Apache-2.0), WASI interfaces (Apache-2.0 WITH LLVM-exception), the Inter and JetBrains Mono font subsets (OFL-1.1) | as marked |

Every file names its licence in an SPDX header or a `REUSE.toml`; all licence texts are in `LICENSES/`,
third-party notices in [`vmm/NOTICE`](vmm/NOTICE). No contributor agreement (no CLA): contributions stay under
the licence of the file you change (see [`CONTRIBUTING.md`](CONTRIBUTING.md)).

seL4 is a trademark of LF Projects, LLC. This project is not affiliated with or endorsed by the seL4
Foundation.

## Contact

hello@uno4.dev · security reports to the same address, subject `security` ([`SECURITY.md`](SECURITY.md)); there is
no bug bounty.
