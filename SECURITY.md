# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately by email to **hello@uno4.dev** with the subject line **`security`**. Do not open a public GitHub issue for an undisclosed vulnerability.

Include:
- a short description of the issue and its impact;
- the commit hash (or `run.uno.place` endpoint) you tested;
- steps or a minimal proof of concept to reproduce it.

We aim to acknowledge reports within a few working days and coordinate disclosure once a fix is ready.

**There is no bug bounty program.** We are glad to credit reporters who want it.

## Assurance

Most of the code at these boundaries is **tested** (property tests, fuzzing, Miri, review), not proved. A few
parts pass a bounded model checker (CBMC, Kani) within stated bounds. seL4's machine-checked proofs do not
cover the configuration we run on x86-64 (virtualisation, several cores, MCS CPU budgets, the IOMMU) or our
kernel patches. What is checked how, boundary by boundary: [`spark/VERIFICATION.md`](spark/VERIFICATION.md)
and [`vmm/README.md`](vmm/README.md) ("Assurance").

## Scope

We focus security engineering on the **walls and rails** — the boundaries whose failure breaks tenant isolation, leaks secrets, or compromises the host node:

### In scope
- **seL4 / Microkit configuration and kernel patches** (`spark/cells/patches/`, `vmm/kernel-patches/`, capability layouts, IOMMU/VT-d/AMD-Vi gates).
- **Edge TLS/HTTP perimeter** (HTTP/1.1 request/chunked framing, request smuggling, TLS entry, rate/memory bounds).
- **Broker and cell manager** (inter-PD shared-memory rings, message validation, artifact signature verification, CPU/memory/quota enforcement).
- **Cell isolation** (cross-tenant memory, CPU, or state leakage between cells).
- **VMM** (`vmm/`: hypervisor/VMM boundary, virtio devices, snapshots/restore, UEFI loader and signed-image verification).
- **Outbound `fetch` filter and secrets** (SSRF guard, private/internal address blocking, host-scoped secret substitution).
- **Network console (`spark/netlog/`)** (raw frame parsing, HMAC authentication, anti-replay cookies, egress checks).

### Out of scope
- **Wasmtime upstream** vulnerabilities (please report directly to the [Bytecode Alliance security process](https://github.com/bytecodealliance/wasmtime/security/policy)).
- **Language runtimes** (CPython, StarlingMonkey / SpiderMonkey, Lean 4, Go/Rust stdlibs).
- **Guest Linux** kernel or userland bugs inside a `vmm/` Linux VM that do not escape the VM boundary.
- **Public demo rate-limit rejections** (429/503 responses working as designed on `run.uno.place`).

## Known limitations

- **The aarch64 targets of `vmm/` (`make v0`, `make v2-snap`) are early QEMU-only spikes.** They build libvmm's
  virtio-MMIO example with the architecture-neutral virtio checks of our x86-64 series
  (`vmm/scripts/v0/prepare-libvmm.sh`), but nothing else of that series. Treat them as experiments.

## Proof Scope Reminder

As noted in [`README.md`](README.md) and [`vmm/README.md`](vmm/README.md), seL4's machine-checked proofs do **not** currently cover x86-64 with virtualisation, multiple cores, an IOMMU, or our kernel patches. Isolation bugs in our patches, manager, broker, cells, or VMM are strictly in scope and very welcome.
