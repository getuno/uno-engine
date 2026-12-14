# uno-vmm: a VM engine on the seL4 microkernel

uno-vmm runs Linux virtual machines on top of seL4 (Microkit + libvmm) on x86-64: Intel VT-x and AMD SVM,
several cores, IOMMU (VT-d / AMD-Vi), snapshots and restore, and a small manager that speaks a binary
control protocol (`uno-ctl`). It is the engine behind Uno's cloud computers. Status: **experimental**.

This is the `vmm/` directory of [github.com/getuno/uno-engine](https://github.com/getuno/uno-engine). Spark lives next to it in `../spark/`, with
its own setup guide (`../spark/SETUP.md`) and licences. Paths below are relative to `vmm/`.

> **What this is not.** seL4's formal proofs do **not** cover this system. Read "Assurance" below
> before you rely on any isolation property.

## Status

| Area | State | Tested on |
|---|---|---|
| x86-64 VT-x guests (Linux) | works | QEMU (TCG and nested KVM), Intel Xeon hardware |
| x86-64 AMD SVM guests (Linux) | works in emulation | QEMU TCG only, not yet on AMD hardware |
| SMP guests | works | QEMU (TCG and nested KVM) |
| PCI passthrough with an IOMMU (VT-d, AMD-Vi) | works in emulation | QEMU (patched for VT-d tests) |
| Snapshot / restore / fork | works | QEMU |
| aarch64 | early spike | QEMU TCG only |

Numbers in the source and the test scripts are marked *emulator* or *hardware*; numbers from an emulator
say nothing about hardware speed.

## Assurance: what is proven and what is not

seL4 has machine-checked proofs for specific configurations. **Our kernel is not one of them**:

- the proofs cover x86-64 only **without** VT-x/SVM, **without** an IOMMU, on **one core**, **without**
  MCS; we use all four;
- we carry several thousand lines of our own kernel patches (`kernel-patches/`), which are not verified.
  The exception is the two aarch64 patches in `kernel-patches/snapshot/`: they are proven in seL4's proofs
  (l4v) in the AArch64 verified configuration (one core, no MCS), see `docs/FORMAL_L4V_AARCH64.md`. Our
  aarch64 build uses MCS, so even there the binary we run is outside the proven configuration;
- the user-level parts (manager, VMMs, drivers) were never covered by seL4's proofs.

What we do instead (harnesses, proofs and their mutants are in `formal/`; the registry of every check with
its status, the per-tool notes and the TLA+ model are being translated and come with a later export):

| Tool | What | Kind of result |
|---|---|---|
| Lean (via Aeneas) | ring and disk-queue arithmetic, RTC parsing | theorems about code extracted from Rust, with stated assumptions |
| Kani, CBMC | protocol parser, frame filter, selected kernel and VMM functions | bounded model checking (all inputs within stated bounds) |
| TLA+ / TLC | manager state machine | model checking of a model, not of the code |
| Isabelle (seL4's l4v) | our aarch64 kernel patches (VM snapshot calls, stage-2 fault address), `formal/l4v-aarch64/` | refinement proof down to C, in seL4's AArch64 verified configuration |
| `make x64-proven` | our kernel patches compile out of the proven X64 configuration | preprocessor-level comparison |
| tests, fuzzing, mutation tests | everything | testing |

In one sentence: *isolation built on the seL4 microkernel; seL4's proofs do not cover x86 virtualisation,
multicore or IOMMU, so they do not apply to this configuration; our assurance is testing, review and
bounded formal checks of the protocol and VMM code.*

## Build

Run everything from `vmm/`; it builds on its own and does not need `../spark/`.

Requirements: Ubuntu 24.04 x86-64 with the packages listed in `scripts/linux/docker/Dockerfile`, or any
Linux with Docker (`scripts/linux/docker/run.sh make …` runs every command below in that image). Dependencies
(seL4, Microkit SDK, libvmm, sDDF, rust-sel4, QEMU, guest kernels, the Rust and Python toolchains) are pinned
with sha256 sums, and PGP where upstream signs, in `deps.lock`: `scripts/linux/bootstrap.sh` installs QEMU,
Rust and Python into `~/opt` once, `make deps` fetches the rest into `vendor/`. Nothing binary is stored in this repository; our patches to seL4, Microkit and
rust-sel4 are in `kernel-patches/` and `scripts/linux/spark-patches/` (copies of the Spark patches this engine
uses, the same files as in `../spark/cells/patches/`).

```
scripts/linux/bootstrap.sh && make deps   # toolchains, then the pinned dependencies
make x1-intel && make x1-intel-run   # Intel VT-x VMM with a Linux guest, booted in QEMU
make v5-amd && make v5-amd-run       # AMD SVM VMM with a Linux guest, booted in QEMU (TCG)
make image-test                  # host-side tests of the signed-image tools
```

## Layout

The top-level directories are named after the development stages they started in. Where to look:

| Directory | What |
|---|---|
| `manager/` | VM manager on seL4 (Rust): `uno-ctl` protocol, VM model, shared rings, seams; `manager/sys/` the cell VMM and drivers |
| `kernel-patches/` | our seL4 kernel patches: `svm/` (AMD SVM), `vtx/` (Intel VT-x), `amdvi/`, `mcs/`, `snapshot/` |
| `x1/`, `x2/` | Intel VT-x VMM; `x2/` adds SMP guests |
| `svm/`, `v5/` | AMD SVM VMM and its guest-side pieces (`svm/guest/`: the `/dev/uno-ctl` Linux driver) |
| `s1/`–`s5/`, `v2/` | snapshots, restore and fork (x86-64; `v2/` the aarch64 spike) |
| `d1/`, `d2/` | VM identity on clone, memory hotplug, VM generation ID |
| `u1/` | the unified VMM used in cells |
| `p1/`, `p2/` | PCI passthrough with an IOMMU, MSI-X |
| `nic/`, `usb/`, `usbnet/`, `fb/` | drivers: e1000e, r8169, xHCI, USB networking, framebuffer console |
| `image/`, `boot/efi/` | signed system image tools and the UEFI loader |
| `hw/`, `scripts/hw/` | a hardware variant as a GRUB entry or a bootable USB stick (`make m1-hw`, `make usb-image`), and its rehearsal in QEMU |
| `cpuprof/` | CPU profiles a snapshot is bound to |
| `formal/` | Lean/Aeneas, Kani, CBMC, TLA+ checks and their mutants |
| `tests/`, `scripts/` | test VMMs, QEMU drivers, build and test scripts |
| `v0/`, `v13/`, `g1/`, `b3/`, `m1v/`, `cellall/`, `guest41/` | earlier stages still used by tests (aarch64 start, virtio hardening, benchmarks, cell images) |

Comments cite design notes as `docs/<NAME>.md` (for example `docs/UNO_CTL.md`, `docs/RING_CONTRACT_1110.md`).
Those notes are internal working documents and are not part of this release; the names stay in the code as
stable references (`docs/README.md`).

`manager/fuzz/seeds/` and `v13/fuzz/` hold small binary fuzzing inputs (a few bytes each), not programs.

## Running your own build on your own hardware (GPL-3.0 §6)

Everything needed to build, sign and install a modified engine is in this repository; Uno's signing keys
are not, and you do not need them. The chain on a Secure Boot machine is: shim (signed by Microsoft) →
our UEFI loader (signed with a Machine Owner Key, MOK) → the system image (signed with an image key the
loader trusts). Replace both keys with your own:

1. **Image key.** Make an ed25519 key pair, put its public half in a `trusted.keys` file
   (`ed25519 <64 hex> prod <label>`, format in `image/verify/build.rs`) and build the loader with
   `UNO_IMAGE_PUBKEYS=<that file>`; the loader then accepts images signed by you and nobody else. Pack the
   image with `uno-image-sign pack`, sign the 384 bytes `uno-image-sign header` prints with your key and add
   the signature with `uno-image-sign attach` (for tests, `keygen-test` and `sign-test` do both with a
   throw-away key that production builds refuse).
2. **MOK.** Make your own certificate (`openssl req -x509 …`, see the `mok-test-key` target), sign the loader
   with `make efi-sign EFI_MOK_KEY=<your key> EFI_MOK_CERT=<your cert>`, and enroll the certificate on the
   machine with MokManager ("Enroll key from disk", confirmed at the next boot), or turn Secure Boot off.

`make efi-sb-test` runs the same chain in QEMU with OVMF and a test MOK.

## Licence

- Our code: **GPL-3.0-or-later** (`LICENSE`): the kernel patches aside, the manager, the VMMs, the drivers and
  the watchdog.
- What a client or a guest links against or runs: **MIT** (`LICENSES/MIT.txt`): the `uno-ctl` protocol crate
  (`manager/uno-ctl/`), the shared-ring header `manager/ring/uno_ring.h`, the guest tools
  `svm/guest/unoctl*.c` and the guest agent (`d1/guest/uno-agent.c`, `d1/guest/uno_agent_init`).
- Files derived from libvmm and sDDF examples (header `Copyright …, UNSW`) and our patches to libvmm,
  sDDF, Microkit and rust-sel4: **BSD-2-Clause**, like their upstreams.
- Patches to the seL4 kernel (`kernel-patches/`, `scripts/linux/spark-patches/sel4-*`) and to Linux:
  **GPL-2.0-only**; patches to QEMU: the licence of the QEMU files they change (LGPL-2.1-or-later,
  GPL-2.0-or-later, MIT; see `NOTICE`). The `/dev/uno-ctl` Linux driver is **GPL-2.0-only OR
  BSD-2-Clause**.
- Every file names its licence: an SPDX header, or `REUSE.toml` for files that cannot carry one. Licence
  texts are in `LICENSES/`; third-party notices in `NOTICE`.

seL4 is a trademark of LF Projects, LLC. This project is not affiliated with or endorsed by the seL4
Foundation.

## Contributing and security

Contributions are welcome under the licence of the file you change; there is no CLA (see
`CONTRIBUTING.md`). Report security issues to hello@uno4.dev (`SECURITY.md`). There is no bug bounty.
