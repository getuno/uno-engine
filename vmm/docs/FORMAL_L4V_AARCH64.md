# Our AArch64 seL4 kernel patches, proven in l4v

Status: 14 December 2026.

**Result.** seL4 16.0.0 with both of our AArch64 kernel patches
(`kernel-patches/snapshot/sel4-0001-aarch64-snapshot-fpu-vgic.patch` and
`sel4-0002-aarch64-hyp-stage2-fault-ipa-from-hpfar.patch`) is proven in the seL4 proofs (l4v) for AArch64:
the whole chain ASpec → ExecSpec → AInvs → BaseRefine → Refine → CKernel → CSpec → CBaseRefine → CRefine
checks with **no `sorry` and no `quick_and_dirty`**. CRefine is the functional-correctness theorem: the C code of
the kernel, including our new code, refines the abstract specification. The proof changes are in
`formal/l4v-aarch64/l4v-snapshot.patch`.

To get there, the C code of patch 0001 changed. Three of those changes are visible to callers (section 3); the
product's snapshot code does not hit any of them.

## 1. What is proven, and what is not

| | |
|---|---|
| Kernel | seL4 16.0.0 = `6e7c3b733d296cfd88d5fbf635c96e447a882374` + `kernel-patches/snapshot/sel4-0001-*.patch` + `sel4-0002-*.patch` (applied in that order with `patch -p1 -F0`) |
| Proofs | l4v `611fc6472917bc1ce38164da5eef0026c2a862e5` (tag `seL4-16.0.0`) + `formal/l4v-aarch64/l4v-snapshot.patch` |
| Isabelle | `seL4/isabelle` tag `Isabelle2025` = `5cdba83cd9c7ee47081acb2df0e4a7b7a755cdce` (as in verification-manifest `16.0.0.xml`) |
| Kernel configuration | l4v's `AARCH64_verified.cmake`: platform tx2, hypervisor support on, FPU on, one core, **MCS off** |
| New operations | `TCB_ReadFPU`, `TCB_WriteFPU` (guest FP/SIMD registers), `ARM_VCPU_ReadVGIC`, `ARM_VCPU_WriteVGIC` (virtual GIC state); stage-2 fault address taken from `HPFAR_EL2` |

What this does **not** cover:

- **The configuration we ship on AArch64 is not the proven one.** The v2 snapshot build (`make v2-kernel`) is
  `qemu_virt_aarch64`, MCS, GICv2, debug. l4v has no AArch64 MCS proof for this release (upstream or ours), and
  the proof is for the tx2 platform. The proof covers the C code of our patches and how it interacts with the
  rest of the kernel. It does not cover the binary we build.
- Binary correctness (no AsmRefine/translation validation for AArch64), the security sessions (Access, InfoFlow;
  not re-run), SMP (the vGIC calls are compiled out on SMP kernels: they return `IllegalOperation`), and the
  other architectures in l4v (their proofs were not updated for the new spec. `Syscall_R` gained an
  `arch_requalify` that touches all of them syntactically).
- Trust base, as in upstream l4v for the other VCPU and fault registers: reading and writing the FPU registers,
  the GIC list registers, VMCR/APR and `HPFAR_EL2` are machine operations that are assumed, not proven. That
  `HPFAR_EL2` is valid exactly for the fault kinds where the patch reads it (stage-1 walk or FSC 0x04-0x0F) comes
  from the Arm ARM and is not checked by the proof.

## 2. Runs

A 32-vCPU cloud VM with 48 GB RAM; Isabelle in Docker, no network; `make -C proof <session>
ISABELLE_BUILD_OPTS="-o timeout=10800"`; sessions not marked `*_QUICK_AND_DIRTY`, ROOT files unchanged.

| Session | Proof tree (14 Dec, 09:50 UTC) | Reproduction from scratch |
|---|---|---|
| ASpec | 0:02:07 | 0:01:22 |
| AInvs | 0:09:21 | 0:07:09 |
| BaseRefine / Refine | 0:02:10 / 0:20:24 | 0:01:29 / 0:15:08 |
| CKernel / CSpec | 0:07:37 / 0:05:02 | 0:05:21 / 0:03:26 |
| CBaseRefine | 0:39:36 | 0:40:38 |
| CRefine | 0:29:47 (upstream kernel: 0:30-0:38) | 0:33:31 |

The reproduction starts from upstream l4v and seL4 at the pins above, applies only the published patches, and
uses an empty Isabelle heap directory: Pure and HOL are rebuilt too.

Effort: patch 0002 (HPFAR) took about half a day of agent time; patch 0001 (snapshot) about 1.5 agent-days in
two parallel halves (FPU and vGIC), merged with a three-way merge. One trap is worth knowing about. A CRefine run
with only one half of the model never finishes on `decodeARMVCPUInvocation_ccorres`: the C already has the new
branches and the specification does not. The proof methods loop on that goal instead of failing.

## 3. Kernel behaviour changes made for the proof

Patch 0001 was published earlier in a first version. The proven version differs from it for callers in exactly
these cases:

| Call | First version | Proven version |
|---|---|---|
| `TCB_ReadFPU` with `Send` (no reply) by a thread that has no IPC buffer | succeeded (state saved, nothing returned) | `seL4_IllegalOperation` |
| `ARM_VCPU_ReadVGIC` with `Send` by a thread that has no IPC buffer | succeeded (state synced, nothing returned) | `seL4_IllegalOperation` |
| `ARM_VCPU_ReadVGIC` / `WriteVGIC` on the VCPU bound to the calling thread | allowed | `seL4_IllegalOperation`, like `ReadFPU`/`WriteFPU` on the calling thread |

With `Call` and no IPC buffer both read operations already returned `seL4_IllegalOperation`, and `TCB_WriteFPU`
without a full message already returned `seL4_TruncatedMessage`. Neither changed.

Not behaviour changes: the FPU register accessors, the split of the TCB and VCPU calls into decode and invoke
steps, the type of a local length variable, reading the one AArch64 virtual-PPI event directly instead of in a
loop, setting the badge register before the message registers in the read calls, and the restructured vGIC C.
The register values read and written are the same. A VCPU that is loaded in hardware but belongs to another
thread is synced first, as before, so a VMM monitor (libvmm/Microkit) that snapshots its guest's VCPU works
unchanged. `v2/snap` calls all four operations with `Call`, on the guest's TCB and VCPU caps, from a thread with
an IPC buffer, so none of the changes above apply to it.

## 4. How to reproduce

```sh
mkdir verification && cd verification
repo init -u https://github.com/seL4/verification-manifest.git -m 16.0.0.xml && repo sync
(cd seL4 && for p in <uno-engine>/vmm/kernel-patches/snapshot/sel4-000[12]-*.patch; do patch -p1 -F0 < "$p"; done)
(cd l4v && git apply <uno-engine>/vmm/formal/l4v-aarch64/l4v-snapshot.patch)
export L4V_ARCH=AARCH64
cd l4v && ./isabelle/bin/isabelle components -a
# the C parser's lexer and parser generators are built with MLton (an Isabelle component): put it on PATH
export PATH="$HOME/.isabelle/contrib/mlton-20241230-1/x86_64-linux/bin:$PATH"
make -C proof AInvs Refine CBaseRefine CRefine ISABELLE_BUILD_OPTS="-o timeout=10800"
```

Check that nothing is skipped: the patch adds no `sorry`
(`grep -E '^\+.*\bsorry\b' l4v-snapshot.patch` finds nothing), and the build log shows "Skipping" only for the
`*_QUICK_AND_DIRTY` / `SORRY_*` session variants, which are not built.

SHA-256 of the files:

```
f4ab85a2ed598e0d6044705442671179c3933fdb01a92a4765ae5c94a3bde291  formal/l4v-aarch64/l4v-snapshot.patch
```

The kernel patches are byte-for-byte the ones `make v2-kernel` applies. The kernel tree the proof checks is
exactly upstream 16.0.0 with these two patches.
