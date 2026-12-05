# Foundation: NVMe stand on seL4 (x86_64, QEMU q35 → Intel node)

The disk path of the Foundation's Storage PD (M1_SPEC §13): the sDDF NVMe driver as a Microkit protection
domain, `blk_virt`, and a test client that writes, FLUSHes, reads back and verifies, on `seL4` under
`QEMU -machine q35 -device intel-iommu -device nvme`. Built on the sDDF commit the engine pinned
(`1fb88897`, `FND_SDDF_REV` in the Makefile) and on the patched Microkit SDK of `cells/scripts/make-sdk.sh`
(our x86_64 kernel with `KernelIOMMU=ON` and the IOMMU status record); the upstream SDK works too.

## What it proves

| Check | How |
|---|---|
| NVMe I/O on seL4 | the client writes 51 blocks in requests of 1, 2, 8, 32 (128 KiB), 3 and 5 blocks, FLUSHes, reads them back into another buffer and compares every byte |
| the bytes reach the disk | a marker block (generation, seed) is written per run; `run.sh` reads the marker and data block 0 from the image file on the host and checks them against the verdict line; a second run on the same image finds the marker and writes generation + 1 |
| DMA confined by VT-d | `<io_address_space>` for the NVMe (meta.py) identity-maps only its queues, identify buffers, PRP lists and the blk data regions; the kernel prints `IOMMU 0x0: enabling... enabled`. The same image on a QEMU without `intel-iommu` does not start its PDs (the initialiser refuses: docs/IOMMU_GATE.md); `IOMMU=0` builds a development image without the address space |
| error paths answer, not hang | zero-length request, a request past the partition, an 800 KiB transfer (bigger than the driver takes), BARRIER (unsupported upstream): each gets a status other than OK, and a READ after them still works |
| queue depth, 128 KiB transfers | bulk: 1 MiB in eight 128 KiB WRITEs queued at once, FLUSH, eight READs, every byte compared |
| a lost command does not hang the system, the controller comes back | `make run FND_META_EXTRA=--fault-flush RUN_ARGS=--expect-timeout`: the driver drops the first FLUSH on purpose (test flag in the config section); after 5 s it answers it and everything in flight with an error, resets the controller (CC.EN=0, re-init, ~ms under QEMU) and serves the requests that queued up meanwhile: the client's 15 reads, the bulk phase and its FLUSH all succeed, only the dropped FLUSH is missing (`flush 1/2`), the client reports FAIL and run.sh judges the run by exactly that. Three resets in a row without a completed command mark the controller failed for good (fast-fail) |
| a power cut mid-stream | `make SOAK=1000 && make run SOAK=1000 RUN_ARGS="--kill-after-ms 2500"`: the client commits 1000 generations (about 5 ms each under TCG; 300 finished before a 1.7 s kill once, so the stream is longer than the cut) ("data, marker, FLUSH" each); QEMU is killed with SIGKILL mid-stream; the host check reads the marker and data block 0 from the image: the marker is intact and the data carry the marker's seed or the next one (the cut came between the next cycle's data and its marker). Six cuts on 22.10: all intact; the next run on the same image passes |
| wrong device, wrong BAR | `make FND_NVME_BDF=00:05.0` or `make FND_NVME_BAR0=0xfebd0000`, then `run.sh … --expect-refuse`: the driver says where the NVMe really is and does not start |
| **the Storage PD over the NVMe driver** | `make run FND_STORAGE=1`: the Rust Storage PD (`crates/uno-storage-pd-microkit`, the event loop of `crates/uno-storage-pd`: uno-store-log over the sDDF blk queues) is the blk client instead of `client.c`, and a Guardian-side test PD (`fnd_guardian_test.c`) drives it over the two fnd-log rings: Hello → replay (checked byte for byte), 50 appends, FLUSH → Durable, a checkpoint → Checkpointed, 5 more, FLUSH; verdict `FND-STORE: PASS gen=<n> …`. Every next boot on the same disk replays the snapshot and exactly the 5 batches after it (generations 1…10 on 24.10, power cuts between them). The contract: `crates/uno-storage-pd-microkit/GLUE.md` |
| the partition by name, not by index | `blk_virt` gives the client the GPT partition named `uno-fnd` (`FND_PARTITION_NAME`; patch 0007), whatever its index; no such partition, or two → `no GPT partition named 'uno-fnd' … not serving it`, the client never gets a disk (`run.sh --partition-name other --expect-no-partition`). `run.sh` names partition 1 of the test disk |
| read-only image, not one byte written | `make run RO=1`: the client never sends a WRITE or FLUSH: marker and block 0 are read, the 51 blocks (verified against the marker's seed when there is a marker) and the bulk range are read, the error paths are reads; verdict `… mode=read-only`; `run.sh` hashes the partition before and after and insists it is unchanged. For a machine whose disk is not ours yet (the Intel node before a partition exists): `make hw-variant RO=1 FND_PARTITION_NAME= FND_PARTITION=<index>` reads an existing partition |
| somebody else's partition | the client writes only a partition that carries its marker or whose block 0 is all zeros; a boot sector or a filesystem there → `not our partition, refusing to write`, FAIL before the first write (`run.sh --expect-foreign`). The guard for a real machine's disk; `run.sh --fresh` zeroes the test partition (mkvirtdisk puts a FAT there) |
| the machine comes back | `make run FND_DEADMAN=4 RUN_ARGS=--expect-reset`: the dead-man PD (`fnd_watchdog.c`, timer client) resets the machine 4 s after start through the keyboard controller (port 0x64, 0xFE); QEMU with `-no-reboot` exits after `PASS`. Nothing feeds it: a hardware window has a fixed length |
| console on COM2 | `make run FND_COM=0x2f8 RUN_ARGS=--com2`: the pc99 serial driver on the Intel node's SOL port (patch 0005), kernel console there too (`console_port=0x2f8 debug_port=0x2f8`) |

Verdict line: `FND-NVME: PASS gen=<n> seed=<s> blocks=51 capacity=<blocks> serial=…` (or `FAIL …`).

## Build and run

```sh
. env.sh                                   # or the stand's env: clang/ld.lld, Microkit SDK, qemu-system-x86_64 in PATH
cd foundation/nvme
make                                       # build/fnd-nvme-debug/loader.img (repo root build/)
make run                                   # QEMU TCG, VT-d on; waits for the verdict, checks the image on the host
make run RUN_ARGS=--fresh                  # new 16 MiB GPT disk image (generation starts over)
make run IOMMU=0                           # development image, QEMU without intel-iommu
make run CONFIG=release                    # release kernel (no kernel prints)
make run RUN_ARGS="--kvm"                  # under KVM where /dev/kvm exists
make run RO=1                              # read-only client (no WRITE/FLUSH); run.sh checks the partition's hash
make run FND_STORAGE=1                     # the Storage PD (Rust) + Guardian test PD over the NVMe driver: FND-STORE: PASS
make hw-variant CONFIG=release FND_COM=0x2f8 FND_DEADMAN=600 FND_NVME_BDF=… FND_NVME_BAR0=…   # the node's image (partition: uno-fnd)
```

`make info` prints which SDK, sDDF tree and Python the build uses. `run.sh` prints each phase's time from the
client's TSC readings (debug kernel; under TCG these are emulator numbers). The image, disk (`disk.img`) and `run.log`
live in `build/fnd-nvme-<config>[-noiommu]/`. Device parameters for another machine: `FND_NVME_BDF`,
`FND_NVME_BAR0`, `FND_NVME_IRQ_PIN` (from `lspci -v` on the node; only with `FND_IRQ=intx`), `FND_PARTITION_NAME`
(GPT name, default `uno-fnd`; `FND_PARTITION_NAME=` empty → the index `FND_PARTITION`), `FND_IRQ=msix|intx`, `FND_COM` (serial port of the pc99 driver and the kernel, default `0x3f8`),
`FND_DEADMAN` (seconds until the dead-man PD resets the machine, default 0 = no such PD).

Needs in PATH: `clang`, `ld.lld`, `llvm-ar`/`llvm-objcopy` (the repo's `tools/` wrappers over the rustup
`llvm-tools` component), `qemu-system-x86_64`, `gdisk`, `mkfs.fat`, `sgdisk`; Python with `sdfgen==0.35.1`
(`SPARK_SDF_PYTHON`, `vendor/linux-x86_64/venv`); the pinned sDDF at `vendor/linux-x86_64/sddf-fnd/sddf`
(`FND_SDDF`).

## Files

| File | What |
|---|---|
| `Makefile` | copies the pinned sDDF into the build directory, applies `patches/*.patch`, builds the image through `nvme.mk`, runs |
| `nvme.mk` | the sDDF-style build rules (model: `examples/blk/blk.mk` of the pin) |
| `meta.py` | the system: PDs, regions, channels via sdfgen; adds `<io_address_space>` and the IOMMU status region to the XML |
| `client.c` | the test client (verdict line) |
| `fnd_watchdog.c` | the dead-man PD (`FND_DEADMAN`): one timer, then a reset through the i8042 |
| `fnd_storage_shim.c` | the two inline Microkit calls the Rust Storage PD needs (`FND_STORAGE=1`) |
| `fnd_guardian_test.c` | the Guardian's side of fnd-log as a test PD: drives the Storage PD and checks the replay (`FND_STORAGE=1`) |
| `run.sh` | QEMU, the verdict, the host-side check of the disk image |
| `patches/` | our changes to the pinned sDDF (the NVMe driver, `blk_virt`, pc99 serial), small and upstreamable |

## The driver and what we change (M1_SPEC §13.2)

Upstream (`drivers/blk/nvme/nvme.c`): admin queue + one I/O queue pair, one namespace, PRP without chaining
(≤ 33 pages per request; QEMU reports SGL support, then SGL inline), FLUSH, INTx, polling only while the
controller resets. Patches in `patches/` (applied in order; each says what it does):

| Patch | Change |
|---|---|
| 0001 | device addresses from a config section written by `meta.py` instead of `nvme.h` constants; PCI scan: the driver looks for the NVMe by class code, checks the configured BDF and that BAR0 is the mapped region, prints vendor/device, refuses to run on a mismatch instead of writing to the wrong device |
| 0002 | IOMMU gate: reads the initialiser's status record (`x86_iommu_status`, patched SDK) before touching the device; without VT-d the driver leaves the device off and says why, unless built with `FND_ALLOW_NO_IOMMU=1` (development) |
| 0004 | MSI-X instead of the INTx pin (default; `make FND_IRQ=intx` for the pin): the driver finds the MSI-X capability, checks the table is in a mapped region (QEMU: BAR0 + 0x2000), points entry 0 at the seL4 MSI handler's CPU vector (0x30 + `--msix-vector`), enables MSI-X, disables INTx. On hardware this removes the guess of the INTx pin |
| 0005 | `drivers/serial/pc99/uart.c`: the I/O port from the build (`-DIOPORT_BASE`, `FND_COM`) instead of the hard-coded COM1 |
| 0003 | command timeouts: every I/O and admin command has a deadline (5 s; `--timeout-ms` of meta.py); expired commands are answered with an error together with everything in flight; admin timeouts during start-up stop the driver with a message; `FND_NVME_FAULT_FLUSH` drops the first FLUSH for the test |
| 0007 | `blk_virt`: a client's partition by GPT name (`.fnd_virt_config`, written by `meta.py`); the index of the sdfgen config is the fallback for clients without a name |
| 0008 | TEST ONLY: `FND_NVME_FAULT_FLUSH_ALL` (`--fault-flush-all`) drops every FLUSH; with the client's FLUSH storm (`STORM=N`) the controller runs into `FND_NVME_MAX_RESETS` resets in a row and the fast-fail of 0006 (`run.sh --expect-storm`) |
| 0006 | controller reset and retry after a timeout: CC.EN=0, wait RDY=0, completion queues zeroed (the phase starts over), admin queue, enable, Identify, I/O queues, then the queued requests are served; `FND_NVME_MAX_RESETS` (3) resets in a row without a completed command → failed for good, requests fail at once |

Found on the way, worth sending upstream: the sDDF `tsc_hpet` timer driver programs the HPET for legacy
replacement routing (comparator 0 on IOAPIC pin 2) but `examples/blk/meta.py` gives it an MSI IRQ on x86,
so under QEMU the timer never interrupts; the NVMe start-up there does not need it, so nobody noticed.
`meta.py` here gives the timer driver IOAPIC pin 2 (edge, active high). The driver's messages go through
`sddf_dprintf`, i.e. the debug kernel's console; on the release kernel they are silent (a serial client for
the driver is later work).

Not done here (later, M1 plan §16): interrupt remapping (needs the engine's IR kernel patch; MSI-X here
is in compatibility format, QEMU `intremap=on` advertises IR but seL4 does not enable it), several queue
pairs, BARRIER.

## Hardware window (the Intel node)

The image for the node is a variant in the engine's format (`uno-vmm/hw/mkvariant.sh` → `/boot/uno-vmm/fnd-nvme/`,
installed and armed for one boot by `hw/uno-vmm-hw.sh install … ; once fnd-nvme --reboot`, Ubuntu stays the
default). `make hw-variant` insists on the window shape: release kernel of the patched SDK (VT-d on), console on
COM2, the dead-man PD. Before the build, read on the node (Ubuntu, no changes):

```sh
lspci -nn -d ::0108 -vv | sed -n '1,40p'   # BDF and Region 0 (BAR0) → FND_NVME_BDF, FND_NVME_BAR0; MSI-X present?
lspci -tv                                  # behind a root port? (the scan follows bridges)
dmesg | grep -iE 'DMAR|IOMMU'              # DMAR present, no RMRR surprises
sgdisk -p /dev/nvme0n1; lsblk -o NAME,SIZE,FSTYPE,MOUNTPOINT   # a SPARE partition named uno-fnd for us (or free space to make one)
```

The client writes blocks 0..50, 100 and 200..456 of **that partition**. It refuses a partition whose block 0 is
not zeros and carries no marker (a boot sector, a filesystem), but do not rely on it alone: give it an empty
partition made for the test, **named `uno-fnd`** (`sgdisk -n 0:0:+64M -t 0:8300 -c 0:uno-fnd /dev/nvme0n1` on a
disk with free space, or a second NVMe): the virt finds it by that name, whatever its index (0007). What the window should show: `IOMMU on: 4-level`, the real controller's Identify (PRP/SGL,
VWC), `FND-NVME: PASS`, phase times from a real TSC, then the dead-man reset bringing Ubuntu back. Without a partition of ours there is the
read-only variant: `make hw-variant RO=1 FND_PARTITION_NAME= FND_PARTITION=<index of any partition> …` reads it
and writes nothing (`build/hw/fnd-nvme-ro/`); it still shows VT-d, MSI-X, Identify, timeouts and the reset. The reset
through port 0x64 is untested on hardware (the engine's own autoreset too): keep the BMC at hand. The engine's
GRUB rehearsal (`scripts/hw/rehearse.py`) needs grub-mkrescue, which the build machine did not have, so the
variant was only booted directly by QEMU (`-kernel sel4_32.elf -initrd loader.img`).

## The Rust Guardian PD (`FND_GUARDIAN=rust`)

`make run FND_STORAGE=1 FND_GUARDIAN=rust` replaces the C test Guardian with `crates/uno-guardian-pd`: the Guardian's
real store (`uno-guardian-core`) over fnd-log to the Storage PD — commits with the hash chain, replay, checkpoints,
verified on every boot (`FND-GUARD: PASS gen=N …`). `FND_GUARD_COMMITS` / `FND_GUARD_ROWS` size a generation,
`FND_GUARD_HEAP_MIB` / `FND_STORAGE_HEAP_MIB` the heaps (64), `run.sh --disk-mib N` a bigger disk image (the stand's
14 MiB partition holds a view of ~22k entries). Results: `crates/uno-guardian-pd/README.md`.

## The cell-system fragment (`make fragment FRAG_OUT=DIR`; docs/DATA_LINK.md §5.2)

Not the stand: the piece of the Spark cell system that gives its guardian PD a disk. `meta.py --fragment` renders
the blk subsystem (NVMe driver, blk_virt, HPET timer driver) and the Storage PD with sdfgen — no serial PDs, no
test client, the guardian only as the other end of the two fnd-log rings and channel 7 — and takes the rendered
system apart into `fragment.xml`: memory regions (every DMA region with its fixed physical address), the IO
address space (the engine's IOMMU domain 17 by default, identity-mapped as on the stand), the guardian's two ring
maps, the PDs, the channels. `nvme.mk fragment` builds the four ELFs with the patched sDDF, writes their config
sections and copies them with `fragment.xml` to DIR. `cell-system/Makefile SPARK_STORAGE=1` is the caller
(`$(OUT)/blk`), `cell-system/gen_system.py blk=DIR` splices the fragment into the cell system. Differences from
the stand: priorities in gen_system.py's ladder (timer 199, driver 198, virt 197, storage 185, guardian 180), the
driver's IOMMU-status map reuses netlog's `nl_iommu` region (`FND_IOMMU_STATUS_MR`), `FND_PADDR_TOP` (0x70000000)
is sdfgen's top of physical memory for the DMA regions. Written without sdfgen at hand: the first
`make fragment` is in the Intel window — `make -C cell-system BOARD=x86_64_generic SPARK_LINK=net SPARK_GUARDIAN=1
SPARK_STORAGE=1` and `netcheck.py gw` (it adds the NVMe over a GPT disk image it makes itself).

## Negative paths on the stand (nothing hangs, nothing is retried silently — M1_SPEC §13.5)

| what | how | verdict |
|---|---|---|
| one FLUSH lost by the controller | `make run FND_META_EXTRA="--fault-flush --timeout-ms 1000" RUN_ARGS=--expect-timeout` | `timeout-path`: the command times out, the controller is reset once, everything after it is served (0003 + 0006) |
| the controller keeps losing FLUSHes | `make run FND_META_EXTRA="--fault-flush-all --timeout-ms 1000" STORM=6 RUN_ARGS=--expect-storm` | `storm`: 3 resets in a row without a completed command → "controller marked failed", the rest of the storm is answered at once, the client finishes (7.5 s with a 1 s timeout) |
| the Storage PD under a lost FLUSH | `make run FND_STORAGE=1 FND_META_EXTRA="--fault-flush --timeout-ms 1000" RUN_ARGS="--fresh --expect-storage-failed"` (also `FND_GUARDIAN=rust`) | `storage-failed`: the driver's timeout becomes an error on the request, the Storage PD fails loudly (`E_STORAGE_FAILED`, sticky), the Guardian reports it — on the stand the lost FLUSH is the one of the journal's open, so the Guardian sees it on `Hello` |
| a blank partition and an image that may not format | `make run FND_STORAGE=1 FND_FORMAT_BLANK=0 RUN_ARGS=--fresh` | FAIL by design: `E_CORRUPT` on `Hello`, the partition stays all zeros |
| a view too big for the partition | 2000-commit generations of the Rust Guardian on the 14 MiB partition, ~22k entries | `E_FULL` on the checkpoint (`crates/uno-guardian-pd/README.md`) |
