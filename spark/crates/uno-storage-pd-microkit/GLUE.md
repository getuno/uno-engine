# The Storage PD on Microkit: what the system gives it, how it is built, how it is run

The crate `uno-storage-pd-microkit` is the seL4 Microkit protection domain around `uno-storage-pd`
(the event loop of M1_SPEC §11/§13: `uno-store-log` over the sDDF blk queues, `fnd-log` to the Guardian).
It runs today on the stand of `foundation/nvme` (x86_64, QEMU q35 with VT-d; the same image for the Intel node)
as the blk client of `blk_virt` over the sDDF NVMe driver: `make run FND_STORAGE=1` there.

```
 Guardian (fnd_guardian_test.c today; the real Guardian later)      Storage PD (this crate, Rust)
   priority 1                                                          priority 2
   fnd_down ring ─────── Guardian → Storage: Hello, Append, Flush, Ckpt* ──▶
   ◀────────────── fnd_up ring: Snap*, Batch, ReplayEnd, Durable, Checkpointed, Error ── 
   channel 7 ◀──────────────────────────────────────────────────────────▶ channel 7
                                                                       │ sDDF blk queues (.blk_client_config)
                                                                 blk_virt (199) ── blk_driver NVMe (200) ── VT-d
```

## The contract (meta.py `--storage` writes all of it)

| What | How the PD gets it | Value on the stand |
|---|---|---|
| the blk connection: request/response queues, data region, storage info, the channel to `blk_virt` | sdfgen's `blk_client_config_t` in the ELF section `.blk_client_config` (`objcopy --update-section` of `blk_client_storage.data`, like every sDDF client); parsed by `BlkClientConfig` (80 bytes, same layout as `sddf/blk/config.h`) | 128 buffers, 2 MiB data region, channel 0 |
| the partition | `blk_virt` by GPT name (patch 0007), `FND_PARTITION_NAME` | `uno-fnd` (the stand's 14 MiB test partition) |
| heap | memory region mapped with `setvar_vaddr="heap_base" setvar_size="heap_size"` (at 0x8000_0000); dlmalloc over it, nothing handed back. Checkpoints are written to the disk as their frames arrive and the replay is read from the disk frame by frame (streamed checkpoints): a few MiB whatever the snapshot's size (one chunk ≤ 1 MiB, one batch of the log ≤ a mirror slot and its mirror copy, the frames). Until then a checkpoint was assembled in the heap and copied: the heap had to hold the largest snapshot about three times (16 MiB panicked at a ~5 MiB snapshot, 64 MiB at a 22 MiB one on every boot). `meta.py --storage-heap-mib`, Make `FND_STORAGE_HEAP_MIB` | 64 MiB |
| fnd-log rings | two regions, both mapped read-write in both PDs: `setvar_vaddr="fnd_down_base"`, `"fnd_up_base"`, `setvar_size="fnd_ring_size"` (the region's size, one for both; the ring is **the region minus one page** — the 64-byte header takes the first page's worth — and must be a power of two ≥ 4 KiB; a frame is at most half of it). **This PD formats them** (`Ring::init`) in its `init`: it has the higher priority and runs first; the Guardian attaches (`magic == "FNDR"`). Found the hard way: a 1 MiB region for a 1 MiB ring faulted on the first wrap-around (the replay of 1266 batches) | 4 MiB + 4 KiB each (previously 1 MiB + 4 KiB; a 2 MiB frame carries the M1_SPEC journal record, a KV value of 1 MiB), at 0x4200_0000 and 0x4280_0000 |
| the channel to the Guardian | `<channel>` with the same id at both ends: `FND_GUARDIAN_CH` here, `FND_STORAGE_CH` in the C test PD | 7 |
| console | `microkit_dbg_puts` through the shim (debug kernel); the release kernel is silent | `STORAGE\|FND: …` |
| journal geometry, checkpoint policy, snapshot frame, "may a blank partition be formatted" | the ELF section `.fnd_storage_config` (48 bytes, `StorageConfig` in `lib.rs`; `meta.py write_storage_config()` packs `<12sIIIQQB7x`, `nvme.mk` objcopies it): `seg_blocks`, `mirror_blocks`, `snap_chunk`, `ckpt_bytes`, `ckpt_batches`, `format_blank`. Make: `FND_SEG_BLOCKS FND_MIRROR_BLOCKS FND_SNAP_CHUNK_KIB FND_CKPT_MIB FND_CKPT_BATCHES FND_FORMAT_BLANK` (non-default values suffix the build dir). Without the section the PD uses the same built-ins and says so. The disk UUID carries the TSC at format | segments 64 blocks (256 KiB; M1_SPEC: 16384 = 64 MiB on real disks), mirror slots 16 (64 KiB), snapshot frames 64 KiB, a checkpoint after 4 MiB or 10 000 batches, `format_blank = 1` |

Priorities: the drivers and `blk_virt` above the Storage PD, the Storage PD above the Guardian: a synchronous
wait in the PD (recovery at init, a checkpoint write) is a spin that the driver's interrupt preempts, and a spinning
Guardian cannot starve the Storage PD. Nothing in the PD needs a timer.

## Build and link

```
cargo build --release -p uno-storage-pd-microkit --target x86_64-unknown-none        # libuno_storage_pd_microkit.a
clang -c … fnd_storage_shim.c                                                         # microkit_notify / microkit_dbg_puts (inline in microkit.h)
ld.lld --gc-sections -L<sdk>/board/x86_64_generic/<config>/lib -T pd/spark.ld fnd_storage_shim.o libuno_storage_pd_microkit.a -lmicrokit -o storage.elf
objcopy --update-section .blk_client_config=blk_client_storage.data storage.elf       # after sdfgen ran (nvme.mk does all this)
```

`pd/spark.ld` is the engine's PD linker script (Microkit's `microkit.ld` plus Rust's `.rodata.*`/`.data.rel.ro`/`.got`).
The toolchain is the repo's `rust-toolchain.toml` (1.99.0 with the `x86_64-unknown-none` target).

## Entry points

- `init`: checks the config magic, waits for `blk_virt` to publish the partition (`storage_info.ready`), builds the
  client, formats the rings, `StoragePd::init` (recovery; a blank partition is formatted), logs the journal's state,
  then one `notified` pass. A failed recovery is not fatal: the PD answers the Guardian's `Hello` with an `Error`
  frame and stays, so the Guardian learns why.
- `notified(ch)`: `StoragePd::notified` — whatever the channel (the virtualiser's completions or the Guardian's
  frames), one pass of the event loop; it notifies `blk_virt` and the Guardian itself when it has something for them.

## Proven on the stand (23.10, QEMU TCG, seL4 debug kernel, VT-d on)

`make run FND_STORAGE=1 RUN_ARGS=--fresh` then `make run FND_STORAGE=1` repeatedly: generation 1 formats the
partition, appends 50 batches, FLUSH, a 58 KiB checkpoint, 5 more batches, FLUSH → `FND-STORE: PASS`; every next boot
replays the snapshot and exactly the 5 batches after it, byte for byte, and continues (generations 1…10, 0.9 s each,
image to verdict). Five power cuts (`--kill-after-ms`) between boots: every following boot replayed a consistent state
and passed. The Guardian side of this is `foundation/nvme/fnd_guardian_test.c`.

Long generations (`make FND_STORAGE=1 STORE_BATCHES=3000` / `6000`, batches of 100…3100 bytes, journal 14 MiB):
the test Guardian appends in rounds of 500 with a FLUSH each, writes a checkpoint when `Durable.want_checkpoint`
says so (the PD asks after 4 MiB since the last snapshot) and right after a replay that brought batches. A fresh
6000-batch generation: 3 checkpoints, 1.1 s. Power cuts in the middle of the appends (880…1100 ms): the next boot
replayed 623…1365 batches after the last snapshot, checkpointed, went on, PASS (generations 1…12). Without the
on-request checkpoints the same test ended in `E_FULL` at lsn 14007 (a generation and a half of journal with no
reclaim): the policy is the Guardian's, the limit is the Storage's — exactly M1_SPEC's split.

System parameters (23.10): `make FND_STORAGE=1 STORE_BATCHES=3000 FND_CKPT_MIB=1` → the PD asks after 1 MiB, a
fresh 3000-batch generation writes 3 checkpoints instead of 1. `make FND_STORAGE=1 FND_FORMAT_BLANK=0` (a
production image): on a blank partition the journal does not open — `Error{E_CORRUPT}` on `Hello`, the test
Guardian reports FAIL, and the partition stays all zeros (checked byte for byte); on a partition the default
image formatted it opens and continues (generation 3), and the default image after it (generation 4).

The rings: `fnd_down`/`fnd_up` MRs are ring + 0x1000 (the 64-byte header lives outside the power-of-two ring, both
PDs take `ring = region − 0x1000`); a 1 MiB MR for a 1 MiB ring faulted on the first wrap-around.

## The Guardian side

Two Guardians drive this PD on the stand (`FND_GUARDIAN=c|rust`): the C test PD
(`foundation/nvme/fnd_guardian_test.c`, synthetic batches, `FND-STORE:` verdict) and **the Rust Guardian PD**
(`crates/uno-guardian-pd`: `uno-guardian-core::MemStore` over `uno-storage-pd::LinkSink` — real commits, hash
chain verified on every boot, `FND-GUARD:` verdict; its README has the results: 44k commits, 256 MiB disk, cuts).

## Not yet

- the Guardian PD's API and policy (the Rust Guardian PD has the store and the journal only — its README);
- the release kernel's console (serial client);
- the Storage PD on the Intel node (the node has no NVMe: see `results/fnd-nvme-qemu-20261022.md` §5).
