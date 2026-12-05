# uno-guardian-pd — the Guardian PD on seL4

M1_SPEC §11–12: the Guardian is its own static Microkit PD on the node, a small native `no_std`
core (journal, commits, invariants, views in memory) plus policy in WASM. This crate is the
first cut of that PD on the `foundation/nvme` stand: **the real store code of the Guardian**
(`uno-guardian-core::MemStore`) with **the real journal sink over fnd-log**
(`uno-storage-pd::LinkSink`) to **the real Storage PD** writing the NVMe partition. No network and
no policy yet: a built-in workload drives it (see "Not yet").

```
guardian (this crate, prio 1)  ── fnd-log rings + channel 7 ──▶  storage (uno-storage-pd-microkit, prio 2)
   MemStore<LinkSink<Sel4Pump>>                                      uno-store-log over sDDF blk
   commits: entry · rows · head (CAS)                                 ──▶ blk_virt ──▶ NVMe driver ──▶ partition uno-fnd
```

## What it does on every boot

1. attaches to the rings the Storage PD formatted, `Hello`, collects the replay (snapshot + batches
   after it) into `MemStore::with_sink` — exactly what host N does with `FND_STORE=pdsim:`;
2. reads the head of space `fnd:stand` and **verifies the whole hash chain** of the journal
   entries `s/fnd:stand/j/{pos}` (each entry's `prev` = SHA-256 of the one before, the head's hash
   = SHA-256 of the last) and that every row was written at a position ≤ head;
3. if the replay brought batches, writes a checkpoint (the journal may reclaim);
4. one *generation*: `FND_GUARD_COMMITS` commits (default 50; 2000 for the long runs) of
   `FND_GUARD_ROWS` rows each (default 4) through `Store::batch` — entry if absent, rows, head by
   CAS: the engine's commit path — with a `sync` every 500 commits and at the end (group commit
   through the Storage; `sync` also checkpoints when the Storage asked, `Durable.want_checkpoint`);
5. the generation's checkpoint, then 5 more commits + sync (what the next boot must replay after
   the snapshot), then reads the head and verifies the chain again;
6. verdict: `FND-GUARD: PASS gen=N replayed=n pos=P head=xxxxxxxx watermark=W checkpoints=C commits= rows= heap_kib=`.

## Build and run

```
cd foundation/nvme
make run FND_STORAGE=1 FND_GUARDIAN=rust                       # 50 commits a generation
make FND_STORAGE=1 FND_GUARDIAN=rust FND_GUARD_COMMITS=2000    # long generations
./run.sh ../../build/fnd-nvme-debug-store-rguard2000 --store --disk-mib 256 --fresh   # a 256 MiB disk
```

`nvme.mk` builds the staticlib (`cargo build -p uno-guardian-pd --target x86_64-unknown-none`,
`FND_GUARD_COMMITS` / `FND_GUARD_ROWS` as compile-time env) and links it like the Storage PD:
`ld.lld --gc-sections -T pd/spark.ld fnd_storage_shim.o libuno_guardian_pd.a -lmicrokit`. The
system description (`meta.py --storage --guardian rust`): heap `heap_base`/`heap_size`
(`--guardian-heap-mib`, default 64, at 0x6000_0000), the rings `fnd_down_base`/`fnd_up_base`/
`fnd_ring_size` (shared with the Storage PD), channel 7. Console through `microkit_dbg_puts`.

## Proven on the stand (23.10, QEMU TCG, seL4 debug kernel)

- 50-commit generations: boots 1…6 on one disk, every boot replays the 5 commits after the
  snapshot and verifies the chain (55, 110, … 330 entries), 0.9 s image to verdict.
- 2000-commit generations on the stand's 14 MiB partition: generations 1…11 (22 366 commits);
  power cuts at 900/1000/1100 ms → the next boots replayed 500 / 1836 / 2000 batches, verified
  chains of 4 510 / 8 351 / 12 356 entries and went on. Then the limit of that partition: the
  checkpoint of a 22k-entry view does not fit beside the previous snapshot → the Storage answers
  `E_FULL` on the checkpoint (sticky: the Guardian reports FAIL; the next boot replays and verifies
  everything, and fails the same way). Not a bug: the view holds the whole history (M1_SPEC §13.7).
- The same image on a 256 MiB disk (`--disk-mib 256`): generations 1…21, 44 105 commits, chain of
  44 105 entries verified on every boot, 7 power cuts between; the Guardian's heap grows ~0.85 KiB
  per 4-row commit (37.5 MiB at 42k commits) — `--guardian-heap-mib`; the Storage PD assembled a
  snapshot in its heap before writing it — `--storage-heap-mib` (both 64 MiB now; 16 MiB panicked
  at ~16k resp. ~34k commits with an allocation failure, now logged with the heap use). Since 10.11
  the Storage PD streams checkpoints and the replay: its heap no longer grows with the view.
  The Guardian too: a checkpoint encodes the view straight into `CkptData` frames and a replay
  decodes the `SnapData` frames into the map as they come (`LinkSink`, `MemStore`), so it needs
  the view plus about one frame — not 3–4 copies of the view as before (host harness, 16 MiB
  view: `crates/uno-guardian-link/tests/peak_memory.rs`). Its view still grows with history.

## Second cut: the data link (cell-system image, `src/data.rs`)

In the engine's cell-system image (`make -C cell-system … SPARK_LINK=net SPARK_GUARDIAN=1`,
`gen_system.py guardian=1`) the same PD is the guardian of the node's spaces on the Spark **data
link** (`docs/DATA_LINK.md` §5): the broker PD maps a ring pair into it (`bk_from_broker_base` /
`bk_to_broker_base`, 2 MiB each, channel 1) and `init` chooses the mode by what is mapped — rings to
the broker → data mode, otherwise the stand's workload above. The data mode is
`uno-guardian-link::DataLoop` (tested on the host over rings in memory): `notified(1)` → `poll()`
— session ACK and `Hello { "… caps=guardian" }` first, `GuardianReq` → `Guardian::handle` →
`GuardianResp`, `Repl` closed (no replicator PD yet) — → `fnd_notify(1)` when the broker must look.
The store is `MemStore` in the heap; journaled to the Storage PD when its fnd-log rings are mapped
too (replay at start) — the cell-system image does not map them yet (stage 2), the console says so.
Clock: the TSC (`tsc_info_base`), milliseconds since boot. **Fail closed** without the policy module:
calls under the function's ceiling only, user tickets refused, every row decision `allow = false`
(`head` works, `query` answers no rows under a policy, `op` is 403) — `VouchPolicy` in uno-guardian-link.

Built for `x86_64-unknown-none` on a build host without the Microkit SDK / lwIP; run in the image build.

## Not yet

- the policy engine in WASM (§12): the data mode fails closed instead (above); the API arrives over the
  data link only (no HTTP on the node);
- on the stand: `init` runs the whole workload synchronously (the `LinkSink` waits by pumping =
  notifying the Storage PD, which has the higher priority); the data mode is event-driven;
- the Storage PD inside the cell-system image (stage 2 of DATA_LINK.md §5): there the store is in memory only;
- `uno-space` invariants and ops: the workload writes rows directly;
- the console on the release kernel.
