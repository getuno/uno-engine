# uno-store-log on-disk format (version 1)

The journal the Storage PD writes to its NVMe partition (M1_SPEC §13.4–13.6) and host N writes
to a preallocated file. One format, one `no_std` crate for both. Everything is little-endian
and laid out in 4 KiB blocks. Every checksum is CRC-32C (Castagnoli).

## Why CRC-32C

It is an error-detecting code with guarantees for what disks do: it detects every burst up to
32 bits, every odd number of flipped bits, and has Hamming distance ≥ 4 far beyond our 2 MiB
records. NVMe end-to-end protection, ext4, btrfs and iSCSI use it. It is one instruction on
x86_64 (SSE4.2) and aarch64 (CRC). xxHash is faster in plain software but it is a hash, so it
gives no detection guarantee for small flips. The software fallback (slice-by-8, used in the PD
unless it is built with `+sse4.2`) runs at about 1.5–2 GB/s, well ahead of the disk.

Record checksums are **seeded with the disk uuid**: the CRC state starts from
`crc32c_update(0xFFFFFFFF, disk_uuid)`. Records from an older format of the same device do not
verify. A client also cannot plant a fake record inside a payload, because the uuid is secret
to the node.

## Layout

| LBA | What |
|---|---|
| 0, 1 | superblock copies A and B |
| 2 … 2+M−1 | tail-mirror slot 0 (M = `mirror_blocks`) |
| 2+M … 2+2M−1 | tail-mirror slot 1 |
| `area_start` = 2+2M … | `seg_count` segments of `seg_blocks` blocks each, used as a ring |

Defaults: 64 MiB segments (`seg_blocks` = 16384). Mirror slots are 2 MiB + 4 KiB
(`mirror_blocks` = 513).

## Superblock (blocks 0 and 1)

| Off | Size | Field |
|---|---|---|
| 0 | 8 | `"UNOFND01"` |
| 8 | 4 | version = 1 |
| 12 | 4 | block size = 4096 |
| 16 | 16 | disk uuid |
| 32 | 16 | node uuid |
| 48 | 4 | `seg_blocks` |
| 52 | 4 | `seg_count` |
| 56 | 8 | `area_start` |
| 64 | 4 | `mirror_blocks` |
| 68 | 4 | flags (0) |
| 72 | 8 | `generation` |
| 80 | 4 | `epoch`: incremented by every open |
| 84 | 4 | tail segment index (oldest live segment) |
| 88 | 8 | tail segment `seq` |
| 96 | 8 | tail segment `first_lsn` |
| 104 | 8 | `durable_lsn`: every LSN up to it was durable when this copy was written |
| 112 | 8 | newest checkpoint LSN |
| 120 | 8 | previous checkpoint LSN |
| 128 | 4+12 | reserved: `key_id`, nonce (encryption arrives in M5; zero in M1) |
| 4092 | 4 | CRC-32C of bytes 0..4092 |

**Update protocol:** `generation += 1`, write to block `generation % 2`, FLUSH, then do it again
for the other block. Both copies end with the same state. A torn write can damage only the
copy being written, and the other copy is then either the old state or the new one. Both are
consistent, because segments are reused only after both copies point past them.
**Read:** take the valid copy with the larger generation. If neither copy is valid, the result
is `NoSuperblock`.

The superblock is rewritten only at open (new epoch) and at each checkpoint (new tail). It is
never rewritten per commit.

## Segment

The first block of a segment is its header:

| Off | Size | Field |
|---|---|---|
| 0 | 8 | `"UNOSEG01"` |
| 8 | 4 | version |
| 12 | 4 | stream (0 = journal) |
| 16 | 8 | `seq`: strictly increasing over the life of the disk (lap counter) |
| 24 | 4 | index of this segment in the ring |
| 28 | 4 | epoch of the writer |
| 32 | 8 | `first_lsn`: LSN of the first record in this segment |
| 40 | 8 | `ack_lsn`: durable LSN when the segment was opened |
| 48 | 16 | disk uuid |
| 4092 | 4 | CRC-32C of bytes 0..4092 |

Records start at byte 4096 of the segment and are packed at 8-byte alignment. A record never
crosses a segment boundary. When a record does not fit, the writer opens the next segment in
the ring (`seq + 1`) and leaves the rest of the old segment unused, without a PAD record (see
the recovery rules). The ring is full when every segment is live. Then `append` returns `Full`
and a checkpoint frees space.

## Record

40-byte header, then the payload, then zero padding to 8 bytes:

| Off | Size | Field |
|---|---|---|
| 0 | 2 | magic `0x4C55` (`"UL"`) |
| 2 | 1 | type: 1 COMMIT, 2 SNAP_CHUNK, 3 CHECKPOINT |
| 3 | 1 | flags (0) |
| 4 | 4 | payload length |
| 8 | 8 | `lsn` |
| 16 | 8 | `ack_lsn`: durable LSN when the record was appended (`< lsn`) |
| 24 | 4 | epoch of the writer |
| 28 | 4 | payload CRC (seeded) |
| 32 | 4 | `key_id` (reserved, 0) |
| 36 | 4 | header CRC (seeded) of bytes 0..36 |

LSNs are **dense over all record types**: every record takes the next LSN, starting at 1. The
COMMIT LSNs the guardian sees therefore increase strictly but can have gaps, because
checkpoints take LSNs too.

- **COMMIT**: one commit of the guardian, as opaque bytes. The guardian's `Store::batch`
  encoding is defined in `uno-guardian-core`.
- **SNAP_CHUNK**: `u64 snap_lsn, u64 offset, u64 total` followed by up to `chunk_size` bytes of
  the view snapshot (opaque).
- **CHECKPOINT**: `u64 snap_lsn, u64 first_chunk_lsn, u32 chunk_count, u32 snap_crc,
  u64 total_len, u64 prev_ckpt_lsn` (48 bytes). It is valid only if it directly follows its
  `chunk_count` chunks, starting with the chunk at LSN `first_chunk_lsn`. All chunks must have
  good payloads, contiguous offsets and a matching seeded CRC over the whole snapshot.

The maximum record payload is `min(segment − 4 KiB, (mirror_blocks − 2) × 4 KiB) − 40` bytes,
about 2 MiB with the defaults. Larger records are refused with `TooLarge`. This guarantees that
every batch fits in a mirror slot.

## Writing: group commit and FLUSH

- `append` encodes the record into an in-memory batch and returns its LSN. Nothing touches the
  disk.
- `flush(lsn)` does nothing if `lsn` is already durable. Otherwise it writes the whole batch
  with one write per contiguous extent, writes the **tail mirror** (below) and issues one
  device FLUSH. Everything appended so far is then durable, so many appends share one flush.
  If the device reports no volatile cache (NVMe VWC=0), the FLUSH is skipped. sDDF has no FUA,
  so the log uses write + FLUSH only.
- A batch never exceeds one mirror slot. If an append would overflow it, the log flushes the
  batch first. This also splits large checkpoints into several flushes.
- **After every flush the next record starts on a fresh block.** The zero-padded rest of the
  last block stays as it is. No block that holds flushed data is ever written again, so a torn
  write of any kind cannot damage acknowledged data.
- If any write or FLUSH fails, the log becomes read-only (`Failed`). There is no silent retry
  (§13.5).

### Tail mirror

Every flush also writes the slot `counter % 2`. The slot holds a header block (`"UNOMIR01"`,
epoch, counter, first/last LSN of the batch, `ack_lsn`, up to 8 extents `(lba, count)`, image
CRC, disk uuid, header CRC) followed by a copy of every block of the batch. Slots are ordered
by `(epoch, counter)`.

Recovery uses the newest valid mirror in two cases: the chain ends inside the mirror's LSN
range, or a snapshot chunk in that range is damaged. In either case recovery rewrites the
images to their LBAs, flushes and walks the chain again. A valid mirror proves that its batch
was completely written once. Restoring it is always allowed: if the batch was not acknowledged
it reappears whole, and if it was acknowledged it is repaired. This closes the gap that log
checksums alone leave: a bit flip in the **last** acknowledged batch, after which no record
exists that proves it was acknowledged.

## Recovery

1. **Superblock.** Read both copies and take the valid one with the larger generation (see
   above). Read both mirror slots.
2. **Walk the chain** from the tail segment. Its header must match the superblock's
   `(index, seq, first_lsn)`; otherwise the result is `Corrupt`. The walk expects LSN
   `L = first_lsn` and an epoch floor `F` = the header's epoch. At position `P` it tries, in
   order:
   1. a record at `P`;
   2. if `P` is not block-aligned, a record at the next block boundary (this is where the
      writer resumes after a flush or a recovery);
   3. the header of the next ring segment (only if the cursor did not just enter a segment),
      which must have `seq + 1`, `first_lsn == L` and an epoch `>= F`;
   4. when that header is unreadable or stale, **the first record of the next ring segment**
      (at its first block), under the record rules below with `lsn == L`. A header is fully
      determined by its first record (`seq + 1`, the index, the record's epoch and `ack_lsn`,
      `first_lsn = L`), so the walk goes on as if the header were there, and open **rewrites the
      header block** (step 3a) before anything else is written. Without this rule a header is one
      block whose rot loses every record of its segment — including the acknowledged batch of a
      later epoch that resumed inside the segment, whose mirror holds only its own blocks
      (found by the write fault bench, 30.10: a flipped header after a crash-and-resume).

   A record is accepted only if its magic and header CRC are valid, its type is known,
   `lsn == L`, `F <= epoch <= superblock epoch`, `ack_lsn < lsn`, it fits in the segment and
   its payload CRC is correct. One exception: a SNAP_CHUNK with a bad payload but a good header
   is accepted and marks its checkpoint as damaged, so the walk can continue over a rotten
   snapshot. The first position where all candidates fail is the **end**.

   Because a chunk is accepted on its header alone, the walk **reads SNAP_CHUNKs by their header
   only** (the record header and the 24-byte chunk header; the payload is not read) — the chain,
   the end and the epoch floor are exactly the same as with the payload read. Two exceptions: a
   chunk whose LSN is in the newest valid mirror's range is read and checked during the walk (a
   damaged one there triggers the mirror repair, step 3), and the chosen checkpoint's snapshot is
   read whole in step 5. COMMIT and CHECKPOINT payloads are always checked by the walk: they
   decide where the chain ends.
3. **Mirror repair** as described above, then walk again. 3a. **Header repair:** every segment
   header the walk inferred (rule 2.4) is written back and flushed (`headers_repaired` in the
   recovery report).
4. **No silent loss.** Recovery scans for evidence that something past the end was
   acknowledged. The evidence is the largest of: the superblock `durable_lsn`, the mirror
   `ack_lsn`, the `ack_lsn` of any of our record headers after the end in the end segment,
   the `ack_lsn` of any segment header (and its records) with a larger `seq`, and the records
   of the ring segment after the end when its header is unreadable (a rotten header over a
   segment the walk could not enter: later batches inside still prove the earlier ones were
   acknowledged). If any of them
   is `>= end + 1`, acknowledged data is unreadable and open returns
   `Corrupt { lsn: end + 1 }`. Otherwise the tail past the end was never acknowledged, because
   an acknowledgement is only given after the FLUSH covering it.
5. **Checkpoint.** Take the newest valid CHECKPOINT whose `snap_lsn + 1 >= tail first_lsn`. If
   it is not the newest one written, report `fell_back`. If none exists and the journal no
   longer starts at LSN 1, the result is `Corrupt`. *Valid* is decided in two steps: the walk
   checks the structure from the chunk headers (`chunk_count` chunks directly before the record,
   starting at `first_chunk_lsn`, contiguous offsets, `total_len`, no damaged chunk in the mirror
   range); then, newest candidate first, the snapshot is **read whole once** and every chunk's
   payload CRC, chunk header and the seeded CRC over the whole snapshot are checked. The first
   candidate that passes is chosen; a damaged one is skipped and the next older one is read
   (`snapshot_checked` in the recovery report: the snapshot bytes read for this). Older
   snapshots are never read.
6. **New epoch.** FLUSH (whatever was read is now durable), then write the superblock with
   `epoch + 1` and `durable_lsn = end`. The writer resumes at the first block boundary at or
   after the end. Recovery does not erase the tail.

Why the walk is safe without erasing the tail: the writer always resumes exactly where the
walk stopped, and always on a fresh block. The walk is deterministic, so the same bytes give
the same result. The epoch floor is what rejects a stale record of a crashed epoch that
happens to sit where the new chain continues with the expected LSN; the test
`stale_record_of_a_crashed_epoch_is_not_adopted` constructs exactly that case. Records from
older ring laps have smaller LSNs, and data from older formats fails the seeded CRCs.

`replay` then walks again from the chosen checkpoint's first chunk and delivers the snapshot
chunks in order. Next it walks from the segment containing `snap_lsn + 1` and delivers every
COMMIT up to the end; in this part snapshot chunks (the chosen one's, which lie after its
`snap_lsn`, and any later one's) are walked by header only. It re-verifies the CRC of every
record it delivers, and any difference from the scan is reported as `Corrupt` (a chunk that
changed after open is never handed out). `replay_next(max)` is the same walk one item at a time, resumable, with the
snapshot cut into pieces of at most `max` bytes: the Storage PD sends the replay frame by frame
as the ring has room and holds one record in memory, whatever the snapshot's size.

## Reading the journal once

A node's journal is mostly snapshots: two live ones (the newest and its fallback) and the tail
between them. K4 on the stand (12.11): 2.94 GB of journal for a 1.32 GiB view; recovery read the
whole journal with payload CRCs at open, then the snapshot once in the snapshot pass and once
more in the COMMIT pass (its chunks lie after its `snap_lsn`): about `4·S + 2·T` bytes for
snapshots of `S` and a tail of `T`, ~16 s of open on the stand. Now: the walk reads chunks by
header, open reads the chosen snapshot once to check it, replay reads it once to deliver it and
walks over its chunks by header in the COMMIT part — about `2·S + 2·T`, with no format change
(old journals open as before; the bytes on the media are the same).

Options weighed:

- **(a) Check while delivering, no check at open.** One read of the snapshot. But a snapshot found
  damaged in the middle of the replay has already been partly handed over, and the consumer (the
  guardian building its view) would have to drop it and start again from the fallback
  checkpoint: a reset in the replay protocol (Storage PD → guardian) and in the guardian. Not
  taken now; it is the next step (below).
- **(b) Verified-once marks** for sealed segments (like the keeper's `copy.NNNNNN.end`): a mark
  only says the bytes were good once. Rot after it is found during delivery, which needs the
  same reset as (a) or gives up the fallback. A format addition for no gain over (a).
- **(c) Taken: check the chosen snapshot at open, deliver it in a second read.** Every guarantee
  stays as it was (the same chain, the same choice of checkpoint, the same `fell_back`, mirror and
  header repair, epoch rules, explicit `Corrupt`), and nothing reaches the consumer before the
  snapshot is known good. The previous snapshot is not read at all unless the newest is damaged.

Measured (host, release, `examples/recovery.rs`: 2.8 GB journal, two 1350 MiB snapshots, 96 MiB
of commits, 64 MiB segments; Intel stand disk): open + replay **10.3 s → 5.9 s** with the page
cache dropped (`posix_fadvise(DONTNEED)`; open 9.5 → 5.5 s), **6.2 s → 1.1 s** from the page cache.
Bytes read 7.1 GB → 3.0 GB. On the stand (K4b disk: 2.94 GB journal, 946 MiB snapshot, h2, Intel
[KVM], medians per boot): open 17.2 s → 11.0 s, replay + view 19.2 s → 13.1 s, and 11.5 s with the
read-ahead below (929 of 946 MiB of the snapshot came from a prefetch); node up 47.0 s → 33.3 s.

**Reading ahead during the replay.** The Storage PD waits for a synchronous read by spinning, at a
higher priority than the guardian, so the replay's reads and the guardian's view rebuild used to
take turns. `BlockDevice::prefetch(lba, blocks)` is a hint (the default does nothing);
`Log::replay_prefetch` names the blocks of the next chunk record in the snapshot part, and the PD
calls it whenever it leaves the replay pump (the ring is full, the guardian works). The sDDF device
starts those reads without waiting and serves the next read from them; any other read, a write or
a flush drops them, so what a read sees never changes. The bytes and CRC checks are those of the
plain read.

What is left, for 8 GiB journals in ≤ 20 s: (1) the reset of (a) — the Storage PD checks while it
streams and on a damaged snapshot sends the guardian a `Reset` (drop the view, the replay starts
again from the fallback checkpoint); open then reads only headers and COMMITs, and the snapshot
once: `S + 2·T`; (2) a background re-check of the live snapshots (like the keeper's scrub at
50 MB/s) so rot is found before a crash rather than at one; (3) the evidence scan of step 4 reads
the rest of the end segment and, when the next segment has no valid header (a fresh disk), all of
it — up to two segments (128 MiB with 64 MiB segments), a constant per open.

## Checkpoints and segment reuse

`checkpoint(snap_lsn, view)` first checks that the whole checkpoint fits the ring. It then
appends the chunks and the CHECKPOINT record, flushes, and rewrites the superblock. The new
tail is the segment that holds **the previous checkpoint's** `snap_lsn + 1`. Everything older
is reused as the ring wraps. Two checkpoints therefore stay replayable, so a rotten newest
snapshot falls back to the one before (§13.6, "corrupt CHECKPOINT → previous"). The guardian
decides when to checkpoint (M1_SPEC: every 256 MiB or 10 min). `segments_used()` shows how full
the ring is.

A checkpoint can be **streamed** (a 22 MiB snapshot assembled and copied in a 64 MiB
heap): `checkpoint_begin(snap_lsn, total)` checks the room and refuses with `Full` before writing
anything; `checkpoint_data(piece)` takes the snapshot in pieces of any size and appends a
SNAP_CHUNK each time `chunk_size` bytes have gathered (the seeded CRC runs along);
`checkpoint_end()` appends the last chunk and the CHECKPOINT record, flushes and rewrites the
superblock. The records are byte for byte those of the whole-buffer `checkpoint` (which is now
begin + data + end; the test `streamed_checkpoints_write_the_bytes_the_old_writer_wrote` checks a
disk image against the one f386ca17 wrote). Between begin and end appends and flushes are
refused (`BadState`), so the chunks stay consecutive and the room checked at the start stays
enough. `checkpoint_abort()` drops an open checkpoint (a snapshot damaged in transit): the chunks
already appended — some may be on the disk — have no CHECKPOINT record and recovery ignores them,
exactly as after a power cut in the middle of a checkpoint; appends go on. Memory: one chunk plus
the log's pending batch.

### Room for a checkpoint (acceptance finding wgm3)

Because the previous checkpoint stays live until the new one is durable, the ring must hold
**two snapshots plus the tail between them** at the moment a checkpoint is written:
`checkpoint_fits(view_len)` says whether it would (same arithmetic as `checkpoint`, which
refuses with `Full` before writing anything — the log is intact, appends go on). With views of
`S` bytes and a tail of `T` the ring needs about `3·S + T` at the peak (previous snapshot, tail,
new snapshot), so a journal of `R` bytes carries views (data and the per-operation history the
guardian keeps in them) of roughly `R / 3`. Beyond that no checkpoint fits; the tail stays in
the journal (replay covers it) and the appends end in an explicit `Full` when every segment is
live — a refusal, not a device failure: the host answers `507 storage_full`, keeps serving
reads and takes writes again once there is room (a restore onto a larger journal, §14). Compaction
of the history is M6.

The sinks' policy (`uno-foundation-serve/src/logsink.rs` `policy_wants`, the Storage PD's
`want_checkpoint`) asks for a checkpoint when the usual thresholds pass **and** the estimated
snapshot (`last + since·1.25`) still fits, and early — when the free segments drop to about
1.5× what the checkpoint needs — while it still fits. After a restart the policy continues from
the journal: `since_checkpoint()` (bytes by ring position and records after the newest CHECKPOINT)
and `last_snapshot_len()` seed its counters, so a ring that was tight before the restart is
checkpointed on the first write, not after another threshold's worth of batches.

## The guardian's view: `BatchLog`

`uno-guardian-core::JournalSink` numbers batches densely (1, 2, 3, …). `BatchLog` (in
`src/sink.rs`) adds that numbering on top of record LSNs:

- Every COMMIT payload is `u64 batch_lsn` followed by the guardian's encoded batch.
- A checkpoint's view is `u64 last batch_lsn` followed by the guardian's snapshot.
- Replay checks that batch LSNs are dense, and continues numbering after the last one.

`checkpoint_upto(view, upto)` takes a view as of an older batch while newer batches are
already appended; `checkpoint_begin(upto, total)` / `checkpoint_data` / `checkpoint_end` /
`checkpoint_abort` are its streamed form (the 8-byte batch LSN is the start of the first chunk),
`replay_next(max)` the resumable form of `replay_with_snapshot`. A map from batch LSN to record LSN gives the snapshot's record LSN, and replay
skips the batches that are already inside the snapshot.

Host N (`uno-foundation-serve`, `FND_STORE=log:<path>`) flushes with
`prepare_flush` / `complete_flush`:

- Under the lock it takes the pending batch out as block writes, and the next record starts a
  fresh block.
- Without the lock it writes and `fdatasync`s through a second file handle, while appends
  continue.
- It then marks the batch durable. One batch is in flight at a time. If an internal flush
  happens meanwhile (a batch outgrew the mirror slot), its data is not counted as durable until
  the in-flight batch completes.

Checkpoints follow the store's `JournalSink::wants_checkpoint` policy. A checkpoint is taken
after `FND_CHECKPOINT_MIB` MiB or `FND_CHECKPOINT_BATCHES` batches, but no sooner than the last
snapshot's size, or when half the ring is live.

## Reading batches by LSN: `BatchReader`

The copy keeper (M1_SPEC §14) sometimes needs old batches again: it lost its disk, or it was
away longer than the sender's window. `BatchReader::read(dev, batch_lsn)` gives them from the
device of a live journal, through a second handle, without the writer's state and without
writing anything:

- `CommitReader` (in `src/log.rs`) reads the superblock, starts at the tail segment and walks
  with exactly the recovery rules above, yielding COMMIT payloads. It accepts what recovery
  would accept and nothing else.
- Concurrent writes look like an early end, never like wrong data. A record still being written
  fails its CRC. A segment that a checkpoint freed and the writer reused fails the LSN or `seq`
  checks. On an end the reader drops its cached blocks, or reopens if the superblock tail moved,
  and looks once more.
- Reads in increasing order cost one step of the walk each. A read at or behind the previous
  one starts a new walk from the tail.
- `NotYet`: past what is on the media now. `Gone { oldest }`: older than every batch still
  held (two checkpoints back, see above), so the caller must not expect it from this journal.

## Reading a snapshot back: `snapshot_read`

A keeper whose copy fell behind the journal is re-seeded with the view as of a checkpoint. The
guardian used to keep those bytes in its heap until the keeper had them, a second copy of the
whole view (review of 11.11, HIGH-1 (d)). The snapshot is on the media anyway, so it is read back
from there in pieces: `BatchLog::snapshot_read(upto, offset, max)` over `Log::snapshot_read`.
Nothing new is written and the format does not change: the reader walks the chunk records the
checkpoint wrote.

- **Which snapshots.** The newest checkpoint and the one before it, if this run wrote both.
  These are exactly the two whose chunks are live (see «Checkpoints and segment reuse»: checkpoint
  N+1 keeps everything from `snap_lsn(N) + 1`, which includes N's chunks; N+2 may free them). A
  checkpoint two behind is `Gone` even while its blocks happen to be intact, so a reader never
  depends on what the ring has not reused yet. After a reopen only the replayed checkpoint is
  known (`upto` is taken from its first 8 bytes during the replay).
- **The walk.** From the checkpoint's first chunk (`chunk_pos`, `first_chunk_lsn`, kept in memory
  since the checkpoint ended or recovery found it) with the recovery cursor: seeded header CRC,
  consecutive LSNs, epoch bounds. Each record must be a SNAP_CHUNK with a good payload CRC whose
  chunk header says this snapshot (`snap_lsn`, `total`) at the offset expected (`k × chunk_size`).
  Anything else is an error of the read (`Corrupt`), not of the journal: nothing was written, the
  caller starts over from a fresh checkpoint.
- **Offsets.** `BatchLog` hides the 8-byte batch LSN in front of the view: offset 0 is the
  view's first byte and `total` is the view's length. A piece ends at its chunk's end at the
  latest; an empty piece means the offset is at or past the end.
- **Cost.** Reads in increasing order cost one record each; a read behind the current chunk
  walks again from the first chunk. Memory: one record (≤ 1 MiB chunk plus headers), whatever the
  snapshot's size.
- **With the writer.** The chunks of a complete checkpoint were flushed by `checkpoint_end` and
  the blocks of a live segment are never rewritten, so appends, flushes and a prepared flush in
  flight may go on between reads (`a_snapshot_reads_back_in_pieces_while_the_journal_goes_on`).

## Running the checks

- `cargo test -p uno-store-log --features std`: the unit tests, a 400-run fault bench, and the
  fuzz entry points driven by a PRNG.
- `cargo run --release -p uno-store-log --features std --example faultbench -- 10000 [seed-hex]
  [flip%]`: the full §18 bench.
- `cargo run --release -p uno-store-log --features std --example perf`: latency, group commit
  and recovery speed.
- `cargo run --release -p uno-store-log --features std --example recovery -- make <file> 1350` then
  `… -- open <file>`: open + replay time and bytes read of a node-sized journal.
- `fuzz/`: cargo-fuzz targets `parse`, `recover` and `image`. They also build without
  cargo-fuzz, with libFuzzer flags on the pinned toolchain, the way `fuzz/run.sh` does at the
  repository root.
- `cargo check -p uno-store-log --target x86_64-unknown-none` (or `aarch64-unknown-none`): the
  `no_std` build.

## Limits and honest notes

- Unrecoverable damage is always an explicit `Corrupt`; the copy on the VPS (§14, Repl) is the
  remedy. One example is a flipped bit in an acknowledged COMMIT or CHECKPOINT header that is
  not in the last batch. A flipped bit in an old COMMIT before the newest checkpoint is also
  reported, even though replay would not need that COMMIT, because the walk must pass it.
- Two faults together, the last batch and its mirror slot both damaged, are not covered on one
  node. Likewise a segment header and the first record of its segment both damaged: the chain
  cannot enter the segment; the loss is explicit when a later batch in the segment carries an
  `ack_lsn` past the end (Recovery 4), silent only if that segment held nothing else that was
  acknowledged after — which the mirror covers when it was the last batch.
- The ring is a hard capacity for views + history: once a snapshot cannot fit (about a third
  of the ring, see «Room for a checkpoint»), writes are refused with `Full` until the node is
  restored onto a larger journal. The previous checkpoint's segments are never released early
  to make room (that would leave a rotten newest snapshot with no fallback).
- No encryption in M1; `key_id` and nonce are reserved.
