# fnd-log — the channel between the Guardian and the Storage PD

M1_SPEC §13.3. Code: `src/proto.rs` (rings, frames, messages), `src/pd.rs` (the Storage side),
`src/link.rs` (the Guardian side: `GuardianLink`, `LinkSink` = `JournalSink` over the channel),
`foundation/nvme/fnd_guardian_test.c` (a C Guardian: the same protocol from C). Wire-tested by
`src/tests.rs` (every frame through a ring, the largest frame, a full ring, wrap-around) and on the
seL4 stand (`crates/uno-storage-pd-microkit/GLUE.md`).

## 1. Transport: two rings and two notifications

Two single-producer single-consumer byte rings in shared memory: **down** (Guardian → Storage) and
**up** (Storage → Guardian). Each ring region is:

| offset | field | meaning |
|---|---|---|
| 0 | `u32 head` | bytes consumed, free-running (wraps at 2^32) |
| 4 | `u32 tail` | bytes produced, free-running |
| 8 | `u32 size` | data bytes, a power of two ≥ 4 KiB |
| 12 | `u32 magic` | `"FNDR"` little-endian; written last by whoever formats the ring |
| 16…63 | | reserved, zero |
| 64 | data | `size` bytes; frames are written contiguously modulo `size` (a frame may wrap) |

The **Storage PD formats both rings** (`Ring::init`) in its `init`; the Guardian **attaches**
(`Ring::attach`: magic and a sane `size`). On Microkit the region is one page larger than the ring
so the header is outside the power-of-two data area (`GLUE.md`: `fnd_ring_size` is the region, the
ring is `region − 4 KiB`).

A **frame** is `u32 len · u8 type · payload (len − 1 bytes)`, little-endian. `len ≥ 1`. A frame is
at most `size / 2` (so a frame always fits an empty ring and the sender can tell "no room now" from
"never fits"). Producer: write the frame, then a **release** store of `tail`. Consumer: **acquire**
load of `tail`, read, then a **release** store of `head`. Free space is `size − (tail − head)`.

The largest **batch** is the smaller of the journal's record (`ReplayEnd`'s `max_batch`) and
`size / 2 − 22`: the frame that carries a batch with the most around it is `ReadBatch` (length word,
type, `u64 lsn · u8 status · u64 oldest`), and a batch the journal took must also replay (`Batch`)
and read back. The cell system's rings are 4 MiB each (`foundation/nvme/meta.py`): a batch
up to 2 MiB − 22 bytes, so the journal's record (M1_SPEC mirror slot, 2 093 008 bytes) is the bound.

After writing one or more frames a side **notifies** the other (Microkit channel, the same id at
both ends; natively a function call). Notifications carry no data and may be merged: a side woken
up drains everything it can read. The Storage also notifies after it *consumed* frames from the
down ring, so a Guardian waiting for room gets a wake-up (without it a full down ring stalled the
Guardian on the stand).

A ring or frame that is impossible (indices past `size`, `len` = 0 or > `size / 2`, a known type
with a bad payload, an unknown type) is a **protocol error**: the Storage answers `Error
{E_PROTOCOL}` and stops; the Guardian treats it as a failed storage.

## 2. Messages

All integers little-endian. `lsn`, `upto`, `last`, `durable` are batch numbers (`u64`): the
Guardian numbers its commits densely from 1; `0` means "none".

### Down (Guardian → Storage)

| type | name | payload | meaning |
|---|---|---|---|
| 1 | `Hello` | — | start: answer with the replay (§3). Sent once per Guardian start; a second `Hello` is a protocol error |
| 2 | `Append` | `u64 lsn · batch bytes` | one commit; `lsn` must be the last batch's + 1 |
| 3 | `Flush` | `u64 lsn` | answer `Durable` once every batch `≤ lsn` is on the device |
| 4 | `CkptBegin` | `u64 upto · u64 total` | a snapshot of the view as of batch `upto`, `total` bytes follow |
| 5 | `CkptData` | bytes | a piece of the snapshot, in order |
| 6 | `CkptEnd` | `u32 crc32c` | CRC-32C of the whole snapshot; write it and answer `Checkpointed` |
| 7 | `Read` | `u64 lsn` | batch `lsn` read back from the device; answered with `ReadBatch` (§6) |
| 8 | `ReadSnap` | `u64 upto · u64 offset · u32 max` | up to `max` bytes at `offset` of the view written by the checkpoint as of `upto`, read back from the device; answered with `SnapPiece` (§6) |

### Up (Storage → Guardian)

| type | name | payload | meaning |
|---|---|---|---|
| 0x81 | `SnapBegin` | `u64 upto · u64 total` | the replay starts with a snapshot as of `upto` |
| 0x82 | `SnapData` | bytes | a piece of it, at most `snap_chunk` bytes (a system parameter) |
| 0x83 | `Batch` | `u64 lsn · batch bytes` | a replayed batch after the snapshot, ascending |
| 0x84 | `ReplayEnd` | `u64 last · u64 durable · u64 max_batch · u64 journal` | replay done; `last` = `durable` after a recovery; `max_batch`: the largest batch the journal takes; `journal`: the ring's bytes (segments × segment size), for the Guardian's data ceiling (a view of at most a quarter of it, docs/M6_LITE.md). Older Storage PDs send 16 or 24 bytes: the missing fields read 0 (unknown) |
| 0x85 | `Durable` | `u64 lsn · u8 want_checkpoint` | every batch `≤ lsn` is durable; `want_checkpoint` ≠ 0: the Storage asks for a checkpoint (§4) |
| 0x86 | `Checkpointed` | `u64 upto` | the snapshot as of `upto` is on the device; the journal may reclaim what precedes it |
| 0x88 | `CkptRefused` | `u64 upto` | the snapshot as of `upto` was not written: no room in the journal (nothing changed; the tail replays); the Guardian goes on appending until `E_FULL` |
| 0x87 | `Error` | `u16 code · u64 lsn · utf-8 msg` | the Storage failed and takes no more writes (§5) |
| 0x89 | `ReadBatch` | `u64 lsn · u8 status · u64 oldest · batch bytes` | the answer to `Read`: `status` 0 found, 1 not yet (not on the device; inside a checkpoint or the replay), 2 gone (a checkpoint freed it; `oldest` = the first batch still held) |
| 0x8A | `SnapPiece` | `u64 upto · u64 offset · u8 status · u64 total · bytes` | the answer to `ReadSnap`: `status` 0 found (`total` = the view's length; the bytes at `offset`, empty at or past the end, possibly fewer than asked), 1 not yet (inside a checkpoint or the replay: ask again), 2 gone (no live checkpoint as of `upto`, or the device could not be read) |

## 3. Session

```
Guardian                             Storage
  Hello ───────────────────────────▶
        ◀─── SnapBegin, SnapData…        (only if a checkpoint exists)
        ◀─── Batch(lsn)…                 (ascending, after the snapshot)
        ◀─── ReplayEnd{last, durable}
  Append(last+1), Append(last+2) …▶      (buffered in memory by the Storage)
  Flush(last+2) ───────────────────▶
        ◀─── Durable{last+2, want}       (one FLUSH on the device for all of them)
  CkptBegin/CkptData…/CkptEnd ─────▶     (when `want`, or by the Guardian's own policy)
        ◀─── Checkpointed{upto}
```

- **Replay** is exactly what the device holds: the newest complete checkpoint (if any) and every
  batch after it that was durable or at least complete on the device (a torn tail is cut by
  `uno-store-log`'s recovery, never replayed in part). The Guardian rebuilds its view from the
  snapshot and the batches, then continues from `last + 1`. The Storage reads the replay from the
  device as the up ring has room (it never holds the snapshot in memory) and does not read the
  down ring until `ReplayEnd` is sent: frames sent before it wait in the ring.
- **Append** does not touch the device: the Storage keeps the batch in the log's pending block.
  An `lsn` that is not `last + 1` is a protocol error.
- **Flush** starts a *flight*: the pending batches are written, then one device FLUSH; when it
  completes, one `Durable`. Appends and flushes that arrive meanwhile join the next flight (group
  commit). The Guardian may have several `Flush`es outstanding; `Durable` is cumulative, so one
  answer may cover several.
- **Checkpoint**: the Guardian streams a snapshot of its view as of `upto` (`upto ≤ durable` is
  required: a snapshot of unflushed state could outlive the batches it contains). The Storage
  finishes the flight out (if any) at `CkptBegin`, writes the snapshot to the device as the
  `CkptData` frames arrive (in chunk records, the same bytes as a whole-buffer write; memory: one
  chunk), starts no flight until `CkptEnd`, then writes the CHECKPOINT record and answers
  `Checkpointed`; from then on the journal may reuse the segments before it. A checkpoint with a
  wrong `crc32c` or `total` is a protocol error; the chunks already written have no CHECKPOINT
  record and recovery ignores them (as after a power cut in the middle of a checkpoint).
- A checkpoint that does not fit — the journal must hold the previous snapshot until the new one is
  complete — is `Error{E_FULL}` (sticky): the partition is too small for the view (M1_SPEC §13.7:
  the view holds the whole history). Seen on the stand's 14 MiB partition at a 22k-entry view.
- Frames of one kind never overtake each other; the Guardian may interleave `Append`s and
  `Flush`es with a checkpoint stream: the Storage keeps such `Append`s in memory and appends them
  after `CkptEnd` (the checkpoint's records must follow each other on the device), up to
  `DEFERRED_MAX` (4 MiB) of them — more is a protocol error. The Guardians in the tree do not
  interleave: `LinkSink` holds its lock from `CkptBegin` to `Checkpointed`.

## 4. The two policies

The **limit** is the Storage's: the journal is a ring of segments on a partition of fixed size.
The **policy** is the Guardian's: it decides when to checkpoint and what the snapshot is. The
Storage only *asks*: `Durable.want_checkpoint` is set when, since the last checkpoint, more than
`ckpt_bytes` (but not less than the last snapshot's size) or `ckpt_batches` were appended, or half
the ring is live. A Guardian that ignores the request eventually gets `Error{E_FULL}` on an
`Append` — seen on the stand on 23.10 with a test Guardian that checkpointed only at generation
ends (a generation and a half of journal, 14 MiB, with no reclaim).

`ckpt_bytes`, `ckpt_batches`, `snap_chunk`, the geometry of a blank partition and whether a blank
partition may be formatted at all are **system parameters**, not code: on seL4 the metaprogram
writes them into the PD (`.fnd_storage_config`, `GLUE.md`); on host N they come from
`FND_CHECKPOINT_MIB` / `FND_CHECKPOINT_BATCHES`.

## 5. Failure

The Storage never retries silently (M1_SPEC §13.5). Any of these makes it **failed**: one `Error`
frame, then every later frame of the Guardian is answered with the same `Error`, nothing is
written any more. The Guardian's `JournalSink` surfaces it as a store error; the operator decides.

| code | name | when |
|---|---|---|
| 1 | `E_STORAGE_FAILED` | a device error (a WRITE/FLUSH/READ answered with an error, or refused), or the log refused an operation |
| 2 | `E_PROTOCOL` | an impossible ring or frame, an `Append` out of sequence, a second `Hello`, a bad checkpoint stream |
| 3 | `E_CORRUPT` | the journal did not open at start: damaged, or blank when the system says "never format" — the Guardian gets this `Error` in answer to `Hello` |
| 4 | `E_FULL` | the journal has no room for the `Append` (no checkpoint reclaimed anything) |

`lsn` in `Error` is the batch the failure is attributed to (0 if none), `msg` a short text for the log.

A **power cut** at any point is not a failure: the next boot replays a prefix of what was durable
plus whatever complete batches made it to the device (`uno-store-log`'s recovery; `pdbench`
10 000 runs with cuts, bit flips and device errors; the seL4 stand with cuts mid-append).

## 6. Reading back

Two requests read the journal without changing it; both are answered in order with the other
frames, after the writes in flight (the Storage finishes its flight first), and neither can fail
the Storage: a device error on a read is answered `gone`.

- **`Read { lsn }` → `ReadBatch`**: the copy keeper's catch-up takes old batches from
  the node's journal instead of a re-seed.
- **`ReadSnap { upto, offset, max }` → `SnapPiece`** (review of 11.11, HIGH-1 (d)): a re-seed of
  the keeper is the view as of a checkpoint. The Guardian used to keep those bytes in its heap
  until the keeper had them — a second copy of the whole view. Now it only hashes the view while
  the checkpoint is streamed down, and then asks for it back in pieces as the tunnel to the keeper
  drains. The journal keeps the snapshots of the newest checkpoint and the one before it
  (`uno-store-log` FORMAT.md «Reading a snapshot back»); a seed slower than two checkpoints gets
  `gone` and starts over from a fresh checkpoint. A piece is at most `max` bytes, at most what the
  up ring's frame carries (`size / 2 − 30`), and ends at the journal's chunk; the Guardian asks
  again from where it ended. The Storage's memory for it: one chunk record and the piece.

**Versions.** The Guardian and the Storage PD are built from one tree into one image, and the
Guardian in the tree sends `ReadSnap` only for a seed. A Storage PD from before this frame treats
it as an unknown type (a protocol error, §1), exactly as an older Storage PD treats `Read`:
the two PDs are not mixed across this change. The frames before it are unchanged, the journal's
on-disk format is unchanged (a disk written by an older image reads back the same way).
