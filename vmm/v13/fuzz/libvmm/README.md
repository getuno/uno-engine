# libvmm virtio fuzzing (uno-vmm 8.1, target 3)

libFuzzer + ASan + UBSan harnesses for libvmm's virtio-blk and virtio-net as the cell VMM ships them:
x86_64, PCI transport, Microkit **debug** config (`CONFIG_DEBUG_BUILD`). In that config a failed libvmm or
sDDF `assert` traps the VMM, and the guest dies with it. So an assert that the guest or the server can
reach counts as a bug. `assert(expr)` is never compiled out in a way that drops side effects: a release
build turns it into `_unused(expr)`.

| File | What |
|---|---|
| `fuzz_blk.c` | mirrors `cell_disk.c`: one virtio-blk on the ring window of `manager/ring/uno_ring.h`, RO or RW from the first byte. Ops: BAR reads and writes, a driver (direct and indirect chains), descriptor rewrites, an honest server that checks every sDDF request, and a hostile server (any id, status or queue index). |
| `fuzz_net.c` | mirrors `cell_net.c`: virtio-net with `virtio_net_set_untrusted_server` on. Ops: RX and TX chains, notify, an honest server that checks every TX active and RX free descriptor, and a hostile server (any descriptor, any index). |
| `fuzz_common.[ch]`, `stub/microkit.h` | Stand-ins for Microkit, PCI, virq and `_assert_fail`. The `_assert_fail` stand-in ends the input; with `FUZZ_ASSERT_ABORT=1` it crashes instead. Also guest RAM, and the window with ASan-poisoned gaps. |
| `build.sh` | Builds in `uno-fuzz:1`; `uno-vmm-stand:1` has no libFuzzer runtime. Set `LIBVMM` to the libvmm tree with `v13/patches/libvmm` applied. |
| `run.sh` | Fuzzes (`run.sh blk -max_total_time=…`) or runs single inputs, at nice 15 with a 2 GB RSS limit. |
| `replay.sh` | Runs `regress/` and `seeds/` with asserts as crashes. Exits 0 only if every input passes. With `BIN=` set to a build of libvmm without 0006–0008, every regress input must fail. |
| `gen_seeds.py` | Writes `seeds/` and `regress/`. The comments in it give each input's story. |

Oracles, checked after every step:
- ASan/UBSan.
- A VMM assert.
- A timeout (a livelock).
- Every sDDF request lies inside the data region; RO never writes.
- A BAR access changes only the registers it names; a device-config read shows nothing past the config.
- The pinned pointers of the device never change.
- The window outside the queues and the data area is never touched.

## Findings (all in upstream libvmm, fixed by `v13/patches/libvmm/0006-0008`)

**10.11.2026:** 0008 was held back for a few hours: with it, every cell VMM with a disk lost PCI and the RTC. The
cause was the build, not 0008 (commit 788bff5): the cell VMM's own objects were not rebuilt when libvmm headers changed,
so `cell_disk.o` kept the old, smaller `struct virtio_blk_device` and libvmm's init wrote past it over the VMM's port
handlers. With the dependency fix, 0006–0008 are all applied again.

| | Who | What | Reproducer |
|---|---|---|---|
| F1 | guest → VMM read and write anywhere | virtio-blk device config: a 4-byte memcpy at any offset up to 0xfff into a 33-byte config. It reaches the request bookkeeping and its data-cell pointers. | `regress/blk/f1*` |
| F2 | guest → VMM memory corruption | `queue_sel` is unchecked on Q_ENABLE and on Q_SIZE read. Q_SIZE accepts 0 or any value. | `regress/*/f2*` |
| F3 | guest → its VMM livelocks | An unknown request type is never consumed. | `regress/blk/f3*` |
| F4 | guest → its VMM dies (NULL) | Rings, the descriptor table or buffers lie outside RAM; a kick before setup; a notify of a queue that does not exist. | `regress/*/f4*` |
| F5 | guest → its VMM traps (assert) | A bad chain, no body, a body that is not whole sectors, a flush with a body, data outside RAM (TOCTOU too), or a reset with requests at the server. | `regress/blk/f5*` |
| F6 | server → the VMM traps (assert) | An answer for a held-back or never-used id; a request queue made to look full. | `regress/blk/f6*` |
