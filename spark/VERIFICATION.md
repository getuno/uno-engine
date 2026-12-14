<!--
SPDX-FileCopyrightText: 2026 Uno
SPDX-License-Identifier: GPL-3.0-or-later
-->
# Spark: what is proved, what is tested

This file lists the boundaries of Spark where a bug could break isolation between tenants, leak a secret,
let a cell reach an address it must not reach, or crash a shared part of the node. For each one it says
what is checked, with which tool, within which bounds, and how to run the check yourself.

> **Read this first.** Most of Spark is **tested**, not proved. Parts of the walls pass a bounded model
> checker (CBMC or Kani), each within the bounds and assumptions stated for it below: the network PD's C
> code (B6), the outbound address filter (B4), the rings between PDs (B3), parts of the HTTP entry parser
> (B1, B2), the wire protocol's readers (B7), the DNS name reader (B8), the cell manager's CPU, memory,
> artifact-store and KV accounting (B9), and two small functions of the Guardian. Most bounds are small (a
> few dozen input bytes). Several proofs replace a library call (postcard, `BTreeMap`, string search) with a
> stated specification or model; each one is named below. Some harnesses did not fit the machines we ran
> them on: they are listed as `did_not_fit`, not as proved.
> None of this is a proof of the node. seL4's machine-checked proofs do not cover the kernel
> configuration Spark runs on x86-64, nor our kernel patches (see [Out of scope](#out-of-scope)). Do not
> read this file as a claim that the x86-64 build is formally verified.

All paths and commands are relative to this folder (`spark/`). The numbers were measured on 2026-12-10 and
2026-12-11. Each model-checking run was made on an earlier commit of our internal tree; every file it reads
(the harness and the code it checks) is byte-identical in the tree this file was published with.

## Status words

| Status | Meaning |
|---|---|
| `proved` | A bounded model checker (CBMC or Kani) checked every input within the stated bounds, under the stated assumptions, and found 0 failed checks. We ran it on this tree. It is not an unbounded proof (as in Lean or Isabelle). |
| `tested` | Property tests (`proptest`), unit and integration tests, Miri, fuzzing. They run many concrete inputs, including hostile ones. They are not proofs over all inputs. |
| `planned` | A bounded model-checking harness is scoped for this boundary but is not in this tree. |
| `not_run` | A harness is in this tree but we did not run it for this file. Not counted as `proved`. No row uses it today. |
| `did_not_fit` | A harness is in this tree, but the model checker ran out of memory, or did not finish in the time stated, on the machine stated. Not counted as `proved`. |

## Which code is checked

Spark splits a node into two kinds of code.

- **Walls**: small code at a boundary. A bug here can break isolation, leak a secret, open a path to the
  internal network, or crash a protection domain (PD) that other tenants share:
  - the HTTP entry parser (`edge/core`);
  - the shared-memory rings and message gates between PDs (`crates/spark-bmsg`);
  - the outbound address filter, secret substitution, DNS and the HTTP client parser (`fetch/core`);
  - the C network PD that owns the NIC (`netlog/proto.c`) and the build tool that writes its address
    rules (`netlog/netcfg.py`);
  - the wire framing and resource limits (`crates/spark-proto`);
  - the cell manager's accounting of each cell's CPU time, memory and stored artifacts (`cell-system/manager`);
  - the Guardian's rights checks (`crates/uno-guardian-core`);
  - the signed-time client (`crates/uno-roughtime`).
- **Contents**: user code and the language runtimes inside cells (Wasmtime, the JavaScript and Python
  interpreters, compiled guest modules). This code is large, changes often and is treated as untrusted. The
  walls contain it: a separate seL4 PD per cell, fixed memory, a CPU budget the kernel enforces, no direct
  sockets.

The checks below are on the walls. The contents are not checked.

## Boundaries

| ID | Code | What is checked | Status |
|---|---|---|---|
| **B1** | `edge/core/src/http.rs`: `parse`, `parse_head`, `parse_from`, `te_refused`, `to_https` | The HTTP/1.1 request head parser at the TLS entry. No panic and the same answer twice on any input up to 8 KiB. Request smuggling is refused: `Content-Length` with `Transfer-Encoding`, two `Content-Length`, `Transfer-Encoding` outside HTTP/1.1, two `Host`, a `Host` that is only a port (all `400`); a coding before `chunked` that the edge does not decode (`501`). Parsing in pieces (`parse_from`) gives the same result as parsing the whole head. The redirect `to_https` writes one header block and cannot be made to inject a header. | `tested`. Kani `proved` (small bounds): where the head ends, parsing in two pieces, the `Transfer-Encoding` decision. Kani `did_not_fit`: the request head as a whole (two `Host`, two `Content-Length`, `Host` of only a port); each header line on its own is checked, the whole is not resolved. See [Kani and CBMC details](#kani-and-cbmc-details). |
| **B2** | `edge/core/src/http.rs`: `Chunked::feed`, `field_ok`, `hop_by_hop`, `response_head_open`, `chunk_prefix` | The chunked body decoder and the response head writer. Body, framing and trailer limits hold on any input up to 8 KiB. `Done` and `Bad` are final. The result does not depend on how the input is cut (1-byte pieces, empty pieces, `Chunk::Full` pauses). Hop-by-hop headers are removed. No response splitting. | `tested`. Kani `proved` (small bounds) for `Chunked::feed`: limits and a two-piece cut. The response head writer: no harness. See [Kani and CBMC details](#kani-and-cbmc-details). |
| **B3** | `crates/spark-bmsg/src/lib.rs`: `Writer`/`Reader`, `MsgHdr`, `OpenOut`/`OpenIn`, `StreamCredit`, `whole`, `stream_piece`, `chain_decode`, `Assembler` | The shared-memory rings between PDs behave as a `VecDeque` model under split writes, wrap-around, wake flags, `reset` and `new_at_tail`. A hostile peer that writes any `wpos`, `rpos` or `MsgHdr.len` causes no out-of-bounds access and no panic. `MsgHdr` encodes and decodes one to one. Length and kind gates hold for every PD direction. Stream credit stays in step on both sides. `Assembler` does not depend on how input is cut. Miri checks the ring code for undefined behaviour. | `tested`. Kani `proved` for the rings under a hostile peer (a 128-byte ring), `MsgHdr` and the gates (every header). See [Kani and CBMC details](#kani-and-cbmc-details). |
| **B4** | `fetch/core/src/ip_rules.rs`, `guard.rs`: `v4_public`, `ip_is_public`, `canonical_ip`, `DenyNet`, `Guard` (the gateway keeps a copy in `crates/spark-gw/src/ip_rules.rs`, byte-identical to `fetch/core/src/ip_rules.rs`) | The outbound address filter. IPv4 is public only outside the RFC 6890 blocks (private, loopback, link-local and cloud metadata, shared, documentation, multicast, reserved). IPv6 is public only inside `2000::/3` and outside `2001::/23`, `2001:db8::/32` and `3fff::/20`. An IPv6 address that carries IPv4 (mapped `::ffff:0:0/96`, SIIT `::ffff:0:0:0/96`, NAT64 `64:ff9b::/96`, 6to4 `2002::/16`) is judged by that IPv4 address. Each rule is compared with a CIDR table written apart from the code. A deny entry matches every spelling of its address in a URL. Ports outside the allowed set are refused. | `proved` (Kani, every IPv4 and IPv6 address, no bounds on the address) and `tested`. See [Kani and CBMC details](#kani-and-cbmc-details). |
| **B5** | `fetch/core/src/secrets.rs`: `host_allowed`, `prepare`, `prepare_head`, `prepare_system`, `BodyScan` | Secret substitution. `host_allowed` matches exact and wildcard hosts with no apex, suffix or empty-label bypass. `prepare` keeps the origin and removes hop-by-hop headers. System secrets stay apart from app secrets. `BodyScan` refuses a placeholder for a host the secret is not for (`ErrCode::Denied`), however the body is cut, also inside the placeholder and in 1-byte pieces. | `tested`. Kani: `planned`. |
| **B6** | `netlog/proto.c`: `nl_fetch_dst_ok`, `nl_fetch_time_slot`, `nl_inet_checksum`, `nl_fetch_tx`, `nl_rx` | The C network PD, the only PD that touches the NIC. No out-of-bounds access, no invalid pointer, no signed or pointer overflow, no division by zero, no undefined shift, all loops fully unwound: on every Ethernet frame of 0 to 1514 bytes (`nl_rx`) and every IPv4 packet of 0 to 1500 bytes (`nl_fetch_tx`). The outbound address rule over all 2^32 IPv4 addresses and 2^16 ports. At most one of the forward, entry and fetch paths takes a frame. Inbound TCP for fetch comes only from an allowed public source and port. **Only the configuration `fetch_ndev == 0`** (no test-only fetch destinations, as in every default build). | `proved` within the bounds and assumptions in [B6 details](#b6-details). |
| **B6 config** | `netlog/netcfg.py` | The build tool that writes netlog's address rules uses the same public-IPv4 rule as `proto.c` and `fetch/core`, so a build cannot pin a time server the node would refuse. | `tested` |
| **B7** | `crates/spark-proto/src/lib.rs`, `src/cont.rs`: `frame_len`, `decode`, `encode`, bounded lists, `json_cost`/`json_depth`, `Assembly`, `has_cap`, `request_bearer` | Wire framing and resource limits. No panic and the same answer twice on any input up to 4 KiB. `Frame` round trip and back-to-back frames. Lists over their limit (`MAX_PAIRS`, `EDGE_LOG_LINES`, `SYNC_HELD_MAX`) and forged length prefixes are refused without a large allocation. JSON cost and depth limits. `Assembly` stays bounded under hostile sequences. `has_cap` matches whole words only. | `tested`. Kani `proved` (small bounds): `cell::done_head` on any cell bytes and on a real `Done`, `frame_len`/`decode`, `cell::fetch_call`, `request_bearer` for a head in postcard form and in JSON form, `Assembly`, the cell input encoders. See [Kani and CBMC details](#kani-and-cbmc-details). |
| **B8** | `fetch/core/src/dns.rs`: `norm`, `query_packet`, `parse_answer`, `Resolver`; `fetch/core/src/http.rs`: `RespParser`, `request_head`, `is_token`, `value_ok` | The DNS stub resolver and the HTTP/1.1 response parser. No panic and the same answer twice on any input up to 4 KiB (DNS) and 8 KiB (HTTP). CNAME chains (at most 8) and compression-pointer loops end. `MAX_ADDRS` and `inflight_max` hold. `RespParser` gives the same result on the whole input, cut anywhere, cut into single bytes, or streamed. Chunked framing and `max_body` hold. Two different `Content-Length` values and more than 16 interim `1xx` answers are refused. A body that ends at connection close needs a clean close. Request heads hold no CR, LF or NUL. | `tested`. Kani `proved` for `read_name` (packets up to 4 bytes) and for `parse_answer` (packets up to 64 bytes, proved in parts). `RespParser`: no harness. See [Kani and CBMC details](#kani-and-cbmc-details). |
| **B9** | `cell-system/manager/engine.c`: `eng_cell_begin`, `eng_cell_run`, `cell_fault`, `retarget`, `over_backstop`, `blk_take`, `obj_new`, `cell_destroy`; `region.h`: `rgn_frames`, `rgn_pick`, `rgn_fresh_fits`, `rgn_free_frames`; `src/cellmsg.rs`: `kv_gate` | The cell manager against a hostile cell. CPU: a cell's CPU count is exactly what the kernel reported for that cell, and a cell is stopped for CPU no later than the first kernel event after it is over its limit plus the allowed slack; it cannot charge its CPU to another cell. Memory: a cell never holds more 64 KiB blocks than its quota, and every block is in exactly one place (the free pool or one cell), so no block is shared, lost or freed twice. Artifact store: a live or loading region is never handed to a new artifact, and a reused region is large enough. KV: a call takes no more operations than its account's grant. | CBMC `proved` for CPU, memory and the artifact store, with the seL4 kernel replaced by a model that may answer anything. Kani `proved` for `kv_gate`, with `BTreeMap` replaced by a model. See [Kani and CBMC details](#kani-and-cbmc-details). |
| **Guardian** | `crates/uno-guardian-core/src/proofs.rs` | `ticket_errors_never_pass`: every `TicketError` maps to `403` or `503`, never to a status that lets a request through; `503` only for `Unavailable`. `names_cannot_split_a_key`: a valid space, table or row name is never empty and never holds `/`, so a store key cannot be read as another tenant's or table's key. | `proved` (Kani, bounds in [Guardian details](#guardian-details)). |
| **Roughtime** | `crates/uno-roughtime/src/wire.rs`, `src/agree.rs` | The node's signed-time client. Recorded answers from four public servers verify. Every single flipped bit and every cut of a recorded answer is refused. Random answers never panic and never verify. A server that lies in any field is refused. Agreement outvotes one liar and refuses a split vote. A draft-11 answer whose version field is not exactly 4 bytes is refused (this used to panic). | `tested`. No property suite, fuzz target or Kani harness for it in this tree yet. |

## Results on this tree

Measured on 2026-12-10. Linux x86-64, Rust 1.99.0 (pinned in `rust-toolchain.toml`).

Property tests pick a new random seed on every run. After the counts below, we ran each property suite
(`b3`, `b4`, `b5`, `b7`, `b8`, `b12`) 20 more times: no failure.

| Check | Command (from `spark/`) | Result |
|---|---|---|
| B1, B2 properties | `cd edge/core && cargo test --test b12_proptest` | 11/11: 10 properties × 512 cases (5,120 cases) and 1 regression test |
| `edge/core` whole suite | `cd edge/core && cargo test` | 129 passed, 1 ignored (a heap measurement, run with `--ignored`). The `cells` tests take about 4 minutes and about 11 GB of memory. |
| B3 properties and tests | `cargo test -p spark-bmsg` | 42/42 (`b3_proptest` 11 properties × 512 cases) |
| B3 with all features | `cargo test -p spark-bmsg --all-features` | 78/78 (`b3_proptest` 13 properties) |
| B3 under Miri | `cargo +nightly miri test -p spark-bmsg --test b3_proptest --test golden_wire --test ring_golden` | 16/16 (`b3_proptest` 11, `golden_wire` 3, `ring_golden` 2), no undefined behaviour reported |
| B4 properties | `cd fetch/core && cargo test --test b4_proptest` | 16/16: 13 properties (27,648 cases) and 3 table tests |
| B5 properties | `cd fetch/core && cargo test --test b5_proptest` | 13/13: 13 properties (5,376 cases) |
| B8 properties | `cd fetch/core && cargo test --test b8_proptest` | 10/10: 9 properties × 512 cases (4,608 cases) and 1 regression test |
| `fetch/core` whole suite | `cd fetch/core && cargo test` | 133/133 |
| B4, gateway copy | `cargo test -p spark-gw --lib fetch::` | 10/10 (the gateway's unit tests of its copy of the filter) |
| B6 | `netlog/cbmc/run.sh` | 4/4 harnesses, 13,289/13,289 checks, 0 failed (CBMC 6.11.0, about 1.5 minutes) |
| B6 host tests, B6 config | `make -C netlog test` | `test_netlog.c` (ASan and UBSan): 1,317,960 checks, 0 failed, including 3,000,000 random and mutated frames. `test_netcfg.py`: 21/21. `test_machine.py`: 25/25 |
| B7 | `cargo test -p spark-proto` | 83 passed, 1 ignored (a stack measurement, run with `--ignored`); `b7_proptest` 13 properties, 6,144 cases |
| B7 with `std` | `cargo test -p spark-proto --features std` | 83 passed, 1 ignored |
| Guardian | `cargo kani -p uno-guardian-core --harness proofs::ticket_errors_never_pass`<br>`cargo kani -p uno-guardian-core --harness proofs::names_cannot_split_a_key` | 2/2 harnesses, 0 failed: `ticket_errors_never_pass` 86 checks, `names_cannot_split_a_key` 2,646 checks (Kani 0.68.0) |
| Guardian unit tests | `cargo test -p uno-guardian-core --lib` | 36/36 |
| B4 (Kani) | see [B4](#b4-the-outbound-address-filter) | 6/6 harnesses, 0 failed (983 checks) |
| B3 (Kani) | see [B3](#b3-the-rings-between-pds) | 9/9 harnesses, 0 failed (4,879 checks) |
| B1, B2 (Kani) | see [B1, B2](#b1-b2-the-http-entry) | 27/27 harnesses, 0 failed |
| B7 (Kani) | see [B7](#b7-the-wire-protocol) | 9/9 harnesses, 0 failed (16,636 checks) |
| B8 (Kani) | see [B8](#b8-the-dns-name-reader) | 2/2 harnesses, 0 failed (648 checks) |
| B9 (CBMC) | see [B9](#b9-the-cell-manager) | 4/4 harnesses, 0 failed (3,809 checks) |
| B9 (Kani) | see [B9](#b9-the-cell-manager) | 4/4 harnesses, 0 failed (3,140 checks) |
| Roughtime | `cargo test -p uno-roughtime` | 12/12 (1 unit test, 11 in `tests/verify.rs`) |

What you need:

- Rust: `rustup` installs the pinned toolchain on first use. `proptest` and the other test dependencies come
  from crates.io on the first build.
- Miri: `rustup +nightly component add miri`. Under Miri `b3_proptest` runs 8 cases per property, not 512.
- CBMC 6.11.0 with `cbmc`, `goto-cc` and `goto-instrument` on `PATH`, or `CBMC_BIN=<dir> netlog/cbmc/run.sh`.
  The Kani 0.68.0 bundle ships them in `~/.kani/kani-0.68.0/bin`.
- Kani 0.68.0: `cargo install --locked kani-verifier && cargo kani setup`. Most Kani and CBMC harnesses
  below fit 4 GB of memory and run in seconds to a few minutes each. The rows marked "32 GB machine" need
  up to 14 GB and up to 45 minutes each.
- `make -C netlog test`: a C compiler with AddressSanitizer and UndefinedBehaviorSanitizer, and `python3`.

The fuzz targets are listed in [`fuzz/README.md`](fuzz/README.md): `edge/core/fuzz` (B1, B2),
`fetch/core/fuzz` (B5, B8), `netlog/fuzz` (B6). Fuzzing finds bugs; it proves nothing, and no fuzz result is
counted in the table above.

## What the checks found

- B1: `Host: :80` passed the character check and became an empty host, so `to_https` sent
  `Location: https:///`. It is now a `400`. Regression test: `host_with_only_a_port_is_refused`.
- B4: the IPv6 rule was a blocklist, and SIIT (`::ffff:0:a.b.c.d`) was not unwrapped, so private and
  metadata IPv4 addresses and some reserved IPv6 ranges passed the filter. On the gateway they reached a
  socket; the node's network stack is IPv4-only and could not dial them. The rule is now the allowlist
  described above, in the node and the gateway, fixed together with `b4_proptest`.
- B6 config: `netcfg.py` used Python's `is_global`, which calls multicast and `192.0.0.9`/`192.0.0.10`
  public; netlog refuses them. It now uses netlog's rule.
- B8: one property claimed `dns::norm` is idempotent. It is not, by design: it drops one trailing dot. The
  property was wrong, not the code. Regression test: `norm_drops_one_trailing_dot_only`.
- The Kani and CBMC proofs of 2026-12-11 (B1, B2, B3, B4, B7, B8, B9) found no bug in the checked code.
- Roughtime: a draft-11 answer with an empty version field panicked before its signature was checked. Found
  by fuzzing. Regression test: `draft11_empty_or_oversized_ver_does_not_panic`.

## B6 details

`netlog/cbmc/run.sh` runs CBMC with `--slice-formula --bounds-check --pointer-check --pointer-overflow-check
--signed-overflow-check --div-by-zero-check --undefined-shift-check --unwinding-assertions`.

| Harness | Function | Inputs | Unwind | Checks |
|---|---|---|---|---|
| `harness_nl_fetch_dst_ok.c` | `nl_fetch_dst_ok`, `nl_fetch_time_slot` | every IPv4 address and port | 20 | 3,187, 0 failed |
| `harness_checksum.c` | `nl_inet_checksum` (the real one) | every length 0 to 1514, buffer of exactly that size | 760 | 2,737, 0 failed |
| `harness_nl_fetch_tx.c` | `nl_fetch_tx` | IPv4 packets of 0 to 1500 bytes, `fetch_ndev == 0` | 20 | 4,218, 0 failed |
| `harness_nl_rx.c` | `nl_rx` | Ethernet frames of 0 to 1514 bytes, `fetch_ndev == 0` | 20 | 3,147, 0 failed |

Assumptions and limits:

1. `hmac_sha256*` and `ct_equal` are replaced by `netlog/cbmc/sha256_stub.c`. The stub checks that every
   pointer and length is valid, fills outputs with arbitrary bytes, and lets `ct_equal` return either
   answer. So CBMC explores both the failed and the passed authentication paths. The HMAC itself is not
   checked here (`make -C netlog test` checks it against the NIST and RFC 4231 vectors).
2. In `harness_nl_rx.c`, `nl_inet_checksum` is replaced (with `goto-instrument`) by a stub that checks its
   buffer is readable and returns an arbitrary value. The real function is checked on its own in
   `harness_checksum.c`.
3. `nl_rx` accepts frames up to 1518 bytes (`NL_FRAME_MAX + 4`, room for a frame check sequence). The
   harness covers 0 to 1514 bytes. Frames of 1515 to 1518 bytes are not covered.
4. Only `fetch_ndev == 0` is checked. Test builds that set `fetch_dev_allow=` are not covered.
5. The `nl_rx` checks are not vacuous. For each of the 6 things `nl_rx` can do with a frame (answer ARP,
   answer an ICMP echo, answer the authenticated console, pass it to the broker, to the edge, to fetch), we
   added an assertion that it never happens, and CBMC refuted each one. So the harness reaches every path.
   We ran this by hand on 2026-12-10; it is not part of `run.sh`.
6. `run.sh` has no mutation tests: it does not show that a broken `proto.c` would fail.

## Guardian details

Kani 0.68.0 (CBMC 6.11.0 inside).

- `proofs::ticket_errors_never_pass`: all 6 `TicketError` variants. The text inside `Invalid`, `Denied` and
  `Unavailable` is empty in the harness; `status()` does not read it.
- `proofs::names_cannot_split_a_key`: every byte string of 0 to 4 bytes that is valid UTF-8, through
  `uno_space::valid_name` and `uno_space::valid_space`. Longer names are not covered.

## Kani and CBMC details

Kani 0.68.0 with CBMC 6.11.0 inside; the C harnesses of B9 run the CBMC from the same bundle
(`CBMC_BIN=$(ls -d ~/.kani/kani-*/bin)`). Kani harnesses build with the stable toolchain
(`RUSTUP_TOOLCHAIN=stable` or `cargo +stable`). Unless a row says otherwise, each run was made on a machine
with 4 vCPU and 4 GB of memory, and the times are CBMC's. Rows marked "32 GB machine" ran on 16 vCPU and
32 GB, with each run limited to 14 GB.

**A broken copy must fail.** For every `proved` row below we also ran the same command on a deliberately
broken copy of the checked code (a one-line mutation patch in `formal/mutants/`) and saw the check fail on
that mutation. So each harness is able to catch at least that bug; it does not show that the harness catches
every bug. Apply a patch with `patch -p1 < formal/mutants/<…>.patch` from `spark/`, then run the command.

**What "any" means.** "Any bytes up to N" means every length 0 to N and every value of every byte, as one
symbolic input, not a sample. A stated `unwind` bound is checked: Kani and CBMC report a failure if a loop
can run longer than the bound, so no path is cut silently.

### B4: the outbound address filter

`fetch/core/src/ip_rules.rs`. The gateway's `crates/spark-gw/src/ip_rules.rs` is the same file, byte for
byte; Kani does not build the gateway crate (Wasmtime), so the gateway is covered only through that copy.
The harnesses are in `fetch/core/src/guard_kani.rs` and run through the small crate `fetch/core/kani`.

| Harness | What is proved | Bounds | Checks | Mutation that fails it |
|---|---|---|---|---|
| `v4_public_is_rfc6890` | `v4_public` is `true` exactly outside the RFC 6890 blocks listed in B4, compared with a CIDR table written apart from the code | every IPv4 address | 220, 0 failed | `cgnat_mask_too_narrow` |
| `v6_public_is_iana` | `ip_is_public` on IPv6 is exactly the B4 rule, an IPv6 address carrying IPv4 judged by that IPv4 address | every IPv6 address | 161, 0 failed | |
| `canonical_ip_extracts_the_carried_ipv4` | `canonical_ip` returns the carried IPv4 address for mapped, SIIT, NAT64, 6to4 (any subnet) and IPv4-compatible addresses, changes no other address, and is idempotent | every IPv6 address | 150, 0 failed | `siit_not_unwrapped` |
| `canonical_form_keeps_the_decision` | the decision on the canonical form equals the decision on the address, except IPv4-compatible `::a.b.c.d`, which is always refused | every IPv6 address | 161, 0 failed | |
| `deny_net_contains_is_cidr` | `DenyNet::contains` is CIDR membership of the canonical form, for any network the parser can build (`/0` included) | every address and prefix | 151, 0 failed | `deny_net_ignores_spelling` |
| `deny_host_holds_for_every_spelling` | a deny entry for an IPv4 host refuses that address in every IPv6 spelling | every IPv4 address and every spelling | 140, 0 failed | |

Command: `cd fetch/core/kani && cargo kani --exact --harness guard::kani_proofs::<name>` for each name above.
The parser of deny entries from text is not covered here (`b4_proptest` tests it).

### B3: the rings between PDs

`crates/spark-bmsg/src/lib.rs`, harnesses in `crates/spark-bmsg/src/kani_proofs.rs`.
Command: `cargo kani -p spark-bmsg -Z stubbing --exact --harness kani_proofs::<name>`.

| Harnesses | What is proved | Bounds | Checks | Mutation that fails it |
|---|---|---|---|---|
| `reader_peek_survives_a_hostile_writer`, `reader_payload_and_consume_stay_in_the_message`, `payload_never_leaves_the_ring`, `writer_refuses_or_waits_for_a_hostile_reader`, `writer_refuses_a_message_larger_than_the_ring`, `writer_writes_only_its_message`, `copy_model_is_a_copy` | With the other side hostile (it may write any position and any bytes): the reader never reads outside the ring, refuses an impossible position or length, and hands out a message only whole and inside what was published; the writer never touches unread bytes, writes exactly its own message, writes nothing when there is no room, and sets the wake flag | a ring of 128 data bytes (the product uses 2 MiB; the code takes the size as a parameter); every byte of the ring and every position symbolic | 3,269, 0 failed | `writer_trusts_far_read_pos` (an overflow in `Writer::free`) |
| `header_codec_is_one_to_one`, `gates_never_panic_and_bound_every_message` | `MsgHdr` encodes and decodes one to one; every PD's gate never panics on any header, and every message it lets through fits the 2 MiB ring and its kind's limit | every one of the 2^512 headers | 1,610, 0 failed | `chunk_gate_twice_too_wide` |

Assumptions: under Kani the ring's header page is 256 bytes instead of 4 KiB (the code uses its size only as
the offset of the data area; all header words lie below 200). In the writer's harnesses the copy into the
ring is replaced by a model that checks the ranges and records one symbolically chosen byte;
`copy_model_is_a_copy` proves the model sees exactly the copy. The other side changes the ring only between
calls, not during one: Kani does not model concurrency.

### B1, B2: the HTTP entry

`edge/core/src/http.rs`, harnesses in `edge/core/src/http_kani.rs`.
Command: `cd edge/core && cargo +stable kani -Z stubbing --exact --harness http::kani_proofs::<name>`.

| Harnesses | What is proved | Bounds | Checks | Mutation that fails it |
|---|---|---|---|---|
| `frame_any_bytes_16`, `frame_any_bytes_32` | `parse`, `parse_head`, `parse_from` on any bytes: no panic; the head ends at the first CRLFCRLF exactly as an independent specification finds it, and only that head is passed on; with no CRLFCRLF the answer is "need more" | any bytes up to 32 | 280 each, 0 failed | `parse_skips_first_byte` |
| `parse_from_split_16`, `parse_from_split_32` | a request that arrives in two pieces, cut anywhere, gives exactly the result of the whole buffer | any bytes up to 32, any cut | 239 each, 0 failed | `parse_from_no_overlap` |
| `tchar_spec_is_tchar`, `chunked_limits_4`, `_6`, `_8` | `Chunked::feed` from any valid decoder state: no panic; it consumes no more than it was given; it writes out exactly what it counts, within the body limit and the room given; framing and trailer limits give `400`/`413`; `Done` and `Bad` are final | any bytes up to 8; limits body 4, framing 10, trailer 6 | 824 each (`tchar_spec_is_tchar` 226), 0 failed | `data_ignores_room` |
| `chunked_split_4` | a chunked body fed in two pieces, cut anywhere, gives the same bytes and result as fed whole | any bytes up to 4, any cut | 887, 0 failed | `chunked_forgets_digits` |
| `te_with_content_length_is_400`, `te_in_http10_is_400`, `te_table_00`…`te_table_17` (16 of them) | `te_refused`: `Transfer-Encoding` with `Content-Length` is `400`; `Transfer-Encoding` outside HTTP/1.1 is `400`; on 16 fixed lists of codings the decision equals a byte-wise model of RFC 9112 §6.1 (`400`, `501`, or the body is chunked) | 1 or 2 values of any ASCII bytes up to 8 each, any of 3 versions; the 16 lists with any version and any `Content-Length` | 978 to 1,274 each, 0 failed | `cl_with_te_accepted`, `te_in_http10_accepted` |

Assumptions: in the framing and split harnesses the header field parser (`parse_end`) is replaced by a stub
that checks it is handed exactly the head and nothing after it; CBMC does not get through the two-way
search of `str::split` on symbolic bytes. So these harnesses prove where the head ends, not how its fields
are read. In the chunked harnesses `tchar` is replaced by a loop-free function, and `tchar_spec_is_tchar`
proves the two equal for all 256 bytes.

### B7: the wire protocol

`crates/spark-proto/src/lib.rs` and `src/cont.rs`, harnesses in `crates/spark-proto/src/kani_proofs.rs`.
Command: `cargo kani -p spark-proto --exact --harness kani_proofs::<name>`.

| Harness | What is proved | Bounds | Checks | Mutation that fails it |
|---|---|---|---|---|
| `done_head_reads_any_cell_bytes` | `cell::done_head`, with which the manager reads the start of a cell's `Done`, on any bytes the cell wrote: no panic; the body it points to starts inside the input, after the head | any bytes up to 24 | 720, 0 failed | `done_head_body_one_late` |
| `assembly_never_takes_more_than_its_limit` | a message in parts from a hostile sender: `Assembly` never reserves more than its limit; a whole message is exactly its parts in order and within the limit; after a refusal or reset the buffer is empty | 3 parts, each with any `total` and `offset` and 0 to 3 bytes; any limit 0 to 8 | 517, 0 failed | `assembly_limit_plus_one` |
| `piece_in_is_the_enum`, `part_in_is_the_enum`, `part_out_is_the_enum` | the encoders with which the manager writes a cell's input without building the enum give exactly the postcard encoding of `CellIn::Piece`, `CellIn::Part`, `CellOut::Part`, adding at most 16 bytes | any `end`, `total`, `offset`; data up to 4 bytes (`piece_in`) and 2 bytes (the `Part` encoders) | 1,484, 1,485, 1,569, 0 failed | `piece_in_wrong_variant` |
| `frame_len_is_decode_s_header` (32 GB machine) | the broker's frame reader on input from the gateway: `decode` never panics; it refuses a length prefix exactly when `frame_len` does (so the `Assembler`, which reserves memory by `frame_len`, never reserves for a frame `decode` will refuse); an accepted length is 14 to `4 + MAX_FRAME`; a frame not yet whole is `Short`; another version is `Version`; a returned frame consumed exactly its length and carries the id from its header | any bytes up to 24 (every header, and whole frames with up to 10 bytes of payload) | 7,302, 0 failed | `decode_max_frame_off_by_one` |
| `done_head_finds_the_body_of_a_real_done` (32 GB machine) | on the first part of a real `CellOut::Done`, `done_head` gives `None` if the part ends before the body, and otherwise exactly that `Done`'s outcome, usage, response head, body length and body position | all 8 outcomes; each of the 9 usage numbers any value of its type (`u64`/`u32`); head and body 0 to 2 bytes of any value; error text none or 0 to 1 byte; the part cut anywhere | 1,141, 0 failed (43 min) | `done_head_body_one_late` |
| `fetch_call_reads_any_cell_bytes` (32 GB machine) | the manager's readers of a cell's fetch call (`cell::fetch_call`, `cell::fetch_call_tail`) on any bytes the cell wrote: no panic; the body starts inside the input and not before byte 4, only for a host call; the head lies before the body; the tail is taken only when consumed whole, a timeout tail only for `HttpFetch`/`FetchStart` | any bytes up to 14; the tail any bytes up to 11, for every kind of head | 1,231, 0 failed | `fetch_call_body_one_late` |
| `request_bearer_reads_any_typed_head` (32 GB machine) | the bearer token from a request head in postcard form: no panic; a returned token is not empty, has no whitespace at either end, and is shorter than the head by at least `"Bearer "` | any bytes up to 28 (the shortest head with a token is 26 bytes) | 1,187, 0 failed | `bearer_token_untrimmed` |
| `json_header_value_is_shorter`, `request_bearer_reads_any_json_head` (32 GB machine) | the bearer token from a request head in the gateway's JSON form, read by the product's hand-written JSON reader. The reader on any head: no panic, it ends, and a value it finds is shorter than the head. `request_bearer` on any head: no panic; a returned token is not empty, has no whitespace at either end, and is shorter than the head by at least `"Bearer "` | the reader: any bytes up to 64; `request_bearer`: any bytes up to 28 | 712 and 899, 0 failed | `json_value_takes_the_prefix`, `bearer_token_untrimmed` |

Commands: as above; `fetch_call_reads_any_cell_bytes` and `request_bearer_reads_any_typed_head` also take
`-Z stubbing` and a `--unwindset` for the loops over the header list; `json_header_value_is_shorter`,
`eq_ignore_ascii_case_stub_is_core` and `request_bearer_reads_any_json_head` take `-Z stubbing -Z loop-contracts`; the exact commands are in
`formal/REGISTRY.toml` (entries `kani.spark-proto.*`). The `--unwindset` names are compiler-generated loop
names: they change with the Rust toolchain.

Assumptions:

1. **postcard and serde are not checked.** In `frame_len_is_decode_s_header`, `fetch_call_reads_any_cell_bytes`
   and `request_bearer_reads_any_typed_head`, the postcard call that reads the inner value (`from_bytes` for
   `Frame` and `ReqHead`, `take_from_bytes` for `ReqHead`) is replaced by a specification that may return any
   answer the real call could: consume any number of the given bytes and refuse, or return a value. The
   checked code only passes that value on, so what holds for every answer of the specification holds for
   postcard's answer. For `request_bearer` the returned head holds an `authorization` header whose value is
   any of the bytes read, padded with spaces to 28 bytes; `request_bearer` trims the value first, so the
   padding does not change its answer.
2. **A hand-written encoder.** `done_head_finds_the_body_of_a_real_done` encodes the `Done` with the
   reference encoder in `crates/spark-proto/src/kani_ref.rs` (postcard's format written out by hand), because
   `postcard::to_slice` of a whole `Done` did not fit 32 GB. The decoding side is the product's, unchanged.
   That the reference encoder equals postcard is **not proved**; the test
   `kani_ref::tests::reference_encoder_is_postcard` compares them on 200,000 random values.
3. In `frame_len_is_decode_s_header` and `fetch_call_reads_any_cell_bytes` the harness does not drop the
   result (`mem::forget`); the drop code of every `Frame` variant did not fit. Dropping is not checked there.
4. The red runs of `done_head_finds_the_body_of_a_real_done`, `fetch_call_reads_any_cell_bytes` and
   `request_bearer_reads_any_typed_head` stop at the first failed check (`--stop-on-fail`): a full run of the
   broken copy did not fit 14 GB or took over an hour.
5. **Loop invariants, and a composition by hand.** The JSON reader's five loops carry loop invariants
   (`kani::loop_invariant` in `lib.rs`, compiled only under Kani). Kani checks that each holds on entry and
   is kept by every turn; they are not assumed. In `request_bearer_reads_any_json_head` the reader is
   replaced by its proved property (no value, or any value shorter than the head), the same formula
   `json_header_value_is_shorter` proves; Kani 0.68 could not make this composition itself. Inside the
   reader, `eq_ignore_ascii_case` is replaced by the same definition without a loop, for slices up to 16
   bytes (longer ones fail a check; the reader compares against `authorization`, 13 bytes);
   `eq_ignore_ascii_case_stub_is_core` proves the two equal on any two slices up to 16 bytes (112 checks).

### B8: DNS

`fetch/core/src/dns.rs`, harnesses in `fetch/core/src/dns_kani.rs`, run through `fetch/core/kani`.
Command: `cd fetch/core/kani && cargo kani -Z stubbing -Z unstable-options --exact --harness
dns::kani_proofs::<name>`, with the `--unwindset` from `formal/REGISTRY.toml` (entries
`kani.spark-fetch.dns_read_name` and `kani.spark-fetch.dns_parse`). Use a clean `CARGO_TARGET_DIR`: a target shared with a broken copy
can hand back the broken build.

| Harness | What is proved | Bounds | Checks | Mutation that fails it |
|---|---|---|---|---|
| `read_name_total_3`, `read_name_total_4` (32 GB machine) | `read_name`, which reads a name from a DNS server's answer, on any packet and from any offset: no panic; it ends (a loop of compression pointers is refused at the 33rd jump); a name it returns is at most 255 bytes; the next field starts after the offset and inside the packet; a name that starts with a pointer ends exactly 2 bytes after the offset | any packet of 0 to 3 and 0 to 4 bytes, any offset (labels, the end, pointers, pointer loops, a pointer past the packet, the reserved `0x40`/`0x80` forms; in 4 bytes also a name of several labels) | 324 each, 0 failed | `name_end_past_pointer` |
| `parse_answer_by_parts` (32 GB machine) | `parse_answer`, which reads a DNS server's answer, on any packet: no panic; it ends; an answer other than "not ours" only for our id, the answer bit and a standard query; the addresses it keeps are exactly what the chain of records gave, 1 to `MAX_ADDRS`, and "no data" comes only from the chain | any packet up to 64 bytes, any declared number of records | 605, 0 failed | `qr_not_checked` |
| `chain_by_parts` (32 GB machine) | following the records (CNAME chains of at most 8, then the addresses) for any number of records: 1 to `MAX_ADDRS` distinct addresses, or "no data" | any records, with how one record is read replaced by its proved property (rows below) | 705, 0 failed | none run |
| `records_00` … `records_07` | taking the addresses (`addrs_of`) and the next name of a chain (`cname_of`) from 0 to 7 records: at most `MAX_ADDRS` addresses, all distinct | 0 to 7 records with any owner name (of a fixed small set), type, TTL and data | 787 to 790 each, 0 failed | none run |
| `record_meets_its_spec`, `add_addr_meets_its_spec`, `contains_scan_is_contains`, `same_ip_is_eq` | reading one record from any packet and offset: no panic, and its end lies at least 11 bytes on and inside the packet; adding an address keeps the list distinct and within `MAX_ADDRS`; the address comparisons used in the specifications equal the real ones | any packet up to 64 bytes and any offset; any list the specification allows; lists up to 3 | 316, 547, 525, 15, 0 failed | `addrs_uncapped` |

Assumptions:

1. In `read_name_total_*`, `String::new` and `String::push` are replaced by a model that tracks only the
   string's length (with a checked room of 383 bytes). `read_name` looks at the name only through
   `is_empty` and `len`, so its branches, its end and the name's length are those of the real function; the
   letters of the name are not part of the property.
2. **`parse_answer` is proved in parts.** Each part is proved against its specification, and in the proof of
   the whole that part is replaced by the same specification: `read_name` by the property above, reading a
   record by `record_meets_its_spec`'s, following the chain by a specification that allows any 0 to
   `MAX_ADDRS` addresses (more than the chain can give; `chain_by_parts` proves what it does give).
3. **Vectors do not grow.** Under Kani, `Vec::new` starts with room for a few items and `Vec::push` adds
   into that room; that the room is enough is checked, not assumed. How the standard library grows a
   vector is not part of the proof (it is outside our code, see Out of scope).
4. Bounds: a 64-byte packet holds at most 4 records after the header and question; `records_*` go to 7
   (8 and more did not fit 14 GB). Longer packets are covered by the fuzz target
   `fetch/core/fuzz/fuzz_targets/dns_answer.rs`, not by a proof.

### B9: the cell manager

`cell-system/manager/engine.c` and `region.h`, harnesses in `cell-system/manager/cbmc/`.
Command: `CBMC_BIN=$(ls -d ~/.kani/kani-*/bin) bash cell-system/manager/cbmc/run.sh cpu` (and `mem`,
`region`). `run.sh` runs CBMC with bounds, pointer, overflow, shift and unwinding checks.

| Harness | What is proved | Bounds | Checks | Mutation that fails it |
|---|---|---|---|---|
| `harness_cpu_backstop.c` (base and step) | each cell's CPU count is exactly what the kernel reported for that cell; the mark where the cell's own code begins never exceeds the count; after a budget or memory fault a cell is stopped for CPU exactly when its own CPU is over its limit plus `GRACE_US`, or the whole call is over its limit plus `START_ALLOWANCE_US`; the next budget given to the kernel is always between `MIN_SLICE_US` and `TICK_US`; no overflow | two cells; base: from the start of a call, one kernel event and the cell's answer; step: from any accounting state (counts up to 2^44 µs), one event and answer, so together any number of events; limits up to 2^40 µs | 1,220 and 1,229, 0 failed | `backstop_grace_doubled` |
| `harness_mem_quota.c` | with two hostile cells on one pool of 64 KiB blocks, a cell never holds more blocks than its quota (also while unwinding a fault); each block is in exactly one place, the free pool or one cell; a destroyed cell holds nothing; a cell is stopped for memory exactly when its quota or the pool is exhausted | a pool of 6 blocks, two cells, any quota 0 to 7, up to 4 steps (a block to a cell, a kernel object of any size, destroying a cell, a new cell) | 1,187, 0 failed | `quota_plus_one` |
| `harness_region.c` | the artifact store's bookkeeping: the frame count covers an artifact exactly; a reused region is a freed one with enough frames, the smallest such; a live or loading region is never handed to a new artifact; "fits" and "free" are exact in 128-bit arithmetic; no overflow | up to 4 regions in any state, any frame size 2^12 to 2^30, untyped memory up to 2^48 bytes, artifacts up to 512 MiB | 173, 0 failed | `pick_one_frame_short` |

Assumptions:

1. **The kernel is a model.** In the CPU and memory harnesses every seL4 call is replaced by
   `cbmc/kernel_any.h`, which may answer any error or value. What is proved is the manager's accounting and
   its decisions to stop a cell, not what seL4 does, and not what happens to the memory of a block.
2. **Smaller arrays.** The harnesses check a copy of `engine.c` in which three array sizes are smaller (the
   block pool 8, the cell table 2, a cell's heap bitmap 1 word). `run.sh` stops if the copy differs from
   `engine.c` anywhere else. An index past a smaller end would be reported by the bounds check.
3. **All callers.** Before each run `run.sh` checks that `engine.c` takes blocks only in `blk_take` (after
   the quota check) and returns them only in `cell_destroy`, so the memory result covers every caller.
4. **Lengths over 512 MiB.** `rgn_frames` relies on `lib.rs` refusing an artifact over 512 MiB before
   `engine.c` sees it; a length near 2^64 would give one frame. This is not reachable today.
5. Not covered: what `stage_begin` does with the region it picked.

The KV gate is Rust (`cell-system/manager/src/cellmsg.rs`), checked with Kani through the small crate
`cell-system/manager/kani`. Command: `cd cell-system/manager/kani && cargo kani --exact --harness
kani_proofs::<name>`.

| Harnesses | What is proved | Bounds | Checks | Mutation that fails it |
|---|---|---|---|---|
| `kv_gate_holds_the_grant_first_op`, `kv_gate_holds_the_grant_metered`, `kv_gate_without_a_grant_first_op`, `kv_gate_without_a_grant_metered` (32 GB machine) | one call of a cell with any number of reads and writes passes only within its account's grant (operations per request and the lease left); the lease drops by exactly what passed; a refusal charges nothing; the deploy counter counts every operation; another account's grant and counter do not change; no overflow or panic. Without a grant, the node's defaults apply and no grant is made up | one `kv_gate` call from any request state (calls in the request up to 2^40, operations in the call up to 2^32, counters up to 2^62, any grant), so by induction a whole request; the set of keys in the maps fixed (first operation of a deploy, or a deploy already counted), any values | 766, 766, 804, 804, 0 failed | `kv_ops_per_call_plus_one` |

Assumption: `BTreeMap` is replaced, only under Kani, by the model in `cell-system/manager/kani/alloc-model`
(a sorted `Vec` of pairs with the same meaning for every method `kv_gate` calls); `cellmsg.rs` is unchanged.
That the model equals `BTreeMap` is **not proved**; the test `model_is_btreemap` compares them on 20,000
random runs of 40 operations each. Eviction when an account has `MAX_PAIRS` (256) deploys is not covered.

### Did not fit

These harnesses are in the tree. They are not counted as proved.

| Harness | Boundary | What it would prove | Result |
|---|---|---|---|
| `smuggle_kinds_2_11`, `smuggle_kinds_2_10`, `smuggle_kinds_3_11`, `smuggle_kinds_3_10`, `smuggle_kinds_4_11` (`edge/core`) | B1 | the request head as a whole, safety only: two `Host`, two `Content-Length`, `Content-Length` with `Transfer-Encoding`, and `Transfer-Encoding` in HTTP/1.0 are refused with `400`; an accepted head has exactly one `Host`, and the host is its value. That a valid request is accepted is not part of it (the specification allows `400` on any line); unit tests in `http.rs` cover that | Proved in parts and composed by the kind of each header line: each line through the header field parser's specification (`field_by_kind`), values any ASCII bytes up to 8, 2 to 4 lines, the real line split and head end. **The result depends on the build.** In one checkout of the tree, 2 lines (HTTP/1.1 and 1.0) and 3 lines (HTTP/1.1) pass: 2,553 checks, 0 failed, 2.5 to 5 min, 5.5 to 8.7 GB. In other checkouts of the same code, where only the compiler's crate hash differs, the same harnesses report 5 failed checks, all in the standard library's memory release (`__rust_dealloc`), none in our code or in the harness's own checks. The traces point to a fault in the model, but that is not confirmed. Not resolved, so not counted. The parts were run on the final tree: the header field parser `field` meets its specification on any line up to 24 bytes (25 harnesses, one per position of the first `:`, 1,601 to 1,634 checks each, 0 failed; position 10 took 36 min and 15.5 GB). The version over raw bytes (each line any bytes) ran out of memory at 2 lines of 20 bytes (14.6 GB after 2 h 48 min). Numbers and commands: `formal/REGISTRY.toml`, entry `kani.spark-edge-core.http_smuggling`. |
| `te_refused_is_rfc9112`, `te_unfit_04`, `te_unfit_10` (`edge/core`) | B1 | the `Transfer-Encoding` decision equals the RFC 9112 model on any bytes, and on two more fixed lists | no result in 120 to 900 s on 4 GB |

Commands for these are in `formal/REGISTRY.toml`. Their behaviour on hostile input is covered by
`b7_proptest`, `b8_proptest`, `b12_proptest` and the fuzz targets, not by a proof.

## Out of scope

These are not covered by any check above.

1. **seL4 as Spark runs it on x86-64, and our kernel patches.** seL4's machine-checked proofs cover specific
   configurations. On x86-64 they do not cover MCS (kernel-enforced CPU budgets) or the IOMMU (VT-d), and
   Spark's kernel uses both. Spark also carries its own kernel patches (`cells/patches/sel4-*`). No proof
   covers that kernel build.
2. **Wasmtime and our patches to it.** It runs inside each cell's PD with fixed memory and a CPU budget.
3. **Guest runtimes and guest code.** The JavaScript, Python, Go, C and Rust runtimes and user functions are
   the untrusted contents the cell holds.
4. **Linux guests.** Linux virtual machines run under the VMM in `../vmm/`, not in Spark cells; see
   [`../vmm/README.md`](../vmm/README.md).
5. **Third-party code and hardware.** `rustls`, `smoltcp`, `httparse`, `postcard`, `serde`, the Rust standard
   library (where a proof above replaces a call into it, the replacement is named), the cryptographic primitives, CPU
   microcode, NIC firmware and platform firmware (UEFI/BIOS).
6. **Everything in `spark/` not named in the table above**, including the rest of the cell manager (B9
   covers only its CPU, memory and artifact-store accounting), the broker, the NVMe driver and the TLS entry
   outside its HTTP parser. They have tests (`make check-fast`), not the checks listed here.
