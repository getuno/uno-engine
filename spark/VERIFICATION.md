<!--
SPDX-FileCopyrightText: 2026 Uno
SPDX-License-Identifier: GPL-3.0-or-later
-->
# Spark: what is proved, what is tested

This file lists the boundaries of Spark where a bug could break isolation between tenants, leak a secret,
let a cell reach an address it must not reach, or crash a shared part of the node. For each one it says
what is checked, with which tool, within which bounds, and how to run the check yourself.

> **Read this first.** Most of Spark is **tested**, not proved. One boundary (B6, the network PD's C code)
> and two small functions of the Guardian pass a bounded model checker, within the bounds and assumptions
> stated below. That is not a proof of the node. seL4's machine-checked proofs do not cover the kernel
> configuration Spark runs on x86-64, nor our kernel patches (see [Out of scope](#out-of-scope)). Do not
> read this file as a claim that the x86-64 build is formally verified.

All paths and commands are relative to this folder (`spark/`). The numbers were measured on 2026-12-10 on
the tree this file was published with.

## Status words

| Status | Meaning |
|---|---|
| `proved` | A bounded model checker (CBMC or Kani) checked every input within the stated bounds, under the stated assumptions, and found 0 failed checks. We ran it on this tree. It is not an unbounded proof (as in Lean or Isabelle). |
| `tested` | Property tests (`proptest`), unit and integration tests, Miri, fuzzing. They run many concrete inputs, including hostile ones. They are not proofs over all inputs. |
| `planned` | A bounded model-checking harness is scoped for this boundary but is not in this tree. |
| `not_run` | A harness is in this tree but we did not run it for this file. Not counted as `proved`. No row uses it today. |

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
| **B1** | `edge/core/src/http.rs`: `parse`, `parse_head`, `parse_from`, `te_refused`, `to_https` | The HTTP/1.1 request head parser at the TLS entry. No panic and the same answer twice on any input up to 8 KiB. Request smuggling is refused: `Content-Length` with `Transfer-Encoding`, two `Content-Length`, `Transfer-Encoding` outside HTTP/1.1, two `Host`, a `Host` that is only a port (all `400`); a coding before `chunked` that the edge does not decode (`501`). Parsing in pieces (`parse_from`) gives the same result as parsing the whole head. The redirect `to_https` writes one header block and cannot be made to inject a header. | `tested`. Kani: `planned`. |
| **B2** | `edge/core/src/http.rs`: `Chunked::feed`, `field_ok`, `hop_by_hop`, `response_head_open`, `chunk_prefix` | The chunked body decoder and the response head writer. Body, framing and trailer limits hold on any input up to 8 KiB. `Done` and `Bad` are final. The result does not depend on how the input is cut (1-byte pieces, empty pieces, `Chunk::Full` pauses). Hop-by-hop headers are removed. No response splitting. | `tested`. Kani: `planned`. |
| **B3** | `crates/spark-bmsg/src/lib.rs`: `Writer`/`Reader`, `MsgHdr`, `OpenOut`/`OpenIn`, `StreamCredit`, `whole`, `stream_piece`, `chain_decode`, `Assembler` | The shared-memory rings between PDs behave as a `VecDeque` model under split writes, wrap-around, wake flags, `reset` and `new_at_tail`. A hostile peer that writes any `wpos`, `rpos` or `MsgHdr.len` causes no out-of-bounds access and no panic. `MsgHdr` encodes and decodes one to one. Length and kind gates hold for every PD direction. Stream credit stays in step on both sides. `Assembler` does not depend on how input is cut. Miri checks the ring code for undefined behaviour. | `tested`. Kani: `planned`. |
| **B4** | `fetch/core/src/guard.rs`: `v4_public`, `ip_is_public`, `canonical_ip`, `DenyNet`, `Guard` (the gateway keeps a copy in `crates/spark-gw/src/fetch.rs`) | The outbound address filter. IPv4 is public only outside the RFC 6890 blocks (private, loopback, link-local and cloud metadata, shared, documentation, multicast, reserved). IPv6 is public only inside `2000::/3` and outside `2001::/23`, `2001:db8::/32` and `3fff::/20`. An IPv6 address that carries IPv4 (mapped `::ffff:0:0/96`, SIIT `::ffff:0:0:0/96`, NAT64 `64:ff9b::/96`, 6to4 `2002::/16`) is judged by that IPv4 address. Each rule is compared with a CIDR table written apart from the code. A deny entry matches every spelling of its address in a URL. Ports outside the allowed set are refused. | `tested`. Kani: `planned`. |
| **B5** | `fetch/core/src/secrets.rs`: `host_allowed`, `prepare`, `prepare_head`, `prepare_system`, `BodyScan` | Secret substitution. `host_allowed` matches exact and wildcard hosts with no apex, suffix or empty-label bypass. `prepare` keeps the origin and removes hop-by-hop headers. System secrets stay apart from app secrets. `BodyScan` refuses a placeholder for a host the secret is not for (`ErrCode::Denied`), however the body is cut, also inside the placeholder and in 1-byte pieces. | `tested`. Kani: `planned`. |
| **B6** | `netlog/proto.c`: `nl_fetch_dst_ok`, `nl_fetch_time_slot`, `nl_inet_checksum`, `nl_fetch_tx`, `nl_rx` | The C network PD, the only PD that touches the NIC. No out-of-bounds access, no invalid pointer, no signed or pointer overflow, no division by zero, no undefined shift, all loops fully unwound: on every Ethernet frame of 0 to 1514 bytes (`nl_rx`) and every IPv4 packet of 0 to 1500 bytes (`nl_fetch_tx`). The outbound address rule over all 2^32 IPv4 addresses and 2^16 ports. At most one of the forward, entry and fetch paths takes a frame. Inbound TCP for fetch comes only from an allowed public source and port. **Only the configuration `fetch_ndev == 0`** (no test-only fetch destinations, as in every default build). | `proved` within the bounds and assumptions in [B6 details](#b6-details). |
| **B6 config** | `netlog/netcfg.py` | The build tool that writes netlog's address rules uses the same public-IPv4 rule as `proto.c` and `fetch/core`, so a build cannot pin a time server the node would refuse. | `tested` |
| **B7** | `crates/spark-proto/src/lib.rs`, `src/cont.rs`: `frame_len`, `decode`, `encode`, bounded lists, `json_cost`/`json_depth`, `Assembly`, `has_cap`, `request_bearer` | Wire framing and resource limits. No panic and the same answer twice on any input up to 4 KiB. `Frame` round trip and back-to-back frames. Lists over their limit (`MAX_PAIRS`, `EDGE_LOG_LINES`, `SYNC_HELD_MAX`) and forged length prefixes are refused without a large allocation. JSON cost and depth limits. `Assembly` stays bounded under hostile sequences. `has_cap` matches whole words only. | `tested`. Kani: `planned`. |
| **B8** | `fetch/core/src/dns.rs`: `norm`, `query_packet`, `parse_answer`, `Resolver`; `fetch/core/src/http.rs`: `RespParser`, `request_head`, `is_token`, `value_ok` | The DNS stub resolver and the HTTP/1.1 response parser. No panic and the same answer twice on any input up to 4 KiB (DNS) and 8 KiB (HTTP). CNAME chains (at most 8) and compression-pointer loops end. `MAX_ADDRS` and `inflight_max` hold. `RespParser` gives the same result on the whole input, cut anywhere, cut into single bytes, or streamed. Chunked framing and `max_body` hold. Two different `Content-Length` values and more than 16 interim `1xx` answers are refused. A body that ends at connection close needs a clean close. Request heads hold no CR, LF or NUL. | `tested`. Kani: `planned`. |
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
| Roughtime | `cargo test -p uno-roughtime` | 12/12 (1 unit test, 11 in `tests/verify.rs`) |

What you need:

- Rust: `rustup` installs the pinned toolchain on first use. `proptest` and the other test dependencies come
  from crates.io on the first build.
- Miri: `rustup +nightly component add miri`. Under Miri `b3_proptest` runs 8 cases per property, not 512.
- CBMC 6.11.0 with `cbmc`, `goto-cc` and `goto-instrument` on `PATH`, or `CBMC_BIN=<dir> netlog/cbmc/run.sh`.
  The Kani 0.68.0 bundle ships them in `~/.kani/kani-0.68.0/bin`.
- Kani 0.68.0: `cargo install --locked kani-verifier && cargo kani setup`.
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
5. **Third-party code and hardware.** `rustls`, `smoltcp`, `httparse`, the cryptographic primitives, CPU
   microcode, NIC firmware and platform firmware (UEFI/BIOS).
6. **Everything in `spark/` not named in the table above**, including the cell manager, the broker, the
   NVMe driver and the TLS entry outside its HTTP parser. They have tests (`make check-fast`), not the
   checks listed here.
