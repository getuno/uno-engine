// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! env.KV on the node, from the gateway's side: `spark_gw::kv_link::LinkKv` (what
//! `SPARK_KV=cell` runs) over a data link to the guardian PD's request side
//! (`uno_guardian_link::Service`, the code the PD runs, here over plain TCP instead of the broker's
//! rings), held to the gateway's behaviour suite for every KV and to its batch suite.

use std::io::Write;
use std::net::TcpListener;
use std::time::Duration;

use spark_gw::backends::{Kv, KvQuota};
use spark_gw::data_link::DataLink;
use spark_gw::kv_link::LinkKv;
use spark_proto::Frame;
use spark_proto::io::{read_frame, write_frame};
use uno_guardian_core::{Config, Guardian, MemStore, NoSink};
use uno_guardian_link::{NoRunner, Service, VouchPolicy};

/// The node's seal of its own vouch tickets (drawn at start on the PD).
const KEY: [u8; 32] = [0x5a; 32];

const Q: KvQuota = KvQuota { bytes: 4000, value_max: 100 };

struct Wall;
impl uno_guardian_core::Clock for Wall {
    fn now_ms(&self) -> u64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64
    }
}

/// A cell system of one connection whose data link answers every `GuardianReq` with the guardian
/// PD's `Service::answer`.
fn node() -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        let g = Guardian::new(MemStore::<NoSink>::new(), NoRunner, NoRunner, Wall, VouchPolicy::new(KEY), Config::default());
        let svc = Service::new(g, VouchPolicy::new(KEY));
        let (mut s, _) = l.accept().unwrap();
        s.write_all(&spark_proto::PREAMBLE).unwrap();
        write_frame(&mut s, 0, &Frame::Hello { system: uno_guardian_link::SYSTEM_LABEL.as_bytes().to_vec(), max_cells: 0 }).unwrap();
        while let Ok((id, f)) = read_frame(&mut s) {
            if let Frame::GuardianReq { head, body } = f {
                let (id, reply) = svc.answer(id, &head, body);
                write_frame(&mut s, id, &reply).unwrap();
            }
        }
    });
    addr
}

#[test]
fn the_gateways_kv_suite_passes_on_the_nodes_guardian_over_the_data_link() {
    let link = DataLink::new(&node(), None).unwrap();
    let kv = LinkKv::new(link.clone(), Duration::from_secs(5));
    spark_gw::kv_http::suite::run(&kv, 1, 2, &Q);
    spark_gw::kv_http::suite::run_batch(&kv, 3, &Q);
    // The plan's value maximum rides on each write: the node holds a smaller plan to its own.
    let small = KvQuota { bytes: 4000, value_max: 10 };
    assert_eq!(kv.put(4, "default", "k", &[1; 11], None, None, &small), Err(spark_proto::ErrCode::TooLarge));
    assert!(link.status().requests > 100, "{:?}", link.status());
}

/// A node whose data link says `caps=parts` (`uno_guardian_link::system_label`): parts
/// of a request are gathered as the guardian PD's data loop gathers them
/// (`uno_guardian_link::parts::Gather`) and an answer over one message goes back in parts
/// (`parts::link_frames`).
fn node_with_parts() -> String {
    use uno_guardian_link::parts::{Gather, Gathered, link_frames};
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        let g = Guardian::new(MemStore::<NoSink>::new(), NoRunner, NoRunner, Wall, VouchPolicy::new(KEY), Config::default());
        let svc = Service::new(g, VouchPolicy::new(KEY));
        let mut gather = Gather::new();
        let (mut s, _) = l.accept().unwrap();
        s.write_all(&spark_proto::PREAMBLE).unwrap();
        write_frame(&mut s, 0, &Frame::Hello { system: uno_guardian_link::system_label(false, false).into_bytes(), max_cells: 0 }).unwrap();
        while let Ok((id, f)) = read_frame(&mut s) {
            let reply = match f {
                Frame::GuardianReq { head, body } => Some(svc.answer(id, &head, body).1),
                Frame::GuardianPart { head, total, offset, data } => match gather.part(id, head, total, offset, &data) {
                    Gathered::Whole { head, body } => Some(svc.answer(id, &head, body).1),
                    Gathered::Refused(f) => Some(f),
                    Gathered::More | Gathered::Quiet => None,
                },
                _ => None,
            };
            for f in reply.iter().flat_map(|r| link_frames(id, r)) {
                write_frame(&mut s, id, &f).unwrap();
            }
        }
    });
    addr
}

/// Data link in parts: on the gateway's path (`SPARK_KV=cell`) a value of the plan's
/// 1 MiB is written and read back as on the edge's — the request and the answer over one message of
/// the guardian's ring go in parts; one byte more is the node's `too_large` even when the gateway
/// would let it through; the gateway's suites still pass over such a node.
#[test]
fn a_one_mib_value_goes_both_ways_over_the_data_link_in_parts() {
    let link = DataLink::new(&node_with_parts(), None).unwrap();
    let kv = LinkKv::new(link.clone(), Duration::from_secs(10));
    spark_gw::kv_http::suite::run(&kv, 1, 2, &Q);
    let paid = KvQuota { bytes: 1 << 30, value_max: 1 << 20 };
    let mib: Vec<u8> = (0..1usize << 20).map(|i| (i * 13 + 5) as u8).collect();
    let v = kv.put(5, "default", "big", &mib, None, None, &paid).unwrap();
    assert!(link.status().caps_parts && link.status().parts_sent >= 4, "{:?}", link.status());
    let (got, version) = kv.get(5, "default", "big").unwrap().expect("the value is there");
    assert!(got == mib && version == v, "1 MiB back ({} bytes)", got.len());
    assert!(link.status().parts_got >= 4 && link.status().parts_refused == 0, "{:?}", link.status());
    // one byte more: the node refuses it (the gateway's own check let it through here)
    let lax = KvQuota { bytes: 1 << 30, value_max: 2 << 20 };
    assert_eq!(kv.put(5, "default", "over", &vec![1; (1 << 20) + 1], None, None, &lax), Err(spark_proto::ErrCode::TooLarge));
    assert_eq!(kv.get(5, "default", "over"), Ok(None));
    // and the gateway's own check before it travels
    assert_eq!(kv.put(5, "default", "over", &vec![1; (1 << 20) + 1], None, None, &paid), Err(spark_proto::ErrCode::TooLarge));
    // `env.KV.batch` with the 1 MiB value: its JSON (base64) is ~1.4 MiB, in parts under the
    // batch's bound; all or nothing, read back whole. Two 1 MiB values: TOO_LARGE, nothing written.
    use spark_gw::backends::KvOp;
    let put = |key: &str, value: Vec<u8>| KvOp::Put { key: key.into(), value, ttl_s: None, if_version: None };
    let vs = kv.batch(5, "default", &[put("batch-big", mib.clone()), put("batch-small", b"s".to_vec())], &paid).unwrap();
    assert_eq!(vs.len(), 2);
    assert_eq!(kv.get(5, "default", "batch-big").unwrap(), Some((mib.clone(), vs[0])));
    assert_eq!(kv.batch(5, "default", &[put("two-a", mib.clone()), put("two-b", mib.clone())], &paid), Err(spark_proto::ErrCode::TooLarge));
    assert_eq!(kv.get(5, "default", "two-a"), Ok(None));
    assert_eq!(link.status().parts_refused, 0, "{:?}", link.status());
}
