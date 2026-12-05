// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The two ends of the manager ↔ cell mailbox for a message in parts (docs/KV_LARGE_VALUES.md
//! "step 3"). The mailbox is one slot: whoever wrote waits for the other's answer, so a message in
//! parts is stop-and-wait by itself — a part, then `More` from the receiver, then the next part.
//!
//! * the cell sends ([`cell_send`]): a `CellOut` that fits the slot goes whole, as before; a larger
//!   one as [`CellOut::Part`]s. The manager answers each part but the last with [`CellIn::More`];
//!   any other answer is a refusal and ends the message (for a host call it is the call's result);
//! * the manager gathers ([`mgr_step`]) under a bound it names on the first part, before a byte is
//!   kept, from the kind of the message (its first byte) — or takes the first part itself and
//!   passes the message on as it arrives ([`Take::Relay`]);
//! * the manager sends ([`mgr_send`]) a `CellIn` larger than the slot as [`CellIn::Part`]s, the
//!   cell gathers ([`cell_recv`]) in its own heap and answers each but the last with
//!   [`CellOut::More`]. A cell that cannot take it says anything else (its `Done`, its next call).
//!
//! The mailbox itself (the shared page, the signal, the wait) is the caller's: [`CellIo`] for the
//! cell, a closure "write this, run the cell, read its answer" for the manager. Both ends run on
//! the host against each other in this module's tests.

use crate::cell::{self, CellIn, CellOut};
use crate::cont::{Assembly, Push, Refusal, pieces};
use alloc::vec::Vec;

/// `CellIn::More` / `CellOut::More` encoded: variant 4 of both, no fields (a test holds it).
pub const MORE: [u8; 1] = [4];
/// The first byte of an encoded `CellOut::HostCall` / `CellOut::Done` (a test holds them).
pub const TAG_HOST_CALL: u8 = 0;
pub const TAG_DONE: u8 = 2;

/// The cell's side of the mailbox.
pub trait CellIo {
    /// Put one encoded message (it fits the slot) in the mailbox and signal the manager.
    fn emit(&mut self, bytes: &[u8]);
    /// Block until the manager wrote; its message as it lies in the mailbox.
    fn wait(&mut self) -> &[u8];
}

/// Send one encoded `CellOut`: whole if it fits `slot`, else in parts of at most `part` bytes,
/// waiting for the manager's `More` after each but the last. Nothing is waited for after the whole
/// message (or its last part) is out: the answer to it, if it has one, is the caller's to wait for.
/// `Err(answer)`: the manager answered a part with something that is not `More` — the message is
/// refused and that is all the answer there will be.
pub fn cell_send<I: CellIo>(io: &mut I, bytes: &[u8], slot: usize, part: usize) -> Result<(), CellIn> {
    if bytes.len() <= slot {
        io.emit(bytes);
        return Ok(());
    }
    let total = bytes.len() as u32;
    let n = pieces(bytes.len(), part).count();
    for (i, (off, len)) in pieces(bytes.len(), part).enumerate() {
        io.emit(&cell::part_out(total, off as u32, &bytes[off..off + len]));
        if i + 1 == n {
            break;
        }
        match postcard::from_bytes::<CellIn>(io.wait()) {
            Ok(CellIn::More) => {}
            Ok(other) => return Err(other),
            Err(_) => return Err(CellIn::Continue),
        }
    }
    Ok(())
}

/// What the cell got from the manager.
#[derive(Debug, PartialEq, Eq)]
pub enum Got {
    /// A whole message (it came whole, or its last part did).
    Msg(CellIn),
    /// Bytes that are no message. Nothing was answered.
    Garbled,
    /// A message in parts this cell does not take (over `a`'s bound, or no memory for it now).
    /// Nothing was kept and nothing answered: whatever the cell says next ends the transfer.
    Refused(Refusal),
}

/// Wait for the manager's next whole message. Parts are gathered in `a` (the cell's own heap, under
/// `a`'s bound) and each but the last answered with `CellOut::More`.
pub fn cell_recv<I: CellIo>(io: &mut I, a: &mut Assembly) -> Got {
    loop {
        let msg = match postcard::from_bytes::<CellIn>(io.wait()) {
            Ok(m) => m,
            Err(_) => return Got::Garbled,
        };
        let CellIn::Part { total, offset, data } = msg else {
            a.clear(); // a whole message in the middle of parts: the manager gave those up
            return Got::Msg(msg);
        };
        match a.push(total as usize, offset as usize, &data) {
            Push::More | Push::Dropped => {
                drop(data);
                io.emit(&MORE);
            }
            Push::Whole(bytes) => {
                drop(data);
                return match cell_in_from(bytes) {
                    Some(CellIn::Part { .. } | CellIn::More) | None => Got::Garbled,
                    Some(m) => Got::Msg(m),
                };
            }
            Push::Refused(r) => return Got::Refused(r),
        }
    }
}

/// A host call and its answer, the cell's side (its `exchange`): the call is sent ([`cell_send`])
/// and its answer waited for ([`cell_recv`]). A fetch whose body went in parts may be asked for
/// again from its first part once ([`CellIn::Again`]: the node counted its secrets); an answer
/// whose body is larger than the node passes whole comes [`CellIn::Opened`] and its body piece by
/// piece, each asked for with `More`, gathered here in the cell's own heap — at most `big_max`
/// bytes (over it, or no memory for it: `TooLarge`, and the cell's next message gives the rest up).
/// A message in parts it has no room for is `TooLarge` too.
pub fn cell_call<I: CellIo>(io: &mut I, bytes: &[u8], slot: usize, part: usize, a: &mut Assembly, big_max: usize) -> CellIn {
    let mut again = bytes.len() > slot;
    let answer = loop {
        let got = match cell_send(io, bytes, slot, part) {
            Err(answer) => answer,
            Ok(()) => match cell_recv(io, a) {
                Got::Msg(m) => m,
                Got::Garbled => CellIn::Continue,
                Got::Refused(_) => CellIn::Result { result: Err(crate::ErrCode::TooLarge) },
            },
        };
        match got {
            CellIn::Again if again => again = false,
            m => break m,
        }
    };
    match answer {
        CellIn::Opened { reply, len } => cell_pieces(io, reply, len, big_max),
        // one the cell did not ask for: never a host call's answer
        CellIn::Piece { .. } | CellIn::Again => CellIn::Result { result: Err(crate::ErrCode::Internal) },
        m => m,
    }
}

/// The body of an [`CellIn::Opened`] answer, gathered piece by piece: the answer with its body.
fn cell_pieces<I: CellIo>(io: &mut I, mut reply: crate::HostReply, len: u64, max: usize) -> CellIn {
    let done = |r| CellIn::Result { result: r };
    let mut body = cell::opened_take(&mut reply);
    if body.len() > max || (len as usize > body.len() && len as usize <= max && body.try_reserve_exact(len as usize - body.len()).is_err()) {
        return done(Err(crate::ErrCode::TooLarge));
    }
    loop {
        io.emit(&MORE);
        let (data, end) = match postcard::from_bytes::<CellIn>(io.wait()) {
            Ok(CellIn::Piece { data, end }) => (data, end),
            // not the next piece: the manager gave the answer up
            _ => return done(Err(crate::ErrCode::Internal)),
        };
        if end < 0 {
            return done(cell::opened_err(&reply, crate::ErrCode::from_code(end as i64).unwrap_or(crate::ErrCode::Internal)));
        }
        if body.len() + data.len() > max || body.try_reserve(data.len()).is_err() {
            return done(Err(crate::ErrCode::TooLarge));
        }
        body.extend_from_slice(&data);
        drop(data);
        if end == 1 {
            return done(cell::opened_with(reply, body));
        }
    }
}

/// Decode a gathered `CellIn`. An `Invoke` keeps its body in the buffer it was gathered in (the
/// body is the end of the message, [`cell::invoke_prefix`]): a 10 MiB body is not held twice.
pub fn cell_in_from(mut bytes: Vec<u8>) -> Option<CellIn> {
    if bytes.first() != Some(&0) {
        return postcard::from_bytes(&bytes).ok();
    }
    #[derive(serde::Deserialize)]
    struct Prefix {
        limits: crate::InvokeLimits,
        seed: [u8; 32],
        realtime_ns: u64,
        #[serde(deserialize_with = "crate::pairs::deserialize")]
        env: Vec<(Vec<u8>, Vec<u8>)>,
        head: Vec<u8>,
        body_len: u64,
    }
    let (Prefix { limits, seed, realtime_ns, env, head, body_len }, rest) = postcard::take_from_bytes::<Prefix>(&bytes[1..]).ok()?;
    if rest.len() as u64 != body_len {
        return None;
    }
    let at = bytes.len() - rest.len();
    bytes.drain(..at);
    Some(CellIn::Invoke { limits, seed, realtime_ns, env, head, body: bytes })
}

/// How the manager takes a cell's message in parts, named on its first part.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Take {
    /// Gather it, if the whole message is at most this many bytes (0: no message in parts).
    Upto(usize),
    /// Hand the first part to the caller, which passes the message on as it arrives.
    Relay,
}

/// How a step with the cell failed.
#[derive(Debug, PartialEq, Eq)]
pub enum Fail<E> {
    /// The mailbox exchange itself (the cell is gone).
    Io(E),
    /// The cell broke the protocol of parts.
    Protocol,
}

/// The manager's side: send one encoded `CellIn` (whole if it fits `slot`, else in parts of at most
/// `part` bytes of data) and return the cell's answer to it. `once`: write this into the mailbox,
/// run the cell, read its `CellOut`. A cell that answers a part before the last with anything but
/// `More` does not take the message: that answer is returned (it is what the cell had to say).
pub fn mgr_send<E>(bytes: &[u8], slot: usize, part: usize, once: &mut dyn FnMut(&[u8]) -> Result<CellOut, E>) -> Result<CellOut, E> {
    if bytes.len() <= slot {
        return once(bytes);
    }
    let total = bytes.len() as u32;
    let n = pieces(bytes.len(), part).count();
    let mut out = CellOut::More;
    for (i, (off, len)) in pieces(bytes.len(), part).enumerate() {
        out = once(&cell::part_in(total, off as u32, &bytes[off..off + len]))?;
        if i + 1 < n && out != CellOut::More {
            break;
        }
    }
    Ok(out)
}

/// The manager's side of one step: `first` is the cell's answer to what was just sent; if it is
/// the first part of a message in parts, gather the message (`take(kind)`: under which bound, by
/// its first byte) and return it whole. A message over the bound is refused before a byte of it is
/// kept — a host call with `refuse_call` (its encoded `CellIn::Result { Err(TooLarge) }`), anything
/// else with `Continue` — and the step goes on with what the cell says next. With [`Take::Relay`]
/// the first part comes back as it is.
pub fn mgr_gather<E>(first: CellOut, take: &dyn Fn(u8) -> Take, refuse_call: &[u8], once: &mut dyn FnMut(&[u8]) -> Result<CellOut, E>) -> Result<CellOut, Fail<E>> {
    let mut out = first;
    loop {
        let (total, offset, data) = match out {
            CellOut::Part { total, offset, data } => (total, offset, data),
            CellOut::More => return Err(Fail::Protocol), // nothing in parts was being sent to it
            whole => return Ok(whole),
        };
        let Some(&kind) = data.first() else { return Err(Fail::Protocol) };
        if offset != 0 {
            return Err(Fail::Protocol);
        }
        let limit = match take(kind) {
            Take::Relay => return Ok(CellOut::Part { total, offset, data }),
            Take::Upto(n) => n,
        };
        let mut a = Assembly::new(limit);
        let mut pushed = a.push(total as usize, 0, &data);
        drop(data);
        out = loop {
            match pushed {
                Push::More => {}
                Push::Whole(bytes) => {
                    return match postcard::from_bytes::<CellOut>(&bytes) {
                        Ok(CellOut::Part { .. } | CellOut::More) | Err(_) => Err(Fail::Protocol),
                        Ok(m) => Ok(m),
                    };
                }
                Push::Refused(Refusal::TooLarge | Refusal::NoMemory) => {
                    let answer: &[u8] = if kind == TAG_HOST_CALL { refuse_call } else { &[2] }; // `Continue`
                    break once(answer).map_err(Fail::Io)?;
                }
                Push::Dropped | Push::Refused(_) => return Err(Fail::Protocol),
            }
            match once(&MORE).map_err(Fail::Io)? {
                CellOut::Part { total, offset, data } if offset != 0 => pushed = a.push(total as usize, offset as usize, &data),
                // not the next part: the cell gave the message up (its panic's `Done`, say)
                other => break other,
            }
        };
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::{ErrCode, HostCall, HostReply, InvokeLimits, Outcome, Usage};
    use alloc::vec;
    use std::sync::mpsc::{Receiver, SyncSender, sync_channel};

    /// The manager gives a request in parts up (its client went): a part of total 0 makes the cell
    /// drop what it gathered at once — it answers `More` and the old message cannot go on.
    #[test]
    fn a_part_of_total_0_drops_what_the_cell_gathered() {
        struct Script(Vec<Vec<u8>>, Vec<Vec<u8>>, Vec<u8>);
        impl CellIo for Script {
            fn emit(&mut self, b: &[u8]) {
                self.1.push(b.to_vec());
            }
            fn wait(&mut self) -> &[u8] {
                self.2 = self.0.remove(0);
                &self.2
            }
        }
        let mut io = Script(vec![cell::part_in(1000, 0, &[0; 300]), cell::part_in(0, 0, &[]), cell::part_in(1000, 300, &[0; 300])], vec![], vec![]);
        let mut a = Assembly::new(CELL_IN_MAX);
        assert_eq!(cell_recv(&mut io, &mut a), Got::Refused(Refusal::OutOfOrder));
        assert_eq!(io.1, [MORE.to_vec(), MORE.to_vec()]);
        assert!(!a.open());
        let enc: CellIn = postcard::from_bytes(&cell::part_in(0, 0, &[])).unwrap();
        assert_eq!(enc, CellIn::Part { total: 0, offset: 0, data: vec![] });
    }

    /// The cell's side of a large fetch (GAPS S4): a call in parts asked for again once; an answer
    /// opened and its body in pieces, each asked for; a body that breaks off; one over the bound.
    #[test]
    fn a_large_fetch_goes_out_again_when_asked_and_its_answer_comes_in_pieces() {
        use crate::{ReqHead, RespHead};
        struct Script(Vec<Vec<u8>>, Vec<Vec<u8>>, Vec<u8>);
        impl CellIo for Script {
            fn emit(&mut self, b: &[u8]) {
                self.1.push(b.to_vec());
            }
            fn wait(&mut self) -> &[u8] {
                self.2 = self.0.remove(0);
                &self.2
            }
        }
        let enc = |m: &CellIn| postcard::to_allocvec(m).unwrap();
        let head = ReqHead { method: "POST".into(), url: "https://a.test/up".into(), headers: vec![("x".into(), "y".into())] };
        let call = postcard::to_allocvec(&CellOut::HostCall { call_id: 9, call: HostCall::HttpFetch { head: head.clone(), body: value(2500), timeout_ms: Some(1234) } }).unwrap();
        // what the manager reads of its first part, and of its end
        let fc = cell::fetch_call(&call[..PART_OUT]).unwrap();
        assert_eq!((fc.call_id, fc.body_len, &fc.head), (9, 2500, &cell::FetchHead::Http(head.clone())));
        assert_eq!(&call[fc.body_at..fc.body_at + 2500], &value(2500)[..]);
        assert_eq!(cell::fetch_call_tail(&fc.head, &call[fc.body_at + 2500..]), Some(Some(1234)));
        assert!(call.len() - fc.body_at - 2500 <= cell::FETCH_TAIL_MAX);
        let v1 = postcard::to_allocvec(&CellOut::HostCall { call_id: 1, call: HostCall::Fetch { head: b"{}".to_vec(), body: vec![5; 10] } }).unwrap();
        let f1 = cell::fetch_call(&v1).unwrap();
        assert_eq!((f1.head, f1.body_at + 10), (cell::FetchHead::V1(b"{}".to_vec()), v1.len()));
        let st = postcard::to_allocvec(&CellOut::HostCall { call_id: 2, call: HostCall::FetchStart { head: head.clone(), body: vec![], timeout_ms: None } }).unwrap();
        assert!(matches!(cell::fetch_call(&st), Some(cell::FetchCall { head: cell::FetchHead::Start(_), body_len: 0, .. })));
        let kv = postcard::to_allocvec(&CellOut::HostCall { call_id: 2, call: HostCall::KvGet { ns: vec![], key: vec![] } }).unwrap();
        assert_eq!(cell::fetch_call(&kv), None, "not a fetch");
        assert_eq!(cell::fetch_call(&call[..20]), None, "the head not whole in it");
        // the call goes in parts, the manager asks for it again after the last, then answers open
        let n = call.len().div_ceil(PART_OUT);
        let resp = RespHead { status: 200, headers: vec![] };
        let opened = CellIn::Opened { reply: HostReply::HttpResp { head: resp.clone(), body: value(100) }, len: 3100 };
        let mut script = vec![];
        script.extend(core::iter::repeat_n(MORE.to_vec(), n - 1));
        script.push(cell::AGAIN.to_vec());
        script.extend(core::iter::repeat_n(MORE.to_vec(), n - 1));
        script.push(enc(&opened));
        script.push(cell::piece_in(&value(3000)[100..2000], 0));
        script.push(cell::piece_in(&value(3000)[2000..], 1));
        let mut io = Script(script, vec![], vec![]);
        let got = cell_call(&mut io, &call, SLOT, PART_OUT, &mut Assembly::new(CELL_IN_MAX), 50_000);
        assert_eq!(got, CellIn::Result { result: Ok(HostReply::HttpResp { head: resp.clone(), body: value(3000)[..].to_vec() }) });
        let parts = io.1.iter().filter(|m| m[0] == 3).count();
        assert_eq!(parts, 2 * n, "all of it twice");
        assert_eq!(io.1.iter().filter(|m| **m == MORE).count(), 2, "a More for each piece");
        // a body that breaks off: the error; of FetchWait's: in the request's own result
        let fd = CellIn::Opened { reply: HostReply::FetchDone { id: 4, result: Ok((resp.clone(), vec![1; 10])) }, len: 0 };
        let mut io = Script(vec![enc(&fd), cell::piece_in(&[2; 10], ErrCode::Timeout.code() as i32)], vec![], vec![]);
        let got = cell_call(&mut io, b"small", SLOT, PART_OUT, &mut Assembly::new(CELL_IN_MAX), 50_000);
        assert_eq!(got, CellIn::Result { result: Ok(HostReply::FetchDone { id: 4, result: Err(ErrCode::Timeout) }) });
        let op = CellIn::Opened { reply: HostReply::Http { head: b"{}".to_vec(), body: vec![1; 10] }, len: 0 };
        let mut io = Script(vec![enc(&op), cell::piece_in(&[2; 10], ErrCode::TooLarge.code() as i32)], vec![], vec![]);
        assert_eq!(cell_call(&mut io, b"small", SLOT, PART_OUT, &mut Assembly::new(CELL_IN_MAX), 50_000), CellIn::Result { result: Err(ErrCode::TooLarge) });
        // over the cell's bound: TooLarge, and no More for the rest (its next message gives it up)
        let mut io = Script(vec![enc(&op), cell::piece_in(&[2; 100], 0)], vec![], vec![]);
        assert_eq!(cell_call(&mut io, b"small", SLOT, PART_OUT, &mut Assembly::new(CELL_IN_MAX), 50), CellIn::Result { result: Err(ErrCode::TooLarge) });
        assert_eq!(io.1.iter().filter(|m| **m == MORE).count(), 1);
        // a second Again is the call's answer, as any refusal; one for a call that went whole too
        let mut io = Script(vec![cell::AGAIN.to_vec()], vec![], vec![]);
        assert_eq!(cell_call(&mut io, b"small", SLOT, PART_OUT, &mut Assembly::new(CELL_IN_MAX), 50), CellIn::Result { result: Err(ErrCode::Internal) });
        // the encoders write the variants' own bytes
        assert_eq!(cell::piece_in(&[1, 2], -5), enc(&CellIn::Piece { data: vec![1, 2], end: -5 }));
        assert_eq!(cell::AGAIN.to_vec(), enc(&CellIn::Again));
        assert_eq!(enc(&opened)[0], 5);
        assert_eq!(postcard::to_allocvec(&HostCall::Fetch { head: vec![], body: vec![] }).unwrap()[0], 13);
        assert_eq!(postcard::to_allocvec(&HostCall::HttpFetch { head: head.clone(), body: vec![], timeout_ms: None }).unwrap()[0], 17);
        assert_eq!(postcard::to_allocvec(&HostCall::FetchStart { head, body: vec![], timeout_ms: None }).unwrap()[0], 19);
    }

    #[test]
    fn the_bytes_this_module_writes_by_hand_are_the_enums() {
        assert_eq!(postcard::to_allocvec(&CellIn::More).unwrap(), MORE);
        assert_eq!(postcard::to_allocvec(&CellOut::More).unwrap(), MORE);
        assert_eq!(postcard::to_allocvec(&CellIn::Continue).unwrap(), [2]);
        assert_eq!(postcard::to_allocvec(&CellOut::HostCall { call_id: 0, call: HostCall::Sleep { us: 1 } }).unwrap()[0], TAG_HOST_CALL);
        let done = CellOut::Done { outcome: Outcome::Ok, usage: Usage::default(), response: None, error: None, runtime_init_us: 0, heap_bytes: 0 };
        assert_eq!(postcard::to_allocvec(&done).unwrap()[0], TAG_DONE);
    }

    /// A mailbox of one slot between two threads: the test is the manager, the thread is the cell.
    struct Slot {
        tx: SyncSender<Vec<u8>>,
        rx: Receiver<Vec<u8>>,
        last: Vec<u8>,
        slot: usize,
    }
    impl CellIo for Slot {
        fn emit(&mut self, bytes: &[u8]) {
            assert!(bytes.len() <= self.slot, "a cell's message of {} bytes in a slot of {}", bytes.len(), self.slot);
            self.tx.send(bytes.to_vec()).unwrap();
        }
        fn wait(&mut self) -> &[u8] {
            self.last = self.rx.recv().unwrap();
            &self.last
        }
    }

    const SLOT: usize = 1000;
    const PART_OUT: usize = 300;
    const PART_IN: usize = 900;
    const CELL_IN_MAX: usize = 50_000;

    /// A cell like cell-system/cell: waits for an `Invoke`, makes the host calls its body names
    /// (a `KvPut` of `n` bytes, then a `KvGet`), answers `Done` with what the get returned.
    fn cell(mut io: Slot) {
        let mut a = Assembly::new(CELL_IN_MAX);
        let enc = |m: &CellOut| postcard::to_allocvec(m).unwrap();
        let done = |outcome, response| CellOut::Done { outcome, usage: Usage::default(), response, error: None, runtime_init_us: 0, heap_bytes: 0 };
        loop {
            let body = match cell_recv(&mut io, &mut a) {
                Got::Msg(CellIn::Invoke { body, .. }) => body,
                Got::Refused(r) => {
                    io.emit(&enc(&done(if r == Refusal::TooLarge { Outcome::Trap } else { Outcome::Oom }, None)));
                    continue;
                }
                x => panic!("{x:?}"),
            };
            if body == b"quit" {
                return;
            }
            // exchange(): send, then wait for the answer
            let mut call = |io: &mut Slot, c: HostCall| -> CellIn {
                if let Err(answer) = cell_send(io, &enc(&CellOut::HostCall { call_id: 1, call: c }), SLOT, PART_OUT) {
                    return answer;
                }
                match cell_recv(io, &mut a) {
                    Got::Msg(m) => m,
                    Got::Garbled => CellIn::Continue,
                    Got::Refused(_) => CellIn::Result { result: Err(ErrCode::TooLarge) },
                }
            };
            let put = call(&mut io, HostCall::KvPut { ns: vec![], key: b"k".to_vec(), value: body.clone(), opts: vec![] });
            let resp = match put {
                CellIn::Result { result: Ok(_) } => match call(&mut io, HostCall::KvGet { ns: vec![], key: b"k".to_vec() }) {
                    CellIn::Result { result: Ok(HostReply::Bytes(v)) } => v,
                    CellIn::Result { result: Err(e) } => alloc::format!("get: {e:?}").into_bytes(),
                    x => panic!("{x:?}"),
                },
                CellIn::Result { result: Err(e) } => alloc::format!("put: {e:?}").into_bytes(),
                x => panic!("{x:?}"),
            };
            // emit(Done): one-way; refused → a small Done in its place
            if cell_send(&mut io, &enc(&done(Outcome::Ok, Some((b"head".to_vec(), resp)))), SLOT, PART_OUT).is_err() {
                io.emit(&enc(&done(Outcome::Trap, None)));
            }
        }
    }

    /// The manager's `step_raw` over the test's slot, as cell-system/manager has it; counts the
    /// mailbox exchanges.
    struct Mgr {
        tx: SyncSender<Vec<u8>>,
        rx: Receiver<Vec<u8>>,
        call_max: usize,
        done: Take,
        exchanges: usize,
        peak: usize,
    }
    impl Mgr {
        fn step(&mut self, bytes: &[u8]) -> Result<CellOut, Fail<()>> {
            let (tx, rx) = (self.tx.clone(), &self.rx);
            let (mut n, mut peak) = (0, 0);
            let mut once = |b: &[u8]| -> Result<CellOut, ()> {
                assert!(b.len() <= SLOT, "the manager's message of {} bytes in a slot of {SLOT}", b.len());
                n += 1;
                tx.send(b.to_vec()).map_err(|_| ())?;
                let got = rx.recv().map_err(|_| ())?;
                peak = peak.max(got.len());
                postcard::from_bytes(&got).map_err(|_| ())
            };
            let (call_max, done) = (self.call_max, self.done);
            let first = mgr_send(bytes, SLOT, PART_IN, &mut once).map_err(Fail::Io)?;
            let refuse = postcard::to_allocvec(&CellIn::Result { result: Err(ErrCode::TooLarge) }).unwrap();
            let out = mgr_gather(first, &|kind| if kind == TAG_HOST_CALL { Take::Upto(call_max) } else { done }, &refuse, &mut once);
            self.exchanges += n;
            self.peak = self.peak.max(peak);
            out
        }
    }

    fn rig(call_max: usize, done: Take) -> (Mgr, std::thread::JoinHandle<()>) {
        let (to_cell, cell_rx) = sync_channel(0);
        let (to_mgr, mgr_rx) = sync_channel(0);
        let t = std::thread::spawn(move || cell(Slot { tx: to_mgr, rx: cell_rx, last: Vec::new(), slot: SLOT }));
        (Mgr { tx: to_cell, rx: mgr_rx, call_max, done, exchanges: 0, peak: 0 }, t)
    }

    fn invoke(body: &[u8]) -> Vec<u8> {
        let lim = InvokeLimits { cpu_us: 1, wall_us: 2, mem_bytes: 3 };
        let m = CellIn::Invoke { limits: lim.clone(), seed: [7; 32], realtime_ns: 9, env: vec![(b"A".to_vec(), b"b".to_vec())], head: b"GET /".to_vec(), body: body.to_vec() };
        let whole = postcard::to_allocvec(&m).unwrap();
        let mut v = cell::invoke_prefix(&lim, &[7; 32], 9, &[(b"A".to_vec(), b"b".to_vec())], b"GET /", body.len());
        v.extend_from_slice(body);
        assert_eq!(v, whole);
        whole
    }

    fn value(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 13 % 251) as u8).collect()
    }

    /// The whole road of a large value: an Invoke larger than the slot goes in in parts, the cell's
    /// `KvPut` comes out in parts and is gathered under the plan's bound, the `KvGet` answer goes
    /// in in parts, the `Done` comes out in parts. A small one makes one exchange a message.
    #[test]
    fn a_large_value_crosses_the_mailbox_both_ways_in_parts() {
        let (mut m, t) = rig(20_000, Take::Upto(20_000));
        for n in [10usize, 600, 950, 1000, 5000, 12_345] {
            let v = value(n);
            m.exchanges = 0;
            // Invoke → the cell's KvPut
            let Ok(CellOut::HostCall { call: HostCall::KvPut { value: got, .. }, .. }) = m.step(&invoke(&v)) else { panic!("no put for {n}") };
            assert_eq!(got, v);
            // its answer → the cell's KvGet
            let ok = postcard::to_allocvec(&CellIn::Result { result: Ok(HostReply::Int(1)) }).unwrap();
            let Ok(CellOut::HostCall { call: HostCall::KvGet { .. }, .. }) = m.step(&ok) else { panic!("no get for {n}") };
            // the value → the cell's Done with it
            let val = postcard::to_allocvec(&CellIn::Result { result: Ok(HostReply::Bytes(v.clone())) }).unwrap();
            let Ok(CellOut::Done { outcome: Outcome::Ok, response: Some((_, body)), .. }) = m.step(&val) else { panic!("no done for {n}") };
            assert_eq!(body, v);
            if n <= 600 {
                assert_eq!(m.exchanges, 3, "what fits the slot is one exchange a message, as before");
            } else if n == 12_345 {
                // in: 14 parts of ≤ 900 (Invoke), 1 (Int), 14 (value); out: 42 parts of 300 (put), 42 (done)
                assert!(m.exchanges > 100 && m.exchanges < 130, "{}", m.exchanges);
            }
        }
        assert!(m.peak <= SLOT);
        assert!(m.step(&invoke(b"quit")).is_err());
        t.join().unwrap();
    }

    /// The bound is the manager's and is applied to the first part: a host call over it is answered
    /// `TooLarge` at once (the cell goes on and says so), a `Done` over it ends as the cell's small
    /// `Done`; the cell stays usable.
    #[test]
    fn a_message_over_the_managers_bound_is_refused_on_its_first_part() {
        // Free: no host call in parts at all
        let (mut m, t) = rig(0, Take::Upto(20_000));
        let v = value(3000);
        let Ok(CellOut::Done { outcome: Outcome::Ok, response: Some((_, body)), .. }) = m.step(&invoke(&v)) else { panic!() };
        assert_eq!(body, b"put: TooLarge");
        // 4 parts of the Invoke in (3 `More`, then the cell's first part of the put), the refusal → Done
        assert_eq!(m.exchanges, 5, "nothing of the refused call was taken: one part seen, one answer");
        // a plan with room for the call, none for the response in parts
        (m.call_max, m.done) = (20_000, Take::Upto(0));
        let Ok(CellOut::HostCall { .. }) = m.step(&invoke(&v)) else { panic!() };
        let ok = postcard::to_allocvec(&CellIn::Result { result: Ok(HostReply::Int(1)) }).unwrap();
        let Ok(CellOut::HostCall { .. }) = m.step(&ok) else { panic!() };
        let val = postcard::to_allocvec(&CellIn::Result { result: Ok(HostReply::Bytes(v.clone())) }).unwrap();
        assert!(matches!(m.step(&val), Ok(CellOut::Done { outcome: Outcome::Trap, response: None, .. })));
        // and it serves the next request
        let Ok(CellOut::HostCall { call: HostCall::KvPut { value: got, .. }, .. }) = m.step(&invoke(b"hi")) else { panic!() };
        assert_eq!(got, b"hi");
        let Ok(CellOut::HostCall { .. }) = m.step(&ok) else { panic!() };
        let hi = postcard::to_allocvec(&CellIn::Result { result: Ok(HostReply::Bytes(b"hi".to_vec())) }).unwrap();
        assert!(matches!(m.step(&hi), Ok(CellOut::Done { outcome: Outcome::Ok, .. })));
        assert!(m.step(&invoke(b"quit")).is_err());
        t.join().unwrap();
    }

    /// The cell's bound is its own too: an Invoke over it is refused on the first part with the
    /// cell's `Done`, and the manager stops sending.
    #[test]
    fn a_message_over_the_cells_bound_is_refused_by_the_cell() {
        let (mut m, t) = rig(20_000, Take::Upto(20_000));
        let big = invoke(&value(CELL_IN_MAX));
        assert!(matches!(m.step(&big), Ok(CellOut::Done { outcome: Outcome::Trap, response: None, .. })));
        assert_eq!(m.exchanges, 1, "one part sent, the rest never");
        // an answer over it: the cell tells its guest `TooLarge` and goes on
        let Ok(CellOut::HostCall { .. }) = m.step(&invoke(b"x")) else { panic!() };
        let ok = postcard::to_allocvec(&CellIn::Result { result: Ok(HostReply::Int(1)) }).unwrap();
        let Ok(CellOut::HostCall { .. }) = m.step(&ok) else { panic!() };
        let val = postcard::to_allocvec(&CellIn::Result { result: Ok(HostReply::Bytes(value(CELL_IN_MAX))) }).unwrap();
        let Ok(CellOut::Done { response: Some((_, body)), .. }) = m.step(&val) else { panic!() };
        assert_eq!(body, b"get: TooLarge");
        assert!(m.step(&invoke(b"quit")).is_err());
        t.join().unwrap();
    }

    /// `Relay`: the first part of a `Done` comes back as it is, with the response's head readable
    /// in it; the rest follows on `More`, part by part, and nothing is gathered.
    #[test]
    fn a_done_in_parts_can_be_passed_on_as_it_arrives() {
        let (mut m, t) = rig(20_000, Take::Relay);
        let v = value(4000);
        let Ok(CellOut::HostCall { .. }) = m.step(&invoke(&v)) else { panic!() };
        let ok = postcard::to_allocvec(&CellIn::Result { result: Ok(HostReply::Int(1)) }).unwrap();
        let Ok(CellOut::HostCall { .. }) = m.step(&ok) else { panic!() };
        let val = postcard::to_allocvec(&CellIn::Result { result: Ok(HostReply::Bytes(v.clone())) }).unwrap();
        let Ok(CellOut::Part { total, offset: 0, data }) = m.step(&val) else { panic!() };
        let h = cell::done_head(&data).expect("the head is in the first part");
        assert_eq!((h.outcome, h.head.as_slice(), h.body_len), (Outcome::Ok, &b"head"[..], v.len()));
        let mut body = data[h.body_at..].to_vec();
        let mut at = data.len();
        while at < total as usize {
            m.tx.send(MORE.to_vec()).unwrap();
            let Ok(CellOut::Part { total: t2, offset, data }) = postcard::from_bytes(&m.rx.recv().unwrap()) else { panic!() };
            assert_eq!((t2, offset as usize), (total, at));
            at += data.len();
            body.extend_from_slice(&data);
        }
        body.truncate(h.body_len);
        assert_eq!(body, v);
        assert!(total as usize - h.body_at - h.body_len <= cell::DONE_TAIL_MAX);
        assert!(m.step(&invoke(b"quit")).is_err());
        t.join().unwrap();
    }

    #[test]
    fn a_cell_that_breaks_the_protocol_of_parts_is_a_protocol_error() {
        let refuse = [0u8];
        let take = |_| Take::Upto(100);
        let mut never = |_: &[u8]| -> Result<CellOut, ()> { panic!("nothing to answer") };
        // `More` with nothing sent in parts; a part that is not the first; an empty one
        assert_eq!(mgr_gather(CellOut::More, &take, &refuse, &mut never), Err(Fail::Protocol));
        assert_eq!(mgr_gather(CellOut::Part { total: 10, offset: 5, data: vec![1; 5] }, &take, &refuse, &mut never), Err(Fail::Protocol));
        assert_eq!(mgr_gather(CellOut::Part { total: 10, offset: 0, data: vec![] }, &take, &refuse, &mut never), Err(Fail::Protocol));
        // a part longer than the message; a message that is a part itself; garbage once gathered
        assert_eq!(mgr_gather(CellOut::Part { total: 3, offset: 0, data: vec![1; 5] }, &take, &refuse, &mut never), Err(Fail::Protocol));
        let inner = postcard::to_allocvec(&CellOut::More).unwrap();
        assert_eq!(mgr_gather(CellOut::Part { total: 1, offset: 0, data: inner }, &take, &refuse, &mut never), Err(Fail::Protocol));
        assert_eq!(mgr_gather(CellOut::Part { total: 4, offset: 0, data: vec![0xff; 4] }, &take, &refuse, &mut never), Err(Fail::Protocol));
        // a gap: the cell's next part is not the next — it is taken as a new start of a message
        // (offset 0) or, here, as what the cell said instead: a stray part → protocol
        let mut gap = |b: &[u8]| -> Result<CellOut, ()> {
            assert_eq!(b, MORE);
            Ok(CellOut::Part { total: 10, offset: 7, data: vec![1; 3] })
        };
        assert_eq!(mgr_gather(CellOut::Part { total: 10, offset: 0, data: vec![0; 5] }, &take, &refuse, &mut gap), Err(Fail::Protocol));
        // the cell dies mid-message
        let mut dead = |_: &[u8]| -> Result<CellOut, ()> { Err(()) };
        assert_eq!(mgr_gather(CellOut::Part { total: 10, offset: 0, data: vec![0; 5] }, &take, &refuse, &mut dead), Err(Fail::Io(())));
        // or gives the message up for its panic's Done: that is its answer
        let done = CellOut::Done { outcome: Outcome::Trap, usage: Usage::default(), response: None, error: None, runtime_init_us: 0, heap_bytes: 0 };
        let d2 = done.clone();
        let mut panics = move |_: &[u8]| -> Result<CellOut, ()> { Ok(d2.clone()) };
        assert_eq!(mgr_gather(CellOut::Part { total: 10, offset: 0, data: vec![0; 5] }, &take, &refuse, &mut panics), Ok(done));
    }

    #[test]
    fn a_gathered_invoke_keeps_its_body_and_garbage_is_no_message() {
        let whole = invoke(&value(5000));
        let Some(CellIn::Invoke { body, head, env, .. }) = cell_in_from(whole.clone()) else { panic!() };
        assert_eq!((body, head, env.len()), (value(5000), b"GET /".to_vec(), 1));
        assert_eq!(cell_in_from(whole.clone()), postcard::from_bytes(&whole).ok());
        // a body shorter or longer than it says
        assert_eq!(cell_in_from(whole[..whole.len() - 1].to_vec()), None);
        let mut long = whole.clone();
        long.push(0);
        assert_eq!(cell_in_from(long), None);
        assert_eq!(cell_in_from(vec![]), None);
        assert_eq!(cell_in_from(vec![0]), None);
        assert_eq!(cell_in_from(vec![9, 9]), None);
        let r = postcard::to_allocvec(&CellIn::Result { result: Err(ErrCode::Limit) }).unwrap();
        assert_eq!(cell_in_from(r), Some(CellIn::Result { result: Err(ErrCode::Limit) }));
    }
}
