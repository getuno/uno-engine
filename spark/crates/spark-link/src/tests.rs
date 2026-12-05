// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use alloc::vec;
use std::sync::mpsc;
use std::time::Duration;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut b = [0u8; N];
        for x in b.iter_mut() {
            *x = self.next() as u8;
        }
        b
    }
    fn vec(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

const PSK: [u8; 32] = [0x42; 32];

fn pair(rng: &mut Rng) -> (Session, Session, [u8; MSG1_LEN], [u8; MSG2_LEN]) {
    let (init, m1) = Initiator::new(&PSK, rng.bytes()).unwrap();
    let hello = *b"bootid00\0\0\0\0\0\0\0\0";
    let (resp, m2) = respond(&PSK, &m1, rng.bytes(), &hello).unwrap();
    let (ini, h) = init.finish(&m2).unwrap();
    assert_eq!(h, hello);
    (ini, resp, m1, m2)
}

fn snow_builder<'a>(psk: &'a [u8; 32]) -> snow::Builder<'a> {
    let params: snow::params::NoiseParams = core::str::from_utf8(PROTOCOL).unwrap().parse().unwrap();
    snow::Builder::new(params).psk(0, psk).prologue(PROLOGUE)
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

/// The published test vector for exactly this protocol name: the cacophony set, entry
/// "Noise_NNpsk0_25519_ChaChaPoly_SHA256" (the copy shipped with snow 0.9.6, tests/vectors/cacophony.txt,
/// sha256 3bde7c09a6f349ee11c825c50fcc02649f8f02a47c857a459206b357f9386cae). The vector has its own
/// prologue and payload lengths, so the handshake steps are spelled out here on the crate's own
/// `Symmetric`, `dh` and `public` (the order of steps in `Initiator` / `respond` is what the tests
/// against snow check); the transport messages go through `Session::seal` / `open` as they are.
#[test]
fn the_published_nnpsk0_vector() {
    let prologue = unhex("4a6f686e2047616c74");
    let psk = unhex("54686973206973206d7920417573747269616e20706572737065637469766521");
    let ie: [u8; 32] = unhex("893e28b9dc6ca8d611ab664754b8ceb7bac5117349a4439a6b0569da977c464a").try_into().unwrap();
    let re: [u8; 32] = unhex("bbdb4cdbd309f1a1f2e1456967fe288cadd6f712d65dc7b7793d5e63da6b375b").try_into().unwrap();
    let hash = unhex("f4d03dc34495c95729ea6de9e1b59004b59733102488b3e24bc441e0be208eaf");
    let msgs: [(&str, &str); 6] = [
        (
            "4c756477696720766f6e204d69736573",
            "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c794479b962b8aff8485742ac32f905ba45369e2465fb59e138a93d67a0d1266b6a54",
        ),
        (
            "4d757272617920526f746862617264",
            "95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f144808843d6062704d5a9c422a8e834423f8c1feada7e8d0d910a1a2cd030fb584221e3",
        ),
        ("462e20412e20486179656b", "e632c3763d7669067383433197a3baddf146e9e70ad4b4e9e59e0f"),
        ("4361726c204d656e676572", "64c6bee32ea91c8474bb4c21d7a700109ad45af77b29764ba5eb1e"),
        ("4a65616e2d426170746973746520536179", "e2fa0bed0603b62d3ccac2ecabbf3fe33f3e86514909b323361626266cb2471cc8"),
        (
            "457567656e2042f6686d20766f6e2042617765726b",
            "0c01dc9cec1fe4ddd692e8dd32188aa351088dc91183639a53b57aa4692b5ebdef8b8ca111",
        ),
    ];
    let start = || {
        let h: [u8; 32] = Sha256::digest(PROTOCOL).into();
        let mut s = Symmetric { ck: h, h, k: [0; 32], n: 0 };
        s.mix_hash(&prologue);
        s
    };

    // -> psk, e   (initiator writes, responder reads)
    let ie_pub = public(&ie);
    let p1 = unhex(msgs[0].0);
    let mut i = start();
    i.mix_key_and_hash(&psk);
    i.mix_hash(&ie_pub);
    i.mix_key(&ie_pub);
    let mut m1 = vec![0u8; 32 + p1.len() + TAG_LEN];
    m1[..32].copy_from_slice(&ie_pub);
    i.encrypt_and_hash(&p1, &mut m1[32..]).unwrap();
    assert_eq!(m1, unhex(msgs[0].1), "handshake message 1");

    let mut r = start();
    r.mix_key_and_hash(&psk);
    r.mix_hash(&ie_pub);
    r.mix_key(&ie_pub);
    let mut got = vec![0u8; p1.len()];
    r.decrypt_and_hash(&m1[32..], &mut got).unwrap();
    assert_eq!(got, p1);

    // <- e, ee   (responder writes, initiator reads)
    let re_pub = public(&re);
    let p2 = unhex(msgs[1].0);
    r.mix_hash(&re_pub);
    r.mix_key(&re_pub);
    r.mix_key(&dh(&re, &ie_pub).unwrap());
    let mut m2 = vec![0u8; 32 + p2.len() + TAG_LEN];
    m2[..32].copy_from_slice(&re_pub);
    r.encrypt_and_hash(&p2, &mut m2[32..]).unwrap();
    assert_eq!(m2, unhex(msgs[1].1), "handshake message 2");

    i.mix_hash(&re_pub);
    i.mix_key(&re_pub);
    i.mix_key(&dh(&ie, &re_pub).unwrap());
    let mut got = vec![0u8; p2.len()];
    i.decrypt_and_hash(&m2[32..], &mut got).unwrap();
    assert_eq!(got, p2);
    assert_eq!(i.h, r.h);
    assert_eq!(i.h.to_vec(), hash, "handshake hash");

    // Transport: a record is a u16 length and AEAD(kind || data) with an empty AD and a counter nonce, so
    // a vector payload is "kind = its first byte, data = the rest" and the ciphertext must match as is.
    let (i2r, r2i) = i.split();
    assert_eq!(r.split(), (i2r, r2i));
    let mut ini = Session { tx_k: i2r, tx_n: 0, rx_k: r2i, rx_n: 0 };
    let mut resp = Session { tx_k: r2i, tx_n: 0, rx_k: i2r, rx_n: 0 };
    for (n, (p, c)) in msgs[2..].iter().enumerate() {
        let (p, c) = (unhex(p), unhex(c));
        let (from, to) = if n % 2 == 0 { (&mut ini, &mut resp) } else { (&mut resp, &mut ini) };
        let mut rec = Vec::new();
        from.seal(p[0], &p[1..], &mut rec).unwrap();
        assert_eq!(rec[..2], (c.len() as u16).to_be_bytes());
        assert_eq!(rec[2..], c[..], "transport message {}", n + 1);
        let (kind, data) = to.open(&mut rec[2..]).unwrap();
        assert_eq!((kind, data), (p[0], &p[1..]));
    }
}

#[test]
fn handshake_and_records_against_snow_as_responder() {
    let mut rng = Rng(0x1111_2222_3333_4444);
    let mut theirs = snow_builder(&PSK).build_responder().unwrap();
    let (init, m1) = Initiator::new(&PSK, rng.bytes()).unwrap();
    let mut buf = [0u8; 65535];
    let n = theirs.read_message(&m1, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"SPRKLNK1\0\0\0\0\0\0\0\0");
    let hello = *b"0123456789abcdef";
    let mut m2 = [0u8; MSG2_LEN];
    assert_eq!(theirs.write_message(&hello, &mut m2).unwrap(), MSG2_LEN);
    let (mut ours, h) = init.finish(&m2).unwrap();
    assert_eq!(h, hello);
    let mut theirs = theirs.into_transport_mode().unwrap();
    for i in 0..200usize {
        let n = if i == 0 { 0 } else if i == 1 { MAX_DATA } else { rng.next() as usize % 3000 };
        let data = rng.vec(n);
        // ours -> snow
        let mut rec = Vec::new();
        ours.seal(REC_DATA, &data, &mut rec).unwrap();
        assert_eq!(u16::from_be_bytes([rec[0], rec[1]]) as usize, rec.len() - 2);
        let n = theirs.read_message(&rec[2..], &mut buf).unwrap();
        assert_eq!((buf[0], &buf[1..n]), (REC_DATA, &data[..]));
        // snow -> ours
        let mut plain = vec![REC_PONG];
        plain.extend_from_slice(&data);
        let n = theirs.write_message(&plain, &mut buf).unwrap();
        let (kind, got) = ours.open(&mut buf[..n]).unwrap();
        assert_eq!((kind, got), (REC_PONG, &data[..]));
    }
}

#[test]
fn handshake_and_records_against_snow_as_initiator() {
    let mut rng = Rng(0x5555_6666_7777_8888);
    let mut theirs = snow_builder(&PSK).build_initiator().unwrap();
    let mut m1 = [0u8; MSG1_LEN];
    assert_eq!(theirs.write_message(b"SPRKLNK1\0\0\0\0\0\0\0\0", &mut m1).unwrap(), MSG1_LEN);
    let hello = *b"fedcba9876543210";
    let (mut ours, m2) = respond(&PSK, &m1, rng.bytes(), &hello).unwrap();
    let mut buf = [0u8; 65535];
    let n = theirs.read_message(&m2, &mut buf).unwrap();
    assert_eq!(&buf[..n], &hello);
    let mut theirs = theirs.into_transport_mode().unwrap();
    for _ in 0..100 {
        let n = rng.next() as usize % 5000;
        let data = rng.vec(n);
        let mut plain = vec![REC_DATA];
        plain.extend_from_slice(&data);
        let n = theirs.write_message(&plain, &mut buf).unwrap();
        assert_eq!(ours.open(&mut buf[..n]).unwrap(), (REC_DATA, &data[..]));
        let mut rec = Vec::new();
        ours.seal(REC_PING, &data, &mut rec).unwrap();
        let n = theirs.read_message(&rec[2..], &mut buf).unwrap();
        assert_eq!((buf[0], &buf[1..n]), (REC_PING, &data[..]));
    }
    // a message 1 whose hello is not ours is refused although its key is right
    let mut theirs = snow_builder(&PSK).build_initiator().unwrap();
    theirs.write_message(b"SPRKLNK2\0\0\0\0\0\0\0\0", &mut m1).unwrap();
    assert_eq!(respond(&PSK, &m1, rng.bytes(), &hello).err(), Some(Error::Format));
}

#[test]
fn without_the_key_nothing_is_accepted() {
    let mut rng = Rng(9);
    let other = [0x43; 32];
    let (init, m1) = Initiator::new(&other, rng.bytes()).unwrap();
    assert_eq!(respond(&PSK, &m1, rng.bytes(), &[0; 16]).err(), Some(Error::Auth));
    // the responder's answer under another key is refused by the initiator
    let (_, m2) = respond(&other, &m1, rng.bytes(), &[0; 16]).unwrap();
    let (init2, _) = Initiator::new(&PSK, rng.bytes()).unwrap();
    assert_eq!(init2.finish(&m2).err(), Some(Error::Auth));
    drop(init);
    // garbage, all zeros, low-order points
    for _ in 0..20_000 {
        assert!(respond(&PSK, &rng.bytes(), rng.bytes(), &[0; 16]).is_err());
    }
    assert!(respond(&PSK, &[0; MSG1_LEN], rng.bytes(), &[0; 16]).is_err());
}

#[test]
fn every_flipped_bit_of_the_handshake_is_refused() {
    let mut rng = Rng(77);
    let e_i: [u8; 32] = rng.bytes();
    let e_r: [u8; 32] = rng.bytes();
    let (_, m1) = Initiator::new(&PSK, e_i).unwrap();
    for bit in 0..MSG1_LEN * 8 {
        let mut m = m1;
        m[bit / 8] ^= 1 << (bit % 8);
        assert!(respond(&PSK, &m, e_r, &[1; 16]).is_err(), "message 1, bit {bit}");
    }
    let (_, m2) = respond(&PSK, &m1, e_r, &[1; 16]).unwrap();
    for bit in 0..MSG2_LEN * 8 {
        let mut m = m2;
        m[bit / 8] ^= 1 << (bit % 8);
        let (init, _) = Initiator::new(&PSK, e_i).unwrap();
        assert!(init.finish(&m).is_err(), "message 2, bit {bit}");
    }
    // a low-order public key in message 2 (all zeros) is refused before anything is decrypted
    let (init, _) = Initiator::new(&PSK, e_i).unwrap();
    assert_eq!(init.finish(&[0; MSG2_LEN]).err(), Some(Error::Auth));
}

#[test]
fn records_changed_replayed_reordered_or_from_another_session_are_refused() {
    let mut rng = Rng(5);
    let (mut a, mut b, m1, _) = pair(&mut rng);
    let mut r1 = Vec::new();
    a.seal(REC_DATA, b"first", &mut r1).unwrap();
    let mut r2 = Vec::new();
    a.seal(REC_DATA, b"second", &mut r2).unwrap();
    // out of order
    let (mut x, mut y) = (r1[2..].to_vec(), r2[2..].to_vec());
    assert_eq!(b.open(&mut y.clone()).err(), Some(Error::Auth));
    // in order
    assert_eq!(b.open(&mut x.clone()).unwrap(), (REC_DATA, &b"first"[..]));
    // replay of the first
    assert_eq!(b.open(&mut x).err(), Some(Error::Auth));
    // every flipped bit of the second
    for bit in 0..y.len() * 8 {
        let mut m = y.clone();
        m[bit / 8] ^= 1 << (bit % 8);
        assert_eq!(b.open(&mut m).err(), Some(Error::Auth), "bit {bit}");
    }
    // truncated, extended
    assert!(b.open(&mut y[..y.len() - 1].to_vec()).is_err());
    assert!(b.open(&mut [&y[..], &[0]].concat()).is_err());
    assert_eq!(b.open(&mut [0u8; MIN_RECORD - 1]).err(), Some(Error::Format));
    assert_eq!(b.open(&mut vec![0u8; MAX_RECORD + 1]).err(), Some(Error::Format));
    // untouched, it still opens: failures did not advance the counter
    assert_eq!(b.open(&mut y).unwrap(), (REC_DATA, &b"second"[..]));
    // our own records do not open on our own side (the two directions have different keys)
    let mut r3 = Vec::new();
    a.seal(REC_DATA, b"x", &mut r3).unwrap();
    assert_eq!(a.open(&mut r3[2..].to_vec()).err(), Some(Error::Auth));

    // A recorded session replayed to the responder: message 1 is accepted as far as message 2 (the
    // responder cannot know yet), but with its fresh ephemeral the recorded records are worthless.
    let (mut b2, m2b) = respond(&PSK, &m1, rng.bytes(), &[0; 16]).unwrap();
    assert_eq!(m2b.len(), MSG1_LEN, "no amplification");
    assert_eq!(b2.open(&mut r1[2..].to_vec()).err(), Some(Error::Auth));
    assert_eq!(a.seal(REC_DATA, &vec![0; MAX_DATA + 1], &mut Vec::new()).err(), Some(Error::Format));
}

#[test]
fn record_buffer_takes_any_fragmentation_and_no_garbage() {
    let mut rng = Rng(123);
    let (mut a, mut b, _, _) = pair(&mut rng);
    let mut stream = Vec::new();
    let mut sent = Vec::new();
    for _ in 0..300 {
        let n = rng.next() as usize % 2000;
        let d = rng.vec(n);
        a.seal(REC_DATA, &d, &mut stream).unwrap();
        sent.push(d);
    }
    let mut rb = RecordBuf::new();
    let (mut off, mut got) = (0, Vec::new());
    while off < stream.len() {
        let n = (1 + rng.next() as usize % 700).min(stream.len() - off).min(rb.want());
        assert!(n > 0);
        assert_eq!(rb.push(&stream[off..off + n]).unwrap(), n);
        off += n;
        if rb.want() == 0 {
            let (k, d) = b.open(rb.body().unwrap()).unwrap();
            assert_eq!(k, REC_DATA);
            got.push(d.to_vec());
            rb.clear();
        }
    }
    assert_eq!(got, sent);
    // garbage: a bad length is an error at once, a plausible one fails authentication; never a panic
    let mut bad_len = 0;
    for _ in 0..200_000 {
        let mut rb = RecordBuf::new();
        let n = 2 + rng.next() as usize % 64;
        let junk = rng.vec(n);
        let mut off = 0;
        let mut failed = false;
        while off < junk.len() && rb.want() > 0 {
            match rb.push(&junk[off..]) {
                Ok(n) => off += n.max(1),
                Err(_) => {
                    failed = true;
                    break;
                }
            }
        }
        if failed {
            bad_len += 1;
        } else if let Some(body) = rb.body() {
            assert!(b.open(body).is_err());
        }
        assert!(rb.want() <= 2 + MAX_RECORD);
    }
    assert!(bad_len > 0);
    for len in [0u16, 1, 16, (MAX_RECORD + 1) as u16, u16::MAX] {
        assert_eq!(RecordBuf::new().push(&len.to_be_bytes()), Err(Error::Format), "length {len}");
    }
    assert_eq!(RecordBuf::new().push(&(MIN_RECORD as u16).to_be_bytes()), Ok(2));
    assert_eq!(RecordBuf::new().push(&(MAX_RECORD as u16).to_be_bytes()), Ok(2));
}

#[test]
fn key_file_format() {
    let hex = "00112233445566778899aabbccddeeff00112233445566778899AABBCCDDEEFF";
    let k = parse_key(&std::format!("  {hex}\n")).unwrap();
    assert_eq!((k[0], k[1], k[15], k[31]), (0x00, 0x11, 0xff, 0xff));
    assert!(parse_key(&hex[1..]).is_none() && parse_key(&hex.replace('a', "g")).is_none() && parse_key("").is_none());
}

// ---------------------------------------------------------------- the std client over an in-memory pipe
#[cfg(feature = "std")]
mod client {
    use super::*;
    use crate::client::Client;
    use std::io::{self, Read, Write};
    use std::string::ToString;

    /// One end of an in-memory duplex stream whose reads time out.
    struct Pipe {
        tx: mpsc::Sender<Vec<u8>>,
        rx: mpsc::Receiver<Vec<u8>>,
        pending: Vec<u8>,
        timeout: Duration,
    }
    fn pipe(timeout: Duration) -> (Pipe, Pipe) {
        let (a_tx, b_rx) = mpsc::channel();
        let (b_tx, a_rx) = mpsc::channel();
        (
            Pipe { tx: a_tx, rx: a_rx, pending: Vec::new(), timeout },
            Pipe { tx: b_tx, rx: b_rx, pending: Vec::new(), timeout: Duration::from_secs(30) },
        )
    }
    impl Read for Pipe {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.pending.is_empty() {
                match self.rx.recv_timeout(self.timeout) {
                    Ok(v) => self.pending = v,
                    Err(mpsc::RecvTimeoutError::Timeout) => return Err(io::ErrorKind::WouldBlock.into()),
                    Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(0),
                }
            }
            let n = buf.len().min(self.pending.len());
            buf[..n].copy_from_slice(&self.pending[..n]);
            self.pending.drain(..n);
            Ok(n)
        }
    }
    impl Write for Pipe {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.tx.send(buf.to_vec()).map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// A responder that echoes data records, answers pings (unless told to go silent after
    /// `answer_pings` of them) and can corrupt its `corrupt_nth` outgoing record.
    fn server(mut p: Pipe, psk: [u8; 32], answer_pings: usize, corrupt_nth: Option<usize>) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            let mut m1 = [0u8; MSG1_LEN];
            if p.read_exact(&mut m1).is_err() {
                return;
            }
            let Ok((mut s, m2)) = respond(&psk, &m1, [7; 32], b"BOOT-ID!\0\0\0\0\0\0\0\0") else { return };
            p.write_all(&m2).unwrap();
            let (mut rb, mut pings, mut sent) = (RecordBuf::new(), 0, 0);
            loop {
                let mut tmp = [0u8; 1024];
                let want = rb.want().min(tmp.len());
                match p.read(&mut tmp[..want]) {
                    Ok(0) | Err(_) => return,
                    Ok(n) => {
                        rb.push(&tmp[..n]).unwrap();
                    }
                }
                if rb.want() > 0 {
                    continue;
                }
                let Ok((kind, data)) = s.open(rb.body().unwrap()) else { return };
                let mut out = Vec::new();
                match kind {
                    REC_DATA => s.seal(REC_DATA, data, &mut out).unwrap(),
                    REC_PING => {
                        pings += 1;
                        if pings <= answer_pings {
                            s.seal(REC_PONG, data, &mut out).unwrap();
                        }
                    }
                    _ => {}
                }
                rb.clear();
                if !out.is_empty() {
                    sent += 1;
                    if corrupt_nth == Some(sent) {
                        let last = out.len() - 1;
                        out[last] ^= 1;
                    }
                    if p.write_all(&out).is_err() {
                        return;
                    }
                }
            }
        })
    }

    #[test]
    fn frames_go_through_and_the_boot_id_is_known() {
        let (c, s) = pipe(Duration::from_secs(5));
        let h = server(s, PSK, usize::MAX, None);
        let mut cl = Client::connect(c, &PSK, [9; 32]).unwrap();
        assert_eq!(&cl.boot_id, b"BOOT-ID!");
        let mut rng = Rng(4);
        for n in [0usize, 1, 100, MAX_DATA, MAX_DATA + 1, 5 * MAX_DATA + 17] {
            let data = rng.vec(n);
            cl.write_all(&data).unwrap();
            let mut back = vec![0u8; n];
            cl.read_exact(&mut back).unwrap();
            assert_eq!(back, data);
        }
        cl.probe(Duration::from_secs(5)).unwrap();
        drop(cl);
        h.join().unwrap();
    }

    #[test]
    fn a_wrong_key_gets_no_answer_and_a_changed_record_ends_the_link() {
        let (c, s) = pipe(Duration::from_millis(200));
        let h = server(s, [1; 32], usize::MAX, None);
        let e = Client::connect(c, &PSK, [9; 32]).err().unwrap();
        assert!(e.to_string().contains("did not answer the handshake"), "{e}");
        h.join().unwrap();

        let (c, s) = pipe(Duration::from_secs(5));
        let h = server(s, PSK, usize::MAX, Some(2)); // record 1 is the pong to our first ping
        let mut cl = Client::connect(c, &PSK, [9; 32]).unwrap();
        cl.write_all(b"hello").unwrap();
        let mut back = [0u8; 5];
        let e = cl.read_exact(&mut back).err().unwrap();
        assert!(e.to_string().contains("failed authentication"), "{e}");
        drop(cl);
        h.join().unwrap();
    }

    #[test]
    fn a_silent_peer_is_noticed_by_the_probe() {
        // The read timeout also bounds the handshake: long enough for the responder's thread to
        // get the CPU while the rest of the suite runs next to it.
        let (c, s) = pipe(Duration::from_millis(250));
        let h = server(s, PSK, 1, None); // answers the first ping only
        let mut cl = Client::connect(c, &PSK, [9; 32]).unwrap();
        let t = std::time::Instant::now();
        let e = cl.probe(Duration::from_millis(300)).err().unwrap();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert!(t.elapsed() < Duration::from_secs(3));
        drop(cl);
        h.join().unwrap();
    }
}
