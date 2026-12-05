// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The native harness: the Storage PD's real code with the seL4 parts replaced by memory —
//! sDDF blk queues and data region in heap memory, a mock sDDF driver serving them from any
//! [`BlockDevice`] (the fault model, a file, RAM), the fnd-log rings in heap memory, the
//! Guardian's [`GuardianLink`] on the other end. Notifications are function calls: [`Harness`]
//! is a [`Pump`] that runs the driver and the PD until nothing moves.
//!
//! The mock driver behaves like sDDF's NVMe driver where it matters: requests are taken in
//! batches and executed and answered in a random order (completions out of order); FLUSH flushes
//! the device (covering what completed before); BARRIER and bad parameters are refused; a device
//! error is `BLK_RESP_ERR_IO`.

use alloc::boxed::Box;
use alloc::rc::Rc;
use core::cell::{RefCell, RefMut};
use alloc::vec;
use alloc::vec::Vec;

use uno_store_log::rng::Rng;
use uno_store_log::{BLOCK, BlockDevice};

use crate::blk::*;
use crate::client::{BlkClient, BlkPlatform, DataRegion, SddfBlockDevice};
use crate::link::{GuardianLink, Pump};
use crate::pd::{Config, GuardianPlatform, StoragePd};
use crate::proto::{RING_HEADER, Ring};

/// The driver end of the queues, over a block device.
pub struct MockDriver<D: BlockDevice> {
    q: BlkQueue,
    data: *mut u8,
    data_size: usize,
    dev: Rc<RefCell<D>>,
    rng: Rng,
    /// Shuffle execution and completion order.
    pub reorder: bool,
    pub requests: u64,
}

unsafe impl<D: BlockDevice + Send> Send for MockDriver<D> {}

impl<D: BlockDevice> MockDriver<D> {
    /// Serves every request in the queue. Returns how many.
    pub fn step(&mut self) -> usize {
        let mut reqs = Vec::new();
        while let Some(r) = self.q.dequeue_req() {
            reqs.push(r);
        }
        if self.reorder {
            for i in (1..reqs.len()).rev() {
                let j = self.rng.below(i as u64 + 1) as usize;
                reqs.swap(i, j);
            }
        }
        let n = reqs.len();
        let mut resps = Vec::with_capacity(n);
        for r in reqs {
            self.requests += 1;
            let (status, count) = self.exec(&r);
            resps.push(BlkResp { status: status as u32, success_count: count, id: r.id });
        }
        if self.reorder {
            for i in (1..resps.len()).rev() {
                let j = self.rng.below(i as u64 + 1) as usize;
                resps.swap(i, j);
            }
        }
        for r in resps {
            let ok = self.q.enqueue_resp(r);
            assert!(ok, "response queue sized like the request queue");
        }
        n
    }

    fn exec(&mut self, r: &BlkReq) -> (RespStatus, u16) {
        let Some(code) = ReqCode::from_u32(r.code) else { return (RespStatus::ErrInvalidParam, 0) };
        match code {
            ReqCode::Barrier => (RespStatus::ErrInvalidParam, 0),
            ReqCode::Flush => match self.dev.borrow_mut().flush() {
                Ok(()) => (RespStatus::Ok, 0),
                Err(_) => (RespStatus::ErrIo, 0),
            },
            ReqCode::Read | ReqCode::Write => {
                let len = r.count as usize * BLOCK;
                let off = r.io_or_offset as usize;
                if r.count == 0 || off % BLOCK != 0 || off + len > self.data_size {
                    return (RespStatus::ErrInvalidParam, 0);
                }
                let buf = unsafe { core::slice::from_raw_parts_mut(self.data.add(off), len) };
                let mut dev = self.dev.borrow_mut();
                let res = if code == ReqCode::Read { dev.read(r.block_number, buf) } else { dev.write(r.block_number, buf) };
                match res {
                    Ok(()) => (RespStatus::Ok, r.count),
                    Err(uno_store_log::DevError::OutOfRange) => (RespStatus::ErrInvalidParam, 0),
                    Err(_) => (RespStatus::ErrIo, 0),
                }
            }
        }
    }
}

/// The blk platform of the harness: `wait` runs the driver.
pub struct HarnessBlk<D: BlockDevice> {
    pub driver: MockDriver<D>,
    pub notifies: u64,
}

impl<D: BlockDevice> BlkPlatform for HarnessBlk<D> {
    fn notify(&mut self) {
        self.notifies += 1;
    }
    fn wait(&mut self) {
        self.driver.step();
    }
}

#[derive(Default)]
pub struct HarnessGuardian {
    pub notifies: u64,
}

impl GuardianPlatform for HarnessGuardian {
    fn notify_guardian(&mut self) {
        self.notifies += 1;
    }
}

/// Memory the PD would get as Microkit regions. Boxed: addresses never move.
struct Regions {
    _blk_req: Box<[u64]>,
    _blk_resp: Box<[u64]>,
    _data: Box<[u64]>,
    _down: Box<[u64]>,
    _up: Box<[u64]>,
}

fn region(bytes: usize) -> Box<[u64]> {
    // 4 KiB alignment for the data region: over-allocate and the user aligns (see `aligned`).
    vec![0u64; bytes.div_ceil(8) + BLOCK / 8].into_boxed_slice()
}

fn aligned(b: &mut [u64]) -> *mut u8 {
    let p = b.as_mut_ptr() as *mut u8;
    unsafe { p.add(p.align_offset(BLOCK)) }
}

#[derive(Clone, Copy, Debug)]
pub struct HarnessConfig {
    pub queue_capacity: u32,
    pub data_blocks: usize,
    pub ring_size: u32,
    pub reorder: bool,
    pub seed: u64,
    pub pd: Config,
}

impl Default for HarnessConfig {
    fn default() -> HarnessConfig {
        HarnessConfig { queue_capacity: 128, data_blocks: 1024, ring_size: 8 << 20, reorder: true, seed: 1, pd: Config::default() }
    }
}

/// The Storage PD, its mock driver and the Guardian's link end, in one process.
pub struct Harness<D: BlockDevice> {
    pub pd: StoragePd<HarnessBlk<D>, HarnessGuardian>,
    /// The device, shared with the mock driver (the PD may drop its side if `init` fails).
    dev: Rc<RefCell<D>>,
    _mem: Regions,
}

// SAFETY: both `Rc`s of the device and the raw region pointers live inside the harness and move
// with it; nothing is shared with another harness or thread.
unsafe impl<D: BlockDevice + Send> Send for Harness<D> {}

impl<D: BlockDevice> Harness<D> {
    /// Boots the PD on `dev` (recovery happens here) and returns it with the Guardian's link.
    pub fn boot(dev: D, cfg: HarnessConfig) -> (Harness<D>, GuardianLink) {
        let mut mem = Regions {
            _blk_req: region(req_queue_size(cfg.queue_capacity)),
            _blk_resp: region(resp_queue_size(cfg.queue_capacity)),
            _data: region(cfg.data_blocks * BLOCK),
            _down: region(RING_HEADER + cfg.ring_size as usize),
            _up: region(RING_HEADER + cfg.ring_size as usize),
        };
        let req = aligned(&mut mem._blk_req);
        let resp = aligned(&mut mem._blk_resp);
        let data = aligned(&mut mem._data);
        let down_p = aligned(&mut mem._down);
        let up_p = aligned(&mut mem._up);
        // SAFETY: the regions are live as long as the harness and never move.
        let (q_client, q_driver, region_c, down, up, down_g, up_g) = unsafe {
            let qc = BlkQueue::new(req, resp, cfg.queue_capacity);
            let qd = BlkQueue::new(req, resp, cfg.queue_capacity);
            let rc = DataRegion::new(data, cfg.data_blocks * BLOCK);
            let down = Ring::init(down_p, cfg.ring_size);
            let up = Ring::init(up_p, cfg.ring_size);
            (qc, qd, rc, down, up, Ring::attach(down_p).unwrap(), Ring::attach(up_p).unwrap())
        };
        let blocks = dev.blocks();
        let dev = Rc::new(RefCell::new(dev));
        let driver = MockDriver { q: q_driver, data, data_size: cfg.data_blocks * BLOCK, dev: dev.clone(), rng: Rng::new(cfg.seed), reorder: cfg.reorder, requests: 0 };
        let client = BlkClient::new(q_client, region_c, blocks, HarnessBlk { driver, notifies: 0 });
        let pd = StoragePd::init(client, down, up, HarnessGuardian::default(), cfg.pd);
        let h = Harness { pd, dev, _mem: mem };
        (h, GuardianLink::new(down_g, up_g))
    }

    fn driver(&mut self) -> Option<&mut MockDriver<D>> {
        self.pd.client_mut().map(|c| &mut c.platform.driver)
    }

    /// Runs driver and PD until nothing moves.
    pub fn run(&mut self) {
        for _ in 0..1_000_000 {
            let d = self.driver().map(|d| d.step()).unwrap_or(0);
            let p = self.pd.step();
            if d == 0 && !p {
                return;
            }
        }
        panic!("harness does not settle");
    }

    /// The device (arm faults, look at it).
    pub fn device_mut(&self) -> RefMut<'_, D> {
        self.dev.borrow_mut()
    }

    /// Shuts down and gives the device back (whatever the PD's state).
    pub fn into_device(self) -> D {
        let Harness { pd, dev, _mem } = self;
        drop(pd);
        match Rc::try_unwrap(dev) {
            Ok(c) => c.into_inner(),
            Err(_) => panic!("device still shared"),
        }
    }
}

impl<D: BlockDevice> Pump for Harness<D> {
    fn pump(&mut self) {
        self.run();
    }
}

/// An [`SddfBlockDevice`] alone over the mock driver (tests of the device itself): the queues and
/// the data region live in it; the driver serves the requests when the client waits.
pub struct LoneDevice<D: BlockDevice> {
    pub dev: SddfBlockDevice<HarnessBlk<D>>,
    _mem: Regions,
}

impl<D: BlockDevice> LoneDevice<D> {
    pub fn new(dev: D, data_blocks: usize, queue_capacity: u32, seed: u64) -> (LoneDevice<D>, Rc<RefCell<D>>) {
        let mut mem = Regions {
            _blk_req: region(req_queue_size(queue_capacity)),
            _blk_resp: region(resp_queue_size(queue_capacity)),
            _data: region(data_blocks * BLOCK),
            _down: region(0),
            _up: region(0),
        };
        let req = aligned(&mut mem._blk_req);
        let resp = aligned(&mut mem._blk_resp);
        let data = aligned(&mut mem._data);
        // SAFETY: the regions are live as long as the device and never move.
        let (qc, qd, rc) = unsafe { (BlkQueue::new(req, resp, queue_capacity), BlkQueue::new(req, resp, queue_capacity), DataRegion::new(data, data_blocks * BLOCK)) };
        let blocks = dev.blocks();
        let dev = Rc::new(RefCell::new(dev));
        let driver = MockDriver { q: qd, data, data_size: data_blocks * BLOCK, dev: dev.clone(), rng: Rng::new(seed), reorder: true, requests: 0 };
        let client = BlkClient::new(qc, rc, blocks, HarnessBlk { driver, notifies: 0 });
        (LoneDevice { dev: SddfBlockDevice::new(client), _mem: mem }, dev)
    }
}
