// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use flume::Receiver;
use rstest::rstest;
use tempfile::TempDir;
use zerocopy::IntoBytes;

use crate::mem::mapped::{Ram, RamBus};
use crate::virtio::VirtioFeature;
use crate::virtio::dev::blk::{BlkFileSpec, Request, RequestType, SECTOR_SIZE, Status};
use crate::virtio::dev::{DevSpec, StartParam, Virtio, WakeEvent, WorkerCtl, WorkerParam};
use crate::virtio::queue::QueueReg;
use crate::virtio::queue::split::SplitQueue;
use crate::virtio::queue::tests::GuestQueue;
use crate::virtio::tests::{self, DATA_ADDR, FakeIrqSender};
use crate::virtio::worker::WorkerApi;

const TIMEOUT: Duration = Duration::from_secs(5);
const REQ_ADDR: u64 = DATA_ADDR;
const STATUS_ADDR: u64 = DATA_ADDR + 0x100;
const BUF_ADDR: u64 = DATA_ADDR + 0x1000;

struct BlkWorker {
    ram_bus: Arc<RamBus>,
    regs: Arc<[QueueReg]>,
    ctl: WorkerCtl<FakeIrqSender>,
    irq_rx: Receiver<u16>,
    handle: JoinHandle<()>,
}

impl BlkWorker {
    fn spawn(path: &Path, readonly: bool, api: WorkerApi) -> Self {
        let dev = BlkFileSpec {
            path: Box::from(path),
            readonly,
            api,
        }
        .build("blk")
        .unwrap();
        let ram_bus = Arc::new(tests::fixture_ram_bus());
        let regs: Arc<[QueueReg]> = Arc::from(tests::fixture_queues(1));
        let (event_tx, event_rx) = flume::unbounded();
        let (report_tx, report_rx) = flume::unbounded();
        let (handle, notifier) = dev
            .spawn_worker(WorkerParam {
                event_rx,
                report_tx,
                memory: ram_bus.clone(),
                queue_regs: regs.clone(),
            })
            .unwrap();
        let (irq_tx, irq_rx) = flume::unbounded();
        let ctl = WorkerCtl::new("blk".into(), event_tx, notifier, report_rx);
        let param = StartParam {
            feature: VirtioFeature::VERSION_1.bits(),
            irq_sender: Arc::new(FakeIrqSender { q_tx: irq_tx }),
            notifiers: None,
        };
        assert!(ctl.wake(WakeEvent::Start { param }));
        Self {
            ram_bus,
            regs,
            ctl,
            irq_rx,
            handle,
        }
    }

    fn run<F>(&self, f: F)
    where
        F: FnOnce(&mut BlkSession<'_>),
    {
        let ram = self.ram_bus.load();
        let reg = &self.regs[0];
        let guest_q = GuestQueue::new(SplitQueue::new(reg, &ram, false).unwrap().unwrap(), reg);
        let mut session = BlkSession {
            worker: self,
            ram: &ram,
            guest_q,
        };
        f(&mut session);
    }

    fn shutdown(self) {
        assert!(self.ctl.wake(WakeEvent::Shutdown));
        self.handle.join().unwrap();
    }
}

struct BlkSession<'a> {
    worker: &'a BlkWorker,
    ram: &'a Ram,
    guest_q: GuestQueue<SplitQueue>,
}

impl BlkSession<'_> {
    fn read(&mut self, sector: u64, len: usize) -> (Status, u32, Vec<u8>) {
        let req = Request {
            type_: RequestType::IN,
            reserved: 0,
            sector,
        };
        self.ram.write(REQ_ADDR, req.as_bytes()).unwrap();
        self.ram.write(BUF_ADDR, &vec![0x5a; len]).unwrap();
        self.ram.write(STATUS_ADDR, &[0xff]).unwrap();

        let id = self.guest_q.add_desc(
            &[(REQ_ADDR, size_of::<Request>() as u32)],
            &[(BUF_ADDR, len as u32), (STATUS_ADDR, 1)],
        );
        assert!(self.worker.ctl.wake(WakeEvent::Notify { q_index: 0 }));
        assert_eq!(self.worker.irq_rx.recv_timeout(TIMEOUT), Ok(0));
        let used = self.guest_q.get_used().unwrap();
        assert_eq!(used.id, id);

        let mut status = [0u8; 1];
        self.ram.read(STATUS_ADDR, &mut status).unwrap();
        let mut buf = vec![0u8; len];
        self.ram.read(BUF_ADDR, &mut buf).unwrap();
        (Status::from(status[0]), used.len, buf)
    }

    fn write(&mut self, sector: u64, data: &[u8]) -> (Status, u32) {
        let req = Request {
            type_: RequestType::OUT,
            reserved: 0,
            sector,
        };
        self.ram.write(REQ_ADDR, req.as_bytes()).unwrap();
        self.ram.write(BUF_ADDR, data).unwrap();
        self.ram.write(STATUS_ADDR, &[0xff]).unwrap();

        let id = self.guest_q.add_desc(
            &[
                (REQ_ADDR, size_of::<Request>() as u32),
                (BUF_ADDR, data.len() as u32),
            ],
            &[(STATUS_ADDR, 1)],
        );
        assert!(self.worker.ctl.wake(WakeEvent::Notify { q_index: 0 }));
        assert_eq!(self.worker.irq_rx.recv_timeout(TIMEOUT), Ok(0));
        let used = self.guest_q.get_used().unwrap();
        assert_eq!(used.id, id);

        let mut status = [0u8; 1];
        self.ram.read(STATUS_ADDR, &mut status).unwrap();
        (Status::from(status[0]), used.len)
    }
}

#[rstest]
#[case::mio(WorkerApi::Mio)]
#[cfg_attr(target_os = "linux", case::io_uring(WorkerApi::IoUring))]
fn worker_aligned_and_empty_bounds(#[case] api: WorkerApi) {
    let dir = TempDir::new().unwrap();
    let aligned_path = dir.path().join("aligned.img");
    File::create(&aligned_path)
        .unwrap()
        .write_all(&[0x11; SECTOR_SIZE])
        .unwrap();

    let empty_path = dir.path().join("empty.img");
    File::create(&empty_path).unwrap();

    let worker = BlkWorker::spawn(&aligned_path, false, api);
    worker.run(|s| {
        let (status, written, buf) = s.read(0, SECTOR_SIZE);
        assert_eq!(status, Status::OK);
        assert_eq!(written, SECTOR_SIZE as u32 + 1);
        assert!(buf.iter().all(|&b| b == 0x11));

        // Out-of-bounds read starting before EOF on an aligned image must fail.
        let (status, written, _) = s.read(0, SECTOR_SIZE * 2);
        assert_eq!(status, Status::IOERR);
        assert_eq!(written, 1);

        // Overflowing sector fails cleanly.
        let (status, written, _) = s.read(u64::MAX, SECTOR_SIZE);
        assert_eq!(status, Status::IOERR);
        assert_eq!(written, 1);

        // Unaligned data buffer length fails.
        let (status, written, _) = s.read(0, 461);
        assert_eq!(status, Status::IOERR);
        assert_eq!(written, 1);

        // Out-of-bounds write must fail and not extend the file.
        let (status, written) = s.write(1, &[0x22; SECTOR_SIZE]);
        assert_eq!(status, Status::IOERR);
        assert_eq!(written, 1);
    });
    worker.shutdown();
    assert_eq!(
        fs::metadata(&aligned_path).unwrap().len(),
        SECTOR_SIZE as u64
    );

    let worker = BlkWorker::spawn(&empty_path, true, api);
    worker.run(|s| {
        let (status, written, _) = s.read(0, SECTOR_SIZE);
        assert_eq!(status, Status::IOERR);
        assert_eq!(written, 1);
    });
    worker.shutdown();
}
