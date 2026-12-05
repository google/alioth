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
use std::io::{ErrorKind, Write};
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
use crate::virtio::dev::blk::{
    BlkFileSpec, Block, Request, RequestType, SECTOR_SIZE, Status, read_exact_zero_tail,
};
use crate::virtio::dev::{DevSpec, StartParam, Virtio, WakeEvent, WorkerCtl, WorkerParam};
use crate::virtio::queue::QueueReg;
use crate::virtio::queue::split::SplitQueue;
use crate::virtio::queue::tests::GuestQueue;
#[cfg(target_os = "linux")]
use crate::virtio::queue::{Queue, Status as QStatus};
use crate::virtio::tests::{self, DATA_ADDR, FakeIrqSender};
use crate::virtio::worker::WorkerApi;
#[cfg(target_os = "linux")]
use crate::virtio::worker::io_uring::{BufferAction, VirtioIoUring};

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

#[rstest]
#[case(0, 0)]
#[case(1, 1)]
#[case(461, 1)]
#[case(512, 1)]
#[case(513, 2)]
#[case(1000, 2)]
#[case(1024, 2)]
fn capacity_is_rounded_up_to_whole_sectors(#[case] file_len: usize, #[case] expected: u64) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("disk.img");
    File::create(&path)
        .unwrap()
        .write_all(&vec![0xa5; file_len])
        .unwrap();
    let block = Block::new(
        BlkFileSpec {
            path: Box::from(path.as_path()),
            readonly: true,
            api: WorkerApi::default(),
        },
        "test",
    )
    .unwrap();
    assert_eq!(block.config.capacity, expected);
}

#[test]
fn read_exact_zero_tail_cases() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("unaligned.img");
    File::create(&path)
        .unwrap()
        .write_all(&[0xa5; 461])
        .unwrap();
    let file = File::open(&path).unwrap();

    // Full-sector read covers the 461 real bytes and zero-pads the rest.
    let mut buf = [0x5a; SECTOR_SIZE];
    read_exact_zero_tail(&file, &mut buf, 0, 0).unwrap();
    assert!(buf[..461].iter().all(|&b| b == 0xa5));
    assert!(buf[461..].iter().all(|&b| b == 0));

    // Completing after an initial partial read (e.g. io_uring short read before EOF).
    let mut buf = [0x5a; SECTOR_SIZE];
    buf[..200].fill(0xa5);
    read_exact_zero_tail(&file, &mut buf, 0, 200).unwrap();
    assert!(buf[..461].iter().all(|&b| b == 0xa5));
    assert!(buf[461..].iter().all(|&b| b == 0));

    // Completing when the initial read already reached EOF.
    let mut buf = [0x5a; SECTOR_SIZE];
    buf[..461].fill(0xa5);
    read_exact_zero_tail(&file, &mut buf, 0, 461).unwrap();
    assert!(buf[..461].iter().all(|&b| b == 0xa5));
    assert!(buf[461..].iter().all(|&b| b == 0));

    // Read starting beyond EOF is an error.
    let mut buf = [0u8; SECTOR_SIZE];
    let err = read_exact_zero_tail(&file, &mut buf, SECTOR_SIZE as u64, 0).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::UnexpectedEof);

    // Read starting before EOF but extending a full sector or more past EOF is an error.
    let mut buf = [0u8; SECTOR_SIZE * 2];
    let err = read_exact_zero_tail(&file, &mut buf, 0, 0).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::UnexpectedEof);

    // Overflowing offset is rejected.
    let mut buf = [0u8; SECTOR_SIZE];
    let err = read_exact_zero_tail(&file, &mut buf, u64::MAX, 1).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
}

#[rstest]
#[case::mio(WorkerApi::Mio)]
#[cfg_attr(target_os = "linux", case::io_uring(WorkerApi::IoUring))]
fn worker_unaligned_tail_reads(#[case] api: WorkerApi) {
    let dir = TempDir::new().unwrap();
    let short_path = dir.path().join("short.img");
    File::create(&short_path)
        .unwrap()
        .write_all(&[0xa5; 461])
        .unwrap();

    let multi_path = dir.path().join("multi.img");
    let mut multi_data = vec![0xa5; SECTOR_SIZE];
    multi_data.extend_from_slice(&[0x3c; 488]);
    File::create(&multi_path)
        .unwrap()
        .write_all(&multi_data)
        .unwrap();

    let worker = BlkWorker::spawn(&short_path, true, api);
    worker.run(|s| {
        // Single-sector read zero-pads the unaligned tail.
        let (status, written, buf) = s.read(0, SECTOR_SIZE);
        assert_eq!(status, Status::OK);
        assert_eq!(written, SECTOR_SIZE as u32 + 1);
        assert!(buf[..461].iter().all(|&b| b == 0xa5));
        assert!(buf[461..].iter().all(|&b| b == 0));

        // Read starting before EOF and crossing beyond capacity fails.
        let (status, written, _) = s.read(0, SECTOR_SIZE * 2);
        assert_eq!(status, Status::IOERR);
        assert_eq!(written, 1);

        // Read starting at/beyond capacity fails.
        let (status, written, _) = s.read(1, SECTOR_SIZE);
        assert_eq!(status, Status::IOERR);
        assert_eq!(written, 1);
    });
    worker.shutdown();

    let worker = BlkWorker::spawn(&multi_path, true, api);
    worker.run(|s| {
        // Multi-sector read covering an unaligned tail.
        let (status, written, buf) = s.read(0, SECTOR_SIZE * 2);
        assert_eq!(status, Status::OK);
        assert_eq!(written, (SECTOR_SIZE * 2) as u32 + 1);
        assert!(buf[..SECTOR_SIZE].iter().all(|&b| b == 0xa5));
        assert!(buf[SECTOR_SIZE..1000].iter().all(|&b| b == 0x3c));
        assert!(buf[1000..].iter().all(|&b| b == 0));

        // Last-sector read.
        let (status, written, buf) = s.read(1, SECTOR_SIZE);
        assert_eq!(status, Status::OK);
        assert_eq!(written, SECTOR_SIZE as u32 + 1);
        assert!(buf[..488].iter().all(|&b| b == 0x3c));
        assert!(buf[488..].iter().all(|&b| b == 0));

        // Out-of-bounds multi-sector read starting in the last valid sector.
        let (status, written, _) = s.read(1, SECTOR_SIZE * 2);
        assert_eq!(status, Status::IOERR);
        assert_eq!(written, 1);
    });
    worker.shutdown();
}

#[rstest]
#[case::mio(WorkerApi::Mio)]
#[cfg_attr(target_os = "linux", case::io_uring(WorkerApi::IoUring))]
fn worker_unaligned_write_extends_last_sector(#[case] api: WorkerApi) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("rw_unaligned.img");
    File::create(&path)
        .unwrap()
        .write_all(&[0xa5; 461])
        .unwrap();

    let worker = BlkWorker::spawn(&path, false, api);
    worker.run(|s| {
        let (status, written) = s.write(0, &[0x77; SECTOR_SIZE]);
        assert_eq!(status, Status::OK);
        assert_eq!(written, 1);

        let (status, written, buf) = s.read(0, SECTOR_SIZE);
        assert_eq!(status, Status::OK);
        assert_eq!(written, SECTOR_SIZE as u32 + 1);
        assert!(buf.iter().all(|&b| b == 0x77));

        let (status, written) = s.write(1, &[0x88; SECTOR_SIZE]);
        assert_eq!(status, Status::IOERR);
        assert_eq!(written, 1);
    });
    worker.shutdown();
    assert_eq!(fs::metadata(&path).unwrap().len(), SECTOR_SIZE as u64);
}

#[cfg(target_os = "linux")]
#[rstest]
#[case::unknown_type(RequestType(0xff), 0, Status::UNSUPP)]
#[case::sector_out_of_range(RequestType::IN, 1, Status::IOERR)]
fn io_uring_request_changed_in_flight(
    #[case] type_: RequestType,
    #[case] sector: u64,
    #[case] expected: Status,
) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("disk.img");
    File::create(&path)
        .unwrap()
        .write_all(&[0x11; SECTOR_SIZE])
        .unwrap();
    let spec = BlkFileSpec {
        path: Box::from(path.as_path()),
        readonly: true,
        api: WorkerApi::IoUring,
    };
    let mut block = Block::new(spec, "blk").unwrap();

    let ram_bus = Arc::new(tests::fixture_ram_bus());
    let ram = ram_bus.load();
    let regs = tests::fixture_queues(1);
    let reg = &regs[0];
    let mut guest_q = GuestQueue::new(SplitQueue::new(reg, &ram, false).unwrap().unwrap(), reg);
    let mut queue = Queue::<SplitQueue>::new(reg, ram_bus.clone(), false)
        .unwrap()
        .unwrap();

    let req = Request {
        type_: RequestType::IN,
        reserved: 0,
        sector: 0,
    };
    ram.write(REQ_ADDR, req.as_bytes()).unwrap();
    ram.write(STATUS_ADDR, &[0xff]).unwrap();
    let id = guest_q.add_desc(
        &[(REQ_ADDR, size_of::<Request>() as u32)],
        &[(BUF_ADDR, SECTOR_SIZE as u32), (STATUS_ADDR, 1)],
    );

    let mut ring = io_uring::IoUring::new(1).unwrap();
    let (irq_tx, irq_rx) = flume::unbounded();
    let irq_sender = FakeIrqSender { q_tx: irq_tx };
    queue
        .handle_desc(0, &irq_sender, |chain| {
            let action = VirtioIoUring::handle_desc(&mut block, 0, chain).unwrap();
            let BufferAction::Sqe(sqe) = action else {
                panic!("the read is not submitted: {action:?}");
            };
            unsafe { ring.submission().push(&sqe) }.unwrap();
            ring.submit_and_wait(1).unwrap();
            let cqe = ring.completion().next().unwrap();

            // The driver changes the header while the read is in flight.
            let req = Request {
                type_,
                reserved: 0,
                sector,
            };
            ram.write(REQ_ADDR, req.as_bytes()).unwrap();

            let len = block.complete_desc(0, chain, &cqe).unwrap();
            Ok(QStatus::Done { len })
        })
        .unwrap();

    assert_eq!(irq_rx.try_recv(), Ok(0));
    let used = guest_q.get_used().unwrap();
    assert_eq!((used.id, used.len), (id, 1));
    let mut status = [0u8; 1];
    ram.read(STATUS_ADDR, &mut status).unwrap();
    assert_eq!(Status::from(status[0]), expected);
}
