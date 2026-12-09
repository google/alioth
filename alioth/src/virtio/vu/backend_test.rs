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

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use assert_matches::assert_matches;
use flume::{Receiver, Sender};
use mio::{Events, Interest, Poll, Token};
use parking_lot::RwLock;
use zerocopy::{FromZeros, IntoBytes};

use crate::mem;
use crate::mem::emulated::{Action, Mmio};
use crate::mem::mapped::RamBus;
use crate::sync::notifier::Notifier;
use crate::virtio::dev::{VirtioDevice, WakeEvent, WorkerCtl, WorkerReport};
use crate::virtio::queue::QueueReg;
use crate::virtio::vu::Error as VuError;
use crate::virtio::vu::backend::{VuBackend, VuIrqSender};
use crate::virtio::vu::bindings::{
    DeviceConfig, MAX_CONFIG_SIZE, MemoryRegion, MemorySingleRegion, Message, MessageFlag,
    VirtqAddr, VirtqState, VuFeature, VuFrontMsg,
};
use crate::virtio::vu::conn::VuSession;
use crate::virtio::{DevStatus, DeviceId, IrqSender, VirtioFeature};

#[derive(Debug)]
struct TestDevConfig {
    buf: RwLock<[u8; 32]>,
}

impl Default for TestDevConfig {
    fn default() -> Self {
        Self {
            buf: RwLock::new([0; 32]),
        }
    }
}

impl Mmio for TestDevConfig {
    fn size(&self) -> u64 {
        32
    }

    fn read(&self, offset: u64, size: u8) -> mem::Result<u64> {
        let buf = self.buf.read();
        let off = offset as usize;
        let mut out = 0u64;
        out.as_mut_bytes()[..size as usize].copy_from_slice(&buf[off..off + size as usize]);
        Ok(out)
    }

    fn write(&self, offset: u64, size: u8, val: u64) -> mem::Result<Action> {
        let mut buf = self.buf.write();
        let off = offset as usize;
        buf[off..off + size as usize].copy_from_slice(&val.as_bytes()[..size as usize]);
        Ok(Action::None)
    }
}

type TestWakeReceiver = Receiver<WakeEvent<VuIrqSender>>;

/// Serves a device with one queue, whose worker is `worker`, on a backend
/// thread. Returns the frontend end of the connection and the thread.
///
/// The thread joins the worker after the frontend disconnects.
fn spawn_backend<W>(worker: W) -> (VuSession, JoinHandle<()>)
where
    W: FnOnce(TestWakeReceiver, Sender<WorkerReport>) + Send + 'static,
{
    let notifier = Arc::new(Notifier::new().unwrap());
    spawn_backend_on(Arc::default(), notifier, worker)
}

/// Like [`spawn_backend`], with the guest memory of the backend and the
/// notifier of the worker.
fn spawn_backend_on<W>(
    memory: Arc<RamBus>,
    notifier: Arc<Notifier>,
    worker: W,
) -> (VuSession, JoinHandle<()>)
where
    W: FnOnce(TestWakeReceiver, Sender<WorkerReport>) + Send + 'static,
{
    let (event_tx, event_rx) = flume::unbounded();
    let (report_tx, report_rx) = flume::unbounded();
    let dev = VirtioDevice {
        name: "vu-backend".into(),
        id: DeviceId::NET,
        device_config: Arc::new(TestDevConfig::default()),
        device_feature: 0,
        queue_regs: Arc::new([QueueReg::default()]),
        shared_mem_regions: None,
        ctl: Arc::new(WorkerCtl::new(
            "vu-backend".into(),
            event_tx,
            notifier,
            report_rx,
        )),
        worker_handle: None,
    };
    let worker = thread::spawn(move || worker(event_rx, report_tx));

    let (frontend_conn, backend_conn) = UnixStream::pair().unwrap();
    let mut backend = VuBackend::new(backend_conn, dev, memory).unwrap();
    assert_eq!(backend.name(), "vu-backend");
    let backend_thread = thread::spawn(move || {
        backend.run().unwrap();
        // Dropping the backend disconnects the worker.
        drop(backend);
        worker.join().unwrap();
    });
    (VuSession::from(frontend_conn), backend_thread)
}

fn driver_ok() -> u64 {
    let status = DevStatus::ACK | DevStatus::DRIVER | DevStatus::FEATURES_OK | DevStatus::DRIVER_OK;
    status.bits() as u64
}

/// Starts the device. The backend takes the kick fd for each start.
fn start(frontend: &VuSession) {
    let kick = Notifier::new().unwrap();
    frontend.set_virtq_kick(&0, kick.as_fd()).unwrap();
    frontend.set_status(&driver_ok()).unwrap();
}

#[test]
fn test_vu_backend_stops_worker_before_reply() {
    // A fake worker that takes a while to stop.
    let starts = Arc::new(AtomicU32::new(0));
    let stopped = Arc::new(AtomicBool::new(false));
    let (worker_starts, worker_stopped) = (starts.clone(), stopped.clone());
    let (frontend, backend_thread) = spawn_backend(move |event_rx, report_tx| {
        for event in event_rx.iter() {
            match event {
                WakeEvent::Start { .. } => {
                    worker_starts.fetch_add(1, Ordering::AcqRel);
                }
                WakeEvent::Reset { seq } => {
                    thread::sleep(Duration::from_millis(50));
                    worker_stopped.store(true, Ordering::Release);
                    report_tx.send(WorkerReport::ResetDone { seq }).unwrap();
                }
                event => panic!("unexpected event: {event:?}"),
            }
        }
    });

    // The reply to SET_STATUS(0) means that the worker has stopped.
    start(&frontend);
    frontend.set_status(&0).unwrap();
    assert!(stopped.swap(false, Ordering::AcqRel));

    // So does the reply to GET_VRING_BASE.
    start(&frontend);
    let virtq_base = VirtqState { index: 0, val: 0 };
    assert_eq!(frontend.get_virtq_base(&virtq_base).unwrap().val, 0);
    assert!(stopped.swap(false, Ordering::AcqRel));

    // The worker has already stopped, so there is nothing left to stop.
    frontend.set_status(&0).unwrap();
    assert!(!stopped.load(Ordering::Acquire));

    drop(frontend);
    backend_thread.join().unwrap();
    assert_eq!(starts.load(Ordering::Acquire), 2);
}

#[test]
fn test_vu_backend_needs_reset_after_worker_failure() {
    // A fake worker that fails as soon as it starts.
    let (frontend, backend_thread) = spawn_backend(move |event_rx, report_tx| {
        for event in event_rx.iter() {
            let report = match event {
                WakeEvent::Start { .. } => WorkerReport::Failed,
                WakeEvent::Reset { seq } => WorkerReport::ResetDone { seq },
                event => panic!("unexpected event: {event:?}"),
            };
            report_tx.send(report).unwrap();
        }
    });

    start(&frontend);
    let needs_reset = driver_ok() | DevStatus::NEEDS_RESET.bits() as u64;
    let deadline = Instant::now() + Duration::from_secs(5);
    while frontend.get_status().unwrap() != needs_reset {
        assert!(Instant::now() < deadline, "no DEVICE_NEEDS_RESET");
        thread::sleep(Duration::from_millis(1));
    }

    // Resetting the device brings it back into service.
    frontend.set_status(&0).unwrap();
    assert_eq!(frontend.get_status().unwrap(), 0);

    drop(frontend);
    backend_thread.join().unwrap();
}

#[test]
fn test_vu_backend_changes_memory_while_running() {
    let memory = Arc::new(RamBus::new());
    let mut poll = Poll::new().unwrap();
    let mut notifier = Notifier::new().unwrap();
    let registry = poll.registry();
    registry
        .register(&mut notifier, Token(0), Interest::READABLE)
        .unwrap();
    // A fake worker that does nothing but complete resets.
    let worker = |event_rx: TestWakeReceiver, report_tx: Sender<WorkerReport>| {
        for event in event_rx.iter() {
            match event {
                WakeEvent::Start { .. } => {}
                WakeEvent::Reset { seq } => {
                    report_tx.send(WorkerReport::ResetDone { seq }).unwrap()
                }
                event => panic!("unexpected event: {event:?}"),
            }
        }
    };
    let (frontend, backend_thread) = spawn_backend_on(memory.clone(), Arc::new(notifier), worker);
    start(&frontend);

    let gpa = 0x2_0000;
    let file = tempfile::tempfile().unwrap();
    file.set_len(0x1000).unwrap();
    let region = MemorySingleRegion {
        _padding: 0,
        region: MemoryRegion {
            gpa,
            size: 0x1000,
            hva: 0x5_0000,
            mmap_offset: 0,
        },
    };
    // The backend changes the layout while the worker runs, and kicks the
    // worker after each change.
    let mut events = Events::with_capacity(1);
    frontend.add_mem_region(&region, file.as_fd()).unwrap();
    assert!(memory.load().translate(gpa).is_ok());
    poll.poll(&mut events, Some(Duration::from_secs(5)))
        .unwrap();
    assert!(!events.is_empty());

    frontend.remove_mem_region(&region).unwrap();
    assert!(memory.load().translate(gpa).is_err());
    poll.poll(&mut events, Some(Duration::from_secs(5)))
        .unwrap();
    assert!(!events.is_empty());

    drop(frontend);
    backend_thread.join().unwrap();
}

#[test]
fn test_vu_backend_handshake_init_validation_and_idempotent_start() {
    let starts = Arc::new(AtomicU32::new(0));
    let worker_starts = starts.clone();
    let (frontend, backend_thread) = spawn_backend(move |event_rx, report_tx| {
        for event in event_rx.iter() {
            match event {
                WakeEvent::Start { .. } => {
                    worker_starts.fetch_add(1, Ordering::AcqRel);
                }
                WakeEvent::Reset { seq } => {
                    report_tx.send(WorkerReport::ResetDone { seq }).unwrap();
                }
                WakeEvent::VuChannel { .. } => {}
                event => panic!("unexpected event: {event:?}"),
            }
        }
    });

    // Basic protocol & feature negotiation messages.
    let proto_feats = VuFeature::from_bits_retain(frontend.get_protocol_features().unwrap());
    assert!(proto_feats.contains(
        VuFeature::MQ
            | VuFeature::REPLY_ACK
            | VuFeature::CONFIGURE_MEM_SLOTS
            | VuFeature::CONFIG
            | VuFeature::STATUS
    ));
    assert_eq!(
        frontend.set_protocol_features(&proto_feats.bits()).unwrap(),
        0
    );
    let dev_feats = frontend.get_features().unwrap();
    assert_ne!(dev_feats & VirtioFeature::VHOST_PROTOCOL.bits() as u64, 0);
    frontend.set_features(&dev_feats).unwrap();
    frontend.set_owner().unwrap();
    assert_eq!(frontend.get_queue_num().unwrap(), 1);
    let _channel = frontend.create_channel().unwrap();

    // Memory add/remove while not running exercises kick_worker() no-op path.
    let file = tempfile::tempfile().unwrap();
    file.set_len(0x4000).unwrap();
    let region = MemorySingleRegion {
        _padding: 0,
        region: MemoryRegion {
            gpa: 0x1_0000,
            size: 0x4000,
            hva: 0x9_0000,
            mmap_offset: 0,
        },
    };
    frontend.add_mem_region(&region, file.as_fd()).unwrap();
    frontend.remove_mem_region(&region).unwrap();
    frontend.add_mem_region(&region, file.as_fd()).unwrap();

    // Step through parse_init validation failures in order:
    // 1) Enabled queue without size -> MissingSize.
    frontend
        .set_virtq_enable(&VirtqState { index: 0, val: 1 })
        .unwrap();
    assert_matches!(
        frontend.set_status(&driver_ok()),
        Err(VuError::RequestErr { ret: u64::MAX, .. })
    );

    // 2) Size set without addresses -> MissingAddr.
    frontend
        .set_virtq_num(&VirtqState { index: 0, val: 16 })
        .unwrap();
    assert_matches!(
        frontend.set_status(&driver_ok()),
        Err(VuError::RequestErr { ret: u64::MAX, .. })
    );

    // 3) Addresses pointing outside mapped HVA -> Convert error.
    frontend
        .set_virtq_addr(&VirtqAddr {
            index: 0,
            flags: 0,
            desc_hva: 0xdead_0000,
            used_hva: 0xdead_1000,
            avail_hva: 0xdead_2000,
            log_guest_addr: 0,
        })
        .unwrap();
    assert_matches!(
        frontend.set_status(&driver_ok()),
        Err(VuError::RequestErr { ret: u64::MAX, .. })
    );

    // 4) Valid mapped addresses but missing kick notifier -> MissingNotifier.
    frontend
        .set_virtq_addr(&VirtqAddr {
            index: 0,
            flags: 0,
            desc_hva: 0x9_0000,
            used_hva: 0x9_1000,
            avail_hva: 0x9_2000,
            log_guest_addr: 0,
        })
        .unwrap();
    frontend
        .set_virtq_base(&VirtqState { index: 0, val: 0 })
        .unwrap();
    assert_matches!(
        frontend.set_status(&driver_ok()),
        Err(VuError::RequestErr { ret: u64::MAX, .. })
    );

    // 5) Provide call, err, and kick fds -> succeeds; second DRIVER_OK is idempotent.
    let call_fd = Notifier::new().unwrap();
    let err_fd = Notifier::new().unwrap();
    let kick_fd = Notifier::new().unwrap();
    frontend.set_virtq_call(&0, call_fd.as_fd()).unwrap();
    frontend.set_virtq_err(&0, err_fd.as_fd()).unwrap();
    frontend.set_virtq_kick(&0, kick_fd.as_fd()).unwrap();
    frontend.set_status(&driver_ok()).unwrap();
    frontend.set_status(&driver_ok()).unwrap();

    // Out-of-range queue indices return error without killing the backend.
    assert_matches!(
        frontend.set_virtq_num(&VirtqState { index: 5, val: 16 }),
        Err(VuError::RequestErr { ret: u64::MAX, .. })
    );
    assert_matches!(
        frontend.set_virtq_base(&VirtqState { index: 5, val: 0 }),
        Err(VuError::RequestErr { ret: u64::MAX, .. })
    );
    assert_matches!(
        frontend.set_virtq_enable(&VirtqState { index: 5, val: 1 }),
        Err(VuError::RequestErr { ret: u64::MAX, .. })
    );
    assert_matches!(
        frontend.set_virtq_addr(&VirtqAddr {
            index: 5,
            flags: 0,
            desc_hva: 0,
            used_hva: 0,
            avail_hva: 0,
            log_guest_addr: 0,
        }),
        Err(VuError::RequestErr { ret: u64::MAX, .. })
    );
    assert_matches!(
        frontend.set_virtq_kick(&5, kick_fd.as_fd()),
        Err(VuError::RequestErr { ret: u64::MAX, .. })
    );
    assert_matches!(
        frontend.set_virtq_call(&5, call_fd.as_fd()),
        Err(VuError::RequestErr { ret: u64::MAX, .. })
    );
    assert_matches!(
        frontend.set_virtq_err(&5, err_fd.as_fd()),
        Err(VuError::RequestErr { ret: u64::MAX, .. })
    );

    frontend.set_status(&0).unwrap();
    drop(frontend);
    backend_thread.join().unwrap();
    assert_eq!(starts.load(Ordering::Acquire), 1);
}

#[test]
fn test_vu_backend_raw_protocol_errors_and_max_mem_slots() {
    let (mut frontend_conn, backend_conn) = UnixStream::pair().unwrap();
    let (event_tx, event_rx) = flume::unbounded();
    let (report_tx, report_rx) = flume::unbounded();
    let notifier = Arc::new(Notifier::new().unwrap());
    let dev = VirtioDevice {
        name: "vu-raw".into(),
        id: DeviceId::NET,
        device_config: Arc::new(TestDevConfig::default()),
        device_feature: 0,
        queue_regs: Arc::new([QueueReg::default()]),
        shared_mem_regions: None,
        ctl: Arc::new(WorkerCtl::new(
            "vu-raw".into(),
            event_tx,
            notifier,
            report_rx,
        )),
        worker_handle: None,
    };
    let worker = thread::spawn(move || {
        for event in event_rx.iter() {
            if let WakeEvent::Reset { seq } = event {
                let _ = report_tx.send(WorkerReport::ResetDone { seq });
            }
        }
    });
    let mut backend = VuBackend::new(backend_conn, dev, Arc::default()).unwrap();
    let backend_thread = thread::spawn(move || {
        backend.run().unwrap();
        drop(backend);
        worker.join().unwrap();
    });

    let send_raw = |conn: &mut UnixStream, req: u32, payload: &[u8]| -> (Message, u64) {
        let msg = Message {
            request: req,
            flag: MessageFlag::sender(),
            size: payload.len() as u32,
        };
        conn.write_all(msg.as_bytes()).unwrap();
        conn.write_all(payload).unwrap();
        let mut hdr = Message::new_zeroed();
        conn.read_exact(hdr.as_mut_bytes()).unwrap();
        let mut val = 0u64;
        conn.read_exact(val.as_mut_bytes()).unwrap();
        (hdr, val)
    };

    // GET_MAX_MEM_SLOTS returns 128.
    let (hdr, slots) = send_raw(&mut frontend_conn, VuFrontMsg::GET_MAX_MEM_SLOTS.raw(), &[]);
    assert_eq!(hdr.request, VuFrontMsg::GET_MAX_MEM_SLOTS.raw());
    assert_eq!(slots, 128);

    // Unknown opcode -> InvalidMsg -> u64::MAX.
    let (_, code) = send_raw(&mut frontend_conn, 0xbeef, &[]);
    assert_eq!(code, u64::MAX);

    // Missing FDs on FD-requiring requests -> u64::MAX.
    let (_, code) = send_raw(
        &mut frontend_conn,
        VuFrontMsg::SET_BACKEND_REQ_FD.raw(),
        &[],
    );
    assert_eq!(code, u64::MAX);
    for req in [
        VuFrontMsg::SET_VIRTQ_ERR,
        VuFrontMsg::SET_VIRTQ_CALL,
        VuFrontMsg::SET_VIRTQ_KICK,
    ] {
        let (_, code) = send_raw(&mut frontend_conn, req.raw(), 0u64.as_bytes());
        assert_eq!(code, u64::MAX);
    }
    let dummy_mem = MemorySingleRegion {
        _padding: 0,
        region: MemoryRegion {
            gpa: 0,
            size: 0x1000,
            hva: 0,
            mmap_offset: 0,
        },
    };
    let (_, code) = send_raw(
        &mut frontend_conn,
        VuFrontMsg::ADD_MEM_REG.raw(),
        dummy_mem.as_bytes(),
    );
    assert_eq!(code, u64::MAX);

    // Out-of-range GET_VIRTQ_BASE -> u64::MAX.
    let (_, code) = send_raw(
        &mut frontend_conn,
        VuFrontMsg::GET_VIRTQ_BASE.raw(),
        VirtqState { index: 9, val: 0 }.as_bytes(),
    );
    assert_eq!(code, u64::MAX);

    drop(frontend_conn);
    backend_thread.join().unwrap();
}

#[test]
fn test_vu_backend_config_read_write_multi_width() {
    let (frontend, backend_thread) = spawn_backend(|event_rx, _| for _ in event_rx.iter() {});

    // Exercise power-of-two and non-power-of-two widths (1, 2, 3, 4, 7, 8, 12)
    // to verify the checked_ilog2 chunking loop in GET_CONFIG / SET_CONFIG.
    let pattern: [u8; 12] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc,
    ];
    for len in [1usize, 2, 3, 4, 7, 8, 12] {
        let offset = 4u32;
        let cfg = DeviceConfig {
            offset,
            size: len as u32,
            flags: 0,
        };
        frontend.set_config(&cfg, &pattern[..len]).unwrap();
        let mut out = [0u8; MAX_CONFIG_SIZE];
        frontend.get_config(&cfg, &mut out[..len]).unwrap();
        assert_eq!(&out[..len], &pattern[..len]);
    }

    drop(frontend);
    backend_thread.join().unwrap();
}

#[test]
fn test_vu_irq_sender_behavior() {
    let notifier = Notifier::new().unwrap();
    let dup_fd = notifier.as_fd().try_clone_to_owned().unwrap();
    let sender = VuIrqSender {
        queues: Box::new([Some(File::from(dup_fd)), None]),
    };

    // Valid queue signals the eventfd.
    sender.queue_irq(0);
    let mut poll = Poll::new().unwrap();
    let mut notifier = notifier;
    poll.registry()
        .register(&mut notifier, Token(0), Interest::READABLE)
        .unwrap();
    let mut events = Events::with_capacity(1);
    poll.poll(&mut events, Some(Duration::from_secs(1)))
        .unwrap();
    assert!(!events.is_empty());

    // Missing irqfd, out-of-range queue, and config_irq log errors without panicking.
    sender.queue_irq(1);
    sender.queue_irq(99);
    sender.config_irq();
}
