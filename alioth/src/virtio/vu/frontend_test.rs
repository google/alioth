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
use std::io::Write;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::Duration;

use assert_matches::assert_matches;
use mio::{Events, Interest, Poll, Token};
use rstest::rstest;
use tempfile::TempDir;
use zerocopy::IntoBytes;

use crate::mem::emulated::{Action, Mmio};
use crate::mem::mapped::ArcMemPages;
use crate::sync::notifier::Notifier;
use crate::virtio::dev::{DevSpec, Virtio};
use crate::virtio::queue::packed::PackedQueue;
use crate::virtio::queue::split::SplitQueue;
use crate::virtio::queue::{Queue, VirtQueue};
use crate::virtio::tests::{TestIrqSender, fixture_queues, fixture_ram_bus};
use crate::virtio::vu::Error as VuError;
use crate::virtio::vu::bindings::{
    MAX_CONFIG_SIZE, MemorySingleRegion, VirtqAddr, VirtqState, VuFeature, VuFrontMsg,
};
use crate::virtio::vu::conn::{VuChannel, VuSession};
use crate::virtio::vu::frontend::{VuFrontend, VuFrontendSpec};
use crate::virtio::worker::mio::{ActiveMio, VirtioMio};
use crate::virtio::{DeviceId, Error, Result, VirtioFeature};

#[test]
fn test_vu_frontend_reset_stops_rings() {
    let (frontend_conn, backend_conn) = UnixStream::pair().unwrap();
    let backend = VuSession::from(backend_conn);
    let backend_thread = thread::spawn(move || {
        let mut fds = [const { None }; 8];
        let mut requests = vec![];
        while let Ok(msg) = backend.recv_msg(&mut fds) {
            let req = VuFrontMsg::from(msg.request);
            match req {
                VuFrontMsg::GET_VIRTQ_BASE => {
                    let mut virtq_base: VirtqState = backend.recv_payload().unwrap();
                    requests.push((req, virtq_base.index as u64));
                    virtq_base.val = 0;
                    backend.reply(req, &virtq_base, &[]).unwrap();
                }
                VuFrontMsg::SET_VIRTQ_ENABLE => {
                    let virtq_enable: VirtqState = backend.recv_payload().unwrap();
                    assert_eq!(virtq_enable.val, 0);
                    requests.push((req, virtq_enable.index as u64));
                    backend.reply(req, &0u64, &[]).unwrap();
                }
                VuFrontMsg::SET_STATUS => {
                    let status: u64 = backend.recv_payload().unwrap();
                    requests.push((req, status));
                    backend.reply(req, &0u64, &[]).unwrap();
                }
                req => panic!("unexpected request: {req:?}"),
            }
        }
        requests
    });

    let mut frontend = VuFrontend {
        name: "vu-frontend".into(),
        session: Arc::new(VuSession::from(frontend_conn)),
        channel: None,
        id: DeviceId::NET,
        vu_feature: VuFeature::STATUS,
        device_feature: 0,
        num_queues: 2,
        err_fds: Vec::new(),
    };
    let poll = Poll::new().unwrap();
    frontend.reset(poll.registry());
    drop(frontend);

    // Every ring is stopped before the device is reset.
    let requests = backend_thread.join().unwrap();
    assert_eq!(
        requests,
        [
            (VuFrontMsg::GET_VIRTQ_BASE, 0),
            (VuFrontMsg::SET_VIRTQ_ENABLE, 0),
            (VuFrontMsg::GET_VIRTQ_BASE, 1),
            (VuFrontMsg::SET_VIRTQ_ENABLE, 1),
            (VuFrontMsg::SET_STATUS, 0),
        ]
    );
}

fn activate_with<Q>(frontend: &mut VuFrontend, feature: u128)
where
    Q: VirtQueue,
{
    let ram_bus = Arc::new(fixture_ram_bus());
    let queue_regs = fixture_queues(2);
    let mut queues: Box<_> = queue_regs
        .iter()
        .map(|reg| Queue::<Q>::new(reg, ram_bus.clone(), false))
        .collect::<Result<_>>()
        .unwrap();
    let irq_sender = TestIrqSender::with_notifiers(2);
    let notifiers = [Notifier::new().unwrap(), Notifier::new().unwrap()];
    let mut poll = Poll::new().unwrap();
    let mut active_mio = ActiveMio {
        queues: &mut queues,
        irq_sender: &irq_sender,
        notifiers: &notifiers,
        poll: &mut poll,
    };

    frontend.activate(feature, &mut active_mio).unwrap();
}

#[rstest]
#[case(VirtioFeature::VERSION_1, 0)]
#[case(VirtioFeature::VERSION_1 | VirtioFeature::RING_PACKED, (1 << 15) | (1 << 31))]
fn test_vu_frontend_activate_vring_base(#[case] drv_feat: VirtioFeature, #[case] expected: u32) {
    let (frontend_conn, backend_conn) = UnixStream::pair().unwrap();
    let backend = VuSession::from(backend_conn);
    let backend_thread = thread::spawn(move || {
        let mut fds = [const { None }; 8];
        let mut set_feat = None;
        let mut bases = vec![];
        while let Ok(msg) = backend.recv_msg(&mut fds) {
            let req = VuFrontMsg::from(msg.request);
            match req {
                VuFrontMsg::SET_FEATURES => {
                    let feat: u64 = backend.recv_payload().unwrap();
                    set_feat = Some(feat);
                    backend.reply(req, &0u64, &[]).unwrap();
                }
                VuFrontMsg::SET_VIRTQ_KICK
                | VuFrontMsg::SET_VIRTQ_CALL
                | VuFrontMsg::SET_VIRTQ_ERR
                | VuFrontMsg::SET_STATUS => {
                    let _: u64 = backend.recv_payload().unwrap();
                    backend.reply(req, &0u64, &[]).unwrap();
                }
                VuFrontMsg::SET_VIRTQ_NUM | VuFrontMsg::SET_VIRTQ_ENABLE => {
                    let _: VirtqState = backend.recv_payload().unwrap();
                    backend.reply(req, &0u64, &[]).unwrap();
                }
                VuFrontMsg::SET_VIRTQ_BASE => {
                    let state: VirtqState = backend.recv_payload().unwrap();
                    bases.push((state.index, state.val));
                    backend.reply(req, &0u64, &[]).unwrap();
                }
                VuFrontMsg::SET_VIRTQ_ADDR => {
                    let _: VirtqAddr = backend.recv_payload().unwrap();
                    backend.reply(req, &0u64, &[]).unwrap();
                }
                req => panic!("unexpected request: {req:?}"),
            }
        }
        (set_feat, bases)
    });

    let device_feature = (drv_feat | VirtioFeature::VHOST_PROTOCOL).bits() as u64;
    let mut frontend = VuFrontend {
        name: "vu-frontend".into(),
        session: Arc::new(VuSession::from(frontend_conn)),
        channel: None,
        id: DeviceId::NET,
        vu_feature: VuFeature::STATUS,
        device_feature,
        num_queues: 2,
        err_fds: Vec::new(),
    };

    // The worker picks the queue type by the driver features.
    if drv_feat.contains(VirtioFeature::RING_PACKED) {
        activate_with::<PackedQueue>(&mut frontend, drv_feat.bits());
    } else {
        activate_with::<SplitQueue>(&mut frontend, drv_feat.bits());
    }
    drop(frontend);

    let (set_feat, bases) = backend_thread.join().unwrap();
    assert_eq!(set_feat, Some(device_feature));
    assert_eq!(bases, [(0, expected), (1, expected)]);
}

#[test]
fn test_vu_frontend_feature_filtering() {
    let (frontend_conn, _backend_conn) = UnixStream::pair().unwrap();
    let dev_low = (1 << 0) | (1 << 5) | (1 << 23);
    let dev_high = (1 << 50) | (1 << 57) | (1 << 63);
    let supported_transport = (VirtioFeature::INDIRECT_DESC
        | VirtioFeature::EVENT_IDX
        | VirtioFeature::VERSION_1
        | VirtioFeature::ACCESS_PLATFORM
        | VirtioFeature::RING_PACKED)
        .bits() as u64;
    // VHOST_PROTOCOL (30) plus unsupported/reserved transport bits:
    // NOTIFY_ON_EMPTY (24), ANY_LAYOUT (27), IN_ORDER (35),
    // NOTIFICATION_DATA (38), RING_RESET (40), ADMIN_VQ (41), SUSPEND (43),
    // and reserved bit 49.
    let unsupported_transport = VirtioFeature::VHOST_PROTOCOL.bits() as u64
        | (1 << 24)
        | (1 << 27)
        | (1 << 35)
        | (1 << 38)
        | (1 << 40)
        | (1 << 41)
        | (1 << 43)
        | (1 << 49);

    let frontend = VuFrontend {
        name: "vu-frontend".into(),
        session: Arc::new(VuSession::from(frontend_conn)),
        channel: None,
        id: DeviceId::NET,
        vu_feature: VuFeature::empty(),
        device_feature: dev_low | dev_high | supported_transport | unsupported_transport,
        num_queues: 1,
        err_fds: Vec::new(),
    };

    let exposed = frontend.feature();
    assert_eq!(exposed, (dev_low | dev_high | supported_transport) as u128);
    assert_eq!(exposed & VirtioFeature::VHOST_PROTOCOL.bits(), 0);
    assert_eq!(exposed & (unsupported_transport as u128), 0);
}

#[test]
fn test_vu_frontend_queue_err() {
    let (frontend_conn, backend_conn) = UnixStream::pair().unwrap();
    let backend = VuSession::from(backend_conn);
    let (err_tx, err_rx) = flume::unbounded();
    let backend_thread = thread::spawn(move || {
        let mut fds = [const { None }; 8];
        while let Ok(msg) = backend.recv_msg(&mut fds) {
            let req = VuFrontMsg::from(msg.request);
            match req {
                VuFrontMsg::SET_VIRTQ_ERR => {
                    let index: u64 = backend.recv_payload().unwrap();
                    let fd = fds[0].take().unwrap();
                    err_tx.send((index, File::from(fd))).unwrap();
                    backend.reply(req, &0u64, &[]).unwrap();
                }
                VuFrontMsg::SET_FEATURES
                | VuFrontMsg::SET_VIRTQ_KICK
                | VuFrontMsg::SET_VIRTQ_CALL => {
                    let _: u64 = backend.recv_payload().unwrap();
                    backend.reply(req, &0u64, &[]).unwrap();
                }
                VuFrontMsg::SET_VIRTQ_NUM
                | VuFrontMsg::SET_VIRTQ_BASE
                | VuFrontMsg::SET_VIRTQ_ENABLE => {
                    let _: VirtqState = backend.recv_payload().unwrap();
                    backend.reply(req, &0u64, &[]).unwrap();
                }
                VuFrontMsg::SET_VIRTQ_ADDR => {
                    let _: VirtqAddr = backend.recv_payload().unwrap();
                    backend.reply(req, &0u64, &[]).unwrap();
                }
                VuFrontMsg::GET_VIRTQ_BASE => {
                    let virtq_base: VirtqState = backend.recv_payload().unwrap();
                    backend.reply(req, &virtq_base, &[]).unwrap();
                }
                req => panic!("unexpected request: {req:?}"),
            }
        }
    });

    let mut frontend = VuFrontend {
        name: "vu-frontend".into(),
        session: Arc::new(VuSession::from(frontend_conn)),
        channel: None,
        id: DeviceId::NET,
        vu_feature: VuFeature::empty(),
        device_feature: 0,
        num_queues: 2,
        err_fds: Vec::new(),
    };

    // The driver enabled only the second queue.
    let ram_bus = Arc::new(fixture_ram_bus());
    let queue_regs = fixture_queues(2);
    queue_regs[0].enabled.store(false, Ordering::Release);
    let mut queues: Box<_> = queue_regs
        .iter()
        .map(|reg| Queue::<SplitQueue>::new(reg, ram_bus.clone(), false))
        .collect::<Result<_>>()
        .unwrap();
    let irq_sender = TestIrqSender::with_notifiers(2);
    let notifiers = [Notifier::new().unwrap(), Notifier::new().unwrap()];
    let mut poll = Poll::new().unwrap();
    let mut active_mio = ActiveMio {
        queues: &mut queues,
        irq_sender: &irq_sender,
        notifiers: &notifiers,
        poll: &mut poll,
    };
    let feature = VirtioFeature::VERSION_1.bits();

    // The backend gets an error fd for the enabled queue only.
    frontend.activate(feature, &mut active_mio).unwrap();
    let (index, mut err_fd) = err_rx.recv().unwrap();
    assert_eq!(index, 1);
    assert!(err_rx.is_empty());

    // An error signaled by the backend fails the device.
    err_fd.write_all(1u64.as_bytes()).unwrap();
    let mut events = Events::with_capacity(4);
    active_mio
        .poll
        .poll(&mut events, Some(Duration::from_secs(5)))
        .unwrap();
    let event = events.iter().next().unwrap();
    assert_matches!(
        frontend.handle_event(event, &mut active_mio),
        Err(Error::Vu { source, .. }) if matches!(*source, VuError::QueueErr { index: 1, .. })
    );

    // After a reset, the next activation starts with a new error fd, and
    // the frontend no longer watches the old one.
    frontend.reset(active_mio.poll.registry());
    frontend.activate(feature, &mut active_mio).unwrap();
    assert_matches!(err_rx.recv(), Ok((1, _)));
    err_fd.write_all(1u64.as_bytes()).unwrap();
    active_mio
        .poll
        .poll(&mut events, Some(Duration::ZERO))
        .unwrap();
    assert!(events.is_empty());

    drop(frontend);
    backend_thread.join().unwrap();
}

#[test]
fn test_vu_frontend_handle_queue() {
    let (frontend_conn, _backend_conn) = UnixStream::pair().unwrap();
    let mut frontend = VuFrontend {
        name: "vu-frontend".into(),
        session: Arc::new(VuSession::from(frontend_conn)),
        channel: None,
        id: DeviceId::NET,
        vu_feature: VuFeature::empty(),
        device_feature: 0,
        num_queues: 1,
        err_fds: Vec::new(),
    };

    let mut poll = Poll::new().unwrap();
    let mut kick = Notifier::new().unwrap();
    poll.registry()
        .register(&mut kick, Token(0), Interest::READABLE)
        .unwrap();
    let notifiers = [kick];
    let mut queues: [Option<Queue<SplitQueue>>; 0] = [];
    let irq_sender = TestIrqSender::with_notifiers(2);
    let mut active_mio = ActiveMio {
        queues: &mut queues,
        irq_sender: &irq_sender,
        notifiers: &notifiers,
        poll: &mut poll,
    };

    // With a kick notifier available, handle_queue forwards the notification.
    assert_matches!(frontend.handle_queue(0, &mut active_mio), Ok(()));
    let mut events = Events::with_capacity(1);
    active_mio
        .poll
        .poll(&mut events, Some(Duration::from_secs(5)))
        .unwrap();
    assert!(!events.is_empty());

    // Without a kick notifier (out-of-range queue), handle_queue logs and does not panic.
    assert_matches!(frontend.handle_queue(1, &mut active_mio), Ok(()));
}

fn spawn_handshake_server(
    dev_features: u64,
    proto_features: u64,
    num_queues: u64,
) -> (TempDir, Box<Path>, thread::JoinHandle<()>) {
    let dir = TempDir::new().unwrap();
    let sock_path = dir.path().join("vu.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    let handle = thread::spawn(move || {
        let (conn, _) = listener.accept().unwrap();
        let backend = VuSession::from(conn);
        let mut config_mem = [0u8; 64];
        let mut fds = [const { None }; 8];
        while let Ok(msg) = backend.recv_msg(&mut fds) {
            let req = VuFrontMsg::from(msg.request);
            match req {
                VuFrontMsg::GET_FEATURES => {
                    backend.reply(req, &dev_features, &[]).unwrap();
                }
                VuFrontMsg::GET_PROTOCOL_FEATURES => {
                    backend.reply(req, &proto_features, &[]).unwrap();
                }
                VuFrontMsg::SET_PROTOCOL_FEATURES => {
                    let _: u64 = backend.recv_payload().unwrap();
                    backend.reply(req, &0u64, &[]).unwrap();
                }
                VuFrontMsg::GET_QUEUE_NUM => {
                    backend.reply(req, &num_queues, &[]).unwrap();
                }
                VuFrontMsg::SET_OWNER | VuFrontMsg::SET_BACKEND_REQ_FD => {
                    let _ = fds[0].take();
                    backend.reply(req, &0u64, &[]).unwrap();
                }
                VuFrontMsg::GET_CONFIG => {
                    let mut buf = [0u8; MAX_CONFIG_SIZE];
                    let cfg = backend.recv_config(&mut buf).unwrap();
                    let start = cfg.offset as usize;
                    let end = start + cfg.size as usize;
                    backend.reply_config(&cfg, &config_mem[start..end]).unwrap();
                }
                VuFrontMsg::SET_CONFIG => {
                    let mut buf = [0u8; MAX_CONFIG_SIZE];
                    let cfg = backend.recv_config(&mut buf).unwrap();
                    let start = cfg.offset as usize;
                    let end = start + cfg.size as usize;
                    config_mem[start..end].copy_from_slice(&buf[..cfg.size as usize]);
                    backend.reply(req, &0u64, &[]).unwrap();
                }
                VuFrontMsg::ADD_MEM_REG | VuFrontMsg::REM_MEM_REG => {
                    let _: MemorySingleRegion = backend.recv_payload().unwrap();
                    let _ = fds[0].take();
                    backend.reply(req, &0u64, &[]).unwrap();
                }
                req => panic!("unexpected request: {req:?}"),
            }
        }
    });
    (dir, sock_path.into_boxed_path(), handle)
}

#[test]
fn test_vu_frontend_new_handshake_validation() {
    let base_dev = (VirtioFeature::VHOST_PROTOCOL | VirtioFeature::VERSION_1).bits() as u64;
    let base_proto = (VuFeature::MQ | VuFeature::REPLY_ACK | VuFeature::CONFIGURE_MEM_SLOTS).bits();

    // Missing required device features (VHOST_PROTOCOL | VERSION_1).
    let (_dir, sock, server) = spawn_handshake_server(0, base_proto, 2);
    assert_matches!(
        VuFrontend::new("vu", &sock, DeviceId::BLOCK, VuFeature::empty()),
        Err(Error::Vu { source, .. }) if matches!(*source, VuError::DeviceFeature { .. })
    );
    server.join().unwrap();

    // Missing required protocol feature (CONFIGURE_MEM_SLOTS).
    let (_dir, sock, server) =
        spawn_handshake_server(base_dev, (VuFeature::MQ | VuFeature::REPLY_ACK).bits(), 2);
    assert_matches!(
        VuFrontend::new("vu", &sock, DeviceId::BLOCK, VuFeature::empty()),
        Err(Error::Vu { source, .. }) if matches!(*source, VuError::ProtocolFeature { .. })
    );
    server.join().unwrap();

    // Handshake without optional STATUS, with BACKEND_REQ -> creates channel.
    let (_dir, sock, server) =
        spawn_handshake_server(base_dev, base_proto | VuFeature::BACKEND_REQ.bits(), 3);
    let frontend = VuFrontend::new("vu", &sock, DeviceId::BLOCK, VuFeature::BACKEND_REQ).unwrap();
    assert!(frontend.channel().is_some());
    assert_eq!(frontend.num_queues(), 3);
    assert_eq!(frontend.id(), DeviceId::BLOCK);
    assert_eq!(frontend.name(), "vu");
    assert!(frontend.shared_mem_regions().is_none());
    drop(frontend);
    server.join().unwrap();
}

#[test]
fn test_vu_frontend_spec_config_mem_callback_and_disconnected_reset() {
    let base_dev = (VirtioFeature::VHOST_PROTOCOL | VirtioFeature::VERSION_1).bits() as u64;
    let proto = (VuFeature::MQ
        | VuFeature::REPLY_ACK
        | VuFeature::CONFIGURE_MEM_SLOTS
        | VuFeature::CONFIG
        | VuFeature::STATUS
        | VuFeature::BACKEND_REQ)
        .bits();
    let (_dir, sock, server) = spawn_handshake_server(base_dev, proto, 2);

    let spec = VuFrontendSpec {
        socket: sock,
        id: DeviceId::BLOCK,
    };
    assert!(spec.needs_mem_shared_fd());
    let mut frontend = spec.build("vu-blk").unwrap();
    assert_eq!(frontend.id(), DeviceId::BLOCK);
    assert_eq!(frontend.name(), "vu-blk");
    assert_eq!(frontend.num_queues(), 2);
    assert_matches!(frontend.notifier_offloaded(0), Ok(true));
    assert_matches!(frontend.notifier_offloaded(1), Ok(true));
    assert_matches!(
        frontend.notifier_offloaded(2),
        Err(Error::InvalidQueueIndex { index: 2, .. })
    );

    // Config MMIO read/write round-trip across widths 1, 2, 4, 8.
    let config = frontend.config();
    assert_eq!(config.size(), 256);
    assert_matches!(config.write(0, 8, 0x0102_0304_0506_0708), Ok(Action::None));
    assert_eq!(config.read(0, 8).unwrap(), 0x0102_0304_0506_0708);
    assert_eq!(config.read(0, 4).unwrap(), 0x0506_0708);
    assert_matches!(config.write(8, 2, 0xabcd), Ok(Action::None));
    assert_eq!(config.read(8, 2).unwrap(), 0xabcd);
    assert_matches!(config.write(10, 1, 0x5a), Ok(Action::None));
    assert_eq!(config.read(10, 1).unwrap(), 0x5a);

    // Memory change callback ignores anonymous pages (no fd) and forwards memfd-backed pages.
    let cb = frontend.mem_change_callback().unwrap();
    let anon = ArcMemPages::from_anonymous(0x1000, None, None).unwrap();
    cb.ram_added(0x0, &anon).unwrap();
    cb.ram_removed(0x0, &anon).unwrap();

    let shared = ArcMemPages::from_memfd(c"vu-test", 0x1000, None).unwrap();
    cb.ram_added(0x1_0000, &shared).unwrap();
    cb.ram_removed(0x1_0000, &shared).unwrap();
    cb.dev_mem_added(0x2_0000, &shared, None).unwrap();
    cb.dev_mem_removed(0x2_0000, &shared, None).unwrap();

    // Drop the session and test reset when peer is disconnected + channel/err_fd deregister fails.
    drop(cb);
    drop(config);
    let (closed_client, closed_server) = UnixStream::pair().unwrap();
    let (chan_a, _chan_b) = UnixStream::pair().unwrap();
    drop(closed_server);
    frontend.session = Arc::new(VuSession::from(closed_client));
    frontend.channel = Some(VuChannel { conn: chan_a });
    frontend.err_fds.push((0, Notifier::new().unwrap()));
    let poll = Poll::new().unwrap();
    frontend.reset(poll.registry());

    drop(frontend);
    server.join().unwrap();
}
