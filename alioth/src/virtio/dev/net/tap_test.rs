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
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use assert_matches::assert_matches;
use flume::TryRecvError;
use mio::event::Event;
use mio::unix::SourceFd;
use mio::{Events, Interest, Poll, Token};
use rstest::rstest;
use zerocopy::IntoBytes;

use crate::device::net::MacAddr;
use crate::mem::mapped::{Ram, RamBus};
use crate::virtio::dev::net::tap::{MAX_QUEUE_PAIRS, MIN_MTU, Net, TapNetSpec};
use crate::virtio::dev::net::{
    CtrlAck, CtrlClass, CtrlHdr, CtrlMq, CtrlMqParisSet, NetConfig, NetFeature,
};
use crate::virtio::dev::{DevSpec, Virtio};
use crate::virtio::queue::split::SplitQueue;
use crate::virtio::queue::tests::GuestQueue;
use crate::virtio::queue::{DescChain, Queue, QueueReg, Status, VirtQueue};
use crate::virtio::tests::{self, DATA_ADDR, TestIrqSender};
use crate::virtio::worker::WorkerApi;
use crate::virtio::worker::io_uring::{BufferAction, VirtioIoUring};
use crate::virtio::worker::mio::{ActiveMio, VirtioMio};
use crate::virtio::{DeviceId, Error, FEATURE_BUILT_IN};

const WRITABLE_ADDR: u64 = DATA_ADDR + 4096;

fn fixture_net(max_queue_pairs: u16, num_sockets: usize, api: WorkerApi) -> Net {
    fixture_net_with_peers(max_queue_pairs, num_sockets, api, false).0
}

fn fixture_net_with_peers(
    max_queue_pairs: u16,
    num_sockets: usize,
    api: WorkerApi,
    nonblocking: bool,
) -> (Net, Vec<UnixDatagram>) {
    let mut tap_sockets = Vec::with_capacity(num_sockets);
    let mut peers = Vec::with_capacity(num_sockets);
    for _ in 0..num_sockets {
        let (sock, peer) = UnixDatagram::pair().unwrap();
        sock.set_nonblocking(nonblocking).unwrap();
        peer.set_nonblocking(nonblocking).unwrap();
        tap_sockets.push(File::from(OwnedFd::from(sock)));
        peers.push(peer);
    }
    let mut feature = NetFeature::MAC | NetFeature::MTU | NetFeature::CTRL_VQ;
    if max_queue_pairs > 1 {
        feature |= NetFeature::MQ;
    }
    let net = Net {
        name: "test-net".into(),
        config: Arc::new(NetConfig {
            max_queue_pairs,
            mtu: 1500,
            ..Default::default()
        }),
        tap_sockets,
        feature,
        driver_feature: NetFeature::empty(),
        dev_tap: None,
        if_name: None,
        api,
    };
    (net, peers)
}

struct ChainBuilder {
    ram: Arc<Ram>,
    _regs: Box<[QueueReg]>,
    guest_q: GuestQueue<SplitQueue>,
    dev_q: SplitQueue,
    avail_idx: u16,
}

impl ChainBuilder {
    fn new() -> Self {
        let ram_bus = tests::fixture_ram_bus();
        let regs = tests::fixture_queues(1);
        let ram = ram_bus.load();
        let guest_q = GuestQueue::split(&regs[0], &ram);
        let dev_q = SplitQueue::new(&regs[0], &ram, false).unwrap().unwrap();
        Self {
            ram,
            _regs: regs,
            guest_q,
            dev_q,
            avail_idx: 0,
        }
    }

    fn build<'m>(
        &'m mut self,
        readable_chunks: &[&[u8]],
        writable_lens: &[u32],
    ) -> (DescChain<'m>, Vec<(u64, u32)>) {
        let mut r_addr = DATA_ADDR;
        let mut r_descs = Vec::with_capacity(readable_chunks.len());
        for chunk in readable_chunks {
            if !chunk.is_empty() {
                self.ram.write(r_addr, chunk).unwrap();
            }
            let len = chunk.len() as u32;
            r_descs.push((r_addr, len));
            r_addr += u64::from(len.max(1));
        }

        let mut w_addr = WRITABLE_ADDR;
        let mut w_descs = Vec::with_capacity(writable_lens.len());
        for &len in writable_lens {
            if len > 0 {
                let fill = vec![0xffu8; len as usize];
                self.ram.write(w_addr, &fill).unwrap();
            }
            w_descs.push((w_addr, len));
            w_addr += u64::from(len.max(1));
        }

        self.guest_q.add_desc(&r_descs, &w_descs);
        let chain = self
            .dev_q
            .get_avail(self.avail_idx, &self.ram)
            .unwrap()
            .unwrap();
        self.avail_idx = self.avail_idx.wrapping_add(1);
        (chain, w_descs)
    }
}

#[test]
fn test_io_uring_reset() {
    let mut net = fixture_net(4, 3, WorkerApi::IoUring);
    net.driver_feature = NetFeature::CSUM | NetFeature::MQ | NetFeature::CTRL_VQ;

    let mut builder = ChainBuilder::new();
    {
        let (mut rx2_chain, _) = builder.build(&[], &[64]);
        assert_matches!(
            VirtioIoUring::handle_desc(&mut net, 2, &mut rx2_chain),
            Ok(BufferAction::Sqe(_))
        );
    }

    VirtioIoUring::reset(&mut net);
    assert_eq!(net.tap_sockets.len(), 1);
    assert!(net.driver_feature.is_empty());

    // After reset, only queue pair 0 (rxq1/txq1) remains active.
    {
        let (mut rx2_chain, _) = builder.build(&[], &[64]);
        assert_matches!(
            VirtioIoUring::handle_desc(&mut net, 2, &mut rx2_chain),
            Ok(BufferAction::Break)
        );
    }
    {
        let (mut rx1_chain, _) = builder.build(&[], &[64]);
        assert_matches!(
            VirtioIoUring::handle_desc(&mut net, 0, &mut rx1_chain),
            Ok(BufferAction::Sqe(_))
        );
    }
}

#[test]
fn test_mio_reset() {
    let mut net = fixture_net(4, 3, WorkerApi::Mio);
    net.driver_feature = NetFeature::CSUM | NetFeature::MQ | NetFeature::CTRL_VQ;

    let poll = Poll::new().unwrap();
    poll.registry()
        .register(
            &mut SourceFd(&net.tap_sockets[0].as_raw_fd()),
            Token(0),
            Interest::READABLE | Interest::WRITABLE,
        )
        .unwrap();

    VirtioMio::reset(&mut net, poll.registry());
    assert_eq!(net.tap_sockets.len(), 1);
    assert!(net.driver_feature.is_empty());
}

#[test]
fn test_tap_net_spec_default() {
    let spec = TapNetSpec::default();
    assert_eq!(spec.mtu, 0);
    let (config, feat) = spec.build_config().unwrap();
    assert_eq!(config.mtu, 0);
    assert_eq!(config.max_queue_pairs, 1);
    assert!(!feat.contains(NetFeature::MTU));
    assert!(!feat.contains(NetFeature::MQ));
    assert!(feat.contains(NetFeature::MAC));
}

#[rstest]
#[case(0, 0, false, 1, false)]
#[case(MIN_MTU, 1, true, 1, false)]
#[case(1280, 1, true, 1, false)]
#[case(1500, 2, true, 2, true)]
#[case(65535, 4, true, 4, true)]
fn test_build_config(
    #[case] mtu: u16,
    #[case] queue_pairs: u16,
    #[case] want_mtu_feat: bool,
    #[case] want_max_qp: u16,
    #[case] want_mq_feat: bool,
) {
    let mac = MacAddr([0x02, 0x32, 0x10, 0xd0, 0x00, 0x01]);
    let spec = TapNetSpec {
        mac: mac.clone(),
        mtu,
        queue_pairs,
        ..Default::default()
    };
    let (config, feat) = spec.build_config().unwrap();
    assert_eq!(config.mac, mac);
    assert_eq!(config.mtu, mtu);
    assert_eq!(feat.contains(NetFeature::MTU), want_mtu_feat);
    assert_eq!(config.max_queue_pairs, want_max_qp);
    assert_eq!(feat.contains(NetFeature::MQ), want_mq_feat);
}

#[rstest]
#[case(1)]
#[case(67)]
fn test_invalid_mtu(#[case] mtu: u16) {
    let spec = TapNetSpec {
        mtu,
        tap: Some(Path::new("/nonexistent/tap").into()),
        ..Default::default()
    };
    assert_matches!(
        spec.build_config(),
        Err(Error::InvalidMtu { mtu: actual, .. }) if actual == mtu
    );
    assert_matches!(
        Net::new(spec.clone(), "tap-net"),
        Err(Error::InvalidMtu { mtu: actual, .. }) if actual == mtu
    );
    assert_matches!(
        spec.build("tap-net"),
        Err(Error::InvalidMtu { mtu: actual, .. }) if actual == mtu
    );
}

#[rstest]
#[case(MAX_QUEUE_PAIRS + 1)]
#[case(u16::MAX)]
fn test_invalid_queue_pairs(#[case] queue_pairs: u16) {
    let spec = TapNetSpec {
        queue_pairs,
        tap: Some(Path::new("/nonexistent/tap").into()),
        ..Default::default()
    };
    assert_matches!(
        spec.build_config(),
        Err(Error::InvalidQueuePairs { pairs, max, .. }) if pairs == queue_pairs && max == MAX_QUEUE_PAIRS
    );
}

struct TestQueues {
    ram_bus: Arc<RamBus>,
    guest_queues: Vec<GuestQueue<SplitQueue>>,
    dev_queues: Vec<Option<Queue<SplitQueue>>>,
}

impl TestQueues {
    fn new(count: u16) -> Self {
        let ram_bus = Arc::new(tests::fixture_ram_bus());
        let ram = ram_bus.load();
        let regs: Box<[QueueReg]> = tests::fixture_queues(count);
        let guest_queues = regs
            .iter()
            .map(|reg| GuestQueue::split(reg, &ram))
            .collect();
        let dev_queues = regs
            .iter()
            .map(|reg| Queue::new(reg, ram_bus.clone(), false).unwrap())
            .collect();
        Self {
            ram_bus,
            guest_queues,
            dev_queues,
        }
    }

    fn handle_mio_queue(
        &mut self,
        net: &mut Net,
        irq_sender: &TestIrqSender,
        poll: &mut Poll,
        index: u16,
    ) {
        let mut active_mio = ActiveMio {
            queues: &mut self.dev_queues,
            irq_sender,
            notifiers: &[],
            poll,
        };
        net.handle_queue(index, &mut active_mio).unwrap();
    }

    fn handle_mio_event(
        &mut self,
        net: &mut Net,
        irq_sender: &TestIrqSender,
        poll: &mut Poll,
        event: &Event,
    ) {
        let mut active_mio = ActiveMio {
            queues: &mut self.dev_queues,
            irq_sender,
            notifiers: &[],
            poll,
        };
        net.handle_event(event, &mut active_mio).unwrap();
    }

    fn add_ctrl_cmd(
        &mut self,
        q_index: usize,
        base_gpa: u64,
        class: CtrlClass,
        command: u8,
        payload: Option<&[u8]>,
    ) -> (u16, u64) {
        let hdr = CtrlHdr { class, command };
        self.ram_bus.write(base_gpa, hdr.as_bytes()).unwrap();
        let mut readable = vec![(base_gpa, size_of::<CtrlHdr>() as u32)];
        let mut offset = size_of::<CtrlHdr>() as u64;
        if let Some(data) = payload {
            let data_gpa = base_gpa + offset;
            self.ram_bus.write(data_gpa, data).unwrap();
            readable.push((data_gpa, data.len() as u32));
            offset += data.len() as u64;
        }
        let ack_gpa = base_gpa + offset;
        self.ram_bus.write(ack_gpa, &[0xff]).unwrap();
        let id = self.guest_queues[q_index].add_desc(&readable, &[(ack_gpa, 1)]);
        (id, ack_gpa)
    }

    fn read_ack(&self, ack_gpa: u64) -> u8 {
        let mut ack = [0u8; 1];
        self.ram_bus.read(ack_gpa, &mut ack).unwrap();
        ack[0]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IoUringAction {
    Sqe,
    Written(u32),
    Break,
}

fn run_io_uring_desc(
    net: &mut Net,
    tq: &mut TestQueues,
    irq_sender: &TestIrqSender,
    q_index: u16,
) -> Option<IoUringAction> {
    let mut recorded = None;
    let queue = tq.dev_queues[q_index as usize].as_mut().unwrap();
    queue
        .handle_desc(
            q_index,
            irq_sender,
            |chain| match VirtioIoUring::handle_desc(net, q_index, chain)? {
                BufferAction::Sqe(_) => {
                    recorded = Some(IoUringAction::Sqe);
                    Ok(Status::Done { len: 0 })
                }
                BufferAction::Written(len) => {
                    recorded = Some(IoUringAction::Written(len));
                    Ok(Status::Done { len })
                }
                BufferAction::Break => {
                    recorded = Some(IoUringAction::Break);
                    Ok(Status::Break)
                }
            },
        )
        .unwrap();
    recorded
}

#[rstest]
#[case(1, NetFeature::empty(), None, 2)]
#[case(1, NetFeature::CTRL_VQ, Some(2), 2)]
#[case(1, NetFeature::CTRL_VQ | NetFeature::MQ, Some(2), 2)]
#[case(1, NetFeature::CTRL_VQ | NetFeature::RSS, Some(2), 2)]
#[case(1, NetFeature::MQ, None, 2)]
#[case(4, NetFeature::empty(), None, 2)]
#[case(4, NetFeature::CTRL_VQ, Some(2), 2)]
#[case(4, NetFeature::CTRL_VQ | NetFeature::MQ, Some(8), 8)]
#[case(4, NetFeature::CTRL_VQ | NetFeature::RSS, Some(8), 8)]
#[case(4, NetFeature::CTRL_VQ | NetFeature::MQ | NetFeature::RSS, Some(8), 8)]
#[case(4, NetFeature::MQ, None, 8)]
#[case(4, NetFeature::RSS, None, 8)]
fn test_ctrl_queue_index(
    #[case] max_queue_pairs: u16,
    #[case] driver_feature: NetFeature,
    #[case] expected_ctrlq: Option<u16>,
    #[case] expected_max_data_queues: u16,
) {
    let mut net = fixture_net(max_queue_pairs, 1, WorkerApi::Mio);
    net.driver_feature = driver_feature;
    assert_eq!(net.ctrl_queue_index(), expected_ctrlq);
    assert_eq!(net.max_data_queues(), expected_max_data_queues);
}

#[test]
fn test_mio_ctrl_queue_without_mq() {
    let (mut net, peers) = fixture_net_with_peers(4, 2, WorkerApi::Mio, true);
    net.driver_feature = NetFeature::CTRL_VQ;
    let mut tq = TestQueues::new(9);
    let (irq_sender, irq_rx) = TestIrqSender::channel();
    let mut poll = Poll::new().unwrap();

    // Without MQ/RSS negotiated, N = 1, so queue 2 is controlq.
    // Unknown control class returns CtrlAck::ERR.
    let (id, ack_gpa) = tq.add_ctrl_cmd(2, DATA_ADDR, CtrlClass(0xff), 0, None);
    tq.handle_mio_queue(&mut net, &irq_sender, &mut poll, 2);
    let used = tq.guest_queues[2].get_used().unwrap();
    assert_eq!((used.id, used.len), (id, 1));
    assert_eq!(irq_rx.try_recv(), Ok(2));
    assert_eq!(tq.read_ack(ack_gpa), CtrlAck::ERR.raw());

    // CtrlClass::MQ on queue 2 is rejected with CtrlAck::ERR when MQ is not negotiated.
    let mq_set = CtrlMqParisSet { virtq_pairs: 1 };
    let (id, ack_gpa) = tq.add_ctrl_cmd(
        2,
        DATA_ADDR + 0x100,
        CtrlClass::MQ,
        CtrlMq::VQ_PARIS_SET.raw(),
        Some(mq_set.as_bytes()),
    );
    tq.handle_mio_queue(&mut net, &irq_sender, &mut poll, 2);
    let used = tq.guest_queues[2].get_used().unwrap();
    assert_eq!((used.id, used.len), (id, 1));
    assert_eq!(irq_rx.try_recv(), Ok(2));
    assert_eq!(tq.read_ack(ack_gpa), CtrlAck::ERR.raw());
    assert_eq!(net.tap_sockets.len(), 2);

    // Queue 8 (max_queue_pairs * 2) is NOT treated as controlq.
    let (_id8, ack8_gpa) = tq.add_ctrl_cmd(8, DATA_ADDR + 0x200, CtrlClass(0xff), 0, None);
    tq.handle_mio_queue(&mut net, &irq_sender, &mut poll, 8);
    assert!(tq.guest_queues[8].get_used().is_none());
    assert_eq!(irq_rx.try_recv(), Err(TryRecvError::Empty));
    assert_eq!(tq.read_ack(ack8_gpa), 0xff);

    // Queue 3 (transmitq2) is rejected even though tap_sockets[1] exists.
    let tx_gpa = DATA_ADDR + 0x300;
    tq.ram_bus.write(tx_gpa, b"unnegotiated-tx").unwrap();
    tq.guest_queues[3].add_desc(&[(tx_gpa, 15)], &[]);
    tq.handle_mio_queue(&mut net, &irq_sender, &mut poll, 3);
    assert!(tq.guest_queues[3].get_used().is_none());
    assert_eq!(irq_rx.try_recv(), Err(TryRecvError::Empty));
    let mut peer1_buf = [0u8; 32];
    assert!(peers[1].recv(&mut peer1_buf).is_err());

    // Queue 0 (receiveq1) operates normally.
    peers[0].send(b"rx-q0").unwrap();
    let rx0_gpa = DATA_ADDR + 0x400;
    let rx0_id = tq.guest_queues[0].add_desc(&[], &[(rx0_gpa, 64)]);
    tq.handle_mio_queue(&mut net, &irq_sender, &mut poll, 0);
    let used0 = tq.guest_queues[0].get_used().unwrap();
    assert_eq!((used0.id, used0.len), (rx0_id, 5));
    assert_eq!(irq_rx.try_recv(), Ok(0));
    let mut rx0_buf = [0u8; 5];
    tq.ram_bus.read(rx0_gpa, &mut rx0_buf).unwrap();
    assert_eq!(&rx0_buf, b"rx-q0");
}

#[test]
fn test_mio_ctrl_queue_with_mq() {
    let (mut net, peers) = fixture_net_with_peers(4, 2, WorkerApi::Mio, true);
    net.driver_feature = NetFeature::CTRL_VQ | NetFeature::MQ;
    let mut tq = TestQueues::new(9);
    let (irq_sender, irq_rx) = TestIrqSender::channel();
    let mut poll = Poll::new().unwrap();
    poll.registry()
        .register(
            &mut SourceFd(&net.tap_sockets[1].as_raw_fd()),
            Token(1),
            Interest::READABLE | Interest::WRITABLE,
        )
        .unwrap();

    // With MQ negotiated, queue 2 is RX data queue receiveq2 (not controlq).
    let pkt = b"packet-from-tap1";
    peers[1].send(pkt).unwrap();
    let rx2_gpa = DATA_ADDR;
    let rx2_id = tq.guest_queues[2].add_desc(&[], &[(rx2_gpa, 64)]);
    tq.handle_mio_queue(&mut net, &irq_sender, &mut poll, 2);
    let used2 = tq.guest_queues[2].get_used().unwrap();
    assert_eq!((used2.id, used2.len), (rx2_id, pkt.len() as u32));
    assert_eq!(irq_rx.try_recv(), Ok(2));
    let mut rx2_buf = [0u8; 16];
    tq.ram_bus.read(rx2_gpa, &mut rx2_buf).unwrap();
    assert_eq!(&rx2_buf, pkt);

    // Invalid virtq_pairs (> max_queue_pairs) on queue 8 returns CtrlAck::ERR.
    let bad_set = CtrlMqParisSet { virtq_pairs: 5 };
    let (bad_id, bad_ack_gpa) = tq.add_ctrl_cmd(
        8,
        DATA_ADDR + 0x100,
        CtrlClass::MQ,
        CtrlMq::VQ_PARIS_SET.raw(),
        Some(bad_set.as_bytes()),
    );
    tq.handle_mio_queue(&mut net, &irq_sender, &mut poll, 8);
    let bad_used = tq.guest_queues[8].get_used().unwrap();
    assert_eq!((bad_used.id, bad_used.len), (bad_id, 1));
    assert_eq!(irq_rx.try_recv(), Ok(8));
    assert_eq!(tq.read_ack(bad_ack_gpa), CtrlAck::ERR.raw());
    assert_eq!(net.tap_sockets.len(), 2);

    // Valid VQ_PARIS_SET (virtq_pairs = 1) on queue 8 succeeds and deregisters socket 1.
    let ok_set = CtrlMqParisSet { virtq_pairs: 1 };
    let (ok_id, ok_ack_gpa) = tq.add_ctrl_cmd(
        8,
        DATA_ADDR + 0x200,
        CtrlClass::MQ,
        CtrlMq::VQ_PARIS_SET.raw(),
        Some(ok_set.as_bytes()),
    );
    tq.handle_mio_queue(&mut net, &irq_sender, &mut poll, 8);
    let ok_used = tq.guest_queues[8].get_used().unwrap();
    assert_eq!((ok_used.id, ok_used.len), (ok_id, 1));
    assert_eq!(irq_rx.try_recv(), Ok(8));
    assert_eq!(tq.read_ack(ok_ack_gpa), CtrlAck::OK.raw());
    assert_eq!(net.tap_sockets.len(), 1);
}

#[test]
fn test_mio_no_ctrl_vq() {
    let (mut net, peers) = fixture_net_with_peers(4, 2, WorkerApi::Mio, true);
    let mut tq = TestQueues::new(9);
    let (irq_sender, irq_rx) = TestIrqSender::channel();
    let mut poll = Poll::new().unwrap();

    // Even with a packet pending on tap_sockets[1], neither queue 2 nor queue 8
    // is treated as controlq or as a valid data queue.
    peers[1].send(b"unexpected").unwrap();
    let (_id2, ack2_gpa) = tq.add_ctrl_cmd(2, DATA_ADDR, CtrlClass(0xff), 0, None);
    let (_id8, ack8_gpa) = tq.add_ctrl_cmd(8, DATA_ADDR + 0x100, CtrlClass(0xff), 0, None);
    tq.handle_mio_queue(&mut net, &irq_sender, &mut poll, 2);
    tq.handle_mio_queue(&mut net, &irq_sender, &mut poll, 8);
    assert!(tq.guest_queues[2].get_used().is_none());
    assert!(tq.guest_queues[8].get_used().is_none());
    assert_eq!(irq_rx.try_recv(), Err(TryRecvError::Empty));
    assert_eq!(tq.read_ack(ack2_gpa), 0xff);
    assert_eq!(tq.read_ack(ack8_gpa), 0xff);
}

#[test]
fn test_mio_handle_event_ignores_unnegotiated_queue() {
    let (mut net, peers) = fixture_net_with_peers(4, 2, WorkerApi::Mio, true);
    net.driver_feature = NetFeature::CTRL_VQ;
    let mut tq = TestQueues::new(9);
    let (irq_sender, irq_rx) = TestIrqSender::channel();
    let mut poll = Poll::new().unwrap();

    poll.registry()
        .register(
            &mut SourceFd(&net.tap_sockets[1].as_raw_fd()),
            Token(1),
            Interest::READABLE | Interest::WRITABLE,
        )
        .unwrap();
    peers[1].send(b"spurious").unwrap();

    let (_id, ack_gpa) = tq.add_ctrl_cmd(2, DATA_ADDR, CtrlClass(0xff), 0, None);

    let mut events = Events::with_capacity(8);
    poll.poll(&mut events, Some(Duration::from_secs(1)))
        .unwrap();
    assert!(!events.is_empty());
    for event in events.iter() {
        tq.handle_mio_event(&mut net, &irq_sender, &mut poll, event);
    }

    // Token(1) maps to queue 2/3, which must not corrupt controlq at index 2.
    assert!(tq.guest_queues[2].get_used().is_none());
    assert_eq!(irq_rx.try_recv(), Err(TryRecvError::Empty));
    assert_eq!(tq.read_ack(ack_gpa), 0xff);
}

#[test]
fn test_io_uring_ctrl_queue_without_mq() {
    let (mut net, _peers) = fixture_net_with_peers(4, 2, WorkerApi::IoUring, false);
    net.driver_feature = NetFeature::CTRL_VQ;
    let mut tq = TestQueues::new(9);
    let (irq_sender, irq_rx) = TestIrqSender::channel();

    // Queue 2 is controlq: unknown class -> CtrlAck::ERR.
    let (_id, ack_gpa) = tq.add_ctrl_cmd(2, DATA_ADDR, CtrlClass(0xff), 0, None);
    let action = run_io_uring_desc(&mut net, &mut tq, &irq_sender, 2);
    assert_eq!(action, Some(IoUringAction::Written(1)));
    assert_eq!(irq_rx.try_recv(), Ok(2));
    assert_eq!(tq.read_ack(ack_gpa), CtrlAck::ERR.raw());

    // CtrlClass::MQ on queue 2 -> CtrlAck::ERR when MQ is not negotiated.
    let mq_set = CtrlMqParisSet { virtq_pairs: 1 };
    let (_id, ack_gpa) = tq.add_ctrl_cmd(
        2,
        DATA_ADDR + 0x100,
        CtrlClass::MQ,
        CtrlMq::VQ_PARIS_SET.raw(),
        Some(mq_set.as_bytes()),
    );
    let action = run_io_uring_desc(&mut net, &mut tq, &irq_sender, 2);
    assert_eq!(action, Some(IoUringAction::Written(1)));
    assert_eq!(irq_rx.try_recv(), Ok(2));
    assert_eq!(tq.read_ack(ack_gpa), CtrlAck::ERR.raw());
    assert_eq!(net.tap_sockets.len(), 2);

    // Queue 8 is NOT treated as controlq: breaks without completing descriptors or firing IRQs.
    let (_id8, ack8_gpa) = tq.add_ctrl_cmd(8, DATA_ADDR + 0x200, CtrlClass(0xff), 0, None);
    let action8 = run_io_uring_desc(&mut net, &mut tq, &irq_sender, 8);
    assert_eq!(action8, Some(IoUringAction::Break));
    assert!(tq.guest_queues[8].get_used().is_none());
    assert_eq!(irq_rx.try_recv(), Err(TryRecvError::Empty));
    assert_eq!(tq.read_ack(ack8_gpa), 0xff);

    // Queue 3 (transmitq2) is rejected even though tap_sockets[1] exists.
    tq.guest_queues[3].add_desc(&[(DATA_ADDR + 0x300, 16)], &[]);
    let action3 = run_io_uring_desc(&mut net, &mut tq, &irq_sender, 3);
    assert_eq!(action3, Some(IoUringAction::Break));
    assert!(tq.guest_queues[3].get_used().is_none());
    assert_eq!(irq_rx.try_recv(), Err(TryRecvError::Empty));

    // Queue 0 (receiveq1) and queue 1 (transmitq1) produce SQEs.
    tq.guest_queues[0].add_desc(&[], &[(DATA_ADDR + 0x400, 64)]);
    assert_eq!(
        run_io_uring_desc(&mut net, &mut tq, &irq_sender, 0),
        Some(IoUringAction::Sqe)
    );
    tq.guest_queues[1].add_desc(&[(DATA_ADDR + 0x500, 64)], &[]);
    assert_eq!(
        run_io_uring_desc(&mut net, &mut tq, &irq_sender, 1),
        Some(IoUringAction::Sqe)
    );
}

#[test]
fn test_io_uring_ctrl_queue_with_mq() {
    let (mut net, _peers) = fixture_net_with_peers(4, 2, WorkerApi::IoUring, false);
    net.driver_feature = NetFeature::CTRL_VQ | NetFeature::MQ;
    let mut tq = TestQueues::new(9);
    let (irq_sender, _irq_rx) = TestIrqSender::channel();

    // With MQ negotiated, queue 2 is RX data queue receiveq2 -> Sqe.
    tq.guest_queues[2].add_desc(&[], &[(DATA_ADDR, 64)]);
    let action2 = run_io_uring_desc(&mut net, &mut tq, &irq_sender, 2);
    assert_eq!(action2, Some(IoUringAction::Sqe));

    // Queue 8 is controlq: VQ_PARIS_SET with virtq_pairs = 1 -> Written(1) & CtrlAck::OK.
    let ok_set = CtrlMqParisSet { virtq_pairs: 1 };
    let (_id8, ack8_gpa) = tq.add_ctrl_cmd(
        8,
        DATA_ADDR + 0x100,
        CtrlClass::MQ,
        CtrlMq::VQ_PARIS_SET.raw(),
        Some(ok_set.as_bytes()),
    );
    let action8 = run_io_uring_desc(&mut net, &mut tq, &irq_sender, 8);
    assert_eq!(action8, Some(IoUringAction::Written(1)));
    assert_eq!(tq.read_ack(ack8_gpa), CtrlAck::OK.raw());
    assert_eq!(net.tap_sockets.len(), 1);
}

#[test]
fn test_io_uring_no_ctrl_vq() {
    let (mut net, _peers) = fixture_net_with_peers(4, 2, WorkerApi::IoUring, false);
    let mut tq = TestQueues::new(9);
    let (irq_sender, irq_rx) = TestIrqSender::channel();

    let (_id2, ack2_gpa) = tq.add_ctrl_cmd(2, DATA_ADDR, CtrlClass(0xff), 0, None);
    let (_id8, ack8_gpa) = tq.add_ctrl_cmd(8, DATA_ADDR + 0x100, CtrlClass(0xff), 0, None);

    assert_eq!(
        run_io_uring_desc(&mut net, &mut tq, &irq_sender, 2),
        Some(IoUringAction::Break)
    );
    assert_eq!(
        run_io_uring_desc(&mut net, &mut tq, &irq_sender, 8),
        Some(IoUringAction::Break)
    );
    assert!(tq.guest_queues[2].get_used().is_none());
    assert!(tq.guest_queues[8].get_used().is_none());
    assert_eq!(irq_rx.try_recv(), Err(TryRecvError::Empty));
    assert_eq!(tq.read_ack(ack2_gpa), 0xff);
    assert_eq!(tq.read_ack(ack8_gpa), 0xff);
}
#[test]
fn test_net_metadata() {
    let mut net = fixture_net(3, 1, WorkerApi::Mio);
    assert_eq!(net.id(), DeviceId::NET);
    assert_eq!(net.name(), "test-net");
    assert_eq!(net.config().mtu, 1500);
    assert_eq!(net.config().max_queue_pairs, 3);
    assert_eq!(net.num_queues(), 7);
    assert_ne!(net.feature() & FEATURE_BUILT_IN, 0);
    assert_ne!(net.feature() & NetFeature::CTRL_VQ.bits(), 0);

    // Without CTRL_VQ, num_queues is 2 * max_queue_pairs.
    net.feature.remove(NetFeature::CTRL_VQ);
    assert_eq!(net.num_queues(), 6);
}

#[test]
fn test_handle_ctrl_queue() {
    let mut net = fixture_net(3, 3, WorkerApi::Mio);
    net.driver_feature = NetFeature::CTRL_VQ | NetFeature::MQ;
    let mut builder = ChainBuilder::new();

    // Valid shrink: 3 -> 2 -> 1 pairs.
    for target in [2u16, 1] {
        let hdr = CtrlHdr {
            class: CtrlClass::MQ,
            command: CtrlMq::VQ_PARIS_SET.raw(),
        };
        let body = CtrlMqParisSet {
            virtq_pairs: target,
        };
        let (mut chain, w_descs) = builder.build(&[hdr.as_bytes(), body.as_bytes()], &[1]);
        assert_eq!(net.handle_ctrl_queue(&mut chain, None).unwrap(), 1);
        let mut ack = [0u8; 1];
        builder.ram.read(w_descs[0].0, &mut ack).unwrap();
        assert_eq!(CtrlAck::from(ack[0]), CtrlAck::OK);
        assert_eq!(net.tap_sockets.len(), target as usize);
    }

    // Invalid pair counts (0 and > max_queue_pairs) -> CtrlAck::ERR.
    for bad_pairs in [0u16, 4] {
        let hdr = CtrlHdr {
            class: CtrlClass::MQ,
            command: CtrlMq::VQ_PARIS_SET.raw(),
        };
        let body = CtrlMqParisSet {
            virtq_pairs: bad_pairs,
        };
        let (mut chain, w_descs) = builder.build(&[hdr.as_bytes(), body.as_bytes()], &[1]);
        assert_eq!(net.handle_ctrl_queue(&mut chain, None).unwrap(), 1);
        let mut ack = [0u8; 1];
        builder.ram.read(w_descs[0].0, &mut ack).unwrap();
        assert_eq!(CtrlAck::from(ack[0]), CtrlAck::ERR);
        assert_eq!(net.tap_sockets.len(), 1);
    }

    // Unknown command in CtrlClass::MQ and unknown CtrlClass -> CtrlAck::ERR.
    for hdr in [
        CtrlHdr {
            class: CtrlClass::MQ,
            command: 0xff,
        },
        CtrlHdr {
            class: CtrlClass(0xff),
            command: 0,
        },
    ] {
        let (mut chain, w_descs) = builder.build(&[hdr.as_bytes()], &[1]);
        assert_eq!(net.handle_ctrl_queue(&mut chain, None).unwrap(), 1);
        let mut ack = [0u8; 1];
        builder.ram.read(w_descs[0].0, &mut ack).unwrap();
        assert_eq!(CtrlAck::from(ack[0]), CtrlAck::ERR);
    }

    // Malformed descriptor chains -> InvalidBuffer.
    let valid_hdr = CtrlHdr {
        class: CtrlClass::MQ,
        command: CtrlMq::VQ_PARIS_SET.raw(),
    };
    {
        let (mut chain, _) = builder.build(&[], &[1]);
        assert_matches!(
            net.handle_ctrl_queue(&mut chain, None),
            Err(Error::InvalidBuffer { .. })
        );
    }
    {
        let (mut chain, _) = builder.build(&[&[0u8; 1]], &[1]);
        assert_matches!(
            net.handle_ctrl_queue(&mut chain, None),
            Err(Error::InvalidBuffer { .. })
        );
    }
    {
        let (mut chain, _) = builder.build(&[valid_hdr.as_bytes()], &[]);
        assert_matches!(
            net.handle_ctrl_queue(&mut chain, None),
            Err(Error::InvalidBuffer { .. })
        );
    }
    {
        let (mut chain, _) = builder.build(&[valid_hdr.as_bytes()], &[1]);
        assert_matches!(
            net.handle_ctrl_queue(&mut chain, None),
            Err(Error::InvalidBuffer { .. })
        );
    }
}

#[test]
fn test_mio_rx_tx_ctrl_and_events() {
    let (mut net, peers) = fixture_net_with_peers(2, 2, WorkerApi::Mio, true);
    net.driver_feature = NetFeature::CTRL_VQ | NetFeature::MQ;
    let ram_bus = Arc::new(tests::fixture_ram_bus());
    let ram = ram_bus.load();
    let regs = tests::fixture_queues(5);
    let mut queues: Box<_> = regs
        .iter()
        .map(|reg| Queue::<SplitQueue>::new(reg, ram_bus.clone(), false).unwrap())
        .collect();
    let mut guest_qs: Vec<_> = regs
        .iter()
        .map(|reg| GuestQueue::split(reg, &ram))
        .collect();

    let (irq_sender, irq_rx) = TestIrqSender::channel();
    let mut poll = Poll::new().unwrap();
    poll.registry()
        .register(
            &mut SourceFd(&net.tap_sockets[0].as_raw_fd()),
            Token(0),
            Interest::READABLE | Interest::WRITABLE,
        )
        .unwrap();

    let mut active_mio = ActiveMio {
        queues: &mut queues,
        irq_sender: &irq_sender,
        notifiers: &[],
        poll: &mut poll,
    };

    // TX on queue 1 with two readable descriptors -> peer receives concatenated frame.
    ram.write(DATA_ADDR, b"eth-hdr:").unwrap();
    ram.write(DATA_ADDR + 64, b"payload").unwrap();
    let tx_id = guest_qs[1].add_desc(&[(DATA_ADDR, 8), (DATA_ADDR + 64, 7)], &[]);
    VirtioMio::handle_queue(&mut net, 1, &mut active_mio).unwrap();
    assert_eq!(irq_rx.try_recv(), Ok(1));
    assert_eq!(guest_qs[1].get_used().unwrap().id, tx_id);
    let mut recv_buf = [0u8; 32];
    let n = peers[0].recv(&mut recv_buf).unwrap();
    assert_eq!(&recv_buf[..n], b"eth-hdr:payload");

    // RX on queue 0 when no packet is ready -> WouldBlock defers without IRQ.
    let rx_id = guest_qs[0].add_desc(&[], &[(WRITABLE_ADDR, 6), (WRITABLE_ADDR + 64, 10)]);
    VirtioMio::handle_queue(&mut net, 0, &mut active_mio).unwrap();
    assert!(irq_rx.is_empty());

    // Peer sends a packet -> mio readable event triggers handle_event and completes RX.
    peers[0].send(b"hello-guest-rx").unwrap();
    let mut events = Events::with_capacity(4);
    active_mio
        .poll
        .poll(&mut events, Some(Duration::from_secs(1)))
        .unwrap();
    let ev = events
        .iter()
        .find(|e| e.token() == Token(0) && e.is_readable())
        .unwrap();
    VirtioMio::handle_event(&mut net, ev, &mut active_mio).unwrap();
    assert_eq!(irq_rx.try_recv(), Ok(0));
    let used = guest_qs[0].get_used().unwrap();
    assert_eq!((used.id, used.len), (rx_id, 14));
    let mut part1 = [0u8; 6];
    let mut part2 = [0u8; 8];
    ram.read(WRITABLE_ADDR, &mut part1).unwrap();
    ram.read(WRITABLE_ADDR + 64, &mut part2).unwrap();
    assert_eq!(&part1, b"hello-");
    assert_eq!(&part2, b"guest-rx");

    // Ctrl queue (index 4): shrink active queue pairs from 2 -> 1.
    let hdr = CtrlHdr {
        class: CtrlClass::MQ,
        command: CtrlMq::VQ_PARIS_SET.raw(),
    };
    let body = CtrlMqParisSet { virtq_pairs: 1 };
    ram.write(DATA_ADDR, hdr.as_bytes()).unwrap();
    ram.write(DATA_ADDR + 64, body.as_bytes()).unwrap();
    ram.write(WRITABLE_ADDR, &[0xff]).unwrap();
    let ctrl_id = guest_qs[4].add_desc(
        &[
            (DATA_ADDR, size_of::<CtrlHdr>() as u32),
            (DATA_ADDR + 64, size_of::<CtrlMqParisSet>() as u32),
        ],
        &[(WRITABLE_ADDR, 1)],
    );
    VirtioMio::handle_queue(&mut net, 4, &mut active_mio).unwrap();
    assert_eq!(irq_rx.try_recv(), Ok(4));
    assert_eq!(guest_qs[4].get_used().unwrap().id, ctrl_id);
    assert_eq!(net.tap_sockets.len(), 1);

    // Out-of-range queue index & inactive tap queue pair (q=2 -> pair 1) log and succeed.
    VirtioMio::handle_queue(&mut net, 99, &mut active_mio).unwrap();
    VirtioMio::handle_queue(&mut net, 2, &mut active_mio).unwrap();

    // Event with token pointing to missing tap socket (token 1) and missing queue (token 99).
    let (s1, p1) = UnixDatagram::pair().unwrap();
    p1.send(b"x").unwrap();
    active_mio
        .poll
        .registry()
        .register(
            &mut SourceFd(&s1.as_raw_fd()),
            Token(1),
            Interest::READABLE | Interest::WRITABLE,
        )
        .unwrap();
    let (s2, p2) = UnixDatagram::pair().unwrap();
    p2.send(b"y").unwrap();
    active_mio
        .poll
        .registry()
        .register(
            &mut SourceFd(&s2.as_raw_fd()),
            Token(99),
            Interest::READABLE | Interest::WRITABLE,
        )
        .unwrap();
    active_mio
        .poll
        .poll(&mut events, Some(Duration::from_secs(1)))
        .unwrap();
    for ev in events.iter() {
        VirtioMio::handle_event(&mut net, ev, &mut active_mio).unwrap();
    }
    // Also exercise disabled RX queue (None) on readable event.
    active_mio.queues[0] = None;
    peers[0].send(b"z").unwrap();
    active_mio
        .poll
        .poll(&mut events, Some(Duration::from_secs(1)))
        .unwrap();
    for ev in events.iter() {
        VirtioMio::handle_event(&mut net, ev, &mut active_mio).unwrap();
    }
}

#[test]
fn test_io_uring_rx_tx_ctrl_and_error_cqe() {
    let (mut net, mut peers) = fixture_net_with_peers(2, 2, WorkerApi::IoUring, false);
    net.driver_feature = NetFeature::CTRL_VQ | NetFeature::MQ;
    let mut builder = ChainBuilder::new();
    let mut ring = io_uring::IoUring::new(4).unwrap();

    // TX via io_uring Writev (queue 1).
    {
        let (mut chain, _) = builder.build(&[b"tx-", b"uring"], &[]);
        let BufferAction::Sqe(sqe) = VirtioIoUring::handle_desc(&mut net, 1, &mut chain).unwrap()
        else {
            panic!("expected Sqe for TX");
        };
        unsafe { ring.submission().push(&sqe) }.unwrap();
        ring.submit_and_wait(1).unwrap();
        let cqe = ring.completion().next().unwrap();
        assert_eq!(net.complete_desc(1, &mut chain, &cqe).unwrap(), 0);
        let mut buf = [0u8; 16];
        let n = peers[0].recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"tx-uring");
    }

    // RX via io_uring Readv (queue 0).
    peers[0].send(b"rx-uring-pkt").unwrap();
    {
        let (mut chain, w_descs) = builder.build(&[], &[3, 16]);
        let BufferAction::Sqe(sqe) = VirtioIoUring::handle_desc(&mut net, 0, &mut chain).unwrap()
        else {
            panic!("expected Sqe for RX");
        };
        unsafe { ring.submission().push(&sqe) }.unwrap();
        ring.submit_and_wait(1).unwrap();
        let cqe = ring.completion().next().unwrap();
        assert_eq!(net.complete_desc(0, &mut chain, &cqe).unwrap(), 12);
        let mut p1 = [0u8; 3];
        let mut p2 = [0u8; 9];
        builder.ram.read(w_descs[0].0, &mut p1).unwrap();
        builder.ram.read(w_descs[1].0, &mut p2).unwrap();
        assert_eq!(&p1, b"rx-");
        assert_eq!(&p2, b"uring-pkt");
    }

    // Ctrl queue (index 4) via io_uring returns Written(1) synchronously.
    {
        let hdr = CtrlHdr {
            class: CtrlClass::MQ,
            command: CtrlMq::VQ_PARIS_SET.raw(),
        };
        let body = CtrlMqParisSet { virtq_pairs: 1 };
        let (mut chain, w_descs) = builder.build(&[hdr.as_bytes(), body.as_bytes()], &[1]);
        assert_matches!(
            VirtioIoUring::handle_desc(&mut net, 4, &mut chain),
            Ok(BufferAction::Written(1))
        );
        let mut ack = [0u8; 1];
        builder.ram.read(w_descs[0].0, &mut ack).unwrap();
        assert_eq!(CtrlAck::from(ack[0]), CtrlAck::OK);
        assert_eq!(net.tap_sockets.len(), 1);
    }

    // Negative CQE result (sending after peer closed -> -ECONNREFUSED/-EPIPE) returns Ok(0).
    peers.clear();
    {
        let (mut chain, _) = builder.build(&[b"fail"], &[]);
        let BufferAction::Sqe(sqe) = VirtioIoUring::handle_desc(&mut net, 1, &mut chain).unwrap()
        else {
            panic!("expected Sqe for TX");
        };
        unsafe { ring.submission().push(&sqe) }.unwrap();
        ring.submit_and_wait(1).unwrap();
        let cqe = ring.completion().next().unwrap();
        assert!(cqe.result() < 0);
        assert_eq!(net.complete_desc(1, &mut chain, &cqe).unwrap(), 0);
    }
}
