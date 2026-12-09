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

#[cfg(target_os = "linux")]
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use assert_matches::assert_matches;
use mio::event::Event;
use mio::{Events, Interest, Poll, Registry, Token};

use crate::mem::mapped::{ArcMemPages, RamBus};
use crate::mem::{MemRegion, MemRegionType, Memory};
use crate::sync::notifier::Notifier;
use crate::virtio::dev::entropy::{EntropyConfig, EntropyFeature};
use crate::virtio::dev::{
    ActiveBackend, BackendEvent, Context, DevSpec, KickWorker, Register, StartParam, Virtio,
    VirtioDevice, WakeEvent, WorkerCtl, WorkerParam, WorkerReport, WorkerState,
};
use crate::virtio::queue::split::SplitQueue;
use crate::virtio::queue::{Queue, VirtQueue};
use crate::virtio::tests::{MEM_SIZE, TestIrqSender, TestWorker, fixture_queues, fixture_ram_bus};
#[cfg(target_os = "linux")]
use crate::virtio::vu::conn::VuChannel;
use crate::virtio::worker::mio::{ActiveMio, Mio, VirtioMio};
use crate::virtio::{DeviceId, Error, IrqSender, Result, VirtioFeature, error};

const TIMEOUT: Duration = Duration::from_secs(5);

#[test]
fn test_virtio_register_get_driver_feature() {
    let reg = Register::default();
    assert_eq!(reg.get_driver_feature(), 0);

    reg.driver_feature[0].store(0x1234_5678, Ordering::Release);
    reg.driver_feature[1].store(0x9abc_def0, Ordering::Release);
    reg.driver_feature[2].store(0xfeed_cafe, Ordering::Release);
    reg.driver_feature[3].store(0x0123_4567, Ordering::Release);

    let expected = (0x1234_5678u128)
        | ((0x9abc_def0u128) << 32)
        | ((0xfeed_cafeu128) << 64)
        | ((0x0123_4567u128) << 96);
    assert_eq!(reg.get_driver_feature(), expected);
}

/// A device that only records what the worker does to it.
///
/// It borrows the config and feature types of the entropy device, which
/// has neither.
#[derive(Debug, Default)]
struct FakeDev {
    /// The queue that something else serves, like vhost in the kernel.
    offloaded: Option<u16>,
    /// Makes activation fail, like a backend rejecting the driver setup.
    fail_activate: Arc<AtomicBool>,
    /// Counts successful activations.
    activations: Arc<AtomicU32>,
    /// Counts the calls to [`VirtioMio::reset`].
    resets: Arc<AtomicU32>,
    /// Feature bits reported by [`Virtio::feature`].
    feature: u128,
    /// Counts `set_vu_channel` calls on Linux.
    #[cfg(target_os = "linux")]
    vu_channels: Arc<AtomicU32>,
}

impl Virtio for FakeDev {
    type Config = EntropyConfig;
    type Feature = EntropyFeature;

    fn name(&self) -> &str {
        "fake"
    }

    fn id(&self) -> DeviceId {
        DeviceId::ENTROPY
    }

    fn num_queues(&self) -> u16 {
        1
    }

    fn notifier_offloaded(&self, q_index: u16) -> Result<bool> {
        Ok(self.offloaded == Some(q_index))
    }

    fn config(&self) -> Arc<EntropyConfig> {
        Arc::new(EntropyConfig)
    }

    fn feature(&self) -> u128 {
        self.feature
    }

    fn spawn_worker<S>(self, param: WorkerParam<S>) -> Result<(JoinHandle<()>, Arc<Notifier>)>
    where
        S: IrqSender,
    {
        Mio::spawn_worker(self, param)
    }

    #[cfg(target_os = "linux")]
    fn set_vu_channel(&mut self, _channel: Arc<VuChannel>) {
        self.vu_channels.fetch_add(1, Ordering::AcqRel);
    }
}

impl VirtioMio for FakeDev {
    fn activate<Q, S>(
        &mut self,
        _feature: u128,
        _active_mio: &mut ActiveMio<'_, Q, S>,
    ) -> Result<()>
    where
        Q: VirtQueue,
        S: IrqSender,
    {
        if self.fail_activate.load(Ordering::Acquire) {
            return error::InvalidBuffer.fail();
        }
        self.activations.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    fn handle_queue<Q, S>(
        &mut self,
        _index: u16,
        _active_mio: &mut ActiveMio<'_, Q, S>,
    ) -> Result<()>
    where
        Q: VirtQueue,
        S: IrqSender,
    {
        Ok(())
    }

    fn handle_event<Q, S>(
        &mut self,
        _event: &Event,
        _active_mio: &mut ActiveMio<'_, Q, S>,
    ) -> Result<()>
    where
        Q: VirtQueue,
        S: IrqSender,
    {
        Ok(())
    }

    fn reset(&mut self, _registry: &Registry) {
        self.resets.fetch_add(1, Ordering::AcqRel);
    }
}

struct FakeWorker {
    worker: TestWorker,
    fail_activate: Arc<AtomicBool>,
    activations: Arc<AtomicU32>,
    resets: Arc<AtomicU32>,
}

impl FakeWorker {
    fn spawn() -> Self {
        Self::spawn_on(Arc::new(fixture_ram_bus()))
    }

    /// Spawns a worker whose queue is in the fixture memory of `ram_bus`.
    fn spawn_on(ram_bus: Arc<RamBus>) -> Self {
        Self::spawn_dev(FakeDev::default(), ram_bus)
    }

    fn spawn_dev(dev: FakeDev, ram_bus: Arc<RamBus>) -> Self {
        let fail_activate = dev.fail_activate.clone();
        let activations = dev.activations.clone();
        let resets = dev.resets.clone();
        let worker = TestWorker::spawn_on(dev, ram_bus);
        FakeWorker {
            worker,
            fail_activate,
            activations,
            resets,
        }
    }

    fn start(&self) {
        self.start_with(None)
    }

    /// Starts the device with the queue notifiers of a transport.
    fn start_with(&self, notifiers: Option<Arc<[Notifier]>>) {
        self.worker
            .start(VirtioFeature::VERSION_1.bits(), notifiers);
    }

    fn reset(&self) {
        let seq = self.worker.ctl.request_reset();
        assert_matches!(self.worker.ctl.wait_reset(seq, TIMEOUT), Ok(()));
        assert!(self.worker.ctl.poll_reset(seq));
    }

    fn resets(&self) -> u32 {
        self.resets.load(Ordering::Acquire)
    }

    fn config_irqs(&self) -> u32 {
        self.worker.irq_sender.config_irqs.load(Ordering::Acquire)
    }

    /// Waits until the device has been activated `count` times.
    fn wait_activations(&self, count: u32) {
        let deadline = Instant::now() + TIMEOUT;
        while self.activations.load(Ordering::Acquire) < count {
            assert!(Instant::now() < deadline, "device not activated");
            thread::sleep(Duration::from_millis(1));
        }
    }

    /// Waits until the worker reports a failure.
    fn wait_failed(&self) {
        let deadline = Instant::now() + TIMEOUT;
        while !self.worker.ctl.failed() {
            assert!(Instant::now() < deadline, "no failure reported");
            thread::sleep(Duration::from_millis(1));
        }
    }

    fn shutdown(self) {
        self.worker.shutdown();
    }
}

#[test]
fn test_worker_reset_before_start() {
    let worker = FakeWorker::spawn();
    worker.reset();
    // The device has not started, so there was nothing to clean up.
    assert_eq!(worker.resets(), 0);
    worker.shutdown();
}

#[test]
fn test_worker_reset_after_start() {
    let worker = FakeWorker::spawn();
    worker.start();
    worker.reset();
    // The worker acknowledges a reset only after cleaning up.
    assert_eq!(worker.resets(), 1);

    worker.start();
    worker.reset();
    assert_eq!(worker.resets(), 2);
    assert!(!worker.worker.ctl.failed());
    assert_eq!(worker.config_irqs(), 0);
    worker.shutdown();
}

#[test]
fn test_notify_offloaded() {
    // Something else serves queue 1. The worker serves queue 0 itself.
    let dev = FakeDev {
        offloaded: Some(1),
        ..Default::default()
    };
    let mut observer = Poll::new().unwrap();
    let mut notifiers = [Notifier::new().unwrap(), Notifier::new().unwrap()];
    for (index, notifier) in notifiers.iter_mut().enumerate() {
        let registry = observer.registry();
        registry
            .register(notifier, Token(index), Interest::READABLE)
            .unwrap();
    }

    dev.notify_offloaded(&notifiers).unwrap();
    let mut events = Events::with_capacity(4);
    observer.poll(&mut events, Some(Duration::ZERO)).unwrap();
    let tokens = events.iter().map(|e| e.token()).collect::<Vec<_>>();
    assert_eq!(tokens, [Token(1)]);
}

#[test]
fn test_worker_notifies_offloaded_queues_on_start() {
    // Something else serves queue 1. It may have dropped what the driver
    // notified before the worker activated the device.
    let dev = FakeDev {
        offloaded: Some(1),
        ..Default::default()
    };
    let worker = FakeWorker::spawn_dev(dev, Arc::new(fixture_ram_bus()));
    let mut observer = Poll::new().unwrap();
    let mut notifiers = [Notifier::new().unwrap(), Notifier::new().unwrap()];
    let registry = observer.registry();
    registry
        .register(&mut notifiers[1], Token(1), Interest::READABLE)
        .unwrap();

    worker.start_with(Some(Arc::from(notifiers)));
    worker.wait_activations(1);
    let mut events = Events::with_capacity(4);
    observer.poll(&mut events, Some(TIMEOUT)).unwrap();
    let tokens = events.iter().map(|e| e.token()).collect::<Vec<_>>();
    assert_eq!(tokens, [Token(1)]);

    worker.shutdown();
}

#[test]
fn test_worker_survives_activation_failure() {
    let worker = FakeWorker::spawn();
    worker.fail_activate.store(true, Ordering::Release);
    worker.start();
    // The worker cleans up the partially activated device before reporting
    // the failure.
    worker.wait_failed();
    assert_eq!(worker.resets(), 1);

    // The worker stays alive to complete the reset, which brings the device
    // back into service.
    worker.reset();
    assert!(!worker.worker.ctl.failed());
    // The worker has notified the driver of the failure.
    assert_eq!(worker.config_irqs(), 1);

    worker.fail_activate.store(false, Ordering::Release);
    worker.start();
    worker.reset();
    assert_eq!(worker.resets(), 2);
    assert!(!worker.worker.ctl.failed());
    worker.shutdown();
}

#[test]
fn test_worker_fails_without_rings() {
    let worker = FakeWorker::spawn();
    worker.start();
    worker.wait_activations(1);

    // The driver takes away the memory of the rings while the device runs.
    // Before the next event, the worker tries to move the queue to the new
    // layout, and fails.
    let pages = worker.worker.ram_bus.update(|ram| ram.remove(0)).unwrap();
    assert!(worker.worker.ctl.wake(WakeEvent::Notify { q_index: 0 }));
    worker.wait_failed();
    assert_eq!(worker.resets(), 1);

    // A reset brings the device back into service.
    worker.reset();
    assert!(!worker.worker.ctl.failed());
    assert_eq!(worker.config_irqs(), 1);

    worker
        .worker
        .ram_bus
        .update(|ram| ram.add(0, pages))
        .unwrap();
    worker.start();
    worker.wait_activations(2);
    worker.reset();
    assert_eq!(worker.resets(), 2);
    assert!(!worker.worker.ctl.failed());
    worker.shutdown();
}

#[test]
fn test_worker_kicked_after_mem_update() {
    let memory = Memory::new();
    let add_ram = |gpa, size| {
        let pages = ArcMemPages::from_anonymous(size, None, None).unwrap();
        let region = MemRegion::with_ram(pages, MemRegionType::Ram);
        memory.add_region(gpa, Arc::new(region)).unwrap();
    };
    add_ram(0, MEM_SIZE);
    let worker = FakeWorker::spawn_on(memory.ram_bus());
    let kick = KickWorker {
        ctl: Arc::downgrade(&worker.worker.ctl),
    };
    memory.register_update_callback(Box::new(kick)).unwrap();
    worker.start();
    worker.wait_activations(1);

    // The worker is idle, but drops the layout it started with once memory
    // is plugged.
    let old_ram = Arc::downgrade(&memory.ram_bus().load());
    add_ram(4 << 20, 1 << 20);
    let deadline = Instant::now() + TIMEOUT;
    while old_ram.strong_count() > 0 {
        assert!(Instant::now() < deadline, "old layout still in use");
        thread::sleep(Duration::from_millis(1));
    }

    // Memory updates do not fail once the worker is gone.
    worker.shutdown();
    assert_matches!(memory.remove_region(4 << 20), Ok(_));
}

/// An event that does not come from the worker notifier.
struct DeviceEvent;

impl BackendEvent for DeviceEvent {
    fn token(&self) -> u64 {
        0
    }
}

/// Counts how often the worker takes the queues to move them to the
/// latest guest memory layout.
#[derive(Debug, Default)]
struct SyncCounter {
    syncs: u32,
}

impl ActiveBackend<FakeDev> for SyncCounter {
    type Event = DeviceEvent;
    type Q = SplitQueue;

    fn queues(&mut self) -> &mut [Option<Queue<SplitQueue>>] {
        self.syncs += 1;
        &mut []
    }

    fn handle_event(&mut self, _: &mut FakeDev, _: &DeviceEvent) -> Result<()> {
        Ok(())
    }

    fn handle_queue(&mut self, _: &mut FakeDev, _: u16) -> Result<()> {
        Ok(())
    }
}

#[test]
fn test_handle_event_syncs_ram_once_per_layout() {
    let (event_tx, event_rx) = flume::unbounded();
    let ram_bus = Arc::new(fixture_ram_bus());
    let mut context = Context {
        dev: FakeDev::default(),
        param: WorkerParam {
            event_rx,
            report_tx: flume::unbounded().0,
            memory: ram_bus.clone(),
            queue_regs: Arc::new([]),
        },
        state: WorkerState::Running,
        reset_seq: None,
        ram_generation: None,
    };
    let mut backend = SyncCounter::default();

    // The first event of an event loop syncs, later ones do not while the
    // layout stays the same.
    for _ in 0..2 {
        context.handle_event(&DeviceEvent, &mut backend).unwrap();
    }
    assert_eq!(backend.syncs, 1);

    // A layout change is picked up by the next event, and only by it.
    ram_bus.update(|ram| ram.remove(0)).unwrap();
    for _ in 0..2 {
        context.handle_event(&DeviceEvent, &mut backend).unwrap();
    }
    assert_eq!(backend.syncs, 2);

    // A new event loop starts with a sync, even if the layout is unchanged.
    let param = StartParam {
        feature: 0,
        irq_sender: Arc::new(TestIrqSender::default()),
        notifiers: None,
    };
    event_tx.send(WakeEvent::Start { param }).unwrap();
    assert!(context.wait_start().is_some());
    context.handle_event(&DeviceEvent, &mut backend).unwrap();
    assert_eq!(backend.syncs, 3);
}

#[test]
fn test_worker_exit_completes_reset() {
    let worker = FakeWorker::spawn();
    worker.start();
    let TestWorker { ctl, handle, .. } = worker.worker;
    assert!(ctl.wake(WakeEvent::Shutdown));
    handle.join().unwrap();

    // An exited worker no longer uses the queues.
    let seq = ctl.request_reset();
    assert!(ctl.poll_reset(seq));
    assert_matches!(ctl.wait_reset(seq, TIMEOUT), Ok(()));
}

#[test]
fn test_wait_reset_timeout() {
    let (event_tx, _event_rx) = flume::unbounded();
    let (report_tx, report_rx) = flume::unbounded();
    let notifier = Arc::new(Notifier::new().unwrap());
    let ctl = WorkerCtl::<TestIrqSender>::new("fake".into(), event_tx, notifier, report_rx);

    let seq1 = ctl.request_reset();
    let seq2 = ctl.request_reset();
    assert!(!ctl.poll_reset(seq1));
    assert_matches!(
        ctl.wait_reset(seq1, Duration::from_millis(10)),
        Err(Error::ResetTimeout { timeout, .. }) if timeout == Duration::from_millis(10)
    );

    // Completing a reset also completes the earlier ones.
    report_tx
        .send(WorkerReport::ResetDone { seq: seq2 })
        .unwrap();
    assert!(ctl.poll_reset(seq1));
    assert_matches!(ctl.wait_reset(seq2, Duration::ZERO), Ok(()));
}

#[test]
fn test_reset_seq_wraps_around() {
    let (event_tx, event_rx) = flume::unbounded();
    let (report_tx, report_rx) = flume::unbounded();
    let notifier = Arc::new(Notifier::new().unwrap());
    let ctl = WorkerCtl::<TestIrqSender>::new("fake".into(), event_tx, notifier, report_rx);
    // Pretend that almost all sequence numbers have been used up.
    *ctl.reset_seq.lock() = u64::MAX - 1;
    ctl.reports.lock().reset_done = u64::MAX - 1;

    let seq1 = ctl.request_reset();
    let seq2 = ctl.request_reset();
    assert_eq!((seq1, seq2), (u64::MAX, 0));
    for seq in [seq1, seq2] {
        assert_matches!(event_rx.try_recv(), Ok(WakeEvent::Reset { seq: s }) if s == seq);
    }
    assert!(!ctl.poll_reset(seq1));

    report_tx
        .send(WorkerReport::ResetDone { seq: seq1 })
        .unwrap();
    assert!(ctl.poll_reset(seq1));
    assert!(!ctl.poll_reset(seq2));

    report_tx
        .send(WorkerReport::ResetDone { seq: seq2 })
        .unwrap();
    assert!(ctl.poll_reset(seq1));
    assert_matches!(ctl.wait_reset(seq2, Duration::ZERO), Ok(()));
}

#[test]
fn test_request_reset_in_order() {
    let (event_tx, event_rx) = flume::unbounded();
    let notifier = Arc::new(Notifier::new().unwrap());
    let report_rx = flume::unbounded().1;
    let ctl = WorkerCtl::<TestIrqSender>::new("fake".into(), event_tx, notifier, report_rx);
    let ctl = Arc::new(ctl);

    let threads: Vec<_> = (0..4)
        .map(|_| {
            let ctl = ctl.clone();
            thread::spawn(move || {
                for _ in 0..100 {
                    ctl.request_reset();
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }

    // The worker sees the resets in the order of their sequence numbers,
    // even when they are requested concurrently.
    let seqs: Vec<u64> = event_rx
        .try_iter()
        .map(|event| match event {
            WakeEvent::Reset { seq } => seq,
            event => panic!("unexpected event: {event:?}"),
        })
        .collect();
    assert_eq!(seqs, (1..=400).collect::<Vec<_>>());
}

#[test]
fn test_worker_failure_until_reset() {
    let (event_tx, _event_rx) = flume::unbounded();
    let (report_tx, report_rx) = flume::unbounded();
    let notifier = Arc::new(Notifier::new().unwrap());
    let ctl = WorkerCtl::<TestIrqSender>::new("fake".into(), event_tx, notifier, report_rx);
    assert!(!ctl.failed());

    // Reports arrive in order. A failure before a reset is gone with the
    // reset, while a failure after it is not.
    let seq = ctl.request_reset();
    for report in [
        WorkerReport::Failed,
        WorkerReport::ResetDone { seq },
        WorkerReport::Failed,
    ] {
        report_tx.send(report).unwrap();
    }
    assert!(ctl.failed());
    assert!(ctl.poll_reset(seq));

    let seq = ctl.request_reset();
    report_tx.send(WorkerReport::ResetDone { seq }).unwrap();
    assert!(!ctl.failed());
}

struct FakeDevSpec;

impl DevSpec for FakeDevSpec {
    type Device = FakeDev;

    fn build(self, _name: impl Into<Arc<str>>) -> Result<Self::Device> {
        Ok(FakeDev::default())
    }
}

#[test]
fn test_virtio_device_new_mem_update_kick_and_defaults() {
    let spec = FakeDevSpec;
    assert!(!spec.needs_mem_shared_fd());
    let dev = spec.build("fake").unwrap();
    assert!(dev.shared_mem_regions().is_none());
    assert!(dev.mem_update_callback().is_none());
    assert!(dev.mem_change_callback().is_none());

    let memory = Memory::new();
    let add_ram = |gpa, size| {
        let pages = ArcMemPages::from_anonymous(size, None, None).unwrap();
        let region = MemRegion::with_ram(pages, MemRegionType::Ram);
        memory.add_region(gpa, Arc::new(region)).unwrap();
    };
    add_ram(0, MEM_SIZE);

    // restricted_memory = true forces ACCESS_PLATFORM on; false forces it off.
    let dev_restricted = FakeDev {
        feature: VirtioFeature::VERSION_1.bits(),
        ..Default::default()
    };
    let vdev_r =
        VirtioDevice::<TestIrqSender>::new("dev-r", dev_restricted, memory.ram_bus(), true)
            .unwrap();
    assert_ne!(
        vdev_r.device_feature & VirtioFeature::ACCESS_PLATFORM.bits(),
        0
    );
    drop(vdev_r);

    let dev_open = FakeDev {
        feature: VirtioFeature::VERSION_1.bits() | VirtioFeature::ACCESS_PLATFORM.bits(),
        ..Default::default()
    };
    let activations = dev_open.activations.clone();
    let vdev =
        VirtioDevice::<TestIrqSender>::new("dev-open", dev_open, memory.ram_bus(), false).unwrap();
    assert_eq!(
        vdev.device_feature & VirtioFeature::ACCESS_PLATFORM.bits(),
        0
    );
    assert_eq!(vdev.id, DeviceId::ENTROPY);
    assert_eq!(vdev.queue_regs.len(), 1);
    memory
        .register_update_callback(vdev.mem_update_kick())
        .unwrap();

    // Configure queue 0 rings in guest RAM and start the worker.
    let template = fixture_queues(1);
    vdev.queue_regs[0]
        .desc
        .store(template[0].desc.load(Ordering::Relaxed), Ordering::Relaxed);
    vdev.queue_regs[0].driver.store(
        template[0].driver.load(Ordering::Relaxed),
        Ordering::Relaxed,
    );
    vdev.queue_regs[0].device.store(
        template[0].device.load(Ordering::Relaxed),
        Ordering::Relaxed,
    );
    vdev.queue_regs[0].enabled.store(true, Ordering::Relaxed);

    assert!(vdev.ctl.wake(WakeEvent::Start {
        param: StartParam {
            feature: VirtioFeature::VERSION_1.bits(),
            irq_sender: Arc::new(TestIrqSender::default()),
            notifiers: None,
        },
    }));
    let deadline = Instant::now() + TIMEOUT;
    while activations.load(Ordering::Acquire) < 1 {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(1));
    }

    // Memory hotplug kicks the idle worker so it releases the old Ram layout.
    let old_ram = Arc::downgrade(&memory.ram_bus().load());
    add_ram(4 << 20, 1 << 20);
    let deadline = Instant::now() + TIMEOUT;
    while old_ram.strong_count() > 0 {
        assert!(Instant::now() < deadline, "old layout still alive");
        thread::sleep(Duration::from_millis(1));
    }

    drop(vdev);
    assert_matches!(memory.remove_region(4 << 20), Ok(_));
}

#[test]
fn test_worker_packed_queue_duplicate_start_and_pre_start_notify() {
    let worker = FakeWorker::spawn();

    // Notify before start logs an error and does not prevent starting later.
    worker.worker.notify(0);

    // Start with RING_PACKED | EVENT_IDX to exercise PackedQueue worker path.
    let packed_feat =
        (VirtioFeature::VERSION_1 | VirtioFeature::RING_PACKED | VirtioFeature::EVENT_IDX).bits();
    worker.worker.start(packed_feat, None);
    worker.wait_activations(1);

    // Duplicate Start while Running is ignored without re-activating the device.
    worker.worker.start(packed_feat, None);
    worker.reset();
    assert_eq!(worker.activations.load(Ordering::Acquire), 1);
    assert_eq!(worker.resets(), 1);
    worker.shutdown();
}

#[test]
fn test_worker_ctl_stale_reset_done_is_ignored() {
    let (event_tx, _event_rx) = flume::unbounded();
    let (report_tx, report_rx) = flume::unbounded();
    let notifier = Arc::new(Notifier::new().unwrap());
    let ctl = WorkerCtl::<TestIrqSender>::new("fake".into(), event_tx, notifier, report_rx);

    let seq1 = ctl.request_reset();
    let seq2 = ctl.request_reset();
    let seq3 = ctl.request_reset();
    report_tx
        .send(WorkerReport::ResetDone { seq: seq3 })
        .unwrap();
    report_tx
        .send(WorkerReport::ResetDone { seq: seq1 })
        .unwrap();
    assert!(ctl.poll_reset(seq1));
    assert!(ctl.poll_reset(seq2));
    assert!(ctl.poll_reset(seq3));
}

#[cfg(target_os = "linux")]
#[test]
fn test_worker_vu_channel_before_and_after_start() {
    let dev = FakeDev::default();
    let vu_channels = dev.vu_channels.clone();
    let worker = FakeWorker::spawn_dev(dev, Arc::new(fixture_ram_bus()));

    let (a1, _b1) = UnixStream::pair().unwrap();
    assert!(worker.worker.ctl.wake(WakeEvent::VuChannel {
        channel: Arc::new(VuChannel { conn: a1 }),
    }));
    worker.start();
    worker.wait_activations(1);

    let (a2, _b2) = UnixStream::pair().unwrap();
    assert!(worker.worker.ctl.wake(WakeEvent::VuChannel {
        channel: Arc::new(VuChannel { conn: a2 }),
    }));
    let deadline = Instant::now() + TIMEOUT;
    while vu_channels.load(Ordering::Acquire) < 2 {
        assert!(Instant::now() < deadline, "VuChannel not delivered");
        thread::sleep(Duration::from_millis(1));
    }
    worker.shutdown();
}
