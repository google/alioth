// Copyright 2025 Google LLC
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
use std::os::fd::AsFd;
use std::os::fd::BorrowedFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use assert_matches::assert_matches;
use flume::{Receiver, Sender};
use rstest::rstest;

use crate::mem::mapped::{ArcMemPages, RamBus};
use crate::sync::notifier::Notifier;
use crate::virtio::dev::{StartParam, Virtio, WakeEvent, WorkerCtl, WorkerParam};
use crate::virtio::queue::{QUEUE_SIZE_MAX, QueueReg};
use crate::virtio::{DevStatus, IrqSender, Result, VirtioFeature};

pub const QUEUE_SIZE: u16 = QUEUE_SIZE_MAX;
pub const MEM_SIZE: usize = 2 << 20;
pub const DATA_ADDR: u64 = 0x0;
const QUEUE_START: u64 = 1 << 20;

pub fn fixture_ram_bus() -> RamBus {
    let host_pages = ArcMemPages::from_anonymous(MEM_SIZE, None, None).unwrap();
    let ram_bus = RamBus::new();
    ram_bus.update(|ram| ram.add(0, host_pages)).unwrap();
    ram_bus
}

pub fn fixture_queues(count: u16) -> Box<[QueueReg]> {
    (0..count)
        .map(|i| {
            let base = QUEUE_START + i as u64 * 0x2000;
            QueueReg {
                size: AtomicU16::new(QUEUE_SIZE),
                desc: AtomicU64::new(base),
                driver: AtomicU64::new(base + 0x1000),
                device: AtomicU64::new(base + 0x1400),
                enabled: AtomicBool::new(true),
            }
        })
        .collect()
}

#[derive(Debug, Default)]
pub struct TestIrqSender {
    pub q_tx: Option<Sender<u16>>,
    #[cfg(target_os = "linux")]
    pub queue_irqs: Option<Arc<[Notifier]>>,
    #[cfg(target_os = "linux")]
    pub config_irqfd: Option<Notifier>,
    pub config_irqs: AtomicU32,
}

impl TestIrqSender {
    pub fn channel() -> (Self, Receiver<u16>) {
        let (q_tx, q_rx) = flume::unbounded();
        (
            Self {
                q_tx: Some(q_tx),
                ..Default::default()
            },
            q_rx,
        )
    }

    #[cfg(target_os = "linux")]
    pub fn with_notifiers(num_queues: usize) -> Self {
        let irqs: Arc<[Notifier]> = (0..num_queues).map(|_| Notifier::new().unwrap()).collect();
        Self::from_notifiers(irqs)
    }

    #[cfg(target_os = "linux")]
    pub fn from_notifiers(irqs: Arc<[Notifier]>) -> Self {
        Self {
            queue_irqs: Some(irqs),
            config_irqfd: Some(Notifier::new().unwrap()),
            ..Default::default()
        }
    }

    #[cfg(target_os = "linux")]
    fn notify_queue_irqfd(&self, idx: u16) {
        if let Some(irqs) = &self.queue_irqs {
            irqs[idx as usize].notify().unwrap();
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn notify_queue_irqfd(&self, _idx: u16) {}

    #[cfg(target_os = "linux")]
    fn borrow_queue_irqfd(&self, idx: u16) -> BorrowedFd<'_> {
        self.queue_irqs.as_ref().unwrap()[idx as usize].as_fd()
    }

    #[cfg(not(target_os = "linux"))]
    fn borrow_queue_irqfd(&self, _idx: u16) -> BorrowedFd<'_> {
        unimplemented!()
    }

    #[cfg(target_os = "linux")]
    fn borrow_config_irqfd(&self) -> BorrowedFd<'_> {
        self.config_irqfd.as_ref().unwrap().as_fd()
    }

    #[cfg(not(target_os = "linux"))]
    fn borrow_config_irqfd(&self) -> BorrowedFd<'_> {
        unimplemented!()
    }
}

impl IrqSender for TestIrqSender {
    fn queue_irq(&self, idx: u16) {
        if let Some(tx) = &self.q_tx {
            tx.send(idx).unwrap();
        }
        self.notify_queue_irqfd(idx);
    }

    fn config_irq(&self) {
        self.config_irqs.fetch_add(1, Ordering::AcqRel);
    }

    fn queue_irqfd<F, T>(&self, idx: u16, f: F) -> Result<T>
    where
        F: FnOnce(BorrowedFd) -> Result<T>,
    {
        f(self.borrow_queue_irqfd(idx))
    }

    fn config_irqfd<F, T>(&self, f: F) -> Result<T>
    where
        F: FnOnce(BorrowedFd) -> Result<T>,
    {
        f(self.borrow_config_irqfd())
    }
}

pub struct TestWorker {
    pub ram_bus: Arc<RamBus>,
    pub regs: Arc<[QueueReg]>,
    pub ctl: Arc<WorkerCtl<TestIrqSender>>,
    pub irq_sender: Arc<TestIrqSender>,
    pub irq_rx: Receiver<u16>,
    pub handle: JoinHandle<()>,
}

impl TestWorker {
    pub fn spawn<D: Virtio>(dev: D) -> Self {
        Self::spawn_on(dev, Arc::new(fixture_ram_bus()))
    }

    pub fn spawn_on<D: Virtio>(dev: D, ram_bus: Arc<RamBus>) -> Self {
        let name: Arc<str> = Arc::from(dev.name());
        let regs: Arc<[QueueReg]> = Arc::from(fixture_queues(dev.num_queues()));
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
        let (irq_sender, irq_rx) = TestIrqSender::channel();
        Self {
            ram_bus,
            regs,
            ctl: Arc::new(WorkerCtl::new(name, event_tx, notifier, report_rx)),
            irq_sender: Arc::new(irq_sender),
            irq_rx,
            handle,
        }
    }

    pub fn start(&self, feature: u128, notifiers: Option<Arc<[Notifier]>>) {
        let param = StartParam {
            feature,
            irq_sender: self.irq_sender.clone(),
            notifiers,
        };
        assert!(self.ctl.wake(WakeEvent::Start { param }));
    }

    pub fn start_default(&self) {
        self.start(VirtioFeature::VERSION_1.bits(), None);
    }

    pub fn notify(&self, q_index: u16) {
        assert!(self.ctl.wake(WakeEvent::Notify { q_index }));
    }

    pub fn reset(&self, timeout: Duration) {
        let seq = self.ctl.request_reset();
        assert_matches!(self.ctl.wait_reset(seq, timeout), Ok(()));
    }

    pub fn shutdown(self) {
        assert!(self.ctl.wake(WakeEvent::Shutdown));
        self.handle.join().unwrap();
    }
}

#[rstest]
// Valid states in standard initialization sequence
#[case(DevStatus::empty(), true)]
#[case(DevStatus::ACK, true)]
#[case(DevStatus::ACK | DevStatus::DRIVER, true)]
#[case(DevStatus::ACK | DevStatus::DRIVER | DevStatus::FEATURES_OK, true)]
#[case(
    DevStatus::ACK | DevStatus::DRIVER | DevStatus::FEATURES_OK | DevStatus::DRIVER_OK,
    true,
)]
// Valid states with auxiliary flags (FAILED, NEEDS_RESET)
#[case(DevStatus::FAILED, true)]
#[case(DevStatus::ACK | DevStatus::FAILED, true)]
#[case(DevStatus::ACK | DevStatus::DRIVER | DevStatus::FAILED, true)]
#[case(
    DevStatus::ACK | DevStatus::DRIVER | DevStatus::FEATURES_OK | DevStatus::FAILED,
    true,
)]
#[case(
    DevStatus::ACK
        | DevStatus::DRIVER
        | DevStatus::FEATURES_OK
        | DevStatus::DRIVER_OK
        | DevStatus::FAILED,
    true,
)]
#[case(DevStatus::NEEDS_RESET, true)]
#[case(DevStatus::ACK | DevStatus::NEEDS_RESET, true)]
#[case(DevStatus::ACK | DevStatus::DRIVER | DevStatus::NEEDS_RESET, true)]
#[case(
    DevStatus::ACK | DevStatus::DRIVER | DevStatus::FEATURES_OK | DevStatus::NEEDS_RESET,
    true,
)]
#[case(
    DevStatus::ACK
        | DevStatus::DRIVER
        | DevStatus::FEATURES_OK
        | DevStatus::DRIVER_OK
        | DevStatus::NEEDS_RESET,
    true,
)]
#[case(DevStatus::FAILED | DevStatus::NEEDS_RESET, true)]
#[case(
    DevStatus::ACK
        | DevStatus::DRIVER
        | DevStatus::FEATURES_OK
        | DevStatus::DRIVER_OK
        | DevStatus::FAILED
        | DevStatus::NEEDS_RESET,
    true,
)]
// Invalid states (skipping steps or isolated bits)
#[case(DevStatus::DRIVER, false)]
#[case(DevStatus::FEATURES_OK, false)]
#[case(DevStatus::DRIVER_OK, false)]
#[case(DevStatus::ACK | DevStatus::FEATURES_OK, false)]
#[case(DevStatus::ACK | DevStatus::DRIVER_OK, false)]
#[case(DevStatus::ACK | DevStatus::DRIVER | DevStatus::DRIVER_OK, false)]
#[case(DevStatus::DRIVER | DevStatus::FEATURES_OK, false)]
#[case(DevStatus::DRIVER | DevStatus::DRIVER_OK, false)]
#[case(DevStatus::FEATURES_OK | DevStatus::DRIVER_OK, false)]
#[case(DevStatus::DRIVER | DevStatus::FEATURES_OK | DevStatus::DRIVER_OK, false)]
// Invalid states with auxiliary flags
#[case(DevStatus::DRIVER | DevStatus::FAILED, false)]
#[case(DevStatus::FEATURES_OK | DevStatus::FAILED, false)]
#[case(DevStatus::DRIVER_OK | DevStatus::FAILED, false)]
#[case(DevStatus::ACK | DevStatus::FEATURES_OK | DevStatus::FAILED, false)]
#[case(DevStatus::ACK | DevStatus::DRIVER_OK | DevStatus::FAILED, false)]
#[case(DevStatus::ACK | DevStatus::DRIVER | DevStatus::DRIVER_OK | DevStatus::FAILED, false)]
#[case(DevStatus::DRIVER | DevStatus::NEEDS_RESET, false)]
#[case(DevStatus::FEATURES_OK | DevStatus::NEEDS_RESET, false)]
#[case(DevStatus::DRIVER_OK | DevStatus::NEEDS_RESET, false)]
#[case(DevStatus::ACK | DevStatus::FEATURES_OK | DevStatus::NEEDS_RESET, false)]
#[case(DevStatus::ACK | DevStatus::DRIVER_OK | DevStatus::NEEDS_RESET, false)]
#[case(DevStatus::ACK | DevStatus::DRIVER | DevStatus::DRIVER_OK | DevStatus::NEEDS_RESET, false)]
// Unknown bits
#[case(DevStatus(0xff), false)]
fn test_dev_status_is_valid(#[case] status: DevStatus, #[case] valid: bool) {
    assert_eq!(status.is_valid(), valid);
}
