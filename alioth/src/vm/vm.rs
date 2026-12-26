// Copyright 2024 Google LLC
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
use std::collections::HashMap;
use std::io::ErrorKind;
#[cfg(target_os = "linux")]
use std::path::Path;
#[cfg(target_os = "linux")]
use std::ptr;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use flume::{Receiver, Sender};
use parking_lot::Mutex;
use snafu::{ResultExt, Snafu};

#[cfg(target_arch = "aarch64")]
use crate::arch::layout::{PL011_START, PL031_START};
#[cfg(target_arch = "x86_64")]
use crate::arch::layout::{PORT_CMOS_REG, PORT_COM1, PORT_FWDBG};
use crate::board::{Board, BoardSpec};
use crate::cpu::{Context, State, VcpuHandle, stop_vcpus, vcpu_thread};
use crate::device::MmioDev;
use crate::device::clock::SystemClock;
#[cfg(target_arch = "x86_64")]
use crate::device::cmos::Cmos;
use crate::device::console::{ConsoleSpec, LogConsole, PtyConsole, StdioConsole};
use crate::device::fw_cfg::{FwCfg, FwCfgItemSpec};
#[cfg(target_arch = "x86_64")]
use crate::device::fw_dbg::FwDbg;
#[cfg(target_arch = "aarch64")]
use crate::device::pl011::Pl011;
#[cfg(target_arch = "aarch64")]
use crate::device::pl031::Pl031;
#[cfg(target_arch = "x86_64")]
use crate::device::serial::Serial;
use crate::errors::{DebugTrace, trace_error};
use crate::hv::{self, Hypervisor, Vm};
use crate::loader::PayloadSpec;
use crate::pci::pvpanic::PvPanic;
use crate::pci::segment::ReservedSlot;
use crate::pci::{Bdf, Pci};
#[cfg(target_os = "linux")]
use crate::sys::vfio::VfioIommu;
#[cfg(target_os = "linux")]
use crate::vfio::cdev::Cdev;
#[cfg(target_os = "linux")]
use crate::vfio::container::{Container, UpdateContainerMapping};
#[cfg(target_os = "linux")]
use crate::vfio::group::{DevFd, Group};
#[cfg(target_os = "linux")]
use crate::vfio::iommu::{Ioas, Iommu, UpdateIommuIoas};
#[cfg(target_os = "linux")]
use crate::vfio::pci::{VfioPciDev, VfioPciDevOptions};
#[cfg(target_os = "linux")]
use crate::vfio::user::conn::VfioUserSession;
#[cfg(target_os = "linux")]
use crate::vfio::user::device::{UpdateVfioUserMapping, VfioUserDevice};
#[cfg(target_os = "linux")]
use crate::vfio::{
    self, VfioCdevSpec, VfioContainerSpec, VfioGroupSpec, VfioIoasSpec, VfioLegacyDeviceSpec,
    VfioUserSpec,
};
#[cfg(target_os = "linux")]
use std::os::unix::net::UnixStream;

use crate::virtio::dev::{DevSpec, Virtio, VirtioDevice};
use crate::virtio::pci::VirtioPciDevice;

#[trace_error]
#[derive(Snafu, DebugTrace)]
#[snafu(module, context(suffix(false)))]
pub enum Error {
    #[snafu(display("Hypervisor internal error"), context(false))]
    HvError { source: Box<crate::hv::Error> },
    #[snafu(display("Failed to create VCPU-{index} thread"))]
    CreateVcpu { index: u16, error: std::io::Error },
    #[snafu(display("Failed to stop VCPUs"))]
    StopVcpus { source: Box<crate::cpu::Error> },
    #[snafu(display("VCPU-{index} thread exited unexpectedly"))]
    VcpuExit {
        index: u16,
        source: Box<crate::cpu::Error>,
    },
    #[snafu(display("Failed to create a console"))]
    CreateConsole { error: crate::device::Error },
    #[snafu(display("Failed to configure firmware"))]
    FwCfg { error: std::io::Error },
    #[snafu(display("Failed to create a VirtIO device"), context(false))]
    CreateVirtio { source: Box<crate::virtio::Error> },
    #[snafu(display("Guest memory is not backed by sharable file descriptors"))]
    MemNotSharedFd,
    #[cfg(target_os = "linux")]
    #[snafu(display("Failed to create a VFIO device"), context(false))]
    CreateVfio { source: Box<crate::vfio::Error> },
    #[snafu(display("Failed to configure guest memory"), context(false))]
    Memory { source: Box<crate::mem::Error> },
    #[snafu(display("Failed to setup board"), context(false))]
    Board { source: Box<crate::board::Error> },
    #[cfg(target_os = "linux")]
    #[snafu(display("{name:?} already exists"))]
    AlreadyExists { name: Box<str> },
    #[cfg(target_os = "linux")]
    #[snafu(display("{name:?} does not exist"))]
    NotExist { name: Box<str> },
    #[cfg(target_os = "linux")]
    #[snafu(display("VFIO group {path:?} is already attached to another container"))]
    VfioGroupContainerMismatch { path: Box<Path> },
    #[snafu(display("Unexpected state: {state:?}, want {want:?}"))]
    UnexpectedState { state: State, want: State },
    #[snafu(display("PCI slot {bdf} is already in use"))]
    PciSlotInUse { bdf: Bdf },
    #[snafu(display("No free PCI slot available"))]
    NoFreePciSlot,
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

pub struct Machine<H>
where
    H: Hypervisor,
{
    ctx: Arc<Context<H::Vm>>,
    event_rx: Receiver<u16>,
    _event_tx: Sender<u16>,

    #[cfg(target_os = "linux")]
    iommu: Mutex<Option<Arc<Iommu>>>,
    #[cfg(target_os = "linux")]
    pub vfio_ioases: Mutex<HashMap<Box<str>, Arc<Ioas>>>,
    #[cfg(target_os = "linux")]
    pub vfio_containers: Mutex<HashMap<Box<str>, Arc<Container>>>,
    #[cfg(target_os = "linux")]
    vfio_groups: Mutex<HashMap<u64, Arc<Group>>>,
}

fn insert_pci_dev(slot: ReservedSlot<'_>, dev: Arc<dyn Pci>) {
    let bdf = slot.bdf();
    dev.config().get_header().set_bdf(bdf);
    log::info!("{bdf}: device: {}", dev.name());
    slot.insert(dev);
}

pub type VirtioPciDev<H> = VirtioPciDevice<<<H as Hypervisor>::Vm as Vm>::MsiSender>;

impl<H> Machine<H>
where
    H: Hypervisor,
{
    pub fn new(hv: &H, spec: BoardSpec) -> Result<Self> {
        let ctx = Arc::new(Context::new(Board::new(hv, spec)?));

        let (event_tx, event_rx) = flume::unbounded();

        let mut vcpus = ctx.vcpus.write();
        for index in 0..ctx.board.spec.cpu.count {
            let event_tx = event_tx.clone();
            let ctx = ctx.clone();
            let handle = thread::Builder::new()
                .name(format!("vcpu_{index}"))
                .spawn(move || vcpu_thread(index, ctx, event_tx))
                .context(error::CreateVcpu { index })?;
            if event_rx.recv_timeout(Duration::from_secs(2)).is_err() {
                let err = std::io::ErrorKind::TimedOut.into();
                Err(err).context(error::CreateVcpu { index })?;
            }
            let handle = VcpuHandle { thread: handle };
            vcpus.push(handle);
        }
        drop(vcpus);

        ctx.board.arch_init()?;

        let vm = Machine {
            ctx,
            event_rx,
            _event_tx: event_tx,
            #[cfg(target_os = "linux")]
            iommu: Mutex::new(None),
            #[cfg(target_os = "linux")]
            vfio_ioases: Mutex::new(HashMap::new()),
            #[cfg(target_os = "linux")]
            vfio_containers: Mutex::new(HashMap::new()),
            #[cfg(target_os = "linux")]
            vfio_groups: Mutex::new(HashMap::new()),
        };

        Ok(vm)
    }

    #[cfg(target_arch = "x86_64")]
    pub fn add_com1(&self, spec: &ConsoleSpec) -> Result<(), Error> {
        let io_apic = self.ctx.board.arch.io_apic.clone();
        let com1: Arc<dyn MmioDev> = match spec {
            ConsoleSpec::Stdio => {
                let console = StdioConsole::new().context(error::CreateConsole)?;
                Arc::new(Serial::new(PORT_COM1, io_apic, 4, console).context(error::CreateConsole)?)
            }
            ConsoleSpec::Log(spec) => {
                let console = LogConsole::new(spec).context(error::CreateConsole)?;
                Arc::new(Serial::new(PORT_COM1, io_apic, 4, console).context(error::CreateConsole)?)
            }
            ConsoleSpec::Pty(spec) => {
                let console = PtyConsole::new(spec).context(error::CreateConsole)?;
                Arc::new(Serial::new(PORT_COM1, io_apic, 4, console).context(error::CreateConsole)?)
            }
        };
        let mut io_devs = self.ctx.board.io_devs.write();
        io_devs.push((PORT_COM1, com1));
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    pub fn add_cmos(&self) -> Result<(), Error> {
        let mut io_devs = self.ctx.board.io_devs.write();
        io_devs.push((PORT_CMOS_REG, Arc::new(Cmos::new(SystemClock))));
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    pub fn add_fw_dbg(&self) -> Result<(), Error> {
        let mut io_devs = self.ctx.board.io_devs.write();
        io_devs.push((PORT_FWDBG, Arc::new(FwDbg::new())));
        Ok(())
    }

    #[cfg(target_arch = "aarch64")]
    pub fn add_pl011(&self, spec: &ConsoleSpec) -> Result<(), Error> {
        let irq_line = self.ctx.board.vm.create_irq_sender(1)?;
        let pl011_dev: Arc<dyn MmioDev> = match spec {
            ConsoleSpec::Stdio => {
                let console = StdioConsole::new().context(error::CreateConsole)?;
                Arc::new(Pl011::new(PL011_START, irq_line, console).context(error::CreateConsole)?)
            }
            ConsoleSpec::Log(spec) => {
                let console = LogConsole::new(spec).context(error::CreateConsole)?;
                Arc::new(Pl011::new(PL011_START, irq_line, console).context(error::CreateConsole)?)
            }
            ConsoleSpec::Pty(spec) => {
                let console = PtyConsole::new(spec).context(error::CreateConsole)?;
                Arc::new(Pl011::new(PL011_START, irq_line, console).context(error::CreateConsole)?)
            }
        };
        let mut mmio_devs = self.ctx.board.mmio_devs.write();
        mmio_devs.push((PL011_START, pl011_dev));
        Ok(())
    }

    #[cfg(target_arch = "aarch64")]
    pub fn add_pl031(&self) {
        let pl031_dev = Pl031::new(PL031_START, SystemClock);
        let mut mmio_devs = self.ctx.board.mmio_devs.write();
        mmio_devs.push((PL031_START, Arc::new(pl031_dev)));
    }

    fn reserve_pci_slot(&self, bdf: Option<Bdf>) -> Result<ReservedSlot<'_>> {
        let slot = self.ctx.board.pci_bus.reserve(bdf);
        match (slot, bdf) {
            (Some(slot), _) => Ok(slot),
            (None, Some(bdf)) => error::PciSlotInUse { bdf }.fail(),
            (None, None) => error::NoFreePciSlot.fail(),
        }
    }

    pub fn add_pci_dev(&self, bdf: Option<Bdf>, dev: Arc<dyn Pci>) -> Result<(), Error> {
        let slot = self.reserve_pci_slot(bdf)?;
        insert_pci_dev(slot, dev);
        Ok(())
    }

    pub fn add_pvpanic(&self) -> Result<(), Error> {
        let dev = PvPanic::new();
        let pci_dev = Arc::new(dev);
        self.add_pci_dev(None, pci_dev)
    }

    pub fn add_fw_cfg(
        &self,
        specs: impl Iterator<Item = FwCfgItemSpec>,
    ) -> Result<Arc<Mutex<FwCfg>>, Error> {
        let items = specs
            .map(|spec| spec.build())
            .collect::<Result<Vec<_>, _>>()
            .context(error::FwCfg)?;
        let fw_cfg = Arc::new(Mutex::new(
            FwCfg::new(self.ctx.board.memory.ram_bus(), items).context(error::FwCfg)?,
        ));
        self.ctx.board.add_fw_cfg(fw_cfg.clone());
        Ok(fw_cfg)
    }

    /// Creates a notifier registry, or returns `None` if the hypervisor has no
    /// notifier support and every access must exit to the VMM.
    fn create_notifier_registry(
        &self,
        name: &str,
    ) -> Result<Option<<H::Vm as Vm>::NotifierRegistry>, Error> {
        match self.ctx.board.vm.create_notifier_registry() {
            Ok(registry) => Ok(Some(registry)),
            Err(hv::Error::Notifier { error, .. }) if error.kind() == ErrorKind::Unsupported => {
                log::debug!("{name}: notifiers are not supported");
                Ok(None)
            }
            Err(e) => Err(e.into()),
        }
    }

    pub fn add_virtio_dev<D, P>(
        &self,
        name: impl Into<Arc<str>>,
        spec: P,
    ) -> Result<Arc<VirtioPciDev<H>>, Error>
    where
        P: DevSpec<Device = D>,
        D: Virtio,
    {
        if spec.needs_mem_shared_fd() && !self.ctx.board.spec.mem.has_shared_fd() {
            return error::MemNotSharedFd.fail();
        }
        let name = name.into();
        let slot = self.reserve_pci_slot(None)?;
        let dev = spec.build(name.clone())?;
        if let Some(callback) = dev.mem_update_callback() {
            self.ctx.board.memory.register_update_callback(callback)?;
        }
        if let Some(callback) = dev.mem_change_callback() {
            self.ctx.board.memory.register_change_callback(callback)?;
        }
        let registry = self.create_notifier_registry(&name)?;
        let virtio_dev = VirtioDevice::new(
            name.clone(),
            dev,
            self.ctx.board.memory.ram_bus(),
            self.ctx.board.spec.coco.is_some(),
        )?;
        let kick = virtio_dev.mem_update_kick();
        self.ctx.board.memory.register_update_callback(kick)?;
        let msi_sender = self.ctx.board.vm.create_msi_sender(
            #[cfg(target_arch = "aarch64")]
            u32::from(slot.bdf().into_bits()),
        )?;
        let dev = VirtioPciDevice::new(virtio_dev, msi_sender, registry)?;
        let dev = Arc::new(dev);
        insert_pci_dev(slot, dev.clone());
        Ok(dev)
    }

    pub fn add_payload(&self, payload: PayloadSpec) {
        *self.ctx.board.payload.write() = Some(payload)
    }
}

#[cfg(target_os = "linux")]
impl<H> Machine<H>
where
    H: Hypervisor,
{
    const DEFAULT_NAME: &str = "default";

    pub fn add_vfio_ioas(&self, spec: VfioIoasSpec) -> Result<Arc<Ioas>, Error> {
        let mut ioases = self.vfio_ioases.lock();
        if ioases.contains_key(&spec.name) {
            return error::AlreadyExists { name: spec.name }.fail();
        }
        let maybe_iommu = &mut *self.iommu.lock();
        let iommu = if let Some(iommu) = maybe_iommu {
            iommu.clone()
        } else {
            let iommu_path = if let Some(dev_iommu) = &spec.dev_iommu {
                dev_iommu
            } else {
                Path::new("/dev/iommu")
            };
            let iommu = Arc::new(Iommu::new(iommu_path)?);
            maybe_iommu.replace(iommu.clone());
            iommu
        };
        let ioas = Arc::new(Ioas::alloc_on(iommu)?);
        let update = Box::new(UpdateIommuIoas::new(ioas.clone()));
        self.ctx.board.memory.register_change_callback(update)?;
        ioases.insert(spec.name, ioas.clone());
        Ok(ioas)
    }

    fn get_ioas(&self, name: Option<&str>) -> Result<Arc<Ioas>> {
        let ioas_name = name.unwrap_or(Self::DEFAULT_NAME);
        if let Some(ioas) = self.vfio_ioases.lock().get(ioas_name) {
            return Ok(ioas.clone());
        };
        if name.is_none() {
            self.add_vfio_ioas(VfioIoasSpec {
                name: Self::DEFAULT_NAME.into(),
                dev_iommu: None,
            })
        } else {
            error::NotExist { name: ioas_name }.fail()
        }
    }

    pub fn add_vfio_cdev(&self, name: Arc<str>, spec: VfioCdevSpec) -> Result<(), Error> {
        let ioas = self.get_ioas(spec.ioas.as_deref())?;

        let mut cdev = Cdev::new(&spec.path)?;
        cdev.attach_iommu_ioas(ioas.clone())?;

        let slot = self.reserve_pci_slot(None)?;
        let msi_sender = self.ctx.board.vm.create_msi_sender(
            #[cfg(target_arch = "aarch64")]
            u32::from(slot.bdf().into_bits()),
        )?;
        let none = None::<<H::Vm as Vm>::NotifierRegistry>;
        let opts = VfioPciDevOptions { pci: spec.pci };
        let dev = VfioPciDev::new(name.clone(), cdev, msi_sender, none, opts)?;
        insert_pci_dev(slot, Arc::new(dev));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub fn add_vfio_user_dev(&self, name: Arc<str>, spec: VfioUserSpec) -> Result<(), Error> {
        let stream = UnixStream::connect(&spec.socket).map_err(crate::vfio::Error::from)?;

        let session = Arc::new(VfioUserSession::new(stream));
        session
            .negotiate_version()
            .map_err(crate::vfio::Error::from)?;

        let dev = VfioUserDevice::new(session.clone())?;

        let slot = self.reserve_pci_slot(None)?;
        let msi_sender = self.ctx.board.vm.create_msi_sender(
            #[cfg(target_arch = "aarch64")]
            u32::from(slot.bdf().into_bits()),
        )?;
        let registry = self.create_notifier_registry(&name)?;
        let dev = VfioPciDev::new(
            name.clone(),
            dev,
            msi_sender,
            registry,
            VfioPciDevOptions::default(),
        )?;
        insert_pci_dev(slot, Arc::new(dev));

        let update = Box::new(UpdateVfioUserMapping::new(session.clone()));
        self.ctx.board.memory.register_change_callback(update)?;
        Ok(())
    }

    pub fn add_vfio_container(&self, spec: VfioContainerSpec) -> Result<Arc<Container>, Error> {
        let mut containers = self.vfio_containers.lock();
        if containers.contains_key(&spec.name) {
            return error::AlreadyExists { name: spec.name }.fail();
        }
        let vfio_path = if let Some(dev_vfio) = &spec.dev_vfio {
            dev_vfio
        } else {
            Path::new("/dev/vfio/vfio")
        };
        let container = Arc::new(Container::new(vfio_path)?);
        let update = Box::new(UpdateContainerMapping::new(container.clone()));
        self.ctx.board.memory.register_change_callback(update)?;
        containers.insert(spec.name, container.clone());
        Ok(container)
    }

    fn get_container(&self, name: Option<&str>) -> Result<Arc<Container>> {
        let container_name = name.unwrap_or(Self::DEFAULT_NAME);
        if let Some(container) = self.vfio_containers.lock().get(container_name) {
            return Ok(container.clone());
        }
        if name.is_none() {
            self.add_vfio_container(VfioContainerSpec {
                name: Self::DEFAULT_NAME.into(),
                dev_vfio: None,
            })
        } else {
            error::NotExist {
                name: container_name,
            }
            .fail()
        }
    }

    fn get_vfio_group(&self, path: &Path, container_name: Option<&str>) -> Result<Arc<Group>> {
        let dev_id = vfio::vfio_group_dev_id(path)?;
        let container = self.get_container(container_name)?;
        let mut groups = self.vfio_groups.lock();
        if let Some(group) = groups.get(&dev_id) {
            if let Some(attached) = group.container()
                && !ptr::eq(&*container, attached)
            {
                return error::VfioGroupContainerMismatch { path }.fail();
            }
            return Ok(group.clone());
        }
        let mut group = Group::new(path)?;
        group.attach(container, VfioIommu::TYPE1_V2)?;
        let group = Arc::new(group);
        groups.insert(dev_id, group.clone());
        Ok(group)
    }

    pub fn add_vfio_legacy_device(&self, name: Arc<str>, spec: VfioLegacyDeviceSpec) -> Result<()> {
        let group_path = match spec.group {
            Some(path) => path,
            None => vfio::resolve_vfio_group_path(&spec.device)?.into_boxed_path(),
        };
        let group = self.get_vfio_group(&group_path, spec.container.as_deref())?;
        let devfd = DevFd::new(group, &spec.device)?;
        let opts = VfioPciDevOptions { pci: spec.pci };
        self.add_vfio_devfd(name, devfd, opts)
    }

    pub fn add_vfio_devs_in_group(&self, name: &str, spec: VfioGroupSpec) -> Result<()> {
        let group = self.get_vfio_group(&spec.path, spec.container.as_deref())?;
        for device in spec.devices {
            let devfd = DevFd::new(group.clone(), &device)?;
            let name = format!("{name}-{device}");
            self.add_vfio_devfd(name.into(), devfd, VfioPciDevOptions::default())?;
        }

        Ok(())
    }

    fn add_vfio_devfd(&self, name: Arc<str>, devfd: DevFd, opts: VfioPciDevOptions) -> Result<()> {
        let slot = self.reserve_pci_slot(None)?;
        let msi_sender = self.ctx.board.vm.create_msi_sender(
            #[cfg(target_arch = "aarch64")]
            u32::from(slot.bdf().into_bits()),
        )?;
        let none = None::<<H::Vm as Vm>::NotifierRegistry>;
        let dev = VfioPciDev::new(name.clone(), devfd, msi_sender, none, opts)?;
        insert_pci_dev(slot, Arc::new(dev));
        Ok(())
    }
}

impl<H> Machine<H>
where
    H: Hypervisor,
{
    pub fn boot(&self) -> Result<()> {
        self.resume()
    }

    pub fn resume(&self) -> Result<()> {
        let mut sync = self.ctx.sync.lock();
        if !matches!(sync.state, State::Paused) {
            return error::UnexpectedState {
                state: sync.state,
                want: State::Paused,
            }
            .fail();
        }
        sync.state = State::Running;
        self.ctx.cond.notify_all();
        Ok(())
    }

    pub fn pause(&self) -> Result<()> {
        let vcpus = self.ctx.vcpus.read();
        let mut sync = self.ctx.sync.lock();
        if !matches!(sync.state, State::Running) {
            return error::UnexpectedState {
                state: sync.state,
                want: State::Running,
            }
            .fail();
        }
        sync.state = State::Paused;
        stop_vcpus(&self.ctx.board, None, &vcpus).context(error::StopVcpus)?;
        Ok(())
    }

    pub fn wait(&self) -> Result<()> {
        self.event_rx.recv().unwrap();
        let vcpus = self.ctx.vcpus.read();
        for _ in 1..vcpus.len() {
            self.event_rx.recv().unwrap();
        }
        drop(vcpus);
        let mut vcpus = self.ctx.vcpus.write();
        let mut ret = Ok(());
        for (index, handle) in vcpus.drain(..).enumerate() {
            let Ok(r) = handle.thread.join() else {
                log::error!("Cannot join VCPU-{index}");
                continue;
            };
            if ret.is_ok() {
                ret = r.context(error::VcpuExit {
                    index: index as u16,
                });
            }
        }
        ret
    }
}

#[cfg(test)]
#[path = "vm_test.rs"]
mod tests;
