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

#[cfg(target_arch = "aarch64")]
#[path = "board_arm64/board_arm64.rs"]
mod aarch64;
#[cfg(target_arch = "x86_64")]
#[path = "board_amd64/board_amd64.rs"]
mod x86_64;

use std::cmp::{max, min};
use std::ffi::CStr;
use std::iter::zip;
use std::mem::{size_of, size_of_val};
use std::os::fd::BorrowedFd;
use std::sync::Arc;

use libc::{MAP_PRIVATE, MAP_SHARED};
use parking_lot::{Mutex, RwLock};
use serde::Deserialize;
use serde_aco::Help;
use snafu::{ResultExt, Snafu};
use zerocopy::{FromZeros, IntoBytes, transmute};

use crate::align_up;
#[cfg(target_arch = "x86_64")]
use crate::arch::cpuid::CpuidIn;
#[cfg(target_arch = "x86_64")]
use crate::arch::layout::PORT_PCI_ADDRESS;
use crate::arch::layout::{
    MEM_64_START, PCIE_CONFIG_END, PCIE_CONFIG_START, PCIE_MMIO_32_NON_PREFETCHABLE_END,
    PCIE_MMIO_32_NON_PREFETCHABLE_START, PCIE_MMIO_32_PREFETCHABLE_END,
    PCIE_MMIO_32_PREFETCHABLE_START, RAM_32_SIZE,
};
use crate::device::MmioDev;
use crate::device::fw_cfg::{FwCfg, HostBridgeFlags, HostBridgeInfo};
use crate::errors::{DebugTrace, trace_error};
use crate::firmware::acpi::bindings::{
    AcpiMcfgAllocation, AcpiSignature, AcpiTableHeader, AcpiTableMcfg, AcpiTableRsdp,
    AcpiTableXsdt, MCFG_REVISION, RSDP_REVISION, SIG_RSDP, XSDT_REVISION,
};
use crate::hv::{CocoSpec, Hypervisor, MemMapOption, Vm, VmSpec};
use crate::loader::{Executable, PayloadSpec};
use crate::mem::mapped::ArcMemPages;
use crate::mem::{self, LayoutChanged, MemBackend, MemRegion, MemRegionType, MemSpec, Memory};
use crate::pci::bus::PciBus;
use crate::utils::wrapping_sum;

#[cfg(target_arch = "aarch64")]
use self::aarch64::ArchBoard;
#[cfg(target_arch = "x86_64")]
use self::x86_64::ArchBoard;

const OEM_ID: [u8; 6] = *b"ALIOTH";

pub(crate) fn default_acpi_header() -> AcpiTableHeader {
    AcpiTableHeader {
        checksum: 0,
        oem_id: OEM_ID,
        oem_table_id: *b"ALIOTHVM",
        oem_revision: 1,
        asl_compiler_id: *b"ALTH",
        asl_compiler_revision: 1,
        ..Default::default()
    }
}

#[trace_error]
#[derive(Snafu, DebugTrace)]
#[snafu(module, context(suffix(false)))]
pub enum Error {
    #[snafu(display("Hypervisor internal error"), context(false))]
    HvError { source: Box<crate::hv::Error> },
    #[snafu(display("Failed to access guest memory"), context(false))]
    Memory { source: Box<crate::mem::Error> },
    #[snafu(display("Invalid CPU topology"))]
    InvalidCpuTopology,
    #[snafu(display(
        "Insufficient 64-bit guest physical address space (start {start:#x}, limit {limit:#x})"
    ))]
    InsufficientAddressSpace { start: u64, limit: u64 },
    #[snafu(display("Failed to configure fw_cfg device"))]
    FwCfg { error: std::io::Error },
    #[cfg(target_arch = "x86_64")]
    #[snafu(display("Missing CPUID leaf {leaf:x?}"))]
    MissingCpuid { leaf: CpuidIn },
}

type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Help)]
pub struct CpuTopology {
    #[serde(default)]
    /// Enable SMT (Hyperthreading).
    pub smt: bool,
    #[serde(default)]
    /// Number of cores per socket.
    pub cores: u16,
    #[serde(default)]
    /// Number of sockets.
    pub sockets: u8,
    #[serde(default)]
    /// Use thread-contiguous logical CPU ID mapping when SMT is on.
    pub thread_contiguous: bool,
}

impl CpuTopology {
    pub fn encode(&self, index: u16) -> (u8, u16, u8) {
        if self.thread_contiguous {
            let threads_per_core = self.smt as u16 + 1;
            let thread_id = index % threads_per_core;
            let core_id = index / threads_per_core % self.cores;
            let socket_id = index / threads_per_core / self.cores;
            (socket_id as u8, core_id, thread_id as u8)
        } else {
            let total_cores = self.cores * self.sockets as u16;
            let thread_id = index / total_cores;
            let core_id = index % total_cores % self.cores;
            let socket_id = index % total_cores / self.cores;
            (socket_id as u8, core_id, thread_id as u8)
        }
    }

    pub fn decode(&self, socket_id: u8, core_id: u16, thread_id: u8) -> u16 {
        if self.thread_contiguous {
            let threads_per_core = self.smt as u16 + 1;
            (socket_id as u16 * self.cores + core_id) * threads_per_core + thread_id as u16
        } else {
            let total_cores = self.cores * self.sockets as u16;
            thread_id as u16 * total_cores + core_id + socket_id as u16 * self.cores
        }
    }
}

const fn default_cpu_count() -> u16 {
    1
}

#[derive(Debug, Default, PartialEq, Eq, Deserialize, Help)]
pub struct CpuSpec {
    /// Number of VCPUs assigned to the guest. [default: 1]
    #[serde(default = "default_cpu_count")]
    pub count: u16,
    /// Architecture specific CPU topology.
    #[serde(default)]
    pub topology: CpuTopology,
}

impl CpuSpec {
    pub fn validate(&self) -> bool {
        let vcpus_per_core = 1 + self.topology.smt as u16;
        let vcpus_per_socket = self.topology.cores * vcpus_per_core;
        let count = self.topology.sockets as u16 * vcpus_per_socket;
        self.count > 0 && count == self.count
    }
}

const PCIE_MMIO_64_NON_PREFETCHABLE_DEFAULT_SIZE: u64 = 1 << 30;
const PCIE_MMIO_64_NON_PREFETCHABLE_MIN_SIZE: u64 = 1 << 20;
const PCIE_MMIO_64_START_ALIGN_SHIFT: u32 = 30;

fn prev_pow2(x: u64) -> u64 {
    if x == 0 {
        0
    } else {
        1u64 << (u64::BITS - 1 - x.leading_zeros())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PcieMmio64 {
    pub non_pref: (u64, u64),
    pub pref: (u64, u64),
}

pub(crate) fn compute_pcie_mmio_64_ranges(
    ram_end: u64,
    effective_phys_bits: u8,
    non_pref_used: u64,
) -> Result<PcieMmio64> {
    let gpa_limit = 1u64.checked_shl(effective_phys_bits as u32).unwrap_or(0);
    let pci_64_start = align_up!(ram_end, PCIE_MMIO_64_START_ALIGN_SHIFT);
    let Some(avail) = (pci_64_start >= ram_end)
        .then(|| gpa_limit.checked_sub(pci_64_start))
        .flatten()
        .filter(|&a| a >= 2 * PCIE_MMIO_64_NON_PREFETCHABLE_MIN_SIZE)
    else {
        return error::InsufficientAddressSpace {
            start: pci_64_start,
            limit: gpa_limit,
        }
        .fail();
    };

    let max_non_pref = prev_pow2(avail - 1);
    let half_avail = prev_pow2(avail / 2);
    let min_non_pref = min(
        PCIE_MMIO_64_NON_PREFETCHABLE_DEFAULT_SIZE,
        prev_pow2(avail / 8),
    )
    .max(PCIE_MMIO_64_NON_PREFETCHABLE_MIN_SIZE);

    let boot_req = if non_pref_used == 0 {
        0
    } else {
        non_pref_used
            .checked_next_power_of_two()
            .unwrap_or(u64::MAX)
    };
    let desired = max(
        min_non_pref,
        non_pref_used
            .saturating_mul(2)
            .checked_next_power_of_two()
            .unwrap_or(u64::MAX),
    );

    let non_pref_size = if boot_req <= half_avail {
        min(desired, half_avail)
    } else {
        min(boot_req, max_non_pref)
    };

    let non_pref_start = gpa_limit - non_pref_size;
    Ok(PcieMmio64 {
        non_pref: (non_pref_start, gpa_limit),
        pref: (pci_64_start, non_pref_start),
    })
}

fn patch_dsdt_qword_mem(data: &mut [u8], offset: usize, start: u64, end: u64) {
    let size = end - start;
    let max = end - 1;
    data[offset..(offset + 8)].copy_from_slice(&start.to_le_bytes());
    data[(offset + 8)..(offset + 16)].copy_from_slice(&max.to_le_bytes());
    data[(offset + 24)..(offset + 32)].copy_from_slice(&size.to_le_bytes());
}

#[derive(Debug, Default, PartialEq, Eq, Deserialize, Help)]
pub struct PlatformSpec {
    /// Enable ACPI for the guest.
    #[cfg(target_arch = "aarch64")]
    #[serde(default)]
    pub acpi: bool,
}

#[derive(Debug, Default, PartialEq, Eq, Deserialize)]
pub struct BoardSpec {
    pub mem: MemSpec,
    pub cpu: CpuSpec,
    pub coco: Option<CocoSpec>,
    #[serde(default)]
    pub platform: PlatformSpec,
}

impl BoardSpec {
    pub fn ram_end(&self) -> u64 {
        MEM_64_START.saturating_add(self.mem.size.saturating_sub(RAM_32_SIZE))
    }

    pub fn validate(&self) -> Result<()> {
        if !self.cpu.validate() {
            return error::InvalidCpuTopology.fail();
        }
        Ok(())
    }
}

#[derive(Debug)]
struct ChangeVmMemory<V> {
    vm: Arc<V>,
}

impl<V> LayoutChanged for ChangeVmMemory<V>
where
    V: Vm,
{
    fn ram_added(&self, gpa: u64, pages: &ArcMemPages) -> mem::Result<()> {
        let opt = MemMapOption {
            read: true,
            write: true,
            exec: true,
            log_dirty: false,
        };
        self.vm.map(gpa, pages.size(), pages.addr(), opt)?;
        Ok(())
    }

    fn ram_removed(&self, gpa: u64, pages: &ArcMemPages) -> mem::Result<()> {
        self.vm.unmap(gpa, pages.size())?;
        Ok(())
    }

    fn dev_mem_added(
        &self,
        gpa: u64,
        pages: &ArcMemPages,
        _: Option<BorrowedFd>,
    ) -> mem::Result<()> {
        self.ram_added(gpa, pages)
    }

    fn dev_mem_removed(
        &self,
        gpa: u64,
        pages: &ArcMemPages,
        _: Option<BorrowedFd>,
    ) -> mem::Result<()> {
        self.ram_removed(gpa, pages)
    }
}

pub struct Board<V>
where
    V: Vm,
{
    pub vm: Arc<V>,
    pub memory: Memory,
    pub arch: ArchBoard<V>,
    pub spec: BoardSpec,
    pub payload: RwLock<Option<PayloadSpec>>,
    pub io_devs: RwLock<Vec<(u16, Arc<dyn MmioDev>)>>,
    pub mmio_devs: RwLock<Vec<(u64, Arc<dyn MmioDev>)>>,
    pub pci_bus: PciBus,
    pcie_mmio_64: Mutex<Option<PcieMmio64>>,
    pub fw_cfg: Mutex<Option<Arc<Mutex<FwCfg>>>>,
}

impl<V> Board<V>
where
    V: Vm,
{
    pub fn new<H>(hv: &H, spec: BoardSpec) -> Result<Self>
    where
        H: Hypervisor<Vm = V>,
    {
        spec.validate()?;

        let vm_spec = VmSpec {
            coco: spec.coco.clone(),
        };
        let vm = Arc::new(hv.create_vm(&vm_spec)?);
        let arch = ArchBoard::new(hv, &vm, &spec)?;
        let memory = Memory::new();
        memory.register_change_callback(Box::new(ChangeVmMemory { vm: vm.clone() }))?;

        let board = Board {
            vm,
            memory,
            arch,
            spec,
            payload: RwLock::new(None),
            io_devs: RwLock::new(Vec::new()),
            mmio_devs: RwLock::new(Vec::new()),
            pci_bus: PciBus::new(),
            pcie_mmio_64: Mutex::new(None),
            fw_cfg: Mutex::new(None),
        };

        board.coco_init()?;

        Ok(board)
    }

    fn pcie_mmio_64_ranges(&self) -> Result<PcieMmio64> {
        let mut guard = self.pcie_mmio_64.lock();
        if let Some(ranges) = *guard {
            return Ok(ranges);
        }
        let ranges =
            compute_pcie_mmio_64_ranges(self.spec.ram_end(), self.effective_phys_bits(), 0)?;
        *guard = Some(ranges);
        Ok(ranges)
    }

    pub(crate) fn host_bridge_info(
        &self,
        flags: HostBridgeFlags,
        bus_nr_last: u8,
        io_start: u64,
        io_size: u64,
    ) -> Result<HostBridgeInfo> {
        let mmio64 = self.pcie_mmio_64_ranges()?;
        Ok(HostBridgeInfo {
            version: 0,
            attributes: 0,
            flags,
            bus_nr_start: 0,
            bus_nr_last,
            padding: [0; 2],
            io_start,
            io_size,
            mem_start: PCIE_MMIO_32_NON_PREFETCHABLE_START,
            mem_size: PCIE_MMIO_32_NON_PREFETCHABLE_END - PCIE_MMIO_32_NON_PREFETCHABLE_START,
            pmem_start: PCIE_MMIO_32_PREFETCHABLE_START,
            pmem_size: PCIE_MMIO_32_PREFETCHABLE_END - PCIE_MMIO_32_PREFETCHABLE_START,
            mem_above_4g_start: mmio64.non_pref.0,
            mem_above_4g_size: mmio64.non_pref.1 - mmio64.non_pref.0,
            pmem_above_4g_start: mmio64.pref.0,
            pmem_above_4g_size: mmio64.pref.1 - mmio64.pref.0,
            pcie_config_start: PCIE_CONFIG_START,
            pcie_config_size: PCIE_CONFIG_END - PCIE_CONFIG_START,
        })
    }

    pub(crate) fn is_firmware_boot(&self) -> bool {
        self.payload
            .read()
            .as_ref()
            .is_some_and(|p| p.firmware.is_some())
    }

    pub(crate) fn setup_fw_cfg(&self, payload: &PayloadSpec) -> Result<()> {
        let Some(dev) = &*self.fw_cfg.lock() else {
            return Ok(());
        };
        let mut dev = dev.lock();
        if let Some(Executable::Linux(image)) = &payload.executable {
            dev.add_kernel_data(image).context(error::FwCfg)?;
        }
        if let Some(cmdline) = &payload.cmdline {
            dev.add_kernel_cmdline(cmdline).context(error::FwCfg)?;
        }
        if let Some(initramfs) = &payload.initramfs {
            dev.add_initramfs_data(initramfs).context(error::FwCfg)?;
        }
        Ok(())
    }

    fn add_pci_devs(&self) -> Result<()> {
        #[cfg(target_arch = "x86_64")]
        self.memory
            .add_io_dev(PORT_PCI_ADDRESS, self.pci_bus.io_bus.clone())?;
        self.memory.add_region(
            PCIE_CONFIG_START,
            Arc::new(MemRegion::with_emulated(
                self.pci_bus.segment.clone(),
                MemRegionType::Reserved,
            )),
        )?;
        let [_, _, _, non_pref, pref] =
            self.pci_bus
                .segment
                .assign_resources(|non_pref_used| -> Result<_> {
                    let mmio64 = compute_pcie_mmio_64_ranges(
                        self.spec.ram_end(),
                        self.effective_phys_bits(),
                        non_pref_used,
                    )?;
                    Ok([
                        (0x1000, 0x10000),
                        (
                            PCIE_MMIO_32_NON_PREFETCHABLE_START,
                            PCIE_MMIO_32_NON_PREFETCHABLE_END,
                        ),
                        (
                            PCIE_MMIO_32_PREFETCHABLE_START,
                            PCIE_MMIO_32_PREFETCHABLE_END,
                        ),
                        mmio64.non_pref,
                        mmio64.pref,
                    ])
                })?;
        *self.pcie_mmio_64.lock() = Some(PcieMmio64 { non_pref, pref });
        Ok(())
    }

    pub(crate) fn init_devices(&self) -> Result<()> {
        self.create_ram()?;
        for (port, dev) in self.io_devs.read().iter() {
            self.memory.add_io_dev(*port, dev.clone())?;
        }
        for (addr, dev) in self.mmio_devs.read().iter() {
            self.memory.add_mmio_dev(*addr, dev.clone())?;
        }
        self.add_pci_devs()
    }

    fn create_ram_pages(
        &self,
        size: u64,
        #[cfg_attr(not(target_os = "linux"), allow(unused_variables))] name: &CStr,
    ) -> Result<ArcMemPages> {
        let mmap_flag = if self.spec.mem.shared {
            Some(MAP_SHARED)
        } else {
            Some(MAP_PRIVATE)
        };
        let pages = match self.spec.mem.backend {
            #[cfg(target_os = "linux")]
            MemBackend::Memfd => ArcMemPages::from_memfd(name, size as usize, None),
            MemBackend::Anonymous => ArcMemPages::from_anonymous(size as usize, None, mmap_flag),
        }?;
        #[cfg(target_os = "linux")]
        if self.spec.mem.transparent_hugepage {
            pages.madvise_hugepage()?;
        }
        Ok(pages)
    }

    // https://uefi.org/htmlspecs/ACPI_Spec_6_4_html/05_ACPI_Software_Programming_Model/ACPI_Software_Programming_Model.html#root-system-description-pointer-rsdp-structure
    fn create_rsdp(&self, xsdt_addr: u64) -> AcpiTableRsdp {
        AcpiTableRsdp {
            signature: SIG_RSDP,
            oem_id: OEM_ID,
            revision: RSDP_REVISION,
            length: size_of::<AcpiTableRsdp>() as u32,
            xsdt_physical_address: transmute!(xsdt_addr),
            ..Default::default()
        }
    }

    // https://uefi.org/htmlspecs/ACPI_Spec_6_4_html/05_ACPI_Software_Programming_Model/ACPI_Software_Programming_Model.html#extended-system-description-table-fields-xsdt
    fn create_xsdt(&self, entries: &[u64]) -> Box<AcpiTableXsdt> {
        let mut xsdt = AcpiTableXsdt::new_box_zeroed_with_elems(entries.len()).unwrap();
        xsdt.header = AcpiTableHeader {
            signature: AcpiSignature::XSDT,
            length: size_of_val(&*xsdt) as u32,
            revision: XSDT_REVISION,
            ..default_acpi_header()
        };
        for (dst, &entry) in zip(&mut xsdt.entries, entries) {
            *dst = transmute!(entry);
        }
        xsdt
    }

    fn create_mcfg(&self) -> Box<AcpiTableMcfg> {
        let mut mcfg = AcpiTableMcfg::new_box_zeroed_with_elems(1).unwrap();
        mcfg.header = AcpiTableHeader {
            signature: AcpiSignature::MCFG,
            length: size_of_val(&*mcfg) as u32,
            revision: MCFG_REVISION,
            ..default_acpi_header()
        };
        mcfg.allocations[0] = AcpiMcfgAllocation {
            address: transmute!(PCIE_CONFIG_START),
            pci_segment: 0,
            start_bus_number: 0,
            end_bus_number: 0,
            ..Default::default()
        };
        mcfg.header.checksum = 0u8.wrapping_sub(wrapping_sum(mcfg.as_bytes()));
        mcfg
    }
}

#[cfg(test)]
#[path = "board_test.rs"]
mod tests;
