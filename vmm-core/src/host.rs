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

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::{self, Debug, Display, Formatter};

use bitflags::bitflags;

use crate::loader::ExecType;

/// Legacy 64-bit device identifier used in shared-memory Virtio descriptors (`BridgeShm`).
pub type Handle = u64;

/// Dense 0-based vCPU index (`0..num_cpus`).
pub type VcpuId = u32;

/// Dense host physical memory object identifier returned by [`VmmHostCore::mem_alloc`].
pub type MemObjId = u32;

/// Dense hardware IOMMU domain identifier returned by [`VmmHostCore::iommu_domain_create`].
pub type IommuDomainId = u32;

/// Dense attached host PCI function identifier returned by [`VmmHostCore::pci_attach`].
pub type PciDevId = u32;

/// Physical PCI BAR kind reported by [`VmmHostCore::pci_bar_info`].
#[repr(u8)]
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
pub enum PciBarKind {
    #[default]
    Empty = 0,
    Mem32 = 1,
    Mem64 = 2,
    Io = 3,
}

impl PciBarKind {
    pub const fn from_u8(v: u8) -> HvResult<Self> {
        match v {
            0 => Ok(Self::Empty),
            1 => Ok(Self::Mem32),
            2 => Ok(Self::Mem64),
            3 => Ok(Self::Io),
            _ => Err(HvError::InvalidParam),
        }
    }
}

/// Compact `#![no_std]` hypervisor / bridge error code suitable for Ring 0 and Wasm FFI.
#[repr(i32)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum HvError {
    InvalidParam = -1,
    NoMemory = -2,
    WouldBlock = -3,
    Interrupted = -4,
    Unsupported = -5,
    HardwareFault = -6,
}

impl HvError {
    #[inline]
    pub const fn code(self) -> i32 {
        self as i32
    }

    #[inline]
    pub const fn from_code(code: i32) -> Self {
        match code {
            -1 => Self::InvalidParam,
            -2 => Self::NoMemory,
            -3 => Self::WouldBlock,
            -4 => Self::Interrupted,
            -5 => Self::Unsupported,
            _ => Self::HardwareFault,
        }
    }
}

impl Display for HvError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::InvalidParam => "invalid parameter",
            Self::NoMemory => "out of memory",
            Self::WouldBlock => "operation would block",
            Self::Interrupted => "operation interrupted",
            Self::Unsupported => "unsupported operation",
            Self::HardwareFault => "hardware or hypervisor fault",
        };
        f.write_str(s)
    }
}

impl core::error::Error for HvError {}

pub type Error = HvError;
pub type HvResult<T> = core::result::Result<T, HvError>;
pub type Result<T, E = HvError> = core::result::Result<T, E>;

bitflags! {
    /// Capabilities advertised by the underlying [`VmmHostCore`] implementation (`hv_caps -> u64`).
    #[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct HostCaps: u64 {
        /// Host decodes MMIO exits into `VmExit::Mmio` (e.g. KVM, Xen).
        const DECODED_MMIO  = 1 << 0;
        /// Host owns an in-hypervisor wired interrupt controller (`irq_set_line` supported).
        const HW_IRQCHIP    = 1 << 1;
        /// Host supports fast Ring-0 `doorbell_register` matching.
        const DOORBELLS     = 1 << 2;
        /// Host supports Stage-2 page-table sharing (`IOMMU_DOM_STAGE2_SHARED`).
        const STAGE2_IOMMU  = 1 << 3;
        /// Host supports 2-stage nested hardware IOMMU (`iommu_bind_stage1` + `iommu_invalidate`).
        const NESTED_IOMMU  = 1 << 4;
        /// Host routes MSI `source_id` through hardware interrupt remapping / ARM GICv3 ITS.
        const MSI_SOURCE_ID = 1 << 5;
    }

    /// Backing memory allocation flags passed to [`VmmHostCore::mem_alloc`].
    #[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct MemAllocFlags: u32 {
        /// Prefer allocating from the shared `BridgeShm` Guest RAM arena when available.
        const SHAREABLE = 1 << 0;
    }

    /// Stage-2 GPA mapping permissions, memory attributes, and export flags (`gpa_map`).
    #[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct GpaMapFlags: u32 {
        const READ        = 1 << 0;
        const WRITE       = 1 << 1;
        const EXEC        = 1 << 2;
        const LOG_DIRTY   = 1 << 3;
        /// Normal write-back cacheable Guest RAM.
        const MEM_WB      = 1 << 4;
        /// Uncached / arm64 `Device-nGnRnE` passthrough MMIO BAR.
        const MEM_DEVICE  = 1 << 5;
        /// Write-combining BAR / framebuffer memory.
        const MEM_WC      = 1 << 6;
        /// Publish in `BridgeShm::ram_slots` for `vmm-io` and mirror into `STAGE2_SHARED` IOMMU domains.
        const SHM_EXPORT  = 1 << 7;

        const RWX         = Self::READ.bits() | Self::WRITE.bits() | Self::EXEC.bits();
        const RAM_DEFAULT = Self::RWX.bits() | Self::MEM_WB.bits() | Self::SHM_EXPORT.bits();
        const BAR_MMIO    = Self::READ.bits() | Self::WRITE.bits() | Self::MEM_DEVICE.bits();
    }

    /// Hardware IOMMU domain creation flags passed to [`VmmHostCore::iommu_domain_create`].
    #[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct IommuDomainFlags: u32 {
        /// Identity `IOVA == GPA` domain backed by or mirroring the VM's Stage-2 Guest RAM mappings.
        const STAGE2_SHARED = 1 << 0;
        /// Isolated `IOVA -> GPA` paging domain populated explicitly via `iommu_map` / `iommu_unmap`.
        const PAGING        = 1 << 1;
        /// 2-stage nested domain accepting guest Stage-1 root bindings via `iommu_bind_stage1`.
        const NESTED_STAGE1 = 1 << 2;
    }

    /// Per-mapping DMA permissions passed to [`VmmHostCore::iommu_map`].
    #[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct IommuProt: u32 {
        const READ  = 1 << 0;
        const WRITE = 1 << 1;
        const MMIO  = 1 << 2;
        const CACHE = 1 << 3;
        const RW    = Self::READ.bits() | Self::WRITE.bits();
    }
}

/// Architectural multiprocessor activity state (`INIT` / `SIPI` / `HLT` / `PSCI`).
#[repr(u32)]
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
pub enum MpState {
    #[default]
    Runnable = 0,
    Uninitialized = 1,
    InitReceived = 2,
    Halted = 3,
    SipiReceived = 4,
}

impl MpState {
    pub const fn from_u32(v: u32) -> HvResult<Self> {
        match v {
            0 => Ok(Self::Runnable),
            1 => Ok(Self::Uninitialized),
            2 => Ok(Self::InitReceived),
            3 => Ok(Self::Halted),
            4 => Ok(Self::SipiReceived),
            _ => Err(HvError::InvalidParam),
        }
    }
}

pub mod arch {
    use crate::host::{HvError, HvResult};
    use crate::hw::reg::SegAccess;

    /// Canonical x86_64 hardware ModRM/REX general-purpose register numbering (`0..15`),
    /// followed by `Rip = 16` and `Rflags = 17`.
    #[repr(u32)]
    #[derive(Debug, Copy, Clone, PartialEq, Eq)]
    pub enum Reg {
        Rax = 0,
        Rcx = 1,
        Rdx = 2,
        Rbx = 3,
        Rsp = 4,
        Rbp = 5,
        Rsi = 6,
        Rdi = 7,
        R8 = 8,
        R9 = 9,
        R10 = 10,
        R11 = 11,
        R12 = 12,
        R13 = 13,
        R14 = 14,
        R15 = 15,
        Rip = 16,
        Rflags = 17,
    }

    impl Reg {
        pub const fn from_u32(v: u32) -> HvResult<Self> {
            match v {
                0 => Ok(Self::Rax),
                1 => Ok(Self::Rcx),
                2 => Ok(Self::Rdx),
                3 => Ok(Self::Rbx),
                4 => Ok(Self::Rsp),
                5 => Ok(Self::Rbp),
                6 => Ok(Self::Rsi),
                7 => Ok(Self::Rdi),
                8 => Ok(Self::R8),
                9 => Ok(Self::R9),
                10 => Ok(Self::R10),
                11 => Ok(Self::R11),
                12 => Ok(Self::R12),
                13 => Ok(Self::R13),
                14 => Ok(Self::R14),
                15 => Ok(Self::R15),
                16 => Ok(Self::Rip),
                17 => Ok(Self::Rflags),
                _ => Err(HvError::InvalidParam),
            }
        }
    }

    /// Canonical `aarch64` general-purpose register numbering (`X0..X30` = `0..=30`,
    /// `Sp = 31`, `Pc = 32`, `Pstate = 33`).
    #[derive(Debug, Copy, Clone, PartialEq, Eq)]
    pub enum Aarch64Reg {
        X(u8),
        Sp,
        Pc,
        Pstate,
    }

    impl Aarch64Reg {
        pub const fn to_u32(self) -> u32 {
            match self {
                Self::X(n) => n as u32,
                Self::Sp => 31,
                Self::Pc => 32,
                Self::Pstate => 33,
            }
        }

        pub const fn from_u32(v: u32) -> HvResult<Self> {
            match v {
                0..=30 => Ok(Self::X(v as u8)),
                31 => Ok(Self::Sp),
                32 => Ok(Self::Pc),
                33 => Ok(Self::Pstate),
                _ => Err(HvError::InvalidParam),
            }
        }
    }

    #[repr(u32)]
    #[derive(Debug, Copy, Clone, PartialEq, Eq)]
    pub enum SReg {
        Cr0 = 0,
        Cr2 = 1,
        Cr3 = 2,
        Cr4 = 3,
        Cr8 = 4,
        Efer = 5,
        ApicBase = 6,
    }

    impl SReg {
        pub const fn from_u32(v: u32) -> HvResult<Self> {
            match v {
                0 => Ok(Self::Cr0),
                1 => Ok(Self::Cr2),
                2 => Ok(Self::Cr3),
                3 => Ok(Self::Cr4),
                4 => Ok(Self::Cr8),
                5 => Ok(Self::Efer),
                6 => Ok(Self::ApicBase),
                _ => Err(HvError::InvalidParam),
            }
        }
    }

    #[repr(u32)]
    #[derive(Debug, Copy, Clone, PartialEq, Eq)]
    pub enum SegReg {
        Cs = 0,
        Ds = 1,
        Es = 2,
        Fs = 3,
        Gs = 4,
        Ss = 5,
        Tr = 6,
        Ldtr = 7,
    }

    impl SegReg {
        pub const fn from_u32(v: u32) -> HvResult<Self> {
            match v {
                0 => Ok(Self::Cs),
                1 => Ok(Self::Ds),
                2 => Ok(Self::Es),
                3 => Ok(Self::Fs),
                4 => Ok(Self::Gs),
                5 => Ok(Self::Ss),
                6 => Ok(Self::Tr),
                7 => Ok(Self::Ldtr),
                _ => Err(HvError::InvalidParam),
            }
        }
    }

    #[repr(u32)]
    #[derive(Debug, Copy, Clone, PartialEq, Eq)]
    pub enum DtReg {
        Gdtr = 0,
        Idtr = 1,
    }

    impl DtReg {
        pub const fn from_u32(v: u32) -> HvResult<Self> {
            match v {
                0 => Ok(Self::Gdtr),
                1 => Ok(Self::Idtr),
                _ => Err(HvError::InvalidParam),
            }
        }
    }

    #[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
    pub struct SegRegVal {
        pub selector: u16,
        pub base: u64,
        pub limit: u32,
        pub access: SegAccess,
    }

    impl SegRegVal {
        pub fn to_desc(&self) -> u64 {
            ((self.base & 0xff00_0000) << (56 - 24))
                | (((self.access.0 as u64) & 0x0000_f0ff) << 40)
                | (((self.limit as u64) & 0x000f_0000) << (48 - 16))
                | ((self.base & 0x00ff_ffff) << 16)
                | ((self.limit as u64) & 0x0000_ffff)
        }
    }

    #[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
    pub struct DtRegVal {
        pub base: u64,
        pub limit: u16,
    }
}

pub use arch::{Aarch64Reg, DtReg, DtRegVal, Reg, SReg, SegReg, SegRegVal};

/// Unified architectural register identifier for cold-path batched [`VmmHostCore`] access.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum RegId {
    Gpr(Reg),
    Aarch64Gpr(Aarch64Reg),
    SReg(SReg),
    SegReg(SegReg),
    DtReg(DtReg),
    /// Architectural system register: x86 MSR index or arm64 16-bit `Op0:Op1:CRn:CRm:Op2` ID.
    SysReg(u32),
    MpState,
}

/// Unified architectural register value paired with [`RegId`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum RegVal {
    Scalar(u64),
    Seg(SegRegVal),
    Dt(DtRegVal),
    MpState(MpState),
}

impl Default for RegVal {
    fn default() -> Self {
        Self::Scalar(0)
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum VmExit {
    Io {
        port: u16,
        write: Option<u32>,
        size: u8,
    },
    /// Returned when the host already decoded the MMIO access (e.g. KVM, Xen).
    Mmio {
        gpa: u64,
        write: Option<u64>,
        size: u8,
    },
    /// Returned by minimal Ring-0 hosts (Motor OS, `airlock.ko`, MSHV, macOS HVF, ARM64 Stage-2
    /// data abort, or KVM emulation fallback).
    MmioFault {
        gpa: u64,
        gva: Option<u64>,
        syndrome: u64,
        is_write: bool,
        insn_len: u8,
        insn: [u8; 16],
    },
    Cpuid {
        func: u32,
        index: u32,
    },
    /// Trapped x86 `RDMSR`/`WRMSR` or arm64 `MRS`/`MSR` system-register access.
    SysReg {
        id: u32,
        write: Option<u64>,
    },
    /// Trapped arm64 `HVC`/`SMC` (e.g. `PSCI`) or x86 `VMCALL`/`VMMCALL`.
    Hypercall {
        nr: u64,
        arg0: u64,
    },
    Shutdown,
    Reboot,
    Interrupted,
}

/// Architectural completion payload written to `comm.entry` by `vmm-core` on `VmAction::Continue`.
///
/// Lifecycle transitions (`Continue`, `Shutdown`, `Reboot`) are returned exclusively via
/// [`VmAction`] — never duplicated in `VmEntry`.
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
pub enum VmEntry {
    #[default]
    None,
    Io {
        data: u32,
    },
    Mmio {
        data: u64,
    },
    Cpuid {
        eax: u32,
        ebx: u32,
        ecx: u32,
        edx: u32,
    },
    SysReg {
        data: u64,
        fault: bool,
    },
    Hypercall {
        ret0: u64,
        ret1: u64,
    },
    InjectFault {
        vector: u8,
        error_code: Option<u32>,
    },
}

/// High-level vCPU state transition returned by `Board::handle_vcpu_exit` (`vmm_on_vcpu_exit`).
#[repr(i32)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum VmAction {
    Continue = 0,
    Shutdown = 1,
    Reboot = 2,
}

impl VmAction {
    pub const fn from_i32(v: i32) -> HvResult<Self> {
        match v {
            0 => Ok(Self::Continue),
            1 => Ok(Self::Shutdown),
            2 => Ok(Self::Reboot),
            _ => Err(HvError::InvalidParam),
        }
    }
}

#[repr(u32)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum IoSpace {
    Pio = 0,
    Mmio = 1,
}

impl IoSpace {
    pub const fn from_u32(v: u32) -> HvResult<Self> {
        match v {
            0 => Ok(Self::Pio),
            1 => Ok(Self::Mmio),
            _ => Err(HvError::InvalidParam),
        }
    }
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadKind {
    Kernel = 0,
    Initramfs = 1,
    Firmware = 2,
}

impl PayloadKind {
    pub const fn from_u32(v: u32) -> HvResult<Self> {
        match v {
            0 => Ok(Self::Kernel),
            1 => Ok(Self::Initramfs),
            2 => Ok(Self::Firmware),
            _ => Err(HvError::InvalidParam),
        }
    }
}

#[derive(Debug, Clone)]
pub struct CoreBootInfo {
    pub guest_arch: u32,
    pub num_cpus: u32,
    pub mem_size: u64,
    pub exec_type: Option<ExecType>,
    pub kernel_size: u64,
    pub initramfs_size: Option<u64>,
    pub cmd_line: Option<String>,
    pub pci_devs: Vec<u16>,
    pub enable_serial: bool,
}

#[derive(Debug, Clone)]
pub struct VirtioDeviceSpec {
    pub dev: u32,
    pub name: String,
    pub device_id: u16,
    pub pci_bdf: u16,
    pub device_features: u64,
    pub num_queues: u16,
    pub config_bytes: Vec<u8>,
}

/// Host-side view of [`abi::VcpuConfigAbi`] passed to [`VmmHostCore::vcpu_configure`].
#[derive(Debug, Clone, Copy)]
pub struct VcpuConfig<'a> {
    pub guest_arch: u32,
    pub flags: u32,
    pub cpu_hw_id: u64,
    pub features: &'a [abi::HvArchFeature],
}

pub use abi::{
    Aarch64CommRegs, ArchCommRegs, DoorbellSpec, HvArchFeature, HvArchHeader, IommuInvalidation,
    IommuStage1Config, PciBarInfo, RegEntry, SegRegAbi, VcpuCommPage, VcpuConfigAbi, VmEntryAbi,
    VmExitAbi, VmmInitDesc, X86_64CommRegs,
};

/// Pure single-VM hardware virtualization backend (`#![no_std]`-clean, non-blocking).
pub trait VmmHostCore: Send + Sync + 'static {
    fn caps(&self) -> HostCaps;
    fn arch_caps(
        &self,
        out_hdr: &mut HvArchHeader,
        out_feats: &mut [HvArchFeature],
    ) -> HvResult<usize>;

    fn vcpu_configure(&self, vcpu: VcpuId, cfg: &VcpuConfig<'_>) -> HvResult<()>;
    fn vcpu_get_regs(&self, vcpu: VcpuId, regs: &mut [RegEntry]) -> HvResult<()>;
    fn vcpu_set_regs(&self, vcpu: VcpuId, regs: &[RegEntry]) -> HvResult<()>;
    fn vcpu_kick(&self, vcpu: VcpuId) -> HvResult<()>;

    fn mem_alloc(&self, size: u64, flags: MemAllocFlags) -> HvResult<MemObjId>;
    fn mem_free(&self, obj: MemObjId) -> HvResult<()>;
    fn mem_read(&self, obj: MemObjId, offset: u64, dst: &mut [u8]) -> HvResult<()>;
    fn mem_write(&self, obj: MemObjId, offset: u64, src: &[u8]) -> HvResult<()>;
    fn gpa_map(
        &self,
        gpa: u64,
        size: u64,
        obj: MemObjId,
        offset: u64,
        flags: GpaMapFlags,
    ) -> HvResult<()>;
    fn gpa_unmap(&self, gpa: u64, size: u64) -> HvResult<()>;

    fn irq_inject_msi(&self, source_id: u32, addr: u64, data: u32) -> HvResult<()>;
    fn irq_set_line(&self, irq: u32, level: bool) -> HvResult<()>;
    fn doorbell_register(&self, spec: DoorbellSpec) -> HvResult<()>;
    fn doorbell_unregister(&self, space: IoSpace, addr: u64, size: u8) -> HvResult<()>;

    fn iommu_domain_create(&self, _flags: IommuDomainFlags) -> HvResult<IommuDomainId> {
        Err(HvError::Unsupported)
    }

    fn iommu_domain_free(&self, _dom: IommuDomainId) -> HvResult<()> {
        Err(HvError::Unsupported)
    }

    fn iommu_map(
        &self,
        _dom: IommuDomainId,
        _iova: u64,
        _size: u64,
        _gpa: u64,
        _prot: IommuProt,
    ) -> HvResult<()> {
        Err(HvError::Unsupported)
    }

    fn iommu_unmap(&self, _dom: IommuDomainId, _iova: u64, _size: u64) -> HvResult<()> {
        Err(HvError::Unsupported)
    }

    fn iommu_bind_stage1(&self, _dom: IommuDomainId, _cfg: &IommuStage1Config) -> HvResult<()> {
        Err(HvError::Unsupported)
    }

    fn iommu_invalidate(&self, _dom: IommuDomainId, _req: &IommuInvalidation) -> HvResult<()> {
        Err(HvError::Unsupported)
    }

    /// Claim host PCI function `host_bdf`, attach it to `iommu_dom`, and reset it.
    fn pci_attach(&self, _host_bdf: u16, _iommu_dom: IommuDomainId) -> HvResult<PciDevId> {
        Err(HvError::Unsupported)
    }

    fn pci_detach(&self, _dev: PciDevId) -> HvResult<()> {
        Err(HvError::Unsupported)
    }

    fn pci_set_iommu_domain(&self, _dev: PciDevId, _iommu_dom: IommuDomainId) -> HvResult<()> {
        Err(HvError::Unsupported)
    }

    fn pci_reset(&self, _dev: PciDevId) -> HvResult<()> {
        Err(HvError::Unsupported)
    }

    fn pci_read_config(&self, _dev: PciDevId, _offset: u16, _size: u8) -> HvResult<u32> {
        Err(HvError::Unsupported)
    }

    fn pci_write_config(
        &self,
        _dev: PciDevId,
        _offset: u16,
        _size: u8,
        _val: u32,
    ) -> HvResult<()> {
        Err(HvError::Unsupported)
    }

    fn pci_bar_info(&self, _dev: PciDevId, _bar_idx: u8) -> HvResult<PciBarInfo> {
        Err(HvError::Unsupported)
    }

    fn pci_bar_read(
        &self,
        _dev: PciDevId,
        _bar_idx: u8,
        _offset: u64,
        _size: u8,
    ) -> HvResult<u64> {
        Err(HvError::Unsupported)
    }

    fn pci_bar_write(
        &self,
        _dev: PciDevId,
        _bar_idx: u8,
        _offset: u64,
        _size: u8,
        _val: u64,
    ) -> HvResult<()> {
        Err(HvError::Unsupported)
    }

    fn pci_configure_msix(
        &self,
        _dev: PciDevId,
        _entry_idx: u16,
        _guest_msi: Option<(u64, u32)>,
    ) -> HvResult<()> {
        Err(HvError::Unsupported)
    }
}

/// `#![no_std]`-clean, non-blocking trait for the Core <-> I/O split channel (`"vmm"::io_*`).
pub trait VmmCoreBridge: Send + Sync + 'static {
    fn boot_info(
        &self,
        out_info: &mut abi::ShmBootInfo,
        out_devs: &mut [abi::ShmVirtioDeviceSpec],
    ) -> HvResult<usize>;
    fn read_payload(&self, kind: PayloadKind, offset: u64, dst: &mut [u8]) -> HvResult<usize>;
    fn configure_device_queues(
        &self,
        dev: u32,
        queues: &[abi::ShmVirtioQueueConfig],
    ) -> HvResult<()>;
    fn update_irq_route(&self, dev: u32, routing: &abi::ShmDeviceMsixRouting) -> HvResult<()>;
    fn send_io_cmd(&self, entry: &abi::CoreToIoEntry) -> HvResult<()>;
    fn recv_io_cmd(&self, out: &mut abi::IoToCoreEntry) -> HvResult<bool>;
}

pub mod abi {
    use core::fmt::{self, Debug, Formatter};
    use core::mem::size_of;
    use core::sync::atomic::{AtomicU32, Ordering};
    use zerocopy::{AsBytes, FromBytes, FromZeroes};

    use super::{
        Aarch64Reg, DtReg, DtRegVal, Handle, HvError, HvResult, IoSpace, MemObjId, MpState,
        PciBarKind, Reg, RegId, RegVal, SReg, SegReg, SegRegVal, VmEntry, VmExit,
    };
    use crate::hw::reg::SegAccess;

    pub const VMM_CORE_ABI_VERSION: u32 = 2;

    pub const ARCH_X86_64: u32 = 1;
    pub const ARCH_AARCH64: u32 = 2;

    pub const IRQCHIP_MSI_ONLY: u8 = 0;
    pub const IRQCHIP_ARM_GICV3: u8 = 1;

    /// Sentinel MSI requester ID for chipset-originated interrupts (e.g. emulated x86 IOAPIC).
    pub const IRQ_SRC_CHIPSET: u32 = 0xffff_ffff;

    /// Sentinel indicating no backing `MemObjId` (`PciBarInfo::mem_obj`).
    pub const MEM_OBJ_NONE: u32 = u32::MAX;

    /// Sentinel indicating no hardware `IommuDomainId`.
    pub const IOMMU_DOM_NONE: u32 = u32::MAX;

    pub const VCPU_CFG_PSCI_IN_HOST: u32 = 1 << 0;
    pub const VCPU_CFG_PMU: u32 = 1 << 1;

    pub const ENTRY_NONE: u32 = 0;
    pub const ENTRY_IO: u32 = 1;
    pub const ENTRY_MMIO: u32 = 2;
    pub const ENTRY_CPUID: u32 = 3;
    pub const ENTRY_SYSREG: u32 = 4;
    pub const ENTRY_HYPERCALL: u32 = 5;
    pub const ENTRY_INJECT_FAULT: u32 = 6;

    pub const ENTRY_FLAG_HAS_ERROR_CODE: u8 = 1 << 0;
    pub const ENTRY_FLAG_SYSREG_FAULT: u8 = 1 << 1;

    pub const EXIT_IO: u32 = 0;
    pub const EXIT_MMIO: u32 = 1;
    pub const EXIT_MMIO_FAULT: u32 = 2;
    pub const EXIT_CPUID: u32 = 3;
    pub const EXIT_SYSREG: u32 = 4;
    pub const EXIT_HYPERCALL: u32 = 5;
    pub const EXIT_SHUTDOWN: u32 = 6;
    pub const EXIT_REBOOT: u32 = 7;
    pub const EXIT_INTERRUPTED: u32 = 8;

    pub const EXIT_FLAG_IS_WRITE: u8 = 1 << 0;
    pub const EXIT_FLAG_HAS_GVA: u8 = 1 << 1;
    pub const EXIT_FLAG_HAS_SYNDROME: u8 = 1 << 2;

    /// Bitflags for [`VcpuCommPage::synced_regs`] and [`VcpuCommPage::dirty_regs`].
    pub const SYNC_GPRS: u32 = 1 << 0;
    pub const SYNC_PC_PSTATE: u32 = 1 << 1;
    pub const SYNC_SYSREGS: u32 = 1 << 2;

    /// Canonical x86_64 ModRM/REX general-purpose register indices (`0..15`).
    pub const GPR_RAX: usize = 0;
    pub const GPR_RCX: usize = 1;
    pub const GPR_RDX: usize = 2;
    pub const GPR_RBX: usize = 3;
    pub const GPR_RSP: usize = 4;
    pub const GPR_RBP: usize = 5;
    pub const GPR_RSI: usize = 6;
    pub const GPR_RDI: usize = 7;
    pub const GPR_R8: usize = 8;
    pub const GPR_R9: usize = 9;
    pub const GPR_R10: usize = 10;
    pub const GPR_R11: usize = 11;
    pub const GPR_R12: usize = 12;
    pub const GPR_R13: usize = 13;
    pub const GPR_R14: usize = 14;
    pub const GPR_R15: usize = 15;

    /// Indices into [`X86_64CommRegs::seg_bases`].
    pub const SEG_BASE_DS: usize = 0;
    pub const SEG_BASE_ES: usize = 1;
    pub const SEG_BASE_FS: usize = 2;
    pub const SEG_BASE_GS: usize = 3;
    pub const SEG_BASE_SS: usize = 4;

    pub const EXEC_TYPE_NONE: u32 = 0;
    pub const EXEC_TYPE_LINUX: u32 = 1;
    pub const EXEC_TYPE_PVH: u32 = 2;
    pub const EXEC_TYPE_LINUX_ARM64: u32 = 3;
    pub const BOOT_FLAG_NO_SERIAL: u32 = 1 << 31;

    pub const REG_CLASS_GPR: u32 = 0;
    pub const REG_CLASS_SREG: u32 = 1;
    pub const REG_CLASS_SEG: u32 = 2;
    pub const REG_CLASS_DT: u32 = 3;
    pub const REG_CLASS_SYSREG: u32 = 4;
    pub const REG_CLASS_MP_STATE: u32 = 5;
    pub const REG_CLASS_AARCH64_GPR: u32 = 6;

    pub const IOMMU_S1_FMT_NONE: u32 = 0;
    pub const IOMMU_S1_FMT_X86_VTD: u32 = 1;
    pub const IOMMU_S1_FMT_X86_AMDVI: u32 = 2;
    pub const IOMMU_S1_FMT_ARM_SMMUV3: u32 = 3;

    pub const IOMMU_INV_DOMAIN_ALL: u32 = 0;
    pub const IOMMU_INV_IOVA_RANGE: u32 = 1;
    pub const IOMMU_INV_PASID: u32 = 2;

    pub const MAX_VIRTIO_DEVS: usize = 16;
    pub const MAX_PASSTHROUGH_DEVS: usize = 8;
    pub const MAX_QUEUES_PER_DEV: usize = 8;
    pub const MAX_CONFIG_BYTES: usize = 256;
    pub const MAX_DEV_NAME_LEN: usize = 64;
    pub const MAX_CMDLINE_LEN: usize = 4096;
    pub const MAX_RAM_SLOTS: usize = 32;
    pub const RING_CAPACITY: usize = 256;

    pub const CORE_MSG_VIRTIO_START: u32 = 1;
    pub const CORE_MSG_VIRTIO_NOTIFY: u32 = 2;
    pub const CORE_MSG_VIRTIO_RESET: u32 = 3;
    pub const CORE_MSG_SERIAL_TX: u32 = 4;
    pub const CORE_MSG_SHUTDOWN: u32 = 5;
    pub const CORE_MSG_VIRTIO_CONFIG_WRITE: u32 = 6;

    pub const IO_MSG_VIRTIO_IRQ: u32 = 1;
    pub const IO_MSG_SERIAL_RX: u32 = 2;
    pub const IO_MSG_REQUEST_SHUTDOWN: u32 = 3;

    pub const IO_BRIDGE_EVENT_VIRTIO_START: u32 = 1;
    pub const IO_BRIDGE_EVENT_VIRTIO_NOTIFY: u32 = 2;
    pub const IO_BRIDGE_EVENT_VIRTIO_RESET: u32 = 3;
    pub const IO_BRIDGE_EVENT_POLL: u32 = 4;
    pub const IO_BRIDGE_EVENT_SERIAL_INPUT: u32 = 5;
    pub const IO_BRIDGE_EVENT_SHUTDOWN: u32 = 6;
    pub const IO_BRIDGE_EVENT_SERIAL_TX: u32 = 7;
    pub const IO_BRIDGE_EVENT_VIRTIO_CONFIG_WRITE: u32 = 8;

    pub const IRQ_KIND_CONFIG: u32 = 0;
    pub const IRQ_KIND_QUEUE: u32 = 1;

    /// Self-describing bootstrap layout populated by `vmm_init(abi_ver, out_desc_ptr)`.
    #[repr(C)]
    #[derive(Debug, Default, Copy, Clone, PartialEq, Eq, FromZeroes, FromBytes, AsBytes)]
    pub struct VmmInitDesc {
        pub abi_version: u32,
        pub guest_arch: u32,
        pub num_cpus: u32,
        pub comm_pages_ptr: u32,
        pub comm_page_stride: u32,
        pub stacks_base_ptr: u32,
        pub stack_stride: u32,
        pub flags: u32,
    }

    const _: () = assert!(size_of::<VmmInitDesc>() == 32);

    /// Architecture-neutral host capability header populated by `hv_arch_caps`.
    #[repr(C)]
    #[derive(Debug, Default, Copy, Clone, PartialEq, Eq, FromZeroes, FromBytes, AsBytes)]
    pub struct HvArchHeader {
        pub guest_arch: u32,
        pub max_gpa_bits: u8,
        pub irqchip_model: u8,
        pub _pad: u16,
        pub timer_freq_hz: u64,
        pub gic_dist_gpa: u64,
        pub gic_redist_gpa: u64,
        pub gic_its_gpa: u64,
    }

    const _: () = assert!(size_of::<HvArchHeader>() == 40);

    /// Architecture feature entry returned by `hv_arch_caps` and passed to `vcpu_configure`.
    ///
    /// - On `x86_64`: `id` = `(has_index << 63) | ((index as u64) << 32) | (func as u64)`,
    ///   `val_lo` = `((ebx as u64) << 32) | (eax as u64)`,
    ///   `val_hi` = `((edx as u64) << 32) | (ecx as u64)`.
    /// - On `arm64`: `id` = 16-bit architectural sysreg encoding, `val_lo` = 64-bit value.
    #[repr(C)]
    #[derive(Debug, Default, Copy, Clone, PartialEq, Eq, FromZeroes, FromBytes, AsBytes)]
    pub struct HvArchFeature {
        pub id: u64,
        pub val_lo: u64,
        pub val_hi: u64,
    }

    const _: () = assert!(size_of::<HvArchFeature>() == 24);

    impl HvArchFeature {
        pub const X86_HAS_INDEX: u64 = 1 << 63;

        #[inline]
        pub const fn from_x86_cpuid(
            func: u32,
            index: Option<u32>,
            eax: u32,
            ebx: u32,
            ecx: u32,
            edx: u32,
        ) -> Self {
            let idx_bits = match index {
                Some(idx) => Self::X86_HAS_INDEX | (((idx & 0x7fff_ffff) as u64) << 32),
                None => 0,
            };
            Self {
                id: idx_bits | (func as u64),
                val_lo: ((ebx as u64) << 32) | (eax as u64),
                val_hi: ((edx as u64) << 32) | (ecx as u64),
            }
        }

        #[inline]
        pub const fn x86_cpuid(&self) -> (u32, Option<u32>, u32, u32, u32, u32) {
            let func = self.id as u32;
            let index = if (self.id & Self::X86_HAS_INDEX) != 0 {
                Some(((self.id >> 32) & 0x7fff_ffff) as u32)
            } else {
                None
            };
            let eax = self.val_lo as u32;
            let ebx = (self.val_lo >> 32) as u32;
            let ecx = self.val_hi as u32;
            let edx = (self.val_hi >> 32) as u32;
            (func, index, eax, ebx, ecx, edx)
        }

        #[inline]
        pub fn set_x86_regs(&mut self, eax: u32, ebx: u32, ecx: u32, edx: u32) {
            self.val_lo = ((ebx as u64) << 32) | (eax as u64);
            self.val_hi = ((edx as u64) << 32) | (ecx as u64);
        }

        #[inline]
        pub const fn from_arm64_sysreg(sysreg_id: u16, val: u64) -> Self {
            Self {
                id: sysreg_id as u64,
                val_lo: val,
                val_hi: 0,
            }
        }
    }

    /// Wasm FFI header passed to `vcpu_configure(vcpu, cfg_ptr)`.
    #[repr(C)]
    #[derive(Debug, Default, Copy, Clone, PartialEq, Eq, FromZeroes, FromBytes, AsBytes)]
    pub struct VcpuConfigAbi {
        pub guest_arch: u32,
        pub flags: u32,
        pub cpu_hw_id: u64,
        pub features_ptr: u32,
        pub features_len: u32,
    }

    const _: () = assert!(size_of::<VcpuConfigAbi>() == 24);

    /// Flat 32-byte register descriptor + value used for cold-path batched register access.
    #[repr(C)]
    #[derive(Debug, Default, Copy, Clone, PartialEq, Eq, FromZeroes, FromBytes, AsBytes)]
    pub struct RegEntry {
        pub reg_class: u32,
        pub reg_index: u32,
        pub scalar_or_base: u64,
        pub limit: u32,
        pub access: u32,
        pub selector: u16,
        pub _pad: [u8; 6],
    }

    const _: () = assert!(size_of::<RegEntry>() == 32);

    impl RegEntry {
        pub const fn from_id(id: RegId) -> Self {
            let (reg_class, reg_index) = match id {
                RegId::Gpr(r) => (REG_CLASS_GPR, r as u32),
                RegId::Aarch64Gpr(r) => (REG_CLASS_AARCH64_GPR, r.to_u32()),
                RegId::SReg(r) => (REG_CLASS_SREG, r as u32),
                RegId::SegReg(r) => (REG_CLASS_SEG, r as u32),
                RegId::DtReg(r) => (REG_CLASS_DT, r as u32),
                RegId::SysReg(sr) => (REG_CLASS_SYSREG, sr),
                RegId::MpState => (REG_CLASS_MP_STATE, 0),
            };
            Self {
                reg_class,
                reg_index,
                scalar_or_base: 0,
                limit: 0,
                access: 0,
                selector: 0,
                _pad: [0; 6],
            }
        }

        pub fn from_pair(id: RegId, val: RegVal) -> Self {
            let mut raw = Self::from_id(id);
            raw.set_val(val);
            raw
        }

        pub fn set_val(&mut self, val: RegVal) {
            match val {
                RegVal::Scalar(v) => {
                    self.scalar_or_base = v;
                }
                RegVal::Seg(seg) => {
                    self.scalar_or_base = seg.base;
                    self.limit = seg.limit;
                    self.access = seg.access.0;
                    self.selector = seg.selector;
                }
                RegVal::Dt(dt) => {
                    self.scalar_or_base = dt.base;
                    self.limit = dt.limit as u32;
                }
                RegVal::MpState(state) => {
                    self.scalar_or_base = state as u64;
                }
            }
        }

        pub const fn to_id(&self) -> HvResult<RegId> {
            match self.reg_class {
                REG_CLASS_GPR => match Reg::from_u32(self.reg_index) {
                    Ok(r) => Ok(RegId::Gpr(r)),
                    Err(e) => Err(e),
                },
                REG_CLASS_AARCH64_GPR => match Aarch64Reg::from_u32(self.reg_index) {
                    Ok(r) => Ok(RegId::Aarch64Gpr(r)),
                    Err(e) => Err(e),
                },
                REG_CLASS_SREG => match SReg::from_u32(self.reg_index) {
                    Ok(r) => Ok(RegId::SReg(r)),
                    Err(e) => Err(e),
                },
                REG_CLASS_SEG => match SegReg::from_u32(self.reg_index) {
                    Ok(r) => Ok(RegId::SegReg(r)),
                    Err(e) => Err(e),
                },
                REG_CLASS_DT => match DtReg::from_u32(self.reg_index) {
                    Ok(r) => Ok(RegId::DtReg(r)),
                    Err(e) => Err(e),
                },
                REG_CLASS_SYSREG => Ok(RegId::SysReg(self.reg_index)),
                REG_CLASS_MP_STATE => Ok(RegId::MpState),
                _ => Err(HvError::InvalidParam),
            }
        }

        pub const fn to_val(&self) -> HvResult<RegVal> {
            match self.reg_class {
                REG_CLASS_GPR | REG_CLASS_AARCH64_GPR | REG_CLASS_SREG | REG_CLASS_SYSREG => {
                    Ok(RegVal::Scalar(self.scalar_or_base))
                }
                REG_CLASS_SEG => Ok(RegVal::Seg(SegRegVal {
                    selector: self.selector,
                    base: self.scalar_or_base,
                    limit: self.limit,
                    access: SegAccess(self.access),
                })),
                REG_CLASS_DT => Ok(RegVal::Dt(DtRegVal {
                    base: self.scalar_or_base,
                    limit: self.limit as u16,
                })),
                REG_CLASS_MP_STATE => match MpState::from_u32(self.scalar_or_base as u32) {
                    Ok(st) => Ok(RegVal::MpState(st)),
                    Err(e) => Err(e),
                },
                _ => Err(HvError::InvalidParam),
            }
        }

        pub const fn to_pair(&self) -> HvResult<(RegId, RegVal)> {
            let id = match self.to_id() {
                Ok(i) => i,
                Err(e) => return Err(e),
            };
            let val = match self.to_val() {
                Ok(v) => v,
                Err(e) => return Err(e),
            };
            Ok((id, val))
        }
    }

    /// Unified 32-byte fast QueueNotify doorbell specification (`doorbell_register`).
    #[repr(C)]
    #[derive(Debug, Default, Copy, Clone, PartialEq, Eq, FromZeroes, FromBytes, AsBytes)]
    pub struct DoorbellSpec {
        pub addr: u64,
        pub datamatch: u64,
        pub space: u32,
        pub has_datamatch: u32,
        pub dev_id: u32,
        pub queue_idx: u16,
        pub size: u8,
        pub _pad: u8,
    }

    const _: () = assert!(size_of::<DoorbellSpec>() == 32);

    impl DoorbellSpec {
        #[inline]
        pub const fn new(
            space: IoSpace,
            addr: u64,
            size: u8,
            datamatch: Option<u64>,
            dev_id: u32,
            queue_idx: u16,
        ) -> Self {
            Self {
                addr,
                datamatch: match datamatch {
                    Some(d) => d,
                    None => 0,
                },
                space: space as u32,
                has_datamatch: datamatch.is_some() as u32,
                dev_id,
                queue_idx,
                size,
                _pad: 0,
            }
        }

        #[inline]
        pub const fn io_space(&self) -> HvResult<IoSpace> {
            IoSpace::from_u32(self.space)
        }

        #[inline]
        pub const fn datamatch_opt(&self) -> Option<u64> {
            if self.has_datamatch != 0 {
                Some(self.datamatch)
            } else {
                None
            }
        }
    }

    /// Guest Stage-1 page-table / PASID binding descriptor (`iommu_bind_stage1`).
    #[repr(C)]
    #[derive(Debug, Default, Copy, Clone, PartialEq, Eq, FromZeroes, FromBytes, AsBytes)]
    pub struct IommuStage1Config {
        pub format: u32,
        pub pasid_bits: u8,
        pub flags: u8,
        pub _pad: u16,
        pub table_gpa: u64,
        pub table_entries_log2: u32,
        pub _reserved: u32,
    }

    const _: () = assert!(size_of::<IommuStage1Config>() == 24);

    /// Guest IOTLB / ATC invalidation descriptor (`iommu_invalidate`).
    #[repr(C)]
    #[derive(Debug, Default, Copy, Clone, PartialEq, Eq, FromZeroes, FromBytes, AsBytes)]
    pub struct IommuInvalidation {
        pub scope: u32,
        pub pasid: u32,
        pub iova: u64,
        pub size: u64,
        pub granule: u64,
    }

    const _: () = assert!(size_of::<IommuInvalidation>() == 32);

    /// Unified 16-byte physical PCI BAR descriptor (`pci_bar_info`).
    #[repr(C)]
    #[derive(Debug, Copy, Clone, PartialEq, Eq, FromZeroes, FromBytes, AsBytes)]
    pub struct PciBarInfo {
        pub size: u64,
        pub mem_obj: u32,
        pub kind: u8,
        pub prefetchable: u8,
        pub _pad: [u8; 2],
    }

    const _: () = assert!(size_of::<PciBarInfo>() == 16);

    impl Default for PciBarInfo {
        fn default() -> Self {
            Self::empty()
        }
    }

    impl PciBarInfo {
        pub const fn empty() -> Self {
            Self {
                size: 0,
                mem_obj: MEM_OBJ_NONE,
                kind: PciBarKind::Empty as u8,
                prefetchable: 0,
                _pad: [0; 2],
            }
        }

        pub const fn io(size: u64) -> Self {
            Self {
                size,
                mem_obj: MEM_OBJ_NONE,
                kind: PciBarKind::Io as u8,
                prefetchable: 0,
                _pad: [0; 2],
            }
        }

        pub const fn mem(
            kind: PciBarKind,
            prefetchable: bool,
            size: u64,
            mem_obj: Option<MemObjId>,
        ) -> Self {
            Self {
                size,
                mem_obj: match mem_obj {
                    Some(id) => id,
                    None => MEM_OBJ_NONE,
                },
                kind: kind as u8,
                prefetchable: prefetchable as u8,
                _pad: [0; 2],
            }
        }

        pub const fn bar_kind(&self) -> HvResult<PciBarKind> {
            PciBarKind::from_u8(self.kind)
        }

        pub const fn is_prefetchable(&self) -> bool {
            self.prefetchable != 0
        }

        pub const fn mem_obj_opt(&self) -> Option<MemObjId> {
            if self.mem_obj != MEM_OBJ_NONE {
                Some(self.mem_obj)
            } else {
                None
            }
        }
    }

    /// 48-byte ISA-neutral VM exit header inside [`VcpuCommPage`].
    #[repr(C)]
    #[derive(Debug, Default, Copy, Clone, PartialEq, Eq, FromZeroes, FromBytes, AsBytes)]
    pub struct VmExitAbi {
        pub addr: u64,
        pub data: u64,
        pub syndrome: u64,
        pub kind: u32,
        pub flags: u8,
        pub size: u8,
        pub insn_len: u8,
        pub _pad: u8,
        pub insn: [u8; 16],
    }

    const _: () = assert!(size_of::<VmExitAbi>() == 48);

    impl VmExitAbi {
        pub fn from_exit(exit: VmExit) -> Self {
            match exit {
                VmExit::Io { port, write, size } => Self {
                    addr: port as u64,
                    data: write.unwrap_or(0) as u64,
                    kind: EXIT_IO,
                    flags: if write.is_some() {
                        EXIT_FLAG_IS_WRITE
                    } else {
                        0
                    },
                    size,
                    ..Default::default()
                },
                VmExit::Mmio { gpa, write, size } => Self {
                    addr: gpa,
                    data: write.unwrap_or(0),
                    kind: EXIT_MMIO,
                    flags: if write.is_some() {
                        EXIT_FLAG_IS_WRITE
                    } else {
                        0
                    },
                    size,
                    ..Default::default()
                },
                VmExit::MmioFault {
                    gpa,
                    gva,
                    syndrome,
                    is_write,
                    insn_len,
                    insn,
                } => {
                    let mut flags = 0;
                    if is_write {
                        flags |= EXIT_FLAG_IS_WRITE;
                    }
                    if gva.is_some() {
                        flags |= EXIT_FLAG_HAS_GVA;
                    }
                    if syndrome != 0 {
                        flags |= EXIT_FLAG_HAS_SYNDROME;
                    }
                    Self {
                        addr: gpa,
                        data: gva.unwrap_or(0),
                        syndrome,
                        kind: EXIT_MMIO_FAULT,
                        flags,
                        size: 0,
                        insn_len: insn_len.min(16),
                        _pad: 0,
                        insn,
                    }
                }
                VmExit::Cpuid { func, index } => Self {
                    addr: ((index as u64) << 32) | (func as u64),
                    kind: EXIT_CPUID,
                    ..Default::default()
                },
                VmExit::SysReg { id, write } => Self {
                    addr: id as u64,
                    data: write.unwrap_or(0),
                    kind: EXIT_SYSREG,
                    flags: if write.is_some() {
                        EXIT_FLAG_IS_WRITE
                    } else {
                        0
                    },
                    ..Default::default()
                },
                VmExit::Hypercall { nr, arg0 } => Self {
                    addr: nr,
                    data: arg0,
                    kind: EXIT_HYPERCALL,
                    ..Default::default()
                },
                VmExit::Shutdown => Self {
                    kind: EXIT_SHUTDOWN,
                    ..Default::default()
                },
                VmExit::Reboot => Self {
                    kind: EXIT_REBOOT,
                    ..Default::default()
                },
                VmExit::Interrupted => Self {
                    kind: EXIT_INTERRUPTED,
                    ..Default::default()
                },
            }
        }

        pub fn to_exit(&self) -> HvResult<VmExit> {
            let is_write = (self.flags & EXIT_FLAG_IS_WRITE) != 0;
            let has_gva = (self.flags & EXIT_FLAG_HAS_GVA) != 0;
            match self.kind {
                EXIT_IO => Ok(VmExit::Io {
                    port: self.addr as u16,
                    write: is_write.then_some(self.data as u32),
                    size: self.size,
                }),
                EXIT_MMIO => Ok(VmExit::Mmio {
                    gpa: self.addr,
                    write: is_write.then_some(self.data),
                    size: self.size,
                }),
                EXIT_MMIO_FAULT => Ok(VmExit::MmioFault {
                    gpa: self.addr,
                    gva: has_gva.then_some(self.data),
                    syndrome: self.syndrome,
                    is_write,
                    insn_len: self.insn_len.min(16),
                    insn: self.insn,
                }),
                EXIT_CPUID => Ok(VmExit::Cpuid {
                    func: self.addr as u32,
                    index: (self.addr >> 32) as u32,
                }),
                EXIT_SYSREG => Ok(VmExit::SysReg {
                    id: self.addr as u32,
                    write: is_write.then_some(self.data),
                }),
                EXIT_HYPERCALL => Ok(VmExit::Hypercall {
                    nr: self.addr,
                    arg0: self.data,
                }),
                EXIT_SHUTDOWN => Ok(VmExit::Shutdown),
                EXIT_REBOOT => Ok(VmExit::Reboot),
                EXIT_INTERRUPTED => Ok(VmExit::Interrupted),
                _ => Err(HvError::HardwareFault),
            }
        }
    }

    /// 24-byte ISA-neutral VM entry completion payload inside [`VcpuCommPage`].
    #[repr(C)]
    #[derive(Debug, Default, Copy, Clone, PartialEq, Eq, FromZeroes, FromBytes, AsBytes)]
    pub struct VmEntryAbi {
        pub data_lo: u64,
        pub data_hi: u64,
        pub kind: u32,
        pub flags: u8,
        pub vector: u8,
        pub _pad: [u8; 2],
    }

    const _: () = assert!(size_of::<VmEntryAbi>() == 24);

    impl VmEntryAbi {
        pub const fn from_entry(entry: VmEntry) -> Self {
            match entry {
                VmEntry::None => Self {
                    data_lo: 0,
                    data_hi: 0,
                    kind: ENTRY_NONE,
                    flags: 0,
                    vector: 0,
                    _pad: [0; 2],
                },
                VmEntry::Io { data } => Self {
                    data_lo: data as u64,
                    data_hi: 0,
                    kind: ENTRY_IO,
                    flags: 0,
                    vector: 0,
                    _pad: [0; 2],
                },
                VmEntry::Mmio { data } => Self {
                    data_lo: data,
                    data_hi: 0,
                    kind: ENTRY_MMIO,
                    flags: 0,
                    vector: 0,
                    _pad: [0; 2],
                },
                VmEntry::Cpuid { eax, ebx, ecx, edx } => Self {
                    data_lo: ((ebx as u64) << 32) | (eax as u64),
                    data_hi: ((edx as u64) << 32) | (ecx as u64),
                    kind: ENTRY_CPUID,
                    flags: 0,
                    vector: 0,
                    _pad: [0; 2],
                },
                VmEntry::SysReg { data, fault } => Self {
                    data_lo: data,
                    data_hi: 0,
                    kind: ENTRY_SYSREG,
                    flags: if fault { ENTRY_FLAG_SYSREG_FAULT } else { 0 },
                    vector: 0,
                    _pad: [0; 2],
                },
                VmEntry::Hypercall { ret0, ret1 } => Self {
                    data_lo: ret0,
                    data_hi: ret1,
                    kind: ENTRY_HYPERCALL,
                    flags: 0,
                    vector: 0,
                    _pad: [0; 2],
                },
                VmEntry::InjectFault { vector, error_code } => Self {
                    data_lo: match error_code {
                        Some(ec) => ec as u64,
                        None => 0,
                    },
                    data_hi: 0,
                    kind: ENTRY_INJECT_FAULT,
                    flags: if error_code.is_some() {
                        ENTRY_FLAG_HAS_ERROR_CODE
                    } else {
                        0
                    },
                    vector,
                    _pad: [0; 2],
                },
            }
        }

        pub const fn to_entry(&self) -> VmEntry {
            match self.kind {
                ENTRY_IO => VmEntry::Io {
                    data: self.data_lo as u32,
                },
                ENTRY_MMIO => VmEntry::Mmio { data: self.data_lo },
                ENTRY_CPUID => VmEntry::Cpuid {
                    eax: self.data_lo as u32,
                    ebx: (self.data_lo >> 32) as u32,
                    ecx: self.data_hi as u32,
                    edx: (self.data_hi >> 32) as u32,
                },
                ENTRY_SYSREG => VmEntry::SysReg {
                    data: self.data_lo,
                    fault: (self.flags & ENTRY_FLAG_SYSREG_FAULT) != 0,
                },
                ENTRY_HYPERCALL => VmEntry::Hypercall {
                    ret0: self.data_lo,
                    ret1: self.data_hi,
                },
                ENTRY_INJECT_FAULT => VmEntry::InjectFault {
                    vector: self.vector,
                    error_code: if (self.flags & ENTRY_FLAG_HAS_ERROR_CODE) != 0 {
                        Some(self.data_lo as u32)
                    } else {
                        None
                    },
                },
                _ => VmEntry::None,
            }
        }
    }

    #[repr(C)]
    #[derive(Debug, Default, Copy, Clone, PartialEq, Eq, FromZeroes, FromBytes, AsBytes)]
    pub struct SegRegAbi {
        pub base: u64,
        pub limit: u32,
        pub access: u32,
        pub selector: u16,
        pub _pad: [u8; 6],
    }

    const _: () = assert!(size_of::<SegRegAbi>() == 24);

    impl From<SegRegVal> for SegRegAbi {
        fn from(seg: SegRegVal) -> Self {
            Self {
                base: seg.base,
                limit: seg.limit,
                access: seg.access.0,
                selector: seg.selector,
                _pad: [0; 6],
            }
        }
    }

    impl From<SegRegAbi> for SegRegVal {
        fn from(raw: SegRegAbi) -> Self {
            Self {
                selector: raw.selector,
                base: raw.base,
                limit: raw.limit,
                access: SegAccess(raw.access),
            }
        }
    }

    /// `x86_64` hot register frame inside [`ArchCommRegs`] (padded to 432 bytes).
    #[repr(C)]
    #[derive(Debug, Default, Copy, Clone, PartialEq, Eq, FromZeroes, FromBytes, AsBytes)]
    pub struct X86_64CommRegs {
        pub gprs: [u64; 16],
        pub rip: u64,
        pub rflags: u64,
        pub cr0: u64,
        pub cr2: u64,
        pub cr3: u64,
        pub cr4: u64,
        pub efer: u64,
        pub cs: SegRegAbi,
        pub seg_bases: [u64; 5],
        pub _reserved: [u64; 23],
    }

    const _: () = assert!(size_of::<X86_64CommRegs>() == 432);

    /// `aarch64` hot register frame inside [`ArchCommRegs`] (padded to 432 bytes).
    #[repr(C)]
    #[derive(Debug, Default, Copy, Clone, PartialEq, Eq, FromZeroes, FromBytes, AsBytes)]
    pub struct Aarch64CommRegs {
        pub x: [u64; 31],
        pub sp: u64,
        pub pc: u64,
        pub pstate: u64,
        pub sctlr_el1: u64,
        pub tcr_el1: u64,
        pub ttbr0_el1: u64,
        pub ttbr1_el1: u64,
        pub mair_el1: u64,
        pub esr_el2: u64,
        pub _reserved: [u64; 14],
    }

    const _: () = assert!(size_of::<Aarch64CommRegs>() == 432);

    /// 432-byte architecture-specific register union inside the 512-byte [`VcpuCommPage`].
    #[repr(C)]
    #[derive(Copy, Clone)]
    pub union ArchCommRegs {
        pub x86_64: X86_64CommRegs,
        pub aarch64: Aarch64CommRegs,
        pub raw: [u64; 54],
    }

    const _: () = assert!(size_of::<ArchCommRegs>() == 432);

    // Safety: All union variants (`X86_64CommRegs`, `Aarch64CommRegs`, `[u64; 54]`) have identical
    // 432-byte size, 8-byte alignment, zero interior padding holes, and accept every bit pattern.
    unsafe impl FromZeroes for ArchCommRegs {
        fn only_derive_is_allowed_to_implement_this_trait() {}
    }
    unsafe impl FromBytes for ArchCommRegs {
        fn only_derive_is_allowed_to_implement_this_trait() {}
    }
    unsafe impl AsBytes for ArchCommRegs {
        fn only_derive_is_allowed_to_implement_this_trait() {}
    }

    impl Default for ArchCommRegs {
        fn default() -> Self {
            Self { raw: [0; 54] }
        }
    }

    impl PartialEq for ArchCommRegs {
        fn eq(&self, other: &Self) -> bool {
            unsafe { self.raw == other.raw }
        }
    }

    impl Eq for ArchCommRegs {}

    impl Debug for ArchCommRegs {
        fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
            f.debug_struct("ArchCommRegs")
                .field("x86_64", unsafe { &self.x86_64 })
                .finish()
        }
    }

    /// 512-byte (8-cache-line) per-vCPU communication page in shared Wasm linear memory.
    #[repr(C, align(64))]
    #[derive(Debug, Default, Copy, Clone, PartialEq, Eq, FromZeroes, FromBytes, AsBytes)]
    pub struct VcpuCommPage {
        pub exit: VmExitAbi,
        pub synced_regs: u32,
        pub dirty_regs: u32,
        pub entry: VmEntryAbi,
        pub arch: ArchCommRegs,
    }

    const _: () = assert!(size_of::<VcpuCommPage>() == 512);
    const _: () = assert!(core::mem::align_of::<VcpuCommPage>() == 64);

    impl VcpuCommPage {
        #[inline]
        pub fn x86(&self) -> &X86_64CommRegs {
            // Safety: `X86_64CommRegs` is 432 bytes with zero padding and `FromBytes`.
            unsafe { &self.arch.x86_64 }
        }

        #[inline]
        pub fn x86_mut(&mut self) -> &mut X86_64CommRegs {
            // Safety: `X86_64CommRegs` is 432 bytes with zero padding and `FromBytes + AsBytes`.
            unsafe { &mut self.arch.x86_64 }
        }

        #[inline]
        pub fn arm64(&self) -> &Aarch64CommRegs {
            // Safety: `Aarch64CommRegs` is 432 bytes with zero padding and `FromBytes`.
            unsafe { &self.arch.aarch64 }
        }

        #[inline]
        pub fn arm64_mut(&mut self) -> &mut Aarch64CommRegs {
            // Safety: `Aarch64CommRegs` is 432 bytes with zero padding and `FromBytes + AsBytes`.
            unsafe { &mut self.arch.aarch64 }
        }
    }

    #[repr(C)]
    #[derive(Debug, Copy, Clone, FromZeroes, FromBytes, AsBytes)]
    pub struct ShmBootInfo {
        pub num_cpus: u32,
        pub exec_type: u32,
        pub mem_size: u64,
        pub kernel_size: u64,
        pub initramfs_size: u64,
        pub cmd_line_len: u32,
        pub num_virtio_devs: u32,
        pub num_pci_devs: u32,
        pub guest_arch: u32,
        pub pci_devs: [u16; MAX_PASSTHROUGH_DEVS],
        pub cmd_line: [u8; MAX_CMDLINE_LEN],
    }

    impl Default for ShmBootInfo {
        fn default() -> Self {
            Self {
                num_cpus: 0,
                exec_type: 0,
                mem_size: 0,
                kernel_size: 0,
                initramfs_size: 0,
                cmd_line_len: 0,
                num_virtio_devs: 0,
                num_pci_devs: 0,
                guest_arch: ARCH_X86_64,
                pci_devs: [0; MAX_PASSTHROUGH_DEVS],
                cmd_line: [0; MAX_CMDLINE_LEN],
            }
        }
    }

    #[repr(C)]
    #[derive(Debug, Copy, Clone, FromZeroes, FromBytes, AsBytes)]
    pub struct ShmVirtioDeviceSpec {
        pub dev: Handle,
        pub device_features: u64,
        pub device_id: u16,
        pub num_queues: u16,
        pub config_len: u16,
        pub name_len: u16,
        pub pci_bdf: u16,
        pub _pad: [u8; 6],
        pub name: [u8; MAX_DEV_NAME_LEN],
        pub config_bytes: [u8; MAX_CONFIG_BYTES],
    }

    impl Default for ShmVirtioDeviceSpec {
        fn default() -> Self {
            Self {
                dev: 0,
                device_features: 0,
                device_id: 0,
                num_queues: 0,
                config_len: 0,
                name_len: 0,
                pci_bdf: 0,
                _pad: [0; 6],
                name: [0; MAX_DEV_NAME_LEN],
                config_bytes: [0; MAX_CONFIG_BYTES],
            }
        }
    }

    #[repr(C)]
    #[derive(Debug, Default, Copy, Clone, FromZeroes, FromBytes, AsBytes)]
    pub struct ShmVirtioQueueConfig {
        pub size: u16,
        pub enabled: u16,
        pub iommu_dom: u32,
        pub desc_gpa: u64,
        pub avail_gpa: u64,
        pub used_gpa: u64,
    }

    const _: () = assert!(size_of::<ShmVirtioQueueConfig>() == 32);

    #[repr(C)]
    #[derive(Debug, Default, Copy, Clone, PartialEq, Eq, FromZeroes, FromBytes, AsBytes)]
    pub struct ShmMsiEntry {
        pub addr: u64,
        pub data: u32,
        pub source_id: u32,
        pub enabled: u32,
        pub _pad: u32,
    }

    const _: () = assert!(size_of::<ShmMsiEntry>() == 24);

    #[repr(C)]
    #[derive(Debug, Default, Copy, Clone, FromZeroes, FromBytes, AsBytes)]
    pub struct ShmDeviceMsixRouting {
        pub config_msi: ShmMsiEntry,
        pub queue_msis: [ShmMsiEntry; MAX_QUEUES_PER_DEV],
    }

    #[repr(C)]
    #[derive(Debug, Default, Copy, Clone, FromZeroes, FromBytes, AsBytes)]
    pub struct ShmGuestRamSlot {
        pub gpa: u64,
        pub size: u64,
        pub shm_offset: u64,
        pub active: u32,
        pub _pad: u32,
    }

    #[repr(C)]
    #[derive(Debug, Copy, Clone, FromZeroes, FromBytes, AsBytes)]
    pub struct CoreToIoEntry {
        pub msg_type: u32,
        pub aux_u16: u16,
        pub _pad: u16,
        pub dev: Handle,
        pub features: u64,
        pub data: [u8; 40],
    }

    impl Default for CoreToIoEntry {
        fn default() -> Self {
            Self {
                msg_type: 0,
                aux_u16: 0,
                _pad: 0,
                dev: 0,
                features: 0,
                data: [0; 40],
            }
        }
    }

    #[repr(C)]
    #[derive(Debug, Copy, Clone, FromZeroes, FromBytes, AsBytes)]
    pub struct IoToCoreEntry {
        pub msg_type: u32,
        pub irq_kind: u16,
        pub queue_index: u16,
        pub dev: Handle,
        pub data: [u8; 48],
    }

    impl Default for IoToCoreEntry {
        fn default() -> Self {
            Self {
                msg_type: 0,
                irq_kind: 0,
                queue_index: 0,
                dev: 0,
                data: [0; 48],
            }
        }
    }

    /// Shared-memory layout mapped `MAP_SHARED` into both `vmm-core-host` and `vmm-io-host`.
    #[repr(C)]
    pub struct BridgeShm {
        pub config_ready: AtomicU32,
        pub shutdown_requested: AtomicU32,
        pub ram_slots_lock: AtomicU32,
        pub msix_lock: AtomicU32,

        pub boot_info: ShmBootInfo,
        pub virtio_devs: [ShmVirtioDeviceSpec; MAX_VIRTIO_DEVS],
        pub device_queues: [[ShmVirtioQueueConfig; MAX_QUEUES_PER_DEV]; MAX_VIRTIO_DEVS],
        pub msix_routing: [ShmDeviceMsixRouting; MAX_VIRTIO_DEVS],
        pub ram_slots: [ShmGuestRamSlot; MAX_RAM_SLOTS],

        pub c2i_lock: AtomicU32,
        pub c2i_head: AtomicU32,
        pub c2i_tail: AtomicU32,
        pub _pad_c2i: u32,
        pub c2i_entries: [CoreToIoEntry; RING_CAPACITY],

        pub i2c_lock: AtomicU32,
        pub i2c_head: AtomicU32,
        pub i2c_tail: AtomicU32,
        pub _pad_i2c: u32,
        pub i2c_entries: [IoToCoreEntry; RING_CAPACITY],
    }

    #[cfg(not(any(miri, fuzzing)))]
    pub const BRIDGE_SHM_MAX_LOCK_SPINS: u32 = 2_000_000;
    #[cfg(any(miri, fuzzing))]
    pub const BRIDGE_SHM_MAX_LOCK_SPINS: u32 = 64;
    #[cfg(not(any(miri, fuzzing)))]
    pub const BRIDGE_SHM_MAX_FULL_SPINS: u32 = 1_000_000;
    #[cfg(any(miri, fuzzing))]
    pub const BRIDGE_SHM_MAX_FULL_SPINS: u32 = 64;

    #[inline]
    pub fn try_spin_lock(lock: &AtomicU32, max_spins: u32) -> bool {
        for _ in 0..max_spins {
            if lock
                .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }

    #[inline]
    pub fn spin_lock(lock: &AtomicU32) {
        while lock
            .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
    }

    #[inline]
    pub fn spin_unlock(lock: &AtomicU32) {
        lock.store(0, Ordering::Release);
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum PushOutcome {
        Pushed { should_wake: bool },
        Coalesced,
        Full,
        LockTimeout,
    }

    impl BridgeShm {
        /// Single-attempt push from `vmm-core-host` to `vmm-io-host`.
        /// Distinguishes ring saturation (`Full`), poisoned/contended lock (`LockTimeout`),
        /// and coalescing into an existing pending slot (`Coalesced`) so callers never duplicate
        /// coalesced bytes when retrying `Full` or multiply lock spins on a poisoned lock.
        pub unsafe fn try_push_core_to_io(shm: *mut BridgeShm, entry: CoreToIoEntry) -> PushOutcome {
            let lock = unsafe { &(*shm).c2i_lock };
            if !try_spin_lock(lock, BRIDGE_SHM_MAX_LOCK_SPINS) {
                return PushOutcome::LockTimeout;
            }
            let head = unsafe { (*shm).c2i_head.load(Ordering::Relaxed) };
            let tail = unsafe { (*shm).c2i_tail.load(Ordering::Acquire) };
            let used = head.wrapping_sub(tail) as usize;

            if used < RING_CAPACITY {
                if entry.msg_type == CORE_MSG_VIRTIO_NOTIFY {
                    for off in 0..used {
                        let slot =
                            (tail.wrapping_add(off as u32) as usize) & (RING_CAPACITY - 1);
                        let existing = unsafe {
                            core::ptr::read_volatile(core::ptr::addr_of!(
                                (*shm).c2i_entries[slot]
                            ))
                        };
                        if existing.msg_type == CORE_MSG_VIRTIO_NOTIFY
                            && existing.dev == entry.dev
                            && existing.aux_u16 == entry.aux_u16
                        {
                            spin_unlock(lock);
                            return PushOutcome::Coalesced;
                        }
                    }
                } else if entry.msg_type == CORE_MSG_SERIAL_TX && used > 0 {
                    let last_slot = (head.wrapping_sub(1) as usize) & (RING_CAPACITY - 1);
                    let last_type = unsafe {
                        core::ptr::read_volatile(core::ptr::addr_of!(
                            (*shm).c2i_entries[last_slot].msg_type
                        ))
                    };
                    let cur_len = unsafe {
                        core::ptr::read_volatile(core::ptr::addr_of!(
                            (*shm).c2i_entries[last_slot].aux_u16
                        ))
                    } as usize;
                    let add_len = entry.aux_u16 as usize;
                    let last_len = entry.data.len();
                    if last_type == CORE_MSG_SERIAL_TX
                        && add_len <= last_len
                        && cur_len <= last_len
                        && add_len <= last_len - cur_len
                    {
                        unsafe {
                            let dst = core::ptr::addr_of_mut!(
                                (*shm).c2i_entries[last_slot].data
                            )
                            .cast::<u8>()
                            .add(cur_len);
                            core::ptr::copy_nonoverlapping(entry.data.as_ptr(), dst, add_len);
                            core::ptr::write_volatile(
                                core::ptr::addr_of_mut!(
                                    (*shm).c2i_entries[last_slot].aux_u16
                                ),
                                (cur_len + add_len) as u16,
                            );
                        }
                        spin_unlock(lock);
                        return PushOutcome::Coalesced;
                    }
                }

                let was_empty = used == 0;
                let slot = (head as usize) & (RING_CAPACITY - 1);
                unsafe {
                    (*shm).c2i_entries[slot] = entry;
                    (*shm).c2i_head.store(head.wrapping_add(1), Ordering::Release);
                }
                spin_unlock(lock);
                return PushOutcome::Pushed {
                    should_wake: was_empty || entry.msg_type != CORE_MSG_VIRTIO_NOTIFY,
                };
            }

            spin_unlock(lock);
            PushOutcome::Full
        }

        /// Push an entry from `vmm-core-host` to `vmm-io-host`.
        /// Coalesces duplicate pending `CORE_MSG_VIRTIO_NOTIFY` entries for `(dev, queue_index)`
        /// and consecutive `CORE_MSG_SERIAL_TX` bytes (up to 40 bytes per entry).
        /// Returns `true` if the consumer (`vmm-io-host`) should be woken.
        pub unsafe fn push_core_to_io(shm: *mut BridgeShm, entry: CoreToIoEntry) -> bool {
            let mut full_spins = 0u32;
            loop {
                match unsafe { Self::try_push_core_to_io(shm, entry) } {
                    PushOutcome::Pushed { should_wake } => return should_wake,
                    PushOutcome::Coalesced | PushOutcome::LockTimeout => return false,
                    PushOutcome::Full => {
                        let shutting_down =
                            unsafe { (*shm).shutdown_requested.load(Ordering::Relaxed) != 0 };
                        full_spins = full_spins.saturating_add(1);
                        if shutting_down || full_spins >= BRIDGE_SHM_MAX_FULL_SPINS {
                            return false;
                        }
                        core::hint::spin_loop();
                    }
                }
            }
        }

        pub unsafe fn pop_core_to_io(shm: *mut BridgeShm) -> Option<CoreToIoEntry> {
            let lock = unsafe { &(*shm).c2i_lock };
            if !try_spin_lock(lock, BRIDGE_SHM_MAX_LOCK_SPINS) {
                return None;
            }
            let head = unsafe { (*shm).c2i_head.load(Ordering::Acquire) };
            let tail = unsafe { (*shm).c2i_tail.load(Ordering::Relaxed) };
            if head == tail {
                spin_unlock(lock);
                return None;
            }
            let slot = (tail as usize) & (RING_CAPACITY - 1);
            let entry =
                unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*shm).c2i_entries[slot])) };
            unsafe {
                (*shm).c2i_tail.store(tail.wrapping_add(1), Ordering::Release);
            }
            spin_unlock(lock);
            Some(entry)
        }

        /// Push an entry from `vmm-io-host` to `vmm-core-host`.
        /// Coalesces duplicate pending `IO_MSG_VIRTIO_IRQ` entries for `(dev, irq_kind, queue_index)`.
        pub unsafe fn push_io_to_core(shm: *mut BridgeShm, entry: IoToCoreEntry) -> bool {
            let lock = unsafe { &(*shm).i2c_lock };
            if !try_spin_lock(lock, BRIDGE_SHM_MAX_LOCK_SPINS) {
                return false;
            }
            let head = unsafe { (*shm).i2c_head.load(Ordering::Relaxed) };
            let tail = unsafe { (*shm).i2c_tail.load(Ordering::Acquire) };
            let used = head.wrapping_sub(tail) as usize;
            let pending = used.min(RING_CAPACITY);

            if entry.msg_type == IO_MSG_VIRTIO_IRQ {
                for off in 0..pending {
                    let slot = (tail.wrapping_add(off as u32) as usize) & (RING_CAPACITY - 1);
                    let existing = unsafe {
                        core::ptr::read_volatile(core::ptr::addr_of!((*shm).i2c_entries[slot]))
                    };
                    if existing.msg_type == IO_MSG_VIRTIO_IRQ
                        && existing.dev == entry.dev
                        && existing.irq_kind == entry.irq_kind
                        && existing.queue_index == entry.queue_index
                    {
                        spin_unlock(lock);
                        return false;
                    }
                }
            }

            if used >= RING_CAPACITY {
                spin_unlock(lock);
                return true;
            }

            let was_empty = used == 0;
            let slot = (head as usize) & (RING_CAPACITY - 1);
            unsafe {
                (*shm).i2c_entries[slot] = entry;
                (*shm).i2c_head.store(head.wrapping_add(1), Ordering::Release);
            }
            spin_unlock(lock);
            was_empty || entry.msg_type != IO_MSG_VIRTIO_IRQ
        }

        pub unsafe fn pop_io_to_core(shm: *mut BridgeShm) -> Option<IoToCoreEntry> {
            let lock = unsafe { &(*shm).i2c_lock };
            if !try_spin_lock(lock, BRIDGE_SHM_MAX_LOCK_SPINS) {
                return None;
            }
            let head = unsafe { (*shm).i2c_head.load(Ordering::Acquire) };
            let tail = unsafe { (*shm).i2c_tail.load(Ordering::Relaxed) };
            if head == tail {
                spin_unlock(lock);
                return None;
            }
            let slot = (tail as usize) & (RING_CAPACITY - 1);
            let entry =
                unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*shm).i2c_entries[slot])) };
            unsafe {
                (*shm).i2c_tail.store(tail.wrapping_add(1), Ordering::Release);
            }
            spin_unlock(lock);
            Some(entry)
        }
    }
}

#[cfg(test)]
pub mod test {
    use alloc::alloc::{Layout, alloc_zeroed, dealloc};
    use alloc::collections::BTreeMap;
    use alloc::sync::Arc;
    use alloc::vec;
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicU32, Ordering};

    use crate::hw::reg::SegAccess;
    use crate::sync::Mutex;

    use super::abi::{ARCH_X86_64, IRQCHIP_MSI_ONLY};
    use super::{
        Aarch64Reg, DoorbellSpec, DtReg, DtRegVal, GpaMapFlags, HostCaps, HvArchFeature,
        HvArchHeader, HvError, HvResult, IoSpace, IommuDomainFlags, IommuDomainId,
        IommuInvalidation, IommuProt, IommuStage1Config, MemAllocFlags, MemObjId, MpState, Reg,
        RegEntry, RegId, RegVal, SReg, SegReg, SegRegVal, VcpuConfig, VcpuId, VmEntry, VmExit,
        VmmHostCore,
    };

    #[derive(Debug, Clone)]
    pub struct FakeIommuDomain {
        pub flags: IommuDomainFlags,
        pub mappings: BTreeMap<u64, (u64, u64, IommuProt)>,
        pub stage1: Option<IommuStage1Config>,
        pub invalidations: Vec<IommuInvalidation>,
    }

    pub struct FakeHost {
        next_obj: AtomicU32,
        next_dom: AtomicU32,
        objs: Mutex<BTreeMap<MemObjId, Vec<u8>>>,
        mappings: Mutex<BTreeMap<u64, (u64, MemObjId, u64, GpaMapFlags)>>,
        msis: Mutex<Vec<(u32, u64, u32)>>,
        doorbells: Mutex<Vec<DoorbellSpec>>,
        iommu_domains: Mutex<BTreeMap<IommuDomainId, FakeIommuDomain>>,
    }

    impl Default for FakeHost {
        fn default() -> Self {
            Self {
                next_obj: AtomicU32::new(1),
                next_dom: AtomicU32::new(1),
                objs: Mutex::new(BTreeMap::new()),
                mappings: Mutex::new(BTreeMap::new()),
                msis: Mutex::new(Vec::new()),
                doorbells: Mutex::new(Vec::new()),
                iommu_domains: Mutex::new(BTreeMap::new()),
            }
        }
    }

    impl FakeHost {
        pub fn new_arc() -> Arc<dyn VmmHostCore> {
            Arc::new(Self::default())
        }

        pub fn take_msis(&self) -> Vec<(u64, u32)> {
            core::mem::take(&mut *self.msis.lock())
                .into_iter()
                .map(|(_, addr, data)| (addr, data))
                .collect()
        }

        pub fn take_msis_with_src(&self) -> Vec<(u32, u64, u32)> {
            core::mem::take(&mut *self.msis.lock())
        }

        pub fn doorbells(&self) -> Vec<DoorbellSpec> {
            self.doorbells.lock().clone()
        }

        pub fn iommu_domain(&self, dom: IommuDomainId) -> Option<FakeIommuDomain> {
            self.iommu_domains.lock().get(&dom).cloned()
        }
    }

    impl VmmHostCore for FakeHost {
        fn caps(&self) -> HostCaps {
            HostCaps::DECODED_MMIO
                | HostCaps::DOORBELLS
                | HostCaps::STAGE2_IOMMU
                | HostCaps::NESTED_IOMMU
                | HostCaps::MSI_SOURCE_ID
        }

        fn arch_caps(
            &self,
            out_hdr: &mut HvArchHeader,
            _out_feats: &mut [HvArchFeature],
        ) -> HvResult<usize> {
            *out_hdr = HvArchHeader {
                guest_arch: ARCH_X86_64,
                max_gpa_bits: 48,
                irqchip_model: IRQCHIP_MSI_ONLY,
                _pad: 0,
                timer_freq_hz: 0,
                gic_dist_gpa: 0,
                gic_redist_gpa: 0,
                gic_its_gpa: 0,
            };
            Ok(0)
        }

        fn vcpu_configure(&self, _vcpu: VcpuId, _cfg: &VcpuConfig<'_>) -> HvResult<()> {
            Ok(())
        }

        fn vcpu_get_regs(&self, _vcpu: VcpuId, _regs: &mut [RegEntry]) -> HvResult<()> {
            Ok(())
        }

        fn vcpu_set_regs(&self, _vcpu: VcpuId, _regs: &[RegEntry]) -> HvResult<()> {
            Ok(())
        }

        fn vcpu_kick(&self, _vcpu: VcpuId) -> HvResult<()> {
            Ok(())
        }

        fn mem_alloc(&self, size: u64, _flags: MemAllocFlags) -> HvResult<MemObjId> {
            let id = self.next_obj.fetch_add(1, Ordering::Relaxed);
            self.objs.lock().insert(id, vec![0u8; size as usize]);
            Ok(id)
        }

        fn mem_free(&self, obj: MemObjId) -> HvResult<()> {
            self.objs
                .lock()
                .remove(&obj)
                .map(|_| ())
                .ok_or(HvError::InvalidParam)
        }

        fn mem_read(&self, obj: MemObjId, offset: u64, dst: &mut [u8]) -> HvResult<()> {
            let objs = self.objs.lock();
            let buf = objs.get(&obj).ok_or(HvError::InvalidParam)?;
            let start = offset as usize;
            let end = start.checked_add(dst.len()).ok_or(HvError::InvalidParam)?;
            if end > buf.len() {
                return Err(HvError::InvalidParam);
            }
            dst.copy_from_slice(&buf[start..end]);
            Ok(())
        }

        fn mem_write(&self, obj: MemObjId, offset: u64, src: &[u8]) -> HvResult<()> {
            let mut objs = self.objs.lock();
            let buf = objs.get_mut(&obj).ok_or(HvError::InvalidParam)?;
            let start = offset as usize;
            let end = start.checked_add(src.len()).ok_or(HvError::InvalidParam)?;
            if end > buf.len() {
                return Err(HvError::InvalidParam);
            }
            buf[start..end].copy_from_slice(src);
            Ok(())
        }

        fn gpa_map(
            &self,
            gpa: u64,
            size: u64,
            obj: MemObjId,
            offset: u64,
            flags: GpaMapFlags,
        ) -> HvResult<()> {
            if !flags.contains(GpaMapFlags::READ) || size == 0 {
                return Err(HvError::InvalidParam);
            }
            let objs = self.objs.lock();
            let buf = objs.get(&obj).ok_or(HvError::InvalidParam)?;
            if offset.checked_add(size).is_none_or(|end| end > buf.len() as u64) {
                return Err(HvError::InvalidParam);
            }
            drop(objs);
            self.mappings.lock().insert(gpa, (size, obj, offset, flags));
            Ok(())
        }

        fn gpa_unmap(&self, gpa: u64, _size: u64) -> HvResult<()> {
            self.mappings
                .lock()
                .remove(&gpa)
                .map(|_| ())
                .ok_or(HvError::InvalidParam)
        }

        fn irq_inject_msi(&self, source_id: u32, addr: u64, data: u32) -> HvResult<()> {
            self.msis.lock().push((source_id, addr, data));
            Ok(())
        }

        fn irq_set_line(&self, _irq: u32, _level: bool) -> HvResult<()> {
            Ok(())
        }

        fn doorbell_register(&self, spec: DoorbellSpec) -> HvResult<()> {
            self.doorbells.lock().push(spec);
            Ok(())
        }

        fn doorbell_unregister(&self, space: IoSpace, addr: u64, size: u8) -> HvResult<()> {
            self.doorbells
                .lock()
                .retain(|d| !(d.space == space as u32 && d.addr == addr && d.size == size));
            Ok(())
        }

        fn iommu_domain_create(&self, flags: IommuDomainFlags) -> HvResult<IommuDomainId> {
            let id = self.next_dom.fetch_add(1, Ordering::Relaxed);
            self.iommu_domains.lock().insert(
                id,
                FakeIommuDomain {
                    flags,
                    mappings: BTreeMap::new(),
                    stage1: None,
                    invalidations: Vec::new(),
                },
            );
            Ok(id)
        }

        fn iommu_domain_free(&self, dom: IommuDomainId) -> HvResult<()> {
            self.iommu_domains
                .lock()
                .remove(&dom)
                .map(|_| ())
                .ok_or(HvError::InvalidParam)
        }

        fn iommu_map(
            &self,
            dom: IommuDomainId,
            iova: u64,
            size: u64,
            gpa: u64,
            prot: IommuProt,
        ) -> HvResult<()> {
            if size == 0 || (iova & 0xfff) != 0 || (gpa & 0xfff) != 0 || (size & 0xfff) != 0 {
                return Err(HvError::InvalidParam);
            }
            let mut doms = self.iommu_domains.lock();
            let d = doms.get_mut(&dom).ok_or(HvError::InvalidParam)?;
            if !d.flags.contains(IommuDomainFlags::PAGING) {
                return Err(HvError::InvalidParam);
            }
            d.mappings.insert(iova, (size, gpa, prot));
            Ok(())
        }

        fn iommu_unmap(&self, dom: IommuDomainId, iova: u64, size: u64) -> HvResult<()> {
            if size == 0 || (iova & 0xfff) != 0 || (size & 0xfff) != 0 {
                return Err(HvError::InvalidParam);
            }
            let mut doms = self.iommu_domains.lock();
            let d = doms.get_mut(&dom).ok_or(HvError::InvalidParam)?;
            d.mappings.remove(&iova);
            Ok(())
        }

        fn iommu_bind_stage1(&self, dom: IommuDomainId, cfg: &IommuStage1Config) -> HvResult<()> {
            let mut doms = self.iommu_domains.lock();
            let d = doms.get_mut(&dom).ok_or(HvError::InvalidParam)?;
            if !d.flags.contains(IommuDomainFlags::NESTED_STAGE1) {
                return Err(HvError::InvalidParam);
            }
            d.stage1 = Some(*cfg);
            Ok(())
        }

        fn iommu_invalidate(&self, dom: IommuDomainId, req: &IommuInvalidation) -> HvResult<()> {
            let mut doms = self.iommu_domains.lock();
            let d = doms.get_mut(&dom).ok_or(HvError::InvalidParam)?;
            d.invalidations.push(*req);
            Ok(())
        }

        fn pci_attach(&self, _host_bdf: u16, iommu_dom: IommuDomainId) -> HvResult<super::PciDevId> {
            if !self.iommu_domains.lock().contains_key(&iommu_dom) {
                return Err(HvError::InvalidParam);
            }
            Ok(0)
        }

        fn pci_set_iommu_domain(&self, _dev: super::PciDevId, iommu_dom: IommuDomainId) -> HvResult<()> {
            if !self.iommu_domains.lock().contains_key(&iommu_dom) {
                return Err(HvError::InvalidParam);
            }
            Ok(())
        }
    }

    #[test]
    fn test_reg_entry_canonical_numbering_and_roundtrip() {
        use super::abi::{GPR_RAX, GPR_RBP, GPR_RBX, GPR_RCX, GPR_RDI, GPR_RDX, GPR_RSI, GPR_RSP};

        assert_eq!(Reg::Rax as usize, GPR_RAX);
        assert_eq!(Reg::Rcx as usize, GPR_RCX);
        assert_eq!(Reg::Rdx as usize, GPR_RDX);
        assert_eq!(Reg::Rbx as usize, GPR_RBX);
        assert_eq!(Reg::Rsp as usize, GPR_RSP);
        assert_eq!(Reg::Rbp as usize, GPR_RBP);
        assert_eq!(Reg::Rsi as usize, GPR_RSI);
        assert_eq!(Reg::Rdi as usize, GPR_RDI);

        let cases = [
            (RegId::Gpr(Reg::Rbx), RegVal::Scalar(0x1122_3344)),
            (RegId::Gpr(Reg::R15), RegVal::Scalar(0xdead_beef_cafe_babe)),
            (RegId::Aarch64Gpr(Aarch64Reg::X(0)), RegVal::Scalar(0x4000_0000)),
            (RegId::Aarch64Gpr(Aarch64Reg::Pc), RegVal::Scalar(0x4020_0000)),
            (RegId::SReg(SReg::Efer), RegVal::Scalar(0x501)),
            (
                RegId::SegReg(SegReg::Cs),
                RegVal::Seg(SegRegVal {
                    selector: 0x10,
                    base: 0,
                    limit: 0xffff_ffff,
                    access: SegAccess(0xa09b),
                }),
            ),
            (
                RegId::DtReg(DtReg::Gdtr),
                RegVal::Dt(DtRegVal {
                    base: 0x500,
                    limit: 0xff,
                }),
            ),
            (
                RegId::SysReg(0xc000_0082),
                RegVal::Scalar(0xffff_ffff_8100_0000),
            ),
            (RegId::MpState, RegVal::MpState(MpState::Uninitialized)),
        ];

        for (id, val) in cases {
            let entry = RegEntry::from_pair(id, val);
            assert_eq!(entry.to_pair().unwrap(), (id, val));
        }
    }

    #[test]
    fn test_vcpu_comm_page_512b_and_abi_roundtrips() {
        use super::abi::{SegRegAbi, VcpuCommPage, VmEntryAbi, VmExitAbi};

        let mut insn = [0u8; 16];
        insn[..3].copy_from_slice(&[0x8b, 0x07, 0x90]);
        let exits = [
            VmExit::Io {
                port: 0x3f8,
                write: Some(0x41),
                size: 1,
            },
            VmExit::Mmio {
                gpa: 0xfec0_0000,
                write: None,
                size: 4,
            },
            VmExit::MmioFault {
                gpa: 0xfec0_0010,
                gva: Some(0xffff_8880_fec0_0010),
                syndrome: 0x9380_0045,
                is_write: true,
                insn_len: 3,
                insn,
            },
            VmExit::Cpuid {
                func: 0x7,
                index: 1,
            },
            VmExit::SysReg {
                id: 0xc000_0080,
                write: None,
            },
            VmExit::SysReg {
                id: 0xc000_0103,
                write: Some(0x1234_5678_9abc_def0),
            },
            VmExit::Hypercall {
                nr: 0x8400_0009,
                arg0: 0,
            },
            VmExit::Shutdown,
            VmExit::Reboot,
            VmExit::Interrupted,
        ];
        for ex in exits {
            let raw = VmExitAbi::from_exit(ex);
            assert_eq!(raw.to_exit().unwrap(), ex);
        }

        let entries = [
            VmEntry::None,
            VmEntry::Io { data: 0xff },
            VmEntry::Mmio {
                data: 0x1122_3344_5566_7788,
            },
            VmEntry::Cpuid {
                eax: 1,
                ebx: 2,
                ecx: 3,
                edx: 4,
            },
            VmEntry::SysReg {
                data: 0x501,
                fault: false,
            },
            VmEntry::Hypercall { ret0: 0, ret1: 42 },
            VmEntry::InjectFault {
                vector: 13,
                error_code: Some(0),
            },
        ];
        for ent in entries {
            let raw = VmEntryAbi::from_entry(ent);
            assert_eq!(raw.to_entry(), ent);
        }

        let feat = HvArchFeature::from_x86_cpuid(0x7, Some(0), 0, 0x209c_01a9, 0, 0);
        assert_eq!(feat.x86_cpuid(), (0x7, Some(0), 0, 0x209c_01a9, 0, 0));

        let seg = SegRegVal {
            selector: 0x10,
            base: 0,
            limit: 0xffff_ffff,
            access: SegAccess(0xa09b),
        };
        let raw_seg = SegRegAbi::from(seg);
        assert_eq!(SegRegVal::from(raw_seg), seg);

        let mut comm = VcpuCommPage::default();
        assert_eq!(core::mem::size_of_val(&comm), 512);
        assert_eq!(core::mem::align_of_val(&comm), 64);
        comm.x86_mut().rip = 0x1000;
        assert_eq!(comm.x86().rip, 0x1000);
        comm.arm64_mut().pc = 0x4008_0000;
        assert_eq!(comm.arm64().pc, 0x4008_0000);
    }

    #[test]
    fn test_bridge_shm_coalescing() {
        use super::abi::{
            BridgeShm, CORE_MSG_SERIAL_TX, CORE_MSG_VIRTIO_NOTIFY, CoreToIoEntry,
            IO_MSG_VIRTIO_IRQ, IRQ_KIND_QUEUE, IoToCoreEntry,
        };

        let layout = Layout::new::<BridgeShm>();
        let shm = unsafe { alloc_zeroed(layout) as *mut BridgeShm };
        assert!(!shm.is_null());

        unsafe {
            let notify_ev = CoreToIoEntry {
                msg_type: CORE_MSG_VIRTIO_NOTIFY,
                aux_u16: 1,
                dev: 3,
                ..Default::default()
            };
            assert!(BridgeShm::push_core_to_io(shm, notify_ev));
            assert!(!BridgeShm::push_core_to_io(shm, notify_ev));
            let popped = BridgeShm::pop_core_to_io(shm).unwrap();
            assert_eq!(popped.msg_type, CORE_MSG_VIRTIO_NOTIFY);
            assert_eq!(popped.dev, 3);
            assert_eq!(popped.aux_u16, 1);
            assert!(BridgeShm::pop_core_to_io(shm).is_none());

            for (idx, &b) in b"hello".iter().enumerate() {
                let mut tx = CoreToIoEntry {
                    msg_type: CORE_MSG_SERIAL_TX,
                    aux_u16: 1,
                    ..Default::default()
                };
                tx.data[0] = b;
                let out = BridgeShm::try_push_core_to_io(shm, tx);
                if idx == 0 {
                    assert_eq!(out, super::abi::PushOutcome::Pushed { should_wake: true });
                } else {
                    assert_eq!(out, super::abi::PushOutcome::Coalesced);
                }
            }
            let popped_tx = BridgeShm::pop_core_to_io(shm).unwrap();
            assert_eq!(popped_tx.msg_type, CORE_MSG_SERIAL_TX);
            assert_eq!(popped_tx.aux_u16, 5);
            assert_eq!(&popped_tx.data[..5], b"hello");
            assert!(BridgeShm::pop_core_to_io(shm).is_none());

            let irq_ev = IoToCoreEntry {
                msg_type: IO_MSG_VIRTIO_IRQ,
                irq_kind: IRQ_KIND_QUEUE as u16,
                queue_index: 0,
                dev: 2,
                ..Default::default()
            };
            assert!(BridgeShm::push_io_to_core(shm, irq_ev));
            assert!(!BridgeShm::push_io_to_core(shm, irq_ev));
            let popped_irq = BridgeShm::pop_io_to_core(shm).unwrap();
            assert_eq!(popped_irq.msg_type, IO_MSG_VIRTIO_IRQ);
            assert_eq!(popped_irq.dev, 2);
            assert!(BridgeShm::pop_io_to_core(shm).is_none());

            dealloc(shm as *mut u8, layout);
        }
    }

    #[test]
    fn test_bridge_shm_adversarial_corruption() {
        use super::abi::{
            BridgeShm, CORE_MSG_SERIAL_TX, CORE_MSG_VIRTIO_NOTIFY, CoreToIoEntry,
            IO_MSG_VIRTIO_IRQ, IRQ_KIND_QUEUE, IoToCoreEntry, RING_CAPACITY, try_spin_lock,
        };

        let layout = Layout::new::<BridgeShm>();
        let shm = unsafe { alloc_zeroed(layout) as *mut BridgeShm };
        assert!(!shm.is_null());

        unsafe {
            // 1. Bounded `try_spin_lock` and poisoned lock bits return cleanly without hanging.
            let poisoned = AtomicU32::new(1);
            assert!(!try_spin_lock(&poisoned, 32));

            (*shm).c2i_lock.store(1, Ordering::Relaxed);
            let notify_ev = CoreToIoEntry {
                msg_type: CORE_MSG_VIRTIO_NOTIFY,
                aux_u16: 1,
                dev: 3,
                ..Default::default()
            };
            assert!(!BridgeShm::push_core_to_io(shm, notify_ev));
            assert!(BridgeShm::pop_core_to_io(shm).is_none());
            (*shm).c2i_lock.store(0, Ordering::Relaxed);

            (*shm).i2c_lock.store(1, Ordering::Relaxed);
            let irq_ev = IoToCoreEntry {
                msg_type: IO_MSG_VIRTIO_IRQ,
                irq_kind: IRQ_KIND_QUEUE as u16,
                queue_index: 0,
                dev: 2,
                ..Default::default()
            };
            assert!(!BridgeShm::push_io_to_core(shm, irq_ev));
            assert!(BridgeShm::pop_io_to_core(shm).is_none());
            (*shm).i2c_lock.store(0, Ordering::Relaxed);

            // 2. Corrupted head/tail indices (`0x8000_0000` ahead) complete in bounded iterations.
            (*shm).c2i_head.store(0x8000_0000, Ordering::Relaxed);
            (*shm).c2i_tail.store(0, Ordering::Relaxed);
            assert!(!BridgeShm::push_core_to_io(shm, notify_ev));

            (*shm).i2c_head.store(0x8000_0000, Ordering::Relaxed);
            (*shm).i2c_tail.store(0, Ordering::Relaxed);
            assert!(BridgeShm::push_io_to_core(shm, irq_ev));

            // 3. Corrupted `last.aux_u16 = 0xffff` on `CORE_MSG_SERIAL_TX` does not panic or OOB.
            (*shm).c2i_head.store(1, Ordering::Relaxed);
            (*shm).c2i_tail.store(0, Ordering::Relaxed);
            (*shm).c2i_entries[0] = CoreToIoEntry {
                msg_type: CORE_MSG_SERIAL_TX,
                aux_u16: 0xffff,
                ..Default::default()
            };
            let mut tx = CoreToIoEntry {
                msg_type: CORE_MSG_SERIAL_TX,
                aux_u16: 4,
                ..Default::default()
            };
            tx.data[..4].copy_from_slice(b"test");
            assert!(BridgeShm::push_core_to_io(shm, tx));
            assert_eq!((*shm).c2i_head.load(Ordering::Relaxed), 2);
            let second_slot = 1usize & (RING_CAPACITY - 1);
            let second = core::ptr::read_volatile(core::ptr::addr_of!((*shm).c2i_entries[second_slot]));
            assert_eq!(second.aux_u16, 4);
            assert_eq!(&second.data[..4], b"test");

            dealloc(shm as *mut u8, layout);
        }
    }

    #[test]
    fn test_bridge_shm_abi_offsets() {
        use core::mem::{offset_of, size_of};

        use super::abi::{BridgeShm, ShmBootInfo};

        assert_eq!(size_of::<BridgeShm>(), 51184);
        assert_eq!(size_of::<BridgeShm>().next_multiple_of(4096), 53248);

        assert_eq!(offset_of!(BridgeShm, config_ready), 0);
        assert_eq!(offset_of!(BridgeShm, shutdown_requested), 4);
        assert_eq!(offset_of!(BridgeShm, ram_slots_lock), 8);
        assert_eq!(offset_of!(BridgeShm, msix_lock), 12);
        assert_eq!(offset_of!(BridgeShm, boot_info), 16);

        assert_eq!(offset_of!(ShmBootInfo, num_cpus), 0);
        assert_eq!(offset_of!(ShmBootInfo, exec_type), 4);
        assert_eq!(offset_of!(ShmBootInfo, mem_size), 8);

        assert_eq!(offset_of!(BridgeShm, c2i_lock), 18384);
        assert_eq!(offset_of!(BridgeShm, c2i_head), 18388);
        assert_eq!(offset_of!(BridgeShm, c2i_tail), 18392);

        assert_eq!(offset_of!(BridgeShm, i2c_lock), 34784);
        assert_eq!(offset_of!(BridgeShm, i2c_head), 34788);
        assert_eq!(offset_of!(BridgeShm, i2c_tail), 34792);
        assert_eq!(offset_of!(BridgeShm, i2c_entries), 34800);
    }
}
