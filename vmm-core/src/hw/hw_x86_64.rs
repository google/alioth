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

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use crate::sync::Mutex;

use crate::host::abi::{ARCH_AARCH64, ARCH_X86_64, HvArchFeature, HvArchHeader};
use crate::host::{MpState, RegEntry, RegId, RegVal, VcpuConfig, VcpuId, VmmHostCore};
use crate::hw::{Board, Result};
use crate::loader::InitState;
use crate::mem::{AddrOpt, MemRange, MemRegion, MemRegionEntry, MemRegionType};

pub mod layout {
    pub const REAL_MODE_IVT_START: u64 = 0x0;

    pub const BIOS_DATA_AREA_START: u64 = 0x400;
    pub const BIOS_DATA_END: u64 = 0x500;

    pub const BOOT_GDT_START: u64 = 0x500;
    pub const BOOT_GDT_LIMIT: u64 = 0x100;
    pub const BOOT_IDT_START: u64 = 0x600;
    pub const BOOT_IDT_LIMIT: u64 = 0xa00;

    pub const LINUX_BOOT_PARAMS_START: u64 = 0x1000; // size: 4KiB
    pub const HVM_START_INFO_START: u64 = 0x1000; // size: 4KiB

    pub const KERNEL_CMD_LINE_START: u64 = 0x2000;
    pub const KERNEL_CMD_LINE_LIMIT: usize = 0x1000;

    pub const BOOT_PAGING_START: u64 = 0x3000;
    pub const BOOT_PAGING_LIMIT: u64 = 0x4000;

    pub const EBDA_START: u64 = 0x8_0000;
    pub const EBDA_END: u64 = 0xa_0000;

    pub const KERNEL_IMAGE_START: u64 = 0x100_0000; // 16 MiB

    /// Standard ARM64 `mach-virt` Guest RAM base (1 GiB).
    pub const ARM64_RAM_START: u64 = 0x4000_0000;

    pub const RAM_32_END: u64 = 0x8000_0000; // 2 GiB
    pub const RAM_32_SIZE: u64 = RAM_32_END; // 2 GiB

    pub const MMIO_32_START: u64 = 0x8000_0000; // 2 GiB
    pub const MMIO_32_END: u64 = 0xe000_0000; // 3.5 GiB

    pub const PCIE_CONFIG_START: u64 = 0xe000_0000; // 3.5 GiB
    pub const PCIE_CONFIG_END: u64 = 0xf000_0000; // 3.75 GiB, size = 256 MiB

    pub const IOAPIC_START: u64 = 0xfec0_0000;
    pub const APIC_START: u64 = 0xfee0_0000;

    pub const MEM_64_START: u64 = 0x1_0000_0000; // 4GiB

    pub const PAGE_SIZE: u64 = 0x1000; // 4KiB
}

pub mod msr {
    use bitflags::bitflags;

    // Intel Vol.4, Table 2-2.
    pub const IA32_EFER: u32 = 0xc000_0080;
    pub const IA32_STAR: u32 = 0xc000_0081;
    pub const IA32_LSTAR: u32 = 0xc000_0082;
    pub const IA32_CSTAR: u32 = 0xc000_0083;
    pub const IA32_FMASK: u32 = 0xc000_0084;
    pub const IA32_FS_BASE: u32 = 0xc000_0100;
    pub const IA32_GS_BASE: u32 = 0xc000_0101;
    pub const IA32_KERNEL_GS_BASE: u32 = 0xc000_0102;
    pub const IA32_TSC_AUX: u32 = 0xc000_0103;

    bitflags! {
        #[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub struct Efer: u32 {
            /// SYSCALL enable
            const SCE = 1 << 0;
            /// IA-32e mode enable
            const LME = 1 << 8;
            /// IA-32e mode active
            const LMA = 1 << 10;
            /// Execute disable bit enable
            const NXE = 1 << 11;
        }
    }
}

pub mod paging {
    use bitflags::bitflags;

    bitflags! {
        #[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub struct Entry: u32 {
            /// Present
            const P = 1 << 0;
            /// Read/write
            const RW = 1 << 1;
            /// User/supervisor
            const US = 1 << 2;
            /// Page-level write-through
            const PWT = 1 << 3;
            /// Page-level cache disable
            const PCD = 1 << 4;
            /// Accessed
            const A = 1 << 5;
            /// Dirty
            const D = 1 << 6;
            /// Page size
            const PS = 1 << 7;
            /// Global
            const G = 1 << 8;
        }
    }
}

pub mod reg {
    use bitfield::bitfield;
    use bitflags::bitflags;

    bitflags! {
        #[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub struct Rflags: u32 {
            /// CarryCarry flag
            const CF = 1 << 0;
            /// CarryReserved
            const RESERVED_1 = 1 << 1;
            /// CarryParity flag
            const PF = 1 << 2;
            /// CarryAuxiliary Carry flag
            const AF = 1 << 4;
            /// CarryZero flag
            const ZF = 1 << 6;
            /// CarrySign flag
            const SF = 1 << 7;
            /// CarryTrap flag
            const TF = 1 << 8;
            /// CarryInterrupt enable flag
            const IF = 1 << 9;
            /// CarryDirection flag
            const DF = 1 << 10;
            /// CarryOverflow flag
            const OF = 1 << 11;
            /// CarryI/O privilege level
            const IOPL = 1 << 13;
            /// CarryNested task flag
            const NT = 1 << 14;
            /// CarryResume flag
            const RF = 1 << 16;
            /// CarryVirtual 8086 mode flag
            const VM = 1 << 17;
            /// CarryAlignment Check
            const AC = 1 << 18;
            /// CarryVirtual interrupt flag
            const VIF = 1 << 19;
            /// CarryVirtual interrupt pending
            const VIP = 1 << 20;
            /// CarryIdentification flag
            const ID = 1 << 21;
        }
    }

    bitflags! {
        #[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub struct Cr0: u32 {
            /// CarryProtected Mode Enable
            const PE = 1 << 0;
            /// CarryMonitor co-processor
            const MP = 1 << 1;
            /// CarryEmulation
            const EM = 1 << 2;
            /// CarryTask switched
            const TS = 1 << 3;
            /// CarryExtension type
            const ET = 1 << 4;
            /// CarryNumeric error
            const NE = 1 << 5;
            /// CarryWrite protect
            const WP = 1 << 16;
            /// CarryAlignment mask
            const AM = 1 << 18;
            /// CarryNot-write through
            const NW = 1 << 29;
            /// CarryCache disable
            const CD = 1 << 30;
            /// CarryPaging
            const PG = 1 << 31;
        }
    }

    bitflags! {
        #[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub struct Cr3: u64 {
            /// CarryPage-level write-through
            const PWT = 1 << 3;
            /// CarryPage-level Cache disable
            const PCD = 1 << 4;
        }
    }

    bitflags! {
        #[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub struct Cr4: u32 {
            /// CarryVirtual 8086 Mode Extensions
            const VME = 1 << 0;
            /// CarryProtected-mode Virtual Interrupts
            const PVI = 1 << 1;
            /// CarryTime Stamp Disable
            const TSD = 1 << 2;
            /// CarryDebugging Extensions
            const DE = 1 << 3;
            /// CarryPage Size Extension
            const PSE = 1 << 4;
            /// CarryPhysical Address Extension
            const PAE = 1 << 5;
            /// CarryMachine Check Exception
            const MCE = 1 << 6;
            /// CarryPage Global Enabled
            const PGE = 1 << 7;
            /// CarryPerformance-Monitoring Counter enable
            const PCE = 1 << 8;
            /// CarryOperating system support for FXSAVE and FXRSTOR instructions
            const OSFXSR = 1 << 9;
            /// CarryOperating System Support for Unmasked SIMD Floating-Point Exceptions
            const OSXMMEXCPT = 1 << 10;
            /// CarryUser-Mode Instruction Prevention
            const UMIP = 1 << 11;
            /// Carry57-Bit Linear Addresses
            const LA57 = 1 << 12;
            /// CarryVirtual Machine Extensions Enable
            const VMXE = 1 << 13;
            /// CarrySafer Mode Extensions Enable
            const SMXE = 1 << 14;
            /// CarryFSGSBASE Enable
            const FSGSBASE = 1 << 16;
            /// CarryPCID Enable
            const PCIDE = 1 << 17;
            /// CarryXSAVE and Processor Extended States Enable
            const OSXSAVE = 1 << 18;
            /// CarryKey Locker Enable
            const KL = 1 << 19;
            /// CarrySupervisor Mode Execution Protection Enable
            const SMEP = 1 << 20;
            /// CarrySupervisor Mode Access Prevention Enable
            const SMAP = 1 << 21;
            /// CarryProtection Key Enable
            const PKE = 1 << 22;
            /// CarryControl-flow Enforcement Technology
            const CET = 1 << 23;
            /// CarryEnable Protection Keys for Supervisor-Mode Pages
            const PKS = 1 << 24;
            /// CarryUser Interrupts Enable
            const UINTR = 1 << 25;
        }
    }

    bitfield! {
        /// Guest segment register access right.
        ///
        /// See Intel Architecture Software Developer's Manual, Vol.3, Table 24-2.
        #[derive(Copy, Clone, Default, PartialEq, Eq, Hash)]
        pub struct SegAccess(u32);
        impl Debug;
        pub seg_type, _ : 3, 0;
        pub s_code_data, _ : 4;
        pub priv_level, _ : 6, 5;
        pub present, _ : 7;
        pub available, _ : 12;
        pub l_64bit, _ : 13;
        pub db_size_32, _: 14;
        pub granularity, _: 15;
        pub unusable, _: 16;
    }
}

use layout::{ARM64_RAM_START, BIOS_DATA_END, EBDA_END, EBDA_START, MEM_64_START, RAM_32_SIZE};

pub struct ArchBoard {
    pub hdr: HvArchHeader,
    pub features: Vec<HvArchFeature>,
    guest_msrs: Mutex<Vec<(VcpuId, u32, u64)>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EmulatedMsrKind {
    /// Tracked read/write in per-vCPU `guest_msrs` (default value when unset).
    TrackedRw(u64),
    /// Read-as-zero, writes inject `#GP(0)`.
    ReadOnlyZero,
    /// Read-as-zero, writes ignored cleanly.
    RazWi,
}

fn classify_emulated_msr(msr_idx: u32) -> Option<EmulatedMsrKind> {
    match msr_idx {
        0x17 | 0xfe | 0x10a => Some(EmulatedMsrKind::ReadOnlyZero),
        0x1a0 => Some(EmulatedMsrKind::TrackedRw(1)),
        0x10
        | 0x3a
        | 0x3b
        | 0x48
        | 0xc1..=0xc8
        | 0x174..=0x176
        | 0x186..=0x18d
        | 0x1b0
        | 0x1d9
        | 0x1fc
        | 0x200..=0x2ff
        | 0x309..=0x30b
        | 0x38d..=0x391
        | 0xc000_0081..=0xc000_0084
        | 0xc000_0100..=0xc000_0103 => Some(EmulatedMsrKind::TrackedRw(0)),
        // Speculation prediction / flush commands, BIOS sig, SMM/platform info, APERF/MPERF, MCE
        0x49 | 0x4b | 0x4e | 0x8b | 0x9b | 0xce | 0xe7 | 0xe8 | 0x10b | 0x179..=0x17c
        | 0x400..=0x47f => Some(EmulatedMsrKind::RazWi),
        // AMD performance counters, SYSCFG, HWCR, TOP_MEM, MMIO_CONF, VM_CR, OSVW, LS/IC/DE CFGs
        0xc001_0000..=0xc001_0007 | 0xc001_0010 | 0xc001_0015 | 0xc001_0200..=0xc001_024f => {
            Some(EmulatedMsrKind::TrackedRw(0))
        }
        0xc001_001a | 0xc001_001d | 0xc001_001f | 0xc001_0058 | 0xc001_0114
        | 0xc001_0140..=0xc001_0143 | 0xc001_1020..=0xc001_102f => Some(EmulatedMsrKind::RazWi),
        _ => None,
    }
}

impl ArchBoard {
    pub fn new(hv: &dyn VmmHostCore) -> Result<Self> {
        let mut hdr = HvArchHeader::default();
        let mut features = vec![HvArchFeature::default(); 256];
        let count = hv.arch_caps(&mut hdr, &mut features)?;
        features.truncate(count);
        if hdr.guest_arch == 0 || hdr.guest_arch == ARCH_X86_64 {
            for feat in &mut features {
                let (func, _idx, eax, ebx, mut ecx, edx) = feat.x86_cpuid();
                if func == 0x1 {
                    ecx |= (1 << 24) | (1 << 31);
                    feat.set_x86_regs(eax, ebx, ecx, edx);
                }
            }
        }
        Ok(Self {
            hdr,
            features,
            guest_msrs: Mutex::new(Vec::new()),
        })
    }

    pub fn lookup_cpuid(&self, vcpu: VcpuId, func: u32, index: u32) -> (u32, u32, u32, u32) {
        for feat in &self.features {
            let (f_func, f_idx, eax, mut ebx, ecx, mut edx) = feat.x86_cpuid();
            if f_func == func && (f_idx.is_none() || f_idx == Some(index)) {
                if func == 0x1 {
                    ebx = (ebx & 0x00ff_ffff) | (vcpu << 24);
                } else if func == 0xb {
                    edx = vcpu;
                }
                return (eax, ebx, ecx, edx);
            }
        }
        (0, 0, 0, 0)
    }

    pub fn try_read_msr(&self, vcpu: VcpuId, msr_idx: u32) -> Option<u64> {
        let kind = classify_emulated_msr(msr_idx)?;
        match kind {
            EmulatedMsrKind::ReadOnlyZero | EmulatedMsrKind::RazWi => Some(0),
            EmulatedMsrKind::TrackedRw(default) => {
                let msrs = self.guest_msrs.lock();
                Some(
                    msrs.iter()
                        .find(|&&(id, idx, _)| id == vcpu && idx == msr_idx)
                        .map_or(default, |&(_, _, val)| val),
                )
            }
        }
    }

    pub fn try_write_msr(&self, vcpu: VcpuId, msr_idx: u32, val: u64) -> bool {
        const MAX_TRACKED_MSRS: usize = 256;
        let Some(kind) = classify_emulated_msr(msr_idx) else {
            return false;
        };
        match kind {
            EmulatedMsrKind::ReadOnlyZero => false,
            EmulatedMsrKind::RazWi => true,
            EmulatedMsrKind::TrackedRw(_) => {
                let mut msrs = self.guest_msrs.lock();
                if let Some(entry) = msrs
                    .iter_mut()
                    .find(|(id, idx, _)| *id == vcpu && *idx == msr_idx)
                {
                    entry.2 = val;
                } else if msrs.len() < MAX_TRACKED_MSRS {
                    msrs.push((vcpu, msr_idx, val));
                }
                true
            }
        }
    }

    pub fn read_msr(&self, vcpu: VcpuId, msr_idx: u32) -> u64 {
        self.try_read_msr(vcpu, msr_idx).unwrap_or(0)
    }

    pub fn write_msr(&self, vcpu: VcpuId, msr_idx: u32, val: u64) {
        let _ = self.try_write_msr(vcpu, msr_idx, val);
    }

    pub fn reset(&self) {
        self.guest_msrs.lock().clear();
    }
}

impl Board {
    pub fn init_boot_vcpu(&self, id: VcpuId, init_state: &InitState) -> Result<()> {
        let total = 1
            + init_state.sregs.len()
            + init_state.seg_regs.len()
            + init_state.dt_regs.len()
            + init_state.regs.len()
            + init_state.arch_regs.len();
        let mut batch = Vec::with_capacity(total);
        batch.push(RegEntry::from_pair(
            RegId::MpState,
            RegVal::MpState(MpState::Runnable),
        ));
        for &(r, v) in &init_state.sregs {
            batch.push(RegEntry::from_pair(RegId::SReg(r), RegVal::Scalar(v)));
        }
        for &(r, v) in &init_state.seg_regs {
            batch.push(RegEntry::from_pair(RegId::SegReg(r), RegVal::Seg(v)));
        }
        for &(r, v) in &init_state.dt_regs {
            batch.push(RegEntry::from_pair(RegId::DtReg(r), RegVal::Dt(v)));
        }
        for &(r, v) in &init_state.regs {
            batch.push(RegEntry::from_pair(RegId::Gpr(r), RegVal::Scalar(v)));
        }
        batch.extend_from_slice(&init_state.arch_regs);
        self.hv.vcpu_set_regs(id, &batch)?;
        Ok(())
    }

    pub fn init_vcpu(&self, id: VcpuId) -> Result<()> {
        let mut features = self.arch.features.clone();
        if self.config.guest_arch != ARCH_AARCH64 {
            for feat in &mut features {
                let (func, _idx, eax, mut ebx, ecx, mut edx) = feat.x86_cpuid();
                if func == 0x1 {
                    ebx = (ebx & 0x00ff_ffff) | (id << 24);
                    feat.set_x86_regs(eax, ebx, ecx, edx);
                } else if func == 0xb {
                    edx = id;
                    feat.set_x86_regs(eax, ebx, ecx, edx);
                }
            }
        }
        let cfg = VcpuConfig {
            guest_arch: self.config.guest_arch,
            flags: 0,
            cpu_hw_id: id as u64,
            features: &features,
        };
        self.hv.vcpu_configure(id, &cfg)?;
        if id > 0 {
            self.hv.vcpu_set_regs(
                id,
                &[RegEntry::from_pair(
                    RegId::MpState,
                    RegVal::MpState(MpState::Uninitialized),
                )],
            )?;
        }
        Ok(())
    }

    pub fn create_ram(&self) -> Result<()> {
        let config = &self.config;
        let memory = &self.memory;

        if config.guest_arch == ARCH_AARCH64 {
            let pages = memory.alloc_anon_mem(config.mem_size)?;
            let region = MemRegion::with_mapped(pages, MemRegionType::Ram);
            memory.add_region(AddrOpt::Fixed(ARM64_RAM_START), Arc::new(region))?;
            return Ok(());
        }

        let low_mem_size = core::cmp::min(config.mem_size, RAM_32_SIZE);
        let pages_low = memory.alloc_anon_mem(low_mem_size)?;
        let region_low = MemRegion {
            size: low_mem_size,
            ranges: vec![MemRange::Mapped(pages_low)],
            entries: vec![
                MemRegionEntry {
                    size: BIOS_DATA_END,
                    type_: MemRegionType::Reserved,
                },
                MemRegionEntry {
                    size: EBDA_START - BIOS_DATA_END,
                    type_: MemRegionType::Ram,
                },
                MemRegionEntry {
                    size: EBDA_END - EBDA_START,
                    type_: MemRegionType::Acpi,
                },
                MemRegionEntry {
                    size: low_mem_size - EBDA_END,
                    type_: MemRegionType::Ram,
                },
            ],
            callbacks: Mutex::new(vec![]),
        };
        memory.add_region(AddrOpt::Fixed(0), Arc::new(region_low))?;
        if config.mem_size > RAM_32_SIZE {
            let mem_hi = memory.alloc_anon_mem(config.mem_size - RAM_32_SIZE)?;
            let region_hi = MemRegion::with_mapped(mem_hi, MemRegionType::Ram);
            memory.add_region(AddrOpt::Fixed(MEM_64_START), Arc::new(region_hi))?;
        }
        Ok(())
    }
}
