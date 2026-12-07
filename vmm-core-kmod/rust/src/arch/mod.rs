// SPDX-License-Identifier: GPL-2.0
// Vendor-neutral Ring-0 hardware virtualization facade (AMD SVM primary, Intel VMX stub).

pub mod svm;
pub mod vmx;

use alloc::boxed::Box;
use alloc::vec::Vec;

use vmm_core::host::abi::VcpuCommPage;
use vmm_core::host::{HvArchFeature, HvError, HvResult, RegEntry};

use crate::kapi::try_box;
use crate::lapic::VcpuLapic;
use crate::stage2::{Stage2Format, Stage2Mmu};

/// Decoded outcome of a single guest entry (`VMRUN` / `VMLAUNCH`).
pub enum FastExit {
    /// Physical host interrupt / timer preemption arrived (`VMEXIT_INTR` / `NMI` / pre-entry abort).
    HostIntr,
    /// Guest executed `HLT` (`RIP` already advanced past `HLT`).
    Hlt,
    /// Guest executed `CPUID` (already answered in-place from per-vCPU `cpuids`).
    Cpuid,
    /// Guest executed scalar `IN` or `OUT` (`comm` already populated with `VmExit::Io`).
    Pio {
        port: u16,
        write: Option<u32>,
        size: u8,
        insn_len: u8,
    },
    /// Guest triggered a Stage-2 Nested Page Fault (`comm` populated with `VmExit::MmioFault`).
    MmioFault { gpa: u64, is_write: bool },
    /// Guest executed `RDMSR` on a non-EFER/PAT MSR (`RIP` not yet advanced).
    MsrRead { msr: u32, insn_len: u8 },
    /// Guest executed `WRMSR` on a non-EFER/PAT MSR (`RIP` not yet advanced).
    MsrWrite { msr: u32, val: u64, insn_len: u8 },
    /// Guest triple-faulted (`VMEXIT_SHUTDOWN`).
    Shutdown,
    /// Handled completely inside the arch backend (`EFER`, `PAT`, `#UD`, `VINTR`).
    EmulateHandled,
    /// Guest updated `XCR0` (`XSETBV`) or `MSR_TSC_AUX`; reload hoisted FPU/`TSC_AUX`.
    ReloadGuestFpu,
    /// CPU virt ownership was lost or a VMX VMCS needs cross-CPU detach outside BH/FPU lock.
    YieldFpu,
}

pub enum ArchSharedTables {
    Svm(svm::SvmSharedTables),
    Vmx(vmx::VmxSharedTables),
}

impl ArchSharedTables {
    pub fn new() -> HvResult<Self> {
        if svm::is_supported() {
            Ok(Self::Svm(svm::SvmSharedTables::new()?))
        } else if vmx::is_supported() {
            Ok(Self::Vmx(vmx::VmxSharedTables::new()?))
        } else {
            Err(HvError::Unsupported)
        }
    }

    pub fn stage2_format(&self) -> Stage2Format {
        match self {
            Self::Svm(_) => Stage2Format::Npt,
            Self::Vmx(_) => Stage2Format::Ept,
        }
    }
}

pub enum ArchVcpu {
    Svm(Box<svm::SvmVcpu>),
    Vmx(Box<vmx::VmxVcpu>),
}

impl ArchVcpu {
    #[inline(never)]
    fn new_svm(t: &svm::SvmSharedTables, npt_root_pa: u64) -> HvResult<Self> {
        let v = try_box(svm::SvmVcpu::new(t, npt_root_pa)?).map_err(|_| HvError::NoMemory)?;
        Ok(Self::Svm(v))
    }

    #[inline(never)]
    fn new_vmx(t: &vmx::VmxSharedTables, eptp: u64) -> HvResult<Self> {
        let v = try_box(vmx::VmxVcpu::new(t, eptp)?).map_err(|_| HvError::NoMemory)?;
        Ok(Self::Vmx(v))
    }

    #[inline(never)]
    pub fn new(shared: &ArchSharedTables, npt_root_pa: u64) -> HvResult<Self> {
        match shared {
            ArchSharedTables::Svm(t) => Self::new_svm(t, npt_root_pa),
            ArchSharedTables::Vmx(t) => Self::new_vmx(t, npt_root_pa),
        }
    }

    pub fn configure_vcpu(&mut self, cpuids: &mut Vec<HvArchFeature>) -> HvResult<()> {
        match self {
            Self::Svm(v) => v.configure_vcpu(cpuids),
            Self::Vmx(v) => v.configure_vcpu(cpuids),
        }
    }

    #[inline]
    pub fn prepare_cpu(&self) {
        if let Self::Vmx(v) = self {
            v.prepare_cpu();
        }
    }

    pub fn guest_fpu_params(&self) -> (*mut u8, u64, u64) {
        match self {
            Self::Svm(v) => v.guest_fpu_params(),
            Self::Vmx(v) => v.guest_fpu_params(),
        }
    }

    pub fn get_regs(&self, lapic: &VcpuLapic, regs: &mut [RegEntry]) -> HvResult<()> {
        match self {
            Self::Svm(v) => v.get_regs(lapic, regs),
            Self::Vmx(v) => v.get_regs(lapic, regs),
        }
    }

    pub fn set_regs(&mut self, lapic: &VcpuLapic, regs: &[RegEntry]) -> HvResult<()> {
        match self {
            Self::Svm(v) => v.set_regs(lapic, regs),
            Self::Vmx(v) => v.set_regs(lapic, regs),
        }
    }

    pub fn apply_sipi(&mut self, start_page: u8, npt_root_pa: u64) {
        match self {
            Self::Svm(v) => v.apply_sipi(start_page, npt_root_pa),
            Self::Vmx(v) => v.apply_sipi(start_page, npt_root_pa),
        }
    }

    pub fn advance_rip(&mut self, bytes: u8) {
        match self {
            Self::Svm(v) => v.advance_rip(bytes),
            Self::Vmx(v) => v.advance_rip(bytes),
        }
    }

    pub fn complete_pio(&mut self, is_in: bool, size: u8, data: u32, insn_len: u8) {
        match self {
            Self::Svm(v) => v.complete_pio(is_in, size, data, insn_len),
            Self::Vmx(v) => v.complete_pio(is_in, size, data, insn_len),
        }
    }

    pub fn complete_rdmsr(&mut self, val: u64, insn_len: u8) {
        match self {
            Self::Svm(v) => v.complete_rdmsr(val, insn_len),
            Self::Vmx(v) => v.complete_rdmsr(val, insn_len),
        }
    }

    pub fn inject_gp0(&mut self) {
        match self {
            Self::Svm(v) => v.inject_gp0(),
            Self::Vmx(v) => v.inject_gp0(),
        }
    }

    pub fn inject_exception(&mut self, vector: u8, error_code: Option<u32>) {
        match self {
            Self::Svm(v) => v.inject_exception(vector, error_code),
            Self::Vmx(v) => v.inject_exception(vector, error_code),
        }
    }

    pub fn sync_to_comm(&self, comm: &mut VcpuCommPage) {
        match self {
            Self::Svm(v) => v.sync_to_comm(comm),
            Self::Vmx(v) => v.sync_to_comm(comm),
        }
    }

    pub fn flush_comm_regs(&mut self, comm: &mut VcpuCommPage) {
        match self {
            Self::Svm(v) => v.flush_comm_regs(comm),
            Self::Vmx(v) => v.flush_comm_regs(comm),
        }
    }

    pub fn enter_guest(
        &mut self,
        lapic: &VcpuLapic,
        stage2: &Stage2Mmu,
        comm: &mut VcpuCommPage,
    ) -> HvResult<FastExit> {
        match self {
            Self::Svm(v) => v.enter_guest(lapic, stage2, comm),
            Self::Vmx(v) => v.enter_guest(lapic, stage2, comm),
        }
    }
}
