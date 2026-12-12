// Vendor-neutral Ring-0 hardware virtualization facade (AMD SVM + Intel VMX).

pub mod svm;
pub mod vmx;

use vmm_core::host::abi::VcpuCommPage;
use vmm_core::host::{HvArchFeature, HvError, HvResult, RegEntry, VcpuConfig};

use crate::uspace::process::Thread;

use super::lapic::VcpuLapic;
use super::stage2::{Stage2Format, Stage2Mmu};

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
    /// Guest executed string `OUTS` / `REP OUTS`.
    PioStringOut {
        port: u16,
        size: u8,
        addr_size: u8,
        rep: bool,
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
    /// Handled completely inside the arch backend (`EFER`, `PAT`, `XSETBV`, `VINTR`, `#UD`).
    EmulateHandled,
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

#[derive(Clone, Copy)]
pub struct StringPioRegs {
    pub cr0: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub efer: u64,
    pub rflags: u64,
    pub rsi: u64,
    pub rcx: u64,
    pub ds_base: u64,
}

#[allow(clippy::large_enum_variant)]
pub enum ArchVcpu {
    Svm(svm::SvmVcpu),
    Vmx(vmx::VmxVcpu),
}

impl ArchVcpu {
    pub fn new(shared: &ArchSharedTables, npt_root_pa: u64) -> HvResult<Self> {
        match shared {
            ArchSharedTables::Svm(t) => Ok(Self::Svm(svm::SvmVcpu::new(t, npt_root_pa)?)),
            ArchSharedTables::Vmx(t) => Ok(Self::Vmx(vmx::VmxVcpu::new(t, npt_root_pa)?)),
        }
    }

    pub fn guest_xcr0(&self) -> u64 {
        match self {
            Self::Svm(v) => v.guest_xcr0(),
            Self::Vmx(v) => v.guest_xcr0(),
        }
    }

    pub fn configure_vcpu(&mut self, cfg: &VcpuConfig<'_>) -> HvResult<()> {
        match self {
            Self::Svm(v) => v.configure_vcpu(cfg),
            Self::Vmx(v) => v.configure_vcpu(cfg),
        }
    }

    pub fn get_regs(&mut self, lapic: &VcpuLapic, regs: &mut [RegEntry]) -> HvResult<()> {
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

    pub fn inject_pf(&mut self, fault_gva: u64, error_code: u32) {
        match self {
            Self::Svm(v) => v.inject_pf(fault_gva, error_code),
            Self::Vmx(v) => v.inject_pf(fault_gva, error_code),
        }
    }

    pub fn string_pio_regs(&mut self) -> StringPioRegs {
        match self {
            Self::Svm(v) => v.string_pio_regs(),
            Self::Vmx(v) => v.string_pio_regs(),
        }
    }

    pub fn finish_string_pio(&mut self, rsi: u64, rcx: u64, insn_len: u8) {
        match self {
            Self::Svm(v) => v.finish_string_pio(rsi, rcx, insn_len),
            Self::Vmx(v) => v.finish_string_pio(rsi, rcx, insn_len),
        }
    }

    pub fn set_string_pio_progress(&mut self, rsi: u64, rcx: u64) {
        match self {
            Self::Svm(v) => v.set_string_pio_progress(rsi, rcx),
            Self::Vmx(v) => v.set_string_pio_progress(rsi, rcx),
        }
    }

    pub fn sync_to_comm(&mut self, comm: &mut VcpuCommPage) {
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

    pub fn on_schedule_out(&mut self) {
        match self {
            Self::Svm(v) => v.on_schedule_out(),
            Self::Vmx(v) => v.on_schedule_out(),
        }
    }

    pub fn enter_guest(
        &mut self,
        thread: &Thread,
        lapic: &VcpuLapic,
        stage2: &Stage2Mmu,
        comm: &mut VcpuCommPage,
    ) -> HvResult<FastExit> {
        match self {
            Self::Svm(v) => v.enter_guest(thread, lapic, stage2, comm),
            Self::Vmx(v) => v.enter_guest(thread, lapic, stage2, comm),
        }
    }
}

pub(crate) fn validate_xsetbv(cpl: u8, cr4: u64, index: u32, val: u64, allow_mask: u64) -> bool {
    cpl == 0
        && (cr4 & (1 << 18)) != 0
        && index == 0
        && (val & 1) != 0
        && (val & !allow_mask) == 0
        && (val & 0x6) != 0x4
        && ((val & 0xe0) == 0 || (val & 0xe6) == 0xe6)
}

fn active_xsave_size(cpuids: &[HvArchFeature], guest_xcr0: u64, compacted: bool) -> u32 {
    let mut sz = 576u32;
    if (guest_xcr0 & !0x3) == 0 {
        return sz;
    }
    for bit in 2..32u32 {
        if (guest_xcr0 & (1u64 << bit)) == 0 {
            continue;
        }
        for sub in cpuids {
            let (sf, si, s_size, s_off, s_ecx, _) = sub.x86_cpuid();
            if sf == 0xd && si == Some(bit) {
                if compacted {
                    if (s_ecx & 0x2) != 0 {
                        sz = (sz + 63) & !63;
                    }
                    sz = sz.saturating_add(s_size);
                } else {
                    let end = s_off.saturating_add(s_size);
                    if end > sz {
                        sz = end;
                    }
                }
                break;
            }
        }
    }
    sz
}

pub(crate) fn lookup_cpuid(
    cpuids: &[HvArchFeature],
    cr4: u64,
    guest_xcr0: u64,
    func: u32,
    index: u32,
) -> (u32, u32, u32, u32) {
    for c in cpuids {
        let (c_func, c_idx, eax, mut ebx, mut ecx, edx) = c.x86_cpuid();
        if c_func == func && (c_idx.is_none() || c_idx == Some(index)) {
            if func == 0x1 && (ecx & (1 << 26)) != 0 {
                let osxsave = ((cr4 >> 18) & 1) as u32;
                ecx = (ecx & !(1 << 27)) | (osxsave << 27);
            } else if func == 0x7 && index == 0 && (ecx & (1 << 3)) != 0 {
                let ospke = ((cr4 >> 22) & 1) as u32;
                ecx = (ecx & !(1 << 4)) | (ospke << 4);
            } else if func == 0xd && index == 0 {
                ebx = active_xsave_size(cpuids, guest_xcr0, false);
            } else if func == 0xd && index == 1 && (eax & 0x2) != 0 {
                ebx = active_xsave_size(cpuids, guest_xcr0, true);
            }
            return (eax, ebx, ecx, edx);
        }
    }
    (0, 0, 0, 0)
}

/// # Safety
/// Caller must ensure `index == 0` and `val` is a valid host-supported `XCR0` bitmask.
#[inline]
pub unsafe fn xsetbv_raw(index: u32, val: u64) {
    let eax = val as u32;
    let edx = (val >> 32) as u32;
    unsafe {
        core::arch::asm!(
            "xsetbv",
            in("ecx") index,
            in("eax") eax,
            in("edx") edx,
            options(nomem, nostack, preserves_flags)
        );
    }
}
