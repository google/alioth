// Intel VT-x (VMX + EPT + VPID + Unrestricted Guest) Ring-0 hardware virtualization backend
// for Motor OS.

use alloc::vec::Vec;
use core::arch::naked_asm;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use vmm_core::host::abi::{
    SegRegAbi, VcpuCommPage, VmEntryAbi, VmExitAbi, GPR_R10, GPR_R11, GPR_R12, GPR_R13, GPR_R14,
    GPR_R15, GPR_R8, GPR_R9, GPR_RAX, GPR_RBP, GPR_RBX, GPR_RCX, GPR_RDI, GPR_RDX, GPR_RSI,
    GPR_RSP, SEG_BASE_DS, SEG_BASE_ES, SEG_BASE_FS, SEG_BASE_GS, SEG_BASE_SS, SYNC_GPRS,
    SYNC_PC_PSTATE, SYNC_SYSREGS,
};
use vmm_core::host::{
    DtReg, DtRegVal, HvArchFeature, HvError, HvResult, Reg, RegEntry, RegId, RegVal, SReg, SegReg,
    SegRegVal, VcpuConfig, VmEntry, VmExit,
};
use vmm_core::hw::reg::SegAccess;

use crate::arch::{current_cpu, rdmsr, wrmsr};
use crate::config::MAX_CPUS;
use crate::mm::phys::{phys_allocate_frameless, phys_deallocate_frameless};
use crate::mm::{zero_page, AllocationClass, PageType, PAGING_DIRECT_MAP_OFFSET};
use crate::uspace::process::Thread;

use super::{xsetbv_raw, FastExit, StringPioRegs};
use crate::vmm::lapic::VcpuLapic;
use crate::vmm::stage2::Stage2Mmu;

const MSR_IA32_TSC: u32 = 0x0000_0010;
const MSR_IA32_FEATURE_CONTROL: u32 = 0x0000_003a;
const MSR_IA32_TSC_ADJUST: u32 = 0x0000_003b;
const MSR_SYSENTER_CS: u32 = 0x0000_0174;
const MSR_SYSENTER_ESP: u32 = 0x0000_0175;
const MSR_SYSENTER_EIP: u32 = 0x0000_0176;
const MSR_PAT: u32 = 0x0000_0277;

const MSR_IA32_VMX_BASIC: u32 = 0x0000_0480;
const MSR_IA32_VMX_PINBASED_CTLS: u32 = 0x0000_0481;
const MSR_IA32_VMX_PROCBASED_CTLS: u32 = 0x0000_0482;
const MSR_IA32_VMX_EXIT_CTLS: u32 = 0x0000_0483;
const MSR_IA32_VMX_ENTRY_CTLS: u32 = 0x0000_0484;
const MSR_IA32_VMX_CR0_FIXED0: u32 = 0x0000_0486;
const MSR_IA32_VMX_CR0_FIXED1: u32 = 0x0000_0487;
const MSR_IA32_VMX_CR4_FIXED0: u32 = 0x0000_0488;
const MSR_IA32_VMX_CR4_FIXED1: u32 = 0x0000_0489;
const MSR_IA32_VMX_PROCBASED_CTLS2: u32 = 0x0000_048b;
const MSR_IA32_VMX_EPT_VPID_CAP: u32 = 0x0000_048c;
const MSR_IA32_VMX_TRUE_PINBASED_CTLS: u32 = 0x0000_048d;
const MSR_IA32_VMX_TRUE_PROCBASED_CTLS: u32 = 0x0000_048e;
const MSR_IA32_VMX_TRUE_EXIT_CTLS: u32 = 0x0000_048f;
const MSR_IA32_VMX_TRUE_ENTRY_CTLS: u32 = 0x0000_0490;

const MSR_IA32_EFER: u32 = 0xc000_0080;
const MSR_STAR: u32 = 0xc000_0081;
const MSR_LSTAR: u32 = 0xc000_0082;
const MSR_CSTAR: u32 = 0xc000_0083;
const MSR_SFMASK: u32 = 0xc000_0084;
const MSR_FS_BASE: u32 = 0xc000_0100;
const MSR_GS_BASE: u32 = 0xc000_0101;
const MSR_KERNEL_GS_BASE: u32 = 0xc000_0102;
const MSR_TSC_AUX: u32 = 0xc000_0103;

const CR0_PE: u64 = 1 << 0;
const CR0_TS: u64 = 1 << 3;
const CR0_NW: u64 = 1 << 29;
const CR0_CD: u64 = 1 << 30;
const CR0_PG: u64 = 1 << 31;
const CR4_VMXE: u64 = 1 << 13;
const EFER_LME: u64 = 1 << 8;
const EFER_LMA: u64 = 1 << 10;
const DEFAULT_PAT: u64 = 0x0007_0406_0007_0406;
const HOST_XCR0: u64 = 0x7;

// Pin-based VM-execution controls
const PIN_BASED_EXT_INTR_MASK: u32 = 1 << 0;
const PIN_BASED_NMI_EXITING: u32 = 1 << 3;
const PIN_BASED_VIRTUAL_NMIS: u32 = 1 << 5;

// Primary processor-based VM-execution controls
const CPU_BASED_INTR_WINDOW: u32 = 1 << 2;
const CPU_BASED_TSC_OFFSETING: u32 = 1 << 3;
const CPU_BASED_HLT_EXITING: u32 = 1 << 7;
const CPU_BASED_MWAIT_EXITING: u32 = 1 << 10;
const CPU_BASED_CR8_LOAD_EXITING: u32 = 1 << 19;
const CPU_BASED_CR8_STORE_EXITING: u32 = 1 << 20;
const CPU_BASED_UNCOND_IO_EXITING: u32 = 1 << 24;
const CPU_BASED_USE_MSR_BITMAPS: u32 = 1 << 28;
const CPU_BASED_MONITOR_EXITING: u32 = 1 << 29;
const CPU_BASED_ACTIVATE_SECONDARY: u32 = 1 << 31;

// Secondary processor-based VM-execution controls
const SECONDARY_EXEC_ENABLE_EPT: u32 = 1 << 1;
const SECONDARY_EXEC_RDTSCP: u32 = 1 << 3;
const SECONDARY_EXEC_ENABLE_VPID: u32 = 1 << 5;
const SECONDARY_EXEC_UNRESTRICTED_GUEST: u32 = 1 << 7;
const SECONDARY_EXEC_ENABLE_INVPCID: u32 = 1 << 12;

// VM-exit controls
const VM_EXIT_HOST_ADDR_SPACE_SIZE: u32 = 1 << 9;
const VM_EXIT_SAVE_IA32_PAT: u32 = 1 << 18;
const VM_EXIT_LOAD_IA32_PAT: u32 = 1 << 19;
const VM_EXIT_SAVE_IA32_EFER: u32 = 1 << 20;
const VM_EXIT_LOAD_IA32_EFER: u32 = 1 << 21;

// VM-entry controls
const VM_ENTRY_IA32E_MODE: u32 = 1 << 9;
const VM_ENTRY_LOAD_IA32_PAT: u32 = 1 << 14;
const VM_ENTRY_LOAD_IA32_EFER: u32 = 1 << 15;

// VM-entry interrupt-information bits
const INTR_INFO_VALID: u32 = 1 << 31;
const INTR_INFO_DELIVER_ERR: u32 = 1 << 11;
const INTR_TYPE_EXT_INTR: u32 = 0 << 8;
const INTR_TYPE_NMI: u32 = 2 << 8;
const INTR_TYPE_HARD_EXC: u32 = 3 << 8;

// VMX basic exit reasons
const EXIT_REASON_EXCEPTION_NMI: u32 = 0;
const EXIT_REASON_EXTERNAL_INTERRUPT: u32 = 1;
const EXIT_REASON_TRIPLE_FAULT: u32 = 2;
const EXIT_REASON_INIT_SIGNAL: u32 = 3;
const EXIT_REASON_INTERRUPT_WINDOW: u32 = 7;
const EXIT_REASON_CPUID: u32 = 10;
const EXIT_REASON_HLT: u32 = 12;
const EXIT_REASON_INVD: u32 = 13;
const EXIT_REASON_VMCALL: u32 = 18;
const EXIT_REASON_VMCLEAR: u32 = 19;
const EXIT_REASON_VMLAUNCH: u32 = 20;
const EXIT_REASON_VMPTRLD: u32 = 21;
const EXIT_REASON_VMPTRST: u32 = 22;
const EXIT_REASON_VMREAD: u32 = 23;
const EXIT_REASON_VMRESUME: u32 = 24;
const EXIT_REASON_VMWRITE: u32 = 25;
const EXIT_REASON_VMOFF: u32 = 26;
const EXIT_REASON_VMON: u32 = 27;
const EXIT_REASON_CR_ACCESS: u32 = 28;
const EXIT_REASON_IO_INSTRUCTION: u32 = 30;
const EXIT_REASON_MSR_READ: u32 = 31;
const EXIT_REASON_MSR_WRITE: u32 = 32;
const EXIT_REASON_MWAIT_INSTRUCTION: u32 = 36;
const EXIT_REASON_MONITOR_INSTRUCTION: u32 = 39;
const EXIT_REASON_EPT_VIOLATION: u32 = 48;
const EXIT_REASON_EPT_MISCONFIG: u32 = 49;
const EXIT_REASON_INVEPT: u32 = 50;
const EXIT_REASON_INVVPID: u32 = 53;
const EXIT_REASON_WBINVD: u32 = 54;
const EXIT_REASON_XSETBV: u32 = 55;

// VMCS field encodings
const VMCS_VPID: u32 = 0x0000;
const VMCS_GUEST_ES_SEL: u32 = 0x0800;
const VMCS_GUEST_CS_SEL: u32 = 0x0802;
const VMCS_GUEST_SS_SEL: u32 = 0x0804;
const VMCS_GUEST_DS_SEL: u32 = 0x0806;
const VMCS_GUEST_FS_SEL: u32 = 0x0808;
const VMCS_GUEST_GS_SEL: u32 = 0x080a;
const VMCS_GUEST_LDTR_SEL: u32 = 0x080c;
const VMCS_GUEST_TR_SEL: u32 = 0x080e;

const VMCS_HOST_ES_SEL: u32 = 0x0c00;
const VMCS_HOST_CS_SEL: u32 = 0x0c02;
const VMCS_HOST_SS_SEL: u32 = 0x0c04;
const VMCS_HOST_DS_SEL: u32 = 0x0c06;
const VMCS_HOST_FS_SEL: u32 = 0x0c08;
const VMCS_HOST_GS_SEL: u32 = 0x0c0a;
const VMCS_HOST_TR_SEL: u32 = 0x0c0c;

const VMCS_MSR_BITMAP: u32 = 0x2004;
const VMCS_TSC_OFFSET: u32 = 0x2010;
const VMCS_EPT_POINTER: u32 = 0x201a;
const VMCS_GUEST_PHYS_ADDR: u32 = 0x2400;
const VMCS_LINK_POINTER: u32 = 0x2800;
const VMCS_GUEST_IA32_PAT: u32 = 0x2804;
const VMCS_GUEST_IA32_EFER: u32 = 0x2806;
const VMCS_HOST_IA32_PAT: u32 = 0x2c00;
const VMCS_HOST_IA32_EFER: u32 = 0x2c02;

const VMCS_PIN_BASED_CTLS: u32 = 0x4000;
const VMCS_PROC_BASED_CTLS: u32 = 0x4002;
const VMCS_EXCEPTION_BITMAP: u32 = 0x4004;
const VMCS_PF_EC_MASK: u32 = 0x4006;
const VMCS_PF_EC_MATCH: u32 = 0x4008;
const VMCS_CR3_TARGET_COUNT: u32 = 0x400a;
const VMCS_VM_EXIT_CTLS: u32 = 0x400c;
const VMCS_EXIT_MSR_STORE_CNT: u32 = 0x400e;
const VMCS_EXIT_MSR_LOAD_CNT: u32 = 0x4010;
const VMCS_VM_ENTRY_CTLS: u32 = 0x4012;
const VMCS_ENTRY_MSR_LOAD_CNT: u32 = 0x4014;
const VMCS_ENTRY_INTR_INFO: u32 = 0x4016;
const VMCS_ENTRY_EXC_ERR: u32 = 0x4018;
const VMCS_ENTRY_INSN_LEN: u32 = 0x401a;
const VMCS_SECONDARY_CTLS: u32 = 0x401e;

const VMCS_VM_INSN_ERR: u32 = 0x4400;
const VMCS_EXIT_REASON: u32 = 0x4402;
const VMCS_EXIT_INTR_INFO: u32 = 0x4404;
const VMCS_EXIT_INTR_ERR: u32 = 0x4406;
const VMCS_IDT_VEC_INFO: u32 = 0x4408;
const VMCS_IDT_VEC_ERR: u32 = 0x440a;
const VMCS_EXIT_INSN_LEN: u32 = 0x440c;
const VMCS_EXIT_INSN_INFO: u32 = 0x440e;

const VMCS_GUEST_ES_LIMIT: u32 = 0x4800;
const VMCS_GUEST_CS_LIMIT: u32 = 0x4802;
const VMCS_GUEST_SS_LIMIT: u32 = 0x4804;
const VMCS_GUEST_DS_LIMIT: u32 = 0x4806;
const VMCS_GUEST_FS_LIMIT: u32 = 0x4808;
const VMCS_GUEST_GS_LIMIT: u32 = 0x480a;
const VMCS_GUEST_LDTR_LIMIT: u32 = 0x480c;
const VMCS_GUEST_TR_LIMIT: u32 = 0x480e;
const VMCS_GUEST_GDTR_LIMIT: u32 = 0x4810;
const VMCS_GUEST_IDTR_LIMIT: u32 = 0x4812;
const VMCS_GUEST_ES_AR: u32 = 0x4814;
const VMCS_GUEST_CS_AR: u32 = 0x4816;
const VMCS_GUEST_SS_AR: u32 = 0x4818;
const VMCS_GUEST_DS_AR: u32 = 0x481a;
const VMCS_GUEST_FS_AR: u32 = 0x481c;
const VMCS_GUEST_GS_AR: u32 = 0x481e;
const VMCS_GUEST_LDTR_AR: u32 = 0x4820;
const VMCS_GUEST_TR_AR: u32 = 0x4822;
const VMCS_GUEST_INTR_STATE: u32 = 0x4824;
const VMCS_GUEST_ACTIVITY_STATE: u32 = 0x4826;
const VMCS_GUEST_SYSENTER_CS: u32 = 0x482a;
const VMCS_HOST_SYSENTER_CS: u32 = 0x4c00;

const VMCS_CR0_GH_MASK: u32 = 0x6000;
const VMCS_CR4_GH_MASK: u32 = 0x6002;
const VMCS_CR0_READ_SHADOW: u32 = 0x6004;
const VMCS_CR4_READ_SHADOW: u32 = 0x6006;
const VMCS_EXIT_QUAL: u32 = 0x6400;
const VMCS_GUEST_LINEAR_ADDR: u32 = 0x640a;
const VMCS_GUEST_CR0: u32 = 0x6800;
const VMCS_GUEST_CR3: u32 = 0x6802;
const VMCS_GUEST_CR4: u32 = 0x6804;
const VMCS_GUEST_ES_BASE: u32 = 0x6806;
const VMCS_GUEST_CS_BASE: u32 = 0x6808;
const VMCS_GUEST_SS_BASE: u32 = 0x680a;
const VMCS_GUEST_DS_BASE: u32 = 0x680c;
const VMCS_GUEST_FS_BASE: u32 = 0x680e;
const VMCS_GUEST_GS_BASE: u32 = 0x6810;
const VMCS_GUEST_LDTR_BASE: u32 = 0x6812;
const VMCS_GUEST_TR_BASE: u32 = 0x6814;
const VMCS_GUEST_GDTR_BASE: u32 = 0x6816;
const VMCS_GUEST_IDTR_BASE: u32 = 0x6818;
const VMCS_GUEST_DR7: u32 = 0x681a;
const VMCS_GUEST_RSP: u32 = 0x681c;
const VMCS_GUEST_RIP: u32 = 0x681e;
const VMCS_GUEST_RFLAGS: u32 = 0x6820;
const VMCS_GUEST_PENDING_DBG: u32 = 0x6822;
const VMCS_GUEST_SYSENTER_ESP: u32 = 0x6824;
const VMCS_GUEST_SYSENTER_EIP: u32 = 0x6826;

const VMCS_HOST_CR0: u32 = 0x6c00;
const VMCS_HOST_CR3: u32 = 0x6c02;
const VMCS_HOST_CR4: u32 = 0x6c04;
const VMCS_HOST_FS_BASE: u32 = 0x6c06;
const VMCS_HOST_GS_BASE: u32 = 0x6c08;
const VMCS_HOST_TR_BASE: u32 = 0x6c0a;
const VMCS_HOST_GDTR_BASE: u32 = 0x6c0c;
const VMCS_HOST_IDTR_BASE: u32 = 0x6c0e;
const VMCS_HOST_SYSENTER_ESP: u32 = 0x6c10;
const VMCS_HOST_SYSENTER_EIP: u32 = 0x6c12;

// Dirty bits matching `vmm-core-kmod`
const DIRTY_INIT: u32 = 1 << 0;
const DIRTY_EPTP: u32 = 1 << 1;
const DIRTY_TSC_OFFSET: u32 = 1 << 2;
const DIRTY_RIP_RFLAGS: u32 = 1 << 3;
const DIRTY_RSP: u32 = 1 << 4;
const DIRTY_CRS: u32 = 1 << 5;
const DIRTY_SEGS: u32 = 1 << 6;
const DIRTY_DT: u32 = 1 << 7;
const DIRTY_MSRS: u32 = 1 << 8;
const DIRTY_ALL: u32 = 0x01ff;

// Guest VMCS state groups left stale on fast VM-exits and VMREAD lazily only when needed.
const STALE_SEGS: u32 = 1 << 0;
const STALE_DT: u32 = 1 << 1;
const STALE_SYSENTER: u32 = 1 << 2;
const STALE_ALL: u32 = STALE_SEGS | STALE_DT | STALE_SYSENTER;

#[inline]
const fn is_canonical(addr: u64) -> bool {
    (((addr as i64) << 16) >> 16) as u64 == addr
}

const VPID_MAX: u32 = 4095;
const TLB_OWNER_SLOTS: usize = 4096;

static CPU_VMXON_PA: [AtomicU64; MAX_CPUS as usize] =
    [const { AtomicU64::new(0) }; MAX_CPUS as usize];
static CPU_HOST_TSC_AUX: [AtomicU64; MAX_CPUS as usize] =
    [const { AtomicU64::new(0) }; MAX_CPUS as usize];
static CPU_CUR_TSC_AUX: [AtomicU64; MAX_CPUS as usize] =
    [const { AtomicU64::new(0) }; MAX_CPUS as usize];
static NEXT_VMX_VCPU_UID: AtomicU64 = AtomicU64::new(1);
static NEXT_VPID: AtomicU32 = AtomicU32::new(1);
static VPID_OWNERS: [[AtomicU64; TLB_OWNER_SLOTS]; MAX_CPUS as usize] =
    [const { [const { AtomicU64::new(0) }; TLB_OWNER_SLOTS] }; MAX_CPUS as usize];

#[derive(Clone, Copy)]
struct VmxControlConfig {
    pin_ctls: u32,
    proc_ctls: u32,
    proc2_ctls: u32,
    exit_ctls: u32,
    entry_ctls_base: u32,
    ept_vpid_cap: u64,
    vmcs_rev_id: u32,
    cr0_fixed0: u64,
    cr0_fixed1: u64,
    cr4_fixed0: u64,
    cr4_fixed1: u64,
}

#[inline]
fn adjust_ctls(msr: u32, desired: u32, required: u32) -> Option<u32> {
    let raw = rdmsr(msr);
    let fixed0 = raw as u32;
    let fixed1 = (raw >> 32) as u32;
    let val = (desired | fixed0) & fixed1;
    ((val & required) == required).then_some(val)
}

fn probe_vmx_controls() -> Option<VmxControlConfig> {
    if core::arch::x86_64::__cpuid(0).eax < 1 {
        return None;
    }
    let l1 = core::arch::x86_64::__cpuid(1);
    if (l1.ecx & (1 << 5)) == 0 {
        return None;
    }
    let feat_ctl = rdmsr(MSR_IA32_FEATURE_CONTROL);
    if (feat_ctl & 1) != 0 && (feat_ctl & 0x4) == 0 {
        return None;
    }

    let basic = rdmsr(MSR_IA32_VMX_BASIC);
    let use_true = (basic & (1 << 55)) != 0;
    let (pin_msr, proc_msr, exit_msr, entry_msr) = if use_true {
        (
            MSR_IA32_VMX_TRUE_PINBASED_CTLS,
            MSR_IA32_VMX_TRUE_PROCBASED_CTLS,
            MSR_IA32_VMX_TRUE_EXIT_CTLS,
            MSR_IA32_VMX_TRUE_ENTRY_CTLS,
        )
    } else {
        (
            MSR_IA32_VMX_PINBASED_CTLS,
            MSR_IA32_VMX_PROCBASED_CTLS,
            MSR_IA32_VMX_EXIT_CTLS,
            MSR_IA32_VMX_ENTRY_CTLS,
        )
    };

    let pin_req = PIN_BASED_EXT_INTR_MASK | PIN_BASED_NMI_EXITING;
    let pin_ctls = adjust_ctls(pin_msr, pin_req | PIN_BASED_VIRTUAL_NMIS, pin_req)?;

    let proc_req = CPU_BASED_TSC_OFFSETING
        | CPU_BASED_HLT_EXITING
        | CPU_BASED_CR8_LOAD_EXITING
        | CPU_BASED_CR8_STORE_EXITING
        | CPU_BASED_UNCOND_IO_EXITING
        | CPU_BASED_USE_MSR_BITMAPS
        | CPU_BASED_ACTIVATE_SECONDARY;
    let proc_opt = proc_req | CPU_BASED_MWAIT_EXITING | CPU_BASED_MONITOR_EXITING;
    let proc_ctls = adjust_ctls(proc_msr, proc_opt, proc_req)?;

    let proc2_req = SECONDARY_EXEC_ENABLE_EPT | SECONDARY_EXEC_UNRESTRICTED_GUEST;
    let proc2_opt = proc2_req
        | SECONDARY_EXEC_ENABLE_VPID
        | SECONDARY_EXEC_RDTSCP
        | SECONDARY_EXEC_ENABLE_INVPCID;
    let proc2_ctls = adjust_ctls(MSR_IA32_VMX_PROCBASED_CTLS2, proc2_opt, proc2_req)?;

    let exit_req = VM_EXIT_HOST_ADDR_SPACE_SIZE
        | VM_EXIT_SAVE_IA32_PAT
        | VM_EXIT_LOAD_IA32_PAT
        | VM_EXIT_SAVE_IA32_EFER
        | VM_EXIT_LOAD_IA32_EFER;
    let exit_ctls = adjust_ctls(exit_msr, exit_req, exit_req)?;

    let entry_req = VM_ENTRY_LOAD_IA32_PAT | VM_ENTRY_LOAD_IA32_EFER;
    let entry_ctls_base = adjust_ctls(entry_msr, entry_req, entry_req)?;

    let ept_vpid_cap = rdmsr(MSR_IA32_VMX_EPT_VPID_CAP);
    let has_pwl4 = (ept_vpid_cap & (1 << 6)) != 0;
    let has_mt = (ept_vpid_cap & ((1 << 8) | (1 << 14))) != 0;
    if !has_pwl4 || !has_mt {
        return None;
    }

    Some(VmxControlConfig {
        pin_ctls,
        proc_ctls,
        proc2_ctls,
        exit_ctls,
        entry_ctls_base,
        ept_vpid_cap,
        vmcs_rev_id: (basic & 0x7fff_ffff) as u32,
        cr0_fixed0: rdmsr(MSR_IA32_VMX_CR0_FIXED0),
        cr0_fixed1: rdmsr(MSR_IA32_VMX_CR0_FIXED1),
        cr4_fixed0: rdmsr(MSR_IA32_VMX_CR4_FIXED0),
        cr4_fixed1: rdmsr(MSR_IA32_VMX_CR4_FIXED1),
    })
}

pub fn is_supported() -> bool {
    probe_vmx_controls().is_some()
}

#[inline(always)]
unsafe fn vmxon_raw(pa: u64) -> HvResult<()> {
    let err: u8;
    unsafe {
        core::arch::asm!(
            "vmxon [{0}]",
            "setna {err}",
            in(reg) &pa,
            err = out(reg_byte) err,
            options(nostack),
        );
    }
    if err != 0 {
        Err(HvError::HardwareFault)
    } else {
        Ok(())
    }
}

#[inline(always)]
unsafe fn vmclear_raw(pa: u64) -> HvResult<()> {
    let err: u8;
    unsafe {
        core::arch::asm!(
            "vmclear [{0}]",
            "setna {err}",
            in(reg) &pa,
            err = out(reg_byte) err,
            options(nostack),
        );
    }
    if err != 0 {
        Err(HvError::HardwareFault)
    } else {
        Ok(())
    }
}

#[inline(always)]
unsafe fn vmptrld_raw(pa: u64) -> HvResult<()> {
    let err: u8;
    unsafe {
        core::arch::asm!(
            "vmptrld [{0}]",
            "setna {err}",
            in(reg) &pa,
            err = out(reg_byte) err,
            options(nostack),
        );
    }
    if err != 0 {
        Err(HvError::HardwareFault)
    } else {
        Ok(())
    }
}

#[inline(always)]
unsafe fn vmwrite_raw(field: u32, val: u64) -> HvResult<()> {
    let field_u64 = field as u64;
    let err: u8;
    unsafe {
        core::arch::asm!(
            "vmwrite {field}, {val}",
            "setna {err}",
            field = in(reg) field_u64,
            val = in(reg) val,
            err = out(reg_byte) err,
            options(nomem, nostack),
        );
    }
    if err != 0 {
        Err(HvError::HardwareFault)
    } else {
        Ok(())
    }
}

#[inline(always)]
unsafe fn vmread_raw(field: u32) -> u64 {
    let field_u64 = field as u64;
    let val: u64;
    unsafe {
        core::arch::asm!(
            "vmread {val}, {field}",
            val = out(reg) val,
            field = in(reg) field_u64,
            options(nomem, nostack),
        );
    }
    val
}

#[repr(C, align(16))]
struct InvDesc {
    word0: u64,
    word1: u64,
}

#[inline]
unsafe fn invept_raw(ept_cap: u64, eptp: u64) -> HvResult<()> {
    let inv_type: u64 = if (ept_cap & (1 << 25)) != 0 {
        1
    } else if (ept_cap & (1 << 26)) != 0 {
        2
    } else {
        return Ok(());
    };
    let desc = InvDesc {
        word0: eptp,
        word1: 0,
    };
    let err: u8;
    unsafe {
        core::arch::asm!(
            ".byte 0x66, 0x0f, 0x38, 0x80, 0x01",
            "setna {err}",
            in("rax") inv_type,
            in("rcx") &desc,
            err = out(reg_byte) err,
            options(nostack),
        );
    }
    if err != 0 {
        Err(HvError::HardwareFault)
    } else {
        Ok(())
    }
}

#[inline]
unsafe fn invvpid_raw(ept_cap: u64, vpid: u16) -> HvResult<()> {
    let (inv_type, arg_vpid): (u64, u64) = if (ept_cap & (1 << 41)) != 0 {
        (1, vpid as u64)
    } else if (ept_cap & (1 << 42)) != 0 {
        (2, 0)
    } else {
        return Ok(());
    };
    let desc = InvDesc {
        word0: arg_vpid,
        word1: 0,
    };
    let err: u8;
    unsafe {
        core::arch::asm!(
            ".byte 0x66, 0x0f, 0x38, 0x81, 0x01",
            "setna {err}",
            in("rax") inv_type,
            in("rcx") &desc,
            err = out(reg_byte) err,
            options(nostack),
        );
    }
    if err != 0 {
        Err(HvError::HardwareFault)
    } else {
        Ok(())
    }
}

#[inline(always)]
fn read_cr0() -> u64 {
    let v: u64;
    unsafe {
        core::arch::asm!("mov {}, cr0", out(reg) v, options(nomem, nostack, preserves_flags))
    };
    v
}

#[inline(always)]
unsafe fn write_cr0(v: u64) {
    unsafe {
        core::arch::asm!("mov cr0, {}", in(reg) v, options(nomem, nostack, preserves_flags))
    };
}

#[inline(always)]
fn read_cr2() -> u64 {
    let v: u64;
    unsafe {
        core::arch::asm!("mov {}, cr2", out(reg) v, options(nomem, nostack, preserves_flags))
    };
    v
}

#[inline(always)]
unsafe fn write_cr2(v: u64) {
    unsafe {
        core::arch::asm!("mov cr2, {}", in(reg) v, options(nomem, nostack, preserves_flags))
    };
}

#[inline(always)]
fn read_cr3() -> u64 {
    let v: u64;
    unsafe {
        core::arch::asm!("mov {}, cr3", out(reg) v, options(nomem, nostack, preserves_flags))
    };
    v
}

#[inline(always)]
fn read_cr4() -> u64 {
    let v: u64;
    unsafe {
        core::arch::asm!("mov {}, cr4", out(reg) v, options(nomem, nostack, preserves_flags))
    };
    v
}

#[inline(always)]
unsafe fn write_cr4(v: u64) {
    unsafe {
        core::arch::asm!("mov cr4, {}", in(reg) v, options(nomem, nostack, preserves_flags))
    };
}

#[inline(always)]
fn read_cs() -> u16 {
    let v: u16;
    unsafe {
        core::arch::asm!("mov {0:x}, cs", out(reg) v, options(nomem, nostack, preserves_flags))
    };
    v
}

#[inline(always)]
fn read_ss() -> u16 {
    let v: u16;
    unsafe {
        core::arch::asm!("mov {0:x}, ss", out(reg) v, options(nomem, nostack, preserves_flags))
    };
    v
}

#[inline(always)]
fn read_ds() -> u16 {
    let v: u16;
    unsafe {
        core::arch::asm!("mov {0:x}, ds", out(reg) v, options(nomem, nostack, preserves_flags))
    };
    v
}

#[inline(always)]
fn read_es() -> u16 {
    let v: u16;
    unsafe {
        core::arch::asm!("mov {0:x}, es", out(reg) v, options(nomem, nostack, preserves_flags))
    };
    v
}

#[inline(always)]
fn read_fs() -> u16 {
    let v: u16;
    unsafe {
        core::arch::asm!("mov {0:x}, fs", out(reg) v, options(nomem, nostack, preserves_flags))
    };
    v
}

#[inline(always)]
fn read_gs() -> u16 {
    let v: u16;
    unsafe {
        core::arch::asm!("mov {0:x}, gs", out(reg) v, options(nomem, nostack, preserves_flags))
    };
    v
}

#[inline(always)]
fn read_tr() -> u16 {
    let v: u16;
    unsafe {
        core::arch::asm!("str {0:x}", out(reg) v, options(nomem, nostack, preserves_flags))
    };
    v
}

#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
struct DescPtr {
    limit: u16,
    base: u64,
}

#[inline(always)]
fn store_gdt() -> DescPtr {
    let mut d = DescPtr::default();
    unsafe {
        core::arch::asm!("sgdt [{}]", in(reg) &mut d, options(nostack, preserves_flags));
    }
    d
}

#[inline(always)]
unsafe fn load_gdt(d: &DescPtr) {
    unsafe {
        core::arch::asm!("lgdt [{}]", in(reg) d, options(nostack, preserves_flags));
    }
}

#[inline(always)]
fn store_idt() -> DescPtr {
    let mut d = DescPtr::default();
    unsafe {
        core::arch::asm!("sidt [{}]", in(reg) &mut d, options(nostack, preserves_flags));
    }
    d
}

#[inline(always)]
unsafe fn load_idt(d: &DescPtr) {
    unsafe {
        core::arch::asm!("lidt [{}]", in(reg) d, options(nostack, preserves_flags));
    }
}

fn read_tss_base(gdt: &DescPtr, tr_sel: u16) -> u64 {
    let off = (tr_sel & !7u16) as u32;
    let limit = gdt.limit as u32;
    let base = gdt.base;
    if base == 0 || off + 15 > limit {
        return 0;
    }
    let p = (base + off as u64) as usize as *const u8;
    unsafe {
        let low = (p.add(2) as *const u16).read_unaligned() as u64;
        let mid = (*p.add(4) as u64) << 16;
        let high = (*p.add(7) as u64) << 24;
        let upper = ((p.add(8) as *const u32).read_unaligned() as u64) << 32;
        low | mid | high | upper
    }
}

/// Lazily enables `MSR_IA32_FEATURE_CONTROL`, fixed `CR0`/`CR4`, `CR4.VMXE`, and
/// enters VMX root operation via `VMXON` on the current pCPU.
fn ensure_cpu_vmx_enabled(ctls: &VmxControlConfig) -> HvResult<()> {
    let cpu = current_cpu() as usize;
    if CPU_VMXON_PA[cpu].load(Ordering::Acquire) != 0 {
        return Ok(());
    }

    let feat_ctl = rdmsr(MSR_IA32_FEATURE_CONTROL);
    if (feat_ctl & 1) == 0 {
        wrmsr(MSR_IA32_FEATURE_CONTROL, feat_ctl | 0x5);
    } else if (feat_ctl & 0x4) == 0 {
        return Err(HvError::Unsupported);
    }

    let orig_cr0 = read_cr0();
    let new_cr0 = (orig_cr0 | ctls.cr0_fixed0) & ctls.cr0_fixed1;
    if new_cr0 != orig_cr0 {
        unsafe { write_cr0(new_cr0) };
    }

    let orig_cr4 = read_cr4();
    let new_cr4 = ((orig_cr4 | ctls.cr4_fixed0) & ctls.cr4_fixed1) | CR4_VMXE;
    unsafe { write_cr4(new_cr4) };

    let vmxon_pa = phys_allocate_frameless(PageType::SmallPage, AllocationClass::Kernel)
        .map_err(|_| HvError::NoMemory)?;
    zero_page(vmxon_pa + PAGING_DIRECT_MAP_OFFSET, PageType::SmallPage);
    unsafe {
        ((vmxon_pa + PAGING_DIRECT_MAP_OFFSET) as *mut u32).write(ctls.vmcs_rev_id);
    }

    if let Err(e) = unsafe { vmxon_raw(vmxon_pa) } {
        unsafe {
            write_cr4(orig_cr4);
            write_cr0(orig_cr0);
        }
        phys_deallocate_frameless(vmxon_pa, PageType::SmallPage);
        return Err(e);
    }

    let host_tsc_aux = rdmsr(MSR_TSC_AUX);
    CPU_HOST_TSC_AUX[cpu].store(host_tsc_aux, Ordering::Relaxed);
    CPU_CUR_TSC_AUX[cpu].store(host_tsc_aux, Ordering::Relaxed);
    CPU_VMXON_PA[cpu].store(vmxon_pa, Ordering::Release);
    Ok(())
}

fn clear_vmx_msr_intercept(bitmap: &mut [u8], msr: u32) {
    let (base, rd_off, wr_off) = if msr <= 0x1fff {
        (0u32, 0usize, 0x800usize)
    } else if (0xc000_0000..=0xc000_1fff).contains(&msr) {
        (0xc000_0000u32, 0x400usize, 0xc00usize)
    } else {
        return;
    };
    let rel = (msr - base) as usize;
    let byte_idx = rel / 8;
    let bit_mask = 1u8 << (rel % 8);
    bitmap[rd_off + byte_idx] &= !bit_mask;
    bitmap[wr_off + byte_idx] &= !bit_mask;
}

pub struct VmxSharedTables {
    msr_bitmap_phys: u64,
    ctls: VmxControlConfig,
}

impl Drop for VmxSharedTables {
    fn drop(&mut self) {
        if self.msr_bitmap_phys != 0 {
            phys_deallocate_frameless(self.msr_bitmap_phys, PageType::SmallPage);
            self.msr_bitmap_phys = 0;
        }
    }
}

impl VmxSharedTables {
    pub fn new() -> HvResult<Self> {
        let ctls = probe_vmx_controls().ok_or(HvError::Unsupported)?;
        let msr_bitmap_phys = phys_allocate_frameless(PageType::SmallPage, AllocationClass::Kernel)
            .map_err(|_| HvError::NoMemory)?;

        let bm_slice = unsafe {
            core::slice::from_raw_parts_mut(
                (msr_bitmap_phys + PAGING_DIRECT_MAP_OFFSET) as *mut u8,
                4096,
            )
        };
        bm_slice.fill(0xff);
        for msr in [
            MSR_SYSENTER_CS,
            MSR_SYSENTER_ESP,
            MSR_SYSENTER_EIP,
            MSR_FS_BASE,
            MSR_GS_BASE,
            MSR_KERNEL_GS_BASE,
        ] {
            clear_vmx_msr_intercept(bm_slice, msr);
        }

        Ok(Self {
            msr_bitmap_phys,
            ctls,
        })
    }
}

#[derive(Clone, Copy, Default)]
struct VmxSeg {
    base: u64,
    limit: u32,
    ar: u32,
    selector: u16,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SegKind {
    CodeOrData,
    Tr,
    Ldtr,
}

fn seg_to_vmx(val: SegRegVal, kind: SegKind) -> VmxSeg {
    let raw = val.access.0;
    let ar = match kind {
        SegKind::CodeOrData => {
            if (raw & (1 << 16)) != 0 || (raw & 0x80) == 0 {
                0x1_0000
            } else {
                // Intel SDM 27.3.1.2: usable code/data segments must have Accessed (bit 0) = 1.
                (raw & 0xf0ff) | 0x1
            }
        }
        SegKind::Tr => {
            if (raw & (1 << 16)) != 0 || (raw & 0x80) == 0 {
                0x008b
            } else {
                ((raw & 0xf0f0) & !0x10) | 0x8b
            }
        }
        SegKind::Ldtr => {
            if (raw & (1 << 16)) != 0 || (raw & 0x80) == 0 {
                0x1_0000
            } else {
                ((raw & 0xf0f0) & !0x10) | 0x82
            }
        }
    };
    VmxSeg {
        base: val.base,
        limit: val.limit,
        ar,
        selector: val.selector,
    }
}

fn vmx_to_seg(seg: VmxSeg) -> SegRegVal {
    let access = if (seg.ar & 0x1_0000) != 0 {
        1u32 << 16
    } else {
        seg.ar & 0x1_f0ff
    };
    SegRegVal {
        selector: seg.selector,
        base: seg.base,
        limit: seg.limit,
        access: SegAccess(access),
    }
}

#[unsafe(naked)]
unsafe extern "C" fn vmx_vmenter_asm(
    gprs: *mut [u64; 16],
    launched: u64,
    cached_host_rsp: *mut u64,
) -> u64 {
    // rdi = gprs ([u64; 16] in ModRM order; RSP lives in VMCS GUEST_RSP)
    // rsi = launched (0 -> vmlaunch, non-zero -> vmresume)
    // rdx = cached_host_rsp
    naked_asm!(
        "push rbp",
        "push rbx",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "push rdi", // [rsp + 8] = gprs
        "push rsi", // [rsp + 0] = launched
        "cmp [rdx], rsp",
        "je 2f",
        "mov eax, 0x6c14", // VMCS_HOST_RSP
        "vmwrite rax, rsp",
        "jna 3f",
        "lea rcx, [rip + 5f]",
        "mov eax, 0x6c16", // VMCS_HOST_RIP
        "vmwrite rax, rcx",
        "jna 3f",
        "mov [rdx], rsp",
        "2:",
        "mov rax, [rdi + 0]",
        "mov rcx, [rdi + 8]",
        "mov rdx, [rdi + 16]",
        "mov rbx, [rdi + 24]",
        "mov rbp, [rdi + 40]",
        "mov rsi, [rdi + 48]",
        "mov r8,  [rdi + 64]",
        "mov r9,  [rdi + 72]",
        "mov r10, [rdi + 80]",
        "mov r11, [rdi + 88]",
        "mov r12, [rdi + 96]",
        "mov r13, [rdi + 104]",
        "mov r14, [rdi + 112]",
        "mov r15, [rdi + 120]",
        "mov rdi, [rdi + 56]",
        "cmp qword ptr [rsp], 0",
        "je 4f",
        "vmresume",
        "jmp 3f",
        "4:",
        "vmlaunch",
        "3:",
        "jc 6f",
        "mov eax, 1",
        "jmp 7f",
        "6:",
        "mov eax, 2",
        "jmp 7f",
        "5:",
        "push rdi",
        "mov rdi, [rsp + 16]",
        "mov [rdi + 0],   rax",
        "mov [rdi + 8],   rcx",
        "mov [rdi + 16],  rdx",
        "mov [rdi + 24],  rbx",
        "mov [rdi + 40],  rbp",
        "mov [rdi + 48],  rsi",
        "mov [rdi + 64],  r8",
        "mov [rdi + 72],  r9",
        "mov [rdi + 80],  r10",
        "mov [rdi + 88],  r11",
        "mov [rdi + 96],  r12",
        "mov [rdi + 104], r13",
        "mov [rdi + 112], r14",
        "mov [rdi + 120], r15",
        "pop rax",
        "mov [rdi + 56],  rax",
        "xor eax, eax",
        "7:",
        "add rsp, 16",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbx",
        "pop rbp",
        "ret",
    );
}

pub struct VmxVcpu {
    vmcs_phys: u64,
    msr_bitmap_phys: u64,
    ctls: VmxControlConfig,
    vcpu_uid: u64,
    vpid: u16,
    proc2_ctls: u32,
    loaded_on_cpu: Option<u32>,
    last_pcpu: Option<u32>,
    launched: bool,
    host_state_loaded: bool,
    cached_host_cr3: u64,
    cached_host_rsp: u64,
    written_proc_ctls: u32,
    written_activity_state: u32,
    vmcs_stale_mask: u32,
    dirty_mask: u32,

    gprs: [u64; 16],
    rip: u64,
    rflags: u64,
    cr0: u64,
    cr2: u64,
    cr3: u64,
    cr4: u64,
    dr6: u64,
    dr7: u64,
    efer: u64,
    pat: u64,
    star: u64,
    lstar: u64,
    cstar: u64,
    sfmask: u64,
    kernel_gs_base: u64,
    sysenter_cs: u64,
    sysenter_esp: u64,
    sysenter_eip: u64,
    tsc_aux: u64,
    tsc_offset: u64,
    guest_tsc_adjust: u64,
    guest_xcr0: u64,

    cs: VmxSeg,
    ss: VmxSeg,
    ds: VmxSeg,
    es: VmxSeg,
    fs: VmxSeg,
    gs: VmxSeg,
    tr: VmxSeg,
    ldtr: VmxSeg,
    gdtr_base: u64,
    gdtr_limit: u32,
    idtr_base: u64,
    idtr_limit: u32,

    eptp: u64,
    flush_ept: bool,
    last_tlb_gen: u64,
    irq_window_exit: bool,
    interruptibility_state: u32,
    activity_state: u32,
    entry_intr_info: u32,
    entry_exception_err: u32,
    entry_insn_len: u32,

    exit_reason: u32,
    exit_qual: u64,
    exit_intr_info: u32,
    exit_intr_err: u32,
    idt_vectoring_info: u32,
    idt_vectoring_err: u32,
    exit_insn_len: u32,
    exit_insn_info: u32,
    guest_phys_addr: u64,
    guest_linear_addr: u64,

    cpuids: Vec<HvArchFeature>,
}

impl Drop for VmxVcpu {
    fn drop(&mut self) {
        if self.vmcs_phys != 0 {
            if self.loaded_on_cpu == Some(current_cpu() as u32) {
                self.sync_guest_state(STALE_ALL);
                x86_64::instructions::interrupts::without_interrupts(|| {
                    let _ = unsafe { vmclear_raw(self.vmcs_phys) };
                });
                self.loaded_on_cpu = None;
                self.written_activity_state = u32::MAX;
            }
            phys_deallocate_frameless(self.vmcs_phys, PageType::SmallPage);
            self.vmcs_phys = 0;
        }
    }
}

impl VmxVcpu {
    pub fn new(shared: &VmxSharedTables, eptp: u64) -> HvResult<Self> {
        let vmcs_phys = phys_allocate_frameless(PageType::SmallPage, AllocationClass::Kernel)
            .map_err(|_| HvError::NoMemory)?;
        zero_page(vmcs_phys + PAGING_DIRECT_MAP_OFFSET, PageType::SmallPage);
        unsafe {
            ((vmcs_phys + PAGING_DIRECT_MAP_OFFSET) as *mut u32).write(shared.ctls.vmcs_rev_id);
        }

        let mut proc2_ctls = shared.ctls.proc2_ctls;
        let vpid = if (proc2_ctls & SECONDARY_EXEC_ENABLE_VPID) != 0 {
            let raw = NEXT_VPID.fetch_add(1, Ordering::Relaxed);
            (1 + ((raw.wrapping_sub(1)) % VPID_MAX)) as u16
        } else {
            0
        };
        if vpid == 0 {
            proc2_ctls &= !SECONDARY_EXEC_ENABLE_VPID;
        }
        let vcpu_uid = NEXT_VMX_VCPU_UID.fetch_add(1, Ordering::Relaxed);

        let mut vcpu = Self {
            vmcs_phys,
            msr_bitmap_phys: shared.msr_bitmap_phys,
            ctls: shared.ctls,
            vcpu_uid,
            vpid,
            proc2_ctls,
            loaded_on_cpu: None,
            last_pcpu: None,
            launched: false,
            host_state_loaded: false,
            cached_host_cr3: 0,
            cached_host_rsp: 0,
            written_proc_ctls: u32::MAX,
            written_activity_state: u32::MAX,
            vmcs_stale_mask: 0,
            dirty_mask: DIRTY_ALL,

            gprs: [0; 16],
            rip: 0,
            rflags: 0x2,
            cr0: 0,
            cr2: 0,
            cr3: 0,
            cr4: 0,
            dr6: 0xffff_0ff0,
            dr7: 0x0000_0400,
            efer: 0,
            pat: DEFAULT_PAT,
            star: 0,
            lstar: 0,
            cstar: 0,
            sfmask: 0,
            kernel_gs_base: 0,
            sysenter_cs: 0,
            sysenter_esp: 0,
            sysenter_eip: 0,
            tsc_aux: 0,
            tsc_offset: 0,
            guest_tsc_adjust: 0,
            guest_xcr0: 1,

            cs: VmxSeg::default(),
            ss: VmxSeg::default(),
            ds: VmxSeg::default(),
            es: VmxSeg::default(),
            fs: VmxSeg::default(),
            gs: VmxSeg::default(),
            tr: VmxSeg::default(),
            ldtr: VmxSeg::default(),
            gdtr_base: 0,
            gdtr_limit: 0xffff,
            idtr_base: 0,
            idtr_limit: 0xffff,

            eptp,
            flush_ept: true,
            last_tlb_gen: 0,
            irq_window_exit: false,
            interruptibility_state: 0,
            activity_state: 0,
            entry_intr_info: 0,
            entry_exception_err: 0,
            entry_insn_len: 0,

            exit_reason: 0,
            exit_qual: 0,
            exit_intr_info: 0,
            exit_intr_err: 0,
            idt_vectoring_info: 0,
            idt_vectoring_err: 0,
            exit_insn_len: 0,
            exit_insn_info: 0,
            guest_phys_addr: 0,
            guest_linear_addr: 0,

            cpuids: Vec::new(),
        };
        vcpu.reset_state(eptp);
        Ok(vcpu)
    }

    fn reset_state(&mut self, eptp: u64) {
        self.gprs = [0; 16];
        self.guest_xcr0 = 1;
        self.last_tlb_gen = 0;
        self.flush_ept = true;
        self.eptp = eptp;

        self.cs = VmxSeg {
            selector: 0xf000,
            base: 0xffff_0000,
            limit: 0xffff,
            ar: 0x009b,
        };
        let data_seg = VmxSeg {
            selector: 0,
            base: 0,
            limit: 0xffff,
            ar: 0x0093,
        };
        self.ss = data_seg;
        self.ds = data_seg;
        self.es = data_seg;
        self.fs = data_seg;
        self.gs = data_seg;
        self.tr = VmxSeg {
            selector: 0,
            base: 0,
            limit: 0xffff,
            ar: 0x008b,
        };
        self.ldtr = VmxSeg {
            selector: 0,
            base: 0,
            limit: 0xffff,
            ar: 0x1_0000,
        };
        self.gdtr_base = 0;
        self.gdtr_limit = 0xffff;
        self.idtr_base = 0;
        self.idtr_limit = 0xffff;

        self.cr0 = 0x6000_0010;
        self.cr2 = 0;
        self.cr3 = 0;
        self.cr4 = 0;
        self.dr6 = 0xffff_0ff0;
        self.dr7 = 0x0000_0400;
        self.rflags = 0x2;
        self.rip = 0xfff0;
        self.efer = 0;
        self.pat = DEFAULT_PAT;
        self.star = 0;
        self.lstar = 0;
        self.cstar = 0;
        self.sfmask = 0;
        self.kernel_gs_base = 0;
        self.sysenter_cs = 0;
        self.sysenter_esp = 0;
        self.sysenter_eip = 0;
        self.tsc_aux = 0;

        self.irq_window_exit = false;
        self.interruptibility_state = 0;
        self.activity_state = 0;
        self.written_activity_state = u32::MAX;
        self.vmcs_stale_mask = 0;
        self.entry_intr_info = 0;
        self.entry_exception_err = 0;
        self.entry_insn_len = 0;
        self.dirty_mask = DIRTY_ALL;
    }

    #[inline]
    fn sync_lma(&mut self) {
        if (self.cr0 & CR0_PG) != 0 && (self.efer & EFER_LME) != 0 {
            self.efer |= EFER_LMA;
            self.sync_guest_state(STALE_SEGS);
            if (self.tr.ar & 0xf) != 0xb || (self.tr.ar & 0x1_0000) != 0 {
                self.tr.ar = ((self.tr.ar & 0xf0f0) & !0x10) | 0x8b;
                self.dirty_mask |= DIRTY_SEGS;
            }
        } else {
            self.efer &= !EFER_LMA;
        }
        self.dirty_mask |= DIRTY_CRS;
    }

    #[inline]
    fn cpl(&self) -> u8 {
        ((self.cs.ar >> 5) & 0x3) as u8
    }

    pub fn guest_xcr0(&self) -> u64 {
        self.guest_xcr0
    }

    pub fn configure_vcpu(&mut self, cfg: &VcpuConfig<'_>) -> HvResult<()> {
        self.cpuids.clear();
        self.cpuids
            .try_reserve_exact(cfg.features.len())
            .map_err(|_| HvError::NoMemory)?;
        self.cpuids.extend_from_slice(cfg.features);
        Ok(())
    }

    pub fn apply_sipi(&mut self, start_page: u8, eptp: u64) {
        self.reset_state(eptp);
        self.cs = VmxSeg {
            selector: (start_page as u16) << 8,
            base: (start_page as u64) << 12,
            limit: 0xffff,
            ar: 0x009b,
        };
        self.rip = 0;
        self.dirty_mask = DIRTY_ALL;
    }

    pub fn advance_rip(&mut self, bytes: u8) {
        self.rip = self.rip.wrapping_add(bytes as u64);
        // Clear STI / MOV-SS interruptibility shadow after completing an instruction.
        self.interruptibility_state &= !0x3;
        self.dirty_mask |= DIRTY_RIP_RFLAGS;
    }

    pub fn complete_pio(&mut self, is_in: bool, size: u8, data: u32, insn_len: u8) {
        if is_in {
            let prev = self.gprs[GPR_RAX];
            let next = match size {
                1 => (prev & !0xff) | ((data as u64) & 0xff),
                2 => (prev & !0xffff) | ((data as u64) & 0xffff),
                _ => (data as u64) & 0xffff_ffff,
            };
            self.gprs[GPR_RAX] = next;
        }
        self.advance_rip(insn_len);
    }

    pub fn complete_rdmsr(&mut self, val: u64, insn_len: u8) {
        self.gprs[GPR_RAX] = (val as u32) as u64;
        self.gprs[GPR_RDX] = (val >> 32) & 0xffff_ffff;
        self.advance_rip(insn_len);
    }

    pub fn inject_gp0(&mut self) {
        self.inject_exception(13, Some(0));
    }

    pub fn inject_exception(&mut self, vector: u8, error_code: Option<u32>) {
        let mut info = INTR_INFO_VALID | INTR_TYPE_HARD_EXC | (vector as u32);
        if let Some(ec) = error_code {
            info |= INTR_INFO_DELIVER_ERR;
            self.entry_exception_err = ec;
        } else {
            self.entry_exception_err = 0;
        }
        self.entry_intr_info = info;
        self.entry_insn_len = 0;
    }

    pub fn inject_pf(&mut self, fault_gva: u64, error_code: u32) {
        self.cr2 = fault_gva;
        self.inject_exception(14, Some(error_code));
    }

    pub fn string_pio_regs(&mut self) -> StringPioRegs {
        self.sync_guest_state(STALE_SEGS);
        StringPioRegs {
            cr0: self.cr0,
            cr3: self.cr3,
            cr4: self.cr4,
            efer: self.efer,
            rflags: self.rflags,
            rsi: self.gprs[GPR_RSI],
            rcx: self.gprs[GPR_RCX],
            ds_base: self.ds.base,
        }
    }

    pub fn finish_string_pio(&mut self, rsi: u64, rcx: u64, insn_len: u8) {
        self.gprs[GPR_RSI] = rsi;
        self.gprs[GPR_RCX] = rcx;
        self.advance_rip(insn_len);
    }

    pub fn set_string_pio_progress(&mut self, rsi: u64, rcx: u64) {
        self.gprs[GPR_RSI] = rsi;
        self.gprs[GPR_RCX] = rcx;
    }

    pub fn on_schedule_out(&mut self) {
        let cur_cpu = current_cpu() as u32;
        let cpu_idx = cur_cpu as usize;
        if CPU_VMXON_PA[cpu_idx].load(Ordering::Relaxed) != 0 {
            let host = CPU_HOST_TSC_AUX[cpu_idx].load(Ordering::Relaxed);
            if CPU_CUR_TSC_AUX[cpu_idx].load(Ordering::Relaxed) != host {
                wrmsr(MSR_TSC_AUX, host);
                CPU_CUR_TSC_AUX[cpu_idx].store(host, Ordering::Relaxed);
            }
        }
        if self.loaded_on_cpu == Some(cur_cpu) {
            self.sync_guest_state(STALE_ALL);
            x86_64::instructions::interrupts::without_interrupts(|| {
                let _ = unsafe { vmclear_raw(self.vmcs_phys) };
            });
            self.loaded_on_cpu = None;
            self.launched = false;
            self.host_state_loaded = false;
            self.cached_host_cr3 = 0;
            self.cached_host_rsp = 0;
            self.written_proc_ctls = u32::MAX;
            self.written_activity_state = u32::MAX;
            self.dirty_mask = DIRTY_ALL;
        }
    }

    fn gpr_idx(reg: Reg) -> Option<usize> {
        match reg {
            Reg::Rax => Some(GPR_RAX),
            Reg::Rcx => Some(GPR_RCX),
            Reg::Rdx => Some(GPR_RDX),
            Reg::Rbx => Some(GPR_RBX),
            Reg::Rsp => Some(GPR_RSP),
            Reg::Rbp => Some(GPR_RBP),
            Reg::Rsi => Some(GPR_RSI),
            Reg::Rdi => Some(GPR_RDI),
            Reg::R8 => Some(GPR_R8),
            Reg::R9 => Some(GPR_R9),
            Reg::R10 => Some(GPR_R10),
            Reg::R11 => Some(GPR_R11),
            Reg::R12 => Some(GPR_R12),
            Reg::R13 => Some(GPR_R13),
            Reg::R14 => Some(GPR_R14),
            Reg::R15 => Some(GPR_R15),
            Reg::Rip | Reg::Rflags => None,
        }
    }

    fn sync_guest_state(&mut self, mask: u32) {
        let need = self.vmcs_stale_mask & mask;
        if need == 0 {
            return;
        }
        assert_eq!(self.loaded_on_cpu, Some(current_cpu() as u32));
        x86_64::instructions::interrupts::without_interrupts(|| unsafe {
            if (need & STALE_SEGS) != 0 {
                self.cs = Self::read_seg(
                    VMCS_GUEST_CS_SEL,
                    VMCS_GUEST_CS_BASE,
                    VMCS_GUEST_CS_LIMIT,
                    VMCS_GUEST_CS_AR,
                );
                self.ss = Self::read_seg(
                    VMCS_GUEST_SS_SEL,
                    VMCS_GUEST_SS_BASE,
                    VMCS_GUEST_SS_LIMIT,
                    VMCS_GUEST_SS_AR,
                );
                self.ds = Self::read_seg(
                    VMCS_GUEST_DS_SEL,
                    VMCS_GUEST_DS_BASE,
                    VMCS_GUEST_DS_LIMIT,
                    VMCS_GUEST_DS_AR,
                );
                self.es = Self::read_seg(
                    VMCS_GUEST_ES_SEL,
                    VMCS_GUEST_ES_BASE,
                    VMCS_GUEST_ES_LIMIT,
                    VMCS_GUEST_ES_AR,
                );
                self.fs = Self::read_seg(
                    VMCS_GUEST_FS_SEL,
                    VMCS_GUEST_FS_BASE,
                    VMCS_GUEST_FS_LIMIT,
                    VMCS_GUEST_FS_AR,
                );
                self.gs = Self::read_seg(
                    VMCS_GUEST_GS_SEL,
                    VMCS_GUEST_GS_BASE,
                    VMCS_GUEST_GS_LIMIT,
                    VMCS_GUEST_GS_AR,
                );
                self.tr = Self::read_seg(
                    VMCS_GUEST_TR_SEL,
                    VMCS_GUEST_TR_BASE,
                    VMCS_GUEST_TR_LIMIT,
                    VMCS_GUEST_TR_AR,
                );
                self.ldtr = Self::read_seg(
                    VMCS_GUEST_LDTR_SEL,
                    VMCS_GUEST_LDTR_BASE,
                    VMCS_GUEST_LDTR_LIMIT,
                    VMCS_GUEST_LDTR_AR,
                );
            }
            if (need & STALE_DT) != 0 {
                self.gdtr_base = vmread_raw(VMCS_GUEST_GDTR_BASE);
                self.gdtr_limit = vmread_raw(VMCS_GUEST_GDTR_LIMIT) as u32;
                self.idtr_base = vmread_raw(VMCS_GUEST_IDTR_BASE);
                self.idtr_limit = vmread_raw(VMCS_GUEST_IDTR_LIMIT) as u32;
            }
            if (need & STALE_SYSENTER) != 0 {
                self.sysenter_cs = vmread_raw(VMCS_GUEST_SYSENTER_CS);
                self.sysenter_esp = vmread_raw(VMCS_GUEST_SYSENTER_ESP);
                self.sysenter_eip = vmread_raw(VMCS_GUEST_SYSENTER_EIP);
            }
        });
        self.vmcs_stale_mask &= !need;
    }

    pub fn get_regs(&mut self, lapic: &VcpuLapic, regs: &mut [RegEntry]) -> HvResult<()> {
        for entry in regs.iter_mut() {
            let id = entry.to_id()?;
            match id {
                RegId::SegReg(_) | RegId::SysReg(MSR_FS_BASE | MSR_GS_BASE) => {
                    self.sync_guest_state(STALE_SEGS)
                }
                RegId::DtReg(_) => self.sync_guest_state(STALE_DT),
                RegId::SysReg(MSR_SYSENTER_CS | MSR_SYSENTER_ESP | MSR_SYSENTER_EIP) => {
                    self.sync_guest_state(STALE_SYSENTER)
                }
                _ => {}
            }
            let val = match id {
                RegId::Gpr(Reg::Rip) => RegVal::Scalar(self.rip),
                RegId::Gpr(Reg::Rflags) => RegVal::Scalar(self.rflags),
                RegId::Gpr(r) => RegVal::Scalar(self.gprs[Self::gpr_idx(r).unwrap()]),
                RegId::Aarch64Gpr(_) => return Err(HvError::InvalidParam),
                RegId::SReg(SReg::Cr0) => RegVal::Scalar(self.cr0),
                RegId::SReg(SReg::Cr2) => RegVal::Scalar(self.cr2),
                RegId::SReg(SReg::Cr3) => RegVal::Scalar(self.cr3),
                RegId::SReg(SReg::Cr4) => RegVal::Scalar(self.cr4),
                RegId::SReg(SReg::Cr8) => RegVal::Scalar(lapic.tpr()),
                RegId::SReg(SReg::Efer) => RegVal::Scalar(self.efer),
                RegId::SReg(SReg::ApicBase) => RegVal::Scalar(lapic.apic_base()),
                RegId::SegReg(SegReg::Cs) => RegVal::Seg(vmx_to_seg(self.cs)),
                RegId::SegReg(SegReg::Ds) => RegVal::Seg(vmx_to_seg(self.ds)),
                RegId::SegReg(SegReg::Es) => RegVal::Seg(vmx_to_seg(self.es)),
                RegId::SegReg(SegReg::Fs) => RegVal::Seg(vmx_to_seg(self.fs)),
                RegId::SegReg(SegReg::Gs) => RegVal::Seg(vmx_to_seg(self.gs)),
                RegId::SegReg(SegReg::Ss) => RegVal::Seg(vmx_to_seg(self.ss)),
                RegId::SegReg(SegReg::Tr) => RegVal::Seg(vmx_to_seg(self.tr)),
                RegId::SegReg(SegReg::Ldtr) => RegVal::Seg(vmx_to_seg(self.ldtr)),
                RegId::DtReg(DtReg::Gdtr) => RegVal::Dt(DtRegVal {
                    base: self.gdtr_base,
                    limit: self.gdtr_limit as u16,
                }),
                RegId::DtReg(DtReg::Idtr) => RegVal::Dt(DtRegVal {
                    base: self.idtr_base,
                    limit: self.idtr_limit as u16,
                }),
                RegId::SysReg(msr) => {
                    let v = match msr {
                        MSR_IA32_EFER => self.efer,
                        MSR_STAR => self.star,
                        MSR_LSTAR => self.lstar,
                        MSR_CSTAR => self.cstar,
                        MSR_SFMASK => self.sfmask,
                        MSR_FS_BASE => self.fs.base,
                        MSR_GS_BASE => self.gs.base,
                        MSR_KERNEL_GS_BASE => self.kernel_gs_base,
                        MSR_SYSENTER_CS => self.sysenter_cs,
                        MSR_SYSENTER_ESP => self.sysenter_esp,
                        MSR_SYSENTER_EIP => self.sysenter_eip,
                        MSR_PAT => self.pat,
                        MSR_TSC_AUX => self.tsc_aux,
                        MSR_IA32_TSC => {
                            crate::arch::time::rdtsc_now().wrapping_add(self.tsc_offset)
                        }
                        MSR_IA32_TSC_ADJUST => self.guest_tsc_adjust,
                        _ => lapic.try_rdmsr(msr).unwrap_or(0),
                    };
                    RegVal::Scalar(v)
                }
                RegId::MpState => RegVal::MpState(lapic.mp_state()),
            };
            entry.set_val(val);
        }
        Ok(())
    }

    pub fn set_regs(&mut self, lapic: &VcpuLapic, regs: &[RegEntry]) -> HvResult<()> {
        for entry in regs {
            let (id, val) = entry.to_pair()?;
            match id {
                RegId::SegReg(_) | RegId::SysReg(MSR_FS_BASE | MSR_GS_BASE) => {
                    self.sync_guest_state(STALE_SEGS)
                }
                RegId::DtReg(_) => self.sync_guest_state(STALE_DT),
                RegId::SysReg(
                    MSR_SYSENTER_CS | MSR_SYSENTER_ESP | MSR_SYSENTER_EIP | MSR_PAT,
                ) => self.sync_guest_state(STALE_SYSENTER),
                _ => {}
            }
            match (id, val) {
                (RegId::Gpr(Reg::Rip), RegVal::Scalar(v)) => {
                    self.rip = v;
                    self.dirty_mask |= DIRTY_RIP_RFLAGS;
                }
                (RegId::Gpr(Reg::Rflags), RegVal::Scalar(v)) => {
                    self.rflags = v | 0x2;
                    self.dirty_mask |= DIRTY_RIP_RFLAGS;
                }
                (RegId::Gpr(r), RegVal::Scalar(v)) => {
                    let idx = Self::gpr_idx(r).unwrap();
                    self.gprs[idx] = v;
                    if idx == GPR_RSP {
                        self.dirty_mask |= DIRTY_RSP;
                    }
                }
                (RegId::SReg(SReg::Cr0), RegVal::Scalar(v)) => {
                    self.cr0 = v;
                    self.sync_lma();
                }
                (RegId::SReg(SReg::Cr2), RegVal::Scalar(v)) => self.cr2 = v,
                (RegId::SReg(SReg::Cr3), RegVal::Scalar(v)) => {
                    self.cr3 = v;
                    self.dirty_mask |= DIRTY_CRS;
                }
                (RegId::SReg(SReg::Cr4), RegVal::Scalar(v)) => {
                    self.cr4 = v;
                    self.dirty_mask |= DIRTY_CRS;
                }
                (RegId::SReg(SReg::Cr8), RegVal::Scalar(v)) => lapic.set_tpr_cr8(v),
                (RegId::SReg(SReg::Efer), RegVal::Scalar(v)) => {
                    self.efer = v;
                    self.sync_lma();
                }
                (RegId::SReg(SReg::ApicBase), RegVal::Scalar(v)) => lapic.set_apic_base(v),
                (RegId::SegReg(SegReg::Cs), RegVal::Seg(s)) => {
                    self.cs = seg_to_vmx(s, SegKind::CodeOrData);
                    self.dirty_mask |= DIRTY_SEGS;
                }
                (RegId::SegReg(SegReg::Ds), RegVal::Seg(s)) => {
                    self.ds = seg_to_vmx(s, SegKind::CodeOrData);
                    self.dirty_mask |= DIRTY_SEGS;
                }
                (RegId::SegReg(SegReg::Es), RegVal::Seg(s)) => {
                    self.es = seg_to_vmx(s, SegKind::CodeOrData);
                    self.dirty_mask |= DIRTY_SEGS;
                }
                (RegId::SegReg(SegReg::Fs), RegVal::Seg(s)) => {
                    self.fs = seg_to_vmx(s, SegKind::CodeOrData);
                    self.dirty_mask |= DIRTY_SEGS;
                }
                (RegId::SegReg(SegReg::Gs), RegVal::Seg(s)) => {
                    self.gs = seg_to_vmx(s, SegKind::CodeOrData);
                    self.dirty_mask |= DIRTY_SEGS;
                }
                (RegId::SegReg(SegReg::Ss), RegVal::Seg(s)) => {
                    self.ss = seg_to_vmx(s, SegKind::CodeOrData);
                    self.dirty_mask |= DIRTY_SEGS;
                }
                (RegId::SegReg(SegReg::Tr), RegVal::Seg(s)) => {
                    self.tr = seg_to_vmx(s, SegKind::Tr);
                    self.dirty_mask |= DIRTY_SEGS;
                }
                (RegId::SegReg(SegReg::Ldtr), RegVal::Seg(s)) => {
                    self.ldtr = seg_to_vmx(s, SegKind::Ldtr);
                    self.dirty_mask |= DIRTY_SEGS;
                }
                (RegId::DtReg(DtReg::Gdtr), RegVal::Dt(d)) => {
                    self.gdtr_base = d.base;
                    self.gdtr_limit = d.limit as u32;
                    self.dirty_mask |= DIRTY_DT;
                }
                (RegId::DtReg(DtReg::Idtr), RegVal::Dt(d)) => {
                    self.idtr_base = d.base;
                    self.idtr_limit = d.limit as u32;
                    self.dirty_mask |= DIRTY_DT;
                }
                (RegId::SysReg(msr), RegVal::Scalar(v)) => match msr {
                    MSR_IA32_EFER => {
                        self.efer = v;
                        self.sync_lma();
                    }
                    MSR_STAR => self.star = v,
                    MSR_LSTAR => self.lstar = v,
                    MSR_CSTAR => self.cstar = v,
                    MSR_SFMASK => self.sfmask = v,
                    MSR_FS_BASE => {
                        self.fs.base = v;
                        self.dirty_mask |= DIRTY_SEGS;
                    }
                    MSR_GS_BASE => {
                        self.gs.base = v;
                        self.dirty_mask |= DIRTY_SEGS;
                    }
                    MSR_KERNEL_GS_BASE => self.kernel_gs_base = v,
                    MSR_SYSENTER_CS => {
                        self.sysenter_cs = v;
                        self.dirty_mask |= DIRTY_MSRS;
                    }
                    MSR_SYSENTER_ESP => {
                        self.sysenter_esp = v;
                        self.dirty_mask |= DIRTY_MSRS;
                    }
                    MSR_SYSENTER_EIP => {
                        self.sysenter_eip = v;
                        self.dirty_mask |= DIRTY_MSRS;
                    }
                    MSR_PAT => {
                        self.pat = v;
                        self.dirty_mask |= DIRTY_MSRS;
                    }
                    MSR_TSC_AUX => self.tsc_aux = v,
                    MSR_IA32_TSC => {
                        let new_off = v.wrapping_sub(crate::arch::time::rdtsc_now());
                        let delta = new_off.wrapping_sub(self.tsc_offset);
                        self.tsc_offset = new_off;
                        self.guest_tsc_adjust = self.guest_tsc_adjust.wrapping_add(delta);
                        self.dirty_mask |= DIRTY_TSC_OFFSET;
                        lapic.set_tsc_offset(new_off);
                    }
                    MSR_IA32_TSC_ADJUST => {
                        let delta = v.wrapping_sub(self.guest_tsc_adjust);
                        self.guest_tsc_adjust = v;
                        self.tsc_offset = self.tsc_offset.wrapping_add(delta);
                        self.dirty_mask |= DIRTY_TSC_OFFSET;
                        lapic.set_tsc_offset(self.tsc_offset);
                    }
                    _ => {
                        let _ = lapic.try_wrmsr(msr, v);
                    }
                },
                (RegId::MpState, RegVal::MpState(st)) => lapic.set_mp_state(st),
                _ => return Err(HvError::InvalidParam),
            }
        }
        Ok(())
    }

    pub fn sync_to_comm(&mut self, comm: &mut VcpuCommPage) {
        self.sync_guest_state(STALE_SEGS);
        let x86 = comm.x86_mut();
        x86.gprs = self.gprs;
        x86.rip = self.rip;
        x86.rflags = self.rflags;
        x86.cr0 = self.cr0;
        x86.cr2 = self.cr2;
        x86.cr3 = self.cr3;
        x86.cr4 = self.cr4;
        x86.efer = self.efer;
        x86.cs = SegRegAbi::from(vmx_to_seg(self.cs));
        x86.seg_bases[SEG_BASE_ES] = self.es.base;
        x86.seg_bases[SEG_BASE_SS] = self.ss.base;
        x86.seg_bases[SEG_BASE_DS] = self.ds.base;
        x86.seg_bases[SEG_BASE_FS] = self.fs.base;
        x86.seg_bases[SEG_BASE_GS] = self.gs.base;
        comm.synced_regs = SYNC_GPRS | SYNC_PC_PSTATE | SYNC_SYSREGS;
    }

    pub fn sync_pio_to_comm(&self, comm: &mut VcpuCommPage) {
        let x86 = comm.x86_mut();
        x86.gprs = self.gprs;
        x86.rip = self.rip;
        x86.rflags = self.rflags;
        x86.cr0 = self.cr0;
        x86.cr2 = self.cr2;
        x86.cr3 = self.cr3;
        x86.cr4 = self.cr4;
        x86.efer = self.efer;
        comm.synced_regs = SYNC_GPRS | SYNC_PC_PSTATE | SYNC_SYSREGS;
    }

    pub fn flush_comm_regs(&mut self, comm: &mut VcpuCommPage) {
        let dirty = comm.dirty_regs;
        if dirty == 0 {
            return;
        }
        let x86 = *comm.x86();
        if (dirty & SYNC_GPRS) != 0 {
            self.gprs = x86.gprs;
            self.dirty_mask |= DIRTY_RSP;
        }
        if (dirty & SYNC_PC_PSTATE) != 0 {
            self.rip = x86.rip;
            self.rflags = x86.rflags | 0x2;
            self.interruptibility_state &= !0x3;
            self.dirty_mask |= DIRTY_RIP_RFLAGS;
        }
        if (dirty & SYNC_SYSREGS) != 0 {
            self.sync_guest_state(STALE_SEGS);
            self.cr0 = x86.cr0;
            self.cr2 = x86.cr2;
            self.cr3 = x86.cr3;
            self.cr4 = x86.cr4;
            self.efer = x86.efer;
            self.cs = seg_to_vmx(SegRegVal::from(x86.cs), SegKind::CodeOrData);
            self.dirty_mask |= DIRTY_SEGS;
            self.sync_lma();
        }
        comm.dirty_regs = 0;
    }

    fn flush_from_comm(&mut self, comm: &mut VcpuCommPage) {
        self.flush_comm_regs(comm);
        let entry = comm.entry.to_entry();
        comm.entry = VmEntryAbi::default();
        match entry {
            VmEntry::None
            | VmEntry::Io { .. }
            | VmEntry::Mmio { .. }
            | VmEntry::Cpuid { .. }
            | VmEntry::Hypercall { .. } => {}
            VmEntry::SysReg { fault, .. } => {
                if fault {
                    self.inject_gp0();
                }
            }
            VmEntry::InjectFault { vector, error_code } => {
                self.inject_exception(vector, error_code);
            }
        }
    }

    fn lookup_cpuid(&self, func: u32, index: u32) -> (u32, u32, u32, u32) {
        super::lookup_cpuid(&self.cpuids, self.cr4, self.guest_xcr0, func, index)
    }

    fn handle_cr_access(&mut self, lapic: &VcpuLapic, qual: u64, insn_len: u8) {
        let cr_num = (qual & 0xf) as u8;
        let access_type = ((qual >> 4) & 0x3) as u8;
        let reg = ((qual >> 8) & 0xf) as usize;

        match access_type {
            0 => {
                let val = self.gprs[reg];
                match cr_num {
                    0 => {
                        self.cr0 = val;
                        self.sync_lma();
                    }
                    3 => {
                        self.cr3 = val;
                        self.dirty_mask |= DIRTY_CRS;
                    }
                    4 => {
                        if (val & CR4_VMXE) != 0 {
                            self.inject_gp0();
                            return;
                        }
                        self.cr4 = val;
                        self.dirty_mask |= DIRTY_CRS;
                    }
                    8 => {
                        lapic.set_tpr_cr8(val);
                    }
                    _ => {
                        self.inject_gp0();
                        return;
                    }
                }
                self.advance_rip(insn_len);
            }
            1 => {
                let val = match cr_num {
                    0 => self.cr0,
                    3 => self.cr3,
                    4 => self.cr4,
                    8 => lapic.tpr(),
                    _ => {
                        self.inject_gp0();
                        return;
                    }
                };
                self.gprs[reg] = val;
                if reg == GPR_RSP {
                    self.dirty_mask |= DIRTY_RSP;
                }
                self.advance_rip(insn_len);
            }
            2 => {
                self.cr0 &= !CR0_TS;
                self.dirty_mask |= DIRTY_CRS;
                self.advance_rip(insn_len);
            }
            3 => {
                let msw = (qual >> 16) & 0xffff;
                let prev_pe = self.cr0 & 1;
                self.cr0 = (self.cr0 & !0xf) | (msw & 0xf) | prev_pe;
                self.sync_lma();
                self.advance_rip(insn_len);
            }
            _ => self.inject_gp0(),
        }
    }

    #[inline]
    unsafe fn write_seg(
        sel_f: u32,
        base_f: u32,
        lim_f: u32,
        ar_f: u32,
        seg: &VmxSeg,
    ) -> HvResult<()> {
        unsafe {
            vmwrite_raw(sel_f, seg.selector as u64)?;
            vmwrite_raw(base_f, seg.base)?;
            vmwrite_raw(lim_f, seg.limit as u64)?;
            vmwrite_raw(ar_f, seg.ar as u64)
        }
    }

    #[inline]
    unsafe fn read_seg(sel_f: u32, base_f: u32, lim_f: u32, ar_f: u32) -> VmxSeg {
        unsafe {
            VmxSeg {
                selector: vmread_raw(sel_f) as u16,
                base: vmread_raw(base_f),
                limit: vmread_raw(lim_f) as u32,
                ar: vmread_raw(ar_f) as u32,
            }
        }
    }

    unsafe fn write_host_state(&mut self, host_gdt: &DescPtr, host_idt: &DescPtr) -> HvResult<()> {
        let live_cr3 = read_cr3();
        if self.host_state_loaded {
            if live_cr3 != self.cached_host_cr3 {
                unsafe { vmwrite_raw(VMCS_HOST_CR3, live_cr3)? };
                self.cached_host_cr3 = live_cr3;
            }
            return Ok(());
        }

        let tr_sel = read_tr() & !7u16;
        let host_cs = (read_cs() & !7u16) as u64;
        let host_ss = (read_ss() & !7u16) as u64;
        let host_ds = (read_ds() & !7u16) as u64;
        let host_es = (read_es() & !7u16) as u64;
        let host_fs = (read_fs() & !7u16) as u64;
        let host_gs = (read_gs() & !7u16) as u64;

        let host_gdt_base = host_gdt.base;
        let host_idt_base = host_idt.base;
        let host_tr_base = read_tss_base(host_gdt, tr_sel);

        unsafe {
            vmwrite_raw(VMCS_HOST_CS_SEL, host_cs)?;
            vmwrite_raw(VMCS_HOST_SS_SEL, host_ss)?;
            vmwrite_raw(VMCS_HOST_DS_SEL, host_ds)?;
            vmwrite_raw(VMCS_HOST_ES_SEL, host_es)?;
            vmwrite_raw(VMCS_HOST_FS_SEL, host_fs)?;
            vmwrite_raw(VMCS_HOST_GS_SEL, host_gs)?;
            vmwrite_raw(VMCS_HOST_TR_SEL, tr_sel as u64)?;

            vmwrite_raw(VMCS_HOST_CR0, read_cr0())?;
            vmwrite_raw(VMCS_HOST_CR3, live_cr3)?;
            vmwrite_raw(VMCS_HOST_CR4, read_cr4())?;
            vmwrite_raw(VMCS_HOST_FS_BASE, rdmsr(MSR_FS_BASE))?;
            vmwrite_raw(VMCS_HOST_GS_BASE, rdmsr(MSR_GS_BASE))?;
            vmwrite_raw(VMCS_HOST_TR_BASE, host_tr_base)?;
            vmwrite_raw(VMCS_HOST_GDTR_BASE, host_gdt_base)?;
            vmwrite_raw(VMCS_HOST_IDTR_BASE, host_idt_base)?;
            vmwrite_raw(
                VMCS_HOST_SYSENTER_CS,
                (rdmsr(MSR_SYSENTER_CS) as u32) as u64,
            )?;
            vmwrite_raw(VMCS_HOST_SYSENTER_ESP, rdmsr(MSR_SYSENTER_ESP))?;
            vmwrite_raw(VMCS_HOST_SYSENTER_EIP, rdmsr(MSR_SYSENTER_EIP))?;
            vmwrite_raw(VMCS_HOST_IA32_PAT, rdmsr(MSR_PAT))?;
            vmwrite_raw(VMCS_HOST_IA32_EFER, rdmsr(MSR_IA32_EFER))?;
        }

        self.cached_host_cr3 = live_cr3;
        self.host_state_loaded = true;
        Ok(())
    }

    unsafe fn write_dirty_guest_state(
        &mut self,
        cr0_f0: u64,
        cr0_f1: u64,
        cr0_gh_mask: u64,
        cr4_f0: u64,
        cr4_f1: u64,
        cr4_gh_mask: u64,
    ) -> HvResult<()> {
        let dirty = self.dirty_mask;
        unsafe {
            if (dirty & DIRTY_INIT) != 0 {
                vmwrite_raw(VMCS_LINK_POINTER, u64::MAX)?;
                vmwrite_raw(VMCS_PIN_BASED_CTLS, self.ctls.pin_ctls as u64)?;
                vmwrite_raw(VMCS_SECONDARY_CTLS, self.proc2_ctls as u64)?;
                vmwrite_raw(VMCS_EXCEPTION_BITMAP, 0)?;
                vmwrite_raw(VMCS_PF_EC_MASK, 0)?;
                vmwrite_raw(VMCS_PF_EC_MATCH, 0)?;
                vmwrite_raw(VMCS_CR3_TARGET_COUNT, 0)?;
                vmwrite_raw(VMCS_VM_EXIT_CTLS, self.ctls.exit_ctls as u64)?;
                vmwrite_raw(VMCS_EXIT_MSR_STORE_CNT, 0)?;
                vmwrite_raw(VMCS_EXIT_MSR_LOAD_CNT, 0)?;
                vmwrite_raw(VMCS_ENTRY_MSR_LOAD_CNT, 0)?;
                vmwrite_raw(VMCS_MSR_BITMAP, self.msr_bitmap_phys)?;
                vmwrite_raw(VMCS_CR0_GH_MASK, cr0_gh_mask)?;
                vmwrite_raw(VMCS_CR4_GH_MASK, cr4_gh_mask)?;
                vmwrite_raw(VMCS_GUEST_PENDING_DBG, 0)?;
                if (self.proc2_ctls & SECONDARY_EXEC_ENABLE_VPID) != 0 {
                    vmwrite_raw(VMCS_VPID, self.vpid as u64)?;
                }
            }
            if (dirty & DIRTY_EPTP) != 0 {
                vmwrite_raw(VMCS_EPT_POINTER, self.eptp)?;
            }
            if (dirty & DIRTY_TSC_OFFSET) != 0 {
                vmwrite_raw(VMCS_TSC_OFFSET, self.tsc_offset)?;
            }
            if (dirty & DIRTY_RIP_RFLAGS) != 0 {
                vmwrite_raw(VMCS_GUEST_RIP, self.rip)?;
                vmwrite_raw(VMCS_GUEST_RFLAGS, self.rflags | 0x2)?;
            }
            if (dirty & DIRTY_RSP) != 0 {
                vmwrite_raw(VMCS_GUEST_RSP, self.gprs[GPR_RSP])?;
            }
            if (dirty & DIRTY_CRS) != 0 {
                let hw_cr0 = ((self.cr0 & !(CR0_CD | CR0_NW)) | cr0_f0) & cr0_f1;
                let hw_cr4 = (self.cr4 | cr4_f0) & cr4_f1;
                vmwrite_raw(VMCS_CR0_READ_SHADOW, self.cr0)?;
                vmwrite_raw(VMCS_GUEST_CR0, hw_cr0)?;
                vmwrite_raw(VMCS_GUEST_CR3, self.cr3)?;
                vmwrite_raw(VMCS_CR4_READ_SHADOW, self.cr4)?;
                vmwrite_raw(VMCS_GUEST_CR4, hw_cr4)?;
                vmwrite_raw(VMCS_GUEST_DR7, self.dr7)?;
            }
            if (dirty & DIRTY_SEGS) != 0 {
                Self::write_seg(
                    VMCS_GUEST_CS_SEL,
                    VMCS_GUEST_CS_BASE,
                    VMCS_GUEST_CS_LIMIT,
                    VMCS_GUEST_CS_AR,
                    &self.cs,
                )?;
                Self::write_seg(
                    VMCS_GUEST_SS_SEL,
                    VMCS_GUEST_SS_BASE,
                    VMCS_GUEST_SS_LIMIT,
                    VMCS_GUEST_SS_AR,
                    &self.ss,
                )?;
                Self::write_seg(
                    VMCS_GUEST_DS_SEL,
                    VMCS_GUEST_DS_BASE,
                    VMCS_GUEST_DS_LIMIT,
                    VMCS_GUEST_DS_AR,
                    &self.ds,
                )?;
                Self::write_seg(
                    VMCS_GUEST_ES_SEL,
                    VMCS_GUEST_ES_BASE,
                    VMCS_GUEST_ES_LIMIT,
                    VMCS_GUEST_ES_AR,
                    &self.es,
                )?;
                Self::write_seg(
                    VMCS_GUEST_FS_SEL,
                    VMCS_GUEST_FS_BASE,
                    VMCS_GUEST_FS_LIMIT,
                    VMCS_GUEST_FS_AR,
                    &self.fs,
                )?;
                Self::write_seg(
                    VMCS_GUEST_GS_SEL,
                    VMCS_GUEST_GS_BASE,
                    VMCS_GUEST_GS_LIMIT,
                    VMCS_GUEST_GS_AR,
                    &self.gs,
                )?;
                Self::write_seg(
                    VMCS_GUEST_TR_SEL,
                    VMCS_GUEST_TR_BASE,
                    VMCS_GUEST_TR_LIMIT,
                    VMCS_GUEST_TR_AR,
                    &self.tr,
                )?;
                Self::write_seg(
                    VMCS_GUEST_LDTR_SEL,
                    VMCS_GUEST_LDTR_BASE,
                    VMCS_GUEST_LDTR_LIMIT,
                    VMCS_GUEST_LDTR_AR,
                    &self.ldtr,
                )?;
            }
            if (dirty & DIRTY_DT) != 0 {
                vmwrite_raw(VMCS_GUEST_GDTR_BASE, self.gdtr_base)?;
                vmwrite_raw(VMCS_GUEST_GDTR_LIMIT, self.gdtr_limit as u64)?;
                vmwrite_raw(VMCS_GUEST_IDTR_BASE, self.idtr_base)?;
                vmwrite_raw(VMCS_GUEST_IDTR_LIMIT, self.idtr_limit as u64)?;
            }
            if (dirty & DIRTY_CRS) != 0 {
                let entry_ctls = if (self.efer & EFER_LMA) != 0 {
                    self.ctls.entry_ctls_base | VM_ENTRY_IA32E_MODE
                } else {
                    self.ctls.entry_ctls_base & !VM_ENTRY_IA32E_MODE
                };
                vmwrite_raw(VMCS_VM_ENTRY_CTLS, entry_ctls as u64)?;
                vmwrite_raw(VMCS_GUEST_IA32_EFER, self.efer)?;
            }
            if (dirty & DIRTY_MSRS) != 0 {
                vmwrite_raw(VMCS_GUEST_IA32_PAT, self.pat)?;
                vmwrite_raw(VMCS_GUEST_SYSENTER_CS, (self.sysenter_cs as u32) as u64)?;
                vmwrite_raw(VMCS_GUEST_SYSENTER_ESP, self.sysenter_esp)?;
                vmwrite_raw(VMCS_GUEST_SYSENTER_EIP, self.sysenter_eip)?;
            }
            self.dirty_mask = 0;

            let proc_ctls = if self.irq_window_exit {
                self.ctls.proc_ctls | CPU_BASED_INTR_WINDOW
            } else {
                self.ctls.proc_ctls & !CPU_BASED_INTR_WINDOW
            };
            if proc_ctls != self.written_proc_ctls {
                vmwrite_raw(VMCS_PROC_BASED_CTLS, proc_ctls as u64)?;
                self.written_proc_ctls = proc_ctls;
            }

            vmwrite_raw(VMCS_GUEST_INTR_STATE, self.interruptibility_state as u64)?;
            if (dirty & DIRTY_INIT) != 0 || self.activity_state != self.written_activity_state {
                vmwrite_raw(VMCS_GUEST_ACTIVITY_STATE, self.activity_state as u64)?;
                self.written_activity_state = self.activity_state;
            }
            vmwrite_raw(VMCS_ENTRY_INTR_INFO, self.entry_intr_info as u64)?;
            if (self.entry_intr_info & INTR_INFO_VALID) != 0 {
                if (self.entry_intr_info & INTR_INFO_DELIVER_ERR) != 0 {
                    vmwrite_raw(VMCS_ENTRY_EXC_ERR, self.entry_exception_err as u64)?;
                }
                vmwrite_raw(VMCS_ENTRY_INSN_LEN, self.entry_insn_len as u64)?;
            }
            self.entry_intr_info = 0;
        }
        Ok(())
    }

    unsafe fn read_exit_guest_state(&mut self, cr0_gh_mask: u64, cr4_gh_mask: u64) {
        unsafe {
            let basic_reason = self.exit_reason & 0xffff;
            self.exit_qual = vmread_raw(VMCS_EXIT_QUAL);
            if basic_reason == EXIT_REASON_EXCEPTION_NMI {
                self.exit_intr_info = vmread_raw(VMCS_EXIT_INTR_INFO) as u32;
                self.exit_intr_err = if (self.exit_intr_info & INTR_INFO_DELIVER_ERR) != 0 {
                    vmread_raw(VMCS_EXIT_INTR_ERR) as u32
                } else {
                    0
                };
            }
            self.idt_vectoring_info = vmread_raw(VMCS_IDT_VEC_INFO) as u32;
            self.idt_vectoring_err = if (self.idt_vectoring_info & INTR_INFO_VALID) != 0 {
                vmread_raw(VMCS_IDT_VEC_ERR) as u32
            } else {
                0
            };
            self.exit_insn_len = vmread_raw(VMCS_EXIT_INSN_LEN) as u32;
            if basic_reason == EXIT_REASON_IO_INSTRUCTION {
                self.exit_insn_info = vmread_raw(VMCS_EXIT_INSN_INFO) as u32;
            }

            self.rip = vmread_raw(VMCS_GUEST_RIP);
            self.gprs[GPR_RSP] = vmread_raw(VMCS_GUEST_RSP);
            self.rflags = vmread_raw(VMCS_GUEST_RFLAGS);
            self.interruptibility_state = vmread_raw(VMCS_GUEST_INTR_STATE) as u32;
            self.activity_state = 0;
            self.written_activity_state = 0;

            let hw_cr0 = vmread_raw(VMCS_GUEST_CR0);
            let hw_cr4 = vmread_raw(VMCS_GUEST_CR4);
            self.cr0 = (hw_cr0 & !cr0_gh_mask) | (self.cr0 & cr0_gh_mask);
            self.cr3 = vmread_raw(VMCS_GUEST_CR3);
            self.cr4 = (hw_cr4 & !cr4_gh_mask) | (self.cr4 & cr4_gh_mask);

            // EFER and PAT are trapped via MSR bitmap and updated by software transitions;
            // keep only cs.ar for CPL checks and defer segments/DTs/SYSENTER reads until needed.
            self.cs.ar = vmread_raw(VMCS_GUEST_CS_AR) as u32;
            self.vmcs_stale_mask = STALE_ALL;

            if basic_reason == EXIT_REASON_EPT_VIOLATION || basic_reason == EXIT_REASON_EPT_MISCONFIG
            {
                self.guest_phys_addr = vmread_raw(VMCS_GUEST_PHYS_ADDR);
                self.guest_linear_addr = vmread_raw(VMCS_GUEST_LINEAR_ADDR);
            }
        }
    }

    pub fn enter_guest(
        &mut self,
        thread: &Thread,
        lapic: &VcpuLapic,
        stage2: &Stage2Mmu,
        comm: &mut VcpuCommPage,
    ) -> HvResult<FastExit> {
        ensure_cpu_vmx_enabled(&self.ctls)?;
        self.flush_from_comm(comm);
        lapic.set_tsc_offset(self.tsc_offset);

        let cur_tlb_gen = stage2.tlb_gen();
        let eptp = stage2.root_phys();
        if self.eptp != eptp {
            self.eptp = eptp;
            self.dirty_mask |= DIRTY_EPTP;
            self.flush_ept = true;
        }
        if self.last_tlb_gen != cur_tlb_gen {
            self.last_tlb_gen = cur_tlb_gen;
            self.flush_ept = true;
        }

        // Activity state 0 = Active (runnable)
        self.activity_state = 0;

        if (self.entry_intr_info & INTR_INFO_VALID) == 0 {
            let in_shadow = (self.interruptibility_state & 0x3) != 0;
            let guest_if = (self.rflags & (1 << 9)) != 0 && !in_shadow;
            let (inject_vec, need_window) = lapic.pop_injectable_interrupt(guest_if);
            if let Some(vec) = inject_vec {
                self.entry_intr_info = INTR_INFO_VALID | INTR_TYPE_EXT_INTR | (vec as u32);
                self.entry_exception_err = 0;
                self.entry_insn_len = 0;
            }
            self.irq_window_exit = need_window;
        } else {
            self.irq_window_exit = false;
        }

        let cr0_f0 = self.ctls.cr0_fixed0 & !(CR0_PE | CR0_PG);
        let cr0_f1 = self.ctls.cr0_fixed1;
        let cr4_f0 = self.ctls.cr4_fixed0;
        let cr4_f1 = self.ctls.cr4_fixed1;
        let cr0_gh_mask = cr0_f0 | (!cr0_f1) | CR0_PG | CR0_PE | CR0_CD | CR0_NW;
        let cr4_gh_mask = cr4_f0 | (!cr4_f1);

        x86_64::instructions::interrupts::disable();

        if thread.vcpu_should_abort_entry() {
            x86_64::instructions::interrupts::enable();
            return Ok(FastExit::HostIntr);
        }

        let cur_cpu = current_cpu() as u32;
        let migrated_pcpu = self.last_pcpu != Some(cur_cpu);

        if self.loaded_on_cpu != Some(cur_cpu) {
            if let Err(e) = unsafe { vmclear_raw(self.vmcs_phys) } {
                x86_64::instructions::interrupts::enable();
                return Err(e);
            }
            if let Err(e) = unsafe { vmptrld_raw(self.vmcs_phys) } {
                x86_64::instructions::interrupts::enable();
                return Err(e);
            }
            self.loaded_on_cpu = Some(cur_cpu);
            self.launched = false;
            self.host_state_loaded = false;
            self.cached_host_cr3 = 0;
            self.cached_host_rsp = 0;
            self.written_proc_ctls = u32::MAX;
            self.written_activity_state = u32::MAX;
            self.dirty_mask = DIRTY_ALL;
        }

        let host_gdt = store_gdt();
        let host_idt = store_idt();

        if let Err(e) = unsafe { self.write_host_state(&host_gdt, &host_idt) } {
            let _ = unsafe { vmclear_raw(self.vmcs_phys) };
            self.loaded_on_cpu = None;
            self.launched = false;
            self.host_state_loaded = false;
            self.cached_host_rsp = 0;
            self.written_proc_ctls = u32::MAX;
            self.written_activity_state = u32::MAX;
            x86_64::instructions::interrupts::enable();
            return Err(e);
        }

        if let Err(e) = unsafe {
            self.write_dirty_guest_state(cr0_f0, cr0_f1, cr0_gh_mask, cr4_f0, cr4_f1, cr4_gh_mask)
        } {
            let _ = unsafe { vmclear_raw(self.vmcs_phys) };
            self.loaded_on_cpu = None;
            self.launched = false;
            self.host_state_loaded = false;
            self.cached_host_rsp = 0;
            self.written_proc_ctls = u32::MAX;
            self.written_activity_state = u32::MAX;
            x86_64::instructions::interrupts::enable();
            return Err(e);
        }

        let vpid_enabled = (self.proc2_ctls & SECONDARY_EXEC_ENABLE_VPID) != 0 && self.vpid != 0;
        let owner_slot = &VPID_OWNERS[cur_cpu as usize][(self.vpid as usize) & (TLB_OWNER_SLOTS - 1)];
        if self.flush_ept {
            if let Err(e) = unsafe { invept_raw(self.ctls.ept_vpid_cap, self.eptp) } {
                x86_64::instructions::interrupts::enable();
                return Err(e);
            }
            if vpid_enabled {
                if let Err(e) = unsafe { invvpid_raw(self.ctls.ept_vpid_cap, self.vpid) } {
                    x86_64::instructions::interrupts::enable();
                    return Err(e);
                }
                owner_slot.store(self.vcpu_uid, Ordering::Relaxed);
            }
            self.flush_ept = false;
        } else if vpid_enabled
            && (migrated_pcpu || owner_slot.load(Ordering::Relaxed) != self.vcpu_uid)
        {
            if let Err(e) = unsafe { invvpid_raw(self.ctls.ept_vpid_cap, self.vpid) } {
                x86_64::instructions::interrupts::enable();
                return Err(e);
            }
            owner_slot.store(self.vcpu_uid, Ordering::Relaxed);
        }
        self.last_pcpu = Some(cur_cpu);

        thread.process_stats.stop_cpu_usage_kernel();
        thread.process_stats.start_cpu_usage_uspace();

        let host_cr2 = read_cr2();
        if host_cr2 != self.cr2 {
            unsafe { write_cr2(self.cr2) };
        }

        let host_star = rdmsr(MSR_STAR);
        let host_lstar = rdmsr(MSR_LSTAR);
        let host_cstar = rdmsr(MSR_CSTAR);
        let host_sfmask = rdmsr(MSR_SFMASK);
        let host_kgs = rdmsr(MSR_KERNEL_GS_BASE);
        if self.star != host_star {
            wrmsr(MSR_STAR, self.star);
        }
        if self.lstar != host_lstar {
            wrmsr(MSR_LSTAR, self.lstar);
        }
        if self.cstar != host_cstar {
            wrmsr(MSR_CSTAR, self.cstar);
        }
        if self.sfmask != host_sfmask {
            wrmsr(MSR_SFMASK, self.sfmask);
        }
        if self.kernel_gs_base != host_kgs {
            wrmsr(MSR_KERNEL_GS_BASE, self.kernel_gs_base);
        }

        let cpu_idx = cur_cpu as usize;
        if CPU_CUR_TSC_AUX[cpu_idx].load(Ordering::Relaxed) != self.tsc_aux {
            wrmsr(MSR_TSC_AUX, self.tsc_aux);
            CPU_CUR_TSC_AUX[cpu_idx].store(self.tsc_aux, Ordering::Relaxed);
        }

        lapic.sync_pv_eoi_to_guest(stage2);

        let launched = u64::from(self.launched);
        let enter_rc = unsafe {
            vmx_vmenter_asm(&mut self.gprs, launched, &mut self.cached_host_rsp)
        };

        unsafe {
            load_gdt(&host_gdt);
            load_idt(&host_idt);
        }

        lapic.sync_pv_eoi_from_guest(stage2);

        self.cr2 = read_cr2();
        if self.cr2 != host_cr2 {
            unsafe { write_cr2(host_cr2) };
        }

        self.kernel_gs_base = rdmsr(MSR_KERNEL_GS_BASE);
        if self.star != host_star {
            wrmsr(MSR_STAR, host_star);
        }
        if self.lstar != host_lstar {
            wrmsr(MSR_LSTAR, host_lstar);
        }
        if self.cstar != host_cstar {
            wrmsr(MSR_CSTAR, host_cstar);
        }
        if self.sfmask != host_sfmask {
            wrmsr(MSR_SFMASK, host_sfmask);
        }
        if self.kernel_gs_base != host_kgs {
            wrmsr(MSR_KERNEL_GS_BASE, host_kgs);
        }

        if enter_rc != 0 {
            let insn_err = if enter_rc == 1 {
                unsafe { vmread_raw(VMCS_VM_INSN_ERR) as u32 }
            } else {
                0xffff
            };
            let exit_reason = unsafe { vmread_raw(VMCS_EXIT_REASON) as u32 };
            let exit_qual = unsafe { vmread_raw(VMCS_EXIT_QUAL) };
            let _ = unsafe { vmclear_raw(self.vmcs_phys) };
            self.loaded_on_cpu = None;
            self.launched = false;
            self.host_state_loaded = false;
            self.cached_host_rsp = 0;
            self.written_proc_ctls = u32::MAX;
            self.written_activity_state = u32::MAX;

            thread.process_stats.stop_cpu_usage_uspace();
            thread.process_stats.start_cpu_usage_kernel();
            x86_64::instructions::interrupts::enable();

            log::error!(
                "VMX entry failed (rc={enter_rc} insn_err={insn_err} reason={exit_reason:#x} qual={exit_qual:#x} rip={:#x} cr0={:#x} cr4={:#x} efer={:#x})",
                self.rip,
                self.cr0,
                self.cr4,
                self.efer
            );
            return Err(HvError::HardwareFault);
        }

        let exit_reason = unsafe { vmread_raw(VMCS_EXIT_REASON) as u32 };
        self.exit_reason = exit_reason;
        if (exit_reason & (1 << 31)) != 0 {
            let qual = unsafe { vmread_raw(VMCS_EXIT_QUAL) };
            let _ = unsafe { vmclear_raw(self.vmcs_phys) };
            self.loaded_on_cpu = None;
            self.launched = false;
            self.host_state_loaded = false;
            self.cached_host_rsp = 0;
            self.written_proc_ctls = u32::MAX;
            self.written_activity_state = u32::MAX;

            thread.process_stats.stop_cpu_usage_uspace();
            thread.process_stats.start_cpu_usage_kernel();
            x86_64::instructions::interrupts::enable();

            log::error!(
                "VMX VM-entry failure reason={exit_reason:#x} qual={qual:#x} rip={:#x} cr0={:#x} cr4={:#x} efer={:#x} cs_ar={:#x} ss_ar={:#x} tr_ar={:#x}",
                self.rip,
                self.cr0,
                self.cr4,
                self.efer,
                self.cs.ar,
                self.ss.ar,
                self.tr.ar
            );
            return Err(HvError::HardwareFault);
        }

        self.launched = true;
        unsafe { self.read_exit_guest_state(cr0_gh_mask, cr4_gh_mask) };

        thread.process_stats.stop_cpu_usage_uspace();
        thread.process_stats.start_cpu_usage_kernel();
        x86_64::instructions::interrupts::enable();

        // Re-inject any event whose IDT delivery was interrupted by an EPT violation / VM-exit.
        if (self.idt_vectoring_info & INTR_INFO_VALID) != 0
            && (self.entry_intr_info & INTR_INFO_VALID) == 0
        {
            let vec_type = (self.idt_vectoring_info >> 8) & 0x7;
            if vec_type == 0 || vec_type == 2 || vec_type == 3 {
                self.entry_intr_info = self.idt_vectoring_info;
                self.entry_exception_err = self.idt_vectoring_err;
                self.entry_insn_len = self.exit_insn_len;
            }
        }

        let basic_reason = self.exit_reason & 0xffff;
        let qual = self.exit_qual;
        let insn_len = (self.exit_insn_len as u8).max(1);

        match basic_reason {
            EXIT_REASON_EXTERNAL_INTERRUPT | EXIT_REASON_INIT_SIGNAL => Ok(FastExit::HostIntr),
            EXIT_REASON_EXCEPTION_NMI => {
                let intr_info = self.exit_intr_info;
                if (intr_info & (INTR_INFO_VALID | (0x7 << 8) | 0xff))
                    == (INTR_INFO_VALID | INTR_TYPE_NMI | 2)
                {
                    Ok(FastExit::HostIntr)
                } else {
                    if (intr_info & INTR_INFO_VALID) != 0 {
                        self.entry_intr_info = intr_info;
                        self.entry_exception_err = self.exit_intr_err;
                        self.entry_insn_len = self.exit_insn_len;
                    }
                    Ok(FastExit::EmulateHandled)
                }
            }
            EXIT_REASON_INTERRUPT_WINDOW => {
                self.irq_window_exit = false;
                Ok(FastExit::EmulateHandled)
            }
            EXIT_REASON_CPUID => {
                let func = self.gprs[GPR_RAX] as u32;
                let index = self.gprs[GPR_RCX] as u32;
                let (eax, ebx, ecx, edx) = self.lookup_cpuid(func, index);
                self.gprs[GPR_RAX] = eax as u64;
                self.gprs[GPR_RBX] = ebx as u64;
                self.gprs[GPR_RCX] = ecx as u64;
                self.gprs[GPR_RDX] = edx as u64;
                self.advance_rip(insn_len);
                Ok(FastExit::Cpuid)
            }
            EXIT_REASON_HLT => {
                self.activity_state = 0;
                self.advance_rip(insn_len);
                Ok(FastExit::Hlt)
            }
            EXIT_REASON_INVD | EXIT_REASON_WBINVD => {
                self.advance_rip(insn_len);
                Ok(FastExit::EmulateHandled)
            }
            EXIT_REASON_CR_ACCESS => {
                self.handle_cr_access(lapic, qual, insn_len);
                Ok(FastExit::EmulateHandled)
            }
            EXIT_REASON_IO_INSTRUCTION => {
                let size = ((qual & 0x7) as u8) + 1;
                let is_in = (qual & (1 << 3)) != 0;
                let port = ((qual >> 16) & 0xffff) as u16;
                if (qual & (1 << 4)) != 0 {
                    if is_in {
                        self.inject_gp0();
                        return Ok(FastExit::EmulateHandled);
                    }
                    let addr_size = match (self.exit_insn_info >> 7) & 0x7 {
                        0 => 2,
                        1 => 4,
                        _ => 8,
                    };
                    let rep = (qual & (1 << 5)) != 0;
                    return Ok(FastExit::PioStringOut {
                        port,
                        size,
                        addr_size,
                        rep,
                        insn_len,
                    });
                }
                let write = if is_in {
                    None
                } else {
                    let mask = match size {
                        1 => 0xff,
                        2 => 0xffff,
                        _ => 0xffff_ffff,
                    };
                    Some((self.gprs[GPR_RAX] & mask) as u32)
                };
                self.sync_pio_to_comm(comm);
                comm.exit = VmExitAbi::from_exit(VmExit::Io { port, write, size });
                Ok(FastExit::Pio {
                    port,
                    write,
                    size,
                    insn_len,
                })
            }
            EXIT_REASON_MSR_READ => {
                let msr = self.gprs[GPR_RCX] as u32;
                match msr {
                    MSR_IA32_EFER => {
                        self.complete_rdmsr(self.efer, insn_len);
                        Ok(FastExit::EmulateHandled)
                    }
                    MSR_PAT => {
                        self.complete_rdmsr(self.pat, insn_len);
                        Ok(FastExit::EmulateHandled)
                    }
                    MSR_TSC_AUX => {
                        self.complete_rdmsr(self.tsc_aux, insn_len);
                        Ok(FastExit::EmulateHandled)
                    }
                    MSR_IA32_TSC => {
                        let tsc = crate::arch::time::rdtsc_now().wrapping_add(self.tsc_offset);
                        self.complete_rdmsr(tsc, insn_len);
                        Ok(FastExit::EmulateHandled)
                    }
                    MSR_IA32_TSC_ADJUST => {
                        self.complete_rdmsr(self.guest_tsc_adjust, insn_len);
                        Ok(FastExit::EmulateHandled)
                    }
                    MSR_STAR => {
                        self.complete_rdmsr(self.star, insn_len);
                        Ok(FastExit::EmulateHandled)
                    }
                    MSR_LSTAR => {
                        self.complete_rdmsr(self.lstar, insn_len);
                        Ok(FastExit::EmulateHandled)
                    }
                    MSR_CSTAR => {
                        self.complete_rdmsr(self.cstar, insn_len);
                        Ok(FastExit::EmulateHandled)
                    }
                    MSR_SFMASK => {
                        self.complete_rdmsr(self.sfmask, insn_len);
                        Ok(FastExit::EmulateHandled)
                    }
                    _ => Ok(FastExit::MsrRead { msr, insn_len }),
                }
            }
            EXIT_REASON_MSR_WRITE => {
                let msr = self.gprs[GPR_RCX] as u32;
                let val = ((self.gprs[GPR_RDX] & 0xffff_ffff) << 32)
                    | (self.gprs[GPR_RAX] & 0xffff_ffff);
                match msr {
                    MSR_IA32_EFER => {
                        self.efer = val & !EFER_LMA;
                        self.sync_lma();
                        self.advance_rip(insn_len);
                        Ok(FastExit::EmulateHandled)
                    }
                    MSR_PAT => {
                        self.sync_guest_state(STALE_SYSENTER);
                        self.pat = val;
                        self.dirty_mask |= DIRTY_MSRS;
                        self.advance_rip(insn_len);
                        Ok(FastExit::EmulateHandled)
                    }
                    MSR_STAR => {
                        self.star = val;
                        self.advance_rip(insn_len);
                        Ok(FastExit::EmulateHandled)
                    }
                    MSR_LSTAR => {
                        if !is_canonical(val) {
                            self.inject_gp0();
                        } else {
                            self.lstar = val;
                            self.advance_rip(insn_len);
                        }
                        Ok(FastExit::EmulateHandled)
                    }
                    MSR_CSTAR => {
                        if !is_canonical(val) {
                            self.inject_gp0();
                        } else {
                            self.cstar = val;
                            self.advance_rip(insn_len);
                        }
                        Ok(FastExit::EmulateHandled)
                    }
                    MSR_SFMASK => {
                        self.sfmask = val;
                        self.advance_rip(insn_len);
                        Ok(FastExit::EmulateHandled)
                    }
                    MSR_TSC_AUX => {
                        self.tsc_aux = val;
                        self.advance_rip(insn_len);
                        Ok(FastExit::EmulateHandled)
                    }
                    MSR_IA32_TSC => {
                        let new_off = val.wrapping_sub(crate::arch::time::rdtsc_now());
                        let delta = new_off.wrapping_sub(self.tsc_offset);
                        self.tsc_offset = new_off;
                        self.guest_tsc_adjust = self.guest_tsc_adjust.wrapping_add(delta);
                        self.dirty_mask |= DIRTY_TSC_OFFSET;
                        lapic.set_tsc_offset(new_off);
                        self.advance_rip(insn_len);
                        Ok(FastExit::EmulateHandled)
                    }
                    MSR_IA32_TSC_ADJUST => {
                        let delta = val.wrapping_sub(self.guest_tsc_adjust);
                        self.guest_tsc_adjust = val;
                        self.tsc_offset = self.tsc_offset.wrapping_add(delta);
                        self.dirty_mask |= DIRTY_TSC_OFFSET;
                        lapic.set_tsc_offset(self.tsc_offset);
                        self.advance_rip(insn_len);
                        Ok(FastExit::EmulateHandled)
                    }
                    _ => Ok(FastExit::MsrWrite { msr, val, insn_len }),
                }
            }
            EXIT_REASON_XSETBV => {
                let index = self.gprs[GPR_RCX] as u32;
                let val = ((self.gprs[GPR_RDX] & 0xffff_ffff) << 32)
                    | (self.gprs[GPR_RAX] & 0xffff_ffff);
                let valid = super::validate_xsetbv(self.cpl(), self.cr4, index, val, HOST_XCR0);
                if valid {
                    self.guest_xcr0 = val;
                    unsafe { xsetbv_raw(0, val) };
                    crate::vmm::vcpu_thread::record_active_xcr0(val);
                    self.advance_rip(insn_len);
                } else {
                    self.inject_gp0();
                }
                Ok(FastExit::EmulateHandled)
            }
            EXIT_REASON_VMCALL => {
                let ret = if self.cpl() == 0 {
                    (-1000i64) as u64
                } else {
                    (-1i64) as u64
                };
                self.gprs[GPR_RAX] = ret;
                self.advance_rip(insn_len);
                Ok(FastExit::EmulateHandled)
            }
            EXIT_REASON_VMCLEAR
            | EXIT_REASON_VMLAUNCH
            | EXIT_REASON_VMPTRLD
            | EXIT_REASON_VMPTRST
            | EXIT_REASON_VMREAD
            | EXIT_REASON_VMRESUME
            | EXIT_REASON_VMWRITE
            | EXIT_REASON_VMOFF
            | EXIT_REASON_VMON
            | EXIT_REASON_INVEPT
            | EXIT_REASON_INVVPID
            | EXIT_REASON_MWAIT_INSTRUCTION
            | EXIT_REASON_MONITOR_INSTRUCTION => {
                self.inject_exception(6, None);
                Ok(FastExit::EmulateHandled)
            }
            EXIT_REASON_EPT_VIOLATION | EXIT_REASON_EPT_MISCONFIG => {
                let is_write = (qual & (1 << 1)) != 0;
                let gpa = self.guest_phys_addr;
                if exit_reason == EXIT_REASON_EPT_VIOLATION
                    && stage2.handle_page_fault(gpa, is_write)?
                {
                    return Ok(FastExit::EmulateHandled);
                }
                let gva = ((qual & (1 << 7)) != 0).then_some(self.guest_linear_addr);
                self.sync_to_comm(comm);
                comm.exit = VmExitAbi::from_exit(VmExit::MmioFault {
                    gpa,
                    gva,
                    is_write,
                    insn_len: 0,
                    insn: [0u8; 16],
                    syndrome: 0,
                });
                Ok(FastExit::MmioFault { gpa, is_write })
            }
            EXIT_REASON_TRIPLE_FAULT => {
                log::error!(
                    "VMX TRIPLE_FAULT: rip={:#x} rsp={:#x} cr0={:#x} cr2={:#x} cr3={:#x} cr4={:#x} efer={:#x}",
                    self.rip,
                    self.gprs[GPR_RSP],
                    self.cr0,
                    self.cr2,
                    self.cr3,
                    self.cr4,
                    self.efer
                );
                Ok(FastExit::Shutdown)
            }
            other => {
                log::error!(
                    "Unhandled VMX exit {other:#x} qual={qual:#x} rip={:#x}",
                    self.rip
                );
                Err(HvError::HardwareFault)
            }
        }
    }
}
