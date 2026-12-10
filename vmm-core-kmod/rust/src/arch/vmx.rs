// SPDX-License-Identifier: GPL-2.0
// KVM-independent Intel VT-x (`VMX` + `EPT`) Ring-0 hardware virtualization backend for `airlock.ko`.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::sync::atomic::{AtomicU64, Ordering};

use vmm_core::host::abi::{
    SegRegAbi, VcpuCommPage, VmEntryAbi, GPR_R10, GPR_R11, GPR_R12, GPR_R13, GPR_R14, GPR_R15,
    GPR_R8, GPR_R9, GPR_RAX, GPR_RBP, GPR_RBX, GPR_RCX, GPR_RDI, GPR_RDX, GPR_RSI, GPR_RSP,
    SEG_BASE_DS, SEG_BASE_ES, SEG_BASE_FS, SEG_BASE_GS, SEG_BASE_SS, SYNC_GPRS, SYNC_PC_PSTATE,
    SYNC_SYSREGS,
};
use vmm_core::host::{
    DtReg, DtRegVal, HvArchFeature, HvError, HvResult, Reg, RegEntry, RegId, RegVal, SReg, SegReg,
    SegRegVal, VmEntry,
};
use vmm_core::hw::reg::SegAccess;

use super::{FastExit, StringPioRegs};
use crate::kapi::{
    airlock_kapi_guest_fpu_ctx_init, airlock_kapi_guest_fpu_ctx_invalidate,
    airlock_kapi_vmx_alloc_vpid, airlock_kapi_vmx_free_vpid, airlock_kapi_vmx_hoist_flush,
    airlock_kapi_vmx_prepare_cpu, airlock_kapi_vmx_run_slice, airlock_kapi_vmx_sync_guest_state,
    rdtsc_now, try_box, AirlockGuestFpuCtx, AirlockVmxSeg, AirlockVmxState, ContigPages,
    VmxVmcsSlot, AIRLOCK_VMX_DIRTY_ALL, AIRLOCK_VMX_DIRTY_APICV_MODE, AIRLOCK_VMX_DIRTY_CRS,
    AIRLOCK_VMX_DIRTY_DT, AIRLOCK_VMX_DIRTY_EPTP, AIRLOCK_VMX_DIRTY_INTR_STATE,
    AIRLOCK_VMX_DIRTY_MSRS, AIRLOCK_VMX_DIRTY_RFLAGS, AIRLOCK_VMX_DIRTY_RIP, AIRLOCK_VMX_DIRTY_RSP,
    AIRLOCK_VMX_DIRTY_SEGS, AIRLOCK_VMX_DIRTY_TSC_OFFSET, AIRLOCK_VMX_STALE_ALL,
    AIRLOCK_VMX_STALE_CRS, AIRLOCK_VMX_STALE_CS_AR, AIRLOCK_VMX_STALE_DT,
    AIRLOCK_VMX_STALE_INTR_STATE, AIRLOCK_VMX_STALE_RFLAGS, AIRLOCK_VMX_STALE_RIP,
    AIRLOCK_VMX_STALE_RSP, AIRLOCK_VMX_STALE_SEGS, AIRLOCK_VMX_STALE_SYSENTER,
};
use crate::kerr;
use crate::lapic::{APIC_BASE_EN, APIC_BASE_EXTD, VcpuLapic};
use crate::stage2::Stage2Mmu;

const MSR_IA32_TSC: u32 = 0x0000_0010;
const MSR_IA32_FEATURE_CONTROL: u32 = 0x0000_003a;
const MSR_IA32_TSC_ADJUST: u32 = 0x0000_003b;
const MSR_IA32_SPEC_CTRL: u32 = 0x0000_0048;
const MSR_IA32_PRED_CMD: u32 = 0x0000_0049;
const MSR_MTRRCAP: u32 = 0x0000_00fe;
const MSR_IA32_ARCH_CAPABILITIES: u32 = 0x0000_010a;
const MSR_SYSENTER_CS: u32 = 0x0000_0174;
const MSR_SYSENTER_ESP: u32 = 0x0000_0175;
const MSR_SYSENTER_EIP: u32 = 0x0000_0176;
const MSR_IA32_MISC_ENABLE: u32 = 0x0000_01a0;
const MSR_PAT: u32 = 0x0000_0277;

const MSR_IA32_VMX_BASIC: u32 = 0x0000_0480;
const MSR_IA32_VMX_PINBASED_CTLS: u32 = 0x0000_0481;
const MSR_IA32_VMX_PROCBASED_CTLS: u32 = 0x0000_0482;
const MSR_IA32_VMX_EXIT_CTLS: u32 = 0x0000_0483;
const MSR_IA32_VMX_ENTRY_CTLS: u32 = 0x0000_0484;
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

const CR0_TS: u64 = 1 << 3;
const CR0_PG: u64 = 1 << 31;
const EFER_LME: u64 = 1 << 8;
const EFER_LMA: u64 = 1 << 10;
const DEFAULT_PAT: u64 = 0x0007_0406_0007_0406;

// Pin-based VM-execution controls
const PIN_BASED_EXT_INTR_MASK: u32 = 1 << 0;
const PIN_BASED_NMI_EXITING: u32 = 1 << 3;
const PIN_BASED_VIRTUAL_NMIS: u32 = 1 << 5;

// Primary processor-based VM-execution controls
const CPU_BASED_TSC_OFFSETING: u32 = 1 << 3;
const CPU_BASED_HLT_EXITING: u32 = 1 << 7;
const CPU_BASED_MWAIT_EXITING: u32 = 1 << 10;
const CPU_BASED_CR8_LOAD_EXITING: u32 = 1 << 19;
const CPU_BASED_CR8_STORE_EXITING: u32 = 1 << 20;
const CPU_BASED_TPR_SHADOW: u32 = 1 << 21;
const CPU_BASED_MONITOR_EXITING: u32 = 1 << 29;
const CPU_BASED_UNCOND_IO_EXITING: u32 = 1 << 24;
const CPU_BASED_USE_MSR_BITMAPS: u32 = 1 << 28;
const CPU_BASED_ACTIVATE_SECONDARY: u32 = 1 << 31;

// Secondary processor-based VM-execution controls
const SECONDARY_EXEC_ENABLE_EPT: u32 = 1 << 1;
const SECONDARY_EXEC_RDTSCP: u32 = 1 << 3;
const SECONDARY_EXEC_VIRTUALIZE_X2APIC_MODE: u32 = 1 << 4;
const SECONDARY_EXEC_ENABLE_VPID: u32 = 1 << 5;
const SECONDARY_EXEC_UNRESTRICTED_GUEST: u32 = 1 << 7;
const SECONDARY_EXEC_APIC_REGISTER_VIRT: u32 = 1 << 8;
const SECONDARY_EXEC_VIRTUAL_INTR_DELIVERY: u32 = 1 << 9;
const SECONDARY_EXEC_ENABLE_INVPCID: u32 = 1 << 12;

// VM-exit controls
const VM_EXIT_HOST_ADDR_SPACE_SIZE: u32 = 1 << 9;
const VM_EXIT_SAVE_IA32_PAT: u32 = 1 << 18;
const VM_EXIT_LOAD_IA32_PAT: u32 = 1 << 19;
const VM_EXIT_SAVE_IA32_EFER: u32 = 1 << 20;
const VM_EXIT_LOAD_IA32_EFER: u32 = 1 << 21;

// VM-entry controls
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
const EXIT_REASON_TPR_BELOW_THRESHOLD: u32 = 43;
const EXIT_REASON_EOI_INDUCED: u32 = 45;
const EXIT_REASON_EPT_VIOLATION: u32 = 48;
const EXIT_REASON_EPT_MISCONFIG: u32 = 49;
const EXIT_REASON_INVEPT: u32 = 50;
const EXIT_REASON_INVVPID: u32 = 53;
const EXIT_REASON_WBINVD: u32 = 54;
const EXIT_REASON_XSETBV: u32 = 55;
const EXIT_REASON_APIC_WRITE: u32 = 56;

static NEXT_VMX_VCPU_UID: AtomicU64 = AtomicU64::new(1);

#[inline]
fn rdmsr_raw(msr: u32) -> u64 {
    let (low, high): (u32, u32);
    unsafe {
        core::arch::asm!(
            "rdmsr",
            in("ecx") msr,
            out("eax") low,
            out("edx") high,
            options(nomem, nostack, preserves_flags),
        );
    }
    ((high as u64) << 32) | (low as u64)
}

#[inline]
fn adjust_ctls(msr: u32, desired: u32, required: u32) -> Option<u32> {
    let raw = rdmsr_raw(msr);
    let fixed0 = raw as u32;
    let fixed1 = (raw >> 32) as u32;
    let val = (desired | fixed0) & fixed1;
    ((val & required) == required).then_some(val)
}

struct VmxControlConfig {
    pin_ctls: u32,
    proc_ctls: u32,
    proc2_ctls: u32,
    exit_ctls: u32,
    entry_ctls_base: u32,
    apicv_supported: bool,
}

fn probe_vmx_controls() -> Option<VmxControlConfig> {
    if core::arch::x86_64::__cpuid(0).eax < 1 {
        return None;
    }
    let l1 = core::arch::x86_64::__cpuid(1);
    if (l1.ecx & (1 << 5)) == 0 {
        return None;
    }
    let feat_ctl = rdmsr_raw(MSR_IA32_FEATURE_CONTROL);
    if (feat_ctl & 1) != 0 && (feat_ctl & 0x4) == 0 {
        return None;
    }

    let basic = rdmsr_raw(MSR_IA32_VMX_BASIC);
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
    let proc_ctls_fallback = adjust_ctls(proc_msr, proc_opt, proc_req)?;

    let proc2_req = SECONDARY_EXEC_ENABLE_EPT | SECONDARY_EXEC_UNRESTRICTED_GUEST;
    let proc2_opt = proc2_req
        | SECONDARY_EXEC_ENABLE_VPID
        | SECONDARY_EXEC_RDTSCP
        | SECONDARY_EXEC_ENABLE_INVPCID;
    let proc2_ctls_fallback = adjust_ctls(MSR_IA32_VMX_PROCBASED_CTLS2, proc2_opt, proc2_req)?;

    let proc_apicv_req = (proc_req & !(CPU_BASED_CR8_LOAD_EXITING | CPU_BASED_CR8_STORE_EXITING))
        | CPU_BASED_TPR_SHADOW;
    let proc_apicv_opt = (proc_opt & !(CPU_BASED_CR8_LOAD_EXITING | CPU_BASED_CR8_STORE_EXITING))
        | CPU_BASED_TPR_SHADOW;
    let proc2_apicv_req = proc2_req
        | SECONDARY_EXEC_VIRTUALIZE_X2APIC_MODE
        | SECONDARY_EXEC_APIC_REGISTER_VIRT
        | SECONDARY_EXEC_VIRTUAL_INTR_DELIVERY;
    let proc2_apicv_opt = proc2_opt
        | SECONDARY_EXEC_VIRTUALIZE_X2APIC_MODE
        | SECONDARY_EXEC_APIC_REGISTER_VIRT
        | SECONDARY_EXEC_VIRTUAL_INTR_DELIVERY;

    let (proc_ctls, proc2_ctls, apicv_supported) = match (
        adjust_ctls(proc_msr, proc_apicv_opt, proc_apicv_req),
        adjust_ctls(MSR_IA32_VMX_PROCBASED_CTLS2, proc2_apicv_opt, proc2_apicv_req),
    ) {
        (Some(p1), Some(p2))
            if (p1 & (CPU_BASED_CR8_LOAD_EXITING | CPU_BASED_CR8_STORE_EXITING)) == 0 =>
        {
            // Keep VIRTUALIZE_X2APIC_MODE cleared initially; enabled dynamically on APIC_BASE_EXTD.
            (p1, p2 & !SECONDARY_EXEC_VIRTUALIZE_X2APIC_MODE, true)
        }
        _ => (proc_ctls_fallback, proc2_ctls_fallback, false),
    };

    let exit_req = VM_EXIT_HOST_ADDR_SPACE_SIZE
        | VM_EXIT_SAVE_IA32_PAT
        | VM_EXIT_LOAD_IA32_PAT
        | VM_EXIT_SAVE_IA32_EFER
        | VM_EXIT_LOAD_IA32_EFER;
    let exit_ctls = adjust_ctls(exit_msr, exit_req, exit_req)?;

    let entry_req = VM_ENTRY_LOAD_IA32_PAT | VM_ENTRY_LOAD_IA32_EFER;
    let entry_ctls_base = adjust_ctls(entry_msr, entry_req, entry_req)?;

    let ept_cap = rdmsr_raw(MSR_IA32_VMX_EPT_VPID_CAP);
    let has_pwl4 = (ept_cap & (1 << 6)) != 0;
    let has_mt = (ept_cap & ((1 << 8) | (1 << 14))) != 0;
    if !has_pwl4 || !has_mt {
        return None;
    }

    Some(VmxControlConfig {
        pin_ctls,
        proc_ctls,
        proc2_ctls,
        exit_ctls,
        entry_ctls_base,
        apicv_supported,
    })
}

pub fn is_supported() -> bool {
    probe_vmx_controls().is_some()
}

#[inline]
fn msr_bitmap_pos(msr: u32) -> Option<(usize, usize, usize, u8)> {
    let (base, rd_off, wr_off) = if msr <= 0x1fff {
        (0u32, 0usize, 0x800usize)
    } else if (0xc000_0000..=0xc000_1fff).contains(&msr) {
        (0xc000_0000u32, 0x400usize, 0xc00usize)
    } else {
        return None;
    };
    let rel = (msr - base) as usize;
    Some((rd_off, wr_off, rel / 8, 1u8 << (rel % 8)))
}

fn clear_vmx_msr_read_intercept(bitmap: &mut [u8], msr: u32) {
    if let Some((rd_off, _, byte_idx, bit_mask)) = msr_bitmap_pos(msr) {
        bitmap[rd_off + byte_idx] &= !bit_mask;
    }
}

fn clear_vmx_msr_write_intercept(bitmap: &mut [u8], msr: u32) {
    if let Some((_, wr_off, byte_idx, bit_mask)) = msr_bitmap_pos(msr) {
        bitmap[wr_off + byte_idx] &= !bit_mask;
    }
}

fn clear_vmx_msr_intercept(bitmap: &mut [u8], msr: u32) {
    clear_vmx_msr_read_intercept(bitmap, msr);
    clear_vmx_msr_write_intercept(bitmap, msr);
}

pub struct VmxSharedTables {
    _msr_bitmap_base: ContigPages,
    pub msr_bitmap_base_phys: u64,
    _msr_bitmap_x2apic: Option<ContigPages>,
    pub msr_bitmap_x2apic_phys: u64,
    ctls: VmxControlConfig,
}

impl VmxSharedTables {
    pub fn new() -> HvResult<Self> {
        let ctls = probe_vmx_controls().ok_or(HvError::Unsupported)?;
        let msr_bitmap_base = ContigPages::alloc_order(0).map_err(|_| HvError::NoMemory)?;
        let msr_bitmap_base_phys = msr_bitmap_base.phys();

        let bm_slice = unsafe {
            core::slice::from_raw_parts_mut(msr_bitmap_base.virt(), msr_bitmap_base.byte_len())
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
        for msr in [
            MSR_IA32_TSC,
            MSR_PAT,
            MSR_IA32_EFER,
            MSR_STAR,
            MSR_LSTAR,
            MSR_CSTAR,
            MSR_SFMASK,
        ] {
            clear_vmx_msr_read_intercept(bm_slice, msr);
        }
        if (ctls.proc2_ctls & SECONDARY_EXEC_RDTSCP) != 0 {
            clear_vmx_msr_read_intercept(bm_slice, MSR_TSC_AUX);
        }

        let (msr_bitmap_x2apic, msr_bitmap_x2apic_phys) = if ctls.apicv_supported {
            let x2_bm = ContigPages::alloc_order(0).map_err(|_| HvError::NoMemory)?;
            let x2_phys = x2_bm.phys();
            let x2_slice =
                unsafe { core::slice::from_raw_parts_mut(x2_bm.virt(), x2_bm.byte_len()) };
            x2_slice.copy_from_slice(bm_slice);

            for msr in [0x802u32, 0x803, 0x808, 0x80a, 0x80d, 0x80f] {
                clear_vmx_msr_read_intercept(x2_slice, msr);
            }
            for msr in 0x810u32..=0x828 {
                clear_vmx_msr_read_intercept(x2_slice, msr);
            }
            clear_vmx_msr_read_intercept(x2_slice, 0x830);
            for msr in 0x832u32..=0x838 {
                clear_vmx_msr_read_intercept(x2_slice, msr);
            }
            clear_vmx_msr_read_intercept(x2_slice, 0x83e);

            for msr in [0x808u32, 0x80b, 0x83f] {
                clear_vmx_msr_write_intercept(x2_slice, msr);
            }
            (Some(x2_bm), x2_phys)
        } else {
            (None, 0)
        };

        Ok(Self {
            _msr_bitmap_base: msr_bitmap_base,
            msr_bitmap_base_phys,
            _msr_bitmap_x2apic: msr_bitmap_x2apic,
            msr_bitmap_x2apic_phys,
            ctls,
        })
    }

    #[inline]
    pub fn uses_vapic(&self) -> bool {
        self.ctls.apicv_supported && self.msr_bitmap_x2apic_phys != 0
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SegKind {
    CodeOrData,
    Tr,
    Ldtr,
}

fn seg_to_vmx(val: SegRegVal, kind: SegKind) -> AirlockVmxSeg {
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
            // Intel SDM 27.3.1.2: TR must be usable, present, S=0, and 32/64-bit Busy TSS (0xb).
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
    AirlockVmxSeg {
        base: val.base,
        limit: val.limit,
        ar,
        selector: val.selector,
        _pad: [0; 3],
    }
}

fn vmx_to_seg(seg: AirlockVmxSeg) -> SegRegVal {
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

fn host_xcr0_allow_mask() -> u64 {
    super::host_xcr0_allow_mask()
}

pub struct VmxVcpu {
    vmcs_slot: VmxVmcsSlot,
    vmcs_page: ContigPages,
    fpu_page: ContigPages,
    fpu_ctx: Box<UnsafeCell<AirlockGuestFpuCtx>>,
    state: AirlockVmxState,
    vmcs_initialized: u8,
    apicv_enabled: bool,
    x2apic_virt_active: bool,
    msr_bitmap_base_pa: u64,
    msr_bitmap_x2apic_pa: u64,
    guest_xcr0: u64,
    host_xcr0_allow: u64,
    host_arch_caps: u64,
    guest_misc_enable: u64,
    guest_spec_ctrl: u64,
    guest_tsc_adjust: u64,
    last_tlb_gen: u64,
    cpuids: Vec<HvArchFeature>,
}

impl Drop for VmxVcpu {
    fn drop(&mut self) {
        unsafe { airlock_kapi_vmx_hoist_flush() };
        if self.state.vpid != 0 {
            unsafe { airlock_kapi_vmx_free_vpid(self.state.vpid) };
            self.state.vpid = 0;
        }
    }
}

impl VmxVcpu {
    pub fn new(shared: &VmxSharedTables, eptp: u64, vapic_pa: u64) -> HvResult<Self> {
        let vmcs_page = ContigPages::alloc_order(0).map_err(|_| HvError::NoMemory)?;
        let fpu_page = ContigPages::alloc_order(0).map_err(|_| HvError::NoMemory)?;
        let fpu_ctx =
            try_box(UnsafeCell::new(AirlockGuestFpuCtx::default())).map_err(|_| HvError::NoMemory)?;
        unsafe { airlock_kapi_guest_fpu_ctx_init(fpu_ctx.get()) };
        let vmcs_slot = VmxVmcsSlot::alloc(vmcs_page.phys(), vmcs_page.virt() as *mut c_void)
            .map_err(|_| HvError::NoMemory)?;

        let mut proc2_ctls = shared.ctls.proc2_ctls;
        let vpid = if (proc2_ctls & SECONDARY_EXEC_ENABLE_VPID) != 0 {
            let alloc = unsafe { airlock_kapi_vmx_alloc_vpid() };
            if alloc == 0 {
                proc2_ctls &= !SECONDARY_EXEC_ENABLE_VPID;
            }
            alloc
        } else {
            0
        };
        let vcpu_uid = NEXT_VMX_VCPU_UID.fetch_add(1, Ordering::Relaxed);
        let apicv_enabled = shared.uses_vapic() && vapic_pa != 0;

        let mut st = AirlockVmxState::default();
        st.msr_bitmap_pa = shared.msr_bitmap_base_phys;
        st.vcpu_uid = vcpu_uid;
        st.pin_ctls = shared.ctls.pin_ctls;
        st.proc_ctls = shared.ctls.proc_ctls;
        st.proc2_ctls = proc2_ctls & !SECONDARY_EXEC_VIRTUALIZE_X2APIC_MODE;
        st.exit_ctls = shared.ctls.exit_ctls;
        st.entry_ctls_base = shared.ctls.entry_ctls_base;
        st.vpid = vpid;
        st.vapic_page_pa = if apicv_enabled { vapic_pa } else { 0 };
        st.apicv_enabled = u8::from(apicv_enabled);

        let mut vcpu = Self {
            vmcs_slot,
            vmcs_page,
            fpu_page,
            fpu_ctx,
            state: st,
            vmcs_initialized: 0,
            apicv_enabled,
            x2apic_virt_active: false,
            msr_bitmap_base_pa: shared.msr_bitmap_base_phys,
            msr_bitmap_x2apic_pa: shared.msr_bitmap_x2apic_phys,
            guest_xcr0: 1,
            host_xcr0_allow: host_xcr0_allow_mask(),
            host_arch_caps: super::host_arch_caps(),
            guest_misc_enable: 1,
            guest_spec_ctrl: 0,
            guest_tsc_adjust: 0,
            last_tlb_gen: 0,
            cpuids: Vec::new(),
        };
        vcpu.reset_state(eptp);
        Ok(vcpu)
    }

    fn reset_fpu_area(&mut self) {
        unsafe {
            airlock_kapi_guest_fpu_ctx_invalidate(self.fpu_ctx.get());
            core::ptr::write_bytes(self.fpu_page.virt(), 0, 4096);
            (self.fpu_page.virt() as *mut u16).write(0x037f);
            (self.fpu_page.virt().add(24) as *mut u32).write(0x1f80);
        }
    }

    fn reset_state(&mut self, eptp: u64) {
        unsafe { airlock_kapi_vmx_hoist_flush() };
        self.reset_fpu_area();
        self.guest_xcr0 = 1;
        self.guest_misc_enable = 1;
        self.guest_spec_ctrl = 0;
        self.last_tlb_gen = 0;
        self.x2apic_virt_active = false;

        let keep_vcpu_uid = self.state.vcpu_uid;
        let keep_pin = self.state.pin_ctls;
        let keep_proc = self.state.proc_ctls;
        let keep_proc2 = self.state.proc2_ctls & !SECONDARY_EXEC_VIRTUALIZE_X2APIC_MODE;
        let keep_exit = self.state.exit_ctls;
        let keep_entry = self.state.entry_ctls_base;
        let keep_vpid = self.state.vpid;
        let keep_tsc_off = self.state.tsc_offset;
        let keep_vapic_pa = self.state.vapic_page_pa;
        let keep_apicv_enabled = self.state.apicv_enabled;

        self.state = AirlockVmxState::default();
        self.state.msr_bitmap_pa = self.msr_bitmap_base_pa;
        self.state.vcpu_uid = keep_vcpu_uid;
        self.state.pin_ctls = keep_pin;
        self.state.proc_ctls = keep_proc;
        self.state.proc2_ctls = keep_proc2;
        self.state.exit_ctls = keep_exit;
        self.state.entry_ctls_base = keep_entry;
        self.state.vpid = keep_vpid;
        self.state.tsc_offset = keep_tsc_off;
        self.state.vapic_page_pa = keep_vapic_pa;
        self.state.apicv_enabled = keep_apicv_enabled;
        self.state.eptp = eptp;
        self.state.flush_ept = 1;

        self.state.cs = AirlockVmxSeg {
            selector: 0xf000,
            base: 0xffff_0000,
            limit: 0xffff,
            ar: 0x009b,
            _pad: [0; 3],
        };
        let data_seg = AirlockVmxSeg {
            selector: 0,
            base: 0,
            limit: 0xffff,
            ar: 0x0093,
            _pad: [0; 3],
        };
        self.state.ss = data_seg;
        self.state.ds = data_seg;
        self.state.es = data_seg;
        self.state.fs = data_seg;
        self.state.gs = data_seg;
        self.state.tr = AirlockVmxSeg {
            selector: 0,
            base: 0,
            limit: 0xffff,
            ar: 0x008b,
            _pad: [0; 3],
        };
        self.state.ldtr = AirlockVmxSeg {
            selector: 0,
            base: 0,
            limit: 0xffff,
            ar: 0x1_0000,
            _pad: [0; 3],
        };
        self.state.gdtr_limit = 0xffff;
        self.state.idtr_limit = 0xffff;
        self.state.cr0 = 0x6000_0010;
        self.state.dr6 = 0xffff_0ff0;
        self.state.dr7 = 0x0000_0400;
        self.state.rflags = 0x2;
        self.state.rip = 0xfff0;
        self.state.pat = DEFAULT_PAT;
        self.state.dirty_mask = AIRLOCK_VMX_DIRTY_ALL;
    }

    #[inline]
    fn sync_guest_state(&mut self, mask: u32) {
        let pending = self.state.vmcs_stale_mask & mask;
        if pending != 0 {
            unsafe {
                airlock_kapi_vmx_sync_guest_state(
                    &mut self.state,
                    self.vmcs_slot.as_ptr(),
                    pending,
                );
            }
        }
    }

    #[inline]
    fn sync_lma(&mut self) {
        // Sync stale CRS/SEGS/SYSENTER before reading `cr0` or setting DIRTY_CRS/SEGS/MSRS.
        self.sync_guest_state(
            AIRLOCK_VMX_STALE_CRS | AIRLOCK_VMX_STALE_SEGS | AIRLOCK_VMX_STALE_SYSENTER,
        );
        if (self.state.cr0 & CR0_PG) != 0 && (self.state.efer & EFER_LME) != 0 {
            self.state.efer |= EFER_LMA;
            if (self.state.tr.ar & 0xf) != 0xb || (self.state.tr.ar & 0x1_0000) != 0 {
                self.state.tr.ar = ((self.state.tr.ar & 0xf0f0) & !0x10) | 0x8b;
                self.state.dirty_mask |= AIRLOCK_VMX_DIRTY_SEGS;
            }
        } else {
            self.state.efer &= !EFER_LMA;
        }
        self.state.dirty_mask |= AIRLOCK_VMX_DIRTY_CRS | AIRLOCK_VMX_DIRTY_MSRS;
    }

    #[inline]
    fn is_canonical_addr(cr4: u64, addr: u64) -> bool {
        let shift = if (cr4 & (1 << 12)) != 0 { 7 } else { 16 };
        (((addr as i64) << shift) >> shift) as u64 == addr
    }

    #[inline]
    fn cpl(&mut self) -> u8 {
        self.sync_guest_state(AIRLOCK_VMX_STALE_CS_AR);
        ((self.state.cs.ar >> 5) & 0x3) as u8
    }

    pub fn configure_vcpu(&mut self, cpuids: &mut Vec<HvArchFeature>) -> HvResult<()> {
        core::mem::swap(&mut self.cpuids, cpuids);
        Ok(())
    }

    #[inline]
    pub fn prepare_cpu(&self) {
        unsafe { airlock_kapi_vmx_prepare_cpu(self.vmcs_slot.as_ptr()) };
    }

    #[inline]
    pub fn guest_fpu_params(&self) -> (*mut u8, *mut AirlockGuestFpuCtx, u64, u64) {
        (
            self.fpu_page.virt(),
            self.fpu_ctx.get(),
            self.guest_xcr0,
            self.state.tsc_aux,
        )
    }

    pub fn apply_sipi(&mut self, start_page: u8, eptp: u64) {
        self.reset_state(eptp);
        self.state.cs = AirlockVmxSeg {
            selector: (start_page as u16) << 8,
            base: (start_page as u64) << 12,
            limit: 0xffff,
            ar: 0x009b,
            _pad: [0; 3],
        };
        self.state.rip = 0;
        self.state.dirty_mask = AIRLOCK_VMX_DIRTY_ALL;
    }

    pub fn advance_rip(&mut self, bytes: u8) {
        self.sync_guest_state(AIRLOCK_VMX_STALE_RIP | AIRLOCK_VMX_STALE_INTR_STATE);
        self.state.rip = self.state.rip.wrapping_add(bytes as u64);
        // Clear STI / MOV-SS interruptibility shadow after completing an instruction.
        if (self.state.interruptibility_state & 0x3) != 0 {
            self.state.interruptibility_state &= !0x3;
            self.state.dirty_mask |= AIRLOCK_VMX_DIRTY_INTR_STATE;
        }
        self.state.dirty_mask |= AIRLOCK_VMX_DIRTY_RIP;
    }

    pub fn complete_pio(&mut self, is_in: bool, size: u8, data: u32, insn_len: u8) {
        if is_in {
            let prev = self.state.gprs[GPR_RAX];
            let next = match size {
                1 => (prev & !0xff) | ((data as u64) & 0xff),
                2 => (prev & !0xffff) | ((data as u64) & 0xffff),
                _ => (data as u64) & 0xffff_ffff,
            };
            self.state.gprs[GPR_RAX] = next;
        }
        self.advance_rip(insn_len);
    }

    pub fn complete_rdmsr(&mut self, val: u64, insn_len: u8) {
        self.state.gprs[GPR_RAX] = (val as u32) as u64;
        self.state.gprs[GPR_RDX] = (val >> 32) & 0xffff_ffff;
        self.advance_rip(insn_len);
    }

    pub fn inject_gp0(&mut self) {
        self.inject_exception(13, Some(0));
    }

    pub fn inject_exception(&mut self, vector: u8, error_code: Option<u32>) {
        let mut info = INTR_INFO_VALID | INTR_TYPE_HARD_EXC | (vector as u32);
        if let Some(ec) = error_code {
            info |= INTR_INFO_DELIVER_ERR;
            self.state.entry_exception_err = ec;
        } else {
            self.state.entry_exception_err = 0;
        }
        self.state.entry_intr_info = info;
        self.state.entry_insn_len = 0;
    }

    pub fn inject_pf(&mut self, fault_gva: u64, error_code: u32) {
        self.state.cr2 = fault_gva;
        self.inject_exception(14, Some(error_code));
    }

    pub fn string_pio_regs(&mut self) -> StringPioRegs {
        self.sync_guest_state(
            AIRLOCK_VMX_STALE_CRS | AIRLOCK_VMX_STALE_RFLAGS | AIRLOCK_VMX_STALE_SEGS,
        );
        StringPioRegs {
            cr0: self.state.cr0,
            cr3: self.state.cr3,
            cr4: self.state.cr4,
            efer: self.state.efer,
            rflags: self.state.rflags,
            rsi: self.state.gprs[GPR_RSI],
            rcx: self.state.gprs[GPR_RCX],
            ds_base: self.state.ds.base,
        }
    }

    pub fn finish_string_pio(&mut self, rsi: u64, rcx: u64, insn_len: u8) {
        self.state.gprs[GPR_RSI] = rsi;
        self.state.gprs[GPR_RCX] = rcx;
        self.advance_rip(insn_len);
    }

    pub fn set_string_pio_progress(&mut self, rsi: u64, rcx: u64) {
        self.state.gprs[GPR_RSI] = rsi;
        self.state.gprs[GPR_RCX] = rcx;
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

    pub fn get_regs(&mut self, lapic: &VcpuLapic, regs: &mut [RegEntry]) -> HvResult<()> {
        let mut flush_hoist = false;
        for entry in regs.iter() {
            if matches!(entry.to_id()?, RegId::SysReg(MSR_KERNEL_GS_BASE)) {
                flush_hoist = true;
            }
        }
        if flush_hoist {
            unsafe { airlock_kapi_vmx_hoist_flush() };
        }
        self.sync_guest_state(AIRLOCK_VMX_STALE_ALL);

        let st = &self.state;
        for entry in regs.iter_mut() {
            let id = entry.to_id()?;
            let val = match id {
                RegId::Gpr(Reg::Rip) => RegVal::Scalar(st.rip),
                RegId::Gpr(Reg::Rflags) => RegVal::Scalar(st.rflags),
                RegId::Gpr(r) => RegVal::Scalar(st.gprs[Self::gpr_idx(r).unwrap()]),
                RegId::Aarch64Gpr(_) => return Err(HvError::InvalidParam),
                RegId::SReg(SReg::Cr0) => RegVal::Scalar(st.cr0),
                RegId::SReg(SReg::Cr2) => RegVal::Scalar(st.cr2),
                RegId::SReg(SReg::Cr3) => RegVal::Scalar(st.cr3),
                RegId::SReg(SReg::Cr4) => RegVal::Scalar(st.cr4),
                RegId::SReg(SReg::Cr8) => RegVal::Scalar(lapic.tpr()),
                RegId::SReg(SReg::Efer) => RegVal::Scalar(st.efer),
                RegId::SReg(SReg::ApicBase) => RegVal::Scalar(lapic.apic_base()),
                RegId::SegReg(SegReg::Cs) => RegVal::Seg(vmx_to_seg(st.cs)),
                RegId::SegReg(SegReg::Ds) => RegVal::Seg(vmx_to_seg(st.ds)),
                RegId::SegReg(SegReg::Es) => RegVal::Seg(vmx_to_seg(st.es)),
                RegId::SegReg(SegReg::Fs) => RegVal::Seg(vmx_to_seg(st.fs)),
                RegId::SegReg(SegReg::Gs) => RegVal::Seg(vmx_to_seg(st.gs)),
                RegId::SegReg(SegReg::Ss) => RegVal::Seg(vmx_to_seg(st.ss)),
                RegId::SegReg(SegReg::Tr) => RegVal::Seg(vmx_to_seg(st.tr)),
                RegId::SegReg(SegReg::Ldtr) => RegVal::Seg(vmx_to_seg(st.ldtr)),
                RegId::DtReg(DtReg::Gdtr) => RegVal::Dt(DtRegVal {
                    base: st.gdtr_base,
                    limit: st.gdtr_limit as u16,
                }),
                RegId::DtReg(DtReg::Idtr) => RegVal::Dt(DtRegVal {
                    base: st.idtr_base,
                    limit: st.idtr_limit as u16,
                }),
                RegId::SysReg(msr) => {
                    let v = match msr {
                        MSR_IA32_EFER => st.efer,
                        MSR_STAR => st.star,
                        MSR_LSTAR => st.lstar,
                        MSR_CSTAR => st.cstar,
                        MSR_SFMASK => st.sfmask,
                        MSR_FS_BASE => st.fs.base,
                        MSR_GS_BASE => st.gs.base,
                        MSR_KERNEL_GS_BASE => st.kernel_gs_base,
                        MSR_SYSENTER_CS => st.sysenter_cs,
                        MSR_SYSENTER_ESP => st.sysenter_esp,
                        MSR_SYSENTER_EIP => st.sysenter_eip,
                        MSR_PAT => st.pat,
                        MSR_TSC_AUX => st.tsc_aux,
                        MSR_IA32_TSC => rdtsc_now().wrapping_add(st.tsc_offset),
                        MSR_IA32_TSC_ADJUST => self.guest_tsc_adjust,
                        _ => lapic
                            .try_rdmsr(msr)
                            .or_else(|| lapic.try_rdmsr_pv_eoi(msr))
                            .unwrap_or(0),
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
            match (id, val) {
                (RegId::Gpr(Reg::Rip), RegVal::Scalar(v)) => {
                    self.state.rip = v;
                    self.state.dirty_mask |= AIRLOCK_VMX_DIRTY_RIP;
                }
                (RegId::Gpr(Reg::Rflags), RegVal::Scalar(v)) => {
                    self.state.rflags = v | 0x2;
                    self.state.dirty_mask |= AIRLOCK_VMX_DIRTY_RFLAGS;
                }
                (RegId::Gpr(r), RegVal::Scalar(v)) => {
                    let idx = Self::gpr_idx(r).unwrap();
                    self.state.gprs[idx] = v;
                    if idx == GPR_RSP {
                        self.state.dirty_mask |= AIRLOCK_VMX_DIRTY_RSP;
                    }
                }
                (RegId::SReg(SReg::Cr0), RegVal::Scalar(v)) => {
                    self.sync_guest_state(AIRLOCK_VMX_STALE_CRS);
                    self.state.cr0 = v;
                    self.sync_lma();
                }
                (RegId::SReg(SReg::Cr2), RegVal::Scalar(v)) => self.state.cr2 = v,
                (RegId::SReg(SReg::Cr3), RegVal::Scalar(v)) => {
                    self.sync_guest_state(AIRLOCK_VMX_STALE_CRS);
                    self.state.cr3 = v;
                    self.state.dirty_mask |= AIRLOCK_VMX_DIRTY_CRS;
                }
                (RegId::SReg(SReg::Cr4), RegVal::Scalar(v)) => {
                    self.sync_guest_state(AIRLOCK_VMX_STALE_CRS);
                    self.state.cr4 = v;
                    self.state.dirty_mask |= AIRLOCK_VMX_DIRTY_CRS;
                }
                (RegId::SReg(SReg::Cr8), RegVal::Scalar(v)) => lapic.set_tpr_cr8(v),
                (RegId::SReg(SReg::Efer), RegVal::Scalar(v)) => {
                    self.state.efer = v;
                    self.sync_lma();
                }
                (RegId::SReg(SReg::ApicBase), RegVal::Scalar(v)) => lapic.set_apic_base(v),
                (RegId::SegReg(SegReg::Cs), RegVal::Seg(s)) => {
                    self.sync_guest_state(AIRLOCK_VMX_STALE_SEGS);
                    self.state.cs = seg_to_vmx(s, SegKind::CodeOrData);
                    self.state.dirty_mask |= AIRLOCK_VMX_DIRTY_SEGS;
                }
                (RegId::SegReg(SegReg::Ds), RegVal::Seg(s)) => {
                    self.sync_guest_state(AIRLOCK_VMX_STALE_SEGS);
                    self.state.ds = seg_to_vmx(s, SegKind::CodeOrData);
                    self.state.dirty_mask |= AIRLOCK_VMX_DIRTY_SEGS;
                }
                (RegId::SegReg(SegReg::Es), RegVal::Seg(s)) => {
                    self.sync_guest_state(AIRLOCK_VMX_STALE_SEGS);
                    self.state.es = seg_to_vmx(s, SegKind::CodeOrData);
                    self.state.dirty_mask |= AIRLOCK_VMX_DIRTY_SEGS;
                }
                (RegId::SegReg(SegReg::Fs), RegVal::Seg(s)) => {
                    self.sync_guest_state(AIRLOCK_VMX_STALE_SEGS);
                    self.state.fs = seg_to_vmx(s, SegKind::CodeOrData);
                    self.state.dirty_mask |= AIRLOCK_VMX_DIRTY_SEGS;
                }
                (RegId::SegReg(SegReg::Gs), RegVal::Seg(s)) => {
                    self.sync_guest_state(AIRLOCK_VMX_STALE_SEGS);
                    self.state.gs = seg_to_vmx(s, SegKind::CodeOrData);
                    self.state.dirty_mask |= AIRLOCK_VMX_DIRTY_SEGS;
                }
                (RegId::SegReg(SegReg::Ss), RegVal::Seg(s)) => {
                    self.sync_guest_state(AIRLOCK_VMX_STALE_SEGS);
                    self.state.ss = seg_to_vmx(s, SegKind::CodeOrData);
                    self.state.dirty_mask |= AIRLOCK_VMX_DIRTY_SEGS;
                }
                (RegId::SegReg(SegReg::Tr), RegVal::Seg(s)) => {
                    self.sync_guest_state(AIRLOCK_VMX_STALE_SEGS);
                    self.state.tr = seg_to_vmx(s, SegKind::Tr);
                    self.state.dirty_mask |= AIRLOCK_VMX_DIRTY_SEGS;
                }
                (RegId::SegReg(SegReg::Ldtr), RegVal::Seg(s)) => {
                    self.sync_guest_state(AIRLOCK_VMX_STALE_SEGS);
                    self.state.ldtr = seg_to_vmx(s, SegKind::Ldtr);
                    self.state.dirty_mask |= AIRLOCK_VMX_DIRTY_SEGS;
                }
                (RegId::DtReg(DtReg::Gdtr), RegVal::Dt(d)) => {
                    self.sync_guest_state(AIRLOCK_VMX_STALE_DT);
                    self.state.gdtr_base = d.base;
                    self.state.gdtr_limit = d.limit as u32;
                    self.state.dirty_mask |= AIRLOCK_VMX_DIRTY_DT;
                }
                (RegId::DtReg(DtReg::Idtr), RegVal::Dt(d)) => {
                    self.sync_guest_state(AIRLOCK_VMX_STALE_DT);
                    self.state.idtr_base = d.base;
                    self.state.idtr_limit = d.limit as u32;
                    self.state.dirty_mask |= AIRLOCK_VMX_DIRTY_DT;
                }
                (RegId::SysReg(msr), RegVal::Scalar(v)) => match msr {
                    MSR_IA32_EFER => {
                        self.state.efer = v;
                        self.sync_lma();
                    }
                    MSR_STAR => self.state.star = v,
                    MSR_LSTAR => self.state.lstar = v,
                    MSR_CSTAR => self.state.cstar = v,
                    MSR_SFMASK => self.state.sfmask = v,
                    MSR_FS_BASE => {
                        self.sync_guest_state(AIRLOCK_VMX_STALE_SEGS);
                        self.state.fs.base = v;
                        self.state.dirty_mask |= AIRLOCK_VMX_DIRTY_SEGS;
                    }
                    MSR_GS_BASE => {
                        self.sync_guest_state(AIRLOCK_VMX_STALE_SEGS);
                        self.state.gs.base = v;
                        self.state.dirty_mask |= AIRLOCK_VMX_DIRTY_SEGS;
                    }
                    MSR_KERNEL_GS_BASE => {
                        unsafe { airlock_kapi_vmx_hoist_flush() };
                        self.state.kernel_gs_base = v;
                    }
                    MSR_SYSENTER_CS => {
                        self.sync_guest_state(AIRLOCK_VMX_STALE_SYSENTER);
                        self.state.sysenter_cs = v;
                        self.state.dirty_mask |= AIRLOCK_VMX_DIRTY_MSRS;
                    }
                    MSR_SYSENTER_ESP => {
                        self.sync_guest_state(AIRLOCK_VMX_STALE_SYSENTER);
                        self.state.sysenter_esp = v;
                        self.state.dirty_mask |= AIRLOCK_VMX_DIRTY_MSRS;
                    }
                    MSR_SYSENTER_EIP => {
                        self.sync_guest_state(AIRLOCK_VMX_STALE_SYSENTER);
                        self.state.sysenter_eip = v;
                        self.state.dirty_mask |= AIRLOCK_VMX_DIRTY_MSRS;
                    }
                    MSR_PAT => {
                        self.sync_guest_state(AIRLOCK_VMX_STALE_SYSENTER);
                        self.state.pat = v;
                        self.state.dirty_mask |= AIRLOCK_VMX_DIRTY_MSRS;
                    }
                    MSR_TSC_AUX => self.state.tsc_aux = v,
                    MSR_IA32_TSC => {
                        let new_off = v.wrapping_sub(rdtsc_now());
                        let delta = new_off.wrapping_sub(self.state.tsc_offset);
                        self.state.tsc_offset = new_off;
                        self.guest_tsc_adjust = self.guest_tsc_adjust.wrapping_add(delta);
                        self.state.dirty_mask |= AIRLOCK_VMX_DIRTY_TSC_OFFSET;
                        lapic.set_tsc_offset(new_off);
                    }
                    MSR_IA32_TSC_ADJUST => {
                        let delta = v.wrapping_sub(self.guest_tsc_adjust);
                        self.guest_tsc_adjust = v;
                        self.state.tsc_offset = self.state.tsc_offset.wrapping_add(delta);
                        self.state.dirty_mask |= AIRLOCK_VMX_DIRTY_TSC_OFFSET;
                        lapic.set_tsc_offset(self.state.tsc_offset);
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

    #[inline]
    fn write_comm_core(&self, comm: &mut VcpuCommPage) {
        let st = &self.state;
        let x86 = comm.x86_mut();
        x86.gprs = st.gprs;
        x86.rip = st.rip;
        x86.rflags = st.rflags;
        x86.cr0 = st.cr0;
        x86.cr2 = st.cr2;
        x86.cr3 = st.cr3;
        x86.cr4 = st.cr4;
        x86.efer = st.efer;
        comm.synced_regs = SYNC_GPRS | SYNC_PC_PSTATE | SYNC_SYSREGS;
    }

    pub fn sync_to_comm(&mut self, comm: &mut VcpuCommPage) {
        self.sync_guest_state(AIRLOCK_VMX_STALE_ALL);
        self.write_comm_core(comm);
        let st = &self.state;
        let x86 = comm.x86_mut();
        x86.cs = SegRegAbi::from(vmx_to_seg(st.cs));
        x86.seg_bases[SEG_BASE_ES] = st.es.base;
        x86.seg_bases[SEG_BASE_SS] = st.ss.base;
        x86.seg_bases[SEG_BASE_DS] = st.ds.base;
        x86.seg_bases[SEG_BASE_FS] = st.fs.base;
        x86.seg_bases[SEG_BASE_GS] = st.gs.base;
    }

    #[inline]
    pub fn sync_pio_to_comm(&mut self, comm: &mut VcpuCommPage) {
        self.sync_guest_state(
            AIRLOCK_VMX_STALE_RIP
                | AIRLOCK_VMX_STALE_RFLAGS
                | AIRLOCK_VMX_STALE_RSP
                | AIRLOCK_VMX_STALE_CRS,
        );
        self.write_comm_core(comm);
    }

    pub fn flush_comm_regs(&mut self, comm: &mut VcpuCommPage) {
        let dirty = comm.dirty_regs;
        if dirty == 0 {
            return;
        }
        let x86 = *comm.x86();
        if (dirty & SYNC_GPRS) != 0 {
            self.state.gprs = x86.gprs;
            self.state.dirty_mask |= AIRLOCK_VMX_DIRTY_RSP;
        }
        if (dirty & SYNC_PC_PSTATE) != 0 {
            self.sync_guest_state(AIRLOCK_VMX_STALE_INTR_STATE);
            self.state.rip = x86.rip;
            self.state.rflags = x86.rflags | 0x2;
            self.state.dirty_mask |= AIRLOCK_VMX_DIRTY_RIP | AIRLOCK_VMX_DIRTY_RFLAGS;
            if (self.state.interruptibility_state & 0x3) != 0 {
                self.state.interruptibility_state &= !0x3;
                self.state.dirty_mask |= AIRLOCK_VMX_DIRTY_INTR_STATE;
            }
        }
        if (dirty & SYNC_SYSREGS) != 0 {
            self.sync_guest_state(AIRLOCK_VMX_STALE_SEGS);
            self.state.cr0 = x86.cr0;
            self.state.cr2 = x86.cr2;
            self.state.cr3 = x86.cr3;
            self.state.cr4 = x86.cr4;
            self.state.efer = x86.efer;
            self.state.cs = seg_to_vmx(SegRegVal::from(x86.cs), SegKind::CodeOrData);
            self.state.dirty_mask |= AIRLOCK_VMX_DIRTY_SEGS;
            self.sync_lma();
        }
        comm.dirty_regs = 0;
    }

    pub fn flush_from_comm(&mut self, comm: &mut VcpuCommPage) {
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

    fn lookup_cpuid(&mut self, func: u32, index: u32) -> (u32, u32, u32, u32) {
        if func == 1 || func == 0xd {
            self.sync_guest_state(AIRLOCK_VMX_STALE_CRS);
        }
        super::lookup_cpuid(&self.cpuids, self.state.cr4, self.guest_xcr0, func, index)
    }

    fn handle_cr_access(&mut self, lapic: &VcpuLapic, qual: u64, insn_len: u8) {
        let cr_num = (qual & 0xf) as u8;
        let access_type = ((qual >> 4) & 0x3) as u8;
        let reg = ((qual >> 8) & 0xf) as usize;
        let sync_mask = if reg == GPR_RSP {
            AIRLOCK_VMX_STALE_CRS | AIRLOCK_VMX_STALE_RSP
        } else {
            AIRLOCK_VMX_STALE_CRS
        };
        self.sync_guest_state(sync_mask);

        match access_type {
            0 => {
                // MOV to CR
                let val = self.state.gprs[reg];
                match cr_num {
                    0 => {
                        self.state.cr0 = val;
                        self.sync_lma();
                    }
                    3 => {
                        self.state.cr3 = val;
                        self.state.dirty_mask |= AIRLOCK_VMX_DIRTY_CRS;
                    }
                    4 => {
                        // Guest attempts to set CR4.VMXE (bit 13) when VMX is hidden raise #GP(0).
                        if (val & (1 << 13)) != 0 {
                            self.inject_gp0();
                            return;
                        }
                        self.state.cr4 = val;
                        self.state.dirty_mask |= AIRLOCK_VMX_DIRTY_CRS;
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
                // MOV from CR
                let val = match cr_num {
                    0 => self.state.cr0,
                    3 => self.state.cr3,
                    4 => self.state.cr4,
                    8 => lapic.tpr(),
                    _ => {
                        self.inject_gp0();
                        return;
                    }
                };
                self.state.gprs[reg] = val;
                if reg == GPR_RSP {
                    self.state.dirty_mask |= AIRLOCK_VMX_DIRTY_RSP;
                }
                self.advance_rip(insn_len);
            }
            2 => {
                // CLTS
                self.state.cr0 &= !CR0_TS;
                self.state.dirty_mask |= AIRLOCK_VMX_DIRTY_CRS;
                self.advance_rip(insn_len);
            }
            3 => {
                // LMSW
                let msw = (qual >> 16) & 0xffff;
                let prev_pe = self.state.cr0 & 1;
                self.state.cr0 = (self.state.cr0 & !0xf) | (msw & 0xf) | prev_pe;
                self.sync_lma();
                self.advance_rip(insn_len);
            }
            _ => self.inject_gp0(),
        }
    }

    pub fn enter_guest(&mut self, lapic: &VcpuLapic, stage2: &Stage2Mmu) -> HvResult<FastExit> {
        lapic.set_tsc_offset(self.state.tsc_offset);
        lapic.clear_kick_flag();

        let cur_tlb_gen = stage2.tlb_gen();
        let eptp = stage2.root_phys();
        if self.state.eptp != eptp {
            self.state.eptp = eptp;
            self.state.dirty_mask |= AIRLOCK_VMX_DIRTY_EPTP;
            self.state.flush_ept = 1;
        }
        if self.last_tlb_gen != cur_tlb_gen {
            self.last_tlb_gen = cur_tlb_gen;
            self.state.flush_ept = 1;
        }

        // Activity state 0 = Active (runnable)
        self.state.activity_state = 0;

        if self.apicv_enabled {
            let want_x2apic_virt = (lapic.apic_base() & (APIC_BASE_EN | APIC_BASE_EXTD))
                == (APIC_BASE_EN | APIC_BASE_EXTD);
            if want_x2apic_virt != self.x2apic_virt_active {
                self.x2apic_virt_active = want_x2apic_virt;
                if want_x2apic_virt {
                    self.state.proc2_ctls |= SECONDARY_EXEC_VIRTUALIZE_X2APIC_MODE;
                    self.state.msr_bitmap_pa = self.msr_bitmap_x2apic_pa;
                } else {
                    self.state.proc2_ctls &= !SECONDARY_EXEC_VIRTUALIZE_X2APIC_MODE;
                    self.state.msr_bitmap_pa = self.msr_bitmap_base_pa;
                }
                self.state.dirty_mask |= AIRLOCK_VMX_DIRTY_APICV_MODE;
            }

            lapic.poll_timer();
            // Drain staged `self.irr` bits into `vapic_page[VIRR]` exclusively in VMX root mode
            // so remote CPUs/IRQs never race with non-locked hardware VID/SELF_IPI RMW updates.
            let synced_rvi = lapic.sync_irr_to_vapic();
            let rvi = if lapic.is_apic_enabled() {
                synced_rvi
            } else {
                0
            };
            let svi = lapic.highest_vapic_isr();
            self.state.guest_intr_status = ((svi as u16) << 8) | (rvi as u16);
            self.state.irq_window_exit = 0;
        } else if (self.state.entry_intr_info & INTR_INFO_VALID) == 0 {
            self.sync_guest_state(AIRLOCK_VMX_STALE_RFLAGS | AIRLOCK_VMX_STALE_INTR_STATE);
            let in_shadow = (self.state.interruptibility_state & 0x3) != 0;
            let guest_if = (self.state.rflags & (1 << 9)) != 0 && !in_shadow;
            let (inject_vec, need_window) = lapic.pop_injectable_interrupt(guest_if);
            if let Some(vec) = inject_vec {
                self.state.entry_intr_info = INTR_INFO_VALID | INTR_TYPE_EXT_INTR | (vec as u32);
                self.state.entry_exception_err = 0;
                self.state.entry_insn_len = 0;
            }
            self.state.irq_window_exit = u8::from(need_window);
        } else {
            self.state.irq_window_exit = 0;
        }

        lapic.sync_pv_eoi_to_guest(stage2);
        let rc = unsafe {
            airlock_kapi_vmx_run_slice(
                &mut self.state,
                self.vmcs_page.phys(),
                self.vmcs_page.virt() as *mut c_void,
                lapic.kick_flag_ptr(),
                lapic.on_cpu_mut_ptr(),
                &mut self.vmcs_initialized,
                self.vmcs_slot.as_ptr(),
                lapic.next_timer_host_tsc(),
            )
        };
        lapic.sync_pv_eoi_from_guest(stage2);
        if rc < 0 {
            return Err(HvError::HardwareFault);
        }
        if rc == 2 {
            return Ok(FastExit::YieldFpu);
        }
        if rc != 0 {
            return Ok(FastExit::HostIntr);
        }

        // Re-inject any event whose IDT delivery was interrupted by an EPT violation / VM-exit.
        if (self.state.idt_vectoring_info & INTR_INFO_VALID) != 0
            && (self.state.entry_intr_info & INTR_INFO_VALID) == 0
        {
            let vec_type = (self.state.idt_vectoring_info >> 8) & 0x7;
            if vec_type == 0 || vec_type == 2 || vec_type == 3 {
                self.state.entry_intr_info = self.state.idt_vectoring_info;
                self.state.entry_exception_err = self.state.idt_vectoring_err;
                self.state.entry_insn_len = self.state.exit_insn_len;
            }
        }

        let basic_reason = self.state.exit_reason & 0xffff;
        let qual = self.state.exit_qual;
        let insn_len = (self.state.exit_insn_len as u8).max(1);

        match basic_reason {
            EXIT_REASON_EXTERNAL_INTERRUPT | EXIT_REASON_INIT_SIGNAL => Ok(FastExit::HostIntr),
            EXIT_REASON_EXCEPTION_NMI => {
                let intr_info = self.state.exit_intr_info;
                if (intr_info & (INTR_INFO_VALID | (0x7 << 8) | 0xff))
                    == (INTR_INFO_VALID | INTR_TYPE_NMI | 2)
                {
                    Ok(FastExit::HostIntr)
                } else {
                    if (intr_info & INTR_INFO_VALID) != 0 {
                        self.state.entry_intr_info = intr_info;
                        self.state.entry_exception_err = self.state.exit_intr_err;
                        self.state.entry_insn_len = self.state.exit_insn_len;
                    }
                    Ok(FastExit::EmulateHandled)
                }
            }
            EXIT_REASON_INTERRUPT_WINDOW => {
                self.state.irq_window_exit = 0;
                Ok(FastExit::EmulateHandled)
            }
            EXIT_REASON_TPR_BELOW_THRESHOLD
            | EXIT_REASON_EOI_INDUCED
            | EXIT_REASON_APIC_WRITE => Ok(FastExit::EmulateHandled),
            EXIT_REASON_CPUID => {
                let func = self.state.gprs[GPR_RAX] as u32;
                let index = self.state.gprs[GPR_RCX] as u32;
                let (eax, ebx, ecx, edx) = self.lookup_cpuid(func, index);
                self.state.gprs[GPR_RAX] = eax as u64;
                self.state.gprs[GPR_RBX] = ebx as u64;
                self.state.gprs[GPR_RCX] = ecx as u64;
                self.state.gprs[GPR_RDX] = edx as u64;
                self.advance_rip(insn_len);
                Ok(FastExit::Cpuid)
            }
            EXIT_REASON_HLT => {
                self.state.activity_state = 0;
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
                // Bit 4 = string I/O (`INS`/`OUTS`)
                if (qual & (1 << 4)) != 0 {
                    if is_in {
                        self.inject_gp0();
                        return Ok(FastExit::EmulateHandled);
                    }
                    let addr_size = match (self.state.exit_insn_info >> 7) & 0x7 {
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
                    Some((self.state.gprs[GPR_RAX] & mask) as u32)
                };
                Ok(FastExit::Pio {
                    port,
                    write,
                    size,
                    insn_len,
                })
            }
            EXIT_REASON_MSR_READ => {
                let msr = self.state.gprs[GPR_RCX] as u32;
                match msr {
                    MSR_IA32_EFER => {
                        self.complete_rdmsr(self.state.efer, insn_len);
                        Ok(FastExit::EmulateHandled)
                    }
                    MSR_PAT => {
                        self.complete_rdmsr(self.state.pat, insn_len);
                        Ok(FastExit::EmulateHandled)
                    }
                    MSR_TSC_AUX => {
                        self.complete_rdmsr(self.state.tsc_aux, insn_len);
                        Ok(FastExit::EmulateHandled)
                    }
                    MSR_STAR => {
                        self.complete_rdmsr(self.state.star, insn_len);
                        Ok(FastExit::EmulateHandled)
                    }
                    MSR_LSTAR => {
                        self.complete_rdmsr(self.state.lstar, insn_len);
                        Ok(FastExit::EmulateHandled)
                    }
                    MSR_CSTAR => {
                        self.complete_rdmsr(self.state.cstar, insn_len);
                        Ok(FastExit::EmulateHandled)
                    }
                    MSR_SFMASK => {
                        self.complete_rdmsr(self.state.sfmask, insn_len);
                        Ok(FastExit::EmulateHandled)
                    }
                    MSR_IA32_TSC => {
                        let tsc = rdtsc_now().wrapping_add(self.state.tsc_offset);
                        self.complete_rdmsr(tsc, insn_len);
                        Ok(FastExit::EmulateHandled)
                    }
                    MSR_IA32_TSC_ADJUST => {
                        self.complete_rdmsr(self.guest_tsc_adjust, insn_len);
                        Ok(FastExit::EmulateHandled)
                    }
                    MSR_IA32_ARCH_CAPABILITIES => {
                        self.complete_rdmsr(self.host_arch_caps, insn_len);
                        Ok(FastExit::EmulateHandled)
                    }
                    MSR_IA32_MISC_ENABLE => {
                        self.complete_rdmsr(self.guest_misc_enable, insn_len);
                        Ok(FastExit::EmulateHandled)
                    }
                    MSR_MTRRCAP | MSR_IA32_PRED_CMD => {
                        self.complete_rdmsr(0, insn_len);
                        Ok(FastExit::EmulateHandled)
                    }
                    MSR_IA32_SPEC_CTRL => {
                        self.complete_rdmsr(self.guest_spec_ctrl, insn_len);
                        Ok(FastExit::EmulateHandled)
                    }
                    _ => Ok(FastExit::MsrRead { msr, insn_len }),
                }
            }
            EXIT_REASON_MSR_WRITE => {
                let msr = self.state.gprs[GPR_RCX] as u32;
                let val = ((self.state.gprs[GPR_RDX] & 0xffff_ffff) << 32)
                    | (self.state.gprs[GPR_RAX] & 0xffff_ffff);
                match msr {
                    MSR_IA32_EFER => {
                        self.state.efer = val & !EFER_LMA;
                        self.sync_lma();
                        self.advance_rip(insn_len);
                        Ok(FastExit::EmulateHandled)
                    }
                    MSR_PAT => {
                        self.sync_guest_state(AIRLOCK_VMX_STALE_SYSENTER);
                        self.state.pat = val;
                        self.state.dirty_mask |= AIRLOCK_VMX_DIRTY_MSRS;
                        self.advance_rip(insn_len);
                        Ok(FastExit::EmulateHandled)
                    }
                    MSR_TSC_AUX => {
                        self.state.tsc_aux = val;
                        self.advance_rip(insn_len);
                        Ok(FastExit::ReloadGuestFpu)
                    }
                    MSR_STAR => {
                        self.state.star = val;
                        self.advance_rip(insn_len);
                        Ok(FastExit::EmulateHandled)
                    }
                    MSR_LSTAR => {
                        self.sync_guest_state(AIRLOCK_VMX_STALE_CRS);
                        if !Self::is_canonical_addr(self.state.cr4, val) {
                            self.inject_gp0();
                        } else {
                            self.state.lstar = val;
                            self.advance_rip(insn_len);
                        }
                        Ok(FastExit::EmulateHandled)
                    }
                    MSR_CSTAR => {
                        self.sync_guest_state(AIRLOCK_VMX_STALE_CRS);
                        if !Self::is_canonical_addr(self.state.cr4, val) {
                            self.inject_gp0();
                        } else {
                            self.state.cstar = val;
                            self.advance_rip(insn_len);
                        }
                        Ok(FastExit::EmulateHandled)
                    }
                    MSR_SFMASK => {
                        self.state.sfmask = val;
                        self.advance_rip(insn_len);
                        Ok(FastExit::EmulateHandled)
                    }
                    MSR_IA32_TSC => {
                        let new_off = val.wrapping_sub(rdtsc_now());
                        let delta = new_off.wrapping_sub(self.state.tsc_offset);
                        self.state.tsc_offset = new_off;
                        self.guest_tsc_adjust = self.guest_tsc_adjust.wrapping_add(delta);
                        self.state.dirty_mask |= AIRLOCK_VMX_DIRTY_TSC_OFFSET;
                        self.advance_rip(insn_len);
                        Ok(FastExit::EmulateHandled)
                    }
                    MSR_IA32_TSC_ADJUST => {
                        let delta = val.wrapping_sub(self.guest_tsc_adjust);
                        self.guest_tsc_adjust = val;
                        self.state.tsc_offset = self.state.tsc_offset.wrapping_add(delta);
                        self.state.dirty_mask |= AIRLOCK_VMX_DIRTY_TSC_OFFSET;
                        self.advance_rip(insn_len);
                        Ok(FastExit::EmulateHandled)
                    }
                    MSR_IA32_ARCH_CAPABILITIES | MSR_MTRRCAP => {
                        self.inject_gp0();
                        Ok(FastExit::EmulateHandled)
                    }
                    MSR_IA32_MISC_ENABLE => {
                        self.guest_misc_enable = val;
                        self.advance_rip(insn_len);
                        Ok(FastExit::EmulateHandled)
                    }
                    MSR_IA32_SPEC_CTRL => {
                        self.guest_spec_ctrl = val;
                        self.advance_rip(insn_len);
                        Ok(FastExit::EmulateHandled)
                    }
                    MSR_IA32_PRED_CMD => {
                        self.advance_rip(insn_len);
                        Ok(FastExit::EmulateHandled)
                    }
                    _ => Ok(FastExit::MsrWrite { msr, val, insn_len }),
                }
            }
            EXIT_REASON_XSETBV => {
                self.sync_guest_state(AIRLOCK_VMX_STALE_CRS | AIRLOCK_VMX_STALE_CS_AR);
                let index = self.state.gprs[GPR_RCX] as u32;
                let val = ((self.state.gprs[GPR_RDX] & 0xffff_ffff) << 32)
                    | (self.state.gprs[GPR_RAX] & 0xffff_ffff);
                let cpl = self.cpl();
                let valid = super::validate_xsetbv(
                    cpl,
                    self.state.cr4,
                    index,
                    val,
                    self.host_xcr0_allow,
                );
                if valid {
                    self.guest_xcr0 = val;
                    self.advance_rip(insn_len);
                    Ok(FastExit::ReloadGuestFpu)
                } else {
                    self.inject_gp0();
                    Ok(FastExit::EmulateHandled)
                }
            }
            EXIT_REASON_VMCALL => {
                let ret = if self.cpl() == 0 {
                    (-1000i64) as u64
                } else {
                    (-1i64) as u64
                };
                self.state.gprs[GPR_RAX] = ret;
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
                let gpa = self.state.guest_phys_addr;
                let gva = ((qual & (1 << 7)) != 0).then_some(self.state.guest_linear_addr);
                Ok(FastExit::MmioFault {
                    gpa,
                    gva,
                    is_write,
                })
            }
            EXIT_REASON_TRIPLE_FAULT => {
                self.sync_guest_state(AIRLOCK_VMX_STALE_ALL);
                kerr!(
                    "VMX TRIPLE_FAULT: rip={:#x} rsp={:#x} cr0={:#x} cr2={:#x} cr3={:#x} cr4={:#x} efer={:#x}",
                    self.state.rip,
                    self.state.gprs[GPR_RSP],
                    self.state.cr0,
                    self.state.cr2,
                    self.state.cr3,
                    self.state.cr4,
                    self.state.efer,
                );
                Ok(FastExit::Shutdown)
            }
            other => {
                self.sync_guest_state(AIRLOCK_VMX_STALE_ALL);
                kerr!(
                    "Unhandled VMX exit {other:#x} qual={qual:#x} rip={:#x}",
                    self.state.rip
                );
                Err(HvError::HardwareFault)
            }
        }
    }
}
