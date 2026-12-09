// SPDX-License-Identifier: GPL-2.0
// Ring-0 per-vCPU Local APIC (x2APIC MSRs + early xAPIC MMIO at `0xfee0_0000`),
// TSC-deadline & one-shot/periodic countdown timer, and INIT/SIPI state machine.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};

use vmm_core::host::abi::{VcpuCommPage, VmExitAbi, SYNC_GPRS, SYNC_PC_PSTATE};
use vmm_core::host::{HvError, HvResult, MpState};

use crate::kapi::{
    airlock_kapi_alloc_contig_pages, airlock_kapi_free_contig_pages, airlock_kapi_phys_to_virt,
    airlock_kapi_raw_smp_processor_id, airlock_kapi_send_reschedule, nanos_to_tsc_delta, rdtsc_now,
    tsc_delta_to_nanos, KernelMutex, LockClass, WaitQueue,
};
use crate::kerr;
use crate::stage2::Stage2Mmu;

pub const MSR_IA32_APIC_BASE: u32 = 0x1b;
pub const MSR_IA32_TSC_DEADLINE: u32 = 0x6e0;
pub const MSR_KVM_PV_EOI_EN: u32 = 0x4b56_4d04;

const KVM_PV_EOI_DISABLED: u8 = 0;
const KVM_PV_EOI_ENABLED: u8 = 1;

const X2APIC_ID: u32 = 0x802;
const X2APIC_VER: u32 = 0x803;
const X2APIC_TPR: u32 = 0x808;
const X2APIC_PPR: u32 = 0x80a;
const X2APIC_EOI: u32 = 0x80b;
const X2APIC_LDR: u32 = 0x80d;
const X2APIC_SVR: u32 = 0x80f;
const X2APIC_ISR_BASE: u32 = 0x810;
const X2APIC_TMR_BASE: u32 = 0x818;
const X2APIC_IRR_BASE: u32 = 0x820;
const X2APIC_ESR: u32 = 0x828;
const X2APIC_ICR: u32 = 0x830;
const X2APIC_LVT_TIMER: u32 = 0x832;
const X2APIC_LVT_THERMAL: u32 = 0x833;
const X2APIC_LVT_PMI: u32 = 0x834;
const X2APIC_LVT_LINT0: u32 = 0x835;
const X2APIC_LVT_LINT1: u32 = 0x836;
const X2APIC_LVT_ERROR: u32 = 0x837;
const X2APIC_INIT_COUNT: u32 = 0x838;
const X2APIC_CUR_COUNT: u32 = 0x839;
const X2APIC_DIV_CONF: u32 = 0x83e;
const X2APIC_SELF_IPI: u32 = 0x83f;

const LVT_MASKED: u32 = 1 << 16;
const LVT_TIMER_MODE_MASK: u32 = 0b11 << 17;
const LVT_TIMER_MODE_ONESHOT: u32 = 0b00 << 17;
const LVT_TIMER_MODE_PERIODIC: u32 = 0b01 << 17;
const LVT_TIMER_MODE_TSC_DEADLINE: u32 = 0b10 << 17;
const SVR_APIC_ENABLED: u32 = 1 << 8;

pub const DEFAULT_APIC_BASE: u64 = 0xfee0_0000;
const APIC_BASE_BSP: u64 = 1 << 8;
pub const APIC_BASE_EXTD: u64 = 1 << 10;
pub const APIC_BASE_EN: u64 = 1 << 11;

#[inline]
fn timer_divide_shift(div_conf: u32) -> u32 {
    let code = ((div_conf & 0x8) >> 1) | (div_conf & 0x3);
    match code {
        0b000 => 1,
        0b001 => 2,
        0b010 => 3,
        0b011 => 4,
        0b100 => 5,
        0b101 => 6,
        0b110 => 7,
        _ => 0,
    }
}

/// Action emitted when a guest writes `X2APIC_ICR` (`INIT`, `SIPI`, or cross-vCPU IPI).
#[derive(Clone, Copy)]
pub enum IpiAction {
    None,
    Fixed {
        dest: u32,
        shorthand: u8,
        vector: u8,
    },
    Init {
        dest: u32,
        shorthand: u8,
    },
    Sipi {
        dest: u32,
        shorthand: u8,
        start_page: u8,
    },
}

struct PvEoiState {
    msr_val: u64,
    gpa: u64,
    cached_hpa: u64,
    cached_tlb_gen: u64,
}

impl PvEoiState {
    const fn new() -> Self {
        Self {
            msr_val: 0,
            gpa: 0,
            cached_hpa: 0,
            cached_tlb_gen: 0,
        }
    }
}

struct VapicPage {
    phys: u64,
    virt: *mut u8,
}

// SAFETY: `virt` uniquely owns a 4 KiB page-aligned kernel page freed on `Drop`.
unsafe impl Send for VapicPage {}
unsafe impl Sync for VapicPage {}

impl VapicPage {
    fn new(vcpu_id: u32) -> HvResult<Self> {
        let mut phys = 0u64;
        let mut virt: *mut u8 = core::ptr::null_mut();
        let rc = unsafe { airlock_kapi_alloc_contig_pages(0, -1, &mut phys, &mut virt) };
        if rc != 0 || virt.is_null() {
            return Err(HvError::NoMemory);
        }
        let vp = Self { phys, virt };
        vp.init_defaults(vcpu_id);
        Ok(vp)
    }

    #[inline]
    fn phys(&self) -> u64 {
        self.phys
    }

    #[inline]
    fn reg_atomic(&self, offset: usize) -> &AtomicU32 {
        unsafe { &*(self.virt.add(offset) as *const AtomicU32) }
    }

    #[inline]
    fn read32(&self, offset: usize) -> u32 {
        self.reg_atomic(offset).load(Ordering::Acquire)
    }

    #[inline]
    fn write32(&self, offset: usize, val: u32) {
        self.reg_atomic(offset).store(val, Ordering::Release);
    }

    fn init_defaults(&self, vcpu_id: u32) {
        unsafe { core::ptr::write_bytes(self.virt, 0, 4096) };
        let ldr = ((vcpu_id >> 4) << 16) | (1u32 << (vcpu_id & 0xf));
        self.write32(0x020, vcpu_id);
        self.write32(0x030, 0x0005_0014);
        self.write32(0x0d0, ldr);
        self.write32(0x0f0, 0x1ff);
        for off in (0x320..=0x370).step_by(0x10) {
            self.write32(off, LVT_MASKED);
        }
        self.write32(0x3e0, 0);
    }
}

impl Drop for VapicPage {
    fn drop(&mut self) {
        if self.phys != 0 {
            unsafe { airlock_kapi_free_contig_pages(self.phys, 0) };
            self.phys = 0;
            self.virt = core::ptr::null_mut();
        }
    }
}

pub struct VcpuLapic {
    vcpu_id: u32,
    vapic: Option<VapicPage>,
    apic_base: AtomicU64,
    tpr: AtomicU32,
    svr: AtomicU32,
    esr: AtomicU32,
    icr_hi: AtomicU32,
    dfr: AtomicU32,
    xapic_ldr: AtomicU32,
    lvt_timer: AtomicU32,
    lvt_lint0: AtomicU32,
    lvt_lint1: AtomicU32,
    lvt_error: AtomicU32,
    lvt_pmi: AtomicU32,
    lvt_thermal: AtomicU32,
    init_count: AtomicU32,
    div_conf: AtomicU32,
    count_deadline_tsc: AtomicU64,
    count_period_tsc: AtomicU64,
    tsc_deadline: AtomicU64,
    tsc_offset: AtomicU64,
    irr: [AtomicU64; 4],
    isr: [AtomicU64; 4],
    mp_state: AtomicU32,
    sipi_vector: AtomicU8,
    kick_flag: AtomicU32,
    on_cpu: AtomicU32,
    pv_eoi_enabled: AtomicBool,
    pv_eoi_pending_hpa: AtomicU64,
    pv_eoi_msr_val: AtomicU64,
    pv_eoi_cached_hpa: AtomicU64,
    pv_eoi_cached_gen: AtomicU64,
    pv_eoi: KernelMutex<PvEoiState>,
    pub kick_wq: WaitQueue,
}

impl VcpuLapic {
    pub fn new(vcpu_id: u32) -> HvResult<Self> {
        Self::new_with_vapic(vcpu_id, false)
    }

    pub fn new_with_vapic(vcpu_id: u32, use_vapic: bool) -> HvResult<Self> {
        let vapic = if use_vapic {
            Some(VapicPage::new(vcpu_id)?)
        } else {
            None
        };
        let kick_wq = WaitQueue::new().map_err(|_| HvError::NoMemory)?;
        let pv_eoi =
            KernelMutex::new(LockClass::PvEoi, PvEoiState::new()).map_err(|_| HvError::NoMemory)?;
        let base = DEFAULT_APIC_BASE | APIC_BASE_EN | if vcpu_id == 0 { APIC_BASE_BSP } else { 0 };
        let initial_mp = if vcpu_id == 0 {
            MpState::Runnable as u32
        } else {
            MpState::Uninitialized as u32
        };
        Ok(Self {
            vcpu_id,
            vapic,
            apic_base: AtomicU64::new(base),
            tpr: AtomicU32::new(0),
            svr: AtomicU32::new(0x1ff),
            esr: AtomicU32::new(0),
            icr_hi: AtomicU32::new(0),
            dfr: AtomicU32::new(0xffff_ffff),
            xapic_ldr: AtomicU32::new(0),
            lvt_timer: AtomicU32::new(LVT_MASKED),
            lvt_lint0: AtomicU32::new(LVT_MASKED),
            lvt_lint1: AtomicU32::new(LVT_MASKED),
            lvt_error: AtomicU32::new(LVT_MASKED),
            lvt_pmi: AtomicU32::new(LVT_MASKED),
            lvt_thermal: AtomicU32::new(LVT_MASKED),
            init_count: AtomicU32::new(0),
            div_conf: AtomicU32::new(0),
            count_deadline_tsc: AtomicU64::new(0),
            count_period_tsc: AtomicU64::new(0),
            tsc_deadline: AtomicU64::new(0),
            tsc_offset: AtomicU64::new(0),
            irr: [const { AtomicU64::new(0) }; 4],
            isr: [const { AtomicU64::new(0) }; 4],
            mp_state: AtomicU32::new(initial_mp),
            sipi_vector: AtomicU8::new(0),
            kick_flag: AtomicU32::new(0),
            on_cpu: AtomicU32::new(u32::MAX),
            pv_eoi_enabled: AtomicBool::new(false),
            pv_eoi_pending_hpa: AtomicU64::new(0),
            pv_eoi_msr_val: AtomicU64::new(0),
            pv_eoi_cached_hpa: AtomicU64::new(0),
            pv_eoi_cached_gen: AtomicU64::new(0),
            pv_eoi,
            kick_wq,
        })
    }

    #[inline]
    pub fn clear_kick_flag(&self) {
        self.kick_flag.store(0, Ordering::SeqCst);
    }

    #[inline]
    pub fn kick_flag_ptr(&self) -> *const u32 {
        self.kick_flag.as_ptr() as *const u32
    }

    #[inline]
    pub fn on_cpu_mut_ptr(&self) -> *mut u32 {
        self.on_cpu.as_ptr()
    }

    pub fn kick(&self) {
        self.kick_flag.store(1, Ordering::SeqCst);
        self.kick_wq.wake();
        let pcpu = self.on_cpu.load(Ordering::SeqCst);
        if pcpu != u32::MAX && pcpu != unsafe { airlock_kapi_raw_smp_processor_id() } {
            unsafe { airlock_kapi_send_reschedule(pcpu) };
        }
    }

    pub fn mp_state(&self) -> MpState {
        MpState::from_u32(self.mp_state.load(Ordering::Acquire)).unwrap_or(MpState::Runnable)
    }

    pub fn set_mp_state(&self, state: MpState) {
        self.mp_state.store(state as u32, Ordering::Release);
        if state == MpState::Runnable {
            self.kick();
        }
    }

    #[inline]
    pub fn set_mp_state_local(&self, state: MpState) {
        self.mp_state.store(state as u32, Ordering::Release);
    }

    #[inline]
    pub fn apicv_enabled(&self) -> bool {
        self.vapic.is_some()
    }

    #[inline]
    pub fn vapic_pa(&self) -> u64 {
        self.vapic.as_ref().map_or(0, |v| v.phys())
    }

    #[inline]
    pub fn is_apic_enabled(&self) -> bool {
        (self.apic_base.load(Ordering::Acquire) & APIC_BASE_EN) != 0
            && (self.svr.load(Ordering::Acquire) & SVR_APIC_ENABLED) != 0
    }

    #[inline]
    fn highest_vapic_bitmap(vp: &VapicPage, base_off: usize) -> Option<u8> {
        for w in (0..8).rev() {
            let v = vp.read32(base_off + w * 0x10);
            if v != 0 {
                let bit = 31 - v.leading_zeros() as u8;
                return Some((w as u8) * 32 + bit);
            }
        }
        None
    }

    pub fn highest_vapic_irr(&self) -> u8 {
        let soft = Self::highest_bit(&self.irr);
        let hw = self
            .vapic
            .as_ref()
            .and_then(|vp| Self::highest_vapic_bitmap(vp, 0x200));
        let vec = match (soft, hw) {
            (Some(a), Some(b)) => a.max(b),
            (Some(a), None) | (None, Some(a)) => a,
            (None, None) => 0,
        };
        if vec >= 16 { vec } else { 0 }
    }

    /// Drains staged `self.irr` bits into `vapic_page[VIRR]` exclusively from the owning
    /// vCPU thread in VMX root mode (never touched concurrently from remote CPUs / IRQs).
    pub fn sync_irr_to_vapic(&self) -> u8 {
        let Some(vp) = &self.vapic else {
            return 0;
        };
        let mut highest = 0u8;
        for w in (0..4).rev() {
            let pending = if self.irr[w].load(Ordering::Acquire) != 0 {
                self.irr[w].swap(0, Ordering::AcqRel)
            } else {
                0
            };
            let lo_off = 0x200 + (w * 2) * 0x10;
            let hi_off = 0x200 + (w * 2 + 1) * 0x10;
            let mut hi = vp.read32(hi_off);
            let mut lo = vp.read32(lo_off);
            if pending != 0 {
                let p_hi = (pending >> 32) as u32;
                let p_lo = pending as u32;
                if p_hi != 0 {
                    hi |= p_hi;
                    vp.write32(hi_off, hi);
                }
                if p_lo != 0 {
                    lo |= p_lo;
                    vp.write32(lo_off, lo);
                }
            }
            if highest == 0 {
                if hi != 0 {
                    highest = ((w * 2 + 1) as u8) * 32 + (31 - hi.leading_zeros() as u8);
                } else if lo != 0 {
                    highest = ((w * 2) as u8) * 32 + (31 - lo.leading_zeros() as u8);
                }
            }
        }
        if highest >= 16 { highest } else { 0 }
    }

    pub fn highest_vapic_isr(&self) -> u8 {
        let vec = if let Some(vp) = &self.vapic {
            Self::highest_vapic_bitmap(vp, 0x100).unwrap_or(0)
        } else {
            Self::highest_bit(&self.isr).unwrap_or(0)
        };
        if vec >= 16 { vec } else { 0 }
    }

    pub fn reset_on_init_sipi(&self) {
        let base = DEFAULT_APIC_BASE
            | APIC_BASE_EN
            | if self.vcpu_id == 0 { APIC_BASE_BSP } else { 0 };
        self.apic_base.store(base, Ordering::Release);
        self.tpr.store(0, Ordering::Release);
        self.svr.store(0x1ff, Ordering::Release);
        self.esr.store(0, Ordering::Release);
        self.icr_hi.store(0, Ordering::Release);
        self.dfr.store(0xffff_ffff, Ordering::Release);
        self.xapic_ldr.store(0, Ordering::Release);
        self.lvt_timer.store(LVT_MASKED, Ordering::Release);
        self.lvt_lint0.store(LVT_MASKED, Ordering::Release);
        self.lvt_lint1.store(LVT_MASKED, Ordering::Release);
        self.lvt_error.store(LVT_MASKED, Ordering::Release);
        self.lvt_pmi.store(LVT_MASKED, Ordering::Release);
        self.lvt_thermal.store(LVT_MASKED, Ordering::Release);
        self.init_count.store(0, Ordering::Release);
        self.div_conf.store(0, Ordering::Release);
        self.count_deadline_tsc.store(0, Ordering::Release);
        self.count_period_tsc.store(0, Ordering::Release);
        self.tsc_deadline.store(0, Ordering::Release);
        for w in &self.irr {
            w.store(0, Ordering::Release);
        }
        for w in &self.isr {
            w.store(0, Ordering::Release);
        }
        self.reset_pv_eoi();
        if let Some(vp) = &self.vapic {
            vp.init_defaults(self.vcpu_id);
        }
    }

    pub fn apic_base(&self) -> u64 {
        self.apic_base.load(Ordering::Acquire)
    }

    pub fn set_apic_base(&self, val: u64) {
        self.apic_base.store(val, Ordering::Release);
    }

    pub fn tpr(&self) -> u64 {
        let val = if let Some(vp) = &self.vapic {
            vp.read32(0x080)
        } else {
            self.tpr.load(Ordering::Acquire)
        };
        ((val >> 4) as u64) & 0xf
    }

    pub fn set_tpr_cr8(&self, cr8: u64) {
        let val = (cr8 as u32 & 0xf) << 4;
        self.tpr.store(val, Ordering::Release);
        if let Some(vp) = &self.vapic {
            vp.write32(0x080, val);
            vp.write32(0x0a0, self.ppr() as u32);
        }
    }

    pub fn receive_init(&self) {
        if self.vcpu_id != 0 {
            self.mp_state
                .store(MpState::InitReceived as u32, Ordering::Release);
            self.kick();
        }
    }

    pub fn receive_sipi(&self, start_page: u8) {
        if self.vcpu_id == 0 {
            return;
        }
        self.sipi_vector.store(start_page, Ordering::Release);
        let prev = self.mp_state.load(Ordering::Acquire);
        if prev == MpState::InitReceived as u32 || prev == MpState::Uninitialized as u32 {
            self.mp_state
                .store(MpState::SipiReceived as u32, Ordering::Release);
            self.kick();
        }
    }

    pub fn take_sipi(&self) -> Option<u8> {
        if self
            .mp_state
            .compare_exchange(
                MpState::SipiReceived as u32,
                MpState::Runnable as u32,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            let vec = self.sipi_vector.load(Ordering::Acquire);
            self.reset_on_init_sipi();
            Some(vec)
        } else {
            None
        }
    }

    #[inline]
    fn set_irr_bit(&self, vector: u8) {
        // Always stage into software `self.irr`; never touch `vapic_page[VIRR]` from
        // remote CPUs or IRQs to avoid racing with hardware VID / SELF_IPI non-locked RMWs.
        let word = (vector >> 6) as usize;
        let bit = 1u64 << (vector & 63);
        self.irr[word].fetch_or(bit, Ordering::AcqRel);
    }

    pub fn set_irr(&self, vector: u8) {
        if vector < 16 {
            return;
        }
        self.set_irr_bit(vector);
        if self.mp_state.load(Ordering::Acquire) == MpState::Halted as u32 {
            let _ = self.mp_state.compare_exchange(
                MpState::Halted as u32,
                MpState::Runnable as u32,
                Ordering::AcqRel,
                Ordering::Relaxed,
            );
        }
        self.kick();
    }

    /// Lock-free, allocation-free IRR injection safe to call from `eventfd` wakeup or hardirq ISR.
    pub fn set_irr_from_irq(&self, vector: u8) -> bool {
        if vector < 16 {
            return false;
        }
        self.set_irr(vector);
        true
    }

    fn arm_countdown(&self, count: u32) {
        self.init_count.store(count, Ordering::Release);
        let lvt = self.lvt_timer.load(Ordering::Acquire);
        if count == 0 || (lvt & LVT_TIMER_MODE_MASK) == LVT_TIMER_MODE_TSC_DEADLINE {
            self.count_deadline_tsc.store(0, Ordering::Release);
            self.count_period_tsc.store(0, Ordering::Release);
            return;
        }
        let shift = timer_divide_shift(self.div_conf.load(Ordering::Acquire));
        let nanos = (count as u64) << shift;
        let period_tsc = nanos_to_tsc_delta(nanos).max(1);
        self.count_period_tsc.store(period_tsc, Ordering::Release);
        self.count_deadline_tsc
            .store(rdtsc_now().wrapping_add(period_tsc), Ordering::Release);
    }

    fn read_cur_count(&self) -> u32 {
        self.poll_timer();
        let dl = self.count_deadline_tsc.load(Ordering::Acquire);
        if dl == 0 {
            return 0;
        }
        let now = rdtsc_now();
        if now >= dl {
            return 0;
        }
        let shift = timer_divide_shift(self.div_conf.load(Ordering::Acquire));
        let rem_ns = tsc_delta_to_nanos(dl - now);
        let cur = rem_ns >> shift;
        let max_init = self.init_count.load(Ordering::Acquire) as u64;
        cur.min(max_init) as u32
    }

    #[inline]
    fn latch_timer_irq(&self, lvt: u32) {
        if (lvt & LVT_MASKED) == 0 {
            let vec = (lvt & 0xff) as u8;
            if vec >= 16 {
                self.set_irr_bit(vec);
            }
        }
    }

    #[inline]
    pub fn set_tsc_offset(&self, offset: u64) {
        self.tsc_offset.store(offset, Ordering::Release);
    }

    #[inline]
    fn guest_tsc_now(&self) -> u64 {
        rdtsc_now().wrapping_add(self.tsc_offset.load(Ordering::Acquire))
    }

    pub fn poll_timer(&self) {
        let lvt = self.lvt_timer.load(Ordering::Acquire);
        match lvt & LVT_TIMER_MODE_MASK {
            LVT_TIMER_MODE_TSC_DEADLINE => {
                let dl = self.tsc_deadline.load(Ordering::Acquire);
                if dl != 0
                    && self.guest_tsc_now() >= dl
                    && self
                        .tsc_deadline
                        .compare_exchange(dl, 0, Ordering::AcqRel, Ordering::Relaxed)
                        .is_ok()
                {
                    self.latch_timer_irq(lvt);
                }
            }
            LVT_TIMER_MODE_ONESHOT => {
                let dl = self.count_deadline_tsc.load(Ordering::Acquire);
                if dl != 0
                    && rdtsc_now() >= dl
                    && self
                        .count_deadline_tsc
                        .compare_exchange(dl, 0, Ordering::AcqRel, Ordering::Relaxed)
                        .is_ok()
                {
                    self.latch_timer_irq(lvt);
                }
            }
            LVT_TIMER_MODE_PERIODIC => {
                let dl = self.count_deadline_tsc.load(Ordering::Acquire);
                let period = self.count_period_tsc.load(Ordering::Acquire);
                if dl != 0 && period != 0 {
                    let now = rdtsc_now();
                    if now >= dl {
                        let elapsed = now - dl;
                        let steps = (elapsed / period) + 1;
                        let next_dl = dl.wrapping_add(steps.saturating_mul(period));
                        if self
                            .count_deadline_tsc
                            .compare_exchange(dl, next_dl, Ordering::AcqRel, Ordering::Relaxed)
                            .is_ok()
                        {
                            self.latch_timer_irq(lvt);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    /// Returns the remaining nanosecond timeout until the active APIC timer deadline for `HLT` sleep.
    pub fn active_timeout_ns(&self) -> Option<u64> {
        self.poll_timer();
        let lvt = self.lvt_timer.load(Ordering::Acquire);
        if (lvt & LVT_MASKED) != 0 {
            return None;
        }
        let (dl, now) = match lvt & LVT_TIMER_MODE_MASK {
            LVT_TIMER_MODE_TSC_DEADLINE => (
                self.tsc_deadline.load(Ordering::Acquire),
                self.guest_tsc_now(),
            ),
            LVT_TIMER_MODE_ONESHOT | LVT_TIMER_MODE_PERIODIC => (
                self.count_deadline_tsc.load(Ordering::Acquire),
                rdtsc_now(),
            ),
            _ => (0, 0),
        };
        if dl == 0 {
            return None;
        }
        if now >= dl {
            Some(0)
        } else {
            Some(tsc_delta_to_nanos(dl - now))
        }
    }

    /// Returns the host TSC deadline for the active APIC timer, or `0` if none is armed.
    #[inline]
    pub fn next_timer_host_tsc(&self) -> u64 {
        let lvt = self.lvt_timer.load(Ordering::Acquire);
        if (lvt & LVT_MASKED) != 0 {
            return 0;
        }
        match lvt & LVT_TIMER_MODE_MASK {
            LVT_TIMER_MODE_TSC_DEADLINE => {
                let dl = self.tsc_deadline.load(Ordering::Acquire);
                if dl == 0 {
                    return 0;
                }
                let guest_now = self.guest_tsc_now();
                if guest_now >= dl {
                    1
                } else {
                    rdtsc_now().saturating_add(dl - guest_now).max(1)
                }
            }
            LVT_TIMER_MODE_ONESHOT | LVT_TIMER_MODE_PERIODIC => {
                self.count_deadline_tsc.load(Ordering::Acquire)
            }
            _ => 0,
        }
    }

    fn highest_bit(words: &[AtomicU64; 4]) -> Option<u8> {
        for w in (0..4).rev() {
            let v = words[w].load(Ordering::Acquire);
            if v != 0 {
                let bit = 63 - v.leading_zeros() as u8;
                return Some((w as u8) * 64 + bit);
            }
        }
        None
    }

    fn ppr(&self) -> u8 {
        if let Some(vp) = &self.vapic {
            let tpr_class = (vp.read32(0x080) as u8) & 0xf0;
            let isrv_class = Self::highest_vapic_bitmap(vp, 0x100).map_or(0, |v| v & 0xf0);
            tpr_class.max(isrv_class)
        } else {
            let tpr_class = (self.tpr.load(Ordering::Acquire) as u8) & 0xf0;
            let isrv_class = Self::highest_bit(&self.isr).map_or(0, |v| v & 0xf0);
            tpr_class.max(isrv_class)
        }
    }

    pub fn has_pending_irr(&self) -> bool {
        self.poll_timer();
        if (self.svr.load(Ordering::Acquire) & SVR_APIC_ENABLED) == 0 {
            return false;
        }
        Self::highest_bit(&self.irr).is_some()
            || self
                .vapic
                .as_ref()
                .is_some_and(|vp| Self::highest_vapic_bitmap(vp, 0x200).is_some())
    }

    pub fn pop_injectable_interrupt(&self, guest_if: bool) -> (Option<u8>, bool) {
        self.poll_timer();
        if (self.svr.load(Ordering::Acquire) & SVR_APIC_ENABLED) == 0 {
            return (None, false);
        }
        if let Some(vp) = &self.vapic {
            let _ = self.sync_irr_to_vapic();
            let Some(irr_vec) = Self::highest_vapic_bitmap(vp, 0x200) else {
                return (None, false);
            };
            let ppr = self.ppr();
            if (irr_vec & 0xf0) <= ppr {
                return (None, false);
            }
            if !guest_if {
                return (None, true);
            }
            let word_off = 0x200 + ((irr_vec >> 5) as usize) * 0x10;
            let isr_off = 0x100 + ((irr_vec >> 5) as usize) * 0x10;
            let mask = 1u32 << (irr_vec & 31);
            if (vp.reg_atomic(word_off).fetch_and(!mask, Ordering::AcqRel) & mask) != 0 {
                vp.reg_atomic(isr_off).fetch_or(mask, Ordering::AcqRel);
                vp.write32(0x0a0, self.ppr() as u32);
                (
                    Some(irr_vec),
                    Self::highest_vapic_bitmap(vp, 0x200).is_some(),
                )
            } else {
                (None, Self::highest_vapic_bitmap(vp, 0x200).is_some())
            }
        } else {
            let Some(irr_vec) = Self::highest_bit(&self.irr) else {
                return (None, false);
            };
            let ppr = self.ppr();
            if (irr_vec & 0xf0) <= ppr {
                return (None, false);
            }
            if !guest_if {
                return (None, true);
            }
            let word = (irr_vec >> 6) as usize;
            let mask = 1u64 << (irr_vec & 63);
            if (self.irr[word].fetch_and(!mask, Ordering::AcqRel) & mask) != 0 {
                self.isr[word].fetch_or(mask, Ordering::AcqRel);
                (Some(irr_vec), Self::highest_bit(&self.irr).is_some())
            } else {
                (None, Self::highest_bit(&self.irr).is_some())
            }
        }
    }

    fn eoi(&self) {
        if let Some(vp) = &self.vapic {
            if let Some(isr_vec) = Self::highest_vapic_bitmap(vp, 0x100) {
                let isr_off = 0x100 + ((isr_vec >> 5) as usize) * 0x10;
                let mask = 1u32 << (isr_vec & 31);
                vp.reg_atomic(isr_off).fetch_and(!mask, Ordering::AcqRel);
                vp.write32(0x0a0, self.ppr() as u32);
            }
        } else if let Some(isr_vec) = Self::highest_bit(&self.isr) {
            let word = (isr_vec >> 6) as usize;
            let mask = 1u64 << (isr_vec & 63);
            self.isr[word].fetch_and(!mask, Ordering::AcqRel);
        }
    }

    pub fn reset_pv_eoi(&self) {
        self.pv_eoi_enabled.store(false, Ordering::Release);
        self.pv_eoi_pending_hpa.store(0, Ordering::Release);
        self.pv_eoi_cached_gen.store(0, Ordering::Release);
        self.pv_eoi_cached_hpa.store(0, Ordering::Release);
        self.pv_eoi_msr_val.store(0, Ordering::Release);
        *self.pv_eoi.lock() = PvEoiState::new();
    }

    #[inline]
    pub fn try_rdmsr_pv_eoi(&self, msr: u32) -> Option<u64> {
        if msr == MSR_KVM_PV_EOI_EN {
            Some(self.pv_eoi_msr_val.load(Ordering::Acquire))
        } else {
            None
        }
    }

    #[inline]
    pub fn needs_pv_eoi_refresh(&self, stage2: &Stage2Mmu) -> bool {
        self.pv_eoi_enabled.load(Ordering::Acquire)
            && self.pv_eoi_cached_gen.load(Ordering::Acquire) != stage2.tlb_gen()
    }

    pub fn refresh_pv_eoi_cache(&self, stage2: &Stage2Mmu) {
        let gpa = {
            let mut st = self.pv_eoi.lock();
            if (st.msr_val & 1) == 0 || !self.pv_eoi_enabled.load(Ordering::Acquire) {
                st.cached_hpa = 0;
                st.cached_tlb_gen = 0;
                self.pv_eoi_cached_gen.store(0, Ordering::Release);
                self.pv_eoi_cached_hpa.store(0, Ordering::Release);
                return;
            }
            let cur_gen = stage2.tlb_gen();
            if st.cached_hpa != 0 && st.cached_tlb_gen == cur_gen {
                self.pv_eoi_cached_hpa.store(st.cached_hpa, Ordering::Release);
                self.pv_eoi_cached_gen.store(cur_gen, Ordering::Release);
                return;
            }
            st.gpa
        };

        let gen_before = stage2.tlb_gen();
        let hpa_opt = stage2.gpa_to_hpa(gpa, true);
        let gen_after = stage2.tlb_gen();

        let mut st = self.pv_eoi.lock();
        if st.gpa != gpa || (st.msr_val & 1) == 0 {
            return;
        }
        if let Some(hpa) = hpa_opt {
            if gen_before == gen_after {
                st.cached_hpa = hpa;
                st.cached_tlb_gen = gen_after;
                self.pv_eoi_cached_hpa.store(hpa, Ordering::Release);
                self.pv_eoi_cached_gen.store(gen_after, Ordering::Release);
                return;
            }
        }
        st.cached_hpa = 0;
        st.cached_tlb_gen = 0;
        self.pv_eoi_cached_gen.store(0, Ordering::Release);
        self.pv_eoi_cached_hpa.store(0, Ordering::Release);
    }

    pub fn try_wrmsr_pv_eoi(
        &self,
        msr: u32,
        val: u64,
        stage2: &Stage2Mmu,
    ) -> Option<Result<(), ()>> {
        if msr != MSR_KVM_PV_EOI_EN {
            return None;
        }
        self.sync_pv_eoi_from_guest(stage2);

        if (val & 1) == 0 {
            self.pv_eoi_enabled.store(false, Ordering::Release);
            self.pv_eoi_pending_hpa.store(0, Ordering::Release);
            let mut st = self.pv_eoi.lock();
            st.msr_val = val;
            st.gpa = 0;
            st.cached_hpa = 0;
            st.cached_tlb_gen = 0;
            self.pv_eoi_cached_gen.store(0, Ordering::Release);
            self.pv_eoi_cached_hpa.store(0, Ordering::Release);
            self.pv_eoi_msr_val.store(val, Ordering::Release);
            return Some(Ok(()));
        }

        let gpa = val & !1;
        if (gpa & 3) != 0 {
            return Some(Err(()));
        }
        let gen_before = stage2.tlb_gen();
        let Some(hpa) = stage2.ensure_gpa_hpa(gpa, true) else {
            return Some(Err(()));
        };
        let ptr = unsafe { airlock_kapi_phys_to_virt(hpa) };
        unsafe { core::ptr::write_volatile(ptr as *mut u32, 0u32) };

        let cur_gen = if stage2.tlb_gen() == gen_before {
            gen_before
        } else {
            0
        };
        {
            let mut st = self.pv_eoi.lock();
            st.msr_val = val;
            st.gpa = gpa;
            st.cached_hpa = hpa;
            st.cached_tlb_gen = cur_gen;
        }
        self.pv_eoi_msr_val.store(val, Ordering::Release);
        self.pv_eoi_cached_hpa.store(hpa, Ordering::Release);
        self.pv_eoi_cached_gen.store(cur_gen, Ordering::Release);
        self.pv_eoi_pending_hpa.store(0, Ordering::Release);
        self.pv_eoi_enabled.store(true, Ordering::Release);
        Some(Ok(()))
    }

    #[inline]
    pub fn sync_pv_eoi_from_guest(&self, _stage2: &Stage2Mmu) {
        if self.pv_eoi_pending_hpa.load(Ordering::Relaxed) == 0 {
            return;
        }
        let hpa = self.pv_eoi_pending_hpa.swap(0, Ordering::AcqRel);
        if hpa == 0 {
            return;
        }
        if !self.pv_eoi_enabled.load(Ordering::Acquire) {
            return;
        }
        let ptr = unsafe { airlock_kapi_phys_to_virt(hpa) };
        let val = unsafe { core::ptr::read_volatile(ptr) };
        let consumed = if (val & KVM_PV_EOI_ENABLED) != 0 {
            unsafe { core::ptr::write_volatile(ptr, KVM_PV_EOI_DISABLED) };
            false
        } else {
            true
        };
        if consumed {
            self.eoi();
        }
    }

    #[inline]
    pub fn sync_pv_eoi_to_guest(&self, stage2: &Stage2Mmu) {
        if self.apicv_enabled() {
            return;
        }
        if !self.pv_eoi_enabled.load(Ordering::Acquire) {
            return;
        }
        if Self::highest_bit(&self.irr).is_some() {
            return;
        }
        let isr_count: u32 = self
            .isr
            .iter()
            .map(|w| w.load(Ordering::Acquire).count_ones())
            .sum();
        if isr_count != 1 {
            return;
        }
        let cur_gen = stage2.tlb_gen();
        if self.pv_eoi_cached_gen.load(Ordering::Acquire) != cur_gen {
            return;
        }
        let hpa = self.pv_eoi_cached_hpa.load(Ordering::Acquire);
        if hpa == 0 {
            return;
        }
        let ptr = unsafe { airlock_kapi_phys_to_virt(hpa) };
        unsafe { core::ptr::write_volatile(ptr, KVM_PV_EOI_ENABLED) };
        self.pv_eoi_pending_hpa.store(hpa, Ordering::Release);
    }

    fn read_bitmap_32(words: &[AtomicU64; 4], idx_32: u32) -> u64 {
        let word = (idx_32 >> 1) as usize;
        let shift = (idx_32 & 1) * 32;
        (words[word].load(Ordering::Acquire) >> shift) & 0xffff_ffff
    }

    pub fn try_rdmsr(&self, msr: u32) -> Option<u64> {
        match msr {
            MSR_IA32_APIC_BASE => Some(self.apic_base()),
            MSR_IA32_TSC_DEADLINE => Some(self.tsc_deadline.load(Ordering::Acquire)),
            X2APIC_ID => Some(self.vcpu_id as u64),
            X2APIC_VER => Some(0x0005_0014),
            X2APIC_TPR => Some(if let Some(vp) = &self.vapic {
                vp.read32(0x080) as u64
            } else {
                self.tpr.load(Ordering::Acquire) as u64
            }),
            X2APIC_PPR => Some(self.ppr() as u64),
            X2APIC_LDR => {
                let cluster = (self.vcpu_id >> 4) << 16;
                let logical = 1u32 << (self.vcpu_id & 0xf);
                Some((cluster | logical) as u64)
            }
            X2APIC_SVR => Some(self.svr.load(Ordering::Acquire) as u64),
            m if (X2APIC_ISR_BASE..X2APIC_ISR_BASE + 8).contains(&m) => {
                let idx = m - X2APIC_ISR_BASE;
                if let Some(vp) = &self.vapic {
                    Some(vp.read32(0x100 + (idx as usize) * 0x10) as u64)
                } else {
                    Some(Self::read_bitmap_32(&self.isr, idx))
                }
            }
            m if (X2APIC_TMR_BASE..X2APIC_TMR_BASE + 8).contains(&m) => Some(0),
            m if (X2APIC_IRR_BASE..X2APIC_IRR_BASE + 8).contains(&m) => {
                self.poll_timer();
                let idx = m - X2APIC_IRR_BASE;
                if let Some(vp) = &self.vapic {
                    Some(
                        (vp.read32(0x200 + (idx as usize) * 0x10) as u64)
                            | Self::read_bitmap_32(&self.irr, idx),
                    )
                } else {
                    Some(Self::read_bitmap_32(&self.irr, idx))
                }
            }
            X2APIC_ESR => Some(self.esr.load(Ordering::Acquire) as u64),
            X2APIC_ICR => Some(0),
            X2APIC_LVT_TIMER => Some(self.lvt_timer.load(Ordering::Acquire) as u64),
            X2APIC_LVT_THERMAL => Some(self.lvt_thermal.load(Ordering::Acquire) as u64),
            X2APIC_LVT_PMI => Some(self.lvt_pmi.load(Ordering::Acquire) as u64),
            X2APIC_LVT_LINT0 => Some(self.lvt_lint0.load(Ordering::Acquire) as u64),
            X2APIC_LVT_LINT1 => Some(self.lvt_lint1.load(Ordering::Acquire) as u64),
            X2APIC_LVT_ERROR => Some(self.lvt_error.load(Ordering::Acquire) as u64),
            X2APIC_INIT_COUNT => Some(self.init_count.load(Ordering::Acquire) as u64),
            X2APIC_CUR_COUNT => Some(self.read_cur_count() as u64),
            X2APIC_DIV_CONF => Some(self.div_conf.load(Ordering::Acquire) as u64),
            m if (0x800..=0x83f).contains(&m) => Some(0),
            _ => None,
        }
    }

    pub fn try_wrmsr(&self, msr: u32, val: u64) -> Option<IpiAction> {
        match msr {
            MSR_IA32_APIC_BASE => {
                self.set_apic_base(val);
                Some(IpiAction::None)
            }
            MSR_IA32_TSC_DEADLINE => {
                self.tsc_deadline.store(val, Ordering::Release);
                self.poll_timer();
                Some(IpiAction::None)
            }
            X2APIC_TPR => {
                let tpr = (val as u32) & 0xff;
                self.tpr.store(tpr, Ordering::Release);
                if let Some(vp) = &self.vapic {
                    vp.write32(0x080, tpr);
                    vp.write32(0x0a0, self.ppr() as u32);
                }
                Some(IpiAction::None)
            }
            X2APIC_EOI => {
                self.eoi();
                Some(IpiAction::None)
            }
            X2APIC_SVR => {
                let svr = (val as u32) & 0x1ff;
                self.svr.store(svr, Ordering::Release);
                if let Some(vp) = &self.vapic {
                    vp.write32(0x0f0, svr);
                }
                Some(IpiAction::None)
            }
            X2APIC_ESR => {
                self.esr.store(0, Ordering::Release);
                if let Some(vp) = &self.vapic {
                    vp.write32(0x280, 0);
                }
                Some(IpiAction::None)
            }
            X2APIC_ICR => {
                let dest = (val >> 32) as u32;
                let vector = (val & 0xff) as u8;
                let delivery_mode = ((val >> 8) & 0x7) as u8;
                let level_assert = ((val >> 14) & 1) != 0;
                let shorthand = ((val >> 18) & 0x3) as u8;
                let action = match delivery_mode {
                    0b000 => IpiAction::Fixed {
                        dest,
                        shorthand,
                        vector,
                    },
                    0b101 if level_assert => IpiAction::Init { dest, shorthand },
                    0b110 => IpiAction::Sipi {
                        dest,
                        shorthand,
                        start_page: vector,
                    },
                    _ => IpiAction::None,
                };
                Some(action)
            }
            X2APIC_LVT_TIMER => {
                let new_lvt = val as u32;
                let old_mode = self.lvt_timer.swap(new_lvt, Ordering::AcqRel) & LVT_TIMER_MODE_MASK;
                let new_mode = new_lvt & LVT_TIMER_MODE_MASK;
                if new_mode != old_mode {
                    self.tsc_deadline.store(0, Ordering::Release);
                    if new_mode == LVT_TIMER_MODE_TSC_DEADLINE {
                        self.count_deadline_tsc.store(0, Ordering::Release);
                        self.count_period_tsc.store(0, Ordering::Release);
                    }
                }
                if let Some(vp) = &self.vapic {
                    vp.write32(0x320, new_lvt);
                }
                Some(IpiAction::None)
            }
            X2APIC_LVT_THERMAL => {
                let v = val as u32;
                self.lvt_thermal.store(v, Ordering::Release);
                if let Some(vp) = &self.vapic {
                    vp.write32(0x330, v);
                }
                Some(IpiAction::None)
            }
            X2APIC_LVT_PMI => {
                let v = val as u32;
                self.lvt_pmi.store(v, Ordering::Release);
                if let Some(vp) = &self.vapic {
                    vp.write32(0x340, v);
                }
                Some(IpiAction::None)
            }
            X2APIC_LVT_LINT0 => {
                let v = val as u32;
                self.lvt_lint0.store(v, Ordering::Release);
                if let Some(vp) = &self.vapic {
                    vp.write32(0x350, v);
                }
                Some(IpiAction::None)
            }
            X2APIC_LVT_LINT1 => {
                let v = val as u32;
                self.lvt_lint1.store(v, Ordering::Release);
                if let Some(vp) = &self.vapic {
                    vp.write32(0x360, v);
                }
                Some(IpiAction::None)
            }
            X2APIC_LVT_ERROR => {
                let v = val as u32;
                self.lvt_error.store(v, Ordering::Release);
                if let Some(vp) = &self.vapic {
                    vp.write32(0x370, v);
                }
                Some(IpiAction::None)
            }
            X2APIC_INIT_COUNT => {
                let v = val as u32;
                self.arm_countdown(v);
                if let Some(vp) = &self.vapic {
                    vp.write32(0x380, v);
                }
                Some(IpiAction::None)
            }
            X2APIC_DIV_CONF => {
                let v = val as u32;
                self.div_conf.store(v, Ordering::Release);
                if let Some(vp) = &self.vapic {
                    vp.write32(0x3e0, v);
                }
                Some(IpiAction::None)
            }
            X2APIC_SELF_IPI => {
                self.set_irr((val & 0xff) as u8);
                Some(IpiAction::None)
            }
            m if (0x800..=0x83f).contains(&m) => Some(IpiAction::None),
            _ => None,
        }
    }

    #[inline]
    pub fn in_xapic_mmio_range(&self, gpa: u64) -> bool {
        let base = self.apic_base();
        (base & APIC_BASE_EN) != 0
            && (base & APIC_BASE_EXTD) == 0
            && (gpa & !0xfff) == (base & !0xfff)
    }

    pub fn xapic_mmio_read(&self, offset: u64) -> u32 {
        match offset & 0xff0 {
            0x020 => self.vcpu_id << 24,
            0x0d0 => self.xapic_ldr.load(Ordering::Acquire),
            0x0e0 => self.dfr.load(Ordering::Acquire),
            0x300 => 0,
            0x310 => self.icr_hi.load(Ordering::Acquire),
            off => {
                let msr = 0x800 + ((off >> 4) as u32 & 0xff);
                self.try_rdmsr(msr).unwrap_or(0) as u32
            }
        }
    }

    pub fn xapic_mmio_write(&self, offset: u64, val: u32) -> IpiAction {
        match offset & 0xff0 {
            0x020 => IpiAction::None,
            0x0d0 => {
                self.xapic_ldr.store(val & 0xff00_0000, Ordering::Release);
                IpiAction::None
            }
            0x0e0 => {
                self.dfr.store(val | 0x0fff_ffff, Ordering::Release);
                IpiAction::None
            }
            0x300 => {
                let dest = (self.icr_hi.load(Ordering::Acquire) >> 24) as u64;
                let combined = (dest << 32) | (val as u64);
                self.try_wrmsr(X2APIC_ICR, combined)
                    .unwrap_or(IpiAction::None)
            }
            0x310 => {
                self.icr_hi.store(val, Ordering::Release);
                IpiAction::None
            }
            off => {
                let msr = 0x800 + ((off >> 4) as u32 & 0xff);
                self.try_wrmsr(msr, val as u64).unwrap_or(IpiAction::None)
            }
        }
    }

    pub fn emulate_xapic_mmio(
        &self,
        gpa: u64,
        stage2: &Stage2Mmu,
        comm: &mut VcpuCommPage,
    ) -> HvResult<IpiAction> {
        let mode64 = {
            let x86 = comm.x86();
            (x86.efer & (1 << 10)) != 0 && ((x86.cs.access >> 13) & 1) != 0
        };
        let hint_len = comm.exit.insn_len as usize;
        let mut buf = [0u8; 15];
        let avail = if hint_len > 0 {
            let n = hint_len.min(15);
            buf[..n].copy_from_slice(&comm.exit.insn[..n]);
            n
        } else {
            let x86 = comm.x86();
            let rip_gva = if mode64 {
                x86.rip
            } else {
                x86.cs.base.wrapping_add(x86.rip) & 0xffff_ffff
            };
            fetch_guest_insn_bytes(stage2, comm, rip_gva, &mut buf)?
        };

        let mut pos = 0usize;
        let mut op_66 = false;
        let mut addr_67 = false;
        while pos < avail {
            match buf[pos] {
                0x66 => op_66 = true,
                0x67 => addr_67 = true,
                0xf0 | 0xf2 | 0xf3 | 0x2e | 0x36 | 0x3e | 0x26 | 0x64 | 0x65 => {}
                _ => break,
            }
            pos += 1;
        }

        let mut rex: u8 = 0;
        let mut rex_present = false;
        if mode64 && pos < avail && (0x40..=0x4f).contains(&buf[pos]) {
            rex = buf[pos];
            rex_present = true;
            pos += 1;
        }
        let rex_w = (rex & 0x8) != 0;
        let rex_r = (rex & 0x4) != 0;

        if pos >= avail {
            return Err(HvError::HardwareFault);
        }
        let op0 = buf[pos];
        pos += 1;

        let op_size: u8 = if rex_w {
            8
        } else if op_66 {
            2
        } else {
            4
        };
        let apic_off = gpa & 0xfff;
        let mut ipi = IpiAction::None;

        match op0 {
            0xa1 => {
                let moffs_len = if mode64 {
                    if addr_67 { 4 } else { 8 }
                } else if addr_67 {
                    2
                } else {
                    4
                };
                pos += moffs_len;
                let v = self.xapic_mmio_read(apic_off) as u64;
                write_comm_gpr(comm, 0, op_size, rex_present, v);
            }
            0xa3 => {
                let moffs_len = if mode64 {
                    if addr_67 { 4 } else { 8 }
                } else if addr_67 {
                    2
                } else {
                    4
                };
                pos += moffs_len;
                let v = read_comm_gpr(comm, 0, op_size, rex_present) as u32;
                ipi = self.xapic_mmio_write(apic_off, v);
            }
            0x88 | 0x89 | 0x8a | 0x8b | 0x86 | 0x87 | 0xc6 | 0xc7 | 0x0f => {
                let (is_ext, opcode) = if op0 == 0x0f {
                    if pos >= avail {
                        return Err(HvError::HardwareFault);
                    }
                    let b1 = buf[pos];
                    pos += 1;
                    (true, b1)
                } else {
                    (false, op0)
                };

                if pos >= avail {
                    return Err(HvError::HardwareFault);
                }
                let modrm = buf[pos];
                pos += 1;
                let mod_bits = modrm >> 6;
                let reg = ((modrm >> 3) & 0x7) | ((rex_r as u8) << 3);
                let rm_low = modrm & 0x7;

                let has_sib = mod_bits != 3 && rm_low == 4;
                let base_low = if has_sib {
                    if pos >= avail {
                        return Err(HvError::HardwareFault);
                    }
                    let sib = buf[pos];
                    pos += 1;
                    sib & 0x7
                } else {
                    rm_low
                };
                let disp_len = match mod_bits {
                    0 if base_low == 5 => 4,
                    1 => 1,
                    2 => 4,
                    _ => 0,
                };
                pos += disp_len;

                if is_ext {
                    match opcode {
                        0xb6 => {
                            let v = (self.xapic_mmio_read(apic_off) & 0xff) as u64;
                            write_comm_gpr(comm, reg, op_size, rex_present, v);
                        }
                        0xb7 => {
                            let v = (self.xapic_mmio_read(apic_off) & 0xffff) as u64;
                            write_comm_gpr(comm, reg, op_size, rex_present, v);
                        }
                        _ => {
                            kerr!(
                                "xAPIC unhandled 0F {opcode:#04x} at rip={:#x} gpa={gpa:#x}",
                                comm.x86().rip
                            );
                            return Err(HvError::Unsupported);
                        }
                    }
                } else {
                    match opcode {
                        0x88 => {
                            let v = read_comm_gpr(comm, reg, 1, rex_present) as u32;
                            ipi = self.xapic_mmio_write(apic_off, v);
                        }
                        0x89 => {
                            let v = read_comm_gpr(comm, reg, op_size, rex_present) as u32;
                            ipi = self.xapic_mmio_write(apic_off, v);
                        }
                        0x8a => {
                            let v = (self.xapic_mmio_read(apic_off) & 0xff) as u64;
                            write_comm_gpr(comm, reg, 1, rex_present, v);
                        }
                        0x8b => {
                            let v = self.xapic_mmio_read(apic_off) as u64;
                            write_comm_gpr(comm, reg, op_size, rex_present, v);
                        }
                        0x86 => {
                            let old = (self.xapic_mmio_read(apic_off) & 0xff) as u64;
                            let new_v = read_comm_gpr(comm, reg, 1, rex_present) as u32;
                            ipi = self.xapic_mmio_write(apic_off, new_v);
                            write_comm_gpr(comm, reg, 1, rex_present, old);
                        }
                        0x87 => {
                            let old = self.xapic_mmio_read(apic_off) as u64;
                            let new_v = read_comm_gpr(comm, reg, op_size, rex_present) as u32;
                            ipi = self.xapic_mmio_write(apic_off, new_v);
                            write_comm_gpr(comm, reg, op_size, rex_present, old);
                        }
                        0xc6 if (reg & 0x7) == 0 => {
                            if pos >= avail {
                                return Err(HvError::HardwareFault);
                            }
                            let imm = buf[pos] as u32;
                            pos += 1;
                            ipi = self.xapic_mmio_write(apic_off, imm);
                        }
                        0xc7 if (reg & 0x7) == 0 => {
                            let imm_len = if op_size == 2 { 2 } else { 4 };
                            if pos + imm_len > avail {
                                return Err(HvError::HardwareFault);
                            }
                            let imm = if imm_len == 2 {
                                u16::from_le_bytes([buf[pos], buf[pos + 1]]) as u32
                            } else {
                                u32::from_le_bytes([
                                    buf[pos],
                                    buf[pos + 1],
                                    buf[pos + 2],
                                    buf[pos + 3],
                                ])
                            };
                            pos += imm_len;
                            ipi = self.xapic_mmio_write(apic_off, imm);
                        }
                        _ => {
                            kerr!(
                                "xAPIC unhandled op {opcode:#04x} at rip={:#x} gpa={gpa:#x}",
                                comm.x86().rip
                            );
                            return Err(HvError::Unsupported);
                        }
                    }
                }
            }
            _ => {
                kerr!(
                    "xAPIC unhandled op {op0:#04x} at rip={:#x} gpa={gpa:#x}",
                    comm.x86().rip
                );
                return Err(HvError::Unsupported);
            }
        }

        let step = if hint_len > 0 { hint_len } else { pos };
        let next_rip = comm.x86().rip.wrapping_add(step as u64);
        comm.x86_mut().rip = next_rip;
        comm.dirty_regs |= SYNC_PC_PSTATE;
        comm.exit = VmExitAbi::default();
        Ok(ipi)
    }
}

fn read_comm_gpr(comm: &VcpuCommPage, reg: u8, size: u8, rex_present: bool) -> u64 {
    let gprs = &comm.x86().gprs;
    match size {
        1 => {
            if !rex_present && (4..8).contains(&reg) {
                (gprs[(reg - 4) as usize] >> 8) & 0xff
            } else {
                gprs[reg as usize] & 0xff
            }
        }
        2 => gprs[reg as usize] & 0xffff,
        4 => gprs[reg as usize] & 0xffff_ffff,
        _ => gprs[reg as usize],
    }
}

fn write_comm_gpr(comm: &mut VcpuCommPage, reg: u8, size: u8, rex_present: bool, val: u64) {
    let gprs = &mut comm.x86_mut().gprs;
    match size {
        1 => {
            if !rex_present && (4..8).contains(&reg) {
                let dst = &mut gprs[(reg - 4) as usize];
                *dst = (*dst & !0xff00) | ((val & 0xff) << 8);
            } else {
                let dst = &mut gprs[reg as usize];
                *dst = (*dst & !0xff) | (val & 0xff);
            }
        }
        2 => {
            let dst = &mut gprs[reg as usize];
            *dst = (*dst & !0xffff) | (val & 0xffff);
        }
        4 => {
            gprs[reg as usize] = val & 0xffff_ffff;
        }
        _ => {
            gprs[reg as usize] = val;
        }
    }
    comm.dirty_regs |= SYNC_GPRS;
}

#[inline]
unsafe fn read_guest_phys_u64(hpa: u64) -> u64 {
    let page_va = unsafe { airlock_kapi_phys_to_virt(hpa & !0xfff) };
    let ptr = unsafe { page_va.add((hpa & 0xfff) as usize) as *const u64 };
    unsafe { ptr.read_unaligned() }
}

fn translate_guest_gva(stage2: &Stage2Mmu, comm: &VcpuCommPage, gva: u64) -> HvResult<u64> {
    const PTE_ADDR_MASK: u64 = 0x000f_ffff_ffff_f000;
    let x86 = comm.x86();
    if (x86.cr0 & (1 << 31)) == 0 {
        return Ok(gva & 0xffff_ffff);
    }
    let read_u64 = |gpa: u64| -> HvResult<u64> {
        let hpa = stage2.ensure_gpa_hpa(gpa, false).ok_or(HvError::HardwareFault)?;
        Ok(unsafe { read_guest_phys_u64(hpa) })
    };
    if (x86.efer & (1 << 10)) != 0 {
        let mut table = x86.cr3 & PTE_ADDR_MASK;
        if (x86.cr4 & (1 << 12)) != 0 {
            let e = read_u64(table + ((gva >> 48) & 0x1ff) * 8)?;
            if (e & 1) == 0 {
                return Err(HvError::HardwareFault);
            }
            table = e & PTE_ADDR_MASK;
        }
        let pml4e = read_u64(table + ((gva >> 39) & 0x1ff) * 8)?;
        if (pml4e & 1) == 0 {
            return Err(HvError::HardwareFault);
        }
        let pdpte = read_u64((pml4e & PTE_ADDR_MASK) + ((gva >> 30) & 0x1ff) * 8)?;
        if (pdpte & 1) == 0 {
            return Err(HvError::HardwareFault);
        }
        if (pdpte & 0x80) != 0 {
            return Ok((pdpte & 0x000f_ffff_c000_0000) | (gva & 0x3fff_ffff));
        }
        let pde = read_u64((pdpte & PTE_ADDR_MASK) + ((gva >> 21) & 0x1ff) * 8)?;
        if (pde & 1) == 0 {
            return Err(HvError::HardwareFault);
        }
        if (pde & 0x80) != 0 {
            return Ok((pde & 0x000f_ffff_ffe0_0000) | (gva & 0x001f_ffff));
        }
        let pte = read_u64((pde & PTE_ADDR_MASK) + ((gva >> 12) & 0x1ff) * 8)?;
        if (pte & 1) == 0 {
            return Err(HvError::HardwareFault);
        }
        return Ok((pte & PTE_ADDR_MASK) | (gva & 0xfff));
    }
    Err(HvError::Unsupported)
}

fn fetch_guest_insn_bytes(
    stage2: &Stage2Mmu,
    comm: &VcpuCommPage,
    rip_gva: u64,
    out: &mut [u8; 15],
) -> HvResult<usize> {
    let first = (0x1000 - ((rip_gva & 0xfff) as usize)).min(15);
    let gpa0 = translate_guest_gva(stage2, comm, rip_gva)?;
    let hpa0 = stage2.ensure_gpa_hpa(gpa0, false).ok_or(HvError::HardwareFault)?;
    unsafe {
        let base0 = airlock_kapi_phys_to_virt(hpa0 & !0xfff);
        core::ptr::copy_nonoverlapping(
            base0.add((hpa0 & 0xfff) as usize) as *const u8,
            out.as_mut_ptr(),
            first,
        );
    }
    if first < 15 {
        if let Ok(gpa1) = translate_guest_gva(stage2, comm, rip_gva.wrapping_add(first as u64)) {
            if let Some(hpa1) = stage2.ensure_gpa_hpa(gpa1, false) {
                unsafe {
                    let base1 = airlock_kapi_phys_to_virt(hpa1 & !0xfff);
                    core::ptr::copy_nonoverlapping(
                        base1.add((hpa1 & 0xfff) as usize) as *const u8,
                        out[first..].as_mut_ptr(),
                        15 - first,
                    );
                }
                return Ok(15);
            }
        }
    }
    Ok(first)
}
