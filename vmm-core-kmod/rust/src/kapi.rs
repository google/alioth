// SPDX-License-Identifier: GPL-2.0
//! Safe `#![no_std] + alloc` wrappers around `airlock_shim.c` (`airlock_kapi_*`),
//! global kernel heap allocator, logging, spinlocks, waitqueues, kthreads, and Wasmtime TLS/sync.

use alloc::alloc::{alloc, alloc_zeroed};
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::marker::PhantomData;
use core::mem::{size_of, ManuallyDrop};
use core::ops::{Deref, DerefMut};
use core::ptr::null_mut;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

pub const AIRLOCK_CAP_SVM: u32 = 1 << 0;
pub const AIRLOCK_CAP_NPT: u32 = 1 << 1;
pub const AIRLOCK_CAP_IOMMU: u32 = 1 << 2;
pub const AIRLOCK_CAP_VMX: u32 = 1 << 3;
pub const AIRLOCK_CAP_EPT: u32 = 1 << 4;

pub const AIRLOCK_VMX_DIRTY_INIT: u32 = 1 << 0;
pub const AIRLOCK_VMX_DIRTY_RIP: u32 = 1 << 1;
pub const AIRLOCK_VMX_DIRTY_RFLAGS: u32 = 1 << 2;
pub const AIRLOCK_VMX_DIRTY_RSP: u32 = 1 << 3;
pub const AIRLOCK_VMX_DIRTY_CRS: u32 = 1 << 4;
pub const AIRLOCK_VMX_DIRTY_DR7: u32 = 1 << 5;
pub const AIRLOCK_VMX_DIRTY_SEGS: u32 = 1 << 6;
pub const AIRLOCK_VMX_DIRTY_DT: u32 = 1 << 7;
pub const AIRLOCK_VMX_DIRTY_MSRS: u32 = 1 << 8;
pub const AIRLOCK_VMX_DIRTY_TSC_OFFSET: u32 = 1 << 9;
pub const AIRLOCK_VMX_DIRTY_EPTP: u32 = 1 << 10;
pub const AIRLOCK_VMX_DIRTY_APICV_MODE: u32 = 1 << 11;
pub const AIRLOCK_VMX_DIRTY_INTR_STATE: u32 = 1 << 12;
pub const AIRLOCK_VMX_DIRTY_ALL: u32 = 0x1fff;

pub const AIRLOCK_VMX_STALE_SEGS: u32 = 1 << 0;
pub const AIRLOCK_VMX_STALE_DT: u32 = 1 << 1;
pub const AIRLOCK_VMX_STALE_SYSENTER: u32 = 1 << 2;
pub const AIRLOCK_VMX_STALE_CRS: u32 = 1 << 3;
pub const AIRLOCK_VMX_STALE_CS_AR: u32 = 1 << 4;
pub const AIRLOCK_VMX_STALE_RSP: u32 = 1 << 5;
pub const AIRLOCK_VMX_STALE_RFLAGS: u32 = 1 << 6;
pub const AIRLOCK_VMX_STALE_RIP: u32 = 1 << 7;
pub const AIRLOCK_VMX_STALE_INTR_STATE: u32 = 1 << 8;
pub const AIRLOCK_VMX_STALE_DR7: u32 = 1 << 9;
pub const AIRLOCK_VMX_STALE_ALL: u32 = 0x03ff;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct AirlockVmxSeg {
    pub base: u64,
    pub limit: u32,
    pub ar: u32,
    pub selector: u16,
    pub _pad: [u16; 3],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct AirlockVmxState {
    pub gprs: [u64; 16],
    pub rip: u64,
    pub rflags: u64,

    pub cr0: u64,
    pub cr2: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub dr6: u64,
    pub dr7: u64,
    pub efer: u64,
    pub pat: u64,
    pub sysenter_cs: u64,
    pub sysenter_esp: u64,
    pub sysenter_eip: u64,
    pub star: u64,
    pub lstar: u64,
    pub cstar: u64,
    pub sfmask: u64,
    pub kernel_gs_base: u64,
    pub tsc_aux: u64,
    pub tsc_offset: u64,

    pub cs: AirlockVmxSeg,
    pub ss: AirlockVmxSeg,
    pub ds: AirlockVmxSeg,
    pub es: AirlockVmxSeg,
    pub fs: AirlockVmxSeg,
    pub gs: AirlockVmxSeg,
    pub tr: AirlockVmxSeg,
    pub ldtr: AirlockVmxSeg,

    pub gdtr_base: u64,
    pub gdtr_limit: u32,
    pub _pad_gdtr: u32,
    pub idtr_base: u64,
    pub idtr_limit: u32,
    pub _pad_idtr: u32,

    pub eptp: u64,
    pub msr_bitmap_pa: u64,
    pub vcpu_uid: u64,
    pub pin_ctls: u32,
    pub proc_ctls: u32,
    pub proc2_ctls: u32,
    pub exit_ctls: u32,
    pub entry_ctls_base: u32,
    pub vpid: u16,
    pub flush_ept: u8,
    pub irq_window_exit: u8,
    pub interruptibility_state: u32,
    pub activity_state: u32,
    pub entry_intr_info: u32,
    pub entry_exception_err: u32,
    pub entry_insn_len: u32,
    pub dirty_mask: u32,
    pub vmcs_stale_mask: u32,
    pub _pad_stale: u32,
    pub vapic_page_pa: u64,
    pub guest_intr_status: u16,
    pub apicv_enabled: u8,
    pub _pad_apicv: [u8; 5],

    pub exit_reason: u32,
    pub exit_intr_info: u32,
    pub exit_intr_err: u32,
    pub idt_vectoring_info: u32,
    pub idt_vectoring_err: u32,
    pub exit_insn_len: u32,
    pub exit_insn_info: u32,
    pub vmx_insn_err: u32,
    pub exit_qual: u64,
    pub guest_phys_addr: u64,
    pub guest_linear_addr: u64,
}

pub const PAGE_SIZE_4K: u64 = 4096;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct AirlockCreateVmReq {
    pub shm_uaddr: u64,
    pub shm_size: u64,
    pub ram_uaddr: u64,
    pub ram_size: u64,
    pub payload_uaddr: u64,
    pub payload_size: u64,
    pub cwasm_uaddr: u64,
    pub cwasm_size: u64,
    pub c2i_eventfd: i32,
    pub i2c_eventfd: i32,
    pub kernel_fd: i32,
    pub initramfs_fd: i32,
    pub cwasm_fd: i32,
    pub _reserved0: i32,
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AirlockFileId {
    pub sb_ptr: u64,
    pub ino: u64,
    pub size: u64,
    pub ctime_sec: i64,
    pub ctime_nsec: i64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
    pub i_version: u64,
    pub open_for_write: u8,
    pub _pad: [u8; 7],
}

#[repr(C)]
pub struct AirlockKernelFile {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct AirlockExecBuf {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct AirlockLinmem {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct AirlockPinnedMem {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct AirlockEventfd {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct AirlockWq {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct AirlockMutex {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct AirlockSpinlock {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct AirlockKthread {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct AirlockIommuCtx {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct AirlockPciDev {
    _opaque: [u8; 0],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct AirlockKapiBarDesc {
    pub phys_start: u64,
    pub size: u64,
    pub kind: u8,
    pub prefetchable: u8,
    pub _pad: [u8; 6],
}

pub type AirlockEventfdCb = unsafe extern "C" fn(opaque: *mut c_void);
pub type AirlockKthreadFn = unsafe extern "C" fn(opaque: *mut c_void);

#[repr(C)]
pub struct AirlockVmxVmcsSlot {
    _priv: [u8; 0],
}

#[allow(dead_code)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct AirlockVcpuSchedHint {
    pub clash_streak: u32,
    pub nudges_done: u32,
    pub last_nudge_jiffies: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct AirlockGuestFpuCtx {
    pub last_cpu: i32,
    pub guest_pkru: u32,
}

impl Default for AirlockGuestFpuCtx {
    fn default() -> Self {
        Self {
            last_cpu: -1,
            guest_pkru: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct AirlockVcpuPreemptStorage {
    pub raw: [u64; 8],
}

unsafe extern "C" {
    pub fn airlock_kapi_log_info(msg: *const u8, len: usize);
    pub fn airlock_kapi_log_err(msg: *const u8, len: usize);

    pub fn airlock_kapi_alloc(size: usize, align: usize, zeroed: bool) -> *mut u8;
    pub fn airlock_kapi_free(ptr: *mut u8);

    pub fn airlock_kapi_num_possible_cpus() -> u32;
    pub fn airlock_kapi_raw_smp_processor_id() -> u32;
    pub fn airlock_kapi_current_task() -> usize;
    pub fn airlock_kapi_ktime_get_ns() -> u64;
    pub fn airlock_kapi_ktime_get_real_ns() -> u64;
    pub fn airlock_kapi_tsc_khz() -> u32;
    pub fn airlock_kapi_send_reschedule(cpu: u32);
    pub fn airlock_kapi_cond_resched();
    pub fn airlock_kapi_signal_pending() -> bool;
    pub fn airlock_kapi_need_resched() -> bool;
    pub fn airlock_kapi_guest_fpu_ctx_init(ctx: *mut AirlockGuestFpuCtx);
    pub fn airlock_kapi_guest_fpu_ctx_invalidate(ctx: *mut AirlockGuestFpuCtx);
    pub fn airlock_kapi_guest_fpu_load(
        fpu_buf: *mut u8,
        fpu_ctx: *mut AirlockGuestFpuCtx,
        guest_xcr0: u64,
        guest_tsc_aux: u64,
        out_host_xcr0: *mut u64,
        out_host_tsc_aux: *mut u64,
        out_host_pkru: *mut u32,
    );
    pub fn airlock_kapi_guest_fpu_put(
        fpu_buf: *mut u8,
        fpu_ctx: *mut AirlockGuestFpuCtx,
        host_xcr0: u64,
        host_tsc_aux: u64,
        guest_tsc_aux: u64,
        host_pkru: u32,
        keep_vmx_hoist: bool,
    );
    pub fn airlock_kapi_host_xcr0_allow_mask() -> u64;
    pub fn airlock_kapi_host_arch_caps() -> u64;
    pub fn airlock_kapi_vcpu_preempt_register(storage: *mut c_void) -> bool;
    pub fn airlock_kapi_vcpu_preempt_unregister(storage: *mut c_void);
    pub fn airlock_kapi_vmx_hoist_flush();
    pub fn airlock_kapi_halt_poll_params(
        out_max_ns: *mut u64,
        out_grow_start_ns: *mut u64,
        out_grow: *mut u32,
        out_shrink: *mut u32,
    );
    pub fn airlock_kapi_can_halt_poll() -> bool;
    pub fn airlock_kapi_halt_poll_record(hit: bool);

    pub fn airlock_kapi_alloc_contig_pages(
        order: u32,
        nid: i32,
        out_phys: *mut u64,
        out_virt: *mut *mut u8,
    ) -> i32;
    pub fn airlock_kapi_free_contig_pages(phys: u64, order: u32);
    pub fn airlock_kapi_phys_to_virt(phys: u64) -> *mut u8;

    pub fn airlock_kapi_mutex_alloc(lock_class: u32, name: *const u8) -> *mut AirlockMutex;
    pub fn airlock_kapi_mutex_lock(m: *mut AirlockMutex) -> u64;
    pub fn airlock_kapi_mutex_unlock(m: *mut AirlockMutex, wasm_saved: u64);
    pub fn airlock_kapi_mutex_free(m: *mut AirlockMutex);

    pub fn airlock_kapi_spin_alloc(lock_class: u32, name: *const u8) -> *mut AirlockSpinlock;
    pub fn airlock_kapi_spin_lock(s: *mut AirlockSpinlock);
    pub fn airlock_kapi_spin_unlock(s: *mut AirlockSpinlock);
    pub fn airlock_kapi_spin_lock_irqsave(s: *mut AirlockSpinlock) -> u64;
    pub fn airlock_kapi_spin_unlock_irqrestore(s: *mut AirlockSpinlock, flags: u64);
    pub fn airlock_kapi_spin_free(s: *mut AirlockSpinlock);

    pub fn airlock_kapi_wq_alloc() -> *mut AirlockWq;
    pub fn airlock_kapi_wq_wake(wq: *mut AirlockWq);
    pub fn airlock_kapi_wq_clear_kicked(wq: *mut AirlockWq);
    pub fn airlock_kapi_wq_wait_ns(wq: *mut AirlockWq, timeout_ns: u64) -> i32;
    pub fn airlock_kapi_wq_free(wq: *mut AirlockWq);

    pub fn airlock_kapi_kthread_spawn(
        func: AirlockKthreadFn,
        opaque: *mut c_void,
        name: *const u8,
        name_len: usize,
        out_kt: *mut *mut AirlockKthread,
    ) -> i32;
    pub fn airlock_kapi_kthread_should_stop() -> bool;
    pub fn airlock_kapi_kthread_stop(kt: *mut AirlockKthread);
    pub fn airlock_kapi_vcpu_idle_wakeup_hint(hint: *mut AirlockVcpuSchedHint);

    pub fn airlock_kapi_svm_asid_range(out_min: *mut u32, out_max: *mut u32) -> i32;
    pub fn airlock_kapi_svm_run_slice(
        gprs: *mut u64,
        vmcb_pa: u64,
        vmcb_va: *mut c_void,
        kick_flag: *const u32,
        on_cpu_slot: *mut u32,
        last_pcpu: *mut u32,
        vcpu_uid: u64,
    ) -> i32;

    pub fn airlock_kapi_vmx_alloc_vpid() -> u16;
    pub fn airlock_kapi_vmx_free_vpid(vpid: u16);
    pub fn airlock_kapi_vmx_vmcs_alloc(
        vmcs_pa: u64,
        vmcs_va: *mut c_void,
    ) -> *mut AirlockVmxVmcsSlot;
    pub fn airlock_kapi_vmx_prepare_cpu(slot: *mut AirlockVmxVmcsSlot);
    pub fn airlock_kapi_vmx_vmcs_destroy(slot: *mut AirlockVmxVmcsSlot);
    pub fn airlock_kapi_vmx_sync_guest_state(
        state: *mut AirlockVmxState,
        slot: *mut AirlockVmxVmcsSlot,
        mask: u32,
    );
    pub fn airlock_kapi_vmx_run_slice(
        state: *mut AirlockVmxState,
        vmcs_pa: u64,
        vmcs_va: *mut c_void,
        kick_flag: *const u32,
        on_cpu_slot: *mut u32,
        vmcs_initialized: *mut u8,
        vmcs_slot: *mut AirlockVmxVmcsSlot,
        timer_host_tsc_deadline: u64,
    ) -> i32;

    pub fn airlock_kapi_copy_from_user(dst: *mut c_void, uaddr: u64, len: usize) -> i32;
    pub fn airlock_kapi_cwasm_cache_lock();
    pub fn airlock_kapi_cwasm_cache_unlock();
    pub fn airlock_kapi_inc_cwasm_cache(hit: bool);
    pub fn airlock_kapi_exec_alloc_from_user(
        uptr: *const u8,
        byte_len: usize,
        out_buf: *mut *mut AirlockExecBuf,
        out_ro_ptr: *mut *mut u8,
    ) -> i32;
    pub fn airlock_kapi_exec_alloc_from_kernel(
        src: *const u8,
        byte_len: usize,
        out_buf: *mut *mut AirlockExecBuf,
        out_ro_ptr: *mut *mut u8,
    ) -> i32;
    pub fn airlock_kapi_exec_alloc_from_file(
        file: *mut AirlockKernelFile,
        byte_len: usize,
        out_buf: *mut *mut AirlockExecBuf,
        out_ro_ptr: *mut *mut u8,
    ) -> i32;
    pub fn airlock_kapi_exec_set_rx(
        buf: *mut AirlockExecBuf,
        offset: usize,
        len: usize,
        executable: bool,
    ) -> i32;
    pub fn airlock_kapi_exec_free(buf: *mut AirlockExecBuf);

    pub fn airlock_kapi_linmem_alloc(
        initial_bytes: usize,
        max_bytes: usize,
        out_mem: *mut *mut AirlockLinmem,
        out_va: *mut *mut u8,
    ) -> i32;
    pub fn airlock_kapi_linmem_grow(mem: *mut AirlockLinmem, new_bytes: usize) -> i32;
    pub fn airlock_kapi_linmem_free(mem: *mut AirlockLinmem);

    pub fn airlock_kapi_wasm_call_enter() -> u64;
    pub fn airlock_kapi_wasm_call_exit(saved_state: u64);

    pub fn airlock_kapi_pin_user_mem(
        uaddr: u64,
        byte_len: u64,
        writable: bool,
        map_kva: bool,
        out_mem: *mut *mut AirlockPinnedMem,
        out_kva: *mut *mut u8,
    ) -> i32;
    pub fn airlock_kapi_lazy_user_mem(
        uaddr: u64,
        byte_len: u64,
        writable: bool,
        out_mem: *mut *mut AirlockPinnedMem,
    ) -> i32;
    pub fn airlock_kapi_pinned_num_pages(mem: *const AirlockPinnedMem) -> u64;
    pub fn airlock_kapi_pinned_page_phys(mem: *const AirlockPinnedMem, page_idx: u64) -> u64;
    pub fn airlock_kapi_fault_page_phys(mem: *mut AirlockPinnedMem, page_idx: u64) -> u64;
    pub fn airlock_kapi_fault_page_or_2m_phys(
        mem: *mut AirlockPinnedMem,
        page_idx: usize,
        allow_2m: bool,
        out_phys: *mut u64,
        out_is_2m: *mut bool,
    ) -> i32;
    pub fn airlock_kapi_fault_range(
        mem: *mut AirlockPinnedMem,
        start_page: u64,
        nr_pages: u64,
    ) -> i32;
    pub fn airlock_kapi_inc_stage2_fault(is_2m: bool);
    pub fn airlock_kapi_copy_from_pinned(
        mem: *const AirlockPinnedMem,
        offset: u64,
        dst: *mut u8,
        len: usize,
    ) -> i32;
    pub fn airlock_kapi_unpin_user_mem(mem: *mut AirlockPinnedMem);

    pub fn airlock_kapi_file_get(
        fd: i32,
        out_file: *mut *mut AirlockKernelFile,
        out_size: *mut u64,
    ) -> i32;
    pub fn airlock_kapi_file_stat(
        file: *mut AirlockKernelFile,
        out_id: *mut AirlockFileId,
    ) -> i32;
    pub fn airlock_kapi_file_read(
        file: *mut AirlockKernelFile,
        offset: u64,
        dst: *mut u8,
        len: usize,
    ) -> isize;
    pub fn airlock_kapi_file_put(file: *mut AirlockKernelFile);

    pub fn airlock_kapi_eventfd_bind(
        fd: i32,
        cb: Option<AirlockEventfdCb>,
        opaque: *mut c_void,
        out_efd: *mut *mut AirlockEventfd,
    ) -> i32;
    pub fn airlock_kapi_eventfd_signal(efd: *mut AirlockEventfd);
    pub fn airlock_kapi_eventfd_unbind(efd: *mut AirlockEventfd);

    pub fn airlock_kapi_iommu_alloc_for_bdf(
        bdf: u16,
        out_ctx: *mut *mut AirlockIommuCtx,
    ) -> i32;
    pub fn airlock_kapi_iommu_map(
        ctx: *mut AirlockIommuCtx,
        iova: u64,
        paddr: u64,
        size: u64,
        readable: bool,
        writable: bool,
    ) -> i32;
    pub fn airlock_kapi_iommu_unmap(ctx: *mut AirlockIommuCtx, iova: u64, size: u64);
    pub fn airlock_kapi_iommu_free(ctx: *mut AirlockIommuCtx);

    pub fn airlock_kapi_pci_open(
        bdf: u16,
        iommu_ctx: *mut AirlockIommuCtx,
        hv_ptr: usize,
        out_bars: *mut AirlockKapiBarDesc,
        out_dev: *mut *mut AirlockPciDev,
    ) -> i32;
    pub fn airlock_kapi_pci_close(adev: *mut AirlockPciDev);
    pub fn airlock_kapi_pci_set_iommu(
        adev: *mut AirlockPciDev,
        new_ctx: *mut AirlockIommuCtx,
    ) -> i32;
    pub fn airlock_kapi_pci_reset(adev: *mut AirlockPciDev) -> i32;
    pub fn airlock_kapi_pci_read_config(
        adev: *mut AirlockPciDev,
        offset: u16,
        size: u8,
        out_val: *mut u32,
    ) -> i32;
    pub fn airlock_kapi_pci_write_config(
        adev: *mut AirlockPciDev,
        offset: u16,
        size: u8,
        val: u32,
    ) -> i32;
    pub fn airlock_kapi_pci_bar_io(
        adev: *mut AirlockPciDev,
        bar_idx: u8,
        offset: u64,
        size: u8,
        is_write: bool,
        write_val: u64,
        out_val: *mut u64,
    ) -> i32;
    pub fn airlock_kapi_pci_configure_msix(
        adev: *mut AirlockPciDev,
        entry_idx: u16,
        enabled: bool,
        guest_addr: u64,
        guest_data: u32,
    ) -> i32;
}

pub fn log_info_str(s: &str) {
    unsafe {
        airlock_kapi_log_info(s.as_ptr(), s.len());
    }
}

pub fn log_err_str(s: &str) {
    unsafe {
        airlock_kapi_log_err(s.as_ptr(), s.len());
    }
}

#[inline]
pub fn inc_stage2_fault(is_2m: bool) {
    unsafe {
        airlock_kapi_inc_stage2_fault(is_2m);
    }
}

#[inline]
pub fn copy_from_user(dst: &mut [u8], uaddr: u64) -> Result<(), i32> {
    let rc = unsafe { airlock_kapi_copy_from_user(dst.as_mut_ptr() as *mut c_void, uaddr, dst.len()) };
    if rc < 0 { Err(rc) } else { Ok(()) }
}

#[inline]
pub fn inc_cwasm_cache(hit: bool) {
    unsafe {
        airlock_kapi_inc_cwasm_cache(hit);
    }
}

pub struct CwasmCacheGuard;

impl CwasmCacheGuard {
    #[inline]
    pub fn lock() -> Self {
        unsafe { airlock_kapi_cwasm_cache_lock() };
        Self
    }
}

impl Drop for CwasmCacheGuard {
    #[inline]
    fn drop(&mut self) {
        unsafe { airlock_kapi_cwasm_cache_unlock() };
    }
}

/// Fixed-capacity stack formatter so `kinfo!`/`kerr!` never allocate heap memory
/// (including inside OOM/panic handlers and atomic/spinlock contexts).
pub struct StackBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackBuf<N> {
    #[inline]
    pub const fn new() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }

    #[inline]
    pub fn as_str(&self) -> &str {
        // SAFETY: `write_str` only copies valid UTF-8 character prefixes of `&str`.
        unsafe { core::str::from_utf8_unchecked(&self.buf[..self.len]) }
    }
}

impl<const N: usize> Default for StackBuf<N> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> core::fmt::Write for StackBuf<N> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let avail = N.saturating_sub(self.len);
        if avail == 0 {
            return Ok(());
        }
        let mut copy_len = s.len().min(avail);
        while copy_len > 0 && !s.is_char_boundary(copy_len) {
            copy_len -= 1;
        }
        self.buf[self.len..self.len + copy_len].copy_from_slice(&s.as_bytes()[..copy_len]);
        self.len += copy_len;
        Ok(())
    }
}

/// Format kernel log line into a single callee frame so callers (`VmInstance::create`, etc.)
/// pay zero stack overhead for `kinfo!`/`kerr!` under KASAN stack instrumentation.
#[inline(never)]
pub fn log_fmt(is_err: bool, args: core::fmt::Arguments<'_>) {
    let mut msg = StackBuf::<384>::new();
    let _ = core::fmt::write(&mut msg, args);
    if is_err {
        log_err_str(msg.as_str());
    } else {
        log_info_str(msg.as_str());
    }
}

#[macro_export]
macro_rules! kinfo {
    ($($arg:tt)*) => {{
        $crate::kapi::log_fmt(false, format_args!($($arg)*));
    }};
}

#[macro_export]
macro_rules! kerr {
    ($($arg:tt)*) => {{
        $crate::kapi::log_fmt(true, format_args!($($arg)*));
    }};
}

// ============================================================================
// TSC & Paravirtual Clock Helpers
// ============================================================================

#[inline]
pub fn rdtsc_now() -> u64 {
    unsafe { core::arch::x86_64::_rdtsc() }
}

#[inline]
pub fn tsc_khz() -> u32 {
    let khz = unsafe { airlock_kapi_tsc_khz() };
    if khz == 0 { 3_000_000 } else { khz }
}

#[inline]
pub fn nanos_to_tsc_delta(nanos: u64) -> u64 {
    let khz = tsc_khz() as u128;
    (((nanos as u128) * khz) / 1_000_000u128) as u64
}

#[inline]
pub fn tsc_delta_to_nanos(delta_tsc: u64) -> u64 {
    let khz = tsc_khz() as u128;
    (((delta_tsc as u128) * 1_000_000u128) / khz) as u64
}

/// Returns `(wall_clock_ns, system_time_ns, tsc_timestamp, tsc_to_system_mul, tsc_shift)`.
pub fn pvclock_snapshot() -> (u64, u64, u64, u32, i8) {
    let tsc_ts = rdtsc_now();
    let mono_ns = unsafe { airlock_kapi_ktime_get_ns() };
    let real_ns = unsafe { airlock_kapi_ktime_get_real_ns() };
    let boot_wall_ns = real_ns.saturating_sub(mono_ns);

    let hz = (tsc_khz() as u128) * 1000u128;
    let mut shift: i8 = 0;
    let mut scaled_ns: u128 = 1_000_000_000u128 << 32;
    while scaled_ns < (hz << 31) && shift > -31 {
        scaled_ns <<= 1;
        shift -= 1;
    }
    while (scaled_ns >> 32) >= hz && shift < 31 {
        scaled_ns >>= 1;
        shift += 1;
    }
    let mul = (scaled_ns / hz) as u32;
    (boot_wall_ns, mono_ns, tsc_ts, mul, shift)
}

#[inline]
pub fn host_cr4_la57() -> bool {
    let cr4: u64;
    unsafe {
        core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
    }
    (cr4 & (1 << 12)) != 0
}

#[inline]
pub fn ept_cap_msr() -> u64 {
    const MSR_IA32_VMX_EPT_VPID_CAP: u32 = 0x0000_048c;
    let (lo, hi): (u32, u32);
    unsafe {
        core::arch::asm!(
            "rdmsr",
            in("ecx") MSR_IA32_VMX_EPT_VPID_CAP,
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags),
        );
    }
    ((hi as u64) << 32) | (lo as u64)
}

// ============================================================================
// RAII Wrappers for Contiguous Kernel Pages, Pinned User Memory, WaitQueue, Eventfd
// ============================================================================

pub struct ContigPages {
    phys: u64,
    virt: *mut u8,
    order: u32,
}

unsafe impl Send for ContigPages {}
unsafe impl Sync for ContigPages {}

impl ContigPages {
    pub fn alloc_order(order: u32) -> Result<Self, i32> {
        let mut phys = 0u64;
        let mut virt = null_mut();
        let rc = unsafe { airlock_kapi_alloc_contig_pages(order, -1, &mut phys, &mut virt) };
        if rc < 0 {
            return Err(rc);
        }
        Ok(Self { phys, virt, order })
    }

    #[inline]
    pub fn phys(&self) -> u64 {
        self.phys
    }

    #[inline]
    pub fn virt(&self) -> *mut u8 {
        self.virt
    }

    #[inline]
    pub fn byte_len(&self) -> usize {
        4096usize << self.order
    }
}

impl Drop for ContigPages {
    fn drop(&mut self) {
        if self.phys != 0 {
            unsafe { airlock_kapi_free_contig_pages(self.phys, self.order) };
            self.phys = 0;
        }
    }
}

pub struct VmxVmcsSlot {
    raw: *mut AirlockVmxVmcsSlot,
}

unsafe impl Send for VmxVmcsSlot {}
unsafe impl Sync for VmxVmcsSlot {}

impl VmxVmcsSlot {
    pub fn alloc(vmcs_pa: u64, vmcs_va: *mut c_void) -> Result<Self, i32> {
        let raw = unsafe { airlock_kapi_vmx_vmcs_alloc(vmcs_pa, vmcs_va) };
        if raw.is_null() {
            return Err(-12);
        }
        Ok(Self { raw })
    }

    #[inline]
    pub fn as_ptr(&self) -> *mut AirlockVmxVmcsSlot {
        self.raw
    }
}

impl Drop for VmxVmcsSlot {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe { airlock_kapi_vmx_vmcs_destroy(self.raw) };
            self.raw = null_mut();
        }
    }
}

pub struct PinnedUserMem {
    raw: *mut AirlockPinnedMem,
    kva: *mut u8,
    byte_len: u64,
}

unsafe impl Send for PinnedUserMem {}
unsafe impl Sync for PinnedUserMem {}

impl PinnedUserMem {
    pub fn pin(uaddr: u64, byte_len: u64, writable: bool, map_kva: bool) -> Result<Self, i32> {
        let mut raw = null_mut();
        let mut kva = null_mut();
        let rc = unsafe {
            airlock_kapi_pin_user_mem(uaddr, byte_len, writable, map_kva, &mut raw, &mut kva)
        };
        if rc < 0 {
            return Err(rc);
        }
        Ok(Self { raw, kva, byte_len })
    }

    pub fn lazy(uaddr: u64, byte_len: u64, writable: bool) -> Result<Self, i32> {
        let mut raw = null_mut();
        let rc = unsafe { airlock_kapi_lazy_user_mem(uaddr, byte_len, writable, &mut raw) };
        if rc < 0 {
            return Err(rc);
        }
        Ok(Self {
            raw,
            kva: null_mut(),
            byte_len,
        })
    }

    #[inline]
    pub fn kva(&self) -> *mut u8 {
        self.kva
    }

    #[inline]
    pub fn byte_len(&self) -> u64 {
        self.byte_len
    }

    #[inline]
    pub fn num_pages(&self) -> usize {
        unsafe { airlock_kapi_pinned_num_pages(self.raw) as usize }
    }

    #[inline]
    pub fn page_phys(&self, page_idx: usize) -> Option<u64> {
        self.page_phys_if_present(page_idx)
    }

    #[inline]
    pub fn page_phys_if_present(&self, page_idx: usize) -> Option<u64> {
        let pa = unsafe { airlock_kapi_pinned_page_phys(self.raw, page_idx as u64) };
        (pa != 0).then_some(pa)
    }

    #[inline]
    pub fn fault_page_phys(&self, page_idx: usize) -> Option<u64> {
        let pa = unsafe { airlock_kapi_fault_page_phys(self.raw, page_idx as u64) };
        (pa != 0).then_some(pa)
    }

    #[inline]
    pub fn fault_page_or_2m_phys(
        &self,
        page_idx: usize,
        allow_2m: bool,
    ) -> Result<(u64, bool), i32> {
        let mut phys = 0u64;
        let mut is_2m = false;
        let rc = unsafe {
            airlock_kapi_fault_page_or_2m_phys(
                self.raw,
                page_idx,
                allow_2m,
                &mut phys,
                &mut is_2m,
            )
        };
        if rc < 0 {
            Err(rc)
        } else {
            Ok((phys, is_2m))
        }
    }

    #[inline]
    pub fn fault_range(&self, start_page: usize, nr_pages: usize) -> Result<(), i32> {
        let rc =
            unsafe { airlock_kapi_fault_range(self.raw, start_page as u64, nr_pages as u64) };
        if rc < 0 { Err(rc) } else { Ok(()) }
    }

    pub fn copy_to_slice(&self, offset: u64, dst: &mut [u8]) -> Result<(), i32> {
        if dst.is_empty() {
            return Ok(());
        }
        let rc =
            unsafe { airlock_kapi_copy_from_pinned(self.raw, offset, dst.as_mut_ptr(), dst.len()) };
        if rc < 0 { Err(rc) } else { Ok(()) }
    }
}

impl Drop for PinnedUserMem {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe { airlock_kapi_unpin_user_mem(self.raw) };
            self.raw = null_mut();
        }
    }
}

/// Safe kernel `struct file *` handle for reading shared boot payloads from page cache.
pub struct KernelFile {
    raw: *mut AirlockKernelFile,
}

unsafe impl Send for KernelFile {}
unsafe impl Sync for KernelFile {}

impl KernelFile {
    pub(crate) fn as_raw(&self) -> *mut AirlockKernelFile {
        self.raw
    }

    pub fn from_fd(fd: i32) -> Result<(Self, u64), i32> {
        let mut raw: *mut AirlockKernelFile = null_mut();
        let mut size = 0u64;
        let rc = unsafe { airlock_kapi_file_get(fd, &mut raw, &mut size) };
        if rc < 0 || raw.is_null() {
            Err(if rc < 0 { rc } else { -9 })
        } else {
            Ok((Self { raw }, size))
        }
    }

    pub fn stat(&self) -> Result<AirlockFileId, i32> {
        let mut id = core::mem::MaybeUninit::<AirlockFileId>::zeroed();
        let rc = unsafe { airlock_kapi_file_stat(self.raw, id.as_mut_ptr()) };
        if rc < 0 {
            Err(rc)
        } else {
            Ok(unsafe { id.assume_init() })
        }
    }

    pub fn read_at(&self, offset: u64, dst: &mut [u8]) -> Result<usize, i32> {
        if dst.is_empty() {
            return Ok(0);
        }
        let rc = unsafe { airlock_kapi_file_read(self.raw, offset, dst.as_mut_ptr(), dst.len()) };
        if rc < 0 { Err(rc as i32) } else { Ok(rc as usize) }
    }
}

impl Drop for KernelFile {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe { airlock_kapi_file_put(self.raw) };
            self.raw = null_mut();
        }
    }
}

pub struct WaitQueue {
    raw: *mut AirlockWq,
}

unsafe impl Send for WaitQueue {}
unsafe impl Sync for WaitQueue {}

impl WaitQueue {
    pub fn new() -> Result<Self, i32> {
        let raw = unsafe { airlock_kapi_wq_alloc() };
        if raw.is_null() {
            return Err(-12); // -ENOMEM
        }
        Ok(Self { raw })
    }

    #[inline]
    pub fn wake(&self) {
        unsafe { airlock_kapi_wq_wake(self.raw) };
    }

    #[inline]
    pub fn clear_kicked(&self) {
        unsafe { airlock_kapi_wq_clear_kicked(self.raw) };
    }

    #[inline]
    pub fn wait_timeout_ns(&self, timeout_ns: Option<u64>) {
        let ns = timeout_ns.unwrap_or(u64::MAX);
        unsafe {
            let _ = airlock_kapi_wq_wait_ns(self.raw, ns);
        }
    }
}

impl Drop for WaitQueue {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe { airlock_kapi_wq_free(self.raw) };
            self.raw = null_mut();
        }
    }
}

pub struct EventfdBinding {
    raw: *mut AirlockEventfd,
}

unsafe impl Send for EventfdBinding {}
unsafe impl Sync for EventfdBinding {}

impl EventfdBinding {
    pub fn bind(
        fd: i32,
        cb: Option<AirlockEventfdCb>,
        opaque: *mut c_void,
    ) -> Result<Self, i32> {
        let mut raw = null_mut();
        let rc = unsafe { airlock_kapi_eventfd_bind(fd, cb, opaque, &mut raw) };
        if rc < 0 {
            return Err(rc);
        }
        Ok(Self { raw })
    }

    #[inline]
    pub fn signal(&self) {
        unsafe { airlock_kapi_eventfd_signal(self.raw) };
    }
}

impl Drop for EventfdBinding {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe { airlock_kapi_eventfd_unbind(self.raw) };
            self.raw = null_mut();
        }
    }
}

pub struct WasmCallGuard {
    saved_cet: u64,
}

impl WasmCallGuard {
    #[inline]
    pub fn enter(ibt_safe: bool) -> Self {
        if ibt_safe {
            return Self { saved_cet: 0 };
        }
        let saved_cet = unsafe { airlock_kapi_wasm_call_enter() };
        Self { saved_cet }
    }
}

impl Drop for WasmCallGuard {
    #[inline]
    fn drop(&mut self) {
        if self.saved_cet != 0 {
            unsafe { airlock_kapi_wasm_call_exit(self.saved_cet) };
        }
    }
}

// ============================================================================
// Global Kernel Heap Allocator (`kvmalloc` / `kvfree`)
// ============================================================================

pub struct LinuxKernelAllocator;

unsafe impl GlobalAlloc for LinuxKernelAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { airlock_kapi_alloc(layout.size(), layout.align(), false) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        unsafe { airlock_kapi_alloc(layout.size(), layout.align(), true) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        unsafe { airlock_kapi_free(ptr) }
    }
}

#[global_allocator]
static GLOBAL_ALLOCATOR: LinuxKernelAllocator = LinuxKernelAllocator;

/// Fallibly heap-allocate `val` on `GLOBAL_ALLOCATOR`, returning `Err(())` instead of invoking
/// `handle_alloc_error` on OOM/`FAILSLAB`.
#[inline]
pub fn try_box<T>(val: T) -> Result<Box<T>, ()> {
    if size_of::<T>() == 0 {
        return Ok(Box::new(val));
    }
    let layout = Layout::new::<T>();
    let ptr = unsafe { alloc(layout) } as *mut T;
    if ptr.is_null() {
        return Err(());
    }
    unsafe {
        core::ptr::write(ptr, val);
        Ok(Box::from_raw(ptr))
    }
}

/// Fallibly allocate zeroed heap memory for `T`, avoiding placing large structs on the Ring-0 stack.
///
/// # Safety
/// An all-zero bit pattern must be a valid representation for `T`.
#[inline]
pub unsafe fn try_box_zeroed<T>() -> Result<Box<T>, ()> {
    if size_of::<T>() == 0 {
        return Ok(unsafe { Box::from_raw(core::ptr::NonNull::<T>::dangling().as_ptr()) });
    }
    let layout = Layout::new::<T>();
    let ptr = unsafe { alloc_zeroed(layout) } as *mut T;
    if ptr.is_null() {
        return Err(());
    }
    Ok(unsafe { Box::from_raw(ptr) })
}

/// Fallibly allocate an empty `Vec<T>` with exact capacity `cap`.
pub fn try_vec_with_capacity<T>(cap: usize) -> Result<Vec<T>, ()> {
    let mut v = Vec::new();
    v.try_reserve_exact(cap).map_err(|_| ())?;
    Ok(v)
}

/// Fallibly allocate a `Vec<T>` pre-filled with `count` clones of `val`.
pub fn try_vec_filled<T: Clone>(val: T, count: usize) -> Result<Vec<T>, ()> {
    let mut v = try_vec_with_capacity(count)?;
    v.resize(count, val);
    Ok(v)
}

/// Fallibly allocate a `Vec<Option<T>>` pre-filled with `count` `None` entries.
pub fn try_vec_none<T>(count: usize) -> Result<Vec<Option<T>>, ()> {
    let mut v = try_vec_with_capacity(count)?;
    v.resize_with(count, || None);
    Ok(v)
}

// ============================================================================
// Real Linux Kernel Mutexes & Spinlocks with Per-Class Lockdep Keys
// ============================================================================

#[repr(u32)]
#[derive(Clone, Copy)]
pub enum LockClass {
    Stage2Inner = 0,
    HvVcpus = 1,
    VcpuArch = 2,
    DoorbellEntries = 3,
    PciDefaultIommu = 4,
    PciDomains = 5,
    PciDevs = 6,
    IommuDomainState = 7,
    PciDevIommu = 8,
    VcpuWasm = 9,
    RxWorker = 10,
    CtrlRxQueue = 11,
    PvEoi = 12,
}

impl LockClass {
    #[inline]
    const fn c_name(self) -> *const u8 {
        match self {
            Self::Stage2Inner => b"airlock:stage2_inner\0".as_ptr(),
            Self::HvVcpus => b"airlock:hv_vcpus\0".as_ptr(),
            Self::VcpuArch => b"airlock:vcpu_arch\0".as_ptr(),
            Self::DoorbellEntries => b"airlock:doorbells\0".as_ptr(),
            Self::PciDefaultIommu => b"airlock:pci_def_iommu\0".as_ptr(),
            Self::PciDomains => b"airlock:pci_domains\0".as_ptr(),
            Self::PciDevs => b"airlock:pci_devs\0".as_ptr(),
            Self::IommuDomainState => b"airlock:iommu_dom\0".as_ptr(),
            Self::PciDevIommu => b"airlock:pci_dev_iommu\0".as_ptr(),
            Self::VcpuWasm => b"airlock:vcpu_wasm\0".as_ptr(),
            Self::RxWorker => b"airlock:rx_worker\0".as_ptr(),
            Self::CtrlRxQueue => b"airlock:ctrl_rx\0".as_ptr(),
            Self::PvEoi => b"airlock:pv_eoi\0".as_ptr(),
        }
    }
}

macro_rules! impl_lock_guard_deref {
    ($guard:ident) => {
        impl<T> Deref for $guard<'_, T> {
            type Target = T;
            fn deref(&self) -> &T {
                unsafe { &*self.lock.data.get() }
            }
        }

        impl<T> DerefMut for $guard<'_, T> {
            fn deref_mut(&mut self) -> &mut T {
                unsafe { &mut *self.lock.data.get() }
            }
        }
    };
}

/// Sleepable Linux `struct mutex` wrapper. Automatically suspends active CET IBT
/// `WasmCallGuard` preemption-disable across lock acquisition so Wasm host imports can sleep.
/// When nested under `WasmCallGuard`, guards must be dropped in LIFO order.
pub struct KernelMutex<T> {
    raw: *mut AirlockMutex,
    data: ManuallyDrop<UnsafeCell<T>>,
}

unsafe impl<T: Send> Send for KernelMutex<T> {}
unsafe impl<T: Send> Sync for KernelMutex<T> {}

impl<T> KernelMutex<T> {
    pub fn new(class: LockClass, val: T) -> Result<Self, i32> {
        let raw = unsafe { airlock_kapi_mutex_alloc(class as u32, class.c_name()) };
        if raw.is_null() {
            return Err(-12); // -ENOMEM
        }
        Ok(Self {
            raw,
            data: ManuallyDrop::new(UnsafeCell::new(val)),
        })
    }

    #[inline]
    pub fn lock(&self) -> KernelMutexGuard<'_, T> {
        let wasm_saved = unsafe { airlock_kapi_mutex_lock(self.raw) };
        KernelMutexGuard {
            lock: self,
            wasm_saved,
            _not_send: PhantomData,
        }
    }
}

impl<T> Drop for KernelMutex<T> {
    fn drop(&mut self) {
        unsafe { ManuallyDrop::drop(&mut self.data) };
        if !self.raw.is_null() {
            unsafe { airlock_kapi_mutex_free(self.raw) };
            self.raw = null_mut();
        }
    }
}

pub struct KernelMutexGuard<'a, T> {
    lock: &'a KernelMutex<T>,
    wasm_saved: u64,
    _not_send: PhantomData<*mut ()>,
}

impl_lock_guard_deref!(KernelMutexGuard);

impl<T> Drop for KernelMutexGuard<'_, T> {
    fn drop(&mut self) {
        unsafe { airlock_kapi_mutex_unlock(self.lock.raw, self.wasm_saved) };
    }
}

/// Non-sleeping Linux `spinlock_t` wrapper for short task-context critical sections
/// (including `kernel_fpu_begin_mask(0)` / `fpregs_lock()` sessions). Must never allocate/sleep.
pub struct KernelSpinLock<T> {
    raw: *mut AirlockSpinlock,
    data: ManuallyDrop<UnsafeCell<T>>,
}

unsafe impl<T: Send> Send for KernelSpinLock<T> {}
unsafe impl<T: Send> Sync for KernelSpinLock<T> {}

impl<T> KernelSpinLock<T> {
    pub fn new(class: LockClass, val: T) -> Result<Self, i32> {
        let raw = unsafe { airlock_kapi_spin_alloc(class as u32, class.c_name()) };
        if raw.is_null() {
            return Err(-12); // -ENOMEM
        }
        Ok(Self {
            raw,
            data: ManuallyDrop::new(UnsafeCell::new(val)),
        })
    }

    #[inline]
    pub fn lock(&self) -> KernelSpinLockGuard<'_, T> {
        unsafe { airlock_kapi_spin_lock(self.raw) };
        KernelSpinLockGuard {
            lock: self,
            _not_send: PhantomData,
        }
    }
}

impl<T> Drop for KernelSpinLock<T> {
    fn drop(&mut self) {
        unsafe { ManuallyDrop::drop(&mut self.data) };
        if !self.raw.is_null() {
            unsafe { airlock_kapi_spin_free(self.raw) };
            self.raw = null_mut();
        }
    }
}

pub struct KernelSpinLockGuard<'a, T> {
    lock: &'a KernelSpinLock<T>,
    _not_send: PhantomData<*mut ()>,
}

impl_lock_guard_deref!(KernelSpinLockGuard);

impl<T> Drop for KernelSpinLockGuard<'_, T> {
    fn drop(&mut self) {
        unsafe { airlock_kapi_spin_unlock(self.lock.raw) };
    }
}

/// IRQ-safe `spin_lock_irqsave` wrapper for locks shared between task context and
/// waitqueue/eventfd wakeup callbacks (`eventfd_signal`).
pub struct KernelIrqSpinLock<T> {
    raw: *mut AirlockSpinlock,
    data: ManuallyDrop<UnsafeCell<T>>,
}

unsafe impl<T: Send> Send for KernelIrqSpinLock<T> {}
unsafe impl<T: Send> Sync for KernelIrqSpinLock<T> {}

impl<T> KernelIrqSpinLock<T> {
    pub fn new(class: LockClass, val: T) -> Result<Self, i32> {
        let raw = unsafe { airlock_kapi_spin_alloc(class as u32, class.c_name()) };
        if raw.is_null() {
            return Err(-12); // -ENOMEM
        }
        Ok(Self {
            raw,
            data: ManuallyDrop::new(UnsafeCell::new(val)),
        })
    }

    #[inline]
    pub fn lock(&self) -> KernelIrqSpinLockGuard<'_, T> {
        let flags = unsafe { airlock_kapi_spin_lock_irqsave(self.raw) };
        KernelIrqSpinLockGuard {
            lock: self,
            flags,
            _not_send: PhantomData,
        }
    }
}

impl<T> Drop for KernelIrqSpinLock<T> {
    fn drop(&mut self) {
        unsafe { ManuallyDrop::drop(&mut self.data) };
        if !self.raw.is_null() {
            unsafe { airlock_kapi_spin_free(self.raw) };
            self.raw = null_mut();
        }
    }
}

pub struct KernelIrqSpinLockGuard<'a, T> {
    lock: &'a KernelIrqSpinLock<T>,
    flags: u64,
    _not_send: PhantomData<*mut ()>,
}

impl_lock_guard_deref!(KernelIrqSpinLockGuard);

impl<T> Drop for KernelIrqSpinLockGuard<'_, T> {
    fn drop(&mut self) {
        unsafe { airlock_kapi_spin_unlock_irqrestore(self.lock.raw, self.flags) };
    }
}

// ============================================================================
// Task-Indexed Wasmtime `no_std` TLS + Custom Sync Primitives
// ============================================================================

const MAX_CONCURRENT_WASM_TASKS: usize = 1024;

struct TaskTlsEntry {
    task: AtomicUsize,
    slots: [AtomicUsize; 2],
}

impl TaskTlsEntry {
    const fn empty() -> Self {
        Self {
            task: AtomicUsize::new(0),
            slots: [AtomicUsize::new(0), AtomicUsize::new(0)],
        }
    }
}

static WASMTIME_TASK_TLS: [TaskTlsEntry; MAX_CONCURRENT_WASM_TASKS] =
    [const { TaskTlsEntry::empty() }; MAX_CONCURRENT_WASM_TASKS];
static TLS_TABLE_FULL_WARNED: AtomicBool = AtomicBool::new(false);

#[no_mangle]
pub unsafe extern "C" fn wasmtime_tls_get(slot: usize) -> *mut u8 {
    if slot >= 2 {
        return null_mut();
    }
    let me = unsafe { airlock_kapi_current_task() };
    let start = (me >> 6) % MAX_CONCURRENT_WASM_TASKS;
    for step in 0..MAX_CONCURRENT_WASM_TASKS {
        let idx = (start + step) % MAX_CONCURRENT_WASM_TASKS;
        if WASMTIME_TASK_TLS[idx].task.load(Ordering::Acquire) == me {
            return WASMTIME_TASK_TLS[idx].slots[slot].load(Ordering::Relaxed) as *mut u8;
        }
    }
    null_mut()
}

#[no_mangle]
pub unsafe extern "C" fn wasmtime_tls_set(slot: usize, ptr: *mut u8) {
    if slot >= 2 {
        return;
    }
    let me = unsafe { airlock_kapi_current_task() };
    let start = (me >> 6) % MAX_CONCURRENT_WASM_TASKS;

    for step in 0..MAX_CONCURRENT_WASM_TASKS {
        let idx = (start + step) % MAX_CONCURRENT_WASM_TASKS;
        let e = &WASMTIME_TASK_TLS[idx];
        if e.task.load(Ordering::Acquire) == me {
            e.slots[slot].store(ptr as usize, Ordering::Relaxed);
            if ptr.is_null()
                && e.slots[0].load(Ordering::Relaxed) == 0
                && e.slots[1].load(Ordering::Relaxed) == 0
            {
                e.task.store(0, Ordering::Release);
            }
            return;
        }
    }

    if ptr.is_null() {
        return;
    }

    for step in 0..MAX_CONCURRENT_WASM_TASKS {
        let idx = (start + step) % MAX_CONCURRENT_WASM_TASKS;
        let e = &WASMTIME_TASK_TLS[idx];
        if e.task
            .compare_exchange(0, me, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            e.slots[slot].store(ptr as usize, Ordering::Relaxed);
            return;
        }
    }
    if !TLS_TABLE_FULL_WARNED.swap(true, Ordering::AcqRel) {
        crate::kerr!(
            "WASMTIME_TASK_TLS exhausted ({MAX_CONCURRENT_WASM_TASKS} concurrent tasks); dropping TLS entry"
        );
    }
}

/// Clears any `WASMTIME_TASK_TLS` entry owned by the current Linux task so exiting
/// kthreads or completed VM instantiation tasks do not leak slots across waves.
pub fn wasmtime_tls_clear_current() {
    let me = unsafe { airlock_kapi_current_task() };
    if me == 0 {
        return;
    }
    let start = (me >> 6) % MAX_CONCURRENT_WASM_TASKS;
    for step in 0..MAX_CONCURRENT_WASM_TASKS {
        let idx = (start + step) % MAX_CONCURRENT_WASM_TASKS;
        let e = &WASMTIME_TASK_TLS[idx];
        if e.task.load(Ordering::Acquire) == me {
            e.slots[0].store(0, Ordering::Relaxed);
            e.slots[1].store(0, Ordering::Relaxed);
            e.task.store(0, Ordering::Release);
            return;
        }
    }
}

const RWLOCK_WRITER_BIT: usize = 1usize << (usize::BITS - 1);

#[no_mangle]
pub unsafe extern "C" fn wasmtime_sync_lock_acquire(lock: *mut usize) {
    let atom = unsafe { &*(lock as *const AtomicUsize) };
    while atom
        .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
}

#[no_mangle]
pub unsafe extern "C" fn wasmtime_sync_lock_release(lock: *mut usize) {
    let atom = unsafe { &*(lock as *const AtomicUsize) };
    atom.store(0, Ordering::Release);
}

#[no_mangle]
pub unsafe extern "C" fn wasmtime_sync_lock_free(_lock: *mut usize) {}

#[no_mangle]
pub unsafe extern "C" fn wasmtime_sync_rwlock_read(lock: *mut usize) {
    let atom = unsafe { &*(lock as *const AtomicUsize) };
    loop {
        let cur = atom.load(Ordering::Relaxed);
        if (cur & RWLOCK_WRITER_BIT) == 0
            && atom
                .compare_exchange_weak(cur, cur + 1, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
        {
            break;
        }
        core::hint::spin_loop();
    }
}

#[no_mangle]
pub unsafe extern "C" fn wasmtime_sync_rwlock_read_release(lock: *mut usize) {
    let atom = unsafe { &*(lock as *const AtomicUsize) };
    atom.fetch_sub(1, Ordering::Release);
}

#[no_mangle]
pub unsafe extern "C" fn wasmtime_sync_rwlock_write(lock: *mut usize) {
    let atom = unsafe { &*(lock as *const AtomicUsize) };
    while atom
        .compare_exchange_weak(0, RWLOCK_WRITER_BIT, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
}

#[no_mangle]
pub unsafe extern "C" fn wasmtime_sync_rwlock_write_release(lock: *mut usize) {
    let atom = unsafe { &*(lock as *const AtomicUsize) };
    atom.store(0, Ordering::Release);
}

#[no_mangle]
pub unsafe extern "C" fn wasmtime_sync_rwlock_free(_lock: *mut usize) {}
