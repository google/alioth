// SPDX-License-Identifier: GPL-2.0
// Per-vCPU `airlock-vcpu` kthread run loop, `airlock-rx` control worker kthread,
// and Ring-3 -> Ring-0 `i2c_eventfd` wakeup router.

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, Ordering};

use vmm_core::host::abi::{
    spin_unlock, try_spin_lock, BridgeShm, CoreToIoEntry, PushOutcome, ShmMsiEntry, VcpuCommPage,
    VmEntryAbi, VmExitAbi, BRIDGE_SHM_MAX_LOCK_SPINS, CORE_MSG_SERIAL_TX, CORE_MSG_SHUTDOWN,
    CORE_MSG_VIRTIO_NOTIFY, IO_MSG_REQUEST_SHUTDOWN, IO_MSG_SERIAL_RX, IO_MSG_VIRTIO_IRQ,
    IRQ_KIND_CONFIG, MAX_QUEUES_PER_DEV, MAX_VIRTIO_DEVS,
};
use vmm_core::host::{HvError, HvResult, MpState, VmAction, VmEntry, VmExit};

use crate::arch::FastExit;
use crate::host_impl::{LinuxCoreBridge, LinuxHvCore, VcpuSlot};
use crate::kapi::{
    airlock_kapi_can_halt_poll, airlock_kapi_cond_resched, airlock_kapi_guest_fpu_load,
    airlock_kapi_guest_fpu_put, airlock_kapi_halt_poll_params, airlock_kapi_halt_poll_record,
    airlock_kapi_kthread_should_stop, airlock_kapi_ktime_get_ns, airlock_kapi_need_resched,
    airlock_kapi_phys_to_virt, airlock_kapi_vcpu_idle_wakeup_hint,
    airlock_kapi_vcpu_preempt_register, airlock_kapi_vcpu_preempt_unregister, try_box,
    AirlockGuestFpuCtx, AirlockVcpuPreemptStorage, AirlockVcpuSchedHint, KernelMutex, LockClass,
    WaitQueue, WasmCallGuard,
};
use crate::kerr;
use crate::lapic::IpiAction;
use crate::stage2::Stage2Mmu;
use crate::wasm_runtime::{LinuxWasmRuntime, RxWasmWorker, VcpuWasmWorker};

/// Stack RAII guard registering `preempt_notifier` for the current `airlock-vcpu` kthread.
/// Storage is heap-allocated so the `hlist_node` address remains pinned across moves.
struct VcpuPreemptGuard {
    storage: Option<Box<UnsafeCell<AirlockVcpuPreemptStorage>>>,
    active: bool,
}

impl VcpuPreemptGuard {
    #[inline]
    fn new() -> Self {
        let Ok(storage) = try_box(UnsafeCell::new(AirlockVcpuPreemptStorage::default())) else {
            return Self {
                storage: None,
                active: false,
            };
        };
        let active = unsafe { airlock_kapi_vcpu_preempt_register(storage.get() as *mut c_void) };
        if !active {
            return Self {
                storage: None,
                active: false,
            };
        }
        Self {
            storage: Some(storage),
            active: true,
        }
    }

    #[inline]
    fn is_active(&self) -> bool {
        self.active
    }
}

impl Drop for VcpuPreemptGuard {
    #[inline]
    fn drop(&mut self) {
        if self.active {
            self.active = false;
            if let Some(storage) = &self.storage {
                unsafe {
                    airlock_kapi_vcpu_preempt_unregister(storage.get() as *mut c_void);
                }
            }
        }
    }
}

/// Hoists guest FPU/`XCR0`/`MSR_TSC_AUX` across contiguous non-sleeping Ring-0 fast exits.
/// Note: `airlock_kapi_guest_fpu_load` calls `kernel_fpu_begin_guest()` (`fpregs_lock()`),
/// so `put()` MUST be called before any sleeping, rescheduling, page-faulting, or Wasm path.
struct GuestFpuSession {
    loaded: bool,
    keep_vmx_hoist: bool,
    fpu_buf: *mut u8,
    fpu_ctx: *mut AirlockGuestFpuCtx,
    host_xcr0: u64,
    host_tsc_aux: u64,
    guest_tsc_aux: u64,
    host_pkru: u32,
}

impl GuestFpuSession {
    #[inline]
    fn new(keep_vmx_hoist: bool) -> Self {
        Self {
            loaded: false,
            keep_vmx_hoist,
            fpu_buf: core::ptr::null_mut(),
            fpu_ctx: core::ptr::null_mut(),
            host_xcr0: 0,
            host_tsc_aux: 0,
            guest_tsc_aux: 0,
            host_pkru: 0,
        }
    }

    #[inline]
    fn ensure_loaded(&mut self, slot: &VcpuSlot) {
        if self.loaded {
            return;
        }
        // Detach any migrated VMCS on remote CPUs before `airlock_kapi_guest_fpu_load()` enters
        // `kernel_fpu_begin_guest()` (`local_bh_disable()` / `in_softirq()`).
        let (fpu_buf, fpu_ctx, guest_xcr0, guest_tsc_aux) = {
            let arch = slot.arch.lock();
            arch.prepare_cpu();
            arch.guest_fpu_params()
        };
        let mut host_xcr0 = 0u64;
        let mut host_tsc_aux = 0u64;
        let mut host_pkru = 0u32;
        unsafe {
            airlock_kapi_guest_fpu_load(
                fpu_buf,
                fpu_ctx,
                guest_xcr0,
                guest_tsc_aux,
                &mut host_xcr0,
                &mut host_tsc_aux,
                &mut host_pkru,
            );
        }
        self.loaded = true;
        self.fpu_buf = fpu_buf;
        self.fpu_ctx = fpu_ctx;
        self.host_xcr0 = host_xcr0;
        self.host_tsc_aux = host_tsc_aux;
        self.guest_tsc_aux = guest_tsc_aux;
        self.host_pkru = host_pkru;
    }

    #[inline]
    fn is_loaded(&self) -> bool {
        self.loaded
    }

    #[inline]
    fn put(&mut self) {
        if !self.loaded {
            return;
        }
        self.loaded = false;
        unsafe {
            airlock_kapi_guest_fpu_put(
                self.fpu_buf,
                self.fpu_ctx,
                self.host_xcr0,
                self.host_tsc_aux,
                self.guest_tsc_aux,
                self.host_pkru,
                self.keep_vmx_hoist,
            );
        }
    }
}

impl Drop for GuestFpuSession {
    fn drop(&mut self) {
        self.put();
    }
}

#[inline]
fn read_halt_poll_params() -> (u64, u64, u32, u32) {
    let mut max_ns = 0u64;
    let mut grow_start_ns = 0u64;
    let mut grow = 0u32;
    let mut shrink = 0u32;
    unsafe {
        airlock_kapi_halt_poll_params(&mut max_ns, &mut grow_start_ns, &mut grow, &mut shrink);
    }
    (max_ns, grow_start_ns, grow, shrink)
}

#[inline]
fn shrink_halt_poll_ns(cur: u64, grow_start_ns: u64, shrink: u32) -> u64 {
    if shrink == 0 {
        0
    } else {
        let next = cur / (shrink as u64);
        if next < grow_start_ns {
            0
        } else {
            next
        }
    }
}

#[inline]
fn grow_halt_poll_ns(cur: u64, max_poll_ns: u64, grow_start_ns: u64, grow: u32) -> u64 {
    if max_poll_ns == 0 {
        return 0;
    }
    if grow == 0 {
        return cur;
    }
    let next = cur.saturating_mul(grow as u64).max(grow_start_ns);
    next.min(max_poll_ns)
}

#[inline]
fn update_halt_poll_ns(
    cur: u64,
    halt_ns: u64,
    valid_wakeup: bool,
    max_poll_ns: u64,
    grow_start_ns: u64,
    grow: u32,
    shrink: u32,
) -> u64 {
    if max_poll_ns == 0 {
        return 0;
    }
    let cur = cur.min(max_poll_ns);
    if !valid_wakeup {
        return shrink_halt_poll_ns(cur, grow_start_ns, shrink);
    }
    if halt_ns <= cur {
        cur
    } else if cur > 0 && halt_ns > max_poll_ns {
        shrink_halt_poll_ns(cur, grow_start_ns, shrink)
    } else if cur < max_poll_ns && halt_ns < max_poll_ns {
        grow_halt_poll_ns(cur, max_poll_ns, grow_start_ns, grow)
    } else {
        cur
    }
}

/// Field drop order is load-bearing: `vcpu_wasm` (`Store` + `Instance`) drops BEFORE `wasm`.
pub struct VcpuRunner {
    vcpu_id: u32,
    slot: Arc<VcpuSlot>,
    hv: Arc<LinuxHvCore>,
    bridge: Arc<LinuxCoreBridge>,
    vcpu_wasm: KernelMutex<VcpuWasmWorker<LinuxHvCore, LinuxCoreBridge>>,
    wasm: Arc<LinuxWasmRuntime<LinuxHvCore, LinuxCoreBridge>>,
}

impl VcpuRunner {
    pub fn new(
        vcpu_id: u32,
        slot: Arc<VcpuSlot>,
        hv: Arc<LinuxHvCore>,
        bridge: Arc<LinuxCoreBridge>,
        vcpu_wasm: VcpuWasmWorker<LinuxHvCore, LinuxCoreBridge>,
        wasm: Arc<LinuxWasmRuntime<LinuxHvCore, LinuxCoreBridge>>,
    ) -> HvResult<Self> {
        let vcpu_wasm = KernelMutex::new(LockClass::VcpuWasm, vcpu_wasm)
            .map_err(|_| HvError::NoMemory)?;
        Ok(Self {
            vcpu_id,
            slot,
            hv,
            bridge,
            vcpu_wasm,
            wasm,
        })
    }

    fn terminate_vm(&self) {
        if !self.hv.shutting_down.load(Ordering::Acquire) {
            let shm = self.bridge.shm_ptr();
            let entry = CoreToIoEntry {
                msg_type: CORE_MSG_SHUTDOWN,
                ..Default::default()
            };
            unsafe {
                (*shm).shutdown_requested.store(1, Ordering::Release);
                let _ = BridgeShm::push_core_to_io(shm, entry);
            }
            self.hv.signal_shutdown();
        }
    }

    /// Returns `false` when the VM has shut down / rebooted / errored and this vCPU loop should exit.
    fn call_wasm_exit(&self, comm_offset: usize) -> bool {
        let res = {
            let mut worker = self.vcpu_wasm.lock();
            let VcpuWasmWorker {
                store,
                on_vcpu_exit,
                ..
            } = &mut *worker;
            let _ibt = WasmCallGuard::enter(self.wasm.ibt_safe);
            on_vcpu_exit.call(store, self.vcpu_id)
        };

        match res {
            Ok(rc) if rc == VmAction::Continue as i32 => true,
            Ok(rc) if rc == VmAction::Shutdown as i32 || rc == VmAction::Reboot as i32 => {
                self.terminate_vm();
                false
            }
            Ok(rc) => {
                let comm = unsafe {
                    &*(self.wasm.shared_memory.data().as_ptr().add(comm_offset)
                        as *const VcpuCommPage)
                };
                let resolved_hpa = match comm.exit.to_exit() {
                    Ok(VmExit::MmioFault { gpa, .. }) => self.hv.stage2.gpa_to_hpa(gpa, false),
                    _ => None,
                };
                let x86 = comm.x86();
                kerr!(
                    "vcpu {} vmm_on_vcpu_exit error: {:?} (exit={:?} hpa={resolved_hpa:#x?} rip={:#x} cr0={:#x} cr3={:#x} efer={:#x} insn_len={})",
                    self.vcpu_id,
                    HvError::from_code(rc),
                    comm.exit.to_exit(),
                    x86.rip,
                    x86.cr0,
                    x86.cr3,
                    x86.efer,
                    comm.exit.insn_len,
                );
                self.terminate_vm();
                false
            }
            Err(trap) => {
                kerr!("vcpu {} vmm_on_vcpu_exit trapped: {trap}", self.vcpu_id);
                self.terminate_vm();
                false
            }
        }
    }

    pub fn run_loop(&self) {
        let comm_offset = self.vcpu_wasm.lock().comm_offset;
        // Declare `preempt_guard` BEFORE `fpu` so `fpu` drops first (`airlock_kapi_guest_fpu_put`)
        // before `VcpuPreemptGuard` unregisters `preempt_notifier`.
        let preempt_guard = VcpuPreemptGuard::new();
        let mut fpu = GuestFpuSession::new(preempt_guard.is_active());
        let mut sched_hint = AirlockVcpuSchedHint::default();
        let mut halt_poll_ns = 0u64;
        let mut halt_start_ns: Option<u64> = None;
        let mut comm_dirty = true;

        loop {
            if self.hv.shutting_down.load(Ordering::Acquire)
                || unsafe { airlock_kapi_kthread_should_stop() }
            {
                fpu.put();
                return;
            }

            if unsafe { airlock_kapi_need_resched() } {
                fpu.put();
                unsafe { airlock_kapi_cond_resched() };
            }

            if self.slot.lapic.mp_state() != MpState::Runnable {
                fpu.put();
                if let Some(start_page) = self.slot.lapic.take_sipi() {
                    let npt_root = self.hv.stage2.root_phys();
                    self.slot.arch.lock().apply_sipi(start_page, npt_root);
                    self.slot.lapic.reset_pv_eoi();
                }

                match self.slot.lapic.mp_state() {
                    MpState::Uninitialized | MpState::InitReceived => {
                        halt_start_ns = None;
                        self.slot.lapic.kick_wq.wait_timeout_ns(None);
                        continue;
                    }
                    MpState::SipiReceived => {
                        halt_start_ns = None;
                        continue;
                    }
                    MpState::Halted => {
                        self.slot.lapic.kick_wq.clear_kicked();
                        if self.hv.shutting_down.load(Ordering::Acquire)
                            || unsafe { airlock_kapi_kthread_should_stop() }
                        {
                            halt_start_ns = None;
                            continue;
                        }
                        let mut valid_wakeup = false;
                        if self.slot.lapic.has_pending_irr() {
                            self.slot.lapic.set_mp_state_local(MpState::Runnable);
                            valid_wakeup = true;
                        } else {
                            let timeout = self.slot.lapic.active_timeout_ns();
                            if timeout != Some(0) {
                                self.slot.lapic.kick_wq.wait_timeout_ns(timeout);
                            }
                            if self.slot.lapic.has_pending_irr() {
                                self.slot.lapic.set_mp_state_local(MpState::Runnable);
                                unsafe { airlock_kapi_vcpu_idle_wakeup_hint(&mut sched_hint) };
                                valid_wakeup = true;
                            }
                        }
                        if let Some(start_ns) = halt_start_ns.take() {
                            let (max_poll_ns, grow_start_ns, grow, shrink) =
                                read_halt_poll_params();
                            let halt_ns = unsafe { airlock_kapi_ktime_get_ns() }
                                .saturating_sub(start_ns);
                            halt_poll_ns = update_halt_poll_ns(
                                halt_poll_ns,
                                halt_ns,
                                valid_wakeup,
                                max_poll_ns,
                                grow_start_ns,
                                grow,
                                shrink,
                            );
                        }
                        if !valid_wakeup {
                            continue;
                        }
                    }
                    MpState::Runnable => {}
                }
            }

            if self.slot.lapic.needs_pv_eoi_refresh(&self.hv.stage2) {
                fpu.put();
                self.slot.lapic.refresh_pv_eoi_cache(&self.hv.stage2);
            }

            fpu.ensure_loaded(&self.slot);

            let comm = unsafe {
                &mut *(self.wasm.shared_memory.data().as_ptr().add(comm_offset)
                    as *mut VcpuCommPage)
            };

            let fast_exit = {
                let mut arch = self.slot.arch.lock();
                if comm_dirty {
                    arch.flush_from_comm(comm);
                    comm_dirty = false;
                }
                let mut iter = 0u32;
                loop {
                    let res = arch.enter_guest(&self.slot.lapic, &self.hv.stage2);
                    match res {
                        Ok(FastExit::Cpuid | FastExit::EmulateHandled | FastExit::HostIntr)
                            if iter + 1 < 64
                                && !self.hv.shutting_down.load(Ordering::Acquire)
                                && unsafe { !airlock_kapi_kthread_should_stop() }
                                && unsafe { !airlock_kapi_need_resched() }
                                && self.slot.lapic.mp_state() == MpState::Runnable
                                && !self.slot.lapic.needs_pv_eoi_refresh(&self.hv.stage2) =>
                        {
                            iter += 1;
                        }
                        other => break other,
                    }
                }
            };

            let fast_exit = match fast_exit {
                Ok(ex) => ex,
                Err(err) => {
                    fpu.put();
                    kerr!("vcpu {} enter_guest failed: {err:?}", self.vcpu_id);
                    self.terminate_vm();
                    return;
                }
            };

            match fast_exit {
                FastExit::HostIntr => {}
                FastExit::Cpuid | FastExit::EmulateHandled => {}
                FastExit::ReloadGuestFpu | FastExit::YieldFpu => {
                    fpu.put();
                }
                FastExit::Hlt => {
                    if !self.slot.lapic.has_pending_irr() {
                        let (max_poll_ns, _, _, _) = read_halt_poll_params();
                        halt_poll_ns = halt_poll_ns.min(max_poll_ns);
                        let start_ns = if max_poll_ns > 0 {
                            unsafe { airlock_kapi_ktime_get_ns() }
                        } else {
                            0
                        };
                        let mut polled_hit = false;
                        if halt_poll_ns > 0 && unsafe { airlock_kapi_can_halt_poll() } {
                            let deadline = start_ns.saturating_add(halt_poll_ns);
                            loop {
                                if self.slot.lapic.has_pending_irr() {
                                    polled_hit = true;
                                    break;
                                }
                                if self.hv.shutting_down.load(Ordering::Acquire)
                                    || unsafe { airlock_kapi_kthread_should_stop() }
                                    || self.slot.lapic.mp_state() != MpState::Runnable
                                    || !unsafe { airlock_kapi_can_halt_poll() }
                                    || unsafe { airlock_kapi_ktime_get_ns() } >= deadline
                                {
                                    break;
                                }
                                core::hint::spin_loop();
                            }
                            unsafe { airlock_kapi_halt_poll_record(polled_hit) };
                        }
                        if !polled_hit
                            && !(self.slot.lapic.active_timeout_ns() == Some(0)
                                && self.slot.lapic.has_pending_irr())
                        {
                            halt_start_ns = if max_poll_ns > 0 {
                                Some(start_ns)
                            } else {
                                None
                            };
                            fpu.put();
                            self.slot.lapic.set_mp_state(MpState::Halted);
                        }
                    }
                }
                FastExit::Shutdown => {
                    fpu.put();
                    self.terminate_vm();
                    return;
                }
                FastExit::MsrRead { msr, insn_len } => {
                    if let Some(val) = self
                        .slot
                        .lapic
                        .try_rdmsr(msr)
                        .or_else(|| self.slot.lapic.try_rdmsr_pv_eoi(msr))
                    {
                        self.slot.arch.lock().complete_rdmsr(val, insn_len);
                    } else if let Some(val) = self.hv.pvclock.try_rdmsr(self.vcpu_id as usize, msr)
                    {
                        self.slot.arch.lock().complete_rdmsr(val, insn_len);
                    } else {
                        fpu.put();
                        self.slot.arch.lock().sync_to_comm(comm);
                        comm.exit = VmExitAbi::from_exit(VmExit::SysReg {
                            id: msr,
                            write: None,
                        });
                        if !self.call_wasm_exit(comm_offset) {
                            return;
                        }
                        let mut arch = self.slot.arch.lock();
                        arch.flush_comm_regs(comm);
                        let entry = comm.entry.to_entry();
                        comm.entry = VmEntryAbi::default();
                        match entry {
                            VmEntry::SysReg { fault: true, .. } => arch.inject_gp0(),
                            VmEntry::InjectFault { vector, error_code } => {
                                arch.inject_exception(vector, error_code);
                            }
                            VmEntry::SysReg { data, fault: false } => {
                                arch.complete_rdmsr(data, insn_len);
                            }
                            _ => arch.complete_rdmsr(0, insn_len),
                        }
                        comm_dirty = true;
                    }
                }
                FastExit::MsrWrite { msr, val, insn_len } => {
                    if let Some(ipi_action) = self.slot.lapic.try_wrmsr(msr, val) {
                        self.slot.arch.lock().advance_rip(insn_len);
                        if !matches!(ipi_action, IpiAction::None) {
                            self.hv.dispatch_ipi(self.vcpu_id, ipi_action);
                        }
                    } else {
                        fpu.put();
                        if let Some(res) =
                            self.slot
                                .lapic
                                .try_wrmsr_pv_eoi(msr, val, &self.hv.stage2)
                        {
                            let mut arch = self.slot.arch.lock();
                            match res {
                                Ok(()) => arch.advance_rip(insn_len),
                                Err(()) => arch.inject_gp0(),
                            }
                        } else if self.hv.pvclock.try_wrmsr(
                            self.vcpu_id as usize,
                            msr,
                            val,
                            &self.hv.stage2,
                        ) {
                            self.slot.arch.lock().advance_rip(insn_len);
                        } else {
                            self.slot.arch.lock().sync_to_comm(comm);
                            comm.exit = VmExitAbi::from_exit(VmExit::SysReg {
                                id: msr,
                                write: Some(val),
                            });
                            if !self.call_wasm_exit(comm_offset) {
                                return;
                            }
                            let mut arch = self.slot.arch.lock();
                            arch.flush_comm_regs(comm);
                            let entry = comm.entry.to_entry();
                            comm.entry = VmEntryAbi::default();
                            match entry {
                                VmEntry::SysReg { fault: true, .. } => arch.inject_gp0(),
                                VmEntry::InjectFault { vector, error_code } => {
                                    arch.inject_exception(vector, error_code);
                                }
                                _ => arch.advance_rip(insn_len),
                            }
                            comm_dirty = true;
                        }
                    }
                }
                FastExit::Pio {
                    port: 0xe9,
                    write,
                    size: 1,
                    insn_len,
                } => {
                    if let Some(val) = write {
                        let byte = [val as u8];
                        let Some(should_wake) = self.push_serial_tx_chunk(&byte, &mut fpu) else {
                            return;
                        };
                        self.slot.arch.lock().advance_rip(insn_len);
                        if should_wake {
                            self.hv.wake_c2i();
                        }
                    } else {
                        self.slot.arch.lock().complete_pio(true, 1, 0xe9, insn_len);
                    }
                }
                FastExit::Pio {
                    port,
                    write,
                    size,
                    insn_len,
                } => {
                    let matched_doorbell =
                        write.and_then(|val| self.hv.doorbells.match_pio(port, size, val as u64));
                    if let Some((dev_id, queue_idx)) = matched_doorbell {
                        self.slot.arch.lock().advance_rip(insn_len);
                        let notify = CoreToIoEntry {
                            msg_type: CORE_MSG_VIRTIO_NOTIFY,
                            aux_u16: queue_idx,
                            _pad: 0,
                            dev: dev_id as u64,
                            features: 0,
                            data: [0; 40],
                        };
                        let shm = self.bridge.shm_ptr();
                        if unsafe { BridgeShm::push_core_to_io(shm, notify) } {
                            self.hv.wake_c2i();
                        }
                    } else {
                        fpu.put();
                        {
                            let mut arch = self.slot.arch.lock();
                            arch.sync_pio_to_comm(comm);
                            comm.exit = VmExitAbi::from_exit(VmExit::Io { port, write, size });
                        }
                        if !self.call_wasm_exit(comm_offset) {
                            return;
                        }
                        let mut arch = self.slot.arch.lock();
                        arch.flush_comm_regs(comm);
                        let entry = comm.entry.to_entry();
                        comm.entry = VmEntryAbi::default();
                        match entry {
                            VmEntry::InjectFault { vector, error_code } => {
                                arch.inject_exception(vector, error_code);
                            }
                            VmEntry::Io { data } => {
                                arch.complete_pio(write.is_none(), size, data, insn_len);
                            }
                            _ => {
                                arch.complete_pio(write.is_none(), size, 0, insn_len);
                            }
                        }
                        comm_dirty = true;
                    }
                }
                FastExit::PioStringOut {
                    port,
                    size,
                    addr_size,
                    rep,
                    insn_len,
                } => {
                    if port != 0xe9 || size != 1 {
                        self.slot.arch.lock().inject_gp0();
                    } else {
                        fpu.put();
                        if !self.handle_debugcon_string_out(addr_size, rep, insn_len, &mut fpu) {
                            return;
                        }
                    }
                }
                FastExit::MmioFault {
                    gpa,
                    gva,
                    is_write,
                } => {
                    fpu.put();
                    match self.hv.stage2.handle_page_fault(gpa, is_write) {
                        Ok(true) => {}
                        Err(err) => {
                            kerr!(
                                "vcpu {} Stage-2 demand fault failed at gpa={gpa:#x}: {err:?}",
                                self.vcpu_id
                            );
                            self.terminate_vm();
                            return;
                        }
                        Ok(false) => {
                            {
                                let mut arch = self.slot.arch.lock();
                                arch.sync_to_comm(comm);
                                let (insn_len, insn) = arch.mmio_insn_hint();
                                comm.exit = VmExitAbi::from_exit(VmExit::MmioFault {
                                    gpa,
                                    gva,
                                    is_write,
                                    insn_len,
                                    insn,
                                    syndrome: 0,
                                });
                            }
                            if self.slot.lapic.in_xapic_mmio_range(gpa) {
                                match self
                                    .slot
                                    .lapic
                                    .emulate_xapic_mmio(gpa, &self.hv.stage2, comm)
                                {
                                    Ok(ipi_action) => {
                                        self.hv.dispatch_ipi(self.vcpu_id, ipi_action);
                                    }
                                    Err(err) => {
                                        kerr!(
                                            "vcpu {} xAPIC MMIO emulation failed at gpa={gpa:#x}: {err:?}",
                                            self.vcpu_id
                                        );
                                        self.terminate_vm();
                                        return;
                                    }
                                }
                            } else if !self.call_wasm_exit(comm_offset) {
                                return;
                            }
                            comm_dirty = true;
                        }
                    }
                }
            }

            if fpu.is_loaded() && unsafe { airlock_kapi_need_resched() } {
                fpu.put();
                unsafe { airlock_kapi_cond_resched() };
            }
        }
    }

    fn push_serial_tx_chunk(&self, bytes: &[u8], fpu: &mut GuestFpuSession) -> Option<bool> {
        if bytes.is_empty() {
            return Some(false);
        }
        let chunk_len = bytes.len().min(40);
        let mut entry = CoreToIoEntry {
            msg_type: CORE_MSG_SERIAL_TX,
            aux_u16: chunk_len as u16,
            ..Default::default()
        };
        entry.data[..chunk_len].copy_from_slice(&bytes[..chunk_len]);
        let shm = self.bridge.shm_ptr();
        let mut full_retries = 0u32;
        loop {
            match unsafe { BridgeShm::try_push_core_to_io(shm, entry) } {
                PushOutcome::Pushed { should_wake } => return Some(should_wake),
                PushOutcome::Coalesced | PushOutcome::LockTimeout => return Some(false),
                PushOutcome::Full => {
                    if fpu.is_loaded() {
                        fpu.put();
                    }
                    self.hv.wake_c2i();
                    if self.hv.shutting_down.load(Ordering::Acquire)
                        || unsafe { airlock_kapi_kthread_should_stop() }
                        || unsafe { (*shm).shutdown_requested.load(Ordering::Acquire) != 0 }
                    {
                        return None;
                    }
                    full_retries = full_retries.saturating_add(1);
                    if full_retries >= 100_000 {
                        return Some(false);
                    }
                    unsafe { airlock_kapi_cond_resched() };
                    core::hint::spin_loop();
                }
            }
        }
    }

    fn handle_debugcon_string_out(
        &self,
        addr_size: u8,
        rep: bool,
        insn_len: u8,
        fpu: &mut GuestFpuSession,
    ) -> bool {
        let regs = self.slot.arch.lock().string_pio_regs();
        let mask = addr_mask(addr_size);
        let total = if rep { regs.rcx & mask } else { 1 };
        if total == 0 {
            self.slot.arch.lock().advance_rip(insn_len);
            return true;
        }

        let df = (regs.rflags & (1 << 10)) != 0;
        let lma = (regs.efer & (1 << 10)) != 0;
        let mut cur_rsi = regs.rsi & mask;
        let mut remaining = total;
        let mut cached_page: Option<(u64, *const u8)> = None;
        let mut buf = [0u8; 40];
        let mut any_should_wake = false;

        while remaining > 0 {
            let off_masked = cur_rsi & mask;
            let raw_gva = regs.ds_base.wrapping_add(off_masked);
            let gva = if lma { raw_gva } else { raw_gva & 0xffff_ffff };
            let page_gva = gva & !0xfff;
            let page_off = (gva & 0xfff) as usize;

            let page_va = match cached_page {
                Some((pg, va)) if pg == page_gva => va,
                _ => {
                    let Some(gpa) = gva_to_gpa(
                        &self.hv.stage2,
                        regs.cr0,
                        regs.cr3,
                        regs.cr4,
                        regs.efer,
                        page_gva,
                    ) else {
                        let new_rsi = update_addr_reg(regs.rsi, cur_rsi, addr_size);
                        let new_rcx = if rep {
                            update_addr_reg(regs.rcx, remaining, addr_size)
                        } else {
                            regs.rcx
                        };
                        let mut arch = self.slot.arch.lock();
                        arch.set_string_pio_progress(new_rsi, new_rcx);
                        arch.inject_pf(gva, 0);
                        if any_should_wake {
                            self.hv.wake_c2i();
                        }
                        return true;
                    };
                    let Some(hpa) = self.hv.stage2.ensure_gpa_hpa(gpa, false) else {
                        let new_rsi = update_addr_reg(regs.rsi, cur_rsi, addr_size);
                        let new_rcx = if rep {
                            update_addr_reg(regs.rcx, remaining, addr_size)
                        } else {
                            regs.rcx
                        };
                        let mut arch = self.slot.arch.lock();
                        arch.set_string_pio_progress(new_rsi, new_rcx);
                        arch.inject_pf(gva, 0);
                        if any_should_wake {
                            self.hv.wake_c2i();
                        }
                        return true;
                    };
                    let va = unsafe { airlock_kapi_phys_to_virt(hpa & !0xfff) as *const u8 };
                    cached_page = Some((page_gva, va));
                    va
                }
            };

            let avail_in_page = if df { page_off + 1 } else { 4096 - page_off };
            let chunk = (remaining.min(avail_in_page as u64).min(40)) as usize;
            if !df {
                unsafe {
                    core::ptr::copy_nonoverlapping(page_va.add(page_off), buf.as_mut_ptr(), chunk);
                }
                cur_rsi = cur_rsi.wrapping_add(chunk as u64) & mask;
            } else {
                for i in 0..chunk {
                    buf[i] = unsafe { *page_va.add(page_off - i) };
                }
                cur_rsi = cur_rsi.wrapping_sub(chunk as u64) & mask;
            }
            let Some(chunk_wake) = self.push_serial_tx_chunk(&buf[..chunk], fpu) else {
                return false;
            };
            any_should_wake |= chunk_wake;
            remaining -= chunk as u64;
        }

        let new_rsi = update_addr_reg(regs.rsi, cur_rsi, addr_size);
        let new_rcx = if rep {
            update_addr_reg(regs.rcx, 0, addr_size)
        } else {
            regs.rcx
        };
        self.slot
            .arch
            .lock()
            .finish_string_pio(new_rsi, new_rcx, insn_len);
        if any_should_wake {
            self.hv.wake_c2i();
        }
        true
    }
}

#[inline]
const fn addr_mask(addr_size: u8) -> u64 {
    match addr_size {
        2 => 0xffff,
        4 => 0xffff_ffff,
        _ => u64::MAX,
    }
}

#[inline]
const fn update_addr_reg(old: u64, new_val: u64, addr_size: u8) -> u64 {
    match addr_size {
        2 => (old & !0xffff) | (new_val & 0xffff),
        4 => new_val & 0xffff_ffff,
        _ => new_val,
    }
}

fn read_guest_phys_u64(stage2: &Stage2Mmu, gpa: u64) -> Option<u64> {
    let hpa = stage2.ensure_gpa_hpa(gpa, false)?;
    let va = unsafe { airlock_kapi_phys_to_virt(hpa & !0xfff) as *const u8 };
    Some(unsafe { core::ptr::read_unaligned(va.add((hpa & 0xfff) as usize) as *const u64) })
}

fn read_guest_phys_u32(stage2: &Stage2Mmu, gpa: u64) -> Option<u32> {
    let hpa = stage2.ensure_gpa_hpa(gpa, false)?;
    let va = unsafe { airlock_kapi_phys_to_virt(hpa & !0xfff) as *const u8 };
    Some(unsafe { core::ptr::read_unaligned(va.add((hpa & 0xfff) as usize) as *const u32) })
}

fn gva_to_gpa(
    stage2: &Stage2Mmu,
    cr0: u64,
    cr3: u64,
    cr4: u64,
    efer: u64,
    gva: u64,
) -> Option<u64> {
    // CR0.PG == 0: flat physical addressing.
    if (cr0 & (1 << 31)) == 0 {
        return Some(gva);
    }
    const PHYS_MASK: u64 = 0x000f_ffff_ffff_f000;
    // IA-32e 4-level paging (`EFER.LMA == 1`).
    if (efer & (1 << 10)) != 0 {
        let pml4e = read_guest_phys_u64(stage2, (cr3 & PHYS_MASK) + ((gva >> 39) & 0x1ff) * 8)?;
        if (pml4e & 1) == 0 {
            return None;
        }
        let pdpte =
            read_guest_phys_u64(stage2, (pml4e & PHYS_MASK) + ((gva >> 30) & 0x1ff) * 8)?;
        if (pdpte & 1) == 0 {
            return None;
        }
        if (pdpte & (1 << 7)) != 0 {
            return Some((pdpte & 0x000f_ffff_c000_0000) | (gva & 0x3fff_ffff));
        }
        let pde = read_guest_phys_u64(stage2, (pdpte & PHYS_MASK) + ((gva >> 21) & 0x1ff) * 8)?;
        if (pde & 1) == 0 {
            return None;
        }
        if (pde & (1 << 7)) != 0 {
            return Some((pde & 0x000f_ffff_ffe0_0000) | (gva & 0x1f_ffff));
        }
        let pte = read_guest_phys_u64(stage2, (pde & PHYS_MASK) + ((gva >> 12) & 0x1ff) * 8)?;
        if (pte & 1) == 0 {
            return None;
        }
        return Some((pte & PHYS_MASK) | (gva & 0xfff));
    }
    // 32-bit PAE paging (`CR4.PAE == 1`).
    if (cr4 & (1 << 5)) != 0 {
        let pdpte =
            read_guest_phys_u64(stage2, (cr3 & 0xffff_ffe0) + ((gva >> 30) & 0x3) * 8)?;
        if (pdpte & 1) == 0 {
            return None;
        }
        let pde = read_guest_phys_u64(stage2, (pdpte & PHYS_MASK) + ((gva >> 21) & 0x1ff) * 8)?;
        if (pde & 1) == 0 {
            return None;
        }
        if (pde & (1 << 7)) != 0 {
            return Some((pde & 0x000f_ffff_ffe0_0000) | (gva & 0x1f_ffff));
        }
        let pte = read_guest_phys_u64(stage2, (pde & PHYS_MASK) + ((gva >> 12) & 0x1ff) * 8)?;
        if (pte & 1) == 0 {
            return None;
        }
        return Some((pte & PHYS_MASK) | (gva & 0xfff));
    }
    // 32-bit non-PAE paging.
    let pde = read_guest_phys_u32(stage2, (cr3 & 0xffff_f000) + ((gva >> 22) & 0x3ff) * 4)?;
    if (pde & 1) == 0 {
        return None;
    }
    if (pde & (1 << 7)) != 0 && (cr4 & (1 << 4)) != 0 {
        return Some((((pde as u64) & 0xffc0_0000) | (gva & 0x3f_ffff)) as u64);
    }
    let pte = read_guest_phys_u32(
        stage2,
        ((pde as u64) & 0xffff_f000) + ((gva >> 12) & 0x3ff) * 4,
    )?;
    if (pte & 1) == 0 {
        return None;
    }
    Some(((pte as u64) & 0xffff_f000) | (gva & 0xfff))
}

pub unsafe extern "C" fn vcpu_kthread_main(opaque: *mut c_void) {
    let runner = unsafe { &*(opaque as *const VcpuRunner) };
    runner.run_loop();
    crate::kapi::wasmtime_tls_clear_current();
}

/// Context shared between the `i2c_eventfd` waitqueue wakeup callback and `airlock-rx` kthread.
pub struct RxRouterCtx {
    pub hv: Arc<LinuxHvCore>,
    pub bridge: Arc<LinuxCoreBridge>,
    pub wasm: Arc<LinuxWasmRuntime<LinuxHvCore, LinuxCoreBridge>>,
    pub rx_wq: Arc<WaitQueue>,
    pub rx_pending: AtomicBool,
}

impl RxRouterCtx {
    /// Drains `BridgeShm::io_to_core` directly inside the `i2c_eventfd` wakeup callback:
    /// - `IO_MSG_VIRTIO_IRQ`: resolves MSI route from `BridgeShm::msix_routing` and injects
    ///   directly into the target `VcpuLapic` (`0` kthread hops, `0` Wasm calls)!
    /// - `IO_MSG_SERIAL_RX` / `IO_MSG_REQUEST_SHUTDOWN`: queues into `ctrl_rx` and wakes `airlock-rx`.
    pub fn drain_i2c_ring(&self) {
        let shm = self.bridge.shm_ptr();
        let mut need_rx_wasm = false;

        while let Some(entry) = unsafe { BridgeShm::pop_io_to_core(shm) } {
            match entry.msg_type {
                IO_MSG_VIRTIO_IRQ => {
                    let dev_idx = entry.dev as usize;
                    if dev_idx >= MAX_VIRTIO_DEVS {
                        continue;
                    }
                    let msi: ShmMsiEntry = {
                        let lock = unsafe { &*core::ptr::addr_of!((*shm).msix_lock) };
                        if !try_spin_lock(lock, BRIDGE_SHM_MAX_LOCK_SPINS) {
                            kerr!(
                                "vcpu_thread: msix_lock timed out in drain_i2c_ring (dev={}); dropping remaining IRQ events",
                                dev_idx
                            );
                            break;
                        }
                        let m = unsafe {
                            if entry.irq_kind as u32 == IRQ_KIND_CONFIG {
                                core::ptr::read_volatile(core::ptr::addr_of!(
                                    (*shm).msix_routing[dev_idx].config_msi
                                ))
                            } else if (entry.queue_index as usize) < MAX_QUEUES_PER_DEV {
                                core::ptr::read_volatile(core::ptr::addr_of!(
                                    (*shm).msix_routing[dev_idx].queue_msis
                                        [entry.queue_index as usize]
                                ))
                            } else {
                                ShmMsiEntry::default()
                            }
                        };
                        spin_unlock(lock);
                        m
                    };
                    if msi.enabled != 0 && msi.addr != 0 {
                        let _ = self.hv.inject_msi_from_irq(msi.addr, msi.data);
                    }
                }
                IO_MSG_SERIAL_RX => {
                    self.bridge.push_ctrl_rx(entry);
                    need_rx_wasm = true;
                }
                IO_MSG_REQUEST_SHUTDOWN => {
                    self.bridge.push_ctrl_rx(entry);
                    need_rx_wasm = true;
                }
                _ => {}
            }
        }

        if need_rx_wasm {
            self.rx_pending.store(true, Ordering::Release);
            self.rx_wq.wake();
        }
    }

    pub fn run_rx_kthread(&self) {
        loop {
            if self.hv.shutting_down.load(Ordering::Acquire)
                || unsafe { airlock_kapi_kthread_should_stop() }
            {
                return;
            }

            if !self.rx_pending.swap(false, Ordering::AcqRel) {
                self.rx_wq.wait_timeout_ns(None);
                continue;
            }

            let res = {
                let mut rx = self.wasm.rx_worker.lock();
                let RxWasmWorker {
                    store,
                    on_bridge_rx,
                    ..
                } = &mut *rx;
                let _ibt = WasmCallGuard::enter(self.wasm.ibt_safe);
                on_bridge_rx.call(store, ())
            };

            match res {
                Ok(rc) if rc == VmAction::Continue as i32 => {}
                Ok(rc) if rc == VmAction::Shutdown as i32 || rc == VmAction::Reboot as i32 => {
                    let shm = self.bridge.shm_ptr();
                    let entry = CoreToIoEntry {
                        msg_type: CORE_MSG_SHUTDOWN,
                        ..Default::default()
                    };
                    unsafe {
                        (*shm).shutdown_requested.store(1, Ordering::Release);
                        let _ = BridgeShm::push_core_to_io(shm, entry);
                    }
                    self.hv.signal_shutdown();
                    return;
                }
                Ok(rc) => {
                    kerr!(
                        "airlock-rx vmm_on_bridge_rx error: {:?}",
                        HvError::from_code(rc)
                    );
                    self.hv.signal_shutdown();
                    return;
                }
                Err(trap) => {
                    kerr!("airlock-rx vmm_on_bridge_rx trapped: {trap}");
                    self.hv.signal_shutdown();
                    return;
                }
            }
        }
    }
}

pub unsafe extern "C" fn on_i2c_eventfd_wakeup(opaque: *mut c_void) {
    let ctx = unsafe { &*(opaque as *const RxRouterCtx) };
    ctx.drain_i2c_ring();
}

pub unsafe extern "C" fn rx_kthread_main(opaque: *mut c_void) {
    let ctx = unsafe { &*(opaque as *const RxRouterCtx) };
    ctx.run_rx_kthread();
    crate::kapi::wasmtime_tls_clear_current();
}
