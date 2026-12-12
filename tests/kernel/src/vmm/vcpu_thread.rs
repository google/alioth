// Kernel-only vCPU `process::Thread` execution loop (`VcpuRunner`).

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};

use vmm_core::host::abi::{
    BridgeShm, CoreToIoEntry, PushOutcome, VcpuCommPage, VmEntryAbi, VmExitAbi, CORE_MSG_SERIAL_TX,
    CORE_MSG_SHUTDOWN, CORE_MSG_VIRTIO_NOTIFY,
};
use vmm_core::host::{HvError, MpState, VmAction, VmEntry, VmExit};

use crate::config::MAX_CPUS;
use crate::mm::PAGING_DIRECT_MAP_OFFSET;
use crate::uspace::process::{Thread, VcpuThreadHandler};
use crate::util::SpinLock;

use super::arch::{xsetbv_raw, FastExit};
use super::host_impl::{MotorCoreBridge, MotorHvCore, VcpuSlot};
use super::stage2::Stage2Mmu;
use super::wasm_runtime::{MotorWasmRuntime, VcpuWasmWorker};

const HOST_XCR0: u64 = 0x7;

/// Per-pCPU lazy FPU owner (vCPU `ThreadId::as_u64()`, or `0` when host/userspace owns FPU).
static CPU_FPU_OWNER_TID: [AtomicU64; MAX_CPUS as usize] =
    [const { AtomicU64::new(0) }; MAX_CPUS as usize];
/// Per-pCPU currently loaded hardware `XCR0` value (starts at `HOST_XCR0`).
static CPU_ACTIVE_XCR0: [AtomicU64; MAX_CPUS as usize] =
    [const { AtomicU64::new(HOST_XCR0) }; MAX_CPUS as usize];

/// Ensures host `XCR0` (`0x7`) is active and invalidates any cached guest FPU ownership
/// on the current pCPU before returning to a non-vCPU userspace thread.
#[inline]
pub fn ensure_host_fpu_state() {
    let cpu = crate::arch::current_cpu() as usize;
    if CPU_FPU_OWNER_TID[cpu].load(Ordering::Relaxed) != 0 {
        CPU_FPU_OWNER_TID[cpu].store(0, Ordering::Relaxed);
    }
    if CPU_ACTIVE_XCR0[cpu].load(Ordering::Relaxed) != HOST_XCR0 {
        unsafe { xsetbv_raw(0, HOST_XCR0) };
        CPU_ACTIVE_XCR0[cpu].store(HOST_XCR0, Ordering::Relaxed);
    }
}

/// Records that the current pCPU updated hardware `XCR0` via guest `XSETBV`.
#[inline]
pub fn record_active_xcr0(val: u64) {
    let cpu = crate::arch::current_cpu() as usize;
    CPU_ACTIVE_XCR0[cpu].store(val, Ordering::Relaxed);
}

/// Field drop order is load-bearing: `vcpu_wasm` (`Store` + `Instance`) drops BEFORE `wasm`.
pub struct VcpuRunner {
    vcpu_id: u32,
    slot: Arc<VcpuSlot>,
    hv: Arc<MotorHvCore>,
    bridge: Arc<MotorCoreBridge>,
    vcpu_wasm: SpinLock<VcpuWasmWorker<MotorHvCore, MotorCoreBridge>>,
    wasm: Arc<MotorWasmRuntime<MotorHvCore, MotorCoreBridge>>,
}

impl VcpuRunner {
    pub fn new(
        vcpu_id: u32,
        slot: Arc<VcpuSlot>,
        hv: Arc<MotorHvCore>,
        bridge: Arc<MotorCoreBridge>,
        vcpu_wasm: VcpuWasmWorker<MotorHvCore, MotorCoreBridge>,
        wasm: Arc<MotorWasmRuntime<MotorHvCore, MotorCoreBridge>>,
    ) -> Self {
        Self {
            vcpu_id,
            slot,
            hv,
            bridge,
            vcpu_wasm: SpinLock::new(vcpu_wasm),
            wasm,
        }
    }

    #[inline]
    fn on_schedule_in(&self, thread: &Thread) {
        let cpu = crate::arch::current_cpu();
        let cpu_idx = cpu as usize;
        let tid = thread.tid().as_u64();
        thread.set_last_cpu(cpu);
        self.slot.lapic.set_on_cpu(Some(cpu as u32));
        let gx = self.slot.arch.lock(line!()).guest_xcr0();
        if CPU_FPU_OWNER_TID[cpu_idx].load(Ordering::Relaxed) != tid {
            // Always execute XRSTOR with full host XCR0 (0x7) before narrowing to guest XCR0.
            if CPU_ACTIVE_XCR0[cpu_idx].load(Ordering::Relaxed) != HOST_XCR0 {
                unsafe { xsetbv_raw(0, HOST_XCR0) };
                CPU_ACTIVE_XCR0[cpu_idx].store(HOST_XCR0, Ordering::Relaxed);
            }
            thread.tcb_xrstor();
            CPU_FPU_OWNER_TID[cpu_idx].store(tid, Ordering::Relaxed);
        }
        if CPU_ACTIVE_XCR0[cpu_idx].load(Ordering::Relaxed) != gx {
            unsafe { xsetbv_raw(0, gx) };
            CPU_ACTIVE_XCR0[cpu_idx].store(gx, Ordering::Relaxed);
        }
    }

    #[inline]
    fn on_schedule_out(&self, thread: &Thread) {
        let gx = {
            let mut arch = self.slot.arch.lock(line!());
            let gx = arch.guest_xcr0();
            arch.on_schedule_out();
            gx
        };
        // Save guest FPU state in case this vCPU migrates while asleep, without widening
        // XCR0 (avoiding an L0 XSETBV VMEXIT on every HLT): `xsave` saves all enabled
        // components when SSE is enabled in XCR0 (`gx & 0x2 != 0`), while `fxsave64`
        // preserves x87+SSE into the XSAVE area directly when `gx == 0x1` (AVX disabled).
        if (gx & 0x2) != 0 {
            thread.tcb_xsave();
        } else {
            thread.tcb_fxsave_xstate();
        }
        self.slot.lapic.set_on_cpu(None);
        crate::sched::clear_tickless_vcpu();
    }

    fn terminate_vm_and_exit(&self, thread: &Thread) -> ! {
        if !self.hv.shutting_down.load(Ordering::Acquire) {
            let shm = self.bridge.shm_ptr as usize as *mut BridgeShm;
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
        self.on_schedule_out(thread);
        ensure_host_fpu_state();
        thread.finish()
    }

    fn call_wasm_exit(&self, thread: &Thread) {
        let mut worker = self.vcpu_wasm.lock(line!());
        let VcpuWasmWorker {
            store,
            on_vcpu_exit,
            ..
        } = &mut *worker;
        let res = on_vcpu_exit.call(store, self.vcpu_id);
        drop(worker);

        match res {
            Ok(rc) if rc == VmAction::Continue as i32 => {}
            Ok(rc) if rc == VmAction::Shutdown as i32 || rc == VmAction::Reboot as i32 => {
                self.terminate_vm_and_exit(thread);
            }
            Ok(rc) => {
                log::error!(
                    "vcpu {} vmm_on_vcpu_exit error: {:?}",
                    self.vcpu_id,
                    HvError::from_code(rc)
                );
                self.terminate_vm_and_exit(thread);
            }
            Err(trap) => {
                log::error!("vcpu {} vmm_on_vcpu_exit trapped: {trap}", self.vcpu_id);
                drop(trap);
                self.terminate_vm_and_exit(thread);
            }
        }
    }
}

impl VcpuThreadHandler for VcpuRunner {
    fn run(&self, thread: &Thread) -> ! {
        let comm_offset = self.vcpu_wasm.lock(line!()).comm_offset;
        self.on_schedule_in(thread);

        loop {
            if self.hv.shutting_down.load(Ordering::Acquire) {
                self.on_schedule_out(thread);
                ensure_host_fpu_state();
                thread.finish();
            }

            thread.check_vcpu_preempt_or_kill(
                || self.on_schedule_out(thread),
                || self.on_schedule_in(thread),
            );

            if let Some(start_page) = self.slot.lapic.take_sipi() {
                let npt_root = self.hv.stage2.root_phys();
                self.slot
                    .arch
                    .lock(line!())
                    .apply_sipi(start_page, npt_root);
            }

            match self.slot.lapic.mp_state() {
                MpState::Uninitialized | MpState::InitReceived => {
                    thread.wait_for_vcpu_kick(
                        &self.slot.lapic.kick_obj,
                        None,
                        || {
                            !self.hv.shutting_down.load(Ordering::Acquire)
                                && matches!(
                                    self.slot.lapic.mp_state(),
                                    MpState::Uninitialized | MpState::InitReceived
                                )
                        },
                        || self.on_schedule_out(thread),
                        || self.on_schedule_in(thread),
                    );
                    continue;
                }
                MpState::SipiReceived => continue,
                MpState::Halted => {
                    if self.slot.lapic.has_pending_irr() {
                        self.slot.lapic.set_mp_state(MpState::Runnable);
                    } else {
                        let deadline = self.slot.lapic.active_deadline_instant();
                        thread.wait_for_vcpu_kick(
                            &self.slot.lapic.kick_obj,
                            deadline,
                            || {
                                !self.hv.shutting_down.load(Ordering::Acquire)
                                    && self.slot.lapic.mp_state() == MpState::Halted
                                    && !self.slot.lapic.has_pending_irr()
                            },
                            || self.on_schedule_out(thread),
                            || self.on_schedule_in(thread),
                        );
                        if self.slot.lapic.has_pending_irr() {
                            self.slot.lapic.set_mp_state(MpState::Runnable);
                        }
                        continue;
                    }
                }
                MpState::Runnable => {}
            }

            // Safety: `comm_page[vcpu_id]` is 64-byte-aligned inside `SharedMemory` and
            // exclusively accessed by this vCPU thread while Wasm is not executing on `vcpu_id`.
            let comm = unsafe {
                &mut *(self.wasm.shared_memory.data().as_ptr().add(comm_offset)
                    as *mut VcpuCommPage)
            };

            if self.slot.lapic.needs_pv_eoi_refresh(&self.hv.stage2) {
                self.slot.lapic.refresh_pv_eoi_cache(&self.hv.stage2);
            }

            let fast_exit = {
                let mut arch = self.slot.arch.lock(line!());
                arch.enter_guest(thread, &self.slot.lapic, &self.hv.stage2, comm)
            };

            let fast_exit = match fast_exit {
                Ok(ex) => ex,
                Err(err) => {
                    crate::sched::exit_tickless_vcpu_and_arm_tick();
                    log::error!("vcpu {} enter_guest failed: {err:?}", self.vcpu_id);
                    self.terminate_vm_and_exit(thread);
                }
            };

            if !matches!(fast_exit, FastExit::Hlt) {
                crate::sched::exit_tickless_vcpu_and_arm_tick();
            }

            match fast_exit {
                FastExit::HostIntr | FastExit::Cpuid | FastExit::EmulateHandled => {}
                FastExit::Hlt => {
                    if !self.slot.lapic.has_pending_irr() {
                        self.slot.lapic.set_mp_state(MpState::Halted);
                    }
                }
                FastExit::Shutdown => {
                    self.terminate_vm_and_exit(thread);
                }
                FastExit::MsrRead { msr, insn_len } => {
                    if let Some(val) = self.slot.lapic.try_rdmsr(msr) {
                        self.slot.arch.lock(line!()).complete_rdmsr(val, insn_len);
                    } else if let Some(val) = self.slot.lapic.try_rdmsr_pv_eoi(msr) {
                        self.slot.arch.lock(line!()).complete_rdmsr(val, insn_len);
                    } else if let Some(val) = self.hv.pvclock.try_rdmsr(self.vcpu_id as usize, msr)
                    {
                        self.slot.arch.lock(line!()).complete_rdmsr(val, insn_len);
                    } else {
                        self.slot.arch.lock(line!()).sync_to_comm(comm);
                        comm.exit = VmExitAbi::from_exit(VmExit::SysReg {
                            id: msr,
                            write: None,
                        });
                        self.call_wasm_exit(thread);
                        let mut arch = self.slot.arch.lock(line!());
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
                    }
                }
                FastExit::MsrWrite { msr, val, insn_len } => {
                    if let Some(ipi_action) = self.slot.lapic.try_wrmsr(msr, val) {
                        self.slot.arch.lock(line!()).advance_rip(insn_len);
                        self.hv.dispatch_ipi(self.vcpu_id, ipi_action);
                    } else if let Some(pv_res) =
                        self.slot.lapic.try_wrmsr_pv_eoi(msr, val, &self.hv.stage2)
                    {
                        let mut arch = self.slot.arch.lock(line!());
                        if pv_res.is_ok() {
                            arch.advance_rip(insn_len);
                        } else {
                            arch.inject_gp0();
                        }
                    } else if self.hv.pvclock.try_wrmsr(
                        self.vcpu_id as usize,
                        msr,
                        val,
                        &self.hv.stage2,
                    ) {
                        self.slot.arch.lock(line!()).advance_rip(insn_len);
                    } else {
                        self.slot.arch.lock(line!()).sync_to_comm(comm);
                        comm.exit = VmExitAbi::from_exit(VmExit::SysReg {
                            id: msr,
                            write: Some(val),
                        });
                        self.call_wasm_exit(thread);
                        let mut arch = self.slot.arch.lock(line!());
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
                    }
                }
                FastExit::Pio {
                    port: 0xe9,
                    write,
                    size: 1,
                    insn_len,
                } => {
                    comm.exit = VmExitAbi::default();
                    if let Some(val) = write {
                        let byte = [val as u8];
                        let Some(should_wake) = self.push_serial_tx_chunk(thread, &byte) else {
                            self.on_schedule_out(thread);
                            ensure_host_fpu_state();
                            thread.finish();
                        };
                        self.slot.arch.lock(line!()).advance_rip(insn_len);
                        if should_wake {
                            self.hv.wake_vm_obj();
                        }
                    } else {
                        self.slot
                            .arch
                            .lock(line!())
                            .complete_pio(true, 1, 0xe9, insn_len);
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
                        comm.exit = VmExitAbi::default();
                        self.slot.arch.lock(line!()).advance_rip(insn_len);
                        let notify = CoreToIoEntry {
                            msg_type: CORE_MSG_VIRTIO_NOTIFY,
                            aux_u16: queue_idx,
                            _pad: 0,
                            dev: dev_id as u64,
                            features: 0,
                            data: [0; 40],
                        };
                        let shm = self.bridge.shm_ptr as usize as *mut BridgeShm;
                        if unsafe { BridgeShm::push_core_to_io(shm, notify) } {
                            self.hv.wake_vm_obj();
                        }
                    } else {
                        self.call_wasm_exit(thread);
                        let mut arch = self.slot.arch.lock(line!());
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
                        self.slot.arch.lock(line!()).inject_gp0();
                    } else if !self.handle_debugcon_string_out(thread, addr_size, rep, insn_len) {
                        self.on_schedule_out(thread);
                        ensure_host_fpu_state();
                        thread.finish();
                    }
                }
                FastExit::MmioFault { gpa, .. } => {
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
                                log::error!(
                                    "vcpu {} xAPIC MMIO emulation failed at gpa={gpa:#x}: {err:?}",
                                    self.vcpu_id
                                );
                                self.terminate_vm_and_exit(thread);
                            }
                        }
                    } else {
                        self.call_wasm_exit(thread);
                    }
                }
            }
        }
    }
}

impl VcpuRunner {
    fn push_serial_tx_chunk(&self, thread: &Thread, chunk: &[u8]) -> Option<bool> {
        debug_assert!(!chunk.is_empty() && chunk.len() <= 40);
        let mut entry = CoreToIoEntry {
            msg_type: CORE_MSG_SERIAL_TX,
            aux_u16: chunk.len() as u16,
            ..Default::default()
        };
        entry.data[..chunk.len()].copy_from_slice(chunk);

        let shm = self.bridge.shm_ptr as usize as *mut BridgeShm;
        let mut full_retries = 0u32;
        loop {
            match unsafe { BridgeShm::try_push_core_to_io(shm, entry) } {
                PushOutcome::Pushed { should_wake } => return Some(should_wake),
                PushOutcome::Coalesced | PushOutcome::LockTimeout => return Some(false),
                PushOutcome::Full => {
                    self.hv.wake_vm_obj();
                    if self.hv.shutting_down.load(Ordering::Acquire)
                        || unsafe { (*shm).shutdown_requested.load(Ordering::Acquire) != 0 }
                    {
                        return None;
                    }
                    full_retries = full_retries.saturating_add(1);
                    if full_retries >= 100_000 {
                        return Some(false);
                    }
                    thread.check_vcpu_preempt_or_kill(
                        || self.on_schedule_out(thread),
                        || self.on_schedule_in(thread),
                    );
                    core::hint::spin_loop();
                }
            }
        }
    }

    fn handle_debugcon_string_out(
        &self,
        thread: &Thread,
        addr_size: u8,
        rep: bool,
        insn_len: u8,
    ) -> bool {
        let regs = self.slot.arch.lock(line!()).string_pio_regs();
        let mask = addr_mask(addr_size);
        let total = if rep { regs.rcx & mask } else { 1 };
        if total == 0 {
            self.slot.arch.lock(line!()).advance_rip(insn_len);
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
                        let mut arch = self.slot.arch.lock(line!());
                        arch.set_string_pio_progress(new_rsi, new_rcx);
                        arch.inject_pf(gva, 0);
                        if any_should_wake {
                            self.hv.wake_vm_obj();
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
                        let mut arch = self.slot.arch.lock(line!());
                        arch.set_string_pio_progress(new_rsi, new_rcx);
                        arch.inject_pf(gva, 0);
                        if any_should_wake {
                            self.hv.wake_vm_obj();
                        }
                        return true;
                    };
                    let va = ((hpa & !0xfff) + PAGING_DIRECT_MAP_OFFSET) as usize as *const u8;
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
                for (i, slot) in buf.iter_mut().enumerate().take(chunk) {
                    *slot = unsafe { *page_va.add(page_off - i) };
                }
                cur_rsi = cur_rsi.wrapping_sub(chunk as u64) & mask;
            }
            let Some(chunk_wake) = self.push_serial_tx_chunk(thread, &buf[..chunk]) else {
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
            .lock(line!())
            .finish_string_pio(new_rsi, new_rcx, insn_len);
        if any_should_wake {
            self.hv.wake_vm_obj();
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
    let va = ((hpa & !0xfff) + PAGING_DIRECT_MAP_OFFSET) as usize as *const u8;
    Some(unsafe { core::ptr::read_unaligned(va.add((hpa & 0xfff) as usize) as *const u64) })
}

fn read_guest_phys_u32(stage2: &Stage2Mmu, gpa: u64) -> Option<u32> {
    let hpa = stage2.ensure_gpa_hpa(gpa, false)?;
    let va = ((hpa & !0xfff) + PAGING_DIRECT_MAP_OFFSET) as usize as *const u8;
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
    if (cr0 & (1 << 31)) == 0 {
        return Some(gva);
    }
    const PHYS_MASK: u64 = 0x000f_ffff_ffff_f000;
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
    let pde = read_guest_phys_u32(stage2, (cr3 & 0xffff_f000) + ((gva >> 22) & 0x3ff) * 4)?;
    if (pde & 1) == 0 {
        return None;
    }
    if (pde & (1 << 7)) != 0 && (cr4 & (1 << 4)) != 0 {
        return Some(((pde as u64) & 0xffc0_0000) | (gva & 0x3f_ffff));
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
