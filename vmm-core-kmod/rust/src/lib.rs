// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![allow(clippy::missing_safety_doc)]

extern crate alloc;

pub mod arch;
pub mod doorbell;
pub mod host_impl;
pub mod kapi;
pub mod lapic;
pub mod pci_host;
pub mod pvclock;
pub mod stage2;
pub mod vcpu_thread;
pub mod verify_no_fp;
pub mod wasm_runtime;

use alloc::boxed::Box;
use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::size_of;
use core::panic::PanicInfo;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use vmm_core::host::abi::BridgeShm;

use host_impl::{LinuxCoreBridge, LinuxHvCore, PayloadBacking};
use kapi::{
    airlock_kapi_kthread_spawn, airlock_kapi_kthread_stop, try_box, try_vec_with_capacity,
    AirlockCreateVmReq, AirlockKthread, EventfdBinding, KernelFile, PinnedUserMem, StackBuf,
    WaitQueue, AIRLOCK_CAP_EPT, AIRLOCK_CAP_IOMMU, AIRLOCK_CAP_NPT, AIRLOCK_CAP_SVM,
    AIRLOCK_CAP_VMX, PAGE_SIZE_4K,
};
use vcpu_thread::{
    on_i2c_eventfd_wakeup, rx_kthread_main, vcpu_kthread_main, RxRouterCtx, VcpuRunner,
};
use wasm_runtime::{CachedCwasm, LinuxWasmRuntime};

const MIN_RAM_BYTES: u64 = 4 << 20;
const MAX_RAM_BYTES: u64 = 64 << 30;
const MAX_SHM_BYTES: u64 = 16 << 20;
const MAX_PAYLOAD_BYTES: u64 = 512 << 20;
const MAX_CWASM_BYTES: u64 = 16 << 20;

static DETECTED_CAPS: AtomicU32 = AtomicU32::new(0);
static NEXT_VM_ID: AtomicU32 = AtomicU32::new(1);

fn verify_wasmtime_engine_boot() -> Result<(), alloc::string::String> {
    let mut cfg = wasmtime::Config::new();
    cfg.wasm_threads(true);
    cfg.shared_memory(true);
    cfg.wasm_simd(false);
    cfg.wasm_relaxed_simd(false);
    cfg.signals_based_traps(false);
    cfg.memory_init_cow(false);
    cfg.memory_guard_size(0);
    cfg.memory_reservation(0);
    cfg.asan_compatible_code(true);
    unsafe {
        cfg.x86_float_abi_ok(true);
    }
    let _engine =
        wasmtime::Engine::new(&cfg).map_err(|e| format!("Wasmtime Engine::new failed: {e}"))?;
    Ok(())
}

/// Active Ring-0 Airlock VM owned by an `anon_inode` `airlock-vm` file descriptor.
/// Field declaration order matches clean reverse-dependency drop after `stop_workers()` runs.
struct VmInstance {
    i2c_efd: Option<EventfdBinding>,
    vcpu_kthreads: Vec<*mut AirlockKthread>,
    rx_kthread: *mut AirlockKthread,
    vcpu_runners: Vec<Arc<VcpuRunner>>,
    rx_ctx: Option<Arc<RxRouterCtx>>,
    wasm: Option<Arc<LinuxWasmRuntime<LinuxHvCore, LinuxCoreBridge>>>,
    _bridge: Arc<LinuxCoreBridge>,
    hv: Arc<LinuxHvCore>,
}

unsafe impl Send for VmInstance {}
unsafe impl Sync for VmInstance {}

impl VmInstance {
    #[inline(never)]
    fn validate_create_req(req: &AirlockCreateVmReq) -> Result<bool, i32> {
        let min_shm = ((size_of::<BridgeShm>() as u64) + PAGE_SIZE_4K - 1) & !(PAGE_SIZE_4K - 1);
        if (req.shm_uaddr & (PAGE_SIZE_4K - 1)) != 0
            || (req.shm_size & (PAGE_SIZE_4K - 1)) != 0
            || req.shm_size < min_shm
            || req.shm_size > MAX_SHM_BYTES
            || req.shm_uaddr.checked_add(req.shm_size).is_none()
        {
            kerr!(
                "invalid shm range uaddr={:#x} size={:#x} (min {min_shm:#x} max {MAX_SHM_BYTES:#x})",
                req.shm_uaddr,
                req.shm_size
            );
            return Err(-22); // -EINVAL
        }
        if (req.ram_uaddr & (PAGE_SIZE_4K - 1)) != 0
            || (req.ram_size & (PAGE_SIZE_4K - 1)) != 0
            || !(MIN_RAM_BYTES..=MAX_RAM_BYTES).contains(&req.ram_size)
            || req.ram_uaddr.checked_add(req.ram_size).is_none()
        {
            kerr!(
                "invalid ram range uaddr={:#x} size={:#x}",
                req.ram_uaddr,
                req.ram_size
            );
            return Err(-22);
        }
        let use_payload_files = req.kernel_fd >= 0 || req.initramfs_fd >= 0;
        if !use_payload_files
            && req.payload_size > 0
            && ((req.payload_uaddr & (PAGE_SIZE_4K - 1)) != 0
                || req.payload_size > MAX_PAYLOAD_BYTES
                || req.payload_uaddr.checked_add(req.payload_size).is_none())
        {
            kerr!(
                "invalid payload range uaddr={:#x} size={:#x}",
                req.payload_uaddr,
                req.payload_size
            );
            return Err(-22);
        }
        if req._reserved0 != 0 {
            kerr!("nonzero _reserved0={:#x}", req._reserved0);
            return Err(-22);
        }
        if req.cwasm_fd < 0
            && (req.cwasm_uaddr == 0
                || req.cwasm_size == 0
                || req.cwasm_size > MAX_CWASM_BYTES
                || req.cwasm_uaddr.checked_add(req.cwasm_size).is_none())
        {
            kerr!(
                "invalid cwasm range uaddr={:#x} size={:#x}",
                req.cwasm_uaddr,
                req.cwasm_size
            );
            return Err(-22);
        }
        Ok(use_payload_files)
    }

    #[inline(never)]
    fn pin_create_payload(
        req: &AirlockCreateVmReq,
        use_payload_files: bool,
    ) -> Result<PayloadBacking, i32> {
        if use_payload_files {
            let (kernel, kernel_size) = if req.kernel_fd >= 0 {
                let (file, sz) = KernelFile::from_fd(req.kernel_fd)?;
                (Some(file), sz)
            } else {
                (None, 0)
            };
            let (initramfs, initramfs_size) = if req.initramfs_fd >= 0 {
                let (file, sz) = KernelFile::from_fd(req.initramfs_fd)?;
                (Some(file), sz)
            } else {
                (None, 0)
            };
            Ok(PayloadBacking::Files {
                kernel,
                kernel_size,
                initramfs,
                initramfs_size,
            })
        } else if req.payload_size > 0 {
            Ok(PayloadBacking::Pinned(PinnedUserMem::pin(
                req.payload_uaddr,
                req.payload_size,
                false,
                false,
            )?))
        } else {
            Ok(PayloadBacking::None)
        }
    }

    #[inline(never)]
    fn load_create_cwasm(req: &AirlockCreateVmReq) -> Result<Arc<CachedCwasm>, i32> {
        if req.cwasm_fd >= 0 {
            let (cwasm_file, cwasm_size) = KernelFile::from_fd(req.cwasm_fd)?;
            if cwasm_size == 0 || cwasm_size > MAX_CWASM_BYTES {
                kerr!("invalid cwasm_fd size={cwasm_size:#x}");
                return Err(-22);
            }
            CachedCwasm::get_or_load_from_file(&cwasm_file, cwasm_size as usize).map_err(|e| {
                kerr!("failed loading .cwasm from fd: {e}");
                -22
            })
        } else {
            CachedCwasm::get_or_load_from_user(req.cwasm_uaddr, req.cwasm_size as usize).map_err(
                |e| {
                    kerr!("failed loading .cwasm: {e}");
                    -22
                },
            )
        }
    }

    #[inline(never)]
    fn create_and_start(
        req: &AirlockCreateVmReq,
        use_payload_files: bool,
        cached_cwasm: Arc<CachedCwasm>,
    ) -> Result<Box<Self>, i32> {
        let shm_mem = PinnedUserMem::pin(req.shm_uaddr, req.shm_size, true, true)?;
        let shm_ptr = shm_mem.kva() as usize;
        let ram_mem = PinnedUserMem::lazy(req.ram_uaddr, req.ram_size, true)?;
        let payload = Self::pin_create_payload(req, use_payload_files)?;

        let rx_wq = Arc::new(WaitQueue::new()?);
        let c2i_efd = EventfdBinding::bind(req.c2i_eventfd, None, null_mut())?;

        let hv = LinuxHvCore::new(ram_mem, shm_ptr, c2i_efd, rx_wq.clone()).map_err(|e| {
            kerr!("LinuxHvCore::new failed: {e:?}");
            -12
        })?;
        let hv = Arc::new(hv);
        hv.pci.set_self_hv(&hv);
        let bridge = Arc::new(
            LinuxCoreBridge::new(shm_mem, payload, hv.clone()).map_err(|_| -12)?,
        );

        let (wasm, vcpu_workers) =
            LinuxWasmRuntime::instantiate(cached_cwasm, hv.clone(), bridge.clone()).map_err(
                |e| {
                    kerr!("LinuxWasmRuntime::instantiate failed: {e}");
                    -22
                },
            )?;

        let num_cpus = wasm.num_cpus;
        let vm_id = NEXT_VM_ID.fetch_add(1, Ordering::Relaxed);

        let rx_ctx = Arc::new(RxRouterCtx {
            hv: hv.clone(),
            bridge: bridge.clone(),
            wasm: wasm.clone(),
            rx_wq,
            rx_pending: AtomicBool::new(false),
        });

        let vcpu_kthreads = try_vec_with_capacity(num_cpus as usize).map_err(|_| -12)?;
        let vcpu_runners = try_vec_with_capacity(num_cpus as usize).map_err(|_| -12)?;
        let mut vm = try_box(Self {
            i2c_efd: None,
            vcpu_kthreads,
            rx_kthread: null_mut(),
            vcpu_runners,
            rx_ctx: Some(rx_ctx.clone()),
            wasm: Some(wasm.clone()),
            _bridge: bridge.clone(),
            hv: hv.clone(),
        })
        .map_err(|_| -12)?;

        Self::init_and_spawn_workers(&mut vm, vm_id, vcpu_workers, &hv, &bridge, &wasm, &rx_ctx, req)?;

        // Kick `c2i_eventfd` once in case `vmm_init` queued initial messages.
        hv.wake_c2i();

        kinfo!("created VM #{vm_id} (vcpus={num_cpus}, ram_bytes={:#x})", req.ram_size);
        Ok(vm)
    }

    #[inline(never)]
    fn init_and_spawn_workers(
        vm: &mut Self,
        vm_id: u32,
        vcpu_workers: Vec<wasm_runtime::VcpuWasmWorker<LinuxHvCore, LinuxCoreBridge>>,
        hv: &Arc<LinuxHvCore>,
        bridge: &Arc<LinuxCoreBridge>,
        wasm: &Arc<wasm_runtime::LinuxWasmRuntime<LinuxHvCore, LinuxCoreBridge>>,
        rx_ctx: &Arc<RxRouterCtx>,
        req: &AirlockCreateVmReq,
    ) -> Result<(), i32> {
        for (idx, worker) in vcpu_workers.into_iter().enumerate() {
            let vcpu_id = idx as u32;
            let slot = hv.get_or_create_vcpu(vcpu_id).map_err(|_| -12)?;
            let runner = Arc::new(
                VcpuRunner::new(
                    vcpu_id,
                    slot,
                    hv.clone(),
                    bridge.clone(),
                    worker,
                    wasm.clone(),
                )
                .map_err(|_| -12)?,
            );
            vm.vcpu_runners.push(runner);
        }

        let mut rx_name = StackBuf::<32>::new();
        let _ = core::fmt::write(&mut rx_name, format_args!("airlock-rx/{vm_id}"));
        let rx_str = rx_name.as_str();
        let mut rx_kt = null_mut();
        let rc = unsafe {
            airlock_kapi_kthread_spawn(
                rx_kthread_main,
                Arc::as_ptr(rx_ctx) as *mut c_void,
                rx_str.as_ptr(),
                rx_str.len(),
                &mut rx_kt,
            )
        };
        if rc < 0 {
            kerr!("failed spawning {rx_str}: {rc}");
            return Err(rc);
        }
        vm.rx_kthread = rx_kt;

        let i2c_efd = EventfdBinding::bind(
            req.i2c_eventfd,
            Some(on_i2c_eventfd_wakeup),
            Arc::as_ptr(rx_ctx) as *mut c_void,
        )?;
        vm.i2c_efd = Some(i2c_efd);

        for (idx, runner) in vm.vcpu_runners.iter().enumerate() {
            let mut name = StackBuf::<32>::new();
            let _ = core::fmt::write(&mut name, format_args!("airlock-vcpu/{vm_id}-{idx}"));
            let name_str = name.as_str();
            let mut kt = null_mut();
            let rc = unsafe {
                airlock_kapi_kthread_spawn(
                    vcpu_kthread_main,
                    Arc::as_ptr(runner) as *mut c_void,
                    name_str.as_ptr(),
                    name_str.len(),
                    &mut kt,
                )
            };
            if rc < 0 {
                kerr!("failed spawning {name_str}: {rc}");
                return Err(rc);
            }
            vm.vcpu_kthreads.push(kt);
        }

        Ok(())
    }

    #[inline(never)]
    fn create(req: &AirlockCreateVmReq) -> Result<Box<Self>, i32> {
        let use_payload_files = Self::validate_create_req(req)?;
        let cached_cwasm = Self::load_create_cwasm(req)?;
        Self::create_and_start(req, use_payload_files, cached_cwasm)
    }

    fn stop_workers(&mut self) {
        self.hv.signal_shutdown();

        // 1. Detach `i2c_eventfd` waitqueue observer before freeing `rx_ctx`.
        self.i2c_efd = None;

        // 2. Stop all vCPU kthreads and the RX kthread synchronously (`kthread_stop`).
        for kt in self.vcpu_kthreads.drain(..) {
            if !kt.is_null() {
                unsafe { airlock_kapi_kthread_stop(kt) };
            }
        }
        if !self.rx_kthread.is_null() {
            let kt = self.rx_kthread;
            self.rx_kthread = null_mut();
            unsafe { airlock_kapi_kthread_stop(kt) };
        }

        // 3. Drop per-vCPU Wasm `Store`s BEFORE dropping `LinuxWasmRuntime` (`Module` + `.cwasm`).
        self.vcpu_runners.clear();
        self.rx_ctx = None;
        self.wasm = None;

        // 4. Reset, disable DMA, free MSI-X IRQs, and detach IOMMU groups BEFORE unpinning Guest RAM.
        self.hv.pci.teardown_all(&self.hv.stage2);
    }
}

impl Drop for VmInstance {
    fn drop(&mut self) {
        self.stop_workers();
    }
}

#[no_mangle]
pub unsafe extern "C" fn airlock_rust_init() -> i32 {
    let has_svm = arch::svm::is_supported();
    let has_vmx = !has_svm && arch::vmx::is_supported();
    if !has_svm && !has_vmx {
        kerr!("AMD SVM+NPT or Intel VMX+EPT is required by airlock.ko");
        return -95; // -EOPNOTSUPP
    }

    if let Err(e) = verify_wasmtime_engine_boot() {
        kerr!("{e}");
        return -5; // -EIO
    }

    let mut caps = AIRLOCK_CAP_IOMMU;
    if has_svm {
        caps |= AIRLOCK_CAP_SVM | AIRLOCK_CAP_NPT;
    }
    if has_vmx {
        caps |= AIRLOCK_CAP_VMX | AIRLOCK_CAP_EPT;
    }
    DETECTED_CAPS.store(caps, Ordering::Release);
    let cpus = unsafe { kapi::airlock_kapi_num_possible_cpus() };
    let tsc = unsafe { kapi::airlock_kapi_tsc_khz() };
    if has_svm {
        kinfo!(
            "Rust Ring-0 core + #![no_std] Wasmtime ready (svm=1, npt=1, possible_cpus={cpus}, tsc_khz={tsc})"
        );
    } else {
        kinfo!(
            "Rust Ring-0 core + #![no_std] Wasmtime ready (vmx=1, ept=1, possible_cpus={cpus}, tsc_khz={tsc})"
        );
    }
    0
}

#[no_mangle]
pub unsafe extern "C" fn airlock_rust_exit() {
    DETECTED_CAPS.store(0, Ordering::Release);
    wasm_runtime::clear_cwasm_cache();
}

#[no_mangle]
pub unsafe extern "C" fn airlock_rust_get_caps() -> u32 {
    DETECTED_CAPS.load(Ordering::Acquire)
}

#[no_mangle]
pub unsafe extern "C" fn airlock_rust_vm_create(
    req: *const AirlockCreateVmReq,
    out_vm: *mut *mut c_void,
) -> i32 {
    if req.is_null() || out_vm.is_null() {
        return -22;
    }
    let req_ref = unsafe { &*req };
    match VmInstance::create(req_ref) {
        Ok(vm) => {
            unsafe {
                *out_vm = Box::into_raw(vm) as *mut c_void;
            }
            0
        }
        Err(err) => err,
    }
}

#[no_mangle]
pub unsafe extern "C" fn airlock_rust_vm_destroy(vm: *mut c_void) {
    if !vm.is_null() {
        let _ = unsafe { Box::from_raw(vm as *mut VmInstance) };
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    kerr!("RUST PANIC in airlock.ko: {info}");
    loop {
        core::hint::spin_loop();
    }
}
