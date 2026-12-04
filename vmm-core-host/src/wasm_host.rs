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

use std::mem::{align_of, size_of};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use vmm_core::host::abi::{
    CoreToIoEntry, DoorbellSpec, HvArchFeature, HvArchHeader, IoToCoreEntry, IommuInvalidation,
    IommuStage1Config, MAX_QUEUES_PER_DEV, MAX_VIRTIO_DEVS, RegEntry, ShmBootInfo,
    ShmDeviceMsixRouting, ShmVirtioDeviceSpec, ShmVirtioQueueConfig, VMM_CORE_ABI_VERSION,
    VcpuCommPage, VcpuConfigAbi, VmmInitDesc,
};
pub use vmm_core::host::{VmmCoreBridge, VmmHostCore};
use vmm_core::host::{
    GpaMapFlags, HvError, HvResult, IoSpace, IommuDomainFlags, IommuProt, MemAllocFlags,
    PayloadKind, VcpuConfig, VcpuId, VmAction,
};
use wasmtime::{
    Caller, Config, Engine, ExternType, Instance, Linker, MemoryType, Module, SharedMemory, Store,
    Val,
};
use zerocopy::{AsBytes, FromBytes};

/// Host-owned execution loop primitives layered above [`VmmHostCore`].
///
/// Implemented by Ring-3 (`KvmCoreHost`) and Ring-0 (Linux kernel / Motor OS) hosts
/// to drive guest entry and control-plane wakeups outside Wasm.
pub trait VmmHostRunner: VmmHostCore {
    /// Enter guest execution on `vcpu` using `comm` (`entry` + `dirty_regs`) and populate
    /// `comm` (`exit` + `synced_regs`) on VM exit.
    fn enter_guest(&self, vcpu: VcpuId, comm: &mut VcpuCommPage) -> HvResult<()>;

    /// Block the host bridge-RX worker until at least one `IoToCoreEntry` is ready to be
    /// drained by `vmm_on_bridge_rx()`, or return `false` once shutdown has been signaled.
    fn wait_bridge_rx(&self) -> bool;

    /// Wake any thread blocked in [`Self::wait_bridge_rx`] during VM teardown.
    fn wake_bridge_rx(&self);
}

/// Per-Wasm-instance ABI context binding a [`VmmHostCore`] implementation to a Wasmtime store.
pub struct CoreHvWasmCtx<H: VmmHostCore + ?Sized> {
    pub host: Arc<H>,
    pub memory: SharedMemory,
}

impl<H: VmmHostCore + ?Sized> CoreHvWasmCtx<H> {
    pub fn new(host: Arc<H>, memory: SharedMemory) -> Self {
        Self { host, memory }
    }
}

/// Per-Wasm-instance ABI context binding a [`VmmCoreBridge`] implementation to a Wasmtime store.
pub struct CoreBridgeWasmCtx<B: VmmCoreBridge + ?Sized> {
    pub bridge: Arc<B>,
    pub memory: SharedMemory,
}

impl<B: VmmCoreBridge + ?Sized> CoreBridgeWasmCtx<B> {
    pub fn new(bridge: Arc<B>, memory: SharedMemory) -> Self {
        Self { bridge, memory }
    }
}

#[inline]
fn check_bounds(mem: &SharedMemory, ptr: u32, len: usize) -> HvResult<usize> {
    let start = ptr as usize;
    let end = start.checked_add(len).ok_or(HvError::InvalidParam)?;
    if end > mem.data().len() {
        return Err(HvError::InvalidParam);
    }
    Ok(start)
}

#[inline]
fn read_bytes(mem: &SharedMemory, ptr: u32, dst: &mut [u8]) -> HvResult<()> {
    let start = check_bounds(mem, ptr, dst.len())?;
    unsafe {
        std::ptr::copy_nonoverlapping(
            mem.data().as_ptr().add(start) as *const u8,
            dst.as_mut_ptr(),
            dst.len(),
        );
    }
    Ok(())
}

#[inline]
fn write_bytes(mem: &SharedMemory, ptr: u32, src: &[u8]) -> HvResult<()> {
    let start = check_bounds(mem, ptr, src.len())?;
    unsafe {
        std::ptr::copy_nonoverlapping(
            src.as_ptr(),
            mem.data().as_ptr().add(start) as *mut u8,
            src.len(),
        );
    }
    Ok(())
}

#[inline]
fn read_struct<T: FromBytes + AsBytes + Copy>(mem: &SharedMemory, ptr: u32) -> HvResult<T> {
    let mut val = unsafe { std::mem::zeroed::<T>() };
    read_bytes(mem, ptr, val.as_bytes_mut())?;
    Ok(val)
}

#[inline]
fn write_struct<T: AsBytes>(mem: &SharedMemory, ptr: u32, val: &T) -> HvResult<()> {
    write_bytes(mem, ptr, val.as_bytes())
}

#[inline]
fn read_slice<T: FromBytes + AsBytes + Copy>(
    mem: &SharedMemory,
    ptr: u32,
    dst: &mut [T],
) -> HvResult<()> {
    read_bytes(mem, ptr, dst.as_bytes_mut())
}

#[inline]
fn write_slice<T: AsBytes>(mem: &SharedMemory, ptr: u32, src: &[T]) -> HvResult<()> {
    write_bytes(mem, ptr, src.as_bytes())
}

#[inline]
fn unit_rc(res: HvResult<()>) -> i32 {
    match res {
        Ok(()) => 0,
        Err(e) => e.code(),
    }
}

/// Build the Ring-0-compatible Wasmtime [`Config`] (zero SIMD, zero POSIX signal handlers,
/// zero CoW `mmap` tricks, zero virtual-memory guard pages).
pub fn build_ring0_wasm_config() -> Config {
    let mut config = Config::new();
    config.wasm_threads(true);
    config.shared_memory(true);
    config.wasm_simd(false);
    config.wasm_relaxed_simd(false);
    config.signals_based_traps(false);
    config.memory_init_cow(false);
    config.memory_guard_size(0);
    config
}

/// Register all hypervisor, memory, interrupt, IOMMU, and PCI `"vmm"::*` imports (ABI v2)
/// against any [`VmmHostCore`] implementation.
pub fn register_core_imports<T, H>(
    linker: &mut Linker<T>,
    get_ctx: impl Fn(&mut T) -> &mut CoreHvWasmCtx<H> + Copy + Send + Sync + 'static,
) -> wasmtime::Result<()>
where
    T: Send + 'static,
    H: VmmHostCore + ?Sized,
{
    linker.func_wrap("vmm", "hv_caps", move |mut caller: Caller<'_, T>| -> u64 {
        get_ctx(caller.data_mut()).host.caps().bits()
    })?;

    linker.func_wrap(
        "vmm",
        "hv_arch_caps",
        move |mut caller: Caller<'_, T>,
              hdr_out_ptr: u32,
              feats_out_ptr: u32,
              max_feats: u32|
              -> i32 {
            let ctx = get_ctx(caller.data_mut());
            const MAX_FEATS: usize = 256;
            let cap = (max_feats as usize).min(MAX_FEATS);
            let mut hdr = HvArchHeader::default();
            let mut feats = [HvArchFeature::default(); MAX_FEATS];
            let count = match ctx.host.arch_caps(&mut hdr, &mut feats[..cap]) {
                Ok(n) => n.min(cap),
                Err(e) => return e.code(),
            };
            if let Err(e) = write_struct(&ctx.memory, hdr_out_ptr, &hdr) {
                return e.code();
            }
            if count > 0
                && let Err(e) = write_slice(&ctx.memory, feats_out_ptr, &feats[..count])
            {
                return e.code();
            }
            count as i32
        },
    )?;

    linker.func_wrap(
        "vmm",
        "vcpu_configure",
        move |mut caller: Caller<'_, T>, vcpu: u32, cfg_ptr: u32| -> i32 {
            let ctx = get_ctx(caller.data_mut());
            let raw_cfg = match read_struct::<VcpuConfigAbi>(&ctx.memory, cfg_ptr) {
                Ok(c) => c,
                Err(e) => return e.code(),
            };
            const MAX_FEATS: usize = 256;
            let n = raw_cfg.features_len as usize;
            if n > MAX_FEATS {
                return HvError::InvalidParam.code();
            }
            let mut feats = [HvArchFeature::default(); MAX_FEATS];
            if n > 0
                && let Err(e) = read_slice(&ctx.memory, raw_cfg.features_ptr, &mut feats[..n])
            {
                return e.code();
            }
            let cfg = VcpuConfig {
                guest_arch: raw_cfg.guest_arch,
                flags: raw_cfg.flags,
                cpu_hw_id: raw_cfg.cpu_hw_id,
                features: &feats[..n],
            };
            unit_rc(ctx.host.vcpu_configure(vcpu, &cfg))
        },
    )?;

    linker.func_wrap(
        "vmm",
        "vcpu_get_regs",
        move |mut caller: Caller<'_, T>, vcpu: u32, regs_ptr: u32, regs_len: u32| -> i32 {
            let ctx = get_ctx(caller.data_mut());
            const MAX_BATCH: usize = 64;
            let n = regs_len as usize;
            if n > MAX_BATCH {
                return HvError::InvalidParam.code();
            }
            let mut regs = [RegEntry::default(); MAX_BATCH];
            if let Err(e) = read_slice(&ctx.memory, regs_ptr, &mut regs[..n]) {
                return e.code();
            }
            if let Err(e) = ctx.host.vcpu_get_regs(vcpu, &mut regs[..n]) {
                return e.code();
            }
            unit_rc(write_slice(&ctx.memory, regs_ptr, &regs[..n]))
        },
    )?;

    linker.func_wrap(
        "vmm",
        "vcpu_set_regs",
        move |mut caller: Caller<'_, T>, vcpu: u32, regs_ptr: u32, regs_len: u32| -> i32 {
            let ctx = get_ctx(caller.data_mut());
            const MAX_BATCH: usize = 64;
            let n = regs_len as usize;
            if n > MAX_BATCH {
                return HvError::InvalidParam.code();
            }
            let mut regs = [RegEntry::default(); MAX_BATCH];
            if let Err(e) = read_slice(&ctx.memory, regs_ptr, &mut regs[..n]) {
                return e.code();
            }
            unit_rc(ctx.host.vcpu_set_regs(vcpu, &regs[..n]))
        },
    )?;

    linker.func_wrap(
        "vmm",
        "vcpu_kick",
        move |mut caller: Caller<'_, T>, vcpu: u32| -> i32 {
            unit_rc(get_ctx(caller.data_mut()).host.vcpu_kick(vcpu))
        },
    )?;

    linker.func_wrap(
        "vmm",
        "mem_alloc",
        move |mut caller: Caller<'_, T>, size: u64, flags: u32| -> i32 {
            let flags = MemAllocFlags::from_bits_retain(flags);
            match get_ctx(caller.data_mut()).host.mem_alloc(size, flags) {
                Ok(id) => id as i32,
                Err(e) => e.code(),
            }
        },
    )?;

    linker.func_wrap(
        "vmm",
        "mem_free",
        move |mut caller: Caller<'_, T>, obj: u32| -> i32 {
            unit_rc(get_ctx(caller.data_mut()).host.mem_free(obj))
        },
    )?;

    linker.func_wrap(
        "vmm",
        "mem_read",
        move |mut caller: Caller<'_, T>, obj: u32, offset: u64, dst_ptr: u32, len: u32| -> i32 {
            let ctx = get_ctx(caller.data_mut());
            let start = match check_bounds(&ctx.memory, dst_ptr, len as usize) {
                Ok(s) => s,
                Err(e) => return e.code(),
            };
            let dst = unsafe {
                std::slice::from_raw_parts_mut(
                    ctx.memory.data().as_ptr().add(start) as *mut u8,
                    len as usize,
                )
            };
            unit_rc(ctx.host.mem_read(obj, offset, dst))
        },
    )?;

    linker.func_wrap(
        "vmm",
        "mem_write",
        move |mut caller: Caller<'_, T>, obj: u32, offset: u64, src_ptr: u32, len: u32| -> i32 {
            let ctx = get_ctx(caller.data_mut());
            let start = match check_bounds(&ctx.memory, src_ptr, len as usize) {
                Ok(s) => s,
                Err(e) => return e.code(),
            };
            let src = unsafe {
                std::slice::from_raw_parts(
                    ctx.memory.data().as_ptr().add(start) as *const u8,
                    len as usize,
                )
            };
            unit_rc(ctx.host.mem_write(obj, offset, src))
        },
    )?;

    linker.func_wrap(
        "vmm",
        "gpa_map",
        move |mut caller: Caller<'_, T>,
              gpa: u64,
              size: u64,
              obj: u32,
              offset: u64,
              flags: u32|
              -> i32 {
            let flags = GpaMapFlags::from_bits_retain(flags);
            unit_rc(
                get_ctx(caller.data_mut())
                    .host
                    .gpa_map(gpa, size, obj, offset, flags),
            )
        },
    )?;

    linker.func_wrap(
        "vmm",
        "gpa_unmap",
        move |mut caller: Caller<'_, T>, gpa: u64, size: u64| -> i32 {
            unit_rc(get_ctx(caller.data_mut()).host.gpa_unmap(gpa, size))
        },
    )?;

    linker.func_wrap(
        "vmm",
        "irq_inject_msi",
        move |mut caller: Caller<'_, T>, source_id: u32, addr: u64, data: u32| -> i32 {
            unit_rc(
                get_ctx(caller.data_mut())
                    .host
                    .irq_inject_msi(source_id, addr, data),
            )
        },
    )?;

    linker.func_wrap(
        "vmm",
        "irq_set_line",
        move |mut caller: Caller<'_, T>, irq: u32, level: u32| -> i32 {
            unit_rc(
                get_ctx(caller.data_mut())
                    .host
                    .irq_set_line(irq, level != 0),
            )
        },
    )?;

    linker.func_wrap(
        "vmm",
        "doorbell_register",
        move |mut caller: Caller<'_, T>, spec_ptr: u32| -> i32 {
            let ctx = get_ctx(caller.data_mut());
            let spec = match read_struct::<DoorbellSpec>(&ctx.memory, spec_ptr) {
                Ok(s) => s,
                Err(e) => return e.code(),
            };
            if let Err(e) = spec.io_space() {
                return e.code();
            }
            unit_rc(ctx.host.doorbell_register(spec))
        },
    )?;

    linker.func_wrap(
        "vmm",
        "doorbell_unregister",
        move |mut caller: Caller<'_, T>, space: u32, addr: u64, size: u32| -> i32 {
            let ctx = get_ctx(caller.data_mut());
            let io_space = match IoSpace::from_u32(space) {
                Ok(s) => s,
                Err(e) => return e.code(),
            };
            if size > u8::MAX as u32 {
                return HvError::InvalidParam.code();
            }
            unit_rc(ctx.host.doorbell_unregister(io_space, addr, size as u8))
        },
    )?;

    linker.func_wrap(
        "vmm",
        "iommu_domain_create",
        move |mut caller: Caller<'_, T>, flags: u32| -> i32 {
            let flags = IommuDomainFlags::from_bits_retain(flags);
            match get_ctx(caller.data_mut()).host.iommu_domain_create(flags) {
                Ok(id) => id as i32,
                Err(e) => e.code(),
            }
        },
    )?;

    linker.func_wrap(
        "vmm",
        "iommu_domain_free",
        move |mut caller: Caller<'_, T>, dom: u32| -> i32 {
            unit_rc(get_ctx(caller.data_mut()).host.iommu_domain_free(dom))
        },
    )?;

    linker.func_wrap(
        "vmm",
        "iommu_map",
        move |mut caller: Caller<'_, T>,
              dom: u32,
              iova: u64,
              size: u64,
              gpa: u64,
              prot: u32|
              -> i32 {
            let prot = IommuProt::from_bits_retain(prot);
            unit_rc(
                get_ctx(caller.data_mut())
                    .host
                    .iommu_map(dom, iova, size, gpa, prot),
            )
        },
    )?;

    linker.func_wrap(
        "vmm",
        "iommu_unmap",
        move |mut caller: Caller<'_, T>, dom: u32, iova: u64, size: u64| -> i32 {
            unit_rc(get_ctx(caller.data_mut()).host.iommu_unmap(dom, iova, size))
        },
    )?;

    linker.func_wrap(
        "vmm",
        "iommu_bind_stage1",
        move |mut caller: Caller<'_, T>, dom: u32, cfg_ptr: u32| -> i32 {
            let ctx = get_ctx(caller.data_mut());
            let cfg = match read_struct::<IommuStage1Config>(&ctx.memory, cfg_ptr) {
                Ok(c) => c,
                Err(e) => return e.code(),
            };
            unit_rc(ctx.host.iommu_bind_stage1(dom, &cfg))
        },
    )?;

    linker.func_wrap(
        "vmm",
        "iommu_invalidate",
        move |mut caller: Caller<'_, T>, dom: u32, req_ptr: u32| -> i32 {
            let ctx = get_ctx(caller.data_mut());
            let req = match read_struct::<IommuInvalidation>(&ctx.memory, req_ptr) {
                Ok(r) => r,
                Err(e) => return e.code(),
            };
            unit_rc(ctx.host.iommu_invalidate(dom, &req))
        },
    )?;

    linker.func_wrap(
        "vmm",
        "pci_attach",
        move |mut caller: Caller<'_, T>, host_bdf: u32, iommu_dom: u32| -> i32 {
            if host_bdf > u16::MAX as u32 {
                return HvError::InvalidParam.code();
            }
            match get_ctx(caller.data_mut())
                .host
                .pci_attach(host_bdf as u16, iommu_dom)
            {
                Ok(id) => id as i32,
                Err(e) => e.code(),
            }
        },
    )?;

    linker.func_wrap(
        "vmm",
        "pci_detach",
        move |mut caller: Caller<'_, T>, dev: u32| -> i32 {
            unit_rc(get_ctx(caller.data_mut()).host.pci_detach(dev))
        },
    )?;

    linker.func_wrap(
        "vmm",
        "pci_set_iommu_domain",
        move |mut caller: Caller<'_, T>, dev: u32, iommu_dom: u32| -> i32 {
            unit_rc(
                get_ctx(caller.data_mut())
                    .host
                    .pci_set_iommu_domain(dev, iommu_dom),
            )
        },
    )?;

    linker.func_wrap(
        "vmm",
        "pci_reset",
        move |mut caller: Caller<'_, T>, dev: u32| -> i32 {
            unit_rc(get_ctx(caller.data_mut()).host.pci_reset(dev))
        },
    )?;

    linker.func_wrap(
        "vmm",
        "pci_read_config",
        move |mut caller: Caller<'_, T>, dev: u32, offset: u32, size: u32| -> i64 {
            if offset > u16::MAX as u32 || size > u8::MAX as u32 {
                return HvError::InvalidParam.code() as i64;
            }
            match get_ctx(caller.data_mut())
                .host
                .pci_read_config(dev, offset as u16, size as u8)
            {
                Ok(v) => v as i64,
                Err(e) => e.code() as i64,
            }
        },
    )?;

    linker.func_wrap(
        "vmm",
        "pci_write_config",
        move |mut caller: Caller<'_, T>, dev: u32, offset: u32, size: u32, val: u32| -> i32 {
            if offset > u16::MAX as u32 || size > u8::MAX as u32 {
                return HvError::InvalidParam.code();
            }
            unit_rc(
                get_ctx(caller.data_mut())
                    .host
                    .pci_write_config(dev, offset as u16, size as u8, val),
            )
        },
    )?;

    linker.func_wrap(
        "vmm",
        "pci_bar_info",
        move |mut caller: Caller<'_, T>, dev: u32, bar_idx: u32, out_ptr: u32| -> i32 {
            if bar_idx >= 6 {
                return HvError::InvalidParam.code();
            }
            let ctx = get_ctx(caller.data_mut());
            let info = match ctx.host.pci_bar_info(dev, bar_idx as u8) {
                Ok(i) => i,
                Err(e) => return e.code(),
            };
            unit_rc(write_struct(&ctx.memory, out_ptr, &info))
        },
    )?;

    linker.func_wrap(
        "vmm",
        "pci_bar_read",
        move |mut caller: Caller<'_, T>,
              dev: u32,
              bar_idx: u32,
              offset: u64,
              size: u32,
              out_ptr: u32|
              -> i32 {
            if bar_idx >= 6 || size > u8::MAX as u32 {
                return HvError::InvalidParam.code();
            }
            let ctx = get_ctx(caller.data_mut());
            let res = match ctx
                .host
                .pci_bar_read(dev, bar_idx as u8, offset, size as u8)
            {
                Ok(v) => v,
                Err(e) => return e.code(),
            };
            unit_rc(write_struct(&ctx.memory, out_ptr, &res))
        },
    )?;

    linker.func_wrap(
        "vmm",
        "pci_bar_write",
        move |mut caller: Caller<'_, T>,
              dev: u32,
              bar_idx: u32,
              offset: u64,
              size: u32,
              val: u64|
              -> i32 {
            if bar_idx >= 6 || size > u8::MAX as u32 {
                return HvError::InvalidParam.code();
            }
            unit_rc(
                get_ctx(caller.data_mut())
                    .host
                    .pci_bar_write(dev, bar_idx as u8, offset, size as u8, val),
            )
        },
    )?;

    linker.func_wrap(
        "vmm",
        "pci_configure_msix",
        move |mut caller: Caller<'_, T>,
              dev: u32,
              entry_idx: u32,
              enabled: u32,
              addr: u64,
              data: u32|
              -> i32 {
            if entry_idx > u16::MAX as u32 {
                return HvError::InvalidParam.code();
            }
            let msi = (enabled != 0).then_some((addr, data));
            unit_rc(
                get_ctx(caller.data_mut())
                    .host
                    .pci_configure_msix(dev, entry_idx as u16, msi),
            )
        },
    )?;

    Ok(())
}

/// Register all Core <-> I/O bridge `"vmm"::io_*` imports against any [`VmmCoreBridge`].
pub fn register_bridge_imports<T, B>(
    linker: &mut Linker<T>,
    get_ctx: impl Fn(&mut T) -> &mut CoreBridgeWasmCtx<B> + Copy + Send + Sync + 'static,
) -> wasmtime::Result<()>
where
    T: Send + 'static,
    B: VmmCoreBridge + ?Sized,
{
    linker.func_wrap(
        "vmm",
        "io_boot_info",
        move |mut caller: Caller<'_, T>,
              boot_info_out_ptr: u32,
              devs_out_ptr: u32,
              max_devs: u32|
              -> i32 {
            let ctx = get_ctx(caller.data_mut());
            let mut info = ShmBootInfo::default();
            let mut devs = [ShmVirtioDeviceSpec::default(); MAX_VIRTIO_DEVS];
            let cap = (max_devs as usize).min(MAX_VIRTIO_DEVS);
            let count = match ctx.bridge.boot_info(&mut info, &mut devs[..cap]) {
                Ok(n) => n.min(cap),
                Err(e) => return e.code(),
            };
            if let Err(e) = write_struct(&ctx.memory, boot_info_out_ptr, &info) {
                return e.code();
            }
            if count > 0 {
                let elem_bytes = size_of::<ShmVirtioDeviceSpec>() * count;
                if let Err(e) = check_bounds(&ctx.memory, devs_out_ptr, elem_bytes) {
                    return e.code();
                }
                if let Err(e) = write_slice(&ctx.memory, devs_out_ptr, &devs[..count]) {
                    return e.code();
                }
            }
            count as i32
        },
    )?;

    linker.func_wrap(
        "vmm",
        "io_read_payload",
        move |mut caller: Caller<'_, T>, kind: u32, offset: u64, dst_ptr: u32, len: u32| -> i32 {
            let ctx = get_ctx(caller.data_mut());
            let pkind = match PayloadKind::from_u32(kind) {
                Ok(k) => k,
                Err(e) => return e.code(),
            };
            let start = match check_bounds(&ctx.memory, dst_ptr, len as usize) {
                Ok(s) => s,
                Err(e) => return e.code(),
            };
            let dst = unsafe {
                std::slice::from_raw_parts_mut(
                    ctx.memory.data().as_ptr().add(start) as *mut u8,
                    len as usize,
                )
            };
            match ctx.bridge.read_payload(pkind, offset, dst) {
                Ok(n) => n as i32,
                Err(e) => e.code(),
            }
        },
    )?;

    linker.func_wrap(
        "vmm",
        "io_configure_queues",
        move |mut caller: Caller<'_, T>, dev: u32, queues_ptr: u32, num_queues: u32| -> i32 {
            let ctx = get_ctx(caller.data_mut());
            let n = num_queues as usize;
            if n > MAX_QUEUES_PER_DEV {
                return HvError::InvalidParam.code();
            }
            let mut queues = [ShmVirtioQueueConfig::default(); MAX_QUEUES_PER_DEV];
            if let Err(e) = read_slice(&ctx.memory, queues_ptr, &mut queues[..n]) {
                return e.code();
            }
            unit_rc(ctx.bridge.configure_device_queues(dev, &queues[..n]))
        },
    )?;

    linker.func_wrap(
        "vmm",
        "io_update_irq_route",
        move |mut caller: Caller<'_, T>, dev: u32, routing_ptr: u32| -> i32 {
            let ctx = get_ctx(caller.data_mut());
            let routing = match read_struct::<ShmDeviceMsixRouting>(&ctx.memory, routing_ptr) {
                Ok(r) => r,
                Err(e) => return e.code(),
            };
            unit_rc(ctx.bridge.update_irq_route(dev, &routing))
        },
    )?;

    linker.func_wrap(
        "vmm",
        "io_send_cmd",
        move |mut caller: Caller<'_, T>, entry_ptr: u32| -> i32 {
            let ctx = get_ctx(caller.data_mut());
            let entry = match read_struct::<CoreToIoEntry>(&ctx.memory, entry_ptr) {
                Ok(e) => e,
                Err(e) => return e.code(),
            };
            unit_rc(ctx.bridge.send_io_cmd(&entry))
        },
    )?;

    linker.func_wrap(
        "vmm",
        "io_recv_cmd",
        move |mut caller: Caller<'_, T>, entry_out_ptr: u32| -> i32 {
            let ctx = get_ctx(caller.data_mut());
            let mut out = IoToCoreEntry::default();
            let got = match ctx.bridge.recv_io_cmd(&mut out) {
                Ok(g) => g,
                Err(e) => return e.code(),
            };
            if got && let Err(e) = write_struct(&ctx.memory, entry_out_ptr, &out) {
                return e.code();
            }
            i32::from(got)
        },
    )?;

    Ok(())
}

pub struct CoreStoreState<H: VmmHostCore + ?Sized, B: VmmCoreBridge + ?Sized> {
    pub hv: CoreHvWasmCtx<H>,
    pub bridge: CoreBridgeWasmCtx<B>,
}

fn bind_worker_stack<T>(
    store: &mut Store<T>,
    instance: &Instance,
    stack_top: u32,
) -> Result<(), String> {
    if stack_top == 0 || (stack_top & 15) != 0 {
        return Err(format!("invalid worker stack_top {stack_top:#x}"));
    }
    let sp = instance
        .get_global(&mut *store, "__stack_pointer")
        .ok_or_else(|| "missing exported __stack_pointer global in vmm-core.wasm".to_string())?;
    sp.set(&mut *store, Val::I32(stack_top as i32))
        .map_err(|e| format!("failed to set __stack_pointer to {stack_top:#x}: {e}"))
}

/// Reserve a 64-byte scratch frame at the top of `init_instance`'s initial shadow stack,
/// invoke `vmm_init(VMM_CORE_ABI_VERSION, desc_ptr)`, and validate the returned [`VmmInitDesc`].
pub fn call_vmm_init<T>(
    store: &mut Store<T>,
    init_instance: &Instance,
    shared_memory: &SharedMemory,
) -> Result<VmmInitDesc, String> {
    let sp_global = init_instance
        .get_global(&mut *store, "__stack_pointer")
        .ok_or_else(|| "missing exported __stack_pointer global in vmm-core.wasm".to_string())?;
    let initial_sp = match sp_global.get(&mut *store) {
        Val::I32(v) => v as u32,
        other => return Err(format!("unexpected __stack_pointer type: {other:?}")),
    };
    let desc_ptr = initial_sp
        .checked_sub(64)
        .map(|p| p & !15)
        .filter(|&p| p > 0)
        .ok_or_else(|| format!("invalid initial __stack_pointer {initial_sp:#x}"))?;
    check_bounds(shared_memory, desc_ptr, size_of::<VmmInitDesc>())
        .map_err(|e| format!("VmmInitDesc scratch slot out of bounds ({desc_ptr:#x}): {e}"))?;
    sp_global
        .set(&mut *store, Val::I32(desc_ptr as i32))
        .map_err(|e| format!("failed reserving VmmInitDesc frame on init stack: {e}"))?;

    let vmm_init = init_instance
        .get_typed_func::<(u32, u32), i32>(&mut *store, "vmm_init")
        .map_err(|e| format!("missing vmm_init export: {e}"))?;
    let init_rc = vmm_init
        .call(&mut *store, (VMM_CORE_ABI_VERSION, desc_ptr))
        .map_err(|e| format!("vmm_init trapped: {e}"))?;
    if init_rc < 0 {
        return Err(format!("vmm_init failed: {:?}", HvError::from_code(init_rc)));
    }

    let desc = read_struct::<VmmInitDesc>(shared_memory, desc_ptr)
        .map_err(|e| format!("failed reading VmmInitDesc: {e}"))?;
    if desc.abi_version != VMM_CORE_ABI_VERSION {
        return Err(format!(
            "VmmInitDesc ABI version mismatch: expected {VMM_CORE_ABI_VERSION}, got {}",
            desc.abi_version
        ));
    }
    if desc.num_cpus == 0 {
        return Err("VmmInitDesc reported num_cpus == 0".to_string());
    }
    if desc.comm_page_stride != size_of::<VcpuCommPage>() as u32 {
        return Err(format!(
            "VmmInitDesc comm_page_stride {} != {}",
            desc.comm_page_stride,
            size_of::<VcpuCommPage>()
        ));
    }
    if desc.stack_stride < 4096 || (desc.stack_stride & 15) != 0 {
        return Err(format!(
            "invalid VmmInitDesc stack_stride {:#x}",
            desc.stack_stride
        ));
    }
    Ok(desc)
}

#[inline]
fn worker_stack_top_from_desc(
    shared_memory: &SharedMemory,
    desc: &VmmInitDesc,
    slot: u32,
) -> Result<u32, String> {
    let slot_off = slot
        .checked_mul(desc.stack_stride)
        .and_then(|o| desc.stacks_base_ptr.checked_add(o))
        .ok_or_else(|| format!("worker stack base overflow for slot {slot}"))?;
    check_bounds(shared_memory, slot_off, desc.stack_stride as usize)
        .map_err(|e| format!("worker stack slot {slot} out of bounds: {e}"))?;
    Ok(slot_off + desc.stack_stride)
}

fn kick_peer_vcpus<H: VmmHostRunner + ?Sized>(host: &H, self_id: u32, num_cpus: u32) {
    for peer in 0..num_cpus {
        if peer != self_id {
            let _ = host.vcpu_kick(peer);
        }
    }
}

/// Instantiate `#![no_std]` `vmm-core` (zero WASI imports) and drive the host-owned
/// per-vCPU and bridge-RX execution loops against any [`VmmHostRunner`] and [`VmmCoreBridge`].
pub fn run_wasm_core<H: VmmHostRunner + ?Sized, B: VmmCoreBridge + ?Sized>(
    module_path: &Path,
    host: Arc<H>,
    bridge: Arc<B>,
) -> Result<(), Box<dyn std::error::Error>> {
    #[allow(unused_mut)]
    let mut config = build_ring0_wasm_config();
    #[cfg(feature = "compiler")]
    config.target(env!("VMM_HOST_TARGET"))?;
    let engine = Engine::new(&config)?;

    #[cfg(feature = "compiler")]
    let module = {
        let wasm_bytes = std::fs::read(module_path)?;
        crate::verify_no_fp::validate_wasm_no_fp(&wasm_bytes)
            .map_err(|e| format!("Wasm FP/SIMD/WASI validation failed for {module_path:?}: {e}"))?;
        let module = Module::new(&engine, &wasm_bytes)?;
        let compiled_bytes = module.serialize()?;
        crate::verify_no_fp::validate_cwasm_no_fp(&compiled_bytes).map_err(|e| {
            format!("JIT machine-code FP/SIMD validation failed for {module_path:?}: {e}")
        })?;
        module
    };
    #[cfg(not(feature = "compiler"))]
    let module = {
        let cwasm_bytes = std::fs::read(module_path)?;
        crate::verify_no_fp::validate_cwasm_no_fp(&cwasm_bytes)
            .map_err(|e| format!("cwasm FP/SIMD validation failed for {module_path:?}: {e}"))?;
        unsafe { Module::deserialize(&engine, &cwasm_bytes)? }
    };

    let memory_ty = match module.imports().find_map(|imp| {
        if imp.module() == "env"
            && imp.name() == "memory"
            && let ExternType::Memory(ty) = imp.ty()
        {
            Some(ty)
        } else {
            None
        }
    }) {
        Some(ty) => ty,
        None => MemoryType::shared(17, 16384)?,
    };

    let shared_memory = SharedMemory::new(&engine, memory_ty)?;

    let mut init_store = Store::new(
        &engine,
        CoreStoreState {
            hv: CoreHvWasmCtx::new(host.clone(), shared_memory.clone()),
            bridge: CoreBridgeWasmCtx::new(bridge.clone(), shared_memory.clone()),
        },
    );

    let mut linker = Linker::<CoreStoreState<H, B>>::new(&engine);
    linker.define(&init_store, "env", "memory", shared_memory.clone())?;
    register_core_imports(&mut linker, |state| &mut state.hv)?;
    register_bridge_imports(&mut linker, |state| &mut state.bridge)?;

    let init_instance = linker.instantiate(&mut init_store, &module)?;
    let vmm_reset = init_instance.get_typed_func::<(), i32>(&mut init_store, "vmm_reset")?;
    let desc = call_vmm_init(&mut init_store, &init_instance, &shared_memory)?;
    let num_cpus = desc.num_cpus;
    let comm_base = desc.comm_pages_ptr;

    let comm_total_bytes = (num_cpus as usize)
        .checked_mul(size_of::<VcpuCommPage>())
        .ok_or("VcpuCommPage array size overflow")?;
    let comm_base_start = check_bounds(&shared_memory, comm_base, comm_total_bytes)
        .map_err(|e| format!("invalid VcpuCommPage base {comm_base:#x}: {e}"))?;
    let shm_base_addr = unsafe { shared_memory.data().as_ptr().add(comm_base_start) as usize };
    if !shm_base_addr.is_multiple_of(align_of::<VcpuCommPage>()) {
        return Err(format!(
            "unaligned VcpuCommPage host address {shm_base_addr:#x} (comm_base={comm_base:#x})"
        )
        .into());
    }

    // Pre-instantiate one lightweight `(Store, Instance)` per guest vCPU (`slot = 0..num_cpus`).
    let mut vcpu_workers = Vec::with_capacity(num_cpus as usize);
    for vcpu_id in 0..num_cpus {
        let stack_top = worker_stack_top_from_desc(&shared_memory, &desc, vcpu_id)?;
        let mut store = Store::new(
            &engine,
            CoreStoreState {
                hv: CoreHvWasmCtx::new(host.clone(), shared_memory.clone()),
                bridge: CoreBridgeWasmCtx::new(bridge.clone(), shared_memory.clone()),
            },
        );
        let instance = linker.instantiate(&mut store, &module)?;
        bind_worker_stack(&mut store, &instance, stack_top)?;
        vcpu_workers.push((store, instance, stack_top));
    }

    // Pre-instantiate the dedicated bridge-RX worker (`slot = num_cpus`).
    let rx_stack_top = worker_stack_top_from_desc(&shared_memory, &desc, num_cpus)?;
    let mut rx_store = Store::new(
        &engine,
        CoreStoreState {
            hv: CoreHvWasmCtx::new(host.clone(), shared_memory.clone()),
            bridge: CoreBridgeWasmCtx::new(bridge.clone(), shared_memory.clone()),
        },
    );
    let rx_instance = linker.instantiate(&mut rx_store, &module)?;
    bind_worker_stack(&mut rx_store, &rx_instance, rx_stack_top)?;
    let on_bridge_rx_fn =
        rx_instance.get_typed_func::<(), i32>(&mut rx_store, "vmm_on_bridge_rx")?;

    let host_rx = host.clone();
    let rx_handle = std::thread::Builder::new()
        .name("core-bridge-rx".to_string())
        .spawn(move || {
            while host_rx.wait_bridge_rx() {
                match on_bridge_rx_fn.call(&mut rx_store, ()) {
                    Ok(rc) if rc < 0 => {
                        log::error!(
                            "vmm_on_bridge_rx returned error: {:?}",
                            HvError::from_code(rc)
                        );
                        break;
                    }
                    Ok(rc) if rc == VmAction::Shutdown as i32 => break,
                    Ok(_) => {}
                    Err(e) => {
                        log::error!("vmm_on_bridge_rx trapped: {e}");
                        break;
                    }
                }
            }
        })?;

    const ROUND_CONTINUE: u8 = 0;
    const ROUND_SHUTDOWN: u8 = 1;
    const ROUND_REBOOT: u8 = 2;

    let mut fatal_err: Option<String> = None;

    loop {
        for (store, instance, stack_top) in vcpu_workers.iter_mut() {
            if let Err(e) = bind_worker_stack(store, instance, *stack_top) {
                fatal_err = Some(e);
                break;
            }
        }
        if fatal_err.is_some() {
            break;
        }

        let round_action = AtomicU8::new(ROUND_CONTINUE);
        let round_action_ref = &round_action;

        let returned_workers: Vec<(
            Result<(), String>,
            (Store<CoreStoreState<H, B>>, Instance, u32),
        )> = std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(vcpu_workers.len());
            for (idx, (mut store, instance, stack_top)) in vcpu_workers.drain(..).enumerate() {
                let vcpu_id = idx as u32;
                let host_vcpu = host.clone();
                let mem_vcpu = shared_memory.clone();
                let handle = std::thread::Builder::new()
                    .name(format!("vcpu_{vcpu_id}"))
                    .spawn_scoped(s, move || {
                        let res = (|| -> Result<(), String> {
                            let on_exit_fn = instance
                                .get_typed_func::<u32, i32>(&mut store, "vmm_on_vcpu_exit")
                                .map_err(|e| format!("missing vmm_on_vcpu_exit: {e}"))?;
                            let comm_off = comm_base_start + (idx * size_of::<VcpuCommPage>());

                            loop {
                                if round_action_ref.load(Ordering::Acquire) != ROUND_CONTINUE {
                                    return Ok(());
                                }
                                {
                                    // Safety: `comm_page[vcpu_id]` is 64-byte aligned, in-bounds of
                                    // `SharedMemory`, and exclusively accessed by this host vCPU
                                    // thread while Wasm is not executing on `vcpu_id`.
                                    let comm = unsafe {
                                        &mut *(mem_vcpu.data().as_ptr().add(comm_off)
                                            as *mut VcpuCommPage)
                                    };
                                    host_vcpu.enter_guest(vcpu_id, comm).map_err(|e| {
                                        format!("enter_guest(vcpu {vcpu_id}) failed: {e}")
                                    })?;
                                }

                                let rc = on_exit_fn.call(&mut store, vcpu_id).map_err(|e| {
                                    format!("vmm_on_vcpu_exit({vcpu_id}) trapped: {e}")
                                })?;
                                if rc < 0 {
                                    return Err(format!(
                                        "vmm_on_vcpu_exit({vcpu_id}) failed: {:?}",
                                        HvError::from_code(rc)
                                    ));
                                }
                                match VmAction::from_i32(rc) {
                                    Ok(VmAction::Continue) => {}
                                    Ok(VmAction::Shutdown) => {
                                        round_action_ref.store(ROUND_SHUTDOWN, Ordering::Release);
                                        kick_peer_vcpus(host_vcpu.as_ref(), vcpu_id, num_cpus);
                                        return Ok(());
                                    }
                                    Ok(VmAction::Reboot) => {
                                        let _ = round_action_ref.compare_exchange(
                                            ROUND_CONTINUE,
                                            ROUND_REBOOT,
                                            Ordering::AcqRel,
                                            Ordering::Acquire,
                                        );
                                        kick_peer_vcpus(host_vcpu.as_ref(), vcpu_id, num_cpus);
                                        return Ok(());
                                    }
                                    Err(e) => {
                                        return Err(format!(
                                            "invalid VmAction {rc} from vcpu {vcpu_id}: {e}"
                                        ));
                                    }
                                }
                            }
                        })();
                        if res.is_err() {
                            round_action_ref.store(ROUND_SHUTDOWN, Ordering::Release);
                            kick_peer_vcpus(host_vcpu.as_ref(), vcpu_id, num_cpus);
                        }
                        (res, (store, instance, stack_top))
                    })
                    .expect("failed to spawn host vCPU thread");
                handles.push(handle);
            }

            handles
                .into_iter()
                .map(|h| h.join().expect("host vCPU thread panicked"))
                .collect()
        });

        for (res, worker) in returned_workers {
            if let Err(e) = res
                && fatal_err.is_none()
            {
                fatal_err = Some(e);
            }
            vcpu_workers.push(worker);
        }

        if fatal_err.is_some() || round_action.load(Ordering::Acquire) != ROUND_REBOOT {
            break;
        }

        let reset_rc = vmm_reset.call(&mut init_store, ())?;
        if reset_rc < 0 {
            fatal_err = Some(format!(
                "vmm_reset failed: {:?}",
                HvError::from_code(reset_rc)
            ));
            break;
        }
    }

    host.wake_bridge_rx();
    let _ = rx_handle.join();

    if let Some(err) = fatal_err {
        return Err(err.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use parking_lot::Mutex;
    use vmm_core::host::abi::{ARCH_X86_64, CORE_MSG_SHUTDOWN, IRQCHIP_MSI_ONLY, VmExitAbi};
    use vmm_core::host::{HostCaps, MemObjId, VmEntry, VmExit};

    #[derive(Default)]
    struct DummyHv {
        mem: Mutex<Vec<Vec<u8>>>,
    }

    impl VmmHostCore for DummyHv {
        fn caps(&self) -> HostCaps {
            HostCaps::DECODED_MMIO | HostCaps::DOORBELLS
        }
        fn arch_caps(
            &self,
            out_hdr: &mut HvArchHeader,
            out_feats: &mut [HvArchFeature],
        ) -> HvResult<usize> {
            *out_hdr = HvArchHeader {
                guest_arch: ARCH_X86_64,
                max_gpa_bits: 48,
                irqchip_model: IRQCHIP_MSI_ONLY,
                ..Default::default()
            };
            if let Some(first) = out_feats.first_mut() {
                *first = HvArchFeature::from_x86_cpuid(0x1, None, 0x0006_06a6, 0, 0, 0x078b_fbff);
                Ok(1)
            } else {
                Ok(0)
            }
        }
        fn vcpu_configure(&self, _vcpu: VcpuId, _cfg: &VcpuConfig<'_>) -> HvResult<()> {
            Ok(())
        }
        fn vcpu_get_regs(&self, _vcpu: VcpuId, _regs: &mut [RegEntry]) -> HvResult<()> {
            Ok(())
        }
        fn vcpu_set_regs(&self, _vcpu: VcpuId, _regs: &[RegEntry]) -> HvResult<()> {
            Ok(())
        }
        fn vcpu_kick(&self, _vcpu: VcpuId) -> HvResult<()> {
            Ok(())
        }
        fn mem_alloc(&self, size: u64, _flags: MemAllocFlags) -> HvResult<MemObjId> {
            let mut mem = self.mem.lock();
            let id = mem.len() as MemObjId;
            mem.push(vec![0u8; size as usize]);
            Ok(id)
        }
        fn mem_free(&self, _obj: MemObjId) -> HvResult<()> {
            Ok(())
        }
        fn mem_read(&self, obj: MemObjId, offset: u64, dst: &mut [u8]) -> HvResult<()> {
            let mem = self.mem.lock();
            let buf = mem.get(obj as usize).ok_or(HvError::InvalidParam)?;
            let start = offset as usize;
            dst.copy_from_slice(&buf[start..start + dst.len()]);
            Ok(())
        }
        fn mem_write(&self, obj: MemObjId, offset: u64, src: &[u8]) -> HvResult<()> {
            let mut mem = self.mem.lock();
            let buf = mem.get_mut(obj as usize).ok_or(HvError::InvalidParam)?;
            let start = offset as usize;
            buf[start..start + src.len()].copy_from_slice(src);
            Ok(())
        }
        fn gpa_map(
            &self,
            _gpa: u64,
            _size: u64,
            _obj: MemObjId,
            _offset: u64,
            _flags: GpaMapFlags,
        ) -> HvResult<()> {
            Ok(())
        }
        fn gpa_unmap(&self, _gpa: u64, _size: u64) -> HvResult<()> {
            Ok(())
        }
        fn irq_inject_msi(&self, _src_id: u32, _addr: u64, _data: u32) -> HvResult<()> {
            Ok(())
        }
        fn irq_set_line(&self, _irq: u32, _level: bool) -> HvResult<()> {
            Ok(())
        }
        fn doorbell_register(&self, _spec: DoorbellSpec) -> HvResult<()> {
            Ok(())
        }
        fn doorbell_unregister(&self, _space: IoSpace, _addr: u64, _size: u8) -> HvResult<()> {
            Ok(())
        }
    }

    #[derive(Default)]
    struct DummyBridge {
        sent: Mutex<Vec<CoreToIoEntry>>,
    }

    impl VmmCoreBridge for DummyBridge {
        fn boot_info(
            &self,
            out_info: &mut ShmBootInfo,
            _out_devs: &mut [ShmVirtioDeviceSpec],
        ) -> HvResult<usize> {
            out_info.guest_arch = ARCH_X86_64;
            out_info.num_cpus = 2;
            out_info.mem_size = 16 << 20;
            Ok(0)
        }
        fn read_payload(
            &self,
            _kind: PayloadKind,
            _offset: u64,
            _dst: &mut [u8],
        ) -> HvResult<usize> {
            Ok(0)
        }
        fn configure_device_queues(
            &self,
            _dev: u32,
            _queues: &[ShmVirtioQueueConfig],
        ) -> HvResult<()> {
            Ok(())
        }
        fn update_irq_route(&self, _dev: u32, _routing: &ShmDeviceMsixRouting) -> HvResult<()> {
            Ok(())
        }
        fn send_io_cmd(&self, entry: &CoreToIoEntry) -> HvResult<()> {
            self.sent.lock().push(*entry);
            Ok(())
        }
        fn recv_io_cmd(&self, _out: &mut IoToCoreEntry) -> HvResult<bool> {
            Ok(false)
        }
    }

    #[test]
    fn test_zero_wasi_host_driven_lifecycle_non_kvm() -> wasmtime::Result<()> {
        let config = build_ring0_wasm_config();
        let engine = Engine::new(&config)?;
        let cwasm_bytes = include_bytes!(concat!(env!("OUT_DIR"), "/vmm-core.cwasm"));
        let module = unsafe { Module::deserialize(&engine, cwasm_bytes)? };

        // Verify module has zero WASI or legacy `vmm_bridge` imports — only `env` and `vmm`.
        for imp in module.imports() {
            assert!(
                matches!(imp.module(), "env" | "vmm"),
                "unexpected import {}::{}",
                imp.module(),
                imp.name()
            );
        }

        let hv = Arc::new(DummyHv::default());
        let bridge = Arc::new(DummyBridge::default());
        let shared_memory = SharedMemory::new(&engine, MemoryType::shared(18, 16384)?)?;
        let mut init_store = Store::new(
            &engine,
            CoreStoreState {
                hv: CoreHvWasmCtx::new(hv.clone(), shared_memory.clone()),
                bridge: CoreBridgeWasmCtx::new(bridge.clone(), shared_memory.clone()),
            },
        );
        let mut linker = Linker::new(&engine);
        linker.define(&init_store, "env", "memory", shared_memory.clone())?;
        register_core_imports(&mut linker, |s: &mut CoreStoreState<DummyHv, DummyBridge>| {
            &mut s.hv
        })?;
        register_bridge_imports(&mut linker, |s: &mut CoreStoreState<DummyHv, DummyBridge>| {
            &mut s.bridge
        })?;

        let init_inst = linker.instantiate(&mut init_store, &module)?;
        let desc = call_vmm_init(&mut init_store, &init_inst, &shared_memory).unwrap();
        assert_eq!(desc.abi_version, VMM_CORE_ABI_VERSION);
        assert_eq!(desc.guest_arch, ARCH_X86_64);
        assert_eq!(desc.num_cpus, 2);
        assert_eq!(desc.comm_page_stride, 512);
        let comm_base = desc.comm_pages_ptr;
        assert_eq!((comm_base as usize) % align_of::<VcpuCommPage>(), 0);

        // Bind worker Instance[0] on its disjoint shadow stack via `VmmInitDesc` (no `vmm_bind_vcpu`)!
        let stack0 = worker_stack_top_from_desc(&shared_memory, &desc, 0).unwrap();
        let mut worker0_store = Store::new(
            &engine,
            CoreStoreState {
                hv: CoreHvWasmCtx::new(hv, shared_memory.clone()),
                bridge: CoreBridgeWasmCtx::new(bridge.clone(), shared_memory.clone()),
            },
        );
        let worker0_inst = linker.instantiate(&mut worker0_store, &module)?;
        bind_worker_stack(&mut worker0_store, &worker0_inst, stack0).unwrap();
        let on_exit =
            worker0_inst.get_typed_func::<u32, i32>(&mut worker0_store, "vmm_on_vcpu_exit")?;

        // 1. CPUID(0x1, 0) exit via zero-copy 512B `VcpuCommPage`: `comm.entry` carries `VmEntry::Cpuid`.
        let mut comm = VcpuCommPage::default();
        comm.x86_mut().rip = 0x2000;
        comm.exit = VmExitAbi::from_exit(VmExit::Cpuid { func: 1, index: 0 });
        write_struct(&shared_memory, comm_base, &comm).unwrap();
        assert_eq!(
            on_exit.call(&mut worker0_store, 0)?,
            VmAction::Continue as i32
        );
        comm = read_struct::<VcpuCommPage>(&shared_memory, comm_base).unwrap();
        assert_eq!(
            comm.entry.to_entry(),
            VmEntry::Cpuid {
                eax: 0x0006_06a6,
                ebx: 0,
                ecx: (1 << 24) | (1 << 31),
                edx: 0x078b_fbff,
            }
        );
        assert_eq!(comm.x86().rip, 0x2000); // Host advances RIP on trapped CPUID!

        // 2. ACPI S5 shutdown (`outb 0x34, 0x600`) -> returns `VmAction::Shutdown` immediately!
        comm.exit = VmExitAbi::from_exit(VmExit::Io {
            port: 0x600,
            write: Some(0x34),
            size: 1,
        });
        write_struct(&shared_memory, comm_base, &comm).unwrap();
        assert_eq!(
            on_exit.call(&mut worker0_store, 0)?,
            VmAction::Shutdown as i32
        );
        assert!(
            bridge
                .sent
                .lock()
                .iter()
                .any(|e| e.msg_type == CORE_MSG_SHUTDOWN)
        );
        Ok(())
    }
}
