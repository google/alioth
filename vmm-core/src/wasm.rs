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

use alloc::sync::Arc;
use core::mem::size_of;
use core::sync::atomic::{AtomicPtr, Ordering};

use crate::host::abi::{
    CoreToIoEntry, HvArchFeature, HvArchHeader, IoToCoreEntry, ShmBootInfo, ShmDeviceMsixRouting,
    ShmVirtioDeviceSpec, ShmVirtioQueueConfig, VMM_CORE_ABI_VERSION, VcpuCommPage, VcpuConfigAbi,
    VmmInitDesc,
};
use crate::host::{
    DoorbellSpec, GpaMapFlags, HostCaps, HvError, HvResult, IoSpace, IommuDomainFlags,
    IommuDomainId, IommuInvalidation, IommuProt, IommuStage1Config, MemAllocFlags, MemObjId,
    PayloadKind, PciBarInfo, PciDevId, RegEntry, VcpuConfig, VcpuId, VmmCoreBridge, VmmHostCore,
};
use crate::hw::{Board, WORKER_STACK_SIZE};

#[link(wasm_import_module = "vmm")]
unsafe extern "C" {
    // 1. Host & Architecture Capabilities
    fn hv_caps() -> u64;
    fn hv_arch_caps(hdr_out_ptr: u32, feats_out_ptr: u32, max_feats: u32) -> i32;

    // 2. vCPU Lifecycle, Cold-Path Batched Registers, & Kick
    fn vcpu_configure(vcpu: u32, cfg_ptr: u32) -> i32;
    fn vcpu_get_regs(vcpu: u32, regs_ptr: u32, regs_len: u32) -> i32;
    fn vcpu_set_regs(vcpu: u32, regs_ptr: u32, regs_len: u32) -> i32;
    fn vcpu_kick(vcpu: u32) -> i32;

    // 3. Backing Memory Objects & Stage-2 GPA Mapping
    fn mem_alloc(size: u64, flags: u32) -> i32;
    fn mem_free(obj: u32) -> i32;
    fn mem_read(obj: u32, offset: u64, dst_ptr: u32, len: u32) -> i32;
    fn mem_write(obj: u32, offset: u64, src_ptr: u32, len: u32) -> i32;
    fn gpa_map(gpa: u64, size: u64, obj: u32, offset: u64, flags: u32) -> i32;
    fn gpa_unmap(gpa: u64, size: u64) -> i32;

    // 4. Interrupts & Fast QueueNotify Doorbells
    fn irq_inject_msi(source_id: u32, addr: u64, data: u32) -> i32;
    fn irq_set_line(irq: u32, level: u32) -> i32;
    fn doorbell_register(spec_ptr: u32) -> i32;
    fn doorbell_unregister(space: u32, addr: u64, size: u32) -> i32;

    // 5. Hardware IOMMU Domains (IOVA & GPA only; never HPA)
    fn iommu_domain_create(flags: u32) -> i32;
    fn iommu_domain_free(dom: u32) -> i32;
    fn iommu_map(dom: u32, iova: u64, size: u64, gpa: u64, prot: u32) -> i32;
    fn iommu_unmap(dom: u32, iova: u64, size: u64) -> i32;
    fn iommu_bind_stage1(dom: u32, cfg_ptr: u32) -> i32;
    fn iommu_invalidate(dom: u32, req_ptr: u32) -> i32;

    // 6. PCI Endpoint Passthrough
    fn pci_attach(host_bdf: u32, iommu_dom: u32) -> i32;
    fn pci_detach(dev: u32) -> i32;
    fn pci_set_iommu_domain(dev: u32, iommu_dom: u32) -> i32;
    fn pci_reset(dev: u32) -> i32;
    fn pci_read_config(dev: u32, offset: u32, size: u32) -> i64;
    fn pci_write_config(dev: u32, offset: u32, size: u32, val: u32) -> i32;
    fn pci_bar_info(dev: u32, bar_idx: u32, out_ptr: u32) -> i32;
    fn pci_bar_read(dev: u32, bar_idx: u32, offset: u64, size: u32, out_ptr: u32) -> i32;
    fn pci_bar_write(dev: u32, bar_idx: u32, offset: u64, size: u32, val: u64) -> i32;
    fn pci_configure_msix(dev: u32, idx: u32, enabled: u32, addr: u64, data: u32) -> i32;

    // 7. Core <-> I/O Bridge
    fn io_boot_info(info_out_ptr: u32, devs_out_ptr: u32, max_devs: u32) -> i32;
    fn io_read_payload(kind: u32, offset: u64, dst_ptr: u32, len: u32) -> i32;
    fn io_configure_queues(dev: u32, queues_ptr: u32, num_queues: u32) -> i32;
    fn io_update_irq_route(dev: u32, routing_ptr: u32) -> i32;
    fn io_send_cmd(entry_ptr: u32) -> i32;
    fn io_recv_cmd(entry_out_ptr: u32) -> i32;
}

#[inline]
fn check_rc(rc: i32) -> HvResult<u32> {
    if rc < 0 {
        Err(HvError::from_code(rc))
    } else {
        Ok(rc as u32)
    }
}

#[inline]
fn check_unit(rc: i32) -> HvResult<()> {
    check_rc(rc).map(|_| ())
}

#[derive(Debug, Default, Copy, Clone)]
pub struct WasmHost;

impl VmmHostCore for WasmHost {
    fn caps(&self) -> HostCaps {
        HostCaps::from_bits_retain(unsafe { hv_caps() })
    }

    fn arch_caps(
        &self,
        out_hdr: &mut HvArchHeader,
        out_feats: &mut [HvArchFeature],
    ) -> HvResult<usize> {
        let n = check_rc(unsafe {
            hv_arch_caps(
                out_hdr as *mut HvArchHeader as u32,
                out_feats.as_mut_ptr() as u32,
                out_feats.len() as u32,
            )
        })?;
        Ok(n as usize)
    }

    fn vcpu_configure(&self, vcpu: VcpuId, cfg: &VcpuConfig<'_>) -> HvResult<()> {
        let raw = VcpuConfigAbi {
            guest_arch: cfg.guest_arch,
            flags: cfg.flags,
            cpu_hw_id: cfg.cpu_hw_id,
            features_ptr: cfg.features.as_ptr() as u32,
            features_len: cfg.features.len() as u32,
        };
        check_unit(unsafe { vcpu_configure(vcpu, &raw as *const VcpuConfigAbi as u32) })
    }

    fn vcpu_get_regs(&self, vcpu: VcpuId, regs: &mut [RegEntry]) -> HvResult<()> {
        check_unit(unsafe { vcpu_get_regs(vcpu, regs.as_mut_ptr() as u32, regs.len() as u32) })
    }

    fn vcpu_set_regs(&self, vcpu: VcpuId, regs: &[RegEntry]) -> HvResult<()> {
        check_unit(unsafe { vcpu_set_regs(vcpu, regs.as_ptr() as u32, regs.len() as u32) })
    }

    fn vcpu_kick(&self, vcpu: VcpuId) -> HvResult<()> {
        check_unit(unsafe { vcpu_kick(vcpu) })
    }

    fn mem_alloc(&self, size: u64, flags: MemAllocFlags) -> HvResult<MemObjId> {
        check_rc(unsafe { mem_alloc(size, flags.bits()) })
    }

    fn mem_free(&self, obj: MemObjId) -> HvResult<()> {
        check_unit(unsafe { mem_free(obj) })
    }

    fn mem_read(&self, obj: MemObjId, offset: u64, dst: &mut [u8]) -> HvResult<()> {
        check_unit(unsafe { mem_read(obj, offset, dst.as_mut_ptr() as u32, dst.len() as u32) })
    }

    fn mem_write(&self, obj: MemObjId, offset: u64, src: &[u8]) -> HvResult<()> {
        check_unit(unsafe { mem_write(obj, offset, src.as_ptr() as u32, src.len() as u32) })
    }

    fn gpa_map(
        &self,
        gpa: u64,
        size: u64,
        obj: MemObjId,
        offset: u64,
        flags: GpaMapFlags,
    ) -> HvResult<()> {
        check_unit(unsafe { gpa_map(gpa, size, obj, offset, flags.bits()) })
    }

    fn gpa_unmap(&self, gpa: u64, size: u64) -> HvResult<()> {
        check_unit(unsafe { gpa_unmap(gpa, size) })
    }

    fn irq_inject_msi(&self, source_id: u32, addr: u64, data: u32) -> HvResult<()> {
        check_unit(unsafe { irq_inject_msi(source_id, addr, data) })
    }

    fn irq_set_line(&self, irq: u32, level: bool) -> HvResult<()> {
        check_unit(unsafe { irq_set_line(irq, u32::from(level)) })
    }

    fn doorbell_register(&self, spec: DoorbellSpec) -> HvResult<()> {
        check_unit(unsafe { doorbell_register(&spec as *const DoorbellSpec as u32) })
    }

    fn doorbell_unregister(&self, space: IoSpace, addr: u64, size: u8) -> HvResult<()> {
        check_unit(unsafe { doorbell_unregister(space as u32, addr, size as u32) })
    }

    fn iommu_domain_create(&self, flags: IommuDomainFlags) -> HvResult<IommuDomainId> {
        check_rc(unsafe { iommu_domain_create(flags.bits()) })
    }

    fn iommu_domain_free(&self, dom: IommuDomainId) -> HvResult<()> {
        check_unit(unsafe { iommu_domain_free(dom) })
    }

    fn iommu_map(
        &self,
        dom: IommuDomainId,
        iova: u64,
        size: u64,
        gpa: u64,
        prot: IommuProt,
    ) -> HvResult<()> {
        check_unit(unsafe { iommu_map(dom, iova, size, gpa, prot.bits()) })
    }

    fn iommu_unmap(&self, dom: IommuDomainId, iova: u64, size: u64) -> HvResult<()> {
        check_unit(unsafe { iommu_unmap(dom, iova, size) })
    }

    fn iommu_bind_stage1(&self, dom: IommuDomainId, cfg: &IommuStage1Config) -> HvResult<()> {
        check_unit(unsafe { iommu_bind_stage1(dom, cfg as *const IommuStage1Config as u32) })
    }

    fn iommu_invalidate(&self, dom: IommuDomainId, req: &IommuInvalidation) -> HvResult<()> {
        check_unit(unsafe { iommu_invalidate(dom, req as *const IommuInvalidation as u32) })
    }

    fn pci_attach(&self, host_bdf: u16, iommu_dom: IommuDomainId) -> HvResult<PciDevId> {
        check_rc(unsafe { pci_attach(host_bdf as u32, iommu_dom) })
    }

    fn pci_detach(&self, dev: PciDevId) -> HvResult<()> {
        check_unit(unsafe { pci_detach(dev) })
    }

    fn pci_set_iommu_domain(&self, dev: PciDevId, iommu_dom: IommuDomainId) -> HvResult<()> {
        check_unit(unsafe { pci_set_iommu_domain(dev, iommu_dom) })
    }

    fn pci_reset(&self, dev: PciDevId) -> HvResult<()> {
        check_unit(unsafe { pci_reset(dev) })
    }

    fn pci_read_config(&self, dev: PciDevId, offset: u16, size: u8) -> HvResult<u32> {
        let rc = unsafe { pci_read_config(dev, offset as u32, size as u32) };
        if rc < 0 {
            Err(HvError::from_code(rc as i32))
        } else {
            Ok(rc as u32)
        }
    }

    fn pci_write_config(&self, dev: PciDevId, offset: u16, size: u8, val: u32) -> HvResult<()> {
        check_unit(unsafe { pci_write_config(dev, offset as u32, size as u32, val) })
    }

    fn pci_bar_info(&self, dev: PciDevId, bar_idx: u8) -> HvResult<PciBarInfo> {
        let mut out = PciBarInfo::default();
        check_unit(unsafe { pci_bar_info(dev, bar_idx as u32, &mut out as *mut PciBarInfo as u32) })?;
        let _ = out.bar_kind()?;
        Ok(out)
    }

    fn pci_bar_read(
        &self,
        dev: PciDevId,
        bar_idx: u8,
        offset: u64,
        size: u8,
    ) -> HvResult<u64> {
        let mut out: u64 = 0;
        check_unit(unsafe {
            pci_bar_read(
                dev,
                bar_idx as u32,
                offset,
                size as u32,
                &mut out as *mut u64 as u32,
            )
        })?;
        Ok(out)
    }

    fn pci_bar_write(
        &self,
        dev: PciDevId,
        bar_idx: u8,
        offset: u64,
        size: u8,
        val: u64,
    ) -> HvResult<()> {
        check_unit(unsafe { pci_bar_write(dev, bar_idx as u32, offset, size as u32, val) })
    }

    fn pci_configure_msix(
        &self,
        dev: PciDevId,
        entry_idx: u16,
        guest_msi: Option<(u64, u32)>,
    ) -> HvResult<()> {
        let (enabled, addr, data) = match guest_msi {
            Some((a, d)) => (1u32, a, d),
            None => (0u32, 0u64, 0u32),
        };
        check_unit(unsafe { pci_configure_msix(dev, entry_idx as u32, enabled, addr, data) })
    }
}

#[derive(Debug, Default, Copy, Clone)]
pub struct WasmBridge;

impl VmmCoreBridge for WasmBridge {
    fn boot_info(
        &self,
        out_info: &mut ShmBootInfo,
        out_devs: &mut [ShmVirtioDeviceSpec],
    ) -> HvResult<usize> {
        let n = check_rc(unsafe {
            io_boot_info(
                out_info as *mut ShmBootInfo as u32,
                out_devs.as_mut_ptr() as u32,
                out_devs.len() as u32,
            )
        })?;
        Ok(n as usize)
    }

    fn read_payload(&self, kind: PayloadKind, offset: u64, dst: &mut [u8]) -> HvResult<usize> {
        let n = check_rc(unsafe {
            io_read_payload(kind as u32, offset, dst.as_mut_ptr() as u32, dst.len() as u32)
        })?;
        Ok(n as usize)
    }

    fn configure_device_queues(
        &self,
        dev: u32,
        queues: &[ShmVirtioQueueConfig],
    ) -> HvResult<()> {
        check_unit(unsafe {
            io_configure_queues(dev, queues.as_ptr() as u32, queues.len() as u32)
        })
    }

    fn update_irq_route(&self, dev: u32, routing: &ShmDeviceMsixRouting) -> HvResult<()> {
        check_unit(unsafe {
            io_update_irq_route(dev, routing as *const ShmDeviceMsixRouting as u32)
        })
    }

    fn send_io_cmd(&self, entry: &CoreToIoEntry) -> HvResult<()> {
        check_unit(unsafe { io_send_cmd(entry as *const CoreToIoEntry as u32) })
    }

    fn recv_io_cmd(&self, out: &mut IoToCoreEntry) -> HvResult<bool> {
        let rc = check_rc(unsafe { io_recv_cmd(out as *mut IoToCoreEntry as u32) })?;
        Ok(rc != 0)
    }
}

// ============================================================================
// Host-Driven Wasm Exports (`vmm-core` -> Host, ABI v2)
// ============================================================================

static GLOBAL_BOARD: AtomicPtr<Board> = AtomicPtr::new(core::ptr::null_mut());

#[inline]
fn global_board() -> Option<&'static Board> {
    let ptr = GLOBAL_BOARD.load(Ordering::Acquire);
    unsafe { ptr.as_ref() }
}

fn hw_err_to_code(e: &crate::hw::Error) -> i32 {
    match e {
        crate::hw::Error::Hv(h)
        | crate::hw::Error::Memory(crate::mem::Error::Hv(h))
        | crate::hw::Error::Loader(crate::loader::Error::Hv(h))
        | crate::hw::Error::Virtio(crate::virtio::Error::Hv(h)) => h.code(),
        crate::hw::Error::MemoryTooSmall
        | crate::hw::Error::Memory(crate::mem::Error::CanotAllocate) => HvError::NoMemory.code(),
        _ => HvError::InvalidParam.code(),
    }
}

fn vm_err_to_code(e: &crate::vm::Error) -> i32 {
    match e {
        crate::vm::Error::Hv(h) => h.code(),
        crate::vm::Error::Board(b) => hw_err_to_code(b),
        crate::vm::Error::Memory(crate::mem::Error::Hv(h))
        | crate::vm::Error::Loader(crate::loader::Error::Hv(h))
        | crate::vm::Error::Virtio(crate::virtio::Error::Hv(h)) => h.code(),
        _ => HvError::InvalidParam.code(),
    }
}

/// Initialize the VM board, allocate & map Guest RAM, load kernel/firmware, configure BSP/AP
/// initial states, and populate `*out_desc_ptr` with [`VmmInitDesc`].
///
/// Returns `0` on success or a negative [`HvError`] code on failure.
#[unsafe(no_mangle)]
pub extern "C" fn vmm_init(abi_ver: u32, out_desc_ptr: u32) -> i32 {
    if abi_ver != VMM_CORE_ABI_VERSION || out_desc_ptr == 0 || (out_desc_ptr & 3) != 0 {
        return HvError::InvalidParam.code();
    }
    let hv = Arc::new(WasmHost);
    let bridge = Arc::new(WasmBridge);
    let vm = match crate::init_machine(hv, bridge) {
        Ok(vm) => vm,
        Err(e) => return vm_err_to_code(&e),
    };
    let desc = VmmInitDesc {
        abi_version: VMM_CORE_ABI_VERSION,
        guest_arch: vm.board.config.guest_arch,
        num_cpus: vm.board.config.num_cpu,
        comm_pages_ptr: vm.board.comm_pages_ptr() as usize as u32,
        comm_page_stride: size_of::<VcpuCommPage>() as u32,
        stacks_base_ptr: vm.board.worker_stacks_base() as u32,
        stack_stride: WORKER_STACK_SIZE as u32,
        flags: 0,
    };
    unsafe {
        core::ptr::write(out_desc_ptr as usize as *mut VmmInitDesc, desc);
    }
    let raw = Arc::into_raw(vm.board) as *mut Board;
    let prev = GLOBAL_BOARD.swap(raw, Ordering::AcqRel);
    if !prev.is_null() {
        unsafe { drop(Arc::from_raw(prev)) };
    }
    0
}

/// Handle one synchronous slow-path VM exit for `vcpu` via `comm_page[vcpu]`.
/// Strictly non-blocking; returns [`crate::host::VmAction`] (`0` = Continue, `1` = Shutdown,
/// `2` = Reboot) or a negative [`HvError`] code on failure.
#[unsafe(no_mangle)]
pub extern "C" fn vmm_on_vcpu_exit(vcpu: u32) -> i32 {
    let Some(board) = global_board() else {
        return HvError::InvalidParam.code();
    };
    match board.on_vcpu_exit(vcpu) {
        Ok(action) => action as i32,
        Err(e) => hw_err_to_code(&e),
    }
}

/// Drain pending control messages from `vmm-io` (`SerialRx`, `RequestShutdown`).
/// Strictly non-blocking; returns [`crate::host::VmAction`] (`0` = Continue, `1` = Shutdown)
/// or a negative [`HvError`] code on failure.
#[unsafe(no_mangle)]
pub extern "C" fn vmm_on_bridge_rx() -> i32 {
    let Some(board) = global_board() else {
        return HvError::InvalidParam.code();
    };
    match board.on_bridge_rx() {
        Ok(action) => action as i32,
        Err(e) => hw_err_to_code(&e),
    }
}

/// Reset all hardware and Guest RAM/payload state for a guest reboot cycle.
#[unsafe(no_mangle)]
pub extern "C" fn vmm_reset() -> i32 {
    let Some(board) = global_board() else {
        return HvError::InvalidParam.code();
    };
    match board.reset_vm() {
        Ok(()) => 0,
        Err(e) => hw_err_to_code(&e),
    }
}

// Keep `.data` > 128 bytes (256B) so Cranelift lowers passive `memory.init` to a host
// libcall instead of emitting inline 128-bit `%xmm` stores on Ring-0 targets.
#[used]
static mut DATA_PAD: [u64; 32] = [1; 32];

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __vmm_memset(mut dst: *mut u8, val: u32, mut n: usize) {
    if n == 0 {
        return;
    }
    let byte = (val & 0xff) as u8;
    let word = (byte as u64).wrapping_mul(0x0101_0101_0101_0101);
    while core::hint::black_box(n) >= 8 {
        unsafe {
            core::ptr::write_unaligned(dst as *mut u64, word);
            dst = dst.add(8);
        }
        n -= 8;
    }
    while core::hint::black_box(n) > 0 {
        unsafe {
            *dst = byte;
            dst = dst.add(1);
        }
        n -= 1;
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __vmm_memcpy(mut dst: *mut u8, mut src: *const u8, mut n: usize) {
    if n == usize::MAX {
        unsafe {
            let v = core::ptr::read_volatile(&raw const DATA_PAD[0]);
            core::ptr::write_volatile(&raw mut DATA_PAD[0], v);
        }
    }
    if dst as usize == src as usize || n == 0 {
        return;
    }
    if (dst as usize) < (src as usize) || (dst as usize) >= (src as usize).wrapping_add(n) {
        while core::hint::black_box(n) >= 8 {
            unsafe {
                let v = core::ptr::read_unaligned(src as *const u64);
                core::ptr::write_unaligned(dst as *mut u64, v);
                src = src.add(8);
                dst = dst.add(8);
            }
            n -= 8;
        }
        while core::hint::black_box(n) > 0 {
            unsafe {
                *dst = *src;
                src = src.add(1);
                dst = dst.add(1);
            }
            n -= 1;
        }
    } else {
        unsafe {
            src = src.add(n);
            dst = dst.add(n);
        }
        while core::hint::black_box(n) >= 8 {
            n -= 8;
            unsafe {
                src = src.sub(8);
                dst = dst.sub(8);
                let v = core::ptr::read_unaligned(src as *const u64);
                core::ptr::write_unaligned(dst as *mut u64, v);
            }
        }
        while core::hint::black_box(n) > 0 {
            n -= 1;
            unsafe {
                src = src.sub(1);
                dst = dst.sub(1);
                *dst = *src;
            }
        }
    }
}
