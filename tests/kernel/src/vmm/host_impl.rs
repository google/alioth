// Ring-0 implementations of `VmmHostCore` (`MotorHvCore`) and `VmmCoreBridge` (`MotorCoreBridge`),
// plus `#![no_std]` Wasmtime host-import registration with tiny (<128 B) stack frames (ABI v2).

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;
use core::mem::size_of;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use vmm_core::host::abi::{
    spin_lock, spin_unlock, BridgeShm, CoreToIoEntry, IoToCoreEntry, ShmBootInfo,
    ShmDeviceMsixRouting, ShmVirtioDeviceSpec, ShmVirtioQueueConfig, ARCH_X86_64,
    CORE_MSG_SHUTDOWN, IRQCHIP_MSI_ONLY, MAX_QUEUES_PER_DEV, MAX_VIRTIO_DEVS,
};
use vmm_core::host::{
    DoorbellSpec, GpaMapFlags, HostCaps, HvArchFeature, HvArchHeader, HvError, HvResult,
    IommuDomainFlags, IommuDomainId, IommuInvalidation, IommuProt, IommuStage1Config, IoSpace,
    MemAllocFlags, MemObjId, PayloadKind, PciBarInfo, PciDevId, RegEntry, VcpuConfig,
    VcpuConfigAbi, VcpuId, VmmCoreBridge, VmmHostCore,
};
use wasmtime::{Caller, Linker, SharedMemory};
use zerocopy::{AsBytes, FromBytes};

use crate::mm::user::PinnedUserPage;
use crate::mm::PAGE_SIZE_SMALL;
use crate::uspace::SysObject;
use crate::util::SpinLock;

use super::arch::{ArchSharedTables, ArchVcpu};
use super::blob_cache::CachedPayload;
use super::doorbell::DoorbellTable;
use super::lapic::{IpiAction, VcpuLapic};
use super::pci_host::PciHostManager;
use super::pvclock::PvClockState;
use super::stage2::{LazySharedRam, Stage2Mmu};
use super::ShmKernelMapping;

pub const MAX_VM_VCPUS: usize = 64;

pub struct VcpuSlot {
    pub vcpu_id: u32,
    pub arch: SpinLock<ArchVcpu>,
    pub lapic: VcpuLapic,
}

impl VcpuSlot {
    pub fn new(vcpu_id: u32, shared: &ArchSharedTables, npt_root_pa: u64) -> HvResult<Self> {
        Ok(Self {
            vcpu_id,
            arch: SpinLock::new(ArchVcpu::new(shared, npt_root_pa)?),
            lapic: VcpuLapic::new(vcpu_id),
        })
    }
}

pub struct MotorHvCore {
    pub pci: PciHostManager,
    pub arch_tables: ArchSharedTables,
    pub stage2: Stage2Mmu,
    pub doorbells: DoorbellTable,
    pub pvclock: PvClockState,
    pub vcpus: SpinLock<Vec<Arc<VcpuSlot>>>,
    vcpu_ptrs: Box<[AtomicUsize; MAX_VM_VCPUS]>,
    vcpu_count: AtomicU32,
    pub vm_obj: SpinLock<Weak<SysObject>>,
    pub shutting_down: AtomicBool,
}

impl Drop for MotorHvCore {
    fn drop(&mut self) {
        self.pci.teardown_all(&self.stage2);
    }
}

impl MotorHvCore {
    pub fn new(shared_ram: LazySharedRam, shm_ptr: u64) -> HvResult<Self> {
        let arch_tables = ArchSharedTables::new()?;
        let stage2 = Stage2Mmu::new(shared_ram, shm_ptr, arch_tables.stage2_format())?;
        let vcpu_ptrs: Box<[AtomicUsize; MAX_VM_VCPUS]> = (0..MAX_VM_VCPUS)
            .map(|_| AtomicUsize::new(0))
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        Ok(Self {
            pci: PciHostManager::new(),
            arch_tables,
            stage2,
            doorbells: DoorbellTable::new(),
            pvclock: PvClockState::new(),
            vcpus: SpinLock::new(Vec::new()),
            vcpu_ptrs,
            vcpu_count: AtomicU32::new(0),
            vm_obj: SpinLock::new(Weak::new()),
            shutting_down: AtomicBool::new(false),
        })
    }

    pub fn set_vm_obj(&self, obj: &Arc<SysObject>) {
        *self.vm_obj.lock(line!()) = Arc::downgrade(obj);
    }

    pub fn wake_vm_obj(&self) {
        let weak = self.vm_obj.lock(line!()).clone();
        if let Some(obj) = weak.upgrade() {
            obj.wake(false);
        }
    }

    pub fn get_or_create_vcpu(&self, id: VcpuId) -> HvResult<Arc<VcpuSlot>> {
        let idx = id as usize;
        if idx >= MAX_VM_VCPUS {
            return Err(HvError::InvalidParam);
        }
        let npt_root = self.stage2.root_phys();
        let mut vcpus = self.vcpus.lock(line!());
        while vcpus.len() <= idx {
            let next_id = vcpus.len() as u32;
            let slot = Arc::new(VcpuSlot::new(next_id, &self.arch_tables, npt_root)?);
            let raw_ptr = Arc::as_ptr(&slot) as usize;
            vcpus.push(slot);
            self.vcpu_ptrs[next_id as usize].store(raw_ptr, Ordering::Release);
            self.vcpu_count.store(next_id + 1, Ordering::Release);
        }
        Ok(vcpus[idx].clone())
    }

    pub fn get_vcpu(&self, id: VcpuId) -> Option<Arc<VcpuSlot>> {
        self.vcpus.lock(line!()).get(id as usize).cloned()
    }

    pub fn dispatch_ipi(&self, sender_id: u32, action: IpiAction) {
        if matches!(action, IpiAction::None) {
            return;
        }
        let vcpus: Vec<Arc<VcpuSlot>> = self.vcpus.lock(line!()).clone();
        let targets = |target_id: u32, dest: u32, shorthand: u8| -> bool {
            match shorthand {
                0b00 => dest == 0xffff_ffff || dest == target_id,
                0b01 => target_id == sender_id,
                0b10 => true,
                0b11 => target_id != sender_id,
                _ => false,
            }
        };

        match action {
            IpiAction::None => {}
            IpiAction::Fixed {
                dest,
                shorthand,
                vector,
            } => {
                for slot in &vcpus {
                    if targets(slot.vcpu_id, dest, shorthand) {
                        slot.lapic.set_irr(vector);
                    }
                }
            }
            IpiAction::Init { dest, shorthand } => {
                for slot in &vcpus {
                    if targets(slot.vcpu_id, dest, shorthand) {
                        slot.lapic.receive_init();
                    }
                }
            }
            IpiAction::Sipi {
                dest,
                shorthand,
                start_page,
            } => {
                for slot in &vcpus {
                    if targets(slot.vcpu_id, dest, shorthand) {
                        slot.lapic.receive_sipi(start_page);
                    }
                }
            }
        }
    }

    pub fn signal_shutdown(&self) {
        if !self.shutting_down.swap(true, Ordering::AcqRel) {
            let vcpus: Vec<Arc<VcpuSlot>> = self.vcpus.lock(line!()).clone();
            for slot in &vcpus {
                slot.lapic.kick();
            }
            self.wake_vm_obj();
        }
    }

    /// Lock-free, allocation-free MSI delivery invoked from Ring-0 hardware ISRs (`IF == 0`).
    pub fn inject_msi_from_irq(&self, addr: u64, data: u32) -> bool {
        let vector = (data & 0xff) as u8;
        if vector < 16 {
            return false;
        }
        let dest_mode_logical = ((addr >> 2) & 1) != 0;
        let dest = (((addr >> 32) as u32) << 8) | (((addr >> 12) & 0xff) as u32);
        let count = (self.vcpu_count.load(Ordering::Acquire) as usize).min(MAX_VM_VCPUS);
        let mut woke = false;

        for idx in 0..count {
            let raw = self.vcpu_ptrs[idx].load(Ordering::Acquire);
            if raw == 0 {
                continue;
            }
            let slot = unsafe { &*(raw as *const VcpuSlot) };
            let id = slot.vcpu_id;
            let matched = if !dest_mode_logical {
                dest == 0xff || dest == 0xffff_ffff || dest == id
            } else {
                let cluster = dest >> 16;
                let logical_mask = dest & 0xffff;
                if cluster == 0 && (dest & !0xff) == 0 {
                    (logical_mask & (1u32 << (id & 0xf))) != 0
                } else {
                    cluster == (id >> 4) && (logical_mask & (1u32 << (id & 0xf))) != 0
                }
            };
            if matched && slot.lapic.set_irr_from_irq(vector) {
                woke = true;
            }
        }
        woke
    }
}

fn push_cpuid(
    out: &mut Vec<HvArchFeature>,
    func: u32,
    index: Option<u32>,
    eax: u32,
    ebx: u32,
    ecx: u32,
    edx: u32,
) {
    out.push(HvArchFeature::from_x86_cpuid(
        func, index, eax, ebx, ecx, edx,
    ));
}

impl VmmHostCore for MotorHvCore {
    fn caps(&self) -> HostCaps {
        if super::iommu::system_iommu().is_some() {
            HostCaps::DOORBELLS | HostCaps::STAGE2_IOMMU
        } else {
            HostCaps::DOORBELLS
        }
    }

    fn arch_caps(&self, out_hdr: &mut HvArchHeader, dst: &mut [HvArchFeature]) -> HvResult<usize> {
        let mut leaves = Vec::with_capacity(32);

        let l0 = core::arch::x86_64::__cpuid(0x0);
        push_cpuid(
            &mut leaves,
            0x0,
            None,
            l0.eax.min(0xd),
            l0.ebx,
            l0.ecx,
            l0.edx,
        );

        let l1 = core::arch::x86_64::__cpuid(0x1);
        // Mask out VMX (5), SMX (6), MONITOR (3), PDCM (15), PCID (17), DCA (18);
        // advertise X2APIC (21), TSC_DEADLINE (24), XSAVE (26), OSXSAVE (27), HYPERVISOR (31).
        let ecx1_keep = (l1.ecx
            & !((1 << 3) | (1 << 5) | (1 << 6) | (1 << 15) | (1 << 17) | (1 << 18)))
            | (1 << 21)
            | (1 << 24)
            | (1 << 31);
        let edx1_keep = l1.edx & !((1 << 7) | (1 << 14) | (1 << 21) | (1 << 22));
        push_cpuid(&mut leaves, 0x1, None, l1.eax, l1.ebx, ecx1_keep, edx1_keep);

        for basic in [0x2u32, 0x4, 0x6] {
            if l0.eax >= basic {
                if basic == 0x4 {
                    for sub in 0..8u32 {
                        let r = core::arch::x86_64::__cpuid_count(0x4, sub);
                        if sub > 0 && (r.eax & 0x1f) == 0 {
                            break;
                        }
                        push_cpuid(&mut leaves, 0x4, Some(sub), r.eax, r.ebx, r.ecx, r.edx);
                    }
                } else {
                    let r = core::arch::x86_64::__cpuid_count(basic, 0);
                    push_cpuid(&mut leaves, basic, None, r.eax, r.ebx, r.ecx, r.edx);
                }
            }
        }

        if l0.eax >= 0x7 {
            let l7 = core::arch::x86_64::__cpuid_count(0x7, 0);
            // Keep FSGSBASE (0), BMI1 (3), AVX2 (5), SMEP (7), BMI2 (8), ERMS (9),
            // RDSEED (18), ADX (19), SMAP (20), CLFLUSHOPT (23), CLWB (24), SHA (29).
            // Omit INVPCID (10) to match PCID masked out in leaf 0x1 ECX.
            let ebx7_allow = (1 << 0)
                | (1 << 3)
                | (1 << 5)
                | (1 << 7)
                | (1 << 8)
                | (1 << 9)
                | (1 << 18)
                | (1 << 19)
                | (1 << 20)
                | (1 << 23)
                | (1 << 24)
                | (1 << 29);
            push_cpuid(&mut leaves, 0x7, Some(0), 0, l7.ebx & ebx7_allow, 0, 0);
        }

        // Topology leaf 0xb (subleaves 0 and 1)
        push_cpuid(&mut leaves, 0xb, Some(0), 1, 1, 0x0100, 0);
        push_cpuid(&mut leaves, 0xb, Some(1), 4, 2, 0x0201, 0);

        // XSAVE leaf 0xd clamped to X87 | SSE | AVX (0x7, 832 bytes) matching Motor OS XCR0
        if l0.eax >= 0xd {
            let d0 = core::arch::x86_64::__cpuid_count(0xd, 0);
            let xcr0_mask = d0.eax & 0x7;
            let max_sz = if (xcr0_mask & 0x4) != 0 { 832 } else { 576 };
            push_cpuid(&mut leaves, 0xd, Some(0), xcr0_mask, max_sz, max_sz, 0);
            let d1 = core::arch::x86_64::__cpuid_count(0xd, 1);
            // Keep XSAVEOPT (0) + XSAVE_COMPACT (1), mask XSAVES (3)
            push_cpuid(&mut leaves, 0xd, Some(1), d1.eax & 0x3, max_sz, 0, 0);
            if (xcr0_mask & 0x4) != 0 {
                let d2 = core::arch::x86_64::__cpuid_count(0xd, 2);
                push_cpuid(&mut leaves, 0xd, Some(2), d2.eax, d2.ebx, d2.ecx, d2.edx);
            }
        }

        let tsc_khz = crate::arch::time::tsc_khz();
        // KVM paravirtual clock & timing leaves (`"KVMKVMKVM\0\0\0"`, max leaf `0x4000_0010`)
        push_cpuid(
            &mut leaves,
            0x4000_0000,
            None,
            0x4000_0010,
            0x4b4d_564b,
            0x564b_4d56,
            0x0000_004d,
        );
        // KVM_FEATURE_CLOCKSOURCE (0) | KVM_FEATURE_NOP_IO_DELAY (1)
        // | KVM_FEATURE_CLOCKSOURCE2 (3) | KVM_FEATURE_PV_EOI (6)
        // | KVM_FEATURE_CLOCKSOURCE_STABLE_BIT (24)
        push_cpuid(
            &mut leaves,
            0x4000_0001,
            None,
            (1 << 0) | (1 << 1) | (1 << 3) | (1 << 6) | (1 << 24),
            0,
            0,
            0,
        );
        // Paravirtual TSC kHz (EAX) & 1 GHz virtual LAPIC bus kHz (EBX = 1_000_000)
        push_cpuid(&mut leaves, 0x4000_0010, None, tsc_khz, 1_000_000, 0, 0);

        let ext0 = core::arch::x86_64::__cpuid(0x8000_0000);
        let max_ext = ext0.eax.min(0x8000_0008);
        push_cpuid(
            &mut leaves,
            0x8000_0000,
            None,
            max_ext,
            ext0.ebx,
            ext0.ecx,
            ext0.edx,
        );

        if max_ext >= 0x8000_0001 {
            let e1 = core::arch::x86_64::__cpuid(0x8000_0001);
            let ecx_e1_allow = (1 << 0)
                | (1 << 5)
                | (1 << 6)
                | (1 << 7)
                | (1 << 8)
                | (1 << 11)
                | (1 << 16)
                | (1 << 21);
            let ecx_e1 = e1.ecx & ecx_e1_allow;
            let edx_e1 = e1.edx & !((1 << 7) | (1 << 14));
            push_cpuid(
                &mut leaves,
                0x8000_0001,
                None,
                e1.eax,
                e1.ebx,
                ecx_e1,
                edx_e1,
            );
        }
        for brand in 0x8000_0002..=0x8000_0004 {
            if max_ext >= brand {
                let b = core::arch::x86_64::__cpuid(brand);
                push_cpuid(&mut leaves, brand, None, b.eax, b.ebx, b.ecx, b.edx);
            }
        }
        if max_ext >= 0x8000_0007 {
            let e7 = core::arch::x86_64::__cpuid(0x8000_0007);
            push_cpuid(&mut leaves, 0x8000_0007, None, 0, 0, 0, e7.edx & (1 << 8));
        }
        if max_ext >= 0x8000_0008 {
            let e8 = core::arch::x86_64::__cpuid(0x8000_0008);
            push_cpuid(&mut leaves, 0x8000_0008, None, e8.eax & 0xffff, 0, 0, 0);
        }

        let hw_ipa_bits = if max_ext >= 0x8000_0008 {
            (core::arch::x86_64::__cpuid(0x8000_0008).eax & 0xff).clamp(36, 48) as u8
        } else {
            48
        };
        *out_hdr = HvArchHeader {
            guest_arch: ARCH_X86_64,
            max_gpa_bits: hw_ipa_bits,
            irqchip_model: IRQCHIP_MSI_ONLY,
            _pad: 0,
            timer_freq_hz: (tsc_khz as u64) * 1000,
            gic_dist_gpa: 0,
            gic_redist_gpa: 0,
            gic_its_gpa: 0,
        };

        let n = leaves.len().min(dst.len());
        dst[..n].copy_from_slice(&leaves[..n]);
        Ok(n)
    }

    fn vcpu_configure(&self, vcpu: VcpuId, cfg: &VcpuConfig<'_>) -> HvResult<()> {
        let slot = self.get_or_create_vcpu(vcpu)?;
        let mut arch = slot.arch.lock(line!());
        arch.configure_vcpu(cfg)
    }

    fn vcpu_get_regs(&self, vcpu: VcpuId, regs: &mut [RegEntry]) -> HvResult<()> {
        let slot = self.get_or_create_vcpu(vcpu)?;
        let mut arch = slot.arch.lock(line!());
        arch.get_regs(&slot.lapic, regs)
    }

    fn vcpu_set_regs(&self, vcpu: VcpuId, regs: &[RegEntry]) -> HvResult<()> {
        let slot = self.get_or_create_vcpu(vcpu)?;
        let mut arch = slot.arch.lock(line!());
        arch.set_regs(&slot.lapic, regs)
    }

    fn vcpu_kick(&self, vcpu: VcpuId) -> HvResult<()> {
        if let Some(slot) = self.get_vcpu(vcpu) {
            slot.lapic.kick();
        }
        Ok(())
    }

    fn mem_alloc(&self, size: u64, flags: MemAllocFlags) -> HvResult<MemObjId> {
        self.stage2.mem_alloc(size, flags)
    }

    fn mem_free(&self, obj: MemObjId) -> HvResult<()> {
        self.stage2.mem_free(obj)
    }

    fn mem_read(&self, obj: MemObjId, offset: u64, dst: &mut [u8]) -> HvResult<()> {
        self.stage2.mem_read(obj, offset, dst)
    }

    fn mem_write(&self, obj: MemObjId, offset: u64, src: &[u8]) -> HvResult<()> {
        self.stage2.mem_write(obj, offset, src)
    }

    fn gpa_map(
        &self,
        gpa: u64,
        size: u64,
        obj: MemObjId,
        offset: u64,
        flags: GpaMapFlags,
    ) -> HvResult<()> {
        self.stage2.gpa_map(gpa, size, obj, offset, flags)
    }

    fn gpa_unmap(&self, gpa: u64, size: u64) -> HvResult<()> {
        self.stage2.gpa_unmap(gpa, size)
    }

    fn irq_inject_msi(&self, _source_id: u32, addr: u64, data: u32) -> HvResult<()> {
        let vector = (data & 0xff) as u8;
        if vector < 16 {
            return Ok(());
        }
        let dest_mode_logical = ((addr >> 2) & 1) != 0;
        let dest = (((addr >> 32) as u32) << 8) | (((addr >> 12) & 0xff) as u32);

        let vcpus: Vec<Arc<VcpuSlot>> = self.vcpus.lock(line!()).clone();
        for slot in &vcpus {
            let id = slot.vcpu_id;
            let matched = if !dest_mode_logical {
                dest == 0xff || dest == 0xffff_ffff || dest == id
            } else {
                let cluster = dest >> 16;
                let logical_mask = dest & 0xffff;
                if cluster == 0 && (dest & !0xff) == 0 {
                    (logical_mask & (1u32 << (id & 0xf))) != 0
                } else {
                    cluster == (id >> 4) && (logical_mask & (1u32 << (id & 0xf))) != 0
                }
            };
            if matched {
                slot.lapic.set_irr(vector);
            }
        }
        Ok(())
    }

    fn irq_set_line(&self, _line: u32, _active: bool) -> HvResult<()> {
        Err(HvError::Unsupported)
    }

    fn doorbell_register(&self, spec: DoorbellSpec) -> HvResult<()> {
        self.doorbells.register(spec)
    }

    fn doorbell_unregister(&self, space: IoSpace, addr: u64, size: u8) -> HvResult<()> {
        self.doorbells.unregister(space, addr, size)
    }

    fn iommu_domain_create(&self, flags: IommuDomainFlags) -> HvResult<IommuDomainId> {
        self.pci.iommu_domain_create(&self.stage2, flags)
    }

    fn iommu_domain_free(&self, dom: IommuDomainId) -> HvResult<()> {
        self.pci.iommu_domain_free(&self.stage2, dom)
    }

    fn iommu_map(
        &self,
        dom: IommuDomainId,
        iova: u64,
        size: u64,
        gpa: u64,
        prot: IommuProt,
    ) -> HvResult<()> {
        self.pci.iommu_map(&self.stage2, dom, iova, size, gpa, prot)
    }

    fn iommu_unmap(&self, dom: IommuDomainId, iova: u64, size: u64) -> HvResult<()> {
        self.pci.iommu_unmap(dom, iova, size)
    }

    fn iommu_bind_stage1(&self, _dom: IommuDomainId, _cfg: &IommuStage1Config) -> HvResult<()> {
        Err(HvError::Unsupported)
    }

    fn iommu_invalidate(&self, _dom: IommuDomainId, _inv: &IommuInvalidation) -> HvResult<()> {
        Err(HvError::Unsupported)
    }

    fn pci_attach(&self, host_bdf: u16, iommu_dom: IommuDomainId) -> HvResult<PciDevId> {
        self.pci.attach(&self.stage2, host_bdf, iommu_dom)
    }

    fn pci_detach(&self, dev: PciDevId) -> HvResult<()> {
        self.pci.detach(&self.stage2, dev)
    }

    fn pci_set_iommu_domain(&self, dev: PciDevId, iommu_dom: IommuDomainId) -> HvResult<()> {
        self.pci.set_iommu_domain(&self.stage2, dev, iommu_dom)
    }

    fn pci_reset(&self, dev: PciDevId) -> HvResult<()> {
        self.pci.reset(dev)
    }

    fn pci_read_config(&self, dev: PciDevId, offset: u16, size: u8) -> HvResult<u32> {
        self.pci.read_config(dev, offset, size)
    }

    fn pci_write_config(&self, dev: PciDevId, offset: u16, size: u8, val: u32) -> HvResult<()> {
        self.pci.write_config(dev, offset, size, val)
    }

    fn pci_bar_info(&self, dev: PciDevId, bar_idx: u8) -> HvResult<PciBarInfo> {
        self.pci.bar_info(dev, bar_idx)
    }

    fn pci_bar_read(&self, dev: PciDevId, bar_idx: u8, offset: u64, size: u8) -> HvResult<u64> {
        self.pci.bar_read(dev, bar_idx, offset, size)
    }

    fn pci_bar_write(
        &self,
        dev: PciDevId,
        bar_idx: u8,
        offset: u64,
        size: u8,
        val: u64,
    ) -> HvResult<()> {
        self.pci.bar_write(dev, bar_idx, offset, size, val)
    }

    fn pci_configure_msix(
        &self,
        dev: PciDevId,
        entry_idx: u16,
        guest_msi: Option<(u64, u32)>,
    ) -> HvResult<()> {
        self.pci.configure_msix(dev, entry_idx, guest_msi)
    }
}

pub enum PayloadSource {
    Empty,
    Pinned(Vec<PinnedUserPage>),
    Cached(Arc<CachedPayload>),
}

pub struct MotorCoreBridge {
    pub shm_ptr: u64,
    _shm_mapping: Arc<ShmKernelMapping>,
    payload: SpinLock<PayloadSource>,
    payload_len: u64,
    ctrl_rx: SpinLock<VecDeque<IoToCoreEntry>>,
    hv: Arc<MotorHvCore>,
}

impl MotorCoreBridge {
    pub(crate) fn new(
        shm_mapping: Arc<ShmKernelMapping>,
        payload: PayloadSource,
        payload_len: u64,
        hv: Arc<MotorHvCore>,
    ) -> Self {
        let shm_ptr = shm_mapping.ptr();
        Self {
            shm_ptr,
            _shm_mapping: shm_mapping,
            payload: SpinLock::new(payload),
            payload_len,
            ctrl_rx: SpinLock::new(VecDeque::new()),
            hv,
        }
    }

    /// Drops pinned/cached boot payload references once `vmm_init` has loaded guest RAM.
    pub fn release_payload(&self) {
        *self.payload.lock(line!()) = PayloadSource::Empty;
    }

    pub fn push_ctrl_rx(&self, entry: IoToCoreEntry) {
        self.ctrl_rx.lock(line!()).push_back(entry);
    }
}

impl VmmCoreBridge for MotorCoreBridge {
    fn boot_info(
        &self,
        out_info: &mut ShmBootInfo,
        out_devs: &mut [ShmVirtioDeviceSpec],
    ) -> HvResult<usize> {
        let shm = unsafe { &*(self.shm_ptr as usize as *const BridgeShm) };
        if shm.config_ready.load(Ordering::Acquire) == 0 {
            return Err(HvError::WouldBlock);
        }
        *out_info = shm.boot_info;
        let total = (out_info.num_virtio_devs as usize).min(MAX_VIRTIO_DEVS);
        let count = total.min(out_devs.len());
        out_devs[..count].copy_from_slice(&shm.virtio_devs[..count]);
        Ok(count)
    }

    fn read_payload(&self, kind: PayloadKind, offset: u64, mut dst: &mut [u8]) -> HvResult<usize> {
        let shm = unsafe { &*(self.shm_ptr as usize as *const BridgeShm) };
        let kernel_size = shm.boot_info.kernel_size;
        let initramfs_size = shm.boot_info.initramfs_size;
        let (base_off, kind_len) = match kind {
            PayloadKind::Kernel => (0u64, kernel_size),
            PayloadKind::Initramfs => (kernel_size, initramfs_size),
            PayloadKind::Firmware => return Ok(0),
        };
        if offset >= kind_len || dst.is_empty() {
            return Ok(0);
        }
        let avail = (kind_len - offset).min(dst.len() as u64) as usize;
        let mut cur = base_off.checked_add(offset).ok_or(HvError::InvalidParam)?;
        if cur
            .checked_add(avail as u64)
            .is_none_or(|end| end > self.payload_len)
        {
            return Err(HvError::InvalidParam);
        }

        dst = &mut dst[..avail];
        let payload = self.payload.lock(line!());
        match &*payload {
            PayloadSource::Cached(cached) => {
                let n = cached.read_at(cur as usize, dst);
                if n != avail {
                    return Err(HvError::InvalidParam);
                }
                Ok(n)
            }
            PayloadSource::Pinned(pages) => {
                let mut total_read = 0usize;
                while !dst.is_empty() {
                    let page_idx = (cur >> 12) as usize;
                    let page_off = (cur & (PAGE_SIZE_SMALL - 1)) as usize;
                    let chunk = ((PAGE_SIZE_SMALL as usize) - page_off).min(dst.len());
                    let Some(page) = pages.get(page_idx) else {
                        return Err(HvError::InvalidParam);
                    };
                    let src = (page.kernel_addr() as usize + page_off) as *const u8;
                    unsafe {
                        core::ptr::copy_nonoverlapping(src, dst.as_mut_ptr(), chunk);
                    }
                    cur += chunk as u64;
                    total_read += chunk;
                    dst = &mut dst[chunk..];
                }
                Ok(total_read)
            }
            PayloadSource::Empty => Err(HvError::InvalidParam),
        }
    }

    fn configure_device_queues(&self, dev: u32, queues: &[ShmVirtioQueueConfig]) -> HvResult<()> {
        let dev_idx = dev as usize;
        if dev_idx >= MAX_VIRTIO_DEVS || queues.len() > MAX_QUEUES_PER_DEV {
            return Err(HvError::InvalidParam);
        }
        let shm = self.shm_ptr as usize as *mut BridgeShm;
        unsafe {
            for (i, slot) in (*shm).device_queues[dev_idx].iter_mut().enumerate() {
                *slot = queues.get(i).copied().unwrap_or_default();
            }
        }
        Ok(())
    }

    fn update_irq_route(&self, dev: u32, routing: &ShmDeviceMsixRouting) -> HvResult<()> {
        let dev_idx = dev as usize;
        if dev_idx >= MAX_VIRTIO_DEVS {
            return Err(HvError::InvalidParam);
        }
        let shm = self.shm_ptr as usize as *mut BridgeShm;
        let lock = unsafe { &(*shm).msix_lock };
        spin_lock(lock);
        unsafe {
            (*shm).msix_routing[dev_idx] = *routing;
        }
        spin_unlock(lock);
        Ok(())
    }

    fn send_io_cmd(&self, entry: &CoreToIoEntry) -> HvResult<()> {
        let shm = self.shm_ptr as usize as *mut BridgeShm;
        if entry.msg_type == CORE_MSG_SHUTDOWN {
            unsafe {
                (*shm).shutdown_requested.store(1, Ordering::Release);
                let _ = BridgeShm::push_core_to_io(shm, *entry);
            }
            self.hv.signal_shutdown();
            return Ok(());
        }
        if unsafe { BridgeShm::push_core_to_io(shm, *entry) } {
            self.hv.wake_vm_obj();
        }
        Ok(())
    }

    fn recv_io_cmd(&self, out: &mut IoToCoreEntry) -> HvResult<bool> {
        if let Some(entry) = self.ctrl_rx.lock(line!()).pop_front() {
            *out = entry;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

// ============================================================================
// `#![no_std]` Wasmtime Import Wrappers (Heap-Allocated Scratch for Small Stack)
// ============================================================================

pub struct CoreHvWasmCtx<H: VmmHostCore + ?Sized> {
    pub host: Arc<H>,
    pub memory: SharedMemory,
}

impl<H: VmmHostCore + ?Sized> CoreHvWasmCtx<H> {
    pub fn new(host: Arc<H>, memory: SharedMemory) -> Self {
        Self { host, memory }
    }
}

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
        core::ptr::copy_nonoverlapping(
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
        core::ptr::copy_nonoverlapping(
            src.as_ptr(),
            mem.data().as_ptr().add(start) as *mut u8,
            src.len(),
        );
    }
    Ok(())
}

#[inline]
fn read_struct<T: FromBytes + AsBytes + Copy>(mem: &SharedMemory, ptr: u32) -> HvResult<T> {
    let mut val = unsafe { core::mem::zeroed::<T>() };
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
            let mut hdr = Box::new(HvArchHeader::default());
            let cap = (max_feats as usize).min(256);
            let mut buf = vec![HvArchFeature::default(); cap];
            let count = match ctx.host.arch_caps(&mut hdr, &mut buf) {
                Ok(n) => n.min(cap),
                Err(e) => return e.code(),
            };
            if let Err(e) = write_struct(&ctx.memory, hdr_out_ptr, &*hdr) {
                return e.code();
            }
            if count > 0 {
                if let Err(e) = write_slice(&ctx.memory, feats_out_ptr, &buf[..count]) {
                    return e.code();
                }
            }
            count as i32
        },
    )?;

    linker.func_wrap(
        "vmm",
        "vcpu_configure",
        move |mut caller: Caller<'_, T>, vcpu: u32, cfg_ptr: u32| -> i32 {
            let ctx = get_ctx(caller.data_mut());
            let abi = match read_struct::<VcpuConfigAbi>(&ctx.memory, cfg_ptr) {
                Ok(a) => a,
                Err(e) => return e.code(),
            };
            let n = abi.features_len as usize;
            if n > 256 {
                return HvError::InvalidParam.code();
            }
            let mut feats = vec![HvArchFeature::default(); n];
            if n > 0 {
                if let Err(e) = read_slice(&ctx.memory, abi.features_ptr, &mut feats) {
                    return e.code();
                }
            }
            let cfg = VcpuConfig {
                guest_arch: abi.guest_arch,
                flags: abi.flags,
                cpu_hw_id: abi.cpu_hw_id,
                features: &feats,
            };
            unit_rc(ctx.host.vcpu_configure(vcpu, &cfg))
        },
    )?;

    linker.func_wrap(
        "vmm",
        "vcpu_get_regs",
        move |mut caller: Caller<'_, T>, vcpu: u32, regs_ptr: u32, regs_len: u32| -> i32 {
            let ctx = get_ctx(caller.data_mut());
            let n = regs_len as usize;
            if n > 64 {
                return HvError::InvalidParam.code();
            }
            let mut regs = vec![RegEntry::default(); n];
            if let Err(e) = read_slice(&ctx.memory, regs_ptr, &mut regs) {
                return e.code();
            }
            if let Err(e) = ctx.host.vcpu_get_regs(vcpu, &mut regs) {
                return e.code();
            }
            unit_rc(write_slice(&ctx.memory, regs_ptr, &regs))
        },
    )?;

    linker.func_wrap(
        "vmm",
        "vcpu_set_regs",
        move |mut caller: Caller<'_, T>, vcpu: u32, regs_ptr: u32, regs_len: u32| -> i32 {
            let ctx = get_ctx(caller.data_mut());
            let n = regs_len as usize;
            if n > 64 {
                return HvError::InvalidParam.code();
            }
            let mut regs = vec![RegEntry::default(); n];
            if let Err(e) = read_slice(&ctx.memory, regs_ptr, &mut regs) {
                return e.code();
            }
            unit_rc(ctx.host.vcpu_set_regs(vcpu, &regs))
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
                core::slice::from_raw_parts_mut(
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
                core::slice::from_raw_parts(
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
        move |mut caller: Caller<'_, T>, src_id: u32, addr: u64, data: u32| -> i32 {
            unit_rc(
                get_ctx(caller.data_mut())
                    .host
                    .irq_inject_msi(src_id, addr, data),
            )
        },
    )?;

    linker.func_wrap(
        "vmm",
        "irq_set_line",
        move |mut caller: Caller<'_, T>, line: u32, active: u32| -> i32 {
            unit_rc(
                get_ctx(caller.data_mut())
                    .host
                    .irq_set_line(line, active != 0),
            )
        },
    )?;

    linker.func_wrap(
        "vmm",
        "doorbell_register",
        move |mut caller: Caller<'_, T>, spec_ptr: u32| -> i32 {
            let ctx = get_ctx(caller.data_mut());
            let mut spec = Box::new(DoorbellSpec::default());
            if let Err(e) = read_bytes(&ctx.memory, spec_ptr, spec.as_bytes_mut()) {
                return e.code();
            }
            if let Err(e) = spec.io_space() {
                return e.code();
            }
            unit_rc(ctx.host.doorbell_register(*spec))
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
        move |mut caller: Caller<'_, T>, dom: u32, inv_ptr: u32| -> i32 {
            let ctx = get_ctx(caller.data_mut());
            let inv = match read_struct::<IommuInvalidation>(&ctx.memory, inv_ptr) {
                Ok(i) => i,
                Err(e) => return e.code(),
            };
            unit_rc(ctx.host.iommu_invalidate(dom, &inv))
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
            let mut info = Box::new(ShmBootInfo::default());
            let cap = (max_devs as usize).min(MAX_VIRTIO_DEVS);
            let mut devs = vec![ShmVirtioDeviceSpec::default(); cap];
            let count = match ctx.bridge.boot_info(&mut info, &mut devs) {
                Ok(n) => n.min(cap),
                Err(e) => return e.code(),
            };
            if let Err(e) = write_struct(&ctx.memory, boot_info_out_ptr, &*info) {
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
                core::slice::from_raw_parts_mut(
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
            let mut queues = vec![ShmVirtioQueueConfig::default(); n];
            if let Err(e) = read_slice(&ctx.memory, queues_ptr, &mut queues) {
                return e.code();
            }
            unit_rc(ctx.bridge.configure_device_queues(dev, &queues))
        },
    )?;

    linker.func_wrap(
        "vmm",
        "io_update_irq_route",
        move |mut caller: Caller<'_, T>, dev: u32, routing_ptr: u32| -> i32 {
            let ctx = get_ctx(caller.data_mut());
            let mut routing = Box::new(ShmDeviceMsixRouting::default());
            if let Err(e) = read_bytes(&ctx.memory, routing_ptr, routing.as_bytes_mut()) {
                return e.code();
            }
            unit_rc(ctx.bridge.update_irq_route(dev, &routing))
        },
    )?;

    linker.func_wrap(
        "vmm",
        "io_send_cmd",
        move |mut caller: Caller<'_, T>, entry_ptr: u32| -> i32 {
            let ctx = get_ctx(caller.data_mut());
            let mut entry = Box::new(CoreToIoEntry::default());
            if let Err(e) = read_bytes(&ctx.memory, entry_ptr, entry.as_bytes_mut()) {
                return e.code();
            }
            unit_rc(ctx.bridge.send_io_cmd(&entry))
        },
    )?;

    linker.func_wrap(
        "vmm",
        "io_recv_cmd",
        move |mut caller: Caller<'_, T>, entry_out_ptr: u32| -> i32 {
            let ctx = get_ctx(caller.data_mut());
            let mut out = Box::new(IoToCoreEntry::default());
            let got = match ctx.bridge.recv_io_cmd(&mut out) {
                Ok(g) => g,
                Err(e) => return e.code(),
            };
            if got {
                if let Err(e) = write_struct(&ctx.memory, entry_out_ptr, &*out) {
                    return e.code();
                }
            }
            i32::from(got)
        },
    )?;

    Ok(())
}
