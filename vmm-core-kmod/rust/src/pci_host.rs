// SPDX-License-Identifier: GPL-2.0
// Ring-0 PCI device passthrough, Linux IOMMU domain isolation (`virtio-iommu` / AMD-Vi / VT-d),
// Stage-2 UC BAR MMIO registration, and direct hardirq MSI-X -> guest vLAPIC injection.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicUsize, Ordering};

use vmm_core::host::abi::{IOMMU_DOM_NONE, MAX_PASSTHROUGH_DEVS};
use vmm_core::host::{
    HvError, HvResult, IommuDomainFlags, IommuDomainId, IommuProt, PciBarInfo, PciBarKind,
    PciDevId,
};

use crate::host_impl::LinuxHvCore;
use crate::kapi::{
    airlock_kapi_iommu_alloc_for_bdf, airlock_kapi_iommu_free, airlock_kapi_iommu_map,
    airlock_kapi_iommu_unmap, airlock_kapi_pci_bar_io, airlock_kapi_pci_close,
    airlock_kapi_pci_configure_msix, airlock_kapi_pci_open, airlock_kapi_pci_read_config,
    airlock_kapi_pci_reset, airlock_kapi_pci_set_iommu, airlock_kapi_pci_write_config,
    try_vec_none, try_vec_with_capacity, AirlockIommuCtx, AirlockKapiBarDesc, AirlockPciDev,
    KernelMutex, LockClass,
};
use crate::stage2::{Stage2IommuOps, Stage2Mmu};

const MAX_IOMMU_DOMAINS: usize = 64;

fn errno_to_hv(rc: i32) -> HvError {
    match rc {
        -12 | -28 => HvError::NoMemory,     // -ENOMEM, -ENOSPC
        -95 | -38 => HvError::Unsupported,  // -EOPNOTSUPP, -ENOSYS
        -5 => HvError::HardwareFault,       // -EIO
        _ => HvError::InvalidParam,
    }
}

struct LinuxIommuDomain {
    raw: *mut AirlockIommuCtx,
}

unsafe impl Send for LinuxIommuDomain {}
unsafe impl Sync for LinuxIommuDomain {}

impl LinuxIommuDomain {
    fn alloc_for_bdf(bdf: u16) -> HvResult<Arc<Self>> {
        let mut raw = null_mut();
        let rc = unsafe { airlock_kapi_iommu_alloc_for_bdf(bdf, &mut raw) };
        if rc < 0 || raw.is_null() {
            return Err(errno_to_hv(rc));
        }
        Ok(Arc::new(Self { raw }))
    }
}

impl Stage2IommuOps for LinuxIommuDomain {
    fn map_dma(&self, iova: u64, hpa: u64, size: u64, prot: IommuProt) -> HvResult<()> {
        let readable = prot.contains(IommuProt::READ);
        let writable = prot.contains(IommuProt::WRITE);
        let rc = unsafe { airlock_kapi_iommu_map(self.raw, iova, hpa, size, readable, writable) };
        if rc < 0 {
            Err(errno_to_hv(rc))
        } else {
            Ok(())
        }
    }

    fn unmap_dma(&self, iova: u64, size: u64) {
        unsafe { airlock_kapi_iommu_unmap(self.raw, iova, size) };
    }
}

impl Drop for LinuxIommuDomain {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe { airlock_kapi_iommu_free(self.raw) };
            self.raw = null_mut();
        }
    }
}

#[derive(Clone, Copy)]
struct RecordedMapping {
    iova: u64,
    size: u64,
    gpa: u64,
    prot: IommuProt,
}

struct IommuDomainState {
    hw_dom: Option<Arc<LinuxIommuDomain>>,
    mappings: Vec<RecordedMapping>,
}

struct IommuDomainSlot {
    flags: IommuDomainFlags,
    state: KernelMutex<IommuDomainState>,
}

struct RawPciDevHandle {
    raw: *mut AirlockPciDev,
    bdf: u16,
    // Kept alive until after `airlock_kapi_pci_close` detaches the group from `domain`.
    iommu: KernelMutex<Arc<LinuxIommuDomain>>,
}

unsafe impl Send for RawPciDevHandle {}
unsafe impl Sync for RawPciDevHandle {}

impl Drop for RawPciDevHandle {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe { airlock_kapi_pci_close(self.raw) };
            self.raw = null_mut();
        }
    }
}

struct AttachedPciEntry {
    handle: Arc<RawPciDevHandle>,
    bars: [PciBarInfo; 6],
}

pub struct PciHostManager {
    self_hv: AtomicUsize,
    default_stage2_iommu: KernelMutex<Option<Arc<LinuxIommuDomain>>>,
    domains: KernelMutex<Vec<Option<Arc<IommuDomainSlot>>>>,
    devs: KernelMutex<Vec<Option<AttachedPciEntry>>>,
}

impl PciHostManager {
    pub fn new() -> HvResult<Self> {
        let dom_slots = try_vec_none(MAX_IOMMU_DOMAINS).map_err(|_| HvError::NoMemory)?;
        let dev_slots = try_vec_none(MAX_PASSTHROUGH_DEVS).map_err(|_| HvError::NoMemory)?;
        Ok(Self {
            self_hv: AtomicUsize::new(0),
            default_stage2_iommu: KernelMutex::new(LockClass::PciDefaultIommu, None)
                .map_err(|_| HvError::NoMemory)?,
            domains: KernelMutex::new(LockClass::PciDomains, dom_slots)
                .map_err(|_| HvError::NoMemory)?,
            devs: KernelMutex::new(LockClass::PciDevs, dev_slots)
                .map_err(|_| HvError::NoMemory)?,
        })
    }

    pub fn set_self_hv(&self, hv: &LinuxHvCore) {
        self.self_hv
            .store(hv as *const LinuxHvCore as usize, Ordering::Release);
    }

    pub fn iommu_domain_create(&self, flags: IommuDomainFlags) -> HvResult<IommuDomainId> {
        if flags.contains(IommuDomainFlags::NESTED_STAGE1) {
            return Err(HvError::Unsupported);
        }
        let slot = Arc::new(IommuDomainSlot {
            flags,
            state: KernelMutex::new(
                LockClass::IommuDomainState,
                IommuDomainState {
                    hw_dom: None,
                    mappings: Vec::new(),
                },
            )
            .map_err(|_| HvError::NoMemory)?,
        });
        let mut doms = self.domains.lock();
        let Some(id) = doms.iter().position(Option::is_none) else {
            return Err(HvError::NoMemory);
        };
        doms[id] = Some(slot);
        Ok(id as IommuDomainId)
    }

    pub fn iommu_domain_free(&self, stage2: &Stage2Mmu, dom: IommuDomainId) -> HvResult<()> {
        let idx = dom as usize;
        if idx >= MAX_IOMMU_DOMAINS {
            return Err(HvError::InvalidParam);
        }
        let slot = {
            let mut doms = self.domains.lock();
            doms[idx].take().ok_or(HvError::InvalidParam)?
        };
        if slot.flags.contains(IommuDomainFlags::STAGE2_SHARED) {
            stage2.clear_iommu_ops();
        }
        Ok(())
    }

    fn get_domain_slot(&self, dom: IommuDomainId) -> HvResult<Arc<IommuDomainSlot>> {
        let doms = self.domains.lock();
        doms.get(dom as usize)
            .and_then(Option::as_ref)
            .cloned()
            .ok_or(HvError::InvalidParam)
    }

    fn map_runs_into_hw(
        hw_dom: &LinuxIommuDomain,
        iova: u64,
        runs: &[(u64, u64)],
        prot: IommuProt,
    ) -> HvResult<()> {
        let mut cur_iova = iova;
        let mut mapped_len = 0u64;
        for &(hpa, len) in runs {
            if let Err(e) = hw_dom.map_dma(cur_iova, hpa, len, prot) {
                if mapped_len > 0 {
                    hw_dom.unmap_dma(iova, mapped_len);
                }
                return Err(e);
            }
            cur_iova += len;
            mapped_len += len;
        }
        Ok(())
    }

    pub fn iommu_map(
        &self,
        stage2: &Stage2Mmu,
        dom: IommuDomainId,
        iova: u64,
        size: u64,
        gpa: u64,
        prot: IommuProt,
    ) -> HvResult<()> {
        if size == 0 || (iova & 0xfff) != 0 || (size & 0xfff) != 0 || (gpa & 0xfff) != 0 {
            return Err(HvError::InvalidParam);
        }
        let iova_end = iova.checked_add(size).ok_or(HvError::InvalidParam)?;
        let slot = self.get_domain_slot(dom)?;
        if slot.flags.contains(IommuDomainFlags::STAGE2_SHARED) {
            return Err(HvError::InvalidParam);
        }
        let runs = stage2.collect_gpa_hpa_runs(gpa, size, prot.contains(IommuProt::WRITE))?;

        let mut st = slot.state.lock();
        for existing in &st.mappings {
            let ex_end = existing.iova + existing.size;
            if iova < ex_end && existing.iova < iova_end {
                return Err(HvError::InvalidParam);
            }
        }
        if let Some(hw_dom) = st.hw_dom.as_ref() {
            Self::map_runs_into_hw(hw_dom, iova, &runs, prot)?;
        }
        st.mappings.push(RecordedMapping {
            iova,
            size,
            gpa,
            prot,
        });
        Ok(())
    }

    pub fn iommu_unmap(&self, dom: IommuDomainId, iova: u64, size: u64) -> HvResult<()> {
        if size == 0 || (iova & 0xfff) != 0 || (size & 0xfff) != 0 {
            return Err(HvError::InvalidParam);
        }
        let iova_end = iova.checked_add(size).ok_or(HvError::InvalidParam)?;
        let slot = self.get_domain_slot(dom)?;
        if slot.flags.contains(IommuDomainFlags::STAGE2_SHARED) {
            return Err(HvError::InvalidParam);
        }
        let mut st = slot.state.lock();
        st.mappings.retain(|m| {
            let m_end = m.iova + m.size;
            !(iova < m_end && m.iova < iova_end)
        });
        if let Some(hw_dom) = st.hw_dom.as_ref() {
            hw_dom.unmap_dma(iova, size);
        }
        Ok(())
    }

    fn ensure_default_stage2_domain(
        &self,
        stage2: &Stage2Mmu,
        bdf: u16,
    ) -> HvResult<Arc<LinuxIommuDomain>> {
        if let Some(existing) = self.default_stage2_iommu.lock().clone() {
            return Ok(existing);
        }
        let dom = LinuxIommuDomain::alloc_for_bdf(bdf)?;
        let ops: Arc<dyn Stage2IommuOps> = dom.clone();
        stage2.bind_iommu_and_replay(ops)?;
        let mut guard = self.default_stage2_iommu.lock();
        if let Some(existing) = guard.as_ref() {
            return Ok(existing.clone());
        }
        *guard = Some(dom.clone());
        Ok(dom)
    }

    fn materialize_domain_for_bdf(
        &self,
        stage2: &Stage2Mmu,
        dom_id: IommuDomainId,
        bdf: u16,
    ) -> HvResult<Arc<LinuxIommuDomain>> {
        if dom_id == IOMMU_DOM_NONE {
            return self.ensure_default_stage2_domain(stage2, bdf);
        }
        let slot = self.get_domain_slot(dom_id)?;
        if let Some(hw) = slot.state.lock().hw_dom.clone() {
            return Ok(hw);
        }

        if slot.flags.contains(IommuDomainFlags::STAGE2_SHARED) {
            let hw = self.ensure_default_stage2_domain(stage2, bdf)?;
            let mut st = slot.state.lock();
            st.hw_dom = Some(hw.clone());
            return Ok(hw);
        }

        let hw = LinuxIommuDomain::alloc_for_bdf(bdf)?;
        let mut st = slot.state.lock();
        if let Some(existing) = st.hw_dom.as_ref() {
            return Ok(existing.clone());
        }
        let mut replayed: Vec<(u64, u64)> =
            try_vec_with_capacity(st.mappings.len()).map_err(|_| HvError::NoMemory)?;
        for m in &st.mappings {
            let runs = match stage2.collect_gpa_hpa_runs(
                m.gpa,
                m.size,
                m.prot.contains(IommuProt::WRITE),
            ) {
                Ok(r) => r,
                Err(e) => {
                    for (riova, rsz) in replayed {
                        hw.unmap_dma(riova, rsz);
                    }
                    return Err(e);
                }
            };
            if let Err(e) = Self::map_runs_into_hw(&hw, m.iova, &runs, m.prot) {
                for (riova, rsz) in replayed {
                    hw.unmap_dma(riova, rsz);
                }
                return Err(e);
            }
            replayed.push((m.iova, m.size));
        }
        st.hw_dom = Some(hw.clone());
        Ok(hw)
    }

    pub fn attach(
        &self,
        stage2: &Stage2Mmu,
        host_bdf: u16,
        iommu_dom: IommuDomainId,
    ) -> HvResult<PciDevId> {
        let hv_ptr = self.self_hv.load(Ordering::Acquire);
        if hv_ptr == 0 || host_bdf == 0 {
            return Err(HvError::InvalidParam);
        }

        let hw_dom = self.materialize_domain_for_bdf(stage2, iommu_dom, host_bdf)?;
        let hw_dom_raw = hw_dom.raw;
        let iommu = KernelMutex::new(LockClass::PciDevIommu, hw_dom)
            .map_err(|_| HvError::NoMemory)?;

        let mut raw_bars = [AirlockKapiBarDesc::default(); 6];
        let mut raw_dev = null_mut();
        let rc = unsafe {
            airlock_kapi_pci_open(
                host_bdf,
                hw_dom_raw,
                hv_ptr,
                raw_bars.as_mut_ptr(),
                &mut raw_dev,
            )
        };
        if rc < 0 || raw_dev.is_null() {
            return Err(errno_to_hv(rc));
        }

        let handle = Arc::new(RawPciDevHandle {
            raw: raw_dev,
            bdf: host_bdf,
            iommu,
        });

        let mut bars = [PciBarInfo::default(); 6];
        for i in 0..6 {
            let b = &raw_bars[i];
            match b.kind {
                1 => {
                    bars[i] = PciBarInfo::io(b.size);
                }
                2 | 3 => {
                    let mem_obj = if (b.phys_start & 0xfff) == 0
                        && (b.size & 0xfff) == 0
                        && b.size >= 4096
                    {
                        match stage2.register_pci_bar_obj(b.phys_start, b.size) {
                            Ok(id) => Some(id),
                            Err(e) => {
                                Self::cleanup_bar_objs(stage2, &bars);
                                return Err(e);
                            }
                        }
                    } else {
                        None
                    };
                    let kind = if b.kind == 3 {
                        PciBarKind::Mem64
                    } else {
                        PciBarKind::Mem32
                    };
                    bars[i] = PciBarInfo::mem(kind, b.prefetchable != 0, b.size, mem_obj);
                }
                _ => {}
            }
        }

        let mut devs = self.devs.lock();
        let Some(slot_id) = devs.iter().position(Option::is_none) else {
            drop(devs);
            Self::cleanup_bar_objs(stage2, &bars);
            return Err(HvError::NoMemory);
        };
        devs[slot_id] = Some(AttachedPciEntry { handle, bars });
        Ok(slot_id as PciDevId)
    }

    pub fn set_iommu_domain(
        &self,
        stage2: &Stage2Mmu,
        dev_id: PciDevId,
        iommu_dom: IommuDomainId,
    ) -> HvResult<()> {
        let handle = self.get_handle(dev_id)?;
        let new_hw_dom = self.materialize_domain_for_bdf(stage2, iommu_dom, handle.bdf)?;
        let rc = unsafe { airlock_kapi_pci_set_iommu(handle.raw, new_hw_dom.raw) };
        if rc < 0 {
            return Err(errno_to_hv(rc));
        }
        *handle.iommu.lock() = new_hw_dom;
        Ok(())
    }

    fn cleanup_bar_objs(stage2: &Stage2Mmu, bars: &[PciBarInfo; 6]) {
        for b in bars {
            if let Some(obj) = b.mem_obj_opt() {
                stage2.unregister_pci_bar_obj(obj);
            }
        }
    }

    fn get_handle(&self, dev_id: PciDevId) -> HvResult<Arc<RawPciDevHandle>> {
        let devs = self.devs.lock();
        devs.get(dev_id as usize)
            .and_then(Option::as_ref)
            .map(|e| e.handle.clone())
            .ok_or(HvError::InvalidParam)
    }

    pub fn detach(&self, stage2: &Stage2Mmu, dev_id: PciDevId) -> HvResult<()> {
        let idx = dev_id as usize;
        if idx >= MAX_PASSTHROUGH_DEVS {
            return Err(HvError::InvalidParam);
        }
        let entry = {
            let mut devs = self.devs.lock();
            devs[idx].take().ok_or(HvError::InvalidParam)?
        };
        Self::cleanup_bar_objs(stage2, &entry.bars);
        drop(entry);
        Ok(())
    }

    pub fn teardown_all(&self, stage2: &Stage2Mmu) {
        let mut taken: [Option<AttachedPciEntry>; MAX_PASSTHROUGH_DEVS] =
            [const { None }; MAX_PASSTHROUGH_DEVS];
        {
            let mut devs = self.devs.lock();
            for (dst, slot) in taken.iter_mut().zip(devs.iter_mut()) {
                *dst = slot.take();
            }
        }
        stage2.clear_iommu_ops();
        for entry in taken.into_iter().flatten() {
            Self::cleanup_bar_objs(stage2, &entry.bars);
            drop(entry);
        }
        loop {
            let next = {
                let mut doms = self.domains.lock();
                doms.iter_mut().find_map(Option::take)
            };
            match next {
                Some(d) => drop(d),
                None => break,
            }
        }
        let cached_dom = self.default_stage2_iommu.lock().take();
        drop(cached_dom);
    }

    pub fn reset(&self, dev_id: PciDevId) -> HvResult<()> {
        let handle = self.get_handle(dev_id)?;
        let rc = unsafe { airlock_kapi_pci_reset(handle.raw) };
        if rc < 0 {
            Err(errno_to_hv(rc))
        } else {
            Ok(())
        }
    }

    pub fn read_config(&self, dev_id: PciDevId, offset: u16, size: u8) -> HvResult<u32> {
        let handle = self.get_handle(dev_id)?;
        let mut val = 0u32;
        let rc = unsafe { airlock_kapi_pci_read_config(handle.raw, offset, size, &mut val) };
        if rc < 0 {
            Err(errno_to_hv(rc))
        } else {
            Ok(val)
        }
    }

    pub fn write_config(&self, dev_id: PciDevId, offset: u16, size: u8, val: u32) -> HvResult<()> {
        let handle = self.get_handle(dev_id)?;
        let rc = unsafe { airlock_kapi_pci_write_config(handle.raw, offset, size, val) };
        if rc < 0 {
            Err(errno_to_hv(rc))
        } else {
            Ok(())
        }
    }

    pub fn bar_info(&self, dev_id: PciDevId, bar_idx: u8) -> HvResult<PciBarInfo> {
        if bar_idx >= 6 {
            return Err(HvError::InvalidParam);
        }
        let devs = self.devs.lock();
        let entry = devs
            .get(dev_id as usize)
            .and_then(Option::as_ref)
            .ok_or(HvError::InvalidParam)?;
        Ok(entry.bars[bar_idx as usize])
    }

    pub fn bar_read(&self, dev_id: PciDevId, bar_idx: u8, offset: u64, size: u8) -> HvResult<u64> {
        let handle = self.get_handle(dev_id)?;
        let mut out = 0u64;
        let rc =
            unsafe { airlock_kapi_pci_bar_io(handle.raw, bar_idx, offset, size, false, 0, &mut out) };
        if rc < 0 {
            Err(errno_to_hv(rc))
        } else {
            Ok(out)
        }
    }

    pub fn bar_write(
        &self,
        dev_id: PciDevId,
        bar_idx: u8,
        offset: u64,
        size: u8,
        val: u64,
    ) -> HvResult<()> {
        let handle = self.get_handle(dev_id)?;
        let mut out = 0u64;
        let rc = unsafe {
            airlock_kapi_pci_bar_io(handle.raw, bar_idx, offset, size, true, val, &mut out)
        };
        if rc < 0 {
            Err(errno_to_hv(rc))
        } else {
            Ok(())
        }
    }

    pub fn configure_msix(
        &self,
        dev_id: PciDevId,
        entry_idx: u16,
        guest_msi: Option<(u64, u32)>,
    ) -> HvResult<()> {
        let handle = self.get_handle(dev_id)?;
        let (enabled, addr, data) = match guest_msi {
            Some((a, d)) => (true, a, d),
            None => (false, 0, 0),
        };
        let rc = unsafe {
            airlock_kapi_pci_configure_msix(handle.raw, entry_idx, enabled, addr, data)
        };
        if rc < 0 {
            Err(errno_to_hv(rc))
        } else {
            Ok(())
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn airlock_rust_on_msix_irq(
    hv_ptr: usize,
    guest_addr: u64,
    guest_data: u32,
) {
    if hv_ptr != 0 {
        let hv = unsafe { &*(hv_ptr as *const LinuxHvCore) };
        let _ = hv.inject_msi_from_irq(guest_addr, guest_data);
    }
}
