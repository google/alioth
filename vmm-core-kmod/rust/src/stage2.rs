// SPDX-License-Identifier: GPL-2.0
// Stage-2 Nested Page Tables (4 KiB + automatic 2 MiB NPT PDEs) and Guest RAM object table
// for Linux Ring-0 `airlock.ko`.

use alloc::vec::Vec;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicU64, Ordering};

use vmm_core::host::abi::{
    spin_unlock, try_spin_lock, BridgeShm, ShmGuestRamSlot, BRIDGE_SHM_MAX_LOCK_SPINS,
    MAX_RAM_SLOTS,
};
use vmm_core::host::{GpaMapFlags, HvError, HvResult, IommuProt, MemAllocFlags, MemObjId};

use crate::kapi::{
    airlock_kapi_alloc_contig_pages, airlock_kapi_free_contig_pages, airlock_kapi_phys_to_virt,
    ept_cap_msr, host_cr4_la57, try_vec_none, try_vec_with_capacity, KernelMutex, LockClass,
    PinnedUserMem, PAGE_SIZE_4K,
};

const MAX_MEM_OBJS: usize = 64;
const PTE_COUNT: usize = 512;
const ADDR_MASK: u64 = 0x000f_ffff_ffff_f000;
const ADDR_MASK_2M: u64 = 0x000f_ffff_ffe0_0000;
const PAGE_SIZE_2M: u64 = 2 << 20;

// AMD NPT requires bit 2 (`USER`) on all directory and leaf entries because
// guest physical walks are treated as user-mode accesses in the nested table.
const NPT_PRESENT: u64 = 1 << 0;
const NPT_WRITABLE: u64 = 1 << 1;
const NPT_USER: u64 = 1 << 2;
const NPT_PWT: u64 = 1 << 3;
const NPT_PCD: u64 = 1 << 4;
const NPT_ACCESSED: u64 = 1 << 5;
const NPT_DIRTY: u64 = 1 << 6;
const NPT_PS: u64 = 1 << 7;
const NPT_NX: u64 = 1 << 63;

const NPT_DIR_FLAGS: u64 = NPT_PRESENT | NPT_WRITABLE | NPT_USER | NPT_ACCESSED;

// Intel EPT PTE / PDE encodings (Intel SDM Vol. 3, Section 29.3.2).
// Note: bits 7:3 are RESERVED (must be 0) on non-leaf EPT directory entries.
const EPT_READ: u64 = 1 << 0;
const EPT_WRITE: u64 = 1 << 1;
const EPT_EXEC: u64 = 1 << 2;
const EPT_MEM_UC: u64 = 0 << 3;
const EPT_MEM_WC: u64 = 1 << 3;
const EPT_MEM_WB: u64 = 6 << 3;
const EPT_IPAT: u64 = 1 << 6;
const EPT_PS: u64 = 1 << 7;
const EPT_DIR_FLAGS: u64 = EPT_READ | EPT_WRITE | EPT_EXEC;
const EPT_PRESENT_MASK: u64 = EPT_READ | EPT_WRITE | EPT_EXEC;

const X86_MSI_IOVA_START: u64 = 0xfee0_0000;
const X86_MSI_IOVA_END: u64 = 0xfef0_0000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage2Format {
    Npt,
    Ept,
}

impl Stage2Format {
    #[inline]
    fn dir_flags(self) -> u64 {
        match self {
            Self::Npt => NPT_DIR_FLAGS,
            Self::Ept => EPT_DIR_FLAGS,
        }
    }

    #[inline]
    fn ps_bit(self) -> u64 {
        match self {
            Self::Npt => NPT_PS,
            Self::Ept => EPT_PS,
        }
    }

    #[inline]
    fn is_present(self, entry: u64) -> bool {
        match self {
            Self::Npt => (entry & NPT_PRESENT) != 0,
            Self::Ept => (entry & EPT_PRESENT_MASK) != 0,
        }
    }

    #[inline]
    fn is_writable(self, entry: u64) -> bool {
        match self {
            Self::Npt => (entry & NPT_WRITABLE) != 0,
            Self::Ept => (entry & EPT_WRITE) != 0,
        }
    }

    #[inline]
    fn leaf_flags(self, flags: GpaMapFlags, is_ram: bool) -> u64 {
        match self {
            Self::Npt => {
                let mut f = NPT_PRESENT | NPT_USER | NPT_ACCESSED | NPT_DIRTY;
                if flags.contains(GpaMapFlags::WRITE) {
                    f |= NPT_WRITABLE;
                }
                if !flags.contains(GpaMapFlags::EXEC) {
                    f |= NPT_NX;
                }
                if !is_ram || flags.contains(GpaMapFlags::MEM_DEVICE) {
                    f |= NPT_PCD | NPT_PWT | NPT_NX;
                } else if flags.contains(GpaMapFlags::MEM_WC) {
                    f |= NPT_PWT | NPT_NX;
                }
                f
            }
            Self::Ept => {
                let mut f = EPT_READ;
                if flags.contains(GpaMapFlags::WRITE) {
                    f |= EPT_WRITE;
                }
                if is_ram
                    && flags.contains(GpaMapFlags::EXEC)
                    && !flags.contains(GpaMapFlags::MEM_DEVICE)
                    && !flags.contains(GpaMapFlags::MEM_WC)
                {
                    f |= EPT_EXEC;
                }
                if !is_ram || flags.contains(GpaMapFlags::MEM_DEVICE) {
                    f |= EPT_MEM_UC | EPT_IPAT;
                } else if flags.contains(GpaMapFlags::MEM_WC) {
                    f |= EPT_MEM_WC | EPT_IPAT;
                } else {
                    f |= EPT_MEM_WB;
                }
                f
            }
        }
    }
}

/// Optional per-VM IOMMU DMA-mapping ops wired by `pci_host.rs` when `STAGE2_SHARED` is active.
pub trait Stage2IommuOps: Send + Sync {
    fn map_dma(&self, gpa: u64, hpa: u64, size: u64, prot: IommuProt) -> HvResult<()>;
    fn unmap_dma(&self, gpa: u64, size: u64);
}

#[inline]
fn gpa_flags_to_iommu_prot(flags: GpaMapFlags) -> IommuProt {
    let mut p = IommuProt::CACHE;
    if flags.contains(GpaMapFlags::READ) {
        p |= IommuProt::READ;
    }
    if flags.contains(GpaMapFlags::WRITE) {
        p |= IommuProt::WRITE;
    }
    p
}

#[repr(C, align(4096))]
struct NptTable {
    entries: [u64; PTE_COUNT],
}

impl NptTable {
    fn alloc() -> HvResult<u64> {
        let mut phys = 0u64;
        let mut virt = null_mut();
        let rc = unsafe { airlock_kapi_alloc_contig_pages(0, -1, &mut phys, &mut virt) };
        if rc < 0 || phys == 0 {
            return Err(HvError::NoMemory);
        }
        Ok(phys)
    }

    unsafe fn from_phys_mut(phys: u64) -> &'static mut Self {
        unsafe { &mut *(airlock_kapi_phys_to_virt(phys) as *mut Self) }
    }

    unsafe fn from_phys(phys: u64) -> &'static Self {
        unsafe { &*(airlock_kapi_phys_to_virt(phys) as *const Self) }
    }
}

enum MemObjBacking {
    SharedArena { start_page: usize, num_pages: usize },
    KernelOwned { pages: Vec<u64> },
    PciBarMmio { phys_base: u64, num_pages: usize },
}

struct MemObj {
    backing: MemObjBacking,
    shm_offset: Option<u64>,
    len: u64,
}

#[derive(Clone, Copy)]
struct FreePageRange {
    start_page: usize,
    num_pages: usize,
}

#[derive(Clone, Copy)]
pub struct SlotMapping {
    pub gpa: u64,
    pub size: u64,
    pub obj: MemObjId,
    pub offset: u64,
    pub flags: GpaMapFlags,
    pub is_ram: bool,
    in_shm_slots: bool,
}

struct Stage2Inner {
    l5_phys: u64,
    l4_phys: u64,
    free_shared: Vec<FreePageRange>,
    next_shared_page: usize,
    objs: Vec<Option<MemObj>>,
    slots: Vec<Option<SlotMapping>>,
    iommu_ops: Option<alloc::sync::Arc<dyn Stage2IommuOps>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Map2mResult {
    Mapped { changed_existing: bool },
    BlockedBy4k,
}

pub struct Stage2Mmu {
    format: Stage2Format,
    allow_2m: bool,
    root_phys: u64,
    shared_ram: PinnedUserMem,
    inner: KernelMutex<Stage2Inner>,
    tlb_gen: AtomicU64,
    shm_ptr: usize,
}

impl Stage2Mmu {
    pub fn new(shared_ram: PinnedUserMem, shm_ptr: usize, format: Stage2Format) -> HvResult<Self> {
        let l4_phys = NptTable::alloc()?;
        let (l5_phys, allow_2m, eptp_attrs) = match format {
            Stage2Format::Npt => {
                let l5 = if host_cr4_la57() {
                    match NptTable::alloc() {
                        Ok(p5) => {
                            let l5 = unsafe { NptTable::from_phys_mut(p5) };
                            l5.entries[0] = l4_phys | NPT_DIR_FLAGS;
                            p5
                        }
                        Err(e) => {
                            unsafe { airlock_kapi_free_contig_pages(l4_phys, 0) };
                            return Err(e);
                        }
                    }
                } else {
                    0
                };
                (l5, true, 0)
            }
            Stage2Format::Ept => {
                let cap = ept_cap_msr();
                let mt = if (cap & (1 << 14)) != 0 { 6u64 } else { 0u64 };
                let pwl_4 = 3u64 << 3;
                let has_2m = (cap & (1 << 16)) != 0;
                (0, has_2m, mt | pwl_4)
            }
        };
        let root_phys = match format {
            Stage2Format::Npt => {
                if l5_phys != 0 {
                    l5_phys
                } else {
                    l4_phys
                }
            }
            Stage2Format::Ept => (l4_phys & ADDR_MASK) | eptp_attrs,
        };
        let free_npt = || {
            if l5_phys != 0 {
                unsafe { airlock_kapi_free_contig_pages(l5_phys, 0) };
            }
            unsafe { airlock_kapi_free_contig_pages(l4_phys, 0) };
        };
        let Ok(objs) = try_vec_none(MAX_MEM_OBJS) else {
            free_npt();
            return Err(HvError::NoMemory);
        };
        let Ok(slots) = try_vec_none(MAX_RAM_SLOTS) else {
            free_npt();
            return Err(HvError::NoMemory);
        };
        let inner = match KernelMutex::new(
            LockClass::Stage2Inner,
            Stage2Inner {
                l5_phys,
                l4_phys,
                free_shared: Vec::new(),
                next_shared_page: 0,
                objs,
                slots,
                iommu_ops: None,
            },
        ) {
            Ok(m) => m,
            Err(_) => {
                free_npt();
                return Err(HvError::NoMemory);
            }
        };
        Ok(Self {
            format,
            allow_2m,
            root_phys,
            shared_ram,
            inner,
            tlb_gen: AtomicU64::new(1),
            shm_ptr,
        })
    }

    #[inline]
    pub fn root_phys(&self) -> u64 {
        self.root_phys
    }

    pub fn tlb_gen(&self) -> u64 {
        self.tlb_gen.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(crate) fn debug_is_2m_mapped(&self, gpa: u64) -> bool {
        let fmt = self.format;
        let ps_bit = fmt.ps_bit();
        let inner = self.inner.lock();
        let l4 = unsafe { NptTable::from_phys(inner.l4_phys) };
        let e4 = l4.entries[((gpa >> 39) & 0x1ff) as usize];
        if !fmt.is_present(e4) {
            return false;
        }
        let l3 = unsafe { NptTable::from_phys(e4 & ADDR_MASK) };
        let e3 = l3.entries[((gpa >> 30) & 0x1ff) as usize];
        if !fmt.is_present(e3) {
            return false;
        }
        let l2 = unsafe { NptTable::from_phys(e3 & ADDR_MASK) };
        let e2 = l2.entries[((gpa >> 21) & 0x1ff) as usize];
        fmt.is_present(e2) && (e2 & ps_bit) != 0
    }

    #[cfg(test)]
    pub(crate) fn debug_unmap_subrange(&self, gpa: u64, size: u64) {
        let inner = self.inner.lock();
        Self::unmap_stage2_range(self.format, inner.l4_phys, gpa, size);
        drop(inner);
        self.tlb_gen.fetch_add(1, Ordering::AcqRel);
    }

    fn obj_page_phys(&self, inner: &Stage2Inner, obj: MemObjId, page_idx: usize) -> Option<u64> {
        let mem_obj = inner.objs.get(obj as usize)?.as_ref()?;
        match &mem_obj.backing {
            MemObjBacking::SharedArena {
                start_page,
                num_pages,
            } => {
                if page_idx >= *num_pages {
                    return None;
                }
                self.shared_ram.page_phys(*start_page + page_idx)
            }
            MemObjBacking::KernelOwned { pages } => pages.get(page_idx).copied(),
            MemObjBacking::PciBarMmio {
                phys_base,
                num_pages,
            } => {
                if page_idx >= *num_pages {
                    return None;
                }
                Some(*phys_base + ((page_idx as u64) << 12))
            }
        }
    }

    #[allow(dead_code)]
    pub fn register_pci_bar_obj(&self, phys_base: u64, size: u64) -> HvResult<MemObjId> {
        if size == 0 || (phys_base & 0xfff) != 0 || (size & 0xfff) != 0 {
            return Err(HvError::InvalidParam);
        }
        let num_pages = (size >> 12) as usize;
        let mut inner = self.inner.lock();
        let Some(id) = inner.objs.iter().position(Option::is_none) else {
            return Err(HvError::NoMemory);
        };
        inner.objs[id] = Some(MemObj {
            backing: MemObjBacking::PciBarMmio {
                phys_base,
                num_pages,
            },
            shm_offset: None,
            len: size,
        });
        Ok(id as MemObjId)
    }

    #[allow(dead_code)]
    pub fn unregister_pci_bar_obj(&self, obj: MemObjId) {
        let idx = obj as usize;
        if idx >= MAX_MEM_OBJS {
            return;
        }
        let mut inner = self.inner.lock();
        if matches!(
            inner.objs[idx].as_ref().map(|o| &o.backing),
            Some(MemObjBacking::PciBarMmio { .. })
        ) {
            inner.objs[idx] = None;
        }
    }

    pub fn bind_iommu_and_replay(&self, ops: alloc::sync::Arc<dyn Stage2IommuOps>) -> HvResult<()> {
        let replay_runs = loop {
            let fault_targets: Vec<(usize, usize)> = {
                let inner = self.inner.lock();
                if inner.iommu_ops.is_some() {
                    return Ok(());
                }
                Self::collect_unfaulted_ram_ranges(&self.shared_ram, &inner)?
            };

            if !fault_targets.is_empty() {
                for (s, cnt) in fault_targets {
                    self.shared_ram
                        .fault_range(s, cnt)
                        .map_err(|_| HvError::NoMemory)?;
                }
                continue;
            }

            let inner = self.inner.lock();
            if inner.iommu_ops.is_some() {
                return Ok(());
            }
            if !Self::collect_unfaulted_ram_ranges(&self.shared_ram, &inner)?.is_empty() {
                continue;
            }

            let mut runs: Vec<(u64, u64, u64, IommuProt)> = Vec::new();
            for slot in inner.slots.iter().flatten() {
                if !slot.is_ram {
                    continue;
                }
                self.map_slot_range_in_stage2(&inner, slot, slot.gpa, slot.gpa + slot.size, false)?;
                let slot_runs =
                    self.collect_iommu_runs(&inner, slot.gpa, slot.size, slot.obj, slot.offset)?;
                let prot = gpa_flags_to_iommu_prot(slot.flags);
                for (rgpa, rhpa, rlen) in slot_runs {
                    runs.push((rgpa, rhpa, rlen, prot));
                }
            }
            break runs;
        };

        let mut mapped_so_far: Vec<(u64, u64)> =
            try_vec_with_capacity(replay_runs.len()).map_err(|_| HvError::NoMemory)?;
        for (rgpa, rhpa, rlen, prot) in replay_runs {
            if let Err(e) = ops.map_dma(rgpa, rhpa, rlen, prot) {
                for (mgpa, msz) in mapped_so_far {
                    ops.unmap_dma(mgpa, msz);
                }
                return Err(e);
            }
            mapped_so_far.push((rgpa, rlen));
        }

        let mut inner = self.inner.lock();
        if inner.iommu_ops.is_none() {
            inner.iommu_ops = Some(ops);
        }
        drop(inner);
        self.tlb_gen.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    fn unfaulted_shared_range(
        shared_ram: &PinnedUserMem,
        inner: &Stage2Inner,
        obj: MemObjId,
        sub_offset: u64,
        sub_size: u64,
    ) -> HvResult<Option<(usize, usize)>> {
        let Some(mem_obj) = inner.objs.get(obj as usize).and_then(Option::as_ref) else {
            return Ok(None);
        };
        let MemObjBacking::SharedArena {
            start_page,
            num_pages,
        } = mem_obj.backing
        else {
            return Ok(None);
        };
        let first = (sub_offset >> 12) as usize;
        let cnt = (sub_size >> 12) as usize;
        if first + cnt > num_pages {
            return Err(HvError::InvalidParam);
        }
        let s = start_page + first;
        if (s..s + cnt).any(|p| shared_ram.page_phys_if_present(p).is_none()) {
            Ok(Some((s, cnt)))
        } else {
            Ok(None)
        }
    }

    fn collect_unfaulted_ram_ranges(
        shared_ram: &PinnedUserMem,
        inner: &Stage2Inner,
    ) -> HvResult<Vec<(usize, usize)>> {
        let mut targets = Vec::new();
        for slot in inner.slots.iter().flatten() {
            if !slot.is_ram {
                continue;
            }
            if let Some(range) = Self::unfaulted_shared_range(
                shared_ram,
                inner,
                slot.obj,
                slot.offset,
                slot.size,
            )? {
                targets.push(range);
            }
        }
        Ok(targets)
    }

    pub fn clear_iommu_ops(&self) {
        self.inner.lock().iommu_ops = None;
    }

    fn collect_iommu_runs(
        &self,
        inner: &Stage2Inner,
        gpa: u64,
        size: u64,
        obj: MemObjId,
        offset: u64,
    ) -> HvResult<Vec<(u64, u64, u64)>> {
        let num_pages = (size >> 12) as usize;
        if num_pages == 0 {
            return Ok(Vec::new());
        }
        let first_page_idx = (offset >> 12) as usize;
        let mut out = Vec::new();
        let mut run_gpa = 0u64;
        let mut run_hpa = 0u64;
        let mut run_len = 0u64;

        for i in 0..num_pages {
            let cur_gpa = gpa + ((i as u64) << 12);
            // Never map the x86 APIC MSI aperture (0xfee0_0000..0xfef0_0000), which Intel VT-d
            // reserves via `iommu_add_resv_x86_msi_region`.
            if (X86_MSI_IOVA_START..X86_MSI_IOVA_END).contains(&cur_gpa) {
                if run_len > 0 {
                    out.push((run_gpa, run_hpa, run_len));
                    run_len = 0;
                }
                continue;
            }
            let hpa = self
                .obj_page_phys(inner, obj, first_page_idx + i)
                .ok_or(HvError::InvalidParam)?;
            if run_len > 0 && cur_gpa == run_gpa + run_len && hpa == run_hpa + run_len {
                run_len += PAGE_SIZE_4K;
            } else {
                if run_len > 0 {
                    out.push((run_gpa, run_hpa, run_len));
                }
                run_gpa = cur_gpa;
                run_hpa = hpa;
                run_len = PAGE_SIZE_4K;
            }
        }
        if run_len > 0 {
            out.push((run_gpa, run_hpa, run_len));
        }
        Ok(out)
    }

    pub fn mem_alloc(&self, size: u64, flags: MemAllocFlags) -> HvResult<MemObjId> {
        if size == 0 {
            return Err(HvError::InvalidParam);
        }
        let aligned = size.checked_add(4095).ok_or(HvError::InvalidParam)? & !4095;
        let num_pages = (aligned >> 12) as usize;

        let mut inner = self.inner.lock();
        let Some(id) = inner.objs.iter().position(Option::is_none) else {
            return Err(HvError::NoMemory);
        };

        let shared_alloc = if flags.contains(MemAllocFlags::SHAREABLE) {
            let total_shared = self.shared_ram.num_pages();
            if let Some(pos) = inner
                .free_shared
                .iter()
                .position(|r| r.num_pages >= num_pages)
            {
                let r = &mut inner.free_shared[pos];
                let start = r.start_page;
                if r.num_pages == num_pages {
                    inner.free_shared.remove(pos);
                } else {
                    r.start_page += num_pages;
                    r.num_pages -= num_pages;
                }
                Some((start, true))
            } else if inner.next_shared_page + num_pages <= total_shared {
                let start = inner.next_shared_page;
                inner.next_shared_page += num_pages;
                Some((start, false))
            } else {
                None
            }
        } else {
            None
        };

        if let Some((start_page, reused)) = shared_alloc {
            if reused {
                for p in start_page..start_page + num_pages {
                    if let Some(pa) = self.shared_ram.page_phys_if_present(p) {
                        unsafe {
                            core::ptr::write_bytes(airlock_kapi_phys_to_virt(pa), 0, 4096);
                        }
                    }
                }
            }
            inner.objs[id] = Some(MemObj {
                backing: MemObjBacking::SharedArena {
                    start_page,
                    num_pages,
                },
                shm_offset: Some((start_page as u64) << 12),
                len: aligned,
            });
            return Ok(id as MemObjId);
        }

        let mut pages = Vec::new();
        if pages.try_reserve_exact(num_pages).is_err() {
            return Err(HvError::NoMemory);
        }
        for _ in 0..num_pages {
            let mut phys = 0u64;
            let mut virt = null_mut();
            let rc = unsafe { airlock_kapi_alloc_contig_pages(0, -1, &mut phys, &mut virt) };
            if rc < 0 || phys == 0 {
                for pa in pages {
                    unsafe { airlock_kapi_free_contig_pages(pa, 0) };
                }
                return Err(HvError::NoMemory);
            }
            pages.push(phys);
        }
        inner.objs[id] = Some(MemObj {
            backing: MemObjBacking::KernelOwned { pages },
            shm_offset: None,
            len: aligned,
        });
        Ok(id as MemObjId)
    }

    pub fn mem_free(&self, obj: MemObjId) -> HvResult<()> {
        let idx = obj as usize;
        let mut inner = self.inner.lock();
        if idx >= MAX_MEM_OBJS {
            return Err(HvError::InvalidParam);
        }
        let Some(mem_obj) = inner.objs[idx].as_ref() else {
            return Err(HvError::InvalidParam);
        };
        if matches!(mem_obj.backing, MemObjBacking::PciBarMmio { .. }) {
            return Ok(());
        }
        if matches!(mem_obj.backing, MemObjBacking::SharedArena { .. }) {
            inner
                .free_shared
                .try_reserve(1)
                .map_err(|_| HvError::NoMemory)?;
        }
        let mem_obj = inner.objs[idx].take().unwrap();
        match mem_obj.backing {
            MemObjBacking::SharedArena {
                start_page,
                num_pages,
            } => {
                let pos = inner
                    .free_shared
                    .partition_point(|r| r.start_page < start_page);
                inner.free_shared.insert(
                    pos,
                    FreePageRange {
                        start_page,
                        num_pages,
                    },
                );
                let mut w = 0usize;
                for r in 0..inner.free_shared.len() {
                    let cur = inner.free_shared[r];
                    if w > 0
                        && inner.free_shared[w - 1].start_page
                            + inner.free_shared[w - 1].num_pages
                            == cur.start_page
                    {
                        inner.free_shared[w - 1].num_pages += cur.num_pages;
                    } else {
                        inner.free_shared[w] = cur;
                        w += 1;
                    }
                }
                inner.free_shared.truncate(w);
                if let Some(last) = inner.free_shared.last() {
                    if last.start_page + last.num_pages == inner.next_shared_page {
                        inner.next_shared_page = last.start_page;
                        inner.free_shared.pop();
                    }
                }
            }
            MemObjBacking::KernelOwned { pages } => {
                for pa in pages {
                    unsafe { airlock_kapi_free_contig_pages(pa, 0) };
                }
            }
            MemObjBacking::PciBarMmio { .. } => unreachable!(),
        }
        Ok(())
    }

    pub fn mem_read(&self, obj: MemObjId, mut offset: u64, mut dst: &mut [u8]) -> HvResult<()> {
        let inner = self.inner.lock();
        let Some(mem_obj) = inner.objs.get(obj as usize).and_then(Option::as_ref) else {
            return Err(HvError::InvalidParam);
        };
        if matches!(mem_obj.backing, MemObjBacking::PciBarMmio { .. }) {
            return Err(HvError::Unsupported);
        }
        let end = offset
            .checked_add(dst.len() as u64)
            .ok_or(HvError::InvalidParam)?;
        if end > mem_obj.len {
            return Err(HvError::InvalidParam);
        }
        while !dst.is_empty() {
            let page_idx = (offset >> 12) as usize;
            let page_off = (offset & 0xfff) as usize;
            let chunk = (4096 - page_off).min(dst.len());
            match &mem_obj.backing {
                MemObjBacking::SharedArena {
                    start_page,
                    num_pages,
                } => {
                    if page_idx >= *num_pages {
                        return Err(HvError::InvalidParam);
                    }
                    if let Some(phys) = self
                        .shared_ram
                        .page_phys_if_present(*start_page + page_idx)
                    {
                        let src_ptr =
                            unsafe { airlock_kapi_phys_to_virt(phys).add(page_off) as *const u8 };
                        unsafe {
                            core::ptr::copy_nonoverlapping(src_ptr, dst.as_mut_ptr(), chunk);
                        }
                    } else {
                        dst[..chunk].fill(0);
                    }
                }
                MemObjBacking::KernelOwned { pages } => {
                    let phys = *pages.get(page_idx).ok_or(HvError::InvalidParam)?;
                    let src_ptr =
                        unsafe { airlock_kapi_phys_to_virt(phys).add(page_off) as *const u8 };
                    unsafe {
                        core::ptr::copy_nonoverlapping(src_ptr, dst.as_mut_ptr(), chunk);
                    }
                }
                MemObjBacking::PciBarMmio { .. } => return Err(HvError::Unsupported),
            }
            offset += chunk as u64;
            dst = &mut dst[chunk..];
        }
        Ok(())
    }

    pub fn mem_write(&self, obj: MemObjId, mut offset: u64, mut src: &[u8]) -> HvResult<()> {
        if src.is_empty() {
            let inner = self.inner.lock();
            let Some(mem_obj) = inner.objs.get(obj as usize).and_then(Option::as_ref) else {
                return Err(HvError::InvalidParam);
            };
            if matches!(mem_obj.backing, MemObjBacking::PciBarMmio { .. }) {
                return Err(HvError::Unsupported);
            }
            if offset > mem_obj.len {
                return Err(HvError::InvalidParam);
            }
            return Ok(());
        }

        while !src.is_empty() {
            let page_idx = (offset >> 12) as usize;
            let page_off = (offset & 0xfff) as usize;
            let chunk = (4096 - page_off).min(src.len());
            let missing_shared = {
                let inner = self.inner.lock();
                let Some(mem_obj) = inner.objs.get(obj as usize).and_then(Option::as_ref) else {
                    return Err(HvError::InvalidParam);
                };
                if matches!(mem_obj.backing, MemObjBacking::PciBarMmio { .. }) {
                    return Err(HvError::Unsupported);
                }
                let end = offset
                    .checked_add(src.len() as u64)
                    .ok_or(HvError::InvalidParam)?;
                if end > mem_obj.len {
                    return Err(HvError::InvalidParam);
                }
                match &mem_obj.backing {
                    MemObjBacking::SharedArena {
                        start_page,
                        num_pages,
                    } => {
                        if page_idx >= *num_pages {
                            return Err(HvError::InvalidParam);
                        }
                        let shared_idx = *start_page + page_idx;
                        if let Some(phys) = self.shared_ram.page_phys_if_present(shared_idx) {
                            let dst_ptr = unsafe { airlock_kapi_phys_to_virt(phys).add(page_off) };
                            unsafe {
                                core::ptr::copy_nonoverlapping(src.as_ptr(), dst_ptr, chunk);
                            }
                            None
                        } else {
                            Some(shared_idx)
                        }
                    }
                    MemObjBacking::KernelOwned { pages } => {
                        let phys = *pages.get(page_idx).ok_or(HvError::InvalidParam)?;
                        let dst_ptr = unsafe { airlock_kapi_phys_to_virt(phys).add(page_off) };
                        unsafe {
                            core::ptr::copy_nonoverlapping(src.as_ptr(), dst_ptr, chunk);
                        }
                        None
                    }
                    MemObjBacking::PciBarMmio { .. } => return Err(HvError::Unsupported),
                }
            };

            if let Some(shared_idx) = missing_shared {
                let phys = self
                    .shared_ram
                    .fault_page_phys(shared_idx)
                    .ok_or(HvError::NoMemory)?;
                let dst_ptr = unsafe { airlock_kapi_phys_to_virt(phys).add(page_off) };
                unsafe {
                    core::ptr::copy_nonoverlapping(src.as_ptr(), dst_ptr, chunk);
                }
            }
            offset += chunk as u64;
            src = &src[chunk..];
        }
        Ok(())
    }

    fn map_slot_range_in_stage2(
        &self,
        inner: &Stage2Inner,
        slot: &SlotMapping,
        sub_gpa: u64,
        sub_end: u64,
        rollback_on_err: bool,
    ) -> HvResult<()> {
        let leaf_flags = self.format.leaf_flags(slot.flags, slot.is_ram);
        let first_page_idx = ((slot.offset + (sub_gpa - slot.gpa)) >> 12) as usize;
        let num_pages = ((sub_end - sub_gpa) >> 12) as usize;
        let l4_phys = inner.l4_phys;
        let fmt = self.format;

        let mut i = 0usize;
        while i < num_pages {
            let cur_gpa = sub_gpa + ((i as u64) << 12);
            if !rollback_on_err && Self::pte_present(fmt, l4_phys, cur_gpa) {
                i += 1;
                continue;
            }
            let Some(hpa0) = self.obj_page_phys(inner, slot.obj, first_page_idx + i) else {
                if rollback_on_err {
                    Self::unmap_stage2_range(fmt, l4_phys, sub_gpa, (i as u64) << 12);
                }
                return Err(HvError::InvalidParam);
            };

            let mut use_2m = self.allow_2m
                && slot.is_ram
                && (cur_gpa & (PAGE_SIZE_2M - 1)) == 0
                && (hpa0 & (PAGE_SIZE_2M - 1)) == 0
                && (num_pages - i) >= PTE_COUNT;
            if use_2m {
                for k in 1..PTE_COUNT {
                    if self.obj_page_phys(inner, slot.obj, first_page_idx + i + k)
                        != Some(hpa0 + ((k as u64) << 12))
                    {
                        use_2m = false;
                        break;
                    }
                }
            }

            if use_2m {
                match Self::try_map_stage2_2m(fmt, l4_phys, cur_gpa, hpa0, leaf_flags) {
                    Ok(Map2mResult::Mapped { .. }) => {
                        i += PTE_COUNT;
                        continue;
                    }
                    Ok(Map2mResult::BlockedBy4k) => {}
                    Err(e) => {
                        if rollback_on_err {
                            Self::unmap_stage2_range(fmt, l4_phys, sub_gpa, (i as u64) << 12);
                        }
                        return Err(e);
                    }
                }
            }

            if let Err(e) = Self::map_stage2_4k(fmt, l4_phys, cur_gpa, hpa0, leaf_flags) {
                if rollback_on_err {
                    Self::unmap_stage2_range(fmt, l4_phys, sub_gpa, (i as u64) << 12);
                }
                return Err(e);
            }
            i += 1;
        }
        Ok(())
    }

    pub fn gpa_map(
        &self,
        gpa: u64,
        size: u64,
        obj: MemObjId,
        offset: u64,
        flags: GpaMapFlags,
    ) -> HvResult<()> {
        if size == 0 || (gpa & 0xfff) != 0 || (size & 0xfff) != 0 || (offset & 0xfff) != 0 {
            return Err(HvError::InvalidParam);
        }
        if !flags.contains(GpaMapFlags::READ) {
            return Err(HvError::Unsupported);
        }
        let gpa_end = gpa.checked_add(size).ok_or(HvError::InvalidParam)?;
        if gpa_end > (1u64 << 48) {
            return Err(HvError::InvalidParam);
        }

        let fmt = self.format;
        let (slot_idx, shm_off, pending_iommu) = loop {
            let fault_req: Option<(usize, usize)>;
            let done_info: Option<(usize, Option<u64>, Option<(alloc::sync::Arc<dyn Stage2IommuOps>, Vec<(u64, u64, u64)>)>)>;
            {
                let mut inner = self.inner.lock();
                let (shm_off, is_ram, is_shared_arena) = {
                    let Some(mem_obj) = inner.objs.get(obj as usize).and_then(Option::as_ref) else {
                        return Err(HvError::InvalidParam);
                    };
                    let end = offset.checked_add(size).ok_or(HvError::InvalidParam)?;
                    if end > mem_obj.len {
                        return Err(HvError::InvalidParam);
                    }
                    let is_mmio = matches!(mem_obj.backing, MemObjBacking::PciBarMmio { .. });
                    let is_shared = matches!(mem_obj.backing, MemObjBacking::SharedArena { .. });
                    let export_shm = if flags.contains(GpaMapFlags::SHM_EXPORT) {
                        mem_obj.shm_offset.map(|base| base + offset)
                    } else {
                        None
                    };
                    (
                        export_shm,
                        !is_mmio && !flags.contains(GpaMapFlags::MEM_DEVICE),
                        is_shared,
                    )
                };

                for existing in inner.slots.iter().flatten() {
                    let ex_end = existing.gpa + existing.size;
                    if gpa < ex_end && existing.gpa < gpa_end {
                        return Err(HvError::InvalidParam);
                    }
                }
                let slot_idx = inner
                    .slots
                    .iter()
                    .position(Option::is_none)
                    .ok_or(HvError::NoMemory)?;

                let iommu_attached = inner.iommu_ops.is_some();
                let missing = if is_ram && iommu_attached && is_shared_arena {
                    Self::unfaulted_shared_range(&self.shared_ram, &inner, obj, offset, size)?
                } else {
                    None
                };

                if let Some(range) = missing {
                    fault_req = Some(range);
                    done_info = None;
                } else {
                    let in_shm_slots = shm_off.is_some();
                    let new_slot = SlotMapping {
                        gpa,
                        size,
                        obj,
                        offset,
                        flags,
                        is_ram,
                        in_shm_slots,
                    };
                    let need_eager = !is_shared_arena || (is_ram && iommu_attached);
                    if need_eager {
                        self.map_slot_range_in_stage2(&inner, &new_slot, gpa, gpa_end, true)?;
                    }
                    let pending_iommu = if is_ram {
                        match inner.iommu_ops.clone() {
                            Some(ops) => {
                                match self.collect_iommu_runs(&inner, gpa, size, obj, offset) {
                                    Ok(runs) => Some((ops, runs)),
                                    Err(e) => {
                                        if need_eager {
                                            Self::unmap_stage2_range(
                                                fmt,
                                                inner.l4_phys,
                                                gpa,
                                                size,
                                            );
                                        }
                                        return Err(e);
                                    }
                                }
                            }
                            None => None,
                        }
                    } else {
                        None
                    };
                    inner.slots[slot_idx] = Some(new_slot);
                    fault_req = None;
                    done_info = Some((slot_idx, shm_off, pending_iommu));
                }
            }

            if let Some((s, cnt)) = fault_req {
                self.shared_ram
                    .fault_range(s, cnt)
                    .map_err(|_| HvError::NoMemory)?;
                continue;
            }
            if let Some(res) = done_info {
                break res;
            }
        };

        if let Some((ops, runs)) = pending_iommu {
            let iommu_prot = gpa_flags_to_iommu_prot(flags);
            let Ok(mut mapped_so_far) = try_vec_with_capacity::<(u64, u64)>(runs.len()) else {
                let mut inner = self.inner.lock();
                inner.slots[slot_idx] = None;
                Self::unmap_stage2_range(fmt, inner.l4_phys, gpa, size);
                return Err(HvError::NoMemory);
            };
            for (rgpa, rhpa, rlen) in runs {
                if let Err(e) = ops.map_dma(rgpa, rhpa, rlen, iommu_prot) {
                    for (mgpa, msz) in mapped_so_far {
                        ops.unmap_dma(mgpa, msz);
                    }
                    let mut inner = self.inner.lock();
                    inner.slots[slot_idx] = None;
                    Self::unmap_stage2_range(fmt, inner.l4_phys, gpa, size);
                    return Err(e);
                }
                mapped_so_far.push((rgpa, rlen));
            }
        }

        if let Some(shm_offset) = shm_off {
            let shm = self.shm_ptr as *mut BridgeShm;
            let lock = unsafe { &*core::ptr::addr_of!((*shm).ram_slots_lock) };
            if !try_spin_lock(lock, BRIDGE_SHM_MAX_LOCK_SPINS) {
                crate::kerr!(
                    "stage2: ram_slots_lock timed out in gpa_map (slot={}, gpa={:#x})",
                    slot_idx,
                    gpa
                );
            } else {
                unsafe {
                    core::ptr::write_volatile(
                        core::ptr::addr_of_mut!((*shm).ram_slots[slot_idx]),
                        ShmGuestRamSlot {
                            gpa,
                            size,
                            shm_offset,
                            active: 1,
                            _pad: 0,
                        },
                    );
                }
                spin_unlock(lock);
            }
        }

        self.tlb_gen.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    pub fn gpa_unmap(&self, gpa: u64, size: u64) -> HvResult<()> {
        let mut inner = self.inner.lock();
        let slot_idx = inner
            .slots
            .iter()
            .position(|s| matches!(s, Some(m) if m.gpa == gpa && m.size == size))
            .ok_or(HvError::InvalidParam)?;
        let mapping = inner.slots[slot_idx].take().unwrap();
        let pending_iommu_unmap = if mapping.is_ram {
            inner.iommu_ops.clone()
        } else {
            None
        };
        Self::unmap_stage2_range(self.format, inner.l4_phys, gpa, size);
        drop(inner);

        if let Some(ops) = pending_iommu_unmap {
            let end = gpa + size;
            if end <= X86_MSI_IOVA_START || gpa >= X86_MSI_IOVA_END {
                ops.unmap_dma(gpa, size);
            } else {
                if gpa < X86_MSI_IOVA_START {
                    ops.unmap_dma(gpa, X86_MSI_IOVA_START - gpa);
                }
                if end > X86_MSI_IOVA_END {
                    ops.unmap_dma(X86_MSI_IOVA_END, end - X86_MSI_IOVA_END);
                }
            }
        }

        if mapping.in_shm_slots {
            let shm = self.shm_ptr as *mut BridgeShm;
            let lock = unsafe { &*core::ptr::addr_of!((*shm).ram_slots_lock) };
            if !try_spin_lock(lock, BRIDGE_SHM_MAX_LOCK_SPINS) {
                crate::kerr!(
                    "stage2: ram_slots_lock timed out in gpa_unmap (slot={})",
                    slot_idx
                );
            } else {
                unsafe {
                    core::ptr::write_volatile(
                        core::ptr::addr_of_mut!((*shm).ram_slots[slot_idx].active),
                        0,
                    );
                }
                spin_unlock(lock);
            }
        }

        self.tlb_gen.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    fn pte_present(fmt: Stage2Format, l4_phys: u64, gpa: u64) -> bool {
        let ps_bit = fmt.ps_bit();
        let l4 = unsafe { NptTable::from_phys(l4_phys) };
        let e4 = l4.entries[((gpa >> 39) & 0x1ff) as usize];
        if !fmt.is_present(e4) {
            return false;
        }
        let l3 = unsafe { NptTable::from_phys(e4 & ADDR_MASK) };
        let e3 = l3.entries[((gpa >> 30) & 0x1ff) as usize];
        if !fmt.is_present(e3) {
            return false;
        }
        let l2 = unsafe { NptTable::from_phys(e3 & ADDR_MASK) };
        let e2 = l2.entries[((gpa >> 21) & 0x1ff) as usize];
        if !fmt.is_present(e2) {
            return false;
        }
        if (e2 & ps_bit) != 0 {
            return true;
        }
        let l1 = unsafe { NptTable::from_phys(e2 & ADDR_MASK) };
        let e1 = l1.entries[((gpa >> 12) & 0x1ff) as usize];
        fmt.is_present(e1)
    }

    fn pte_satisfies(fmt: Stage2Format, l4_phys: u64, gpa: u64, require_write: bool) -> bool {
        let ps_bit = fmt.ps_bit();
        let l4 = unsafe { NptTable::from_phys(l4_phys) };
        let e4 = l4.entries[((gpa >> 39) & 0x1ff) as usize];
        if !fmt.is_present(e4) {
            return false;
        }
        let l3 = unsafe { NptTable::from_phys(e4 & ADDR_MASK) };
        let e3 = l3.entries[((gpa >> 30) & 0x1ff) as usize];
        if !fmt.is_present(e3) {
            return false;
        }
        let l2 = unsafe { NptTable::from_phys(e3 & ADDR_MASK) };
        let e2 = l2.entries[((gpa >> 21) & 0x1ff) as usize];
        if !fmt.is_present(e2) {
            return false;
        }
        if (e2 & ps_bit) != 0 {
            return !require_write || fmt.is_writable(e2);
        }
        let l1 = unsafe { NptTable::from_phys(e2 & ADDR_MASK) };
        let e1 = l1.entries[((gpa >> 12) & 0x1ff) as usize];
        fmt.is_present(e1) && (!require_write || fmt.is_writable(e1))
    }

    fn shared_2m_eligible(&self, slot: &SlotMapping, mem_obj: &MemObj, gpa_2m: u64) -> bool {
        if !self.allow_2m
            || !slot.is_ram
            || gpa_2m < slot.gpa
            || gpa_2m.saturating_add(PAGE_SIZE_2M) > slot.gpa.saturating_add(slot.size)
        {
            return false;
        }
        let MemObjBacking::SharedArena {
            start_page,
            num_pages,
        } = mem_obj.backing
        else {
            return false;
        };
        let off_2m = slot.offset + (gpa_2m - slot.gpa);
        if (off_2m & (PAGE_SIZE_2M - 1)) != 0 {
            return false;
        }
        let obj_page_2m = (off_2m >> 12) as usize;
        let shared_base = start_page + obj_page_2m;
        (shared_base & (PTE_COUNT - 1)) == 0 && obj_page_2m + PTE_COUNT <= num_pages
    }

    /// Services a Stage-2 demand fault on `gpa`.
    /// Returns `Ok(true)` if handled inside guest RAM/BAR slots, `Ok(false)` for MMIO/RO fault.
    pub fn handle_page_fault(&self, gpa: u64, is_write: bool) -> HvResult<bool> {
        let page_gpa = gpa & !0xfff;
        let gpa_2m = page_gpa & !(PAGE_SIZE_2M - 1);
        let (faulted_shared_idx, can_try_2m) = {
            let inner = self.inner.lock();
            let Some(slot) = inner
                .slots
                .iter()
                .flatten()
                .find(|s| page_gpa >= s.gpa && page_gpa < s.gpa + s.size)
                .copied()
            else {
                return Ok(false);
            };
            if is_write && !slot.flags.contains(GpaMapFlags::WRITE) {
                return Ok(false);
            }
            if Self::pte_satisfies(self.format, inner.l4_phys, page_gpa, is_write) {
                return Ok(true);
            }
            let page_in_obj = ((slot.offset + (page_gpa - slot.gpa)) >> 12) as usize;
            let Some(mem_obj) = inner.objs.get(slot.obj as usize).and_then(Option::as_ref) else {
                return Ok(false);
            };
            let leaf_flags = self.format.leaf_flags(slot.flags, slot.is_ram);
            match &mem_obj.backing {
                MemObjBacking::SharedArena {
                    start_page,
                    num_pages,
                } => {
                    if page_in_obj >= *num_pages {
                        return Err(HvError::InvalidParam);
                    }
                    let shared_idx = *start_page + page_in_obj;
                    let can_try_2m = self.shared_2m_eligible(&slot, mem_obj, gpa_2m);
                    (shared_idx, can_try_2m)
                }
                MemObjBacking::KernelOwned { pages } => {
                    let hpa = *pages.get(page_in_obj).ok_or(HvError::InvalidParam)?;
                    Self::map_stage2_4k(self.format, inner.l4_phys, page_gpa, hpa, leaf_flags)?;
                    crate::kapi::inc_stage2_fault(false);
                    return Ok(true);
                }
                MemObjBacking::PciBarMmio {
                    phys_base,
                    num_pages,
                } => {
                    if page_in_obj >= *num_pages {
                        return Err(HvError::InvalidParam);
                    }
                    let hpa = *phys_base + ((page_in_obj as u64) << 12);
                    Self::map_stage2_4k(self.format, inner.l4_phys, page_gpa, hpa, leaf_flags)?;
                    crate::kapi::inc_stage2_fault(false);
                    return Ok(true);
                }
            }
        };

        let (hpa, is_2m) = self
            .shared_ram
            .fault_page_or_2m_phys(faulted_shared_idx, can_try_2m)
            .map_err(|_| HvError::NoMemory)?;

        let inner = self.inner.lock();
        let Some(slot) = inner
            .slots
            .iter()
            .flatten()
            .find(|s| page_gpa >= s.gpa && page_gpa < s.gpa + s.size)
            .copied()
        else {
            return Ok(false);
        };
        if is_write && !slot.flags.contains(GpaMapFlags::WRITE) {
            return Ok(false);
        }
        if Self::pte_satisfies(self.format, inner.l4_phys, page_gpa, is_write) {
            return Ok(true);
        }
        let page_in_obj = ((slot.offset + (page_gpa - slot.gpa)) >> 12) as usize;
        let Some(mem_obj) = inner.objs.get(slot.obj as usize).and_then(Option::as_ref) else {
            return Ok(false);
        };
        let leaf_flags = self.format.leaf_flags(slot.flags, slot.is_ram);

        if is_2m && self.shared_2m_eligible(&slot, mem_obj, gpa_2m) {
            if let MemObjBacking::SharedArena { start_page, .. } = mem_obj.backing {
                if start_page + page_in_obj == faulted_shared_idx {
                    match Self::try_map_stage2_2m(
                        self.format,
                        inner.l4_phys,
                        gpa_2m,
                        hpa,
                        leaf_flags,
                    )? {
                        Map2mResult::Mapped { changed_existing } => {
                            if changed_existing {
                                self.tlb_gen.fetch_add(1, Ordering::AcqRel);
                            }
                            crate::kapi::inc_stage2_fault(true);
                            return Ok(true);
                        }
                        Map2mResult::BlockedBy4k => {
                            let hpa_4k = hpa + (page_gpa - gpa_2m);
                            Self::map_stage2_4k(
                                self.format,
                                inner.l4_phys,
                                page_gpa,
                                hpa_4k,
                                leaf_flags,
                            )?;
                            crate::kapi::inc_stage2_fault(false);
                            return Ok(true);
                        }
                    }
                }
            }
        }

        let Some(hpa_4k) = (match &mem_obj.backing {
            MemObjBacking::SharedArena { start_page, .. }
                if start_page + page_in_obj == faulted_shared_idx =>
            {
                Some(if is_2m {
                    hpa + (page_gpa - gpa_2m)
                } else {
                    hpa
                })
            }
            _ => self.obj_page_phys(&inner, slot.obj, page_in_obj),
        }) else {
            return Ok(false);
        };
        Self::map_stage2_4k(self.format, inner.l4_phys, page_gpa, hpa_4k, leaf_flags)?;
        crate::kapi::inc_stage2_fault(false);
        Ok(true)
    }

    pub fn ensure_gpa_hpa(&self, gpa: u64, write: bool) -> Option<u64> {
        if let Some(hpa) = self.gpa_to_hpa(gpa, write) {
            return Some(hpa);
        }
        if matches!(self.handle_page_fault(gpa, write), Ok(true)) {
            return self.gpa_to_hpa(gpa, write);
        }
        None
    }

    /// Translates `gpa` through Stage-2 (NPT or EPT) to a host physical address (`hpa`).
    pub fn gpa_to_hpa(&self, gpa: u64, require_write: bool) -> Option<u64> {
        let fmt = self.format;
        let ps_bit = fmt.ps_bit();
        let inner = self.inner.lock();
        let l4 = unsafe { NptTable::from_phys(inner.l4_phys) };
        let e4 = l4.entries[((gpa >> 39) & 0x1ff) as usize];
        if !fmt.is_present(e4) {
            return None;
        }
        let l3 = unsafe { NptTable::from_phys(e4 & ADDR_MASK) };
        let e3 = l3.entries[((gpa >> 30) & 0x1ff) as usize];
        if !fmt.is_present(e3) {
            return None;
        }
        let l2 = unsafe { NptTable::from_phys(e3 & ADDR_MASK) };
        let e2 = l2.entries[((gpa >> 21) & 0x1ff) as usize];
        if !fmt.is_present(e2) {
            return None;
        }
        if (e2 & ps_bit) != 0 {
            if require_write && !fmt.is_writable(e2) {
                return None;
            }
            return Some((e2 & ADDR_MASK_2M) | (gpa & (PAGE_SIZE_2M - 1)));
        }
        let l1 = unsafe { NptTable::from_phys(e2 & ADDR_MASK) };
        let e1 = l1.entries[((gpa >> 12) & 0x1ff) as usize];
        if !fmt.is_present(e1) {
            return None;
        }
        if require_write && !fmt.is_writable(e1) {
            return None;
        }
        Some((e1 & ADDR_MASK) | (gpa & (PAGE_SIZE_4K - 1)))
    }

    /// Coalesces `[gpa, gpa + size)` into physically contiguous `(hpa, byte_len)` runs.
    pub fn collect_gpa_hpa_runs(
        &self,
        gpa: u64,
        size: u64,
        require_write: bool,
    ) -> HvResult<Vec<(u64, u64)>> {
        if size == 0 || (gpa & 0xfff) != 0 || (size & 0xfff) != 0 {
            return Err(HvError::InvalidParam);
        }
        let fmt = self.format;
        let ps_bit = fmt.ps_bit();
        let end = gpa.checked_add(size).ok_or(HvError::InvalidParam)?;

        loop {
            let fault_targets: Vec<(usize, usize)> = {
                let inner = self.inner.lock();
                let mut to_fault = Vec::new();
                let mut segs: Vec<(SlotMapping, u64, u64)> = Vec::new();
                let mut cur = gpa;
                while cur < end {
                    let Some(slot) = inner
                        .slots
                        .iter()
                        .flatten()
                        .find(|s| cur >= s.gpa && cur < s.gpa + s.size)
                        .copied()
                    else {
                        return Err(HvError::InvalidParam);
                    };
                    if require_write && !slot.flags.contains(GpaMapFlags::WRITE) {
                        return Err(HvError::InvalidParam);
                    }
                    let seg_end = end.min(slot.gpa + slot.size);
                    if let Some(range) = Self::unfaulted_shared_range(
                        &self.shared_ram,
                        &inner,
                        slot.obj,
                        slot.offset + (cur - slot.gpa),
                        seg_end - cur,
                    )? {
                        to_fault.push(range);
                    }
                    segs.push((slot, cur, seg_end));
                    cur = seg_end;
                }

                if to_fault.is_empty() {
                    for (slot, seg_start, seg_end) in segs {
                        self.map_slot_range_in_stage2(&inner, &slot, seg_start, seg_end, false)?;
                    }
                    let l4 = unsafe { NptTable::from_phys(inner.l4_phys) };
                    let mut out: Vec<(u64, u64)> = Vec::new();
                    let mut walk = gpa;
                    while walk < end {
                        let e4 = l4.entries[((walk >> 39) & 0x1ff) as usize];
                        if !fmt.is_present(e4) {
                            return Err(HvError::InvalidParam);
                        }
                        let l3 = unsafe { NptTable::from_phys(e4 & ADDR_MASK) };
                        let e3 = l3.entries[((walk >> 30) & 0x1ff) as usize];
                        if !fmt.is_present(e3) {
                            return Err(HvError::InvalidParam);
                        }
                        let l2 = unsafe { NptTable::from_phys(e3 & ADDR_MASK) };
                        let e2 = l2.entries[((walk >> 21) & 0x1ff) as usize];
                        if !fmt.is_present(e2) {
                            return Err(HvError::InvalidParam);
                        }
                        let (hpa, step) = if (e2 & ps_bit) != 0 {
                            if require_write && !fmt.is_writable(e2) {
                                return Err(HvError::InvalidParam);
                            }
                            let off_2m = walk & (PAGE_SIZE_2M - 1);
                            let chunk = (PAGE_SIZE_2M - off_2m).min(end - walk);
                            ((e2 & ADDR_MASK_2M) | off_2m, chunk)
                        } else {
                            let l1 = unsafe { NptTable::from_phys(e2 & ADDR_MASK) };
                            let e1 = l1.entries[((walk >> 12) & 0x1ff) as usize];
                            if !fmt.is_present(e1) || (require_write && !fmt.is_writable(e1)) {
                                return Err(HvError::InvalidParam);
                            }
                            (e1 & ADDR_MASK, PAGE_SIZE_4K)
                        };
                        match out.last_mut() {
                            Some((last_hpa, last_len)) if *last_hpa + *last_len == hpa => {
                                *last_len += step;
                            }
                            _ => out.push((hpa, step)),
                        }
                        walk += step;
                    }
                    return Ok(out);
                }
                to_fault
            };

            for (s, cnt) in fault_targets {
                self.shared_ram
                    .fault_range(s, cnt)
                    .map_err(|_| HvError::NoMemory)?;
            }
        }
    }

    fn try_map_stage2_2m(
        fmt: Stage2Format,
        l4_phys: u64,
        gpa: u64,
        hpa: u64,
        leaf_flags: u64,
    ) -> HvResult<Map2mResult> {
        let dir_flags = fmt.dir_flags();
        let ps_bit = fmt.ps_bit();
        let i4 = ((gpa >> 39) & 0x1ff) as usize;
        let i3 = ((gpa >> 30) & 0x1ff) as usize;
        let i2 = ((gpa >> 21) & 0x1ff) as usize;

        let l4 = unsafe { NptTable::from_phys_mut(l4_phys) };
        let l3_phys = if fmt.is_present(l4.entries[i4]) {
            l4.entries[i4] & ADDR_MASK
        } else {
            let p = NptTable::alloc()?;
            l4.entries[i4] = p | dir_flags;
            p
        };

        let l3 = unsafe { NptTable::from_phys_mut(l3_phys) };
        let l2_phys = if fmt.is_present(l3.entries[i3]) {
            l3.entries[i3] & ADDR_MASK
        } else {
            let p = NptTable::alloc()?;
            l3.entries[i3] = p | dir_flags;
            p
        };

        let l2 = unsafe { NptTable::from_phys_mut(l2_phys) };
        let cur = l2.entries[i2];
        let desired = (hpa & ADDR_MASK_2M) | leaf_flags | ps_bit;
        if fmt.is_present(cur) {
            if (cur & ps_bit) == 0 {
                return Ok(Map2mResult::BlockedBy4k);
            }
            if cur == desired {
                return Ok(Map2mResult::Mapped {
                    changed_existing: false,
                });
            }
            l2.entries[i2] = desired;
            return Ok(Map2mResult::Mapped {
                changed_existing: true,
            });
        }
        l2.entries[i2] = desired;
        Ok(Map2mResult::Mapped {
            changed_existing: false,
        })
    }

    fn map_stage2_4k(
        fmt: Stage2Format,
        l4_phys: u64,
        gpa: u64,
        hpa: u64,
        leaf_flags: u64,
    ) -> HvResult<()> {
        let dir_flags = fmt.dir_flags();
        let ps_bit = fmt.ps_bit();
        let i4 = ((gpa >> 39) & 0x1ff) as usize;
        let i3 = ((gpa >> 30) & 0x1ff) as usize;
        let i2 = ((gpa >> 21) & 0x1ff) as usize;
        let i1 = ((gpa >> 12) & 0x1ff) as usize;

        let l4 = unsafe { NptTable::from_phys_mut(l4_phys) };
        let l3_phys = if fmt.is_present(l4.entries[i4]) {
            l4.entries[i4] & ADDR_MASK
        } else {
            let p = NptTable::alloc()?;
            l4.entries[i4] = p | dir_flags;
            p
        };

        let l3 = unsafe { NptTable::from_phys_mut(l3_phys) };
        let l2_phys = if fmt.is_present(l3.entries[i3]) {
            l3.entries[i3] & ADDR_MASK
        } else {
            let p = NptTable::alloc()?;
            l3.entries[i3] = p | dir_flags;
            p
        };

        let l2 = unsafe { NptTable::from_phys_mut(l2_phys) };
        let l1_phys = if fmt.is_present(l2.entries[i2]) {
            if (l2.entries[i2] & ps_bit) != 0 {
                let p = NptTable::alloc()?;
                let old = l2.entries[i2];
                let base_hpa = old & ADDR_MASK_2M;
                let flags_4k = old & !(ADDR_MASK | ps_bit);
                let l1_new = unsafe { NptTable::from_phys_mut(p) };
                for k in 0..PTE_COUNT {
                    l1_new.entries[k] = (base_hpa + ((k as u64) << 12)) | flags_4k;
                }
                l2.entries[i2] = p | dir_flags;
                p
            } else {
                l2.entries[i2] & ADDR_MASK
            }
        } else {
            let p = NptTable::alloc()?;
            l2.entries[i2] = p | dir_flags;
            p
        };

        let l1 = unsafe { NptTable::from_phys_mut(l1_phys) };
        l1.entries[i1] = (hpa & ADDR_MASK) | leaf_flags;
        Ok(())
    }

    fn unmap_stage2_range(fmt: Stage2Format, l4_phys: u64, gpa: u64, size: u64) {
        let dir_flags = fmt.dir_flags();
        let ps_bit = fmt.ps_bit();
        let num_pages = (size >> 12) as usize;
        let l4 = unsafe { NptTable::from_phys_mut(l4_phys) };
        let mut i = 0usize;
        while i < num_pages {
            let cur = gpa + ((i as u64) << 12);
            let e4 = l4.entries[((cur >> 39) & 0x1ff) as usize];
            if !fmt.is_present(e4) {
                i += 1;
                continue;
            }
            let l3 = unsafe { NptTable::from_phys_mut(e4 & ADDR_MASK) };
            let e3 = l3.entries[((cur >> 30) & 0x1ff) as usize];
            if !fmt.is_present(e3) {
                i += 1;
                continue;
            }
            let l2 = unsafe { NptTable::from_phys_mut(e3 & ADDR_MASK) };
            let i2 = ((cur >> 21) & 0x1ff) as usize;
            let e2 = l2.entries[i2];
            if !fmt.is_present(e2) {
                i += 1;
                continue;
            }
            if (e2 & ps_bit) != 0 {
                if (cur & (PAGE_SIZE_2M - 1)) == 0 && (num_pages - i) >= PTE_COUNT {
                    l2.entries[i2] = 0;
                    i += PTE_COUNT;
                    continue;
                }
                if let Ok(p) = NptTable::alloc() {
                    let base_hpa = e2 & ADDR_MASK_2M;
                    let flags_4k = e2 & !(ADDR_MASK | ps_bit);
                    let l1_new = unsafe { NptTable::from_phys_mut(p) };
                    for k in 0..PTE_COUNT {
                        l1_new.entries[k] = (base_hpa + ((k as u64) << 12)) | flags_4k;
                    }
                    l2.entries[i2] = p | dir_flags;
                } else {
                    l2.entries[i2] = 0;
                    i += 1;
                    continue;
                }
            }
            let l1 = unsafe { NptTable::from_phys_mut(l2.entries[i2] & ADDR_MASK) };
            l1.entries[((cur >> 12) & 0x1ff) as usize] = 0;
            i += 1;
        }
    }

    fn free_stage2_tree(fmt: Stage2Format, phys: u64, level: u8) {
        if phys == 0 {
            return;
        }
        let ps_bit = fmt.ps_bit();
        if level > 1 {
            let table = unsafe { NptTable::from_phys(phys) };
            for &entry in &table.entries {
                if fmt.is_present(entry) && !(level == 2 && (entry & ps_bit) != 0) {
                    Self::free_stage2_tree(fmt, entry & ADDR_MASK, level - 1);
                }
            }
        }
        unsafe { airlock_kapi_free_contig_pages(phys, 0) };
    }
}

impl Drop for Stage2Mmu {
    fn drop(&mut self) {
        let mut inner = self.inner.lock();
        inner.iommu_ops = None;
        for obj in inner.objs.iter_mut() {
            if let Some(MemObj {
                backing: MemObjBacking::KernelOwned { pages },
                ..
            }) = obj.take()
            {
                for pa in pages {
                    unsafe { airlock_kapi_free_contig_pages(pa, 0) };
                }
            }
        }
        let l5_phys = inner.l5_phys;
        let l4_phys = inner.l4_phys;
        inner.l5_phys = 0;
        inner.l4_phys = 0;
        drop(inner);
        if l5_phys != 0 {
            unsafe { airlock_kapi_free_contig_pages(l5_phys, 0) };
        }
        Self::free_stage2_tree(self.format, l4_phys, 4);
    }
}
