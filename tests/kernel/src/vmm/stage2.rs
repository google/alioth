// Stage-2 Nested Page Tables (NPT / EPT) with lazy 2 MiB demand paging and Guest RAM object table.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use vmm_core::host::abi::{spin_lock, spin_unlock, ShmGuestRamSlot, MAX_RAM_SLOTS};
use vmm_core::host::{GpaMapFlags, HvError, HvResult, IommuProt, MemAllocFlags, MemObjId};

use crate::mm::phys::{phys_allocate_frameless, phys_deallocate_frameless};
use crate::mm::user::{PinnedUserPage, UserAddressSpace};
use crate::mm::{
    zero_page, AllocationClass, PageType, PAGE_SIZE_MID, PAGE_SIZE_SMALL, PAGING_DIRECT_MAP_OFFSET,
};
use crate::util::SpinLock;

const MAX_MEM_OBJS: usize = 64;
const PTE_COUNT: usize = 512;
const ADDR_MASK: u64 = 0x000f_ffff_ffff_f000;
const ADDR_MASK_2M: u64 = 0x000f_ffff_ffe0_0000;
const PAGE_SIZE_2M: u64 = PAGE_SIZE_MID;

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

const MSR_IA32_VMX_EPT_VPID_CAP: u32 = 0x0000_048c;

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

enum RamChunk {
    Empty,
    /// Single `MidPage` (2 MiB) pin covering all 512 4 KiB pages in this chunk.
    Huge2m(PinnedUserPage),
    /// Per-4 KiB page pins used when 2 MiB allocation falls back to small pages.
    Small(Box<[Option<PinnedUserPage>]>),
}

/// Demand-pinned Ring-3 Guest RAM arena backed by a Motor OS `UserAddressSpace` segment.
/// Pages are faulted & pinned lazily (as 2 MiB huge pages whenever possible) on first
/// guest NPF/EPT violation, `mem_read`/`mem_write`, or IOMMU bind.
pub struct LazySharedRam {
    space: Arc<UserAddressSpace>,
    base_vaddr: u64,
    num_pages: usize,
    chunks: SpinLock<Vec<RamChunk>>,
}

impl LazySharedRam {
    pub fn new(space: Arc<UserAddressSpace>, base_vaddr: u64, num_pages: usize) -> HvResult<Self> {
        let num_chunks = num_pages.div_ceil(PTE_COUNT);
        let mut chunks = Vec::new();
        chunks
            .try_reserve_exact(num_chunks)
            .map_err(|_| HvError::NoMemory)?;
        for _ in 0..num_chunks {
            chunks.push(RamChunk::Empty);
        }
        Ok(Self {
            space,
            base_vaddr,
            num_pages,
            chunks: SpinLock::new(chunks),
        })
    }

    #[inline]
    pub fn num_pages(&self) -> usize {
        self.num_pages
    }

    /// Returns the already-pinned 4 KiB HPA of `page_idx`, or `None` if unfaulted.
    pub fn pinned_page_phys(&self, page_idx: usize) -> Option<u64> {
        if page_idx >= self.num_pages {
            return None;
        }
        let chunk_idx = page_idx >> 9;
        let sub = page_idx & (PTE_COUNT - 1);
        let chunks = self.chunks.lock(line!());
        match chunks.get(chunk_idx)? {
            RamChunk::Empty => None,
            RamChunk::Huge2m(p) => Some(p.huge_2m_phys().unwrap() + ((sub as u64) << 12)),
            RamChunk::Small(arr) => arr[sub].as_ref().map(PinnedUserPage::phys_addr),
        }
    }

    /// Faults and pins `page_idx`. If `try_2m` is true and the underlying user frame
    /// is a 2 MiB `MidPage` covering a full 2 MiB-aligned chunk, returns `(hpa_2m, true)`
    /// where `hpa_2m` is the 2 MiB-aligned base physical address; otherwise returns
    /// `(hpa_4k, false)`.
    pub fn fault_page_or_2m(&self, page_idx: usize, try_2m: bool) -> HvResult<(u64, bool)> {
        if page_idx >= self.num_pages {
            return Err(HvError::InvalidParam);
        }
        let chunk_idx = page_idx >> 9;
        let sub = page_idx & (PTE_COUNT - 1);
        let chunk_aligned_2m = (self.base_vaddr & (PAGE_SIZE_2M - 1)) == 0
            && ((chunk_idx + 1) << 9) <= self.num_pages;

        {
            let chunks = self.chunks.lock(line!());
            match &chunks[chunk_idx] {
                RamChunk::Huge2m(p) => {
                    let hpa_2m = p.huge_2m_phys().unwrap();
                    if try_2m && chunk_aligned_2m {
                        return Ok((hpa_2m, true));
                    }
                    return Ok((hpa_2m + ((sub as u64) << 12), false));
                }
                RamChunk::Small(arr) => {
                    if let Some(p) = &arr[sub] {
                        return Ok((p.phys_addr(), false));
                    }
                }
                RamChunk::Empty => {}
            }
        }

        let vaddr = self.base_vaddr + ((page_idx as u64) << 12);
        let pinned = self
            .space
            .pin_or_fault_user_page(vaddr, true)
            .map_err(|_| HvError::NoMemory)?;

        let mut chunks = self.chunks.lock(line!());
        if let Some(hpa_2m) = pinned.huge_2m_phys() {
            if chunk_aligned_2m {
                match &mut chunks[chunk_idx] {
                    slot @ RamChunk::Empty => {
                        *slot = RamChunk::Huge2m(pinned);
                        if try_2m {
                            return Ok((hpa_2m, true));
                        }
                        return Ok((hpa_2m + ((sub as u64) << 12), false));
                    }
                    RamChunk::Huge2m(_) => {
                        drop(pinned);
                        if try_2m {
                            return Ok((hpa_2m, true));
                        }
                        return Ok((hpa_2m + ((sub as u64) << 12), false));
                    }
                    RamChunk::Small(_) => {}
                }
            }
        }

        let hpa_4k = pinned.phys_addr();
        match &mut chunks[chunk_idx] {
            RamChunk::Huge2m(existing) => {
                let hpa_2m = existing.huge_2m_phys().unwrap();
                if try_2m && chunk_aligned_2m {
                    Ok((hpa_2m, true))
                } else {
                    Ok((hpa_2m + ((sub as u64) << 12), false))
                }
            }
            RamChunk::Small(arr) => {
                if arr[sub].is_none() {
                    arr[sub] = Some(pinned);
                }
                Ok((arr[sub].as_ref().unwrap().phys_addr(), false))
            }
            slot @ RamChunk::Empty => {
                let mut v = Vec::new();
                v.try_reserve_exact(PTE_COUNT)
                    .map_err(|_| HvError::NoMemory)?;
                v.resize_with(PTE_COUNT, || None);
                let mut arr = v.into_boxed_slice();
                arr[sub] = Some(pinned);
                *slot = RamChunk::Small(arr);
                Ok((hpa_4k, false))
            }
        }
    }

    /// Faults and pins all pages in `[start_page, start_page + num_pages)`.
    pub fn fault_range(&self, start_page: usize, num_pages: usize) -> HvResult<()> {
        let end = start_page
            .checked_add(num_pages)
            .ok_or(HvError::InvalidParam)?;
        if end > self.num_pages {
            return Err(HvError::InvalidParam);
        }
        let mut idx = start_page;
        while idx < end {
            let (_, is_2m) = self.fault_page_or_2m(idx, true)?;
            if is_2m {
                let next_chunk = (idx & !(PTE_COUNT - 1)) + PTE_COUNT;
                idx = next_chunk.min(end);
            } else {
                idx += 1;
            }
        }
        Ok(())
    }

    /// Zeroes all already-faulted pages in `[start_page, start_page + num_pages)`.
    /// Unfaulted pages remain lazy and will be zeroed on first fault.
    pub fn zero_pinned_range(&self, start_page: usize, num_pages: usize) {
        let end = (start_page + num_pages).min(self.num_pages);
        let chunks = self.chunks.lock(line!());
        let mut idx = start_page;
        while idx < end {
            let chunk_idx = idx >> 9;
            let sub = idx & (PTE_COUNT - 1);
            match chunks.get(chunk_idx) {
                Some(RamChunk::Empty) | None => {
                    idx = ((chunk_idx + 1) << 9).min(end);
                }
                Some(RamChunk::Huge2m(p)) => {
                    let hpa_2m = p.huge_2m_phys().unwrap();
                    let chunk_end = ((chunk_idx + 1) << 9).min(end);
                    let count = chunk_end - idx;
                    if sub == 0 && count == PTE_COUNT {
                        zero_page(hpa_2m + PAGING_DIRECT_MAP_OFFSET, PageType::MidPage);
                    } else {
                        for s in sub..sub + count {
                            zero_page(
                                hpa_2m + ((s as u64) << 12) + PAGING_DIRECT_MAP_OFFSET,
                                PageType::SmallPage,
                            );
                        }
                    }
                    idx = chunk_end;
                }
                Some(RamChunk::Small(arr)) => {
                    if let Some(p) = &arr[sub] {
                        zero_page(p.kernel_addr(), PageType::SmallPage);
                    }
                    idx += 1;
                }
            }
        }
    }
}

#[repr(C, align(4096))]
struct NptTable {
    entries: [u64; PTE_COUNT],
}

impl NptTable {
    fn alloc() -> HvResult<u64> {
        let phys = phys_allocate_frameless(PageType::SmallPage, AllocationClass::Kernel)
            .map_err(|_| HvError::NoMemory)?;
        zero_page(phys + PAGING_DIRECT_MAP_OFFSET, PageType::SmallPage);
        Ok(phys)
    }

    unsafe fn from_phys_mut(phys: u64) -> &'static mut Self {
        unsafe { &mut *((phys + PAGING_DIRECT_MAP_OFFSET) as *mut Self) }
    }

    unsafe fn from_phys(phys: u64) -> &'static Self {
        unsafe { &*((phys + PAGING_DIRECT_MAP_OFFSET) as *const Self) }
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
struct SlotMapping {
    gpa: u64,
    size: u64,
    obj: MemObjId,
    offset: u64,
    flags: GpaMapFlags,
    is_ram: bool,
    in_shm_slots: bool,
}

struct Stage2Inner {
    l4_phys: u64,
    free_shared: Vec<FreePageRange>,
    next_shared_page: usize,
    objs: Vec<Option<MemObj>>,
    slots: Vec<Option<SlotMapping>>,
    stage2_hw_domains: Vec<u32>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Map2mResult {
    Mapped { changed_existing: bool },
    BlockedBy4k,
}

pub struct Stage2Mmu {
    format: Stage2Format,
    allow_2m: bool,
    eptp_attrs: u64,
    shared_ram: LazySharedRam,
    inner: SpinLock<Stage2Inner>,
    tlb_gen: AtomicU64,
    shm_ptr: u64,
}

impl Stage2Mmu {
    pub fn new(
        shared_ram: LazySharedRam,
        shm_ptr: u64,
        format: Stage2Format,
    ) -> HvResult<Self> {
        let l4_phys = NptTable::alloc()?;
        let (allow_2m, eptp_attrs) = match format {
            Stage2Format::Npt => (true, 0),
            Stage2Format::Ept => {
                let cap = crate::arch::rdmsr(MSR_IA32_VMX_EPT_VPID_CAP);
                let mt = if (cap & (1 << 14)) != 0 { 6u64 } else { 0u64 };
                let pwl_4 = 3u64 << 3;
                let has_2m = (cap & (1 << 16)) != 0;
                (has_2m, mt | pwl_4)
            }
        };
        let mut objs = Vec::with_capacity(MAX_MEM_OBJS);
        objs.resize_with(MAX_MEM_OBJS, || None);
        let mut slots = Vec::with_capacity(MAX_RAM_SLOTS);
        slots.resize_with(MAX_RAM_SLOTS, || None);
        Ok(Self {
            format,
            allow_2m,
            eptp_attrs,
            shared_ram,
            inner: SpinLock::new(Stage2Inner {
                l4_phys,
                free_shared: Vec::new(),
                next_shared_page: 0,
                objs,
                slots,
                stage2_hw_domains: Vec::new(),
            }),
            tlb_gen: AtomicU64::new(1),
            shm_ptr,
        })
    }

    pub fn root_phys(&self) -> u64 {
        let l4_phys = self.inner.lock(line!()).l4_phys;
        match self.format {
            Stage2Format::Npt => l4_phys,
            Stage2Format::Ept => (l4_phys & ADDR_MASK) | self.eptp_attrs,
        }
    }

    pub fn tlb_gen(&self) -> u64 {
        self.tlb_gen.load(Ordering::Acquire)
    }

    fn obj_pinned_page_phys(&self, inner: &Stage2Inner, obj: MemObjId, page_idx: usize) -> Option<u64> {
        let mem_obj = inner.objs.get(obj as usize)?.as_ref()?;
        match &mem_obj.backing {
            MemObjBacking::SharedArena {
                start_page,
                num_pages,
            } => {
                if page_idx >= *num_pages {
                    return None;
                }
                self.shared_ram.pinned_page_phys(*start_page + page_idx)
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

    pub fn register_pci_bar_obj(&self, phys_base: u64, size: u64) -> HvResult<MemObjId> {
        if size == 0 || (phys_base & 0xfff) != 0 || (size & 0xfff) != 0 {
            return Err(HvError::InvalidParam);
        }
        let num_pages = (size >> 12) as usize;
        let mut inner = self.inner.lock(line!());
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

    pub fn unregister_pci_bar_obj(&self, obj: MemObjId) {
        let idx = obj as usize;
        if idx >= MAX_MEM_OBJS {
            return;
        }
        let mut inner = self.inner.lock(line!());
        if matches!(
            inner.objs[idx].as_ref().map(|o| &o.backing),
            Some(MemObjBacking::PciBarMmio { .. })
        ) {
            inner.objs[idx] = None;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn map_slot_in_iommu(
        &self,
        inner: &Stage2Inner,
        iommu: &dyn super::iommu::IommuProvider,
        dom: u32,
        gpa: u64,
        size: u64,
        obj: MemObjId,
        offset: u64,
        prot: IommuProt,
    ) -> HvResult<()> {
        let num_pages = (size >> 12) as usize;
        if num_pages == 0 {
            return Ok(());
        }
        let first_page_idx = (offset >> 12) as usize;
        let mut run_gpa = gpa;
        let mut run_hpa = self
            .obj_pinned_page_phys(inner, obj, first_page_idx)
            .ok_or(HvError::InvalidParam)?;
        let mut run_len = 4096u64;

        for i in 1..num_pages {
            let cur_gpa = gpa + ((i as u64) << 12);
            let hpa = self
                .obj_pinned_page_phys(inner, obj, first_page_idx + i)
                .ok_or(HvError::InvalidParam)?;
            if hpa == run_hpa + run_len {
                run_len += 4096;
            } else {
                if let Err(e) = iommu.map_dma(dom, run_gpa, run_hpa, run_len, prot) {
                    if run_gpa > gpa {
                        let _ = iommu.unmap_dma(dom, gpa, run_gpa - gpa);
                    }
                    return Err(e);
                }
                run_gpa = cur_gpa;
                run_hpa = hpa;
                run_len = 4096;
            }
        }
        if let Err(e) = iommu.map_dma(dom, run_gpa, run_hpa, run_len, prot) {
            if run_gpa > gpa {
                let _ = iommu.unmap_dma(dom, gpa, run_gpa - gpa);
            }
            return Err(e);
        }
        Ok(())
    }

    pub fn bind_stage2_iommu_domain(&self, hw_dom: u32) -> HvResult<()> {
        let Some(iommu) = super::iommu::system_iommu() else {
            return Err(HvError::Unsupported);
        };
        // Pre-fault all active SharedArena RAM ranges outside `inner` lock before DMA mapping.
        let ranges_to_fault: Vec<(usize, usize)> = {
            let inner = self.inner.lock(line!());
            if inner.stage2_hw_domains.contains(&hw_dom) {
                return Ok(());
            }
            let mut out = Vec::new();
            for slot in inner.slots.iter().flatten() {
                if !slot.is_ram {
                    continue;
                }
                if let Some(Some(mem_obj)) = inner.objs.get(slot.obj as usize) {
                    if let MemObjBacking::SharedArena { start_page, .. } = mem_obj.backing {
                        let first = start_page + ((slot.offset >> 12) as usize);
                        let count = (slot.size >> 12) as usize;
                        out.push((first, count));
                    }
                }
            }
            out
        };
        for (start, count) in ranges_to_fault {
            self.shared_ram.fault_range(start, count)?;
        }

        let mut inner = self.inner.lock(line!());
        if inner.stage2_hw_domains.contains(&hw_dom) {
            return Ok(());
        }
        let mut mapped_so_far: Vec<(u64, u64)> = Vec::new();
        for slot in inner.slots.iter().flatten() {
            if !slot.is_ram {
                continue;
            }
            let prot = gpa_flags_to_iommu_prot(slot.flags);
            if let Err(e) = self.map_slot_in_iommu(
                &inner,
                iommu,
                hw_dom,
                slot.gpa,
                slot.size,
                slot.obj,
                slot.offset,
                prot,
            ) {
                for (mgpa, msz) in mapped_so_far {
                    let _ = iommu.unmap_dma(hw_dom, mgpa, msz);
                }
                return Err(e);
            }
            mapped_so_far.push((slot.gpa, slot.size));
        }
        inner.stage2_hw_domains.push(hw_dom);
        Ok(())
    }

    pub fn unbind_stage2_iommu_domain(&self, hw_dom: u32) {
        let mut inner = self.inner.lock(line!());
        inner.stage2_hw_domains.retain(|&d| d != hw_dom);
    }

    pub fn mem_alloc(&self, size: u64, flags: MemAllocFlags) -> HvResult<MemObjId> {
        if size == 0 {
            return Err(HvError::InvalidParam);
        }
        let aligned = size.checked_add(4095).ok_or(HvError::InvalidParam)? & !4095;
        let num_pages = (aligned >> 12) as usize;

        let mut inner = self.inner.lock(line!());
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
                self.shared_ram.zero_pinned_range(start_page, num_pages);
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
            match phys_allocate_frameless(PageType::SmallPage, AllocationClass::Kernel) {
                Ok(phys) => {
                    zero_page(phys + PAGING_DIRECT_MAP_OFFSET, PageType::SmallPage);
                    pages.push(phys);
                }
                Err(_) => {
                    for phys in pages {
                        phys_deallocate_frameless(phys, PageType::SmallPage);
                    }
                    return Err(HvError::NoMemory);
                }
            }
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
        let mut inner = self.inner.lock(line!());
        if idx >= MAX_MEM_OBJS {
            return Err(HvError::InvalidParam);
        }
        let Some(mem_obj) = inner.objs[idx].as_ref() else {
            return Err(HvError::InvalidParam);
        };
        if matches!(mem_obj.backing, MemObjBacking::PciBarMmio { .. }) {
            return Ok(());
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
                let mut merged: Vec<FreePageRange> = Vec::with_capacity(inner.free_shared.len());
                for r in inner.free_shared.drain(..) {
                    match merged.last_mut() {
                        Some(last) if last.start_page + last.num_pages == r.start_page => {
                            last.num_pages += r.num_pages;
                        }
                        _ => merged.push(r),
                    }
                }
                if let Some(last) = merged.last() {
                    if last.start_page + last.num_pages == inner.next_shared_page {
                        inner.next_shared_page = last.start_page;
                        merged.pop();
                    }
                }
                inner.free_shared = merged;
            }
            MemObjBacking::KernelOwned { pages } => {
                for phys in pages {
                    phys_deallocate_frameless(phys, PageType::SmallPage);
                }
            }
            MemObjBacking::PciBarMmio { .. } => unreachable!(),
        }
        Ok(())
    }

    pub fn mem_read(&self, obj: MemObjId, mut offset: u64, mut dst: &mut [u8]) -> HvResult<()> {
        let shared_info = {
            let inner = self.inner.lock(line!());
            let Some(mem_obj) = inner.objs.get(obj as usize).and_then(Option::as_ref) else {
                return Err(HvError::InvalidParam);
            };
            let end = offset
                .checked_add(dst.len() as u64)
                .ok_or(HvError::InvalidParam)?;
            if end > mem_obj.len {
                return Err(HvError::InvalidParam);
            }
            match &mem_obj.backing {
                MemObjBacking::SharedArena { start_page, .. } => Some(*start_page),
                MemObjBacking::KernelOwned { pages } => {
                    while !dst.is_empty() {
                        let page_idx = (offset >> 12) as usize;
                        let page_off = (offset & 0xfff) as usize;
                        let chunk = (4096 - page_off).min(dst.len());
                        let phys = *pages.get(page_idx).ok_or(HvError::InvalidParam)?;
                        let src_ptr =
                            (phys + PAGING_DIRECT_MAP_OFFSET + page_off as u64) as *const u8;
                        unsafe {
                            core::ptr::copy_nonoverlapping(src_ptr, dst.as_mut_ptr(), chunk);
                        }
                        offset += chunk as u64;
                        dst = &mut dst[chunk..];
                    }
                    return Ok(());
                }
                MemObjBacking::PciBarMmio { .. } => return Err(HvError::Unsupported),
            }
        };

        let start_page = shared_info.unwrap();
        while !dst.is_empty() {
            let page_idx = (offset >> 12) as usize;
            let shared_idx = start_page + page_idx;
            let (hpa, is_2m) = self.shared_ram.fault_page_or_2m(shared_idx, true)?;
            if is_2m {
                let off_in_2m = (((shared_idx & (PTE_COUNT - 1)) as usize) << 12)
                    | ((offset & 0xfff) as usize);
                let chunk = ((PAGE_SIZE_2M as usize) - off_in_2m).min(dst.len());
                let src_ptr = (hpa + PAGING_DIRECT_MAP_OFFSET + off_in_2m as u64) as *const u8;
                unsafe {
                    core::ptr::copy_nonoverlapping(src_ptr, dst.as_mut_ptr(), chunk);
                }
                offset += chunk as u64;
                dst = &mut dst[chunk..];
            } else {
                let page_off = (offset & 0xfff) as usize;
                let chunk = (4096 - page_off).min(dst.len());
                let src_ptr = (hpa + PAGING_DIRECT_MAP_OFFSET + page_off as u64) as *const u8;
                unsafe {
                    core::ptr::copy_nonoverlapping(src_ptr, dst.as_mut_ptr(), chunk);
                }
                offset += chunk as u64;
                dst = &mut dst[chunk..];
            }
        }
        Ok(())
    }

    pub fn mem_write(&self, obj: MemObjId, mut offset: u64, mut src: &[u8]) -> HvResult<()> {
        let shared_info = {
            let inner = self.inner.lock(line!());
            let Some(mem_obj) = inner.objs.get(obj as usize).and_then(Option::as_ref) else {
                return Err(HvError::InvalidParam);
            };
            let end = offset
                .checked_add(src.len() as u64)
                .ok_or(HvError::InvalidParam)?;
            if end > mem_obj.len {
                return Err(HvError::InvalidParam);
            }
            match &mem_obj.backing {
                MemObjBacking::SharedArena { start_page, .. } => Some(*start_page),
                MemObjBacking::KernelOwned { pages } => {
                    while !src.is_empty() {
                        let page_idx = (offset >> 12) as usize;
                        let page_off = (offset & 0xfff) as usize;
                        let chunk = (4096 - page_off).min(src.len());
                        let phys = *pages.get(page_idx).ok_or(HvError::InvalidParam)?;
                        let dst_ptr =
                            (phys + PAGING_DIRECT_MAP_OFFSET + page_off as u64) as *mut u8;
                        unsafe {
                            core::ptr::copy_nonoverlapping(src.as_ptr(), dst_ptr, chunk);
                        }
                        offset += chunk as u64;
                        src = &src[chunk..];
                    }
                    return Ok(());
                }
                MemObjBacking::PciBarMmio { .. } => return Err(HvError::Unsupported),
            }
        };

        let start_page = shared_info.unwrap();
        while !src.is_empty() {
            let page_idx = (offset >> 12) as usize;
            let shared_idx = start_page + page_idx;
            let (hpa, is_2m) = self.shared_ram.fault_page_or_2m(shared_idx, true)?;
            if is_2m {
                let off_in_2m = (((shared_idx & (PTE_COUNT - 1)) as usize) << 12)
                    | ((offset & 0xfff) as usize);
                let chunk = ((PAGE_SIZE_2M as usize) - off_in_2m).min(src.len());
                let dst_ptr = (hpa + PAGING_DIRECT_MAP_OFFSET + off_in_2m as u64) as *mut u8;
                unsafe {
                    core::ptr::copy_nonoverlapping(src.as_ptr(), dst_ptr, chunk);
                }
                offset += chunk as u64;
                src = &src[chunk..];
            } else {
                let page_off = (offset & 0xfff) as usize;
                let chunk = (4096 - page_off).min(src.len());
                let dst_ptr = (hpa + PAGING_DIRECT_MAP_OFFSET + page_off as u64) as *mut u8;
                unsafe {
                    core::ptr::copy_nonoverlapping(src.as_ptr(), dst_ptr, chunk);
                }
                offset += chunk as u64;
                src = &src[chunk..];
            }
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

        // If an IOMMU domain is already attached and this is a SharedArena RAM slot,
        // pre-fault outside `inner.lock` before mapping Stage-2 and DMA tables.
        let need_prefault = {
            let inner = self.inner.lock(line!());
            if !inner.stage2_hw_domains.is_empty() {
                if let Some(Some(mem_obj)) = inner.objs.get(obj as usize) {
                    if let MemObjBacking::SharedArena { start_page, .. } = mem_obj.backing {
                        if !flags.contains(GpaMapFlags::MEM_DEVICE) {
                            Some((start_page + ((offset >> 12) as usize), (size >> 12) as usize))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some((start, count)) = need_prefault {
            self.shared_ram.fault_range(start, count)?;
        }

        let mut inner = self.inner.lock(line!());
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
        let fmt = self.format;
        let leaf_flags = fmt.leaf_flags(flags, is_ram);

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

        let iommu_attached = !inner.stage2_hw_domains.is_empty();
        let need_eager = !is_shared_arena || (is_ram && iommu_attached);
        if need_eager {
            let num_pages = (size >> 12) as usize;
            let first_page_idx = (offset >> 12) as usize;
            let l4_phys = inner.l4_phys;
            for i in 0..num_pages {
                let cur_gpa = gpa + ((i as u64) << 12);
                let Some(hpa) = self.obj_pinned_page_phys(&inner, obj, first_page_idx + i) else {
                    Self::unmap_stage2_range(fmt, l4_phys, gpa, (i as u64) << 12);
                    return Err(HvError::InvalidParam);
                };
                if let Err(e) = Self::map_stage2_4k(fmt, l4_phys, cur_gpa, hpa, leaf_flags) {
                    Self::unmap_stage2_range(fmt, l4_phys, gpa, (i as u64) << 12);
                    return Err(e);
                }
            }
        }

        if is_ram && iommu_attached {
            if let Some(iommu) = super::iommu::system_iommu() {
                let prot = gpa_flags_to_iommu_prot(flags);
                let mut mapped_doms = Vec::new();
                for &dom in &inner.stage2_hw_domains {
                    if let Err(e) =
                        self.map_slot_in_iommu(&inner, iommu, dom, gpa, size, obj, offset, prot)
                    {
                        for mdom in mapped_doms {
                            let _ = iommu.unmap_dma(mdom, gpa, size);
                        }
                        if need_eager {
                            Self::unmap_stage2_range(fmt, inner.l4_phys, gpa, size);
                        }
                        return Err(e);
                    }
                    mapped_doms.push(dom);
                }
            }
        }

        let in_shm_slots = shm_off.is_some();
        inner.slots[slot_idx] = Some(SlotMapping {
            gpa,
            size,
            obj,
            offset,
            flags,
            is_ram,
            in_shm_slots,
        });
        drop(inner);

        if let Some(shm_offset) = shm_off {
            let shm = self.shm_ptr as usize as *mut vmm_core::host::abi::BridgeShm;
            let lock = unsafe { &(*shm).ram_slots_lock };
            spin_lock(lock);
            unsafe {
                (*shm).ram_slots[slot_idx] = ShmGuestRamSlot {
                    gpa,
                    size,
                    shm_offset,
                    active: 1,
                    _pad: 0,
                };
            }
            spin_unlock(lock);
        }

        self.tlb_gen.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    pub fn gpa_unmap(&self, gpa: u64, size: u64) -> HvResult<()> {
        let mut inner = self.inner.lock(line!());
        let slot_idx = inner
            .slots
            .iter()
            .position(|s| matches!(s, Some(m) if m.gpa == gpa && m.size == size))
            .ok_or(HvError::InvalidParam)?;
        let mapping = inner.slots[slot_idx].take().unwrap();
        if mapping.is_ram && !inner.stage2_hw_domains.is_empty() {
            if let Some(iommu) = super::iommu::system_iommu() {
                for &dom in &inner.stage2_hw_domains {
                    let _ = iommu.unmap_dma(dom, gpa, size);
                }
            }
        }
        Self::unmap_stage2_range(self.format, inner.l4_phys, gpa, size);
        drop(inner);

        if mapping.in_shm_slots {
            let shm = self.shm_ptr as usize as *mut vmm_core::host::abi::BridgeShm;
            let lock = unsafe { &(*shm).ram_slots_lock };
            spin_lock(lock);
            unsafe {
                (*shm).ram_slots[slot_idx].active = 0;
            }
            spin_unlock(lock);
        }

        self.tlb_gen.fetch_add(1, Ordering::AcqRel);
        Ok(())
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
    /// Returns `Ok(true)` if resolved inside a guest RAM/BAR slot (installing a 2 MiB
    /// PDE whenever eligible), or `Ok(false)` if `gpa` belongs to unmapped MMIO / RO fault.
    pub fn handle_page_fault(&self, gpa: u64, is_write: bool) -> HvResult<bool> {
        let page_gpa = gpa & !0xfff;
        let gpa_2m = page_gpa & !(PAGE_SIZE_2M - 1);
        let (faulted_shared_idx, can_try_2m) = {
            let inner = self.inner.lock(line!());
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
                    return Ok(true);
                }
            }
        };

        let (hpa, is_2m) = self
            .shared_ram
            .fault_page_or_2m(faulted_shared_idx, can_try_2m)?;

        let inner = self.inner.lock(line!());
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
                            return Ok(true);
                        }
                    }
                }
            }
        }

        let hpa_4k = if is_2m {
            hpa + (page_gpa - gpa_2m)
        } else {
            hpa
        };
        Self::map_stage2_4k(self.format, inner.l4_phys, page_gpa, hpa_4k, leaf_flags)?;
        Ok(true)
    }

    /// Translates `gpa` through Stage-2 (NPT or EPT) to a host physical address (`hpa`)
    /// without faulting missing pages.
    pub fn gpa_to_hpa(&self, gpa: u64, require_write: bool) -> Option<u64> {
        let fmt = self.format;
        let ps_bit = fmt.ps_bit();
        let inner = self.inner.lock(line!());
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
        Some((e1 & ADDR_MASK) | (gpa & (PAGE_SIZE_SMALL - 1)))
    }

    /// Translates `gpa` to `hpa`, demand-faulting the guest RAM page if not yet mapped.
    pub fn ensure_gpa_hpa(&self, gpa: u64, require_write: bool) -> Option<u64> {
        if let Some(hpa) = self.gpa_to_hpa(gpa, require_write) {
            return Some(hpa);
        }
        if self.handle_page_fault(gpa, require_write).ok() == Some(true) {
            return self.gpa_to_hpa(gpa, require_write);
        }
        None
    }

    /// Coalesces `[gpa, gpa + size)` into physically contiguous `(hpa, byte_len)` runs,
    /// demand-faulting any unfaulted RAM pages in the range first.
    pub fn collect_gpa_hpa_runs(
        &self,
        gpa: u64,
        size: u64,
        require_write: bool,
    ) -> HvResult<Vec<(u64, u64)>> {
        if size == 0 || (gpa & 0xfff) != 0 || (size & 0xfff) != 0 {
            return Err(HvError::InvalidParam);
        }
        let end = gpa.checked_add(size).ok_or(HvError::InvalidParam)?;
        let mut cur = gpa;
        while cur < end {
            if self.gpa_to_hpa(cur, require_write).is_none()
                && !self.handle_page_fault(cur, require_write)?
            {
                return Err(HvError::InvalidParam);
            }
            cur += PAGE_SIZE_SMALL;
        }

        let fmt = self.format;
        let ps_bit = fmt.ps_bit();
        let inner = self.inner.lock(line!());
        let l4 = unsafe { NptTable::from_phys(inner.l4_phys) };
        let mut out: Vec<(u64, u64)> = Vec::new();
        let mut cur = gpa;
        while cur < end {
            let e4 = l4.entries[((cur >> 39) & 0x1ff) as usize];
            if !fmt.is_present(e4) {
                return Err(HvError::InvalidParam);
            }
            let l3 = unsafe { NptTable::from_phys(e4 & ADDR_MASK) };
            let e3 = l3.entries[((cur >> 30) & 0x1ff) as usize];
            if !fmt.is_present(e3) {
                return Err(HvError::InvalidParam);
            }
            let l2 = unsafe { NptTable::from_phys(e3 & ADDR_MASK) };
            let e2 = l2.entries[((cur >> 21) & 0x1ff) as usize];
            if !fmt.is_present(e2) {
                return Err(HvError::InvalidParam);
            }
            let (hpa, step) = if (e2 & ps_bit) != 0 {
                if require_write && !fmt.is_writable(e2) {
                    return Err(HvError::InvalidParam);
                }
                let off_in_2m = cur & (PAGE_SIZE_2M - 1);
                let step = (PAGE_SIZE_2M - off_in_2m).min(end - cur);
                ((e2 & ADDR_MASK_2M) | off_in_2m, step)
            } else {
                let l1 = unsafe { NptTable::from_phys(e2 & ADDR_MASK) };
                let e1 = l1.entries[((cur >> 12) & 0x1ff) as usize];
                if !fmt.is_present(e1) || (require_write && !fmt.is_writable(e1)) {
                    return Err(HvError::InvalidParam);
                }
                (e1 & ADDR_MASK, PAGE_SIZE_SMALL)
            };
            match out.last_mut() {
                Some((last_hpa, last_len)) if *last_hpa + *last_len == hpa => {
                    *last_len += step;
                }
                _ => out.push((hpa, step)),
            }
            cur += step;
        }
        Ok(out)
    }

    fn try_map_stage2_2m(
        fmt: Stage2Format,
        l4_phys: u64,
        gpa_2m: u64,
        hpa_2m: u64,
        leaf_flags: u64,
    ) -> HvResult<Map2mResult> {
        let dir_flags = fmt.dir_flags();
        let ps_bit = fmt.ps_bit();
        let i4 = ((gpa_2m >> 39) & 0x1ff) as usize;
        let i3 = ((gpa_2m >> 30) & 0x1ff) as usize;
        let i2 = ((gpa_2m >> 21) & 0x1ff) as usize;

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
        let existing = l2.entries[i2];
        let new_entry = (hpa_2m & ADDR_MASK_2M) | leaf_flags | ps_bit;
        if fmt.is_present(existing) {
            if (existing & ps_bit) == 0 {
                return Ok(Map2mResult::BlockedBy4k);
            }
            if existing == new_entry {
                return Ok(Map2mResult::Mapped {
                    changed_existing: false,
                });
            }
            l2.entries[i2] = new_entry;
            return Ok(Map2mResult::Mapped {
                changed_existing: true,
            });
        }
        l2.entries[i2] = new_entry;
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
                // Split existing 2 MiB PDE into 512 4 KiB PTEs before installing the 4K entry.
                let old_2m = l2.entries[i2];
                let old_hpa = old_2m & ADDR_MASK_2M;
                let old_flags = old_2m & !(ADDR_MASK_2M | ps_bit);
                let p = NptTable::alloc()?;
                let l1 = unsafe { NptTable::from_phys_mut(p) };
                for k in 0..PTE_COUNT {
                    l1.entries[k] = (old_hpa + ((k as u64) << 12)) | old_flags;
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
        let ps_bit = fmt.ps_bit();
        let dir_flags = fmt.dir_flags();
        let end = gpa.saturating_add(size);
        let l4 = unsafe { NptTable::from_phys_mut(l4_phys) };
        let mut cur = gpa;
        while cur < end {
            let e4 = l4.entries[((cur >> 39) & 0x1ff) as usize];
            if !fmt.is_present(e4) {
                cur = ((cur >> 39) + 1) << 39;
                continue;
            }
            let l3 = unsafe { NptTable::from_phys_mut(e4 & ADDR_MASK) };
            let e3 = l3.entries[((cur >> 30) & 0x1ff) as usize];
            if !fmt.is_present(e3) {
                cur = ((cur >> 30) + 1) << 30;
                continue;
            }
            let l2 = unsafe { NptTable::from_phys_mut(e3 & ADDR_MASK) };
            let i2 = ((cur >> 21) & 0x1ff) as usize;
            let e2 = l2.entries[i2];
            if !fmt.is_present(e2) {
                cur = ((cur >> 21) + 1) << 21;
                continue;
            }
            if (e2 & ps_bit) != 0 {
                if (cur & (PAGE_SIZE_2M - 1)) == 0 && cur.saturating_add(PAGE_SIZE_2M) <= end {
                    l2.entries[i2] = 0;
                    cur += PAGE_SIZE_2M;
                    continue;
                }
                // Partial unmap inside a 2 MiB PDE: split into 4 KiB PTEs, clearing target range.
                let old_hpa = e2 & ADDR_MASK_2M;
                let old_flags = e2 & !(ADDR_MASK_2M | ps_bit);
                let base_2m = cur & !(PAGE_SIZE_2M - 1);
                if let Ok(p) = NptTable::alloc() {
                    let l1 = unsafe { NptTable::from_phys_mut(p) };
                    for k in 0..PTE_COUNT {
                        let pg = base_2m + ((k as u64) << 12);
                        if pg < gpa || pg >= end {
                            l1.entries[k] = (old_hpa + ((k as u64) << 12)) | old_flags;
                        }
                    }
                    l2.entries[i2] = p | dir_flags;
                } else {
                    l2.entries[i2] = 0;
                }
                cur = (base_2m + PAGE_SIZE_2M).min(end);
                continue;
            }
            let l1 = unsafe { NptTable::from_phys_mut(e2 & ADDR_MASK) };
            let chunk_end = (((cur >> 21) + 1) << 21).min(end);
            while cur < chunk_end {
                l1.entries[((cur >> 12) & 0x1ff) as usize] = 0;
                cur += PAGE_SIZE_SMALL;
            }
        }
    }

    fn free_npt_tree(fmt: Stage2Format, phys: u64, level: u8) {
        if phys == 0 {
            return;
        }
        let ps_bit = fmt.ps_bit();
        if level > 1 {
            let table = unsafe { NptTable::from_phys(phys) };
            for &entry in &table.entries {
                if fmt.is_present(entry) {
                    // Never recurse into a 2 MiB leaf PDE (its address is guest RAM, not an L1 table).
                    if level == 2 && (entry & ps_bit) != 0 {
                        continue;
                    }
                    Self::free_npt_tree(fmt, entry & ADDR_MASK, level - 1);
                }
            }
        }
        phys_deallocate_frameless(phys, PageType::SmallPage);
    }
}

impl Drop for Stage2Mmu {
    fn drop(&mut self) {
        let mut inner = self.inner.lock(line!());
        for obj in inner.objs.iter_mut() {
            if let Some(MemObj {
                backing: MemObjBacking::KernelOwned { pages },
                ..
            }) = obj.take()
            {
                for phys in pages {
                    phys_deallocate_frameless(phys, PageType::SmallPage);
                }
            }
        }
        let l4_phys = inner.l4_phys;
        inner.l4_phys = 0;
        drop(inner);
        Self::free_npt_tree(self.format, l4_phys, 4);
    }
}
