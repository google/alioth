// Copyright 2026 Google LLC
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

//! Host-side unit tests for Airlock Ring-0 pure-logic modules (`doorbell.rs`, `stage2.rs`,
//! `lapic.rs`, `pvclock.rs`) runnable under both `cargo test` and Miri (`-Zmiri-strict-provenance`).

#![allow(dead_code, unused_imports, clippy::missing_safety_doc)]

extern crate alloc;

#[macro_export]
macro_rules! kerr {
    ($($arg:tt)*) => {{
        let _ = format_args!($($arg)*);
    }};
}

#[allow(unused_macros)]
#[macro_export]
macro_rules! kinfo {
    ($($arg:tt)*) => {{
        let _ = format_args!($($arg)*);
    }};
}

pub mod kapi {
    use std::alloc::{alloc_zeroed, dealloc, Layout};
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::ops::{Deref, DerefMut};
    use std::ptr::null_mut;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    pub const PAGE_SIZE_4K: u64 = 4096;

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

    struct PhysBlock {
        base_phys: u64,
        byte_len: usize,
        align: usize,
        ptr: *mut u8,
        pinned_owned: bool,
    }

    // SAFETY: `PhysBlock::ptr` points to heap pages uniquely owned by `MockKernelEnv` and
    // synchronized under `Mutex<MockKernelEnv>` across scoped test worker threads.
    unsafe impl Send for PhysBlock {}

    pub struct MockKernelEnv {
        next_phys_slot: u64,
        blocks: Vec<PhysBlock>,
        phys_index: HashMap<u64, usize>,
        pub contig_alloc_pages: u64,
        pub contig_free_pages: u64,
        pub pinned_alloc_pages: u64,
        pub pinned_free_pages: u64,
        pub tsc: u64,
        pub tsc_khz: u32,
        pub mono_ns: u64,
        pub real_ns: u64,
        pub smp_cpu: u32,
        pub resched_log: Vec<u32>,
        pub stage2_faults_4k: u64,
        pub stage2_faults_2m: u64,
        pub cr4_la57: bool,
        pub ept_cap_msr: u64,
        pub oom_on_contig: bool,
    }

    impl MockKernelEnv {
        fn new() -> Self {
            Self {
                next_phys_slot: 0x10_0000, // Start fake HPAs at 4 GiB (`0x1_0000_0000`).
                blocks: Vec::new(),
                phys_index: HashMap::new(),
                contig_alloc_pages: 0,
                contig_free_pages: 0,
                pinned_alloc_pages: 0,
                pinned_free_pages: 0,
                tsc: 10_000_000,
                tsc_khz: 3_000_000,
                mono_ns: 1_000_000_000,
                real_ns: 1_700_000_000_000_000_000,
                smp_cpu: 0,
                resched_log: Vec::new(),
                stage2_faults_4k: 0,
                stage2_faults_2m: 0,
                cr4_la57: false,
                // WB EPT (`bit 14`) + 2 MiB PDEs (`bit 16`).
                ept_cap_msr: (1 << 14) | (1 << 16),
                oom_on_contig: false,
            }
        }

        fn reset(&mut self) {
            for b in self.blocks.drain(..) {
                if !b.ptr.is_null() {
                    let layout = Layout::from_size_align(b.byte_len, b.align).unwrap();
                    unsafe { dealloc(b.ptr, layout) };
                }
            }
            self.phys_index.clear();
            *self = Self::new();
        }

        fn alloc_phys_block(&mut self, num_pages: usize, align_pages: usize, pinned_owned: bool) -> Option<(u64, *mut u8)> {
            let byte_len = num_pages * (PAGE_SIZE_4K as usize);
            let align = (align_pages * (PAGE_SIZE_4K as usize)).max(4096);
            // Align `next_phys_slot` cleanly so 2 MiB (`512` pages) HPAs have `hpa & 0x1f_ffff == 0`.
            let rem = self.next_phys_slot % (align_pages as u64);
            if rem != 0 {
                self.next_phys_slot += (align_pages as u64) - rem;
            }
            let base_phys = self.next_phys_slot * PAGE_SIZE_4K;
            self.next_phys_slot += num_pages as u64;

            let layout = Layout::from_size_align(byte_len, align).ok()?;
            let ptr = unsafe { alloc_zeroed(layout) };
            if ptr.is_null() {
                return None;
            }
            let idx = self.blocks.len();
            self.blocks.push(PhysBlock {
                base_phys,
                byte_len,
                align,
                ptr,
                pinned_owned,
            });
            for p in 0..num_pages {
                self.phys_index
                    .insert(base_phys + ((p as u64) << 12), idx);
            }
            if pinned_owned {
                self.pinned_alloc_pages += num_pages as u64;
            } else {
                self.contig_alloc_pages += num_pages as u64;
            }
            Some((base_phys, ptr))
        }

        fn free_phys_block(&mut self, base_phys: u64, num_pages: usize, pinned_owned: bool) {
            let Some(&idx) = self.phys_index.get(&base_phys) else {
                panic!("double free or unknown phys {base_phys:#x}");
            };
            let b = &mut self.blocks[idx];
            assert_eq!(b.base_phys, base_phys, "must free block at base HPA");
            assert_eq!(b.byte_len, num_pages * (PAGE_SIZE_4K as usize), "mismatched free size");
            assert_eq!(b.pinned_owned, pinned_owned, "mismatched block owner on free");
            assert!(!b.ptr.is_null(), "double free of phys {base_phys:#x}");

            for p in 0..num_pages {
                self.phys_index.remove(&(base_phys + ((p as u64) << 12)));
            }
            let layout = Layout::from_size_align(b.byte_len, b.align).unwrap();
            let ptr = b.ptr;
            b.ptr = null_mut();
            unsafe { dealloc(ptr, layout) };

            if pinned_owned {
                self.pinned_free_pages += num_pages as u64;
            } else {
                self.contig_free_pages += num_pages as u64;
            }
        }

        fn phys_to_virt(&self, phys: u64) -> *mut u8 {
            let page_phys = phys & !0xfff;
            let page_off = (phys & 0xfff) as usize;
            let Some(&idx) = self.phys_index.get(&page_phys) else {
                panic!("phys_to_virt on unallocated/freed HPA {phys:#x}");
            };
            let b = &self.blocks[idx];
            assert!(!b.ptr.is_null(), "phys_to_virt UAF on HPA {phys:#x}");
            let block_off = (page_phys - b.base_phys) as usize + page_off;
            assert!(block_off < b.byte_len);
            unsafe { b.ptr.add(block_off) }
        }
    }

    thread_local! {
        static ENV: RefCell<Arc<Mutex<MockKernelEnv>>> =
            RefCell::new(Arc::new(Mutex::new(MockKernelEnv::new())));
    }

    pub fn current_env_handle() -> Arc<Mutex<MockKernelEnv>> {
        ENV.with(|cell| cell.borrow().clone())
    }

    pub struct EnvAttachGuard {
        prev: Arc<Mutex<MockKernelEnv>>,
    }

    impl Drop for EnvAttachGuard {
        fn drop(&mut self) {
            let prev = self.prev.clone();
            ENV.with(|cell| {
                *cell.borrow_mut() = prev;
            });
        }
    }

    pub fn attach_thread_env(env: Arc<Mutex<MockKernelEnv>>) -> EnvAttachGuard {
        let prev = ENV.with(|cell| core::mem::replace(&mut *cell.borrow_mut(), env));
        EnvAttachGuard { prev }
    }

    pub fn with_env<R>(f: impl FnOnce(&mut MockKernelEnv) -> R) -> R {
        let env = current_env_handle();
        let mut guard = env.lock().unwrap();
        f(&mut guard)
    }

    pub fn reset_env() {
        with_env(|e| e.reset());
    }

    pub fn assert_no_leaked_pages() {
        with_env(|e| {
            assert_eq!(
                e.contig_alloc_pages, e.contig_free_pages,
                "leaked contig kernel pages: alloc={} free={}",
                e.contig_alloc_pages, e.contig_free_pages
            );
            assert_eq!(
                e.pinned_alloc_pages, e.pinned_free_pages,
                "leaked pinned user pages: alloc={} free={}",
                e.pinned_alloc_pages, e.pinned_free_pages
            );
            assert!(e.phys_index.is_empty(), "phys_index not empty after Drop");
        });
    }

    #[inline]
    pub fn host_cr4_la57() -> bool {
        with_env(|e| e.cr4_la57)
    }

    #[inline]
    pub fn ept_cap_msr() -> u64 {
        with_env(|e| e.ept_cap_msr)
    }

    #[inline]
    pub fn rdtsc_now() -> u64 {
        with_env(|e| e.tsc)
    }

    #[inline]
    pub fn tsc_khz() -> u32 {
        with_env(|e| e.tsc_khz.max(1))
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

    pub fn pvclock_snapshot() -> (u64, u64, u64, u32, i8) {
        let (tsc_ts, mono_ns, real_ns, khz) = with_env(|e| (e.tsc, e.mono_ns, e.real_ns, e.tsc_khz));
        let boot_wall_ns = real_ns.saturating_sub(mono_ns);
        let hz = (khz as u128) * 1000u128;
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
    pub fn inc_stage2_fault(is_2m: bool) {
        with_env(|e| {
            if is_2m {
                e.stage2_faults_2m += 1;
            } else {
                e.stage2_faults_4k += 1;
            }
        });
    }

    pub unsafe fn airlock_kapi_alloc_contig_pages(
        order: u32,
        _nid: i32,
        out_phys: *mut u64,
        out_virt: *mut *mut u8,
    ) -> i32 {
        let num_pages = 1usize << order;
        let res = with_env(|e| {
            if e.oom_on_contig {
                return None;
            }
            e.alloc_phys_block(num_pages, num_pages, false)
        });
        match res {
            Some((phys, virt)) => {
                unsafe {
                    *out_phys = phys;
                    *out_virt = virt;
                }
                0
            }
            None => -12,
        }
    }

    pub unsafe fn airlock_kapi_free_contig_pages(phys: u64, order: u32) {
        let num_pages = 1usize << order;
        with_env(|e| e.free_phys_block(phys, num_pages, false));
    }

    pub unsafe fn airlock_kapi_phys_to_virt(phys: u64) -> *mut u8 {
        with_env(|e| e.phys_to_virt(phys))
    }

    pub unsafe fn airlock_kapi_raw_smp_processor_id() -> u32 {
        with_env(|e| e.smp_cpu)
    }

    pub unsafe fn airlock_kapi_send_reschedule(cpu: u32) {
        with_env(|e| e.resched_log.push(cpu));
    }

    pub fn try_vec_with_capacity<T>(cap: usize) -> Result<Vec<T>, ()> {
        let mut v = Vec::new();
        v.try_reserve_exact(cap).map_err(|_| ())?;
        Ok(v)
    }

    pub fn try_vec_none<T>(count: usize) -> Result<Vec<Option<T>>, ()> {
        let mut v = try_vec_with_capacity(count)?;
        v.resize_with(count, || None);
        Ok(v)
    }

    pub struct KernelMutex<T> {
        inner: Mutex<T>,
    }

    impl<T> KernelMutex<T> {
        pub fn new(_class: LockClass, val: T) -> Result<Self, i32> {
            Ok(Self {
                inner: Mutex::new(val),
            })
        }

        pub fn lock(&self) -> impl Deref<Target = T> + DerefMut + '_ {
            self.inner.lock().unwrap()
        }
    }

    pub struct KernelSpinLock<T> {
        inner: Mutex<T>,
    }

    impl<T> KernelSpinLock<T> {
        pub fn new(_class: LockClass, val: T) -> Result<Self, i32> {
            Ok(Self {
                inner: Mutex::new(val),
            })
        }

        pub fn lock(&self) -> impl Deref<Target = T> + DerefMut + '_ {
            self.inner.lock().unwrap()
        }
    }

    pub struct WaitQueue {
        kicked: AtomicBool,
        wake_count: AtomicU64,
    }

    impl WaitQueue {
        pub fn new() -> Result<Self, i32> {
            Ok(Self {
                kicked: AtomicBool::new(false),
                wake_count: AtomicU64::new(0),
            })
        }

        pub fn wake(&self) {
            self.kicked.store(true, Ordering::Release);
            self.wake_count.fetch_add(1, Ordering::AcqRel);
        }

        pub fn clear_kicked(&self) {
            self.kicked.store(false, Ordering::Release);
        }

        pub fn wait_timeout_ns(&self, _timeout_ns: Option<u64>) {}

        pub fn wake_count(&self) -> u64 {
            self.wake_count.load(Ordering::Acquire)
        }

        pub fn is_kicked(&self) -> bool {
            self.kicked.load(Ordering::Acquire)
        }
    }

    #[derive(Clone, Copy)]
    struct PinnedChunk {
        base_phys: u64,
        num_pages: usize,
    }

    /// Mock lazy/pinned user RAM arena mapping arbitrary pages or 2 MiB-aligned hugepages to
    /// heap-backed physical frames registered in `MockKernelEnv` (preserving Miri provenance).
    pub struct PinnedUserMem {
        pages: Mutex<Vec<Option<u64>>>,
        chunks: Mutex<Vec<PinnedChunk>>,
        allow_2m_hugepages: bool,
    }

    impl PinnedUserMem {
        pub fn new(num_pages: usize, allow_2m_hugepages: bool) -> Self {
            Self {
                pages: Mutex::new(vec![None; num_pages]),
                chunks: Mutex::new(Vec::new()),
                allow_2m_hugepages,
            }
        }

        pub fn num_pages(&self) -> usize {
            self.pages.lock().unwrap().len()
        }

        pub fn page_phys(&self, page_idx: usize) -> Option<u64> {
            self.page_phys_if_present(page_idx)
        }

        pub fn page_phys_if_present(&self, page_idx: usize) -> Option<u64> {
            self.pages.lock().unwrap().get(page_idx).copied().flatten()
        }

        pub fn fault_page_phys(&self, page_idx: usize) -> Option<u64> {
            self.fault_page_or_2m_phys(page_idx, false)
                .ok()
                .map(|(pa, _)| pa)
        }

        pub fn fault_page_or_2m_phys(
            &self,
            page_idx: usize,
            allow_2m: bool,
        ) -> Result<(u64, bool), i32> {
            let mut pages = self.pages.lock().unwrap();
            let total = pages.len();
            if page_idx >= total {
                return Err(-14);
            }
            if let Some(pa) = pages[page_idx] {
                return Ok((pa, false));
            }
            if allow_2m && self.allow_2m_hugepages {
                let block_start = page_idx & !511;
                if block_start + 512 <= total
                    && pages[block_start..block_start + 512]
                        .iter()
                        .all(Option::is_none)
                {
                    let (base_phys, _) = with_env(|e| e.alloc_phys_block(512, 512, true))
                        .ok_or(-12)?;
                    for k in 0..512 {
                        pages[block_start + k] = Some(base_phys + ((k as u64) << 12));
                    }
                    self.chunks.lock().unwrap().push(PinnedChunk {
                        base_phys,
                        num_pages: 512,
                    });
                    return Ok((base_phys, true));
                }
            }
            let (phys, _) = with_env(|e| e.alloc_phys_block(1, 1, true)).ok_or(-12)?;
            pages[page_idx] = Some(phys);
            self.chunks.lock().unwrap().push(PinnedChunk {
                base_phys: phys,
                num_pages: 1,
            });
            Ok((phys, false))
        }

        pub fn fault_range(&self, start_page: usize, nr_pages: usize) -> Result<(), i32> {
            if start_page + nr_pages > self.num_pages() {
                return Err(-14);
            }
            for p in start_page..start_page + nr_pages {
                if self.page_phys_if_present(p).is_none() {
                    let _ = self.fault_page_or_2m_phys(p, false)?;
                }
            }
            Ok(())
        }
    }

    impl Drop for PinnedUserMem {
        fn drop(&mut self) {
            for ch in self.chunks.lock().unwrap().drain(..) {
                with_env(|e| e.free_phys_block(ch.base_phys, ch.num_pages, true));
            }
        }
    }
}

#[path = "../../vmm-core-kmod/rust/src/doorbell.rs"]
mod doorbell;
#[path = "../../vmm-core-kmod/rust/src/lapic.rs"]
mod lapic;
#[path = "../../vmm-core-kmod/rust/src/pvclock.rs"]
mod pvclock;
#[path = "../../vmm-core-kmod/rust/src/stage2.rs"]
mod stage2;

mod tests {
    use core::sync::atomic::{AtomicU32, Ordering};
    use vmm_core::host::abi::{VcpuCommPage, SYNC_GPRS, SYNC_PC_PSTATE};
    use vmm_core::host::{DoorbellSpec, GpaMapFlags, HvError, IoSpace, MemAllocFlags, MpState};

    use crate::doorbell::DoorbellTable;
    use crate::kapi::{
        airlock_kapi_phys_to_virt, assert_no_leaked_pages, attach_thread_env, current_env_handle,
        reset_env, with_env, PinnedUserMem, PAGE_SIZE_4K,
    };
    use crate::lapic::{
        VcpuLapic, DEFAULT_APIC_BASE, MSR_IA32_APIC_BASE, MSR_IA32_TSC_DEADLINE, MSR_KVM_PV_EOI_EN,
    };
    use crate::pvclock::{
        PvClockState, MSR_KVM_SYSTEM_TIME_NEW, MSR_KVM_SYSTEM_TIME_OLD, MSR_KVM_WALL_CLOCK_NEW,
        MSR_KVM_WALL_CLOCK_OLD,
    };
    use crate::stage2::{Stage2Format, Stage2Mmu};

    const X2APIC_ID: u32 = 0x802;
    const X2APIC_VER: u32 = 0x803;
    const X2APIC_TPR: u32 = 0x808;
    const X2APIC_PPR: u32 = 0x80a;
    const X2APIC_EOI: u32 = 0x80b;
    const X2APIC_SVR: u32 = 0x80f;
    const X2APIC_ISR2: u32 = 0x812;
    const X2APIC_ISR3: u32 = 0x813;
    const X2APIC_IRR2: u32 = 0x822;
    const X2APIC_IRR3: u32 = 0x823;
    const X2APIC_ESR: u32 = 0x828;
    const X2APIC_ICR: u32 = 0x830;
    const X2APIC_LVT_TIMER: u32 = 0x832;
    const X2APIC_INIT_COUNT: u32 = 0x838;
    const X2APIC_CUR_COUNT: u32 = 0x839;
    const X2APIC_DIV_CONF: u32 = 0x83e;
    const X2APIC_SELF_IPI: u32 = 0x83f;

    fn run_isolated(f: impl FnOnce()) {
        reset_env();
        f();
        assert_no_leaked_pages();
        reset_env();
    }

    fn read_guest_u32(s2: &Stage2Mmu, gpa: u64) -> u32 {
        let hpa = s2.ensure_gpa_hpa(gpa, false).expect("mapped GPA");
        unsafe { (airlock_kapi_phys_to_virt(hpa) as *const u32).read_volatile() }
    }

    fn write_guest_u32(s2: &Stage2Mmu, gpa: u64, val: u32) {
        let hpa = s2.ensure_gpa_hpa(gpa, true).expect("writable mapped GPA");
        unsafe { (airlock_kapi_phys_to_virt(hpa) as *mut u32).write_volatile(val) };
    }

    // =========================================================================
    // 1. `doorbell.rs` unit tests
    // =========================================================================

    #[test]
    fn test_doorbell_pio_mmio_datamatch_and_unregister() {
        run_isolated(|| {
            let db = DoorbellTable::new().unwrap();

            // Invalid sizes and IoSpace codes must be rejected cleanly.
            for bad_sz in [0u8, 3, 5, 16] {
                assert_eq!(
                    db.register(DoorbellSpec::new(IoSpace::Pio, 0xc000, bad_sz, None, 1, 0)),
                    Err(HvError::InvalidParam)
                );
            }
            let mut bad_space = DoorbellSpec::new(IoSpace::Pio, 0xc000, 4, None, 1, 0);
            bad_space.space = 99;
            assert_eq!(db.register(bad_space), Err(HvError::InvalidParam));

            // Insert entries out of order across both PIO and MMIO so binary-search sort is verified.
            db.register(DoorbellSpec::new(IoSpace::Mmio, 0xfe00_1010, 4, Some(0x1122_3344), 9, 4))
                .unwrap();
            db.register(DoorbellSpec::new(IoSpace::Pio, 0xc050, 2, Some(0xabcd), 2, 1))
                .unwrap();
            db.register(DoorbellSpec::new(IoSpace::Pio, 0xc010, 1, Some(0xaa), 1, 0))
                .unwrap();
            db.register(DoorbellSpec::new(IoSpace::Pio, 0xc010, 8, Some(0x1122_3344_5566_7788), 1, 7))
                .unwrap();
            db.register(DoorbellSpec::new(IoSpace::Pio, 0xc010, 4, None, 3, 2))
                .unwrap();
            db.register(DoorbellSpec::new(IoSpace::Mmio, 0xfe00_0000, 4, None, 8, 3))
                .unwrap();

            // 1-byte datamatch masks upper bits cleanly; mismatch does not match.
            assert_eq!(db.match_pio(0xc010, 1, 0xffff_ffaa), Some((1, 0)));
            assert_eq!(db.match_pio(0xc010, 1, 0xab), None);

            // 2-byte datamatch masks upper bits.
            assert_eq!(db.match_pio(0xc050, 2, 0xffff_abcd), Some((2, 1)));
            assert_eq!(db.match_pio(0xc050, 2, 0xabce), None);

            // 4-byte wildcard matches both known value and `None` write data.
            assert_eq!(db.match_pio(0xc010, 4, 0), Some((3, 2)));
            assert_eq!(
                db.match_write(IoSpace::Pio, 0xc010, 4, None),
                Some((3, 2))
            );

            // 8-byte exact datamatch requires all 64 bits.
            assert_eq!(
                db.match_write(IoSpace::Pio, 0xc010, 8, Some(0x1122_3344_5566_7788)),
                Some((1, 7))
            );
            assert_eq!(
                db.match_write(IoSpace::Pio, 0xc010, 8, Some(0x1122_3344_5566_7789)),
                None
            );
            assert_eq!(db.match_write(IoSpace::Pio, 0xc010, 8, None), None);

            // MMIO exact vs wildcard isolation from PIO.
            assert_eq!(
                db.match_write(IoSpace::Mmio, 0xfe00_1010, 4, Some(0xdead_0000_1122_3344)),
                Some((9, 4))
            );
            assert_eq!(
                db.match_write(IoSpace::Mmio, 0xfe00_0000, 4, Some(0x99)),
                Some((8, 3))
            );
            assert_eq!(db.match_write(IoSpace::Mmio, 0xc010, 4, Some(0)), None);

            // Unregister exact `(space, addr, size)` keeps sibling sizes at same addr intact.
            db.unregister(IoSpace::Pio, 0xc010, 1).unwrap();
            assert_eq!(db.match_pio(0xc010, 1, 0xaa), None);
            assert_eq!(db.match_pio(0xc010, 4, 0), Some((3, 2)));
            assert_eq!(
                db.match_write(IoSpace::Pio, 0xc010, 8, Some(0x1122_3344_5566_7788)),
                Some((1, 7))
            );
        });
    }

    // =========================================================================
    // 2. `stage2.rs` unit tests (NPT + EPT, 4 KiB, 2 MiB hugepages & split, RO/RW)
    // =========================================================================

    fn verify_stage2_for_format(fmt: Stage2Format) {
        // 512 pages = 2 MiB + 16 extra pages for 4K slots & alignment testing.
        let arena_pages = 1024;
        let mem = PinnedUserMem::new(arena_pages, true);
        let s2 = Stage2Mmu::new(mem, 0, fmt).unwrap();

        let initial_gen = s2.tlb_gen();
        assert_ne!(s2.root_phys(), 0);

        // 4 KiB KernelOwned map + mem_write/read across page boundary + sub-page offset lookup.
        let kobj = s2.mem_alloc(8192, MemAllocFlags::empty()).unwrap();
        let pattern = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        s2.mem_write(kobj, 4092, &pattern).unwrap();
        let mut back = [0u8; 8];
        s2.mem_read(kobj, 4092, &mut back).unwrap();
        assert_eq!(back, pattern);

        s2.gpa_map(0x10_0000, 8192, kobj, 0, GpaMapFlags::RWX | GpaMapFlags::MEM_WB)
            .unwrap();
        let gen_after_map1 = s2.tlb_gen();
        assert!(gen_after_map1 > initial_gen);

        let hpa0 = s2.gpa_to_hpa(0x10_0123, true).unwrap();
        let hpa1 = s2.gpa_to_hpa(0x10_1abc, false).unwrap();
        assert_eq!(hpa0 & 0xfff, 0x123);
        assert_eq!(hpa1 & 0xfff, 0xabc);
        assert_eq!(s2.gpa_to_hpa(0x10_2000, false), None);

        // Read-only mapping must deny write lookup and write fault.
        let ro_obj = s2.mem_alloc(4096, MemAllocFlags::empty()).unwrap();
        s2.gpa_map(0x18_0000, 4096, ro_obj, 0, GpaMapFlags::READ | GpaMapFlags::MEM_WB)
            .unwrap();
        assert!(s2.gpa_to_hpa(0x18_0500, false).is_some());
        assert_eq!(s2.gpa_to_hpa(0x18_0500, true), None);
        assert_eq!(s2.handle_page_fault(0x18_0500, true), Ok(false));

        // Overlapping / unaligned / unsupported mapping checks.
        assert_eq!(
            s2.gpa_map(0x10_1000, 4096, ro_obj, 0, GpaMapFlags::RWX),
            Err(HvError::InvalidParam)
        );
        assert_eq!(
            s2.gpa_map(0x20_0001, 4096, ro_obj, 0, GpaMapFlags::RWX),
            Err(HvError::InvalidParam)
        );
        assert_eq!(
            s2.gpa_map(0x20_0000, 4096, ro_obj, 0, GpaMapFlags::WRITE),
            Err(HvError::Unsupported)
        );

        // Unmap 4 KiB slot -> `tlb_gen` increments and mapping disappears.
        s2.gpa_unmap(0x18_0000, 4096).unwrap();
        assert!(s2.tlb_gen() > gen_after_map1);
        assert_eq!(s2.gpa_to_hpa(0x18_0500, false), None);

        // 2 MiB SharedArena hugepage mapping at GPA `0x20_0000..0x40_0000`:
        // demand-fault triggers 2 MiB PDE creation (`debug_is_2m_mapped == true`).
        let huge_obj = s2
            .mem_alloc(2 << 20, MemAllocFlags::SHAREABLE)
            .unwrap();
        s2.gpa_map(
            0x20_0000,
            2 << 20,
            huge_obj,
            0,
            GpaMapFlags::RWX | GpaMapFlags::MEM_WB,
        )
        .unwrap();
        // Also allocate an extra 4K shared page after the 2M object so alignment edge is tested.
        assert_eq!(s2.handle_page_fault(0x20_0000, true), Ok(true));
        assert!(
            s2.debug_is_2m_mapped(0x20_0000),
            "expected 2 MiB PDE for {fmt:?}"
        );
        let hpa_2m_base = s2.gpa_to_hpa(0x20_0000, true).unwrap();
        assert_eq!(hpa_2m_base & ((2 << 20) - 1), 0);
        let hpa_mid = s2.gpa_to_hpa(0x32_3456, true).unwrap();
        assert_eq!(hpa_mid, hpa_2m_base + 0x12_3456);

        // Unmap a single 4 KiB page in the middle of the 2 MiB region -> triggers 2M -> 4K split
        // while preserving all neighboring 4 KiB pages!
        let split_gpa = 0x21_0000u64;
        let gen_before_split = s2.tlb_gen();
        s2.debug_unmap_subrange(split_gpa, PAGE_SIZE_4K);
        assert!(s2.tlb_gen() > gen_before_split);
        assert!(
            !s2.debug_is_2m_mapped(0x20_0000),
            "2 MiB PDE must be split to 4 KiB L1 PT for {fmt:?}"
        );
        assert_eq!(s2.gpa_to_hpa(split_gpa + 0x123, false), None);

        // Neighbors immediately before and after + edges of the 2 MiB range remain mapped!
        assert_eq!(
            s2.gpa_to_hpa(0x20_0080, true),
            Some(hpa_2m_base + 0x00080)
        );
        assert_eq!(
            s2.gpa_to_hpa(split_gpa - PAGE_SIZE_4K + 0x456, true),
            Some(hpa_2m_base + 0xf000 + 0x456)
        );
        assert_eq!(
            s2.gpa_to_hpa(split_gpa + PAGE_SIZE_4K + 0x789, true),
            Some(hpa_2m_base + 0x11000 + 0x789)
        );
        assert_eq!(
            s2.gpa_to_hpa(0x3f_f010, true),
            Some(hpa_2m_base + 0x1ff010)
        );

        // Clean unmap + Drop must free every L4/L3/L2/L1 PT and KernelOwned/SharedArena page.
        s2.gpa_unmap(0x20_0000, 2 << 20).unwrap();
        s2.gpa_unmap(0x10_0000, 8192).unwrap();
        s2.mem_free(huge_obj).unwrap();
        s2.mem_free(ro_obj).unwrap();
        s2.mem_free(kobj).unwrap();
        drop(s2);
    }

    #[test]
    fn test_stage2_npt_and_ept_4k_2m_split_and_drop() {
        run_isolated(|| verify_stage2_for_format(Stage2Format::Npt));
        run_isolated(|| verify_stage2_for_format(Stage2Format::Ept));
    }

    #[test]
    fn test_stage2_shared_coalescing_and_contig_runs() {
        run_isolated(|| {
            let mem = PinnedUserMem::new(512, true);
            let s2 = Stage2Mmu::new(mem, 0, Stage2Format::Npt).unwrap();

            // Allocate 3 shareable objects, free middle then ends, verify coalescing reuses whole arena.
            let o1 = s2.mem_alloc(4096, MemAllocFlags::SHAREABLE).unwrap();
            let o2 = s2.mem_alloc(8192, MemAllocFlags::SHAREABLE).unwrap();
            let o3 = s2.mem_alloc(4096, MemAllocFlags::SHAREABLE).unwrap();
            s2.mem_free(o2).unwrap();
            s2.mem_free(o1).unwrap();
            s2.mem_free(o3).unwrap();

            let whole = s2.mem_alloc(512 * 4096, MemAllocFlags::SHAREABLE).unwrap();
            s2.gpa_map(0x40_0000, 512 * 4096, whole, 0, GpaMapFlags::RWX | GpaMapFlags::MEM_WB)
                .unwrap();

            let runs = s2.collect_gpa_hpa_runs(0x40_0000, 8192, true).unwrap();
            assert!(!runs.is_empty());
            let total_bytes: u64 = runs.iter().map(|(_, len)| *len).sum();
            assert_eq!(total_bytes, 8192);
        });
    }

    // =========================================================================
    // 3. `lapic.rs` unit tests
    // =========================================================================

    #[test]
    fn test_lapic_irr_isr_ppr_tpr_eoi() {
        run_isolated(|| {
            let lapic = VcpuLapic::new(0).unwrap();

            // Fixed vectors < 16 ignored; enable APIC SVR=0x1ff by default.
            lapic.set_irr(5);
            assert!(!lapic.has_pending_irr());

            // Inject 0x42 while TPR=0x50 -> masked (`(0x42 & 0xf0) <= 0x50`).
            lapic.try_wrmsr(X2APIC_TPR, 0x50).unwrap();
            lapic.set_irr(0x42);
            assert_eq!(lapic.try_rdmsr(X2APIC_PPR), Some(0x50));
            assert_eq!(lapic.pop_injectable_interrupt(true), (None, false));

            // Inject 0x61 (`0x60 > 0x50`): window exit if `guest_if=false`, delivers if `true`.
            lapic.set_irr(0x61);
            assert_eq!(lapic.pop_injectable_interrupt(false), (None, true));
            assert_eq!(lapic.pop_injectable_interrupt(true), (Some(0x61), true));
            assert_eq!(lapic.try_rdmsr(X2APIC_ISR3), Some(1u64 << (0x61 - 96)));
            assert_eq!(lapic.try_rdmsr(X2APIC_PPR), Some(0x60));

            // Lowering TPR=0 keeps PPR=0x60 while 0x61 is in ISR -> 0x42 stays blocked!
            lapic.try_wrmsr(X2APIC_TPR, 0x00).unwrap();
            assert_eq!(lapic.try_rdmsr(X2APIC_PPR), Some(0x60));
            assert_eq!(lapic.pop_injectable_interrupt(true), (None, false));

            // EOI clears 0x61, drops PPR to 0, exposes 0x42!
            lapic.try_wrmsr(X2APIC_EOI, 0).unwrap();
            assert_eq!(lapic.try_rdmsr(X2APIC_ISR3), Some(0));
            assert_eq!(lapic.try_rdmsr(X2APIC_PPR), Some(0));
            assert_eq!(lapic.pop_injectable_interrupt(true), (Some(0x42), false));
            assert_eq!(lapic.try_rdmsr(X2APIC_ISR2), Some(1u64 << (0x42 - 64)));

            lapic.try_wrmsr(X2APIC_EOI, 0).unwrap();
            assert_eq!(lapic.try_rdmsr(X2APIC_ISR2), Some(0));
            assert_eq!(lapic.try_rdmsr(X2APIC_PPR), Some(0));
        });
    }

    #[test]
    fn test_lapic_pv_eoi_subpage_offset_and_tlb_invalidation() {
        run_isolated(|| {
            let mem = PinnedUserMem::new(16, false);
            let s2 = Stage2Mmu::new(mem, 0, Stage2Format::Npt).unwrap();
            let obj = s2.mem_alloc(8192, MemAllocFlags::empty()).unwrap();
            s2.gpa_map(0x10_0000, 8192, obj, 0, GpaMapFlags::RWX | GpaMapFlags::MEM_WB)
                .unwrap();

            let lapic = VcpuLapic::new(0).unwrap();
            let pv_gpa = 0x10_0040u64; // non-zero sub-page offset +0x40
            write_guest_u32(&s2, pv_gpa, 0xdead_beef);

            // Unaligned GPA must fail (#GP).
            assert_eq!(lapic.try_wrmsr_pv_eoi(MSR_KVM_PV_EOI_EN, pv_gpa | 2 | 1, &s2), Some(Err(())));

            assert_eq!(lapic.try_wrmsr_pv_eoi(MSR_KVM_PV_EOI_EN, pv_gpa | 1, &s2), Some(Ok(())));
            assert_eq!(lapic.try_rdmsr_pv_eoi(MSR_KVM_PV_EOI_EN), Some(pv_gpa | 1));
            assert_eq!(read_guest_u32(&s2, pv_gpa), 0);

            // Inject vector 0x45, enter guest (`sync_pv_eoi_to_guest`) -> bit 0 becomes 1.
            lapic.set_irr(0x45);
            assert_eq!(lapic.pop_injectable_interrupt(true), (Some(0x45), false));
            lapic.sync_pv_eoi_to_guest(&s2);
            assert_eq!(read_guest_u32(&s2, pv_gpa) & 1, 1);

            // Guest executes PV-EOI `btr [pv_eoi], 0` (clears bit 0 without X2APIC_EOI exit).
            write_guest_u32(&s2, pv_gpa, 0);
            lapic.sync_pv_eoi_from_guest(&s2);
            assert_eq!(lapic.try_rdmsr(X2APIC_ISR2), Some(0));

            // Bump `tlb_gen` via another Stage-2 mapping -> `needs_pv_eoi_refresh` must fire,
            // refresh succeeds, and a second vector delivery sets bit 0 cleanly.
            let extra = s2.mem_alloc(4096, MemAllocFlags::empty()).unwrap();
            s2.gpa_map(0x11_0000, 4096, extra, 0, GpaMapFlags::RWX | GpaMapFlags::MEM_WB)
                .unwrap();
            assert!(lapic.needs_pv_eoi_refresh(&s2));
            lapic.refresh_pv_eoi_cache(&s2);
            assert!(!lapic.needs_pv_eoi_refresh(&s2));

            lapic.set_irr(0x45);
            assert_eq!(lapic.pop_injectable_interrupt(true), (Some(0x45), false));
            lapic.sync_pv_eoi_to_guest(&s2);
            assert_eq!(read_guest_u32(&s2, pv_gpa) & 1, 1);

            // If guest does NOT clear bit 0 (took an unrelated exit), `sync_pv_eoi_from_guest`
            // keeps ISR set and clears bit 0 for next entry.
            lapic.sync_pv_eoi_from_guest(&s2);
            assert_ne!(lapic.try_rdmsr(X2APIC_ISR2).unwrap(), 0);
            assert_eq!(read_guest_u32(&s2, pv_gpa) & 1, 0);
        });
    }

    #[test]
    fn test_lapic_x2apic_and_xapic_mmio_regs_and_emulation() {
        run_isolated(|| {
            let mem = PinnedUserMem::new(16, false);
            let s2 = Stage2Mmu::new(mem, 0, Stage2Format::Npt).unwrap();
            let lapic = VcpuLapic::new(3).unwrap();

            assert_eq!(lapic.try_rdmsr(X2APIC_ID), Some(3));
            assert_eq!(lapic.try_rdmsr(X2APIC_VER), Some(0x0005_0014));
            assert_eq!(lapic.try_rdmsr(MSR_IA32_APIC_BASE), Some(DEFAULT_APIC_BASE | (1 << 11)));
            assert!(lapic.in_xapic_mmio_range(DEFAULT_APIC_BASE + 0x20));
            assert!(!lapic.in_xapic_mmio_range(DEFAULT_APIC_BASE + 0x2000));

            // xAPIC MMIO read/write for ID, SVR, ESR, ICR_HI/LO.
            assert_eq!(lapic.xapic_mmio_read(0x020), 3 << 24);
            lapic.xapic_mmio_write(0x0f0, 0x1ff);
            assert_eq!(lapic.try_rdmsr(X2APIC_SVR), Some(0x1ff));
            lapic.xapic_mmio_write(0x280, 0x1234); // ESR writes clear ESR.
            assert_eq!(lapic.try_rdmsr(X2APIC_ESR), Some(0));

            // Self-IPI via x2APIC MSR.
            assert!(lapic.try_wrmsr(X2APIC_SELF_IPI, 0x41).is_some());
            assert_eq!(lapic.try_rdmsr(X2APIC_IRR2), Some(1u64 << (0x41 - 64)));

            // Test xAPIC MMIO instruction decode (`mov eax, [rbx]` = `8b 03`) and (`mov [rbx], 0x33` = `c7 03 ...`).
            let mut comm = VcpuCommPage::default();
            comm.x86_mut().efer = 1 << 10;
            comm.x86_mut().cs.access = (1 << 13) | 0x9b;
            comm.x86_mut().rip = 0x1000;
            comm.exit.insn_len = 2;
            comm.exit.insn[..2].copy_from_slice(&[0x8b, 0x03]); // mov eax, [rbx]
            lapic.emulate_xapic_mmio(DEFAULT_APIC_BASE + 0x020, &s2, &mut comm)
                .unwrap();
            assert_eq!(comm.x86().gprs[0], 3 << 24);
            assert_eq!(comm.x86().rip, 0x1002);
            assert_ne!(comm.dirty_regs & (SYNC_GPRS | SYNC_PC_PSTATE), 0);

            // Switch to x2APIC (`EXTD` bit 10) -> xAPIC MMIO range disables.
            lapic.try_wrmsr(MSR_IA32_APIC_BASE, DEFAULT_APIC_BASE | (1 << 11) | (1 << 10))
                .unwrap();
            assert!(!lapic.in_xapic_mmio_range(DEFAULT_APIC_BASE + 0x20));
        });
    }

    #[test]
    fn test_lapic_vapic_page_and_pv_eoi_suppression() {
        run_isolated(|| {
            let mem = PinnedUserMem::new(16, false);
            let s2 = Stage2Mmu::new(mem, 0, Stage2Format::Npt).unwrap();
            let obj = s2.mem_alloc(4096, MemAllocFlags::empty()).unwrap();
            s2.gpa_map(0x10_0000, 4096, obj, 0, GpaMapFlags::RWX | GpaMapFlags::MEM_WB)
                .unwrap();

            let lapic = VcpuLapic::new_with_vapic(3, true).unwrap();
            assert!(lapic.apicv_enabled());
            let vapic_pa = lapic.vapic_pa();
            assert_ne!(vapic_pa, 0);

            let read_vp = |off: u64| unsafe {
                let va = airlock_kapi_phys_to_virt(vapic_pa).add(off as usize) as *const u32;
                core::ptr::read_volatile(va)
            };
            let write_vp = |off: u64, val: u32| unsafe {
                let va = airlock_kapi_phys_to_virt(vapic_pa).add(off as usize) as *mut u32;
                core::ptr::write_volatile(va, val);
            };

            // Verify architectural initial values in virtual-APIC page.
            assert_eq!(read_vp(0x020), 3); // x2APIC ID
            assert_eq!(read_vp(0x030), 0x0005_0014); // VER
            assert_eq!(read_vp(0x0d0), 1 << 3); // x2APIC LDR
            assert_eq!(read_vp(0x0f0), 0x1ff); // SVR
            assert_eq!(read_vp(0x320), 0x1_0000); // LVT_TIMER masked

            // `set_irr` / `set_irr_from_irq` stage into software `irr` without touching `vapic_page`.
            lapic.set_irr(0x42);
            assert!(lapic.set_irr_from_irq(0x65));
            assert!(lapic.has_pending_irr());
            assert_eq!(lapic.highest_vapic_irr(), 0x65);
            assert_eq!(read_vp(0x200 + 2 * 0x10), 0);
            assert_eq!(read_vp(0x200 + 3 * 0x10), 0);
            assert_eq!(lapic.try_rdmsr(X2APIC_IRR2), Some(1u64 << (0x42 & 31)));
            assert_eq!(lapic.try_rdmsr(X2APIC_IRR3), Some(1u64 << (0x65 & 31)));

            // `sync_irr_to_vapic` drains staged bits into `vapic_page[VIRR]` and preserves
            // hardware-set bits already in `vapic_page[VIRR]` (e.g. timer vector `0xec`).
            write_vp(0x200 + 7 * 0x10, 1u32 << (0xec & 31));
            assert_eq!(lapic.sync_irr_to_vapic(), 0xec);
            assert_eq!(read_vp(0x200 + 2 * 0x10), 1u32 << (0x42 & 31));
            assert_eq!(read_vp(0x200 + 3 * 0x10), 1u32 << (0x65 & 31));
            assert_eq!(read_vp(0x200 + 7 * 0x10), 1u32 << (0xec & 31));

            // Clear hardware-delivered `0xec`; remaining highest in `vapic_page[VIRR]` is `0x65`.
            write_vp(0x200 + 7 * 0x10, 0);
            assert_eq!(lapic.sync_irr_to_vapic(), 0x65);

            // `set_tpr_cr8` mirrors into `VTPR` (0x080) and `VPPR` (0x0a0).
            lapic.set_tpr_cr8(0x5);
            assert_eq!(lapic.tpr(), 5);
            assert_eq!(read_vp(0x080), 0x50);
            assert_eq!(read_vp(0x0a0), 0x50);

            // Software `pop_injectable_interrupt` syncs staged `irr` and updates `VISR`.
            lapic.set_tpr_cr8(0);
            lapic.set_irr(0x71);
            assert_eq!(lapic.pop_injectable_interrupt(true), (Some(0x71), true));
            assert_eq!(lapic.highest_vapic_isr(), 0x71);
            assert_eq!(read_vp(0x100 + 3 * 0x10), 1u32 << (0x71 & 31));

            let pv_gpa = 0x10_0040u64;
            assert_eq!(lapic.try_wrmsr_pv_eoi(MSR_KVM_PV_EOI_EN, pv_gpa | 1, &s2), Some(Ok(())));
            lapic.sync_pv_eoi_to_guest(&s2);
            assert_eq!(read_guest_u32(&s2, pv_gpa), 0);

            // INIT/SIPI reset clears VIRR/VISR/VTPR and restores architectural defaults.
            lapic.reset_on_init_sipi();
            assert!(!lapic.has_pending_irr());
            assert_eq!(lapic.highest_vapic_irr(), 0);
            assert_eq!(lapic.highest_vapic_isr(), 0);
            assert_eq!(read_vp(0x080), 0);
            assert_eq!(read_vp(0x020), 3);

            // Concurrent remote `set_irr` into dword 7 (`0xfb`/`0xfc`) while vCPU thread executes
            // non-locked RMW clearing `0xec` (simulating hardware VID) followed by `sync_irr_to_vapic`:
            // zero SMP IPI vectors may be dropped.
            let env = current_env_handle();
            let sent = core::sync::atomic::AtomicUsize::new(0);
            let acked = core::sync::atomic::AtomicUsize::new(0);
            let rounds = 128usize;

            std::thread::scope(|scope| {
                let lapic_ref = &lapic;
                let sent_ref = &sent;
                let acked_ref = &acked;
                let sender_env = env.clone();

                let sender = scope.spawn(move || {
                    let _attach = attach_thread_env(sender_env);
                    for r in 0..rounds {
                        while acked_ref.load(Ordering::Acquire) != r {
                            core::hint::spin_loop();
                        }
                        lapic_ref.set_irr(0xfb);
                        lapic_ref.set_irr(0xfc);
                        sent_ref.store(r + 1, Ordering::Release);
                    }
                });

                let ec_mask = 1u32 << (0xec & 31);
                let fb_mask = 1u32 << (0xfb & 31);
                let fc_mask = 1u32 << (0xfc & 31);
                let mut seen_fb = 0usize;
                let mut seen_fc = 0usize;
                let mut cur_round = 0usize;

                while cur_round < rounds {
                    // Simulate non-locked hardware VID write clearing `0xec` in dword 7 (`0x270`)
                    // concurrently with remote `set_irr(0xfb/0xfc)`.
                    write_vp(0x200 + 7 * 0x10, read_vp(0x200 + 7 * 0x10) | ec_mask);
                    let cur = read_vp(0x200 + 7 * 0x10);
                    write_vp(0x200 + 7 * 0x10, cur & !ec_mask);

                    let _ = lapic.sync_irr_to_vapic();
                    let w7 = read_vp(0x200 + 7 * 0x10);
                    if sent.load(Ordering::Acquire) == cur_round + 1
                        && (w7 & fb_mask) != 0
                        && (w7 & fc_mask) != 0
                    {
                        seen_fb += 1;
                        seen_fc += 1;
                        write_vp(0x200 + 7 * 0x10, w7 & !(fb_mask | fc_mask));
                        cur_round += 1;
                        acked.store(cur_round, Ordering::Release);
                    }
                }
                sender.join().unwrap();
                assert_eq!(seen_fb, rounds);
                assert_eq!(seen_fc, rounds);
            });
        });
    }

    #[test]
    fn test_lapic_timers_tsc_deadline_oneshot_and_periodic() {
        run_isolated(|| {
            let lapic = VcpuLapic::new(0).unwrap();
            with_env(|e| {
                e.tsc = 1_000_000;
                e.tsc_khz = 1_000_000; // 1 GHz => 1 cycle == 1 ns
            });

            // 1. TSC-deadline mode (vector 0x44, unmasked, mode = 0b10 << 17).
            lapic.try_wrmsr(X2APIC_LVT_TIMER, (0b10 << 17) | 0x44)
                .unwrap();
            lapic.try_wrmsr(MSR_IA32_TSC_DEADLINE, 1_005_000).unwrap();
            assert_eq!(lapic.active_timeout_ns(), Some(5_000));
            assert!(!lapic.has_pending_irr());

            with_env(|e| e.tsc = 1_005_000);
            assert!(lapic.has_pending_irr());
            assert_eq!(lapic.active_timeout_ns(), None);
            assert_eq!(lapic.pop_injectable_interrupt(true), (Some(0x44), false));
            lapic.try_wrmsr(X2APIC_EOI, 0).unwrap();

            // 1b. TSC-deadline honors non-zero `tsc_offset` (positive and wrapping/negative).
            lapic.set_tsc_offset(500_000);
            lapic.try_wrmsr(MSR_IA32_TSC_DEADLINE, 1_510_000).unwrap();
            assert_eq!(lapic.active_timeout_ns(), Some(5_000));
            assert!(!lapic.has_pending_irr());
            with_env(|e| e.tsc = 1_010_000);
            assert!(lapic.has_pending_irr());
            assert_eq!(lapic.pop_injectable_interrupt(true), (Some(0x44), false));
            lapic.try_wrmsr(X2APIC_EOI, 0).unwrap();

            lapic.set_tsc_offset(0u64.wrapping_sub(900_000));
            lapic.try_wrmsr(MSR_IA32_TSC_DEADLINE, 113_000).unwrap();
            assert_eq!(lapic.active_timeout_ns(), Some(3_000));
            with_env(|e| e.tsc = 1_013_000);
            assert!(lapic.has_pending_irr());
            assert_eq!(lapic.pop_injectable_interrupt(true), (Some(0x44), false));
            lapic.try_wrmsr(X2APIC_EOI, 0).unwrap();
            lapic.set_tsc_offset(0);

            // 2. One-shot countdown timer (`DIV_CONF = 0xb` => div 1, `INIT_COUNT = 2000` => 2000 ns).
            lapic.try_wrmsr(X2APIC_DIV_CONF, 0xb).unwrap();
            lapic.try_wrmsr(X2APIC_LVT_TIMER, 0x48).unwrap();
            lapic.try_wrmsr(X2APIC_INIT_COUNT, 2000).unwrap();
            with_env(|e| e.tsc += 500);
            assert_eq!(lapic.try_rdmsr(X2APIC_CUR_COUNT), Some(1500));
            assert_eq!(lapic.active_timeout_ns(), Some(1500));
            assert!(!lapic.has_pending_irr());

            with_env(|e| e.tsc += 1500);
            assert_eq!(lapic.try_rdmsr(X2APIC_CUR_COUNT), Some(0));
            assert!(lapic.has_pending_irr());
            assert_eq!(lapic.pop_injectable_interrupt(true), (Some(0x48), false));
            lapic.try_wrmsr(X2APIC_EOI, 0).unwrap();

            // 3. Periodic countdown timer (`INIT_COUNT = 1000`).
            lapic.try_wrmsr(X2APIC_LVT_TIMER, (0b01 << 17) | 0x49)
                .unwrap();
            lapic.try_wrmsr(X2APIC_INIT_COUNT, 1000).unwrap();
            with_env(|e| e.tsc += 1000);
            assert_eq!(lapic.pop_injectable_interrupt(true), (Some(0x49), false));
            lapic.try_wrmsr(X2APIC_EOI, 0).unwrap();
            with_env(|e| e.tsc += 1000);
            assert_eq!(lapic.pop_injectable_interrupt(true), (Some(0x49), false));
            lapic.try_wrmsr(X2APIC_EOI, 0).unwrap();
        });
    }

    #[test]
    fn test_lapic_init_sipi_mp_state_and_resched_kick() {
        run_isolated(|| {
            let bsp = VcpuLapic::new(0).unwrap();
            let ap = VcpuLapic::new(1).unwrap();

            assert_eq!(bsp.mp_state(), MpState::Runnable);
            assert_eq!(ap.mp_state(), MpState::Uninitialized);

            // BSP ignores INIT/SIPI.
            bsp.receive_init();
            bsp.receive_sipi(0x08);
            assert_eq!(bsp.mp_state(), MpState::Runnable);
            assert_eq!(bsp.take_sipi(), None);

            // AP transitions Uninitialized -> InitReceived -> SipiReceived -> Runnable at 0x08 << 12.
            ap.receive_init();
            assert_eq!(ap.mp_state(), MpState::InitReceived);
            ap.receive_sipi(0x08);
            assert_eq!(ap.mp_state(), MpState::SipiReceived);
            assert_eq!(ap.take_sipi(), Some(0x08));
            assert_eq!(ap.mp_state(), MpState::Runnable);
            assert!(ap.kick_wq.wake_count() >= 2);

            // Halted vCPU transitions back to Runnable + kicks when IRR injected, and sends IPI resched
            // when `on_cpu` is a different physical CPU.
            unsafe {
                let slot = ap.on_cpu_mut_ptr();
                AtomicU32::from_ptr(slot).store(2, Ordering::SeqCst);
            }
            ap.set_mp_state(MpState::Halted);
            ap.set_irr(0x46);
            assert_eq!(ap.mp_state(), MpState::Runnable);
            with_env(|e| assert!(e.resched_log.contains(&2)));
        });
    }

    // =========================================================================
    // 4. `pvclock.rs` unit tests
    // =========================================================================

    #[test]
    fn test_pvclock_wall_and_system_time_subpage_and_straddle_guard() {
        run_isolated(|| {
            let mem = PinnedUserMem::new(16, false);
            let s2 = Stage2Mmu::new(mem, 0, Stage2Format::Npt).unwrap();
            let obj = s2.mem_alloc(8192, MemAllocFlags::empty()).unwrap();
            s2.gpa_map(0x10_0000, 8192, obj, 0, GpaMapFlags::RWX | GpaMapFlags::MEM_WB)
                .unwrap();

            let pvc = PvClockState::new();
            with_env(|e| {
                e.tsc_khz = 3_200_000; // 3.2 GHz
                e.tsc = 6_400_000_000;
                e.mono_ns = 12_345_678_900;
                e.real_ns = 1_700_000_012_345_678_900; // boot wall = 1_700_000_000s + 0ns
            });

            // 1. Wall clock at non-zero sub-page offset +0x40.
            let wc_gpa = 0x10_0040u64;
            assert!(pvc.try_wrmsr(0, MSR_KVM_WALL_CLOCK_NEW, wc_gpa, &s2));
            assert_eq!(pvc.try_rdmsr(0, MSR_KVM_WALL_CLOCK_NEW), Some(wc_gpa));
            assert_eq!(pvc.try_rdmsr(0, MSR_KVM_WALL_CLOCK_OLD), Some(wc_gpa));
            assert_eq!(read_guest_u32(&s2, wc_gpa), 2);
            assert_eq!(read_guest_u32(&s2, wc_gpa + 4), 1_700_000_000);
            assert_eq!(read_guest_u32(&s2, wc_gpa + 8), 0);

            // Second write increments version even (+2 => 4).
            with_env(|e| e.real_ns += 250_000_000);
            assert!(pvc.try_wrmsr(0, MSR_KVM_WALL_CLOCK_OLD, wc_gpa, &s2));
            assert_eq!(read_guest_u32(&s2, wc_gpa), 4);
            assert_eq!(read_guest_u32(&s2, wc_gpa + 8), 250_000_000);

            // 2. System time at sub-page offset +0x80 with enable bit 0.
            let ti_gpa = 0x10_0080u64;
            assert!(pvc.try_wrmsr(0, MSR_KVM_SYSTEM_TIME_NEW, ti_gpa | 1, &s2));
            assert_eq!(pvc.try_rdmsr(0, MSR_KVM_SYSTEM_TIME_NEW), Some(ti_gpa | 1));
            assert_eq!(pvc.try_rdmsr(0, MSR_KVM_SYSTEM_TIME_OLD), Some(ti_gpa | 1));
            assert_eq!(read_guest_u32(&s2, ti_gpa), 2);
            let hpa = s2.gpa_to_hpa(ti_gpa, false).unwrap();
            let base_ptr = unsafe { airlock_kapi_phys_to_virt(hpa) };
            let tsc_ts = unsafe { (base_ptr.add(8) as *const u64).read_unaligned() };
            let sys_ns = unsafe { (base_ptr.add(16) as *const u64).read_unaligned() };
            let mul = unsafe { (base_ptr.add(24) as *const u32).read_unaligned() };
            let shift = unsafe { (base_ptr.add(28) as *const i8).read() };
            let flags = unsafe { base_ptr.add(29).read() };
            assert_eq!(tsc_ts, 6_400_000_000);
            assert_eq!(sys_ns, 12_345_678_900);
            assert_ne!(mul, 0);
            assert_eq!(flags, 1); // PVCLOCK_TSC_STABLE_BIT
            // Verify pvclock math against 3.2 GHz (`delta_ns = (delta_tsc << shift) * mul >> 32`):
            let delta_tsc = 3_200_000_000u64; // 1.0s
            let shifted = if shift >= 0 {
                (delta_tsc as u128) << (shift as u32)
            } else {
                (delta_tsc as u128) >> ((-shift) as u32)
            };
            let calc_ns = ((shifted * (mul as u128)) >> 32) as u64;
            assert!((999_999_000..=1_000_001_000).contains(&calc_ns));

            // 3. Page-straddling GPAs must be safely ignored with ZERO OOB writes!
            let next_page = 0x10_1000u64;
            write_guest_u32(&s2, next_page, 0xfeed_face);
            let wc_straddle = 0x10_0ff8u64; // offset 0xff8 > 4096 - 12
            write_guest_u32(&s2, wc_straddle, 0x1111_2222);
            assert!(pvc.try_wrmsr(0, MSR_KVM_WALL_CLOCK_NEW, wc_straddle, &s2));
            assert_eq!(read_guest_u32(&s2, wc_straddle), 0x1111_2222);
            assert_eq!(read_guest_u32(&s2, next_page), 0xfeed_face);

            let ti_straddle = 0x10_0fe4u64; // offset 0xfe4 > 4096 - 32
            write_guest_u32(&s2, ti_straddle, 0x3333_4444);
            assert!(pvc.try_wrmsr(0, MSR_KVM_SYSTEM_TIME_NEW, ti_straddle | 1, &s2));
            assert_eq!(read_guest_u32(&s2, ti_straddle), 0x3333_4444);
            assert_eq!(read_guest_u32(&s2, next_page), 0xfeed_face);
        });
    }

    // =========================================================================
    // 5. Concurrent lock-free / RCU-style protocol tests (cargo test + Miri)
    // =========================================================================

    #[test]
    fn test_lapic_pv_eoi_concurrent_tlb_invalidation_and_delivery() {
        run_isolated(|| {
            let env = current_env_handle();
            let mem = PinnedUserMem::new(16, false);
            let s2 = Stage2Mmu::new(mem, 0, Stage2Format::Npt).unwrap();
            let obj_a = s2.mem_alloc(4096, MemAllocFlags::empty()).unwrap();
            let obj_b = s2.mem_alloc(4096, MemAllocFlags::empty()).unwrap();
            let pv_gpa = 0x1_0000u64;
            s2.gpa_map(pv_gpa, 4096, obj_a, 0, GpaMapFlags::RWX | GpaMapFlags::MEM_WB)
                .unwrap();

            let lapic = VcpuLapic::new(0).unwrap();
            assert_eq!(
                lapic.try_wrmsr_pv_eoi(MSR_KVM_PV_EOI_EN, pv_gpa | 1, &s2),
                Some(Ok(()))
            );

            std::thread::scope(|scope| {
                let s2_ref = &s2;
                let lapic_ref = &lapic;
                let env_a = env.clone();
                let env_b = env.clone();

                let mapper = scope.spawn(move || {
                    let _attach = attach_thread_env(env_a);
                    for i in 0..48u32 {
                        let _ = s2_ref.gpa_unmap(pv_gpa, 4096);
                        let obj = if i % 2 == 0 { obj_b } else { obj_a };
                        s2_ref
                            .gpa_map(pv_gpa, 4096, obj, 0, GpaMapFlags::RWX | GpaMapFlags::MEM_WB)
                            .unwrap();
                        if lapic_ref.needs_pv_eoi_refresh(s2_ref) {
                            lapic_ref.refresh_pv_eoi_cache(s2_ref);
                        }
                    }
                });

                let vcpu = scope.spawn(move || {
                    let _attach = attach_thread_env(env_b);
                    for _ in 0..48u32 {
                        lapic_ref.set_irr(0x50);
                        let _ = lapic_ref.pop_injectable_interrupt(true);
                        lapic_ref.sync_pv_eoi_to_guest(s2_ref);
                        lapic_ref.sync_pv_eoi_from_guest(s2_ref);
                        let _ = lapic_ref.try_wrmsr(X2APIC_EOI, 0);
                    }
                });

                mapper.join().unwrap();
                vcpu.join().unwrap();
            });

            // Reconcile cached HPA after concurrent TLB generations and verify clean PV-EOI roundtrip.
            lapic.refresh_pv_eoi_cache(&s2);
            assert!(!lapic.needs_pv_eoi_refresh(&s2));
            lapic.set_irr(0x51);
            assert_eq!(lapic.pop_injectable_interrupt(true), (Some(0x51), false));
            lapic.sync_pv_eoi_to_guest(&s2);
            assert_eq!(read_guest_u32(&s2, pv_gpa) & 1, 1);
            write_guest_u32(&s2, pv_gpa, 0);
            lapic.sync_pv_eoi_from_guest(&s2);
            assert_eq!(lapic.try_rdmsr(X2APIC_ISR2), Some(0));
        });
    }

    #[test]
    fn test_doorbell_concurrent_register_unregister_and_match() {
        run_isolated(|| {
            let env = current_env_handle();
            let db = DoorbellTable::new().unwrap();
            db.register(DoorbellSpec::new(IoSpace::Mmio, 0xfe00_0000, 4, None, 0, 0))
                .unwrap();
            db.register(DoorbellSpec::new(
                IoSpace::Pio,
                0x03f8,
                1,
                Some(0xaa),
                1,
                2,
            ))
            .unwrap();

            std::thread::scope(|scope| {
                let db_ref = &db;
                let env_r = env.clone();
                let env_p = env.clone();
                let env_m = env.clone();

                let reader = scope.spawn(move || {
                    let _attach = attach_thread_env(env_r);
                    for _ in 0..64u32 {
                        assert_eq!(
                            db_ref.match_write(IoSpace::Mmio, 0xfe00_0000, 4, Some(1)),
                            Some((0, 0))
                        );
                        assert_eq!(db_ref.match_pio(0x03f8, 1, 0xaa), Some((1, 2)));
                    }
                });

                let pio_writer = scope.spawn(move || {
                    let _attach = attach_thread_env(env_p);
                    for i in 0..32u64 {
                        let port = 0xc000 + i * 4;
                        db_ref
                            .register(DoorbellSpec::new(IoSpace::Pio, port, 4, Some(i), 2, 0))
                            .unwrap();
                        db_ref.unregister(IoSpace::Pio, port, 4).unwrap();
                    }
                });

                let mmio_writer = scope.spawn(move || {
                    let _attach = attach_thread_env(env_m);
                    for i in 0..32u64 {
                        let addr = 0xfe00_1000 + i * 0x10;
                        db_ref
                            .register(DoorbellSpec::new(IoSpace::Mmio, addr, 4, None, 3, 1))
                            .unwrap();
                        db_ref.unregister(IoSpace::Mmio, addr, 4).unwrap();
                    }
                });

                reader.join().unwrap();
                pio_writer.join().unwrap();
                mmio_writer.join().unwrap();
            });

            assert_eq!(
                db.match_write(IoSpace::Mmio, 0xfe00_0000, 4, Some(1)),
                Some((0, 0))
            );
            assert_eq!(db.match_pio(0x03f8, 1, 0xaa), Some((1, 2)));
            assert_eq!(db.match_pio(0xc000, 4, 0), None);
            assert_eq!(db.match_write(IoSpace::Mmio, 0xfe00_1000, 4, None), None);
        });
    }
}
