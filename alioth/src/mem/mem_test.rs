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

use std::io;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::sync::Arc;

use assert_matches::assert_matches;
use parking_lot::Mutex;
use tempfile::tempfile;

#[cfg(target_arch = "aarch64")]
use crate::arch::layout::IO_START;
use crate::hv::VmEntry;
use crate::hv::tests::TestVm;
use crate::mem::emulated::{Action, ChangeLayout, Mmio};
use crate::mem::mapped::{ArcMemPages, Ram};
use crate::mem::{
    Error, IoRegion, LayoutChanged, LayoutUpdated, MarkPrivateMemory, MemBackend, MemRange,
    MemRegion, MemRegionCallback, MemRegionEntry, MemRegionType, MemSpec, Memory, Result,
};

const PAGE: u64 = 0x1000;

#[test]
fn test_mark_private_memory_multi_range_and_before_first_slot() {
    let mem = Memory::new();
    let p1 = ArcMemPages::from_anonymous(PAGE as usize, None, None).unwrap();
    let p2 = ArcMemPages::from_anonymous(PAGE as usize, None, None).unwrap();
    let p3 = ArcMemPages::from_anonymous(PAGE as usize, None, None).unwrap();
    let p4 = ArcMemPages::from_anonymous(PAGE as usize, None, None).unwrap();

    // Composite region at 0x2000: [Ram(4K), Ram(4K), Span(4K), DevMem(4K)] = 16K
    let composite = Arc::new(MemRegion {
        ranges: vec![
            MemRange::Ram(p1),
            MemRange::Ram(p2),
            MemRange::Span(PAGE),
            MemRange::DevMem {
                pages: p3,
                dma_buf: None,
            },
        ],
        entries: vec![MemRegionEntry {
            size: 4 * PAGE,
            type_: MemRegionType::Ram,
        }],
        callbacks: Mutex::new(vec![]),
    });
    mem.add_region(0x2000, composite).unwrap();
    // Second disjoint RAM region at 0x8000 (4K)
    mem.add_region(
        0x8000,
        Arc::new(MemRegion::with_ram(p4, MemRegionType::Ram)),
    )
    .unwrap();

    // Starting below the first region (0x0) and spanning past the second region (0xa000)
    // must mark every RAM/DevMem sub-range at its exact GPA and skip Span/unmapped gaps.
    let vm = TestVm::default();
    mem.mark_private_memory(&vm, 0x0, 0xa000, true).unwrap();
    assert_eq!(
        *vm.private_marks.lock(),
        vec![
            (0x2000, PAGE, true),
            (0x3000, PAGE, true),
            (0x5000, PAGE, true),
            (0x8000, PAGE, true),
        ]
    );

    // Partial slice clamping inside second RAM sub-range through part of DevMem.
    vm.private_marks.lock().clear();
    mem.mark_private_memory(&vm, 0x3400, 0x2000, false).unwrap();
    assert_eq!(
        *vm.private_marks.lock(),
        vec![(0x3400, 0xc00, false), (0x5000, 0x400, false)]
    );

    // Range completely outside mapped memory emits nothing.
    vm.private_marks.lock().clear();
    mem.mark_private_memory(&vm, 0x10000, PAGE, true).unwrap();
    assert!(vm.private_marks.lock().is_empty());
}

#[test]
fn test_mark_private_memory_callback() {
    let mem = Memory::new();
    let vm = Arc::new(TestVm::default());

    let p_existing = ArcMemPages::from_anonymous(PAGE as usize, None, None).unwrap();
    mem.add_region(
        0x1000,
        Arc::new(MemRegion::with_ram(p_existing, MemRegionType::Ram)),
    )
    .unwrap();

    mem.register_change_callback(Box::new(MarkPrivateMemory { vm: vm.clone() }))
        .unwrap();
    assert_eq!(*vm.private_marks.lock(), vec![(0x1000, PAGE, true)]);

    // Newly added Ram triggers mark_private_memory; DevMem and removal are no-ops.
    let p_new = ArcMemPages::from_anonymous(PAGE as usize, None, None).unwrap();
    mem.add_region(
        0x2000,
        Arc::new(MemRegion::with_ram(p_new, MemRegionType::Ram)),
    )
    .unwrap();
    let p_dev = ArcMemPages::from_anonymous(PAGE as usize, None, None).unwrap();
    mem.add_region(
        0x4000,
        Arc::new(MemRegion::with_dev_mem(p_dev, MemRegionType::Reserved)),
    )
    .unwrap();
    mem.remove_region(0x2000).unwrap();
    mem.remove_region(0x4000).unwrap();

    assert_eq!(
        *vm.private_marks.lock(),
        vec![(0x1000, PAGE, true), (0x2000, PAGE, true)]
    );
}

#[test]
fn test_mem_spec_defaults_and_shared_fd() {
    let spec: MemSpec = serde_aco::from_arg("").unwrap();
    assert_eq!(spec.size, 1 << 30);
    assert_eq!(spec.backend, MemBackend::Anonymous);
    assert!(!spec.shared);
    assert!(!spec.has_shared_fd());

    #[cfg(target_os = "linux")]
    {
        let memfd_spec: MemSpec = serde_aco::from_arg("size=256m,backend=memfd,thp=true").unwrap();
        assert_eq!(memfd_spec.size, 256 << 20);
        assert_eq!(memfd_spec.backend, MemBackend::Memfd);
        assert!(memfd_spec.transparent_hugepage);
        assert!(memfd_spec.has_shared_fd());
    }
}

#[derive(Debug)]
struct ActionMmio {
    size: u64,
    val: Mutex<u64>,
    layout_target_gpa: u64,
}

#[derive(Debug)]
struct AddDynamicDev {
    gpa: u64,
}

impl ChangeLayout for AddDynamicDev {
    fn change(&self, memory: &Memory) -> Result<()> {
        let dev = Arc::new(ActionMmio {
            size: 4,
            val: Mutex::new(0x55aa_1234),
            layout_target_gpa: 0,
        });
        memory.add_mmio_dev(self.gpa, dev)
    }
}

impl Mmio for ActionMmio {
    fn size(&self) -> u64 {
        self.size
    }

    fn read(&self, _offset: u64, _size: u8) -> Result<u64> {
        Ok(*self.val.lock())
    }

    fn write(&self, _offset: u64, _size: u8, val: u64) -> Result<Action> {
        match val {
            1 => Ok(Action::Shutdown),
            2 => Ok(Action::Reset),
            3 => Ok(Action::ChangeLayout {
                callback: Box::new(AddDynamicDev {
                    gpa: self.layout_target_gpa,
                }),
            }),
            other => {
                *self.val.lock() = other;
                Ok(Action::None)
            }
        }
    }
}

#[derive(Debug)]
struct RecordingRegionCb {
    events: Arc<Mutex<Vec<(&'static str, u64)>>>,
    fail_unmap: bool,
}

impl MemRegionCallback for RecordingRegionCb {
    fn mapped(&self, addr: u64) -> Result<()> {
        self.events.lock().push(("mapped", addr));
        Ok(())
    }

    fn unmapped(&self, addr: u64) -> Result<()> {
        self.events.lock().push(("unmapped", addr));
        if self.fail_unmap {
            return Err(io::Error::other("simulated unmap failure").into());
        }
        Ok(())
    }
}

type ChangeEvent = (&'static str, u64, u64, bool);

#[derive(Debug, Default)]
struct RecordingLayoutChanged {
    events: Arc<Mutex<Vec<ChangeEvent>>>,
}

impl LayoutChanged for RecordingLayoutChanged {
    fn ram_added(&self, gpa: u64, pages: &ArcMemPages) -> Result<()> {
        self.events
            .lock()
            .push(("ram_added", gpa, pages.size(), false));
        Ok(())
    }

    fn ram_removed(&self, gpa: u64, pages: &ArcMemPages) -> Result<()> {
        self.events
            .lock()
            .push(("ram_removed", gpa, pages.size(), false));
        Ok(())
    }

    fn dev_mem_added(&self, gpa: u64, pages: &ArcMemPages, fd: Option<BorrowedFd>) -> Result<()> {
        self.events
            .lock()
            .push(("dev_mem_added", gpa, pages.size(), fd.is_some()));
        Ok(())
    }

    fn dev_mem_removed(&self, gpa: u64, pages: &ArcMemPages, fd: Option<BorrowedFd>) -> Result<()> {
        self.events
            .lock()
            .push(("dev_mem_removed", gpa, pages.size(), fd.is_some()));
        Ok(())
    }
}

#[derive(Debug)]
struct RecordingLayoutUpdated {
    generations: Arc<Mutex<Vec<u64>>>,
}

impl LayoutUpdated for RecordingLayoutUpdated {
    fn ram_updated(&self, ram: &Ram) -> Result<()> {
        self.generations.lock().push(ram.generation());
        Ok(())
    }
}

#[test]
fn test_memory_regions_callbacks_reset_and_drop() {
    let mem = Memory::new();

    // Backend ranges larger than entries size are rejected without mutating memory.
    let too_big = Arc::new(MemRegion {
        ranges: vec![MemRange::Span(2 * PAGE)],
        entries: vec![MemRegionEntry {
            size: PAGE,
            type_: MemRegionType::Ram,
        }],
        callbacks: Mutex::new(vec![]),
    });
    assert_matches!(
        mem.add_region(0x0, too_big),
        Err(Error::BackendTooBig { sum, size, .. }) if sum == 2 * PAGE && size == PAGE
    );

    // Composite region: Ram + DevMem(with dma_buf fd) + Emulated + Span.
    let ram_pages = ArcMemPages::from_anonymous(PAGE as usize, None, None).unwrap();
    let dev_pages = ArcMemPages::from_anonymous(PAGE as usize, None, None).unwrap();
    let dma_fd: OwnedFd = tempfile().unwrap().into();
    let mmio_dev = Arc::new(ActionMmio {
        size: PAGE,
        val: Mutex::new(0x1234_5678),
        layout_target_gpa: 0x9000,
    });
    let cb_events = Arc::new(Mutex::new(Vec::new()));
    let composite = Arc::new(MemRegion {
        ranges: vec![
            MemRange::Ram(ram_pages),
            MemRange::DevMem {
                pages: dev_pages,
                dma_buf: Some(dma_fd),
            },
            MemRange::Emulated(mmio_dev),
            MemRange::Span(PAGE),
        ],
        entries: vec![
            MemRegionEntry {
                size: 2 * PAGE,
                type_: MemRegionType::Ram,
            },
            MemRegionEntry {
                size: 2 * PAGE,
                type_: MemRegionType::Reserved,
            },
        ],
        callbacks: Mutex::new(vec![Box::new(RecordingRegionCb {
            events: cb_events.clone(),
            fail_unmap: false,
        })]),
    });
    mem.add_region(0x1000, composite).unwrap();

    // Verify guest RAM and MMIO accessibility plus entries.
    mem.ram_bus().write_t(0x1000, &0xcafe_babeu32).unwrap();
    assert_eq!(mem.ram_bus().read_t::<u32>(0x1000).unwrap(), 0xcafe_babe);
    mem.ram_bus().write_t(0x2000, &0xdead_beefu32).unwrap();
    assert_eq!(mem.ram_bus().read_t::<u32>(0x2000).unwrap(), 0xdead_beef);
    assert_eq!(
        mem.handle_mmio(0x3000, None, 4).unwrap(),
        VmEntry::Mmio { data: 0x1234_5678 }
    );
    let entries = mem.mem_region_entries();
    assert_eq!(entries.len(), 2);
    assert_eq!(
        (entries[0].0, entries[0].1.size, entries[0].1.type_),
        (0x1000, 2 * PAGE, MemRegionType::Ram)
    );
    assert_eq!(
        (entries[1].0, entries[1].1.size, entries[1].1.type_),
        (0x3000, 2 * PAGE, MemRegionType::Reserved)
    );

    // Overlap and unmapped remove errors.
    let dup = ArcMemPages::from_anonymous(PAGE as usize, None, None).unwrap();
    assert_matches!(
        mem.add_region(
            0x2000,
            Arc::new(MemRegion::with_ram(dup, MemRegionType::Ram))
        ),
        Err(Error::Overlap { .. })
    );
    assert_matches!(
        mem.remove_region(0x9000),
        Err(Error::NotMapped { addr: 0x9000, .. })
    );

    // Registering LayoutChanged replays existing RAM and DevMem ranges (with fd) and skips Emulated/Span.
    let change_events = Arc::new(Mutex::new(Vec::new()));
    mem.register_change_callback(Box::new(RecordingLayoutChanged {
        events: change_events.clone(),
    }))
    .unwrap();
    assert_eq!(
        *change_events.lock(),
        vec![
            ("ram_added", 0x1000, PAGE, false),
            ("dev_mem_added", 0x2000, PAGE, true),
        ]
    );

    // Registering LayoutUpdated receives current Ram generation immediately and again on removal.
    let gens = Arc::new(Mutex::new(Vec::new()));
    mem.register_update_callback(Box::new(RecordingLayoutUpdated {
        generations: gens.clone(),
    }))
    .unwrap();
    assert_eq!(gens.lock().len(), 1);

    // Removing the composite region fires dev_mem_removed + ram_removed and region unmapped callback.
    change_events.lock().clear();
    mem.remove_region(0x1000).unwrap();
    assert_eq!(
        *change_events.lock(),
        vec![
            ("ram_removed", 0x1000, PAGE, false),
            ("dev_mem_removed", 0x2000, PAGE, true),
        ]
    );
    assert_eq!(gens.lock().len(), 2);
    assert_eq!(
        *cb_events.lock(),
        vec![("mapped", 0x1000), ("unmapped", 0x1000)]
    );

    // Reset clears both memory and IO regions.
    let p = ArcMemPages::from_anonymous(PAGE as usize, None, None).unwrap();
    mem.add_region(0x1000, Arc::new(MemRegion::with_ram(p, MemRegionType::Ram)))
        .unwrap();
    let io_cb = Arc::new(Mutex::new(Vec::new()));
    let io_region = Arc::new(IoRegion {
        range: Arc::new(ActionMmio {
            size: 4,
            val: Mutex::new(0x42),
            layout_target_gpa: 0,
        }),
        callbacks: Mutex::new(vec![Box::new(RecordingRegionCb {
            events: io_cb.clone(),
            fail_unmap: false,
        })]),
    });
    mem.add_io_region(0x3f8, io_region).unwrap();
    mem.reset().unwrap();
    assert!(mem.mem_region_entries().is_empty());
    assert_eq!(*io_cb.lock(), vec![("mapped", 0x3f8), ("unmapped", 0x3f8)]);

    // Drop tolerates failing unmap callbacks without panicking.
    let drop_mem = Memory::new();
    let failing_region = Arc::new(MemRegion {
        ranges: vec![MemRange::Span(PAGE)],
        entries: vec![MemRegionEntry {
            size: PAGE,
            type_: MemRegionType::Hidden,
        }],
        callbacks: Mutex::new(vec![Box::new(RecordingRegionCb {
            events: Arc::new(Mutex::new(Vec::new())),
            fail_unmap: true,
        })]),
    });
    drop_mem.add_region(0x1000, failing_region).unwrap();
    drop(drop_mem);
}

#[test]
fn test_memory_mmio_and_io_dispatch_with_layout_change() {
    let mem = Memory::new();
    let mmio_dev = Arc::new(ActionMmio {
        size: 8,
        val: Mutex::new(0x1122_3344),
        layout_target_gpa: 0x8000,
    });
    mem.add_mmio_dev(0x5000, mmio_dev).unwrap();

    // Unmapped MMIO read returns all-ones.
    assert_eq!(
        mem.handle_mmio(0x7000, None, 4).unwrap(),
        VmEntry::Mmio { data: u64::MAX }
    );
    // Mapped MMIO read/write/shutdown/reset/change-layout (no deadlock on mmio_bus).
    assert_eq!(
        mem.handle_mmio(0x5000, None, 4).unwrap(),
        VmEntry::Mmio { data: 0x1122_3344 }
    );
    assert_eq!(
        mem.handle_mmio(0x5000, Some(0x99), 4).unwrap(),
        VmEntry::None
    );
    assert_eq!(
        mem.handle_mmio(0x5000, None, 4).unwrap(),
        VmEntry::Mmio { data: 0x99 }
    );
    assert_eq!(
        mem.handle_mmio(0x5000, Some(1), 4).unwrap(),
        VmEntry::Shutdown
    );
    assert_eq!(
        mem.handle_mmio(0x5000, Some(2), 4).unwrap(),
        VmEntry::Reboot
    );
    assert_eq!(mem.handle_mmio(0x5000, Some(3), 4).unwrap(), VmEntry::None);
    // Newly mapped device at 0x8000 is immediately visible.
    assert_eq!(
        mem.handle_mmio(0x8000, None, 4).unwrap(),
        VmEntry::Mmio { data: 0x55aa_1234 }
    );

    // IO device dispatch (PIO on x86_64, MMIO at IO_START + port on aarch64).
    let io_dev = Arc::new(ActionMmio {
        size: 4,
        val: Mutex::new(0xabcd),
        layout_target_gpa: 0xa000,
    });
    mem.add_io_dev(0x60, io_dev).unwrap();

    #[cfg(target_arch = "x86_64")]
    {
        assert_eq!(
            mem.handle_io(0x60, None, 2).unwrap(),
            VmEntry::Io { data: Some(0xabcd) }
        );
        assert_eq!(
            mem.handle_io(0x60, Some(0x42), 2).unwrap(),
            VmEntry::Io { data: None }
        );
        assert_eq!(
            mem.handle_io(0x60, None, 2).unwrap(),
            VmEntry::Io { data: Some(0x42) }
        );
        assert_eq!(mem.handle_io(0x60, Some(1), 2).unwrap(), VmEntry::Shutdown);
        assert_eq!(mem.handle_io(0x60, Some(2), 2).unwrap(), VmEntry::Reboot);
        assert_eq!(
            mem.handle_io(0x60, Some(3), 2).unwrap(),
            VmEntry::Io { data: None }
        );
        assert_eq!(
            mem.handle_mmio(0xa000, None, 4).unwrap(),
            VmEntry::Mmio { data: 0x55aa_1234 }
        );
    }

    #[cfg(target_arch = "aarch64")]
    {
        assert_eq!(
            mem.handle_mmio(IO_START + 0x60, None, 2).unwrap(),
            VmEntry::Mmio { data: 0xabcd }
        );
        assert_eq!(
            mem.handle_mmio(IO_START + 0x60, Some(3), 2).unwrap(),
            VmEntry::None
        );
        assert_eq!(
            mem.handle_mmio(0xa000, None, 4).unwrap(),
            VmEntry::Mmio { data: 0x55aa_1234 }
        );
    }

    mem.remove_io_region(0x60).unwrap();
}
