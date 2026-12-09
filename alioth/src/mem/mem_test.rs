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

use std::sync::Arc;

use parking_lot::Mutex;

use crate::hv::tests::TestVm;
use crate::mem::mapped::ArcMemPages;
use crate::mem::{MarkPrivateMemory, MemRange, MemRegion, MemRegionEntry, MemRegionType, Memory};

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
