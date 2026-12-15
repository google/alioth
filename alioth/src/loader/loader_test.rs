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

use assert_matches::assert_matches;

use crate::loader::{self, Error};
use crate::mem::mapped::ArcMemPages;
use crate::mem::{MemRegion, MemRegionEntry, MemRegionType, Memory};

pub(super) fn fixture_memory(regions: &[(u64, usize)]) -> Memory {
    let memory = Memory::new();
    for &(gpa, size) in regions {
        let pages = ArcMemPages::from_anonymous(size, None, None).unwrap();
        memory
            .add_region(
                gpa,
                Arc::new(MemRegion::with_ram(pages, MemRegionType::Ram)),
            )
            .unwrap();
    }
    memory
}

#[test]
fn test_search_initramfs_address_selects_highest_fitting_ram() {
    let entries = [
        (
            0x0,
            MemRegionEntry {
                size: 0x8000_0000,
                type_: MemRegionType::Ram,
            },
        ),
        (
            0x8000_0000,
            MemRegionEntry {
                size: 0x1000_0000,
                type_: MemRegionType::Reserved,
            },
        ),
        (
            0x1_0000_0000,
            MemRegionEntry {
                size: 0x4000_0000,
                type_: MemRegionType::Ram,
            },
        ),
    ];

    // Below 2 GiB cap: skips high RAM and Reserved, aligns down to 4 KiB.
    let size = 0x1234;
    let addr = loader::search_initramfs_address(&entries, size, 0x7fff_ffff).unwrap();
    assert_eq!(addr & 0xfff, 0);
    assert_eq!(addr, 0x7fff_e000);
    assert!(addr + size - 1 <= 0x7fff_ffff);

    // Uncapped: picks high RAM above 4 GiB.
    let addr = loader::search_initramfs_address(&entries, 0x1000, u64::MAX).unwrap();
    assert_eq!(addr, 0x1_3fff_f000);
}

#[test]
fn test_search_initramfs_address_alignment_and_fallback() {
    let entries = [
        (
            0x0,
            MemRegionEntry {
                size: 0x10_0000,
                type_: MemRegionType::Ram,
            },
        ),
        // High RAM region is too small for size 0x4000; must fall back to lower RAM.
        (
            0x20_0000,
            MemRegionEntry {
                size: 0x2000,
                type_: MemRegionType::Ram,
            },
        ),
        // Non-RAM regions are ignored even if large enough.
        (
            0x30_0000,
            MemRegionEntry {
                size: 0x10_0000,
                type_: MemRegionType::Acpi,
            },
        ),
    ];

    let addr = loader::search_initramfs_address(&entries, 0x4000, u64::MAX).unwrap();
    assert_eq!(addr, 0x0f_c000);

    // Exact fit on page-aligned RAM region.
    let exact = [(
        0x1000,
        MemRegionEntry {
            size: 0x2000,
            type_: MemRegionType::Ram,
        },
    )];
    assert_eq!(
        loader::search_initramfs_address(&exact, 0x2000, u64::MAX).unwrap(),
        0x1000
    );

    // Page-down alignment pushes load_addr below region start.
    assert_matches!(
        loader::search_initramfs_address(&exact, 0x1802, 0x2800),
        Err(Error::CannotLoadInitramfs { .. })
    );
}

#[test]
fn test_search_initramfs_address_failures() {
    let entries = [(
        0x0,
        MemRegionEntry {
            size: 0x2000,
            type_: MemRegionType::Ram,
        },
    )];

    // addr_max < size - 1 skips region.
    assert_matches!(
        loader::search_initramfs_address(&entries, 0x2000, 0x1000),
        Err(Error::CannotLoadInitramfs { .. })
    );

    // Empty entry list.
    assert_matches!(
        loader::search_initramfs_address(&[], 0x1000, u64::MAX),
        Err(Error::CannotLoadInitramfs { .. })
    );
}
