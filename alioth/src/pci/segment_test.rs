// Copyright 2025 Google LLC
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
use rstest::rstest;

use crate::device::{self, Pause};
use crate::mem::emulated::{Action, Mmio};
use crate::pci::cap::PciCapList;
use crate::pci::config::{
    BAR_IO, BAR_MEM_MASK, BAR_MEM32, BAR_MEM64, BAR_PREFETCHABLE, CommonHeader, DeviceHeader,
    EmulatedConfig, PciConfig, offset_bar, tests as config_tests,
};
use crate::pci::pvpanic::{PVPANIC_DEVICE_ID, PVPANIC_VENDOR_ID, PvPanic};
use crate::pci::segment::{PciSegment, ReservedSlot};
use crate::pci::{Bdf, Pci, PciBar, Result};

#[rstest]
#[case(vec![], None, Some(Bdf::from_fields(0, 0, 0)))]
#[case(vec![Bdf::from_fields(0, 0, 0), Bdf::from_fields(0, 1, 0)], None, Some(Bdf::from_fields(0, 2, 0)))]
#[case(vec![Bdf::from_fields(0, 0, 0)], Some(Bdf::from_fields(0, 0, 0)), None)]
#[case(vec![Bdf::from_fields(0, 0, 0)], Some(Bdf::from_fields(0, 1, 0)), Some(Bdf::from_fields(0, 1, 0)))]
fn test_pci_segment_reserve(
    #[case] devices: Vec<Bdf>,
    #[case] reserve_bdf: Option<Bdf>,
    #[case] expected: Option<Bdf>,
) {
    let segment = PciSegment::default();
    for bdf in devices {
        let test_dev = Arc::new(PvPanic::new());
        assert_matches!(segment.add(bdf, test_dev.clone()), None);
    }

    let slot = segment.reserve(reserve_bdf);
    assert_eq!(slot.as_ref().map(ReservedSlot::bdf), expected);

    if let Some(slot) = slot {
        let bdf = slot.bdf();
        let test_dev = Arc::new(PvPanic::new());
        assert!(segment.reserve(Some(bdf)).is_none());
        assert_matches!(segment.add(bdf, test_dev.clone()), Some(_));
        slot.insert(test_dev.clone());
        assert_matches!(segment.add(bdf, test_dev), Some(_));
    }
}

#[test]
fn test_pci_segment_reserve_guard() {
    let segment = PciSegment::new();
    let bdf = Bdf::from_fields(0, 1, 2);
    let base = u64::from(bdf.into_bits()) << 12;

    let slot = segment.reserve(Some(bdf)).unwrap();
    assert!(segment.reserve(Some(bdf)).is_none());
    assert_matches!(segment.add(bdf, Arc::new(PvPanic::new())), Some(_));
    assert_eq!(segment.max_bus(), None);
    assert_matches!(segment.read(base, 4), Ok(u64::MAX));
    assert_matches!(segment.write(base, 4, 0), Ok(Action::None));
    assert_matches!(
        segment.assign_resources(|_| Ok::<_, ()>([(0, 0); 5])),
        Ok(_)
    );
    assert_matches!(segment.reset(), Ok(()));

    drop(slot);
    let slot = segment.reserve(Some(bdf)).unwrap();
    slot.insert(Arc::new(PvPanic::new()));
    assert_eq!(segment.max_bus(), Some(2));
    assert_eq!(
        segment
            .read(base + CommonHeader::OFFSET_VENDOR as u64, 2)
            .unwrap(),
        PVPANIC_VENDOR_ID as u64
    );
}

#[test]
fn test_pci_segment_mmio() {
    let segment = PciSegment::new();

    assert_eq!(segment.size(), 256 << 20);
    assert_matches!(segment.read(0, 1), Ok(u64::MAX));
    assert_matches!(segment.write(0, 1, 0), Ok(Action::None));

    let base = 8 * (4 << 10);
    let test_dev = Arc::new(PvPanic::new());

    assert_matches!(segment.add(Bdf::from_fields(0, 1, 0), test_dev), None);

    for (offset, expected) in [
        (CommonHeader::OFFSET_VENDOR, PVPANIC_VENDOR_ID),
        (CommonHeader::OFFSET_DEVICE, PVPANIC_DEVICE_ID),
    ] {
        let got = segment.read(offset as u64 + base, 2).unwrap();
        assert_eq!(got, expected as u64);
    }

    assert_matches!(
        segment.write(base + offset_bar(0) as u64, 4, 0xee00_0000),
        Ok(Action::None)
    );
    assert_eq!(
        segment.read(base + offset_bar(0) as u64, 4).unwrap() as u32 & !BAR_MEM_MASK,
        0xee00_0000
    );
}

#[test]
fn test_pci_segment_next_bdf_wrapping() {
    let segment = PciSegment::new();

    for bdf in [Bdf::from_fields(0, 0, 0), Bdf::from_fields(0, 31, 255)] {
        let test_dev = Arc::new(PvPanic::new());
        assert_matches!(segment.add(bdf, test_dev), None);
    }

    *segment.next_bdf.lock() = Bdf::from_fields(0, 31, 255);

    assert_eq!(
        segment.reserve(None).map(|slot| slot.bdf()),
        Some(Bdf::from_fields(0, 1, 0))
    );
}

#[test]
fn test_pci_segment_reserve_full() {
    let segment = PciSegment::new();
    for dev in 0..(256 * 32) {
        segment.devices.write().insert(Bdf((dev as u16) << 3), None);
    }
    assert!(segment.reserve(None).is_none());
}

#[derive(Debug)]
struct TestPciDev {
    config: EmulatedConfig,
}

impl TestPciDev {
    fn new(bar_vals: [u32; 6], bars: [PciBar; 6]) -> Self {
        let header = DeviceHeader {
            bars: bar_vals,
            ..Default::default()
        };
        Self {
            config: EmulatedConfig::new_device(header, bars, PciCapList::new()),
        }
    }
}

impl Pause for TestPciDev {
    fn pause(&self) -> device::Result<()> {
        Ok(())
    }

    fn resume(&self) -> device::Result<()> {
        Ok(())
    }
}

impl Pci for TestPciDev {
    fn name(&self) -> &str {
        "test_pci_dev"
    }

    fn config(&self) -> &dyn PciConfig {
        &self.config
    }

    fn reset(&self) -> Result<()> {
        Ok(())
    }
}

#[test]
fn test_assign_resources_all_bar_types() {
    let segment = PciSegment::new();

    // Device 1: 64-bit non-prefetchable BAR 0 (with stale upper 32 bits),
    // 32-bit prefetchable BAR 2, and 64-bit prefetchable BAR 4.
    let dev1 = Arc::new(TestPciDev::new(
        [
            0x2000_0000 | BAR_MEM64,
            0x0000_0004,
            BAR_MEM32 | BAR_PREFETCHABLE,
            0,
            BAR_MEM64 | BAR_PREFETCHABLE,
            0,
        ],
        [
            config_tests::mem_bar(0x1_0000),
            PciBar::Empty,
            config_tests::mem_bar(0x4000),
            PciBar::Empty,
            config_tests::mem_bar(0x20_0000),
            PciBar::Empty,
        ],
    ));
    assert_matches!(segment.add(Bdf::from_fields(0, 1, 0), dev1.clone()), None);

    // Device 2: IO BAR 0 with bit 2 set (must not be treated as BAR_MEM64)
    // followed by 32-bit non-prefetchable BAR 1.
    let dev2 = Arc::new(TestPciDev::new(
        [0x1004 | BAR_IO, BAR_MEM32, 0, 0, 0, 0],
        [
            config_tests::io_bar(0x4),
            config_tests::mem_bar(0x2000),
            PciBar::Empty,
            PciBar::Empty,
            PciBar::Empty,
            PciBar::Empty,
        ],
    ));
    assert_matches!(segment.add(Bdf::from_fields(0, 2, 0), dev2.clone()), None);

    segment
        .assign_resources(|non_pref_64| {
            assert_eq!(non_pref_64, 0x1_0000);
            Ok::<_, ()>([
                (0x1000, 0x10000),
                (0xa000_0000, 0xc000_0000),
                (0x8000_0000, 0xa000_0000),
                (0x1_0000_0000, 0x1_4000_0000),
                (0x1_4000_0000, 0x2_4000_0000),
            ])
        })
        .unwrap();

    let hdr1 = dev1.config.header.data.read();
    // 64-bit non-prefetchable BAR 0 placed in 64-bit non-prefetchable window
    // with upper 32 bits updated from stale 0x4 to 0x1.
    assert_eq!(hdr1.get_bar(0).0, BAR_MEM64);
    assert_eq!(hdr1.get_bar(1).0, 0x1);
    // 32-bit prefetchable BAR 2 placed in 32-bit prefetchable window.
    assert_eq!(
        hdr1.get_bar(2).0,
        0x8000_0000 | BAR_MEM32 | BAR_PREFETCHABLE
    );
    // 64-bit prefetchable BAR 4 placed in 64-bit prefetchable window.
    assert_eq!(
        hdr1.get_bar(4).0,
        0x4000_0000 | BAR_MEM64 | BAR_PREFETCHABLE
    );
    assert_eq!(hdr1.get_bar(5).0, 0x1);

    let hdr2 = dev2.config.header.data.read();
    // IO BAR 0 placed in IO window.
    assert_eq!(hdr2.get_bar(0).0, 0x1000 | BAR_IO);
    // 32-bit non-prefetchable BAR 1 not skipped and placed in 32-bit window.
    assert_eq!(hdr2.get_bar(1).0, 0xa000_0000 | BAR_MEM32);
}

#[test]
fn test_mem64_non_prefetchable_huge_bar() {
    let segment = PciSegment::new();

    // No 64-bit non-prefetchable BARs: closure receives 0.
    segment
        .assign_resources(|non_pref_64| {
            assert_eq!(non_pref_64, 0);
            Ok::<_, ()>([(0, 0); 5])
        })
        .unwrap();

    // Device with a 16 GiB 64-bit non-prefetchable BAR 0 and a 64 GiB 64-bit
    // prefetchable BAR 2.
    let dev = Arc::new(TestPciDev::new(
        [BAR_MEM64, 0, BAR_MEM64 | BAR_PREFETCHABLE, 0, 0, 0],
        [
            config_tests::mem_bar(16 << 30),
            PciBar::Empty,
            config_tests::mem_bar(64 << 30),
            PciBar::Empty,
            PciBar::Empty,
            PciBar::Empty,
        ],
    ));
    assert_matches!(segment.add(Bdf::from_fields(0, 1, 0), dev.clone()), None);

    // Place prefetchable window low and 32 GiB non-prefetchable window at top of 64 TiB.
    let gpa_limit = 64u64 << 40;
    let non_pref_start = gpa_limit - (32 << 30);
    let expected = [
        (0x1000, 0x10000),
        (0xa000_0000, 0xc000_0000),
        (0x8000_0000, 0xa000_0000),
        (non_pref_start, gpa_limit),
        (4 << 30, non_pref_start),
    ];
    let assigned = segment
        .assign_resources(|non_pref_64| {
            assert_eq!(non_pref_64, 16 << 30);
            Ok::<_, ()>(expected)
        })
        .unwrap();
    assert_eq!(assigned, expected);

    let hdr = dev.config.header.data.read();
    // 16 GiB non-prefetchable BAR placed at non_pref_start (naturally 32 GiB aligned).
    let bar0 = (hdr.get_bar(0).0 & !BAR_MEM_MASK) as u64 | ((hdr.get_bar(1).0 as u64) << 32);
    assert_eq!(bar0, non_pref_start);
    // 64 GiB prefetchable BAR aligned up from 4 GiB to 64 GiB (0x10_0000_0000).
    assert_eq!(hdr.get_bar(2).0, BAR_MEM64 | BAR_PREFETCHABLE);
    assert_eq!(hdr.get_bar(3).0, 0x10);
}

#[test]
fn test_assign_resources_clears_stale_upper_bar_below_4g() {
    let segment = PciSegment::new();

    let dev = Arc::new(TestPciDev::new(
        [0x2000_0000 | BAR_MEM64, 0x0000_0004, 0, 0, 0, 0],
        [
            config_tests::mem_bar(0x1_0000),
            PciBar::Empty,
            PciBar::Empty,
            PciBar::Empty,
            PciBar::Empty,
            PciBar::Empty,
        ],
    ));
    assert_matches!(segment.add(Bdf::from_fields(0, 1, 0), dev.clone()), None);

    segment
        .assign_resources(|_| {
            Ok::<_, ()>([
                (0x1000, 0x10000),
                (0xa000_0000, 0xc000_0000),
                (0x8000_0000, 0xa000_0000),
                (0xb000_0000, 0xc000_0000),
                (0x1_0000_0000, 0x2_0000_0000),
            ])
        })
        .unwrap();

    let hdr = dev.config.header.data.read();
    assert_eq!(hdr.get_bar(0).0, 0xb000_0000 | BAR_MEM64);
    assert_eq!(hdr.get_bar(1).0, 0);
}

#[test]
fn test_assign_resources_out_of_space() {
    let segment = PciSegment::new();

    let dev = Arc::new(TestPciDev::new(
        [BAR_MEM64, 0, BAR_MEM64, 0, 0, 0],
        [
            config_tests::mem_bar(0x20_0000),
            PciBar::Empty,
            config_tests::mem_bar(0x1000),
            PciBar::Empty,
            PciBar::Empty,
            PciBar::Empty,
        ],
    ));
    assert_matches!(segment.add(Bdf::from_fields(0, 1, 0), dev.clone()), None);

    // 64-bit non-prefetchable window is only 64 KiB: 2 MiB BAR 0 doesn't fit,
    // while 4 KiB BAR 2 still succeeds.
    segment
        .assign_resources(|non_pref_64| {
            assert_eq!(non_pref_64, 0x20_1000);
            Ok::<_, ()>([
                (0x1000, 0x10000),
                (0xa000_0000, 0xc000_0000),
                (0x8000_0000, 0xa000_0000),
                (0x1_0000_0000, 0x1_0001_0000),
                (0x2_0000_0000, 0x3_0000_0000),
            ])
        })
        .unwrap();

    let hdr = dev.config.header.data.read();
    assert_eq!(hdr.get_bar(0).0, BAR_MEM64);
    assert_eq!(hdr.get_bar(1).0, 0);
    assert_eq!(hdr.get_bar(2).0, BAR_MEM64);
    assert_eq!(hdr.get_bar(3).0, 0x1);
}

#[test]
fn test_assign_resources_fills_alignment_gaps() {
    let segment = PciSegment::new();

    // 4x 8 TiB GPU BARs plus a 2 TiB BAR and a 16 MiB BAR (e.g. virtio-pmem).
    let gpus: Vec<_> = (0..4)
        .map(|slot| {
            let dev = Arc::new(TestPciDev::new(
                [BAR_MEM64 | BAR_PREFETCHABLE, 0, 0, 0, 0, 0],
                [
                    config_tests::mem_bar(8 << 40),
                    PciBar::Empty,
                    PciBar::Empty,
                    PciBar::Empty,
                    PciBar::Empty,
                    PciBar::Empty,
                ],
            ));
            assert_matches!(
                segment.add(Bdf::from_fields(0, slot + 1, 0), dev.clone()),
                None
            );
            dev
        })
        .collect();
    let mid_dev = Arc::new(TestPciDev::new(
        [BAR_MEM64 | BAR_PREFETCHABLE, 0, 0, 0, 0, 0],
        [
            config_tests::mem_bar(2 << 40),
            PciBar::Empty,
            PciBar::Empty,
            PciBar::Empty,
            PciBar::Empty,
            PciBar::Empty,
        ],
    ));
    assert_matches!(
        segment.add(Bdf::from_fields(0, 5, 0), mid_dev.clone()),
        None
    );
    let pmem_dev = Arc::new(TestPciDev::new(
        [0, 0, BAR_MEM64 | BAR_PREFETCHABLE, 0, 0, 0],
        [
            PciBar::Empty,
            PciBar::Empty,
            config_tests::mem_bar(16 << 20),
            PciBar::Empty,
            PciBar::Empty,
            PciBar::Empty,
        ],
    ));
    assert_matches!(
        segment.add(Bdf::from_fields(0, 6, 0), pmem_dev.clone()),
        None
    );

    let pref_start = (2 << 40) + (2 << 30); // 2 TiB + 2 GiB
    let pref_end = (64 << 40) - (1 << 30); // 64 TiB - 1 GiB
    segment
        .assign_resources(|non_pref_64| {
            assert_eq!(non_pref_64, 0);
            Ok::<_, ()>([
                (0x1000, 0x10000),
                (0xa000_0000, 0xc000_0000),
                (0x8000_0000, 0xa000_0000),
                (pref_end, 64 << 40),
                (pref_start, pref_end),
            ])
        })
        .unwrap();

    let bar_addr = |dev: &TestPciDev, idx: usize| {
        let hdr = dev.config.header.data.read();
        let lo = (hdr.get_bar(idx).0 & !BAR_MEM_MASK) as u64;
        let hi = hdr.get_bar(idx + 1).0 as u64;
        lo | (hi << 32)
    };

    // 8 TiB GPU BARs align to 8T, 16T, 24T, 32T.
    for (i, gpu) in gpus.iter().enumerate() {
        assert_eq!(bar_addr(gpu, 0), ((i as u64) + 1) * (8 << 40));
    }
    // 2 TiB BAR fits inside the [2T+2G, 8T) alignment slack at 4T.
    assert_eq!(bar_addr(&mid_dev, 0), 4 << 40);
    // 16 MiB pmem BAR fits at the very bottom of pref_64 (2T+2G), right above RAM.
    assert_eq!(bar_addr(&pmem_dev, 2), pref_start);
}

#[test]
fn test_assign_resources_empty_window_and_overflow() {
    let segment = PciSegment::new();
    let dev = Arc::new(TestPciDev::new(
        [BAR_MEM64, 0, BAR_MEM64 | BAR_PREFETCHABLE, 0, 0, 0],
        [
            config_tests::mem_bar(0x2000),
            PciBar::Empty,
            config_tests::mem_bar(0x2000),
            PciBar::Empty,
            PciBar::Empty,
            PciBar::Empty,
        ],
    ));
    assert_matches!(segment.add(Bdf::from_fields(0, 1, 0), dev.clone()), None);

    // Inverted non-pref window and u64-overflowing pref window must not panic.
    segment
        .assign_resources(|non_pref_64| {
            assert_eq!(non_pref_64, 0x2000);
            Ok::<_, ()>([
                (0x1000, 0x10000),
                (0xa000_0000, 0xc000_0000),
                (0x8000_0000, 0xa000_0000),
                (0x2_0000_0000, 0x1_0000_0000),
                (u64::MAX - 0xfff, u64::MAX),
            ])
        })
        .unwrap();

    let hdr = dev.config.header.data.read();
    assert_eq!(hdr.get_bar(0).0, BAR_MEM64);
    assert_eq!(hdr.get_bar(1).0, 0);
    assert_eq!(hdr.get_bar(2).0, BAR_MEM64 | BAR_PREFETCHABLE);
    assert_eq!(hdr.get_bar(3).0, 0);
}

#[test]
fn test_assign_resources_compute_error() {
    let segment = PciSegment::new();
    let dev = Arc::new(TestPciDev::new(
        [0x1234_0000 | BAR_MEM64, 0x5, 0, 0, 0, 0],
        [
            config_tests::mem_bar(0x1_0000),
            PciBar::Empty,
            PciBar::Empty,
            PciBar::Empty,
            PciBar::Empty,
            PciBar::Empty,
        ],
    ));
    assert_matches!(segment.add(Bdf::from_fields(0, 1, 0), dev.clone()), None);

    let err = segment.assign_resources(|non_pref_64| {
        assert_eq!(non_pref_64, 0x1_0000);
        Err("insufficient address space")
    });
    assert_eq!(err, Err("insufficient address space"));

    let hdr = dev.config.header.data.read();
    assert_eq!(hdr.get_bar(0).0, 0x1234_0000 | BAR_MEM64);
    assert_eq!(hdr.get_bar(1).0, 0x5);
}
