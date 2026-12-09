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

use std::fs;
use std::sync::Arc;

use assert_matches::assert_matches;
use tempfile::TempDir;
use zerocopy::{FromZeros, IntoBytes};

use crate::arch::layout::{DEVICE_TREE_START, KERNEL_IMAGE_START};
use crate::arch::reg::{Pstate, Reg};
use crate::loader::linux::aarch64::{IMAGE_MAGIC, ImageHeader};
use crate::loader::{Error, linux};
use crate::mem::mapped::ArcMemPages;
use crate::mem::{MemRegion, MemRegionEntry, MemRegionType, Memory};

fn fixture_memory() -> Memory {
    let memory = Memory::new();
    let pages = ArcMemPages::from_anonymous(0x20_0000, None, None).unwrap();
    memory
        .add_region(
            KERNEL_IMAGE_START,
            Arc::new(MemRegion::with_ram(pages, MemRegionType::Ram)),
        )
        .unwrap();
    memory
}

#[test]
fn test_load_arm64_image_and_initramfs() {
    let dir = TempDir::new().unwrap();
    let kernel_path = dir.path().join("Image");
    let initrd_path = dir.path().join("initramfs.cpio");

    let mut hdr = ImageHeader::new_zeroed();
    hdr.magic = IMAGE_MAGIC;
    hdr.text_offset = 0x1_0000;
    hdr.image_size = 0x2_0000;

    let mut image = hdr.as_bytes().to_vec();
    image.extend_from_slice(&[0xab; 1024]);
    fs::write(&kernel_path, &image).unwrap();

    let initrd = b"arm64-initramfs-content".to_vec();
    fs::write(&initrd_path, &initrd).unwrap();

    let memory = fixture_memory();
    let ram_bus = memory.ram_bus();
    let mem_regions = [(
        KERNEL_IMAGE_START,
        MemRegionEntry {
            size: 0x20_0000,
            type_: MemRegionType::Ram,
        },
    )];

    let init = linux::load(
        &ram_bus,
        &mem_regions,
        &kernel_path,
        None,
        Some(&initrd_path),
    )
    .unwrap();

    let expected_entry = KERNEL_IMAGE_START + 0x1_0000;
    let mut read_kernel = vec![0u8; image.len()];
    ram_bus.read(expected_entry, &mut read_kernel).unwrap();
    assert_eq!(read_kernel, image);

    let initrd_range = init.initramfs.unwrap();
    assert_eq!(initrd_range.start & 0xfff, 0);
    assert!(initrd_range.start >= expected_entry + image.len() as u64);
    let mut read_initrd = vec![0u8; initrd.len()];
    ram_bus.read(initrd_range.start, &mut read_initrd).unwrap();
    assert_eq!(read_initrd, initrd);

    let expected_pstate =
        (Pstate::D | Pstate::A | Pstate::I | Pstate::F | Pstate::EL_H | Pstate::EL_BIT2).bits()
            as u64;
    assert_eq!(
        init.regs,
        vec![
            (Reg::X0, DEVICE_TREE_START),
            (Reg::X1, 0),
            (Reg::X2, 0),
            (Reg::X3, 0),
            (Reg::Pstate, expected_pstate),
            (Reg::Pc, expected_entry),
        ]
    );
}

#[test]
fn test_load_arm64_legacy_zero_image_size() {
    let dir = TempDir::new().unwrap();
    let kernel_path = dir.path().join("Image");

    let mut hdr = ImageHeader::new_zeroed();
    hdr.magic = IMAGE_MAGIC;
    hdr.text_offset = 0x1000;
    hdr.image_size = 0; // Forces text_offset = 0x80000 per ARM64 boot protocol.
    let mut image = hdr.as_bytes().to_vec();
    image.extend_from_slice(b"legacy-kernel-body");
    fs::write(&kernel_path, &image).unwrap();

    let memory = fixture_memory();
    let ram_bus = memory.ram_bus();
    let init = linux::load(&ram_bus, &[], &kernel_path, None, None).unwrap();

    let expected_entry = KERNEL_IMAGE_START + 0x8_0000;
    assert!(init.regs.contains(&(Reg::Pc, expected_entry)));
    assert!(init.initramfs.is_none());
    let mut readback = vec![0u8; image.len()];
    ram_bus.read(expected_entry, &mut readback).unwrap();
    assert_eq!(readback, image);
}

#[test]
fn test_load_arm64_errors() {
    let dir = TempDir::new().unwrap();
    let memory = fixture_memory();
    let ram_bus = memory.ram_bus();

    let missing = dir.path().join("missing");
    assert_matches!(
        linux::load(&ram_bus, &[], &missing, None, None),
        Err(Error::AccessFile { .. })
    );

    let truncated = dir.path().join("trunc");
    fs::write(&truncated, [0u8; 16]).unwrap();
    assert_matches!(
        linux::load(&ram_bus, &[], &truncated, None, None),
        Err(Error::AccessFile { .. })
    );

    let bad_magic = dir.path().join("bad_magic");
    let mut hdr = ImageHeader::new_zeroed();
    hdr.magic = 0x1234_5678;
    fs::write(&bad_magic, hdr.as_bytes()).unwrap();
    assert_matches!(
        linux::load(&ram_bus, &[], &bad_magic, None, None),
        Err(Error::MissingMagic { magic, found: 0x1234_5678, .. }) if magic == IMAGE_MAGIC as u64
    );

    // Valid kernel for initramfs error cases.
    let kernel = dir.path().join("Image");
    let mut hdr = ImageHeader::new_zeroed();
    hdr.magic = IMAGE_MAGIC;
    hdr.text_offset = 0x1_0000;
    hdr.image_size = 0x2_0000;
    let mut image = hdr.as_bytes().to_vec();
    image.resize(0x2_0000, 0xaa);
    fs::write(&kernel, &image).unwrap();

    let missing_initrd = dir.path().join("missing.cpio");
    assert_matches!(
        linux::load(&ram_bus, &[], &kernel, None, Some(&missing_initrd)),
        Err(Error::AccessFile { .. })
    );

    let initrd = dir.path().join("initrd.cpio");
    fs::write(&initrd, b"data").unwrap();

    // No RAM region available.
    assert_matches!(
        linux::load(&ram_bus, &[], &kernel, None, Some(&initrd)),
        Err(Error::CannotLoadInitramfs { .. })
    );

    // RAM region ends before kernel_image_end => initramfs overlaps kernel.
    let overlapping = [(
        KERNEL_IMAGE_START,
        MemRegionEntry {
            size: 0x2_0000,
            type_: MemRegionType::Ram,
        },
    )];
    assert_matches!(
        linux::load(&ram_bus, &overlapping, &kernel, None, Some(&initrd)),
        Err(Error::CannotLoadInitramfs { .. })
    );
}
