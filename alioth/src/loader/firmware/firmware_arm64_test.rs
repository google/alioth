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

use std::fs::{self, File};

use assert_matches::assert_matches;
use tempfile::TempDir;

use crate::arch::layout::{DEVICE_TREE_START, IO_START, PAGE_SIZE};
use crate::arch::reg::{Pstate, Reg};
use crate::loader::{Error, firmware};
use crate::mem::{Error as MemError, MemRegionType, Memory};

#[test]
fn test_load_firmware_arm64() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("QEMU_EFI.fd");
    let mut image = vec![0u8; PAGE_SIZE as usize * 2];
    image[0..4].copy_from_slice(&[0x00, 0x04, 0x00, 0x14]); // b 0x1000
    image[PAGE_SIZE as usize..PAGE_SIZE as usize + 4].copy_from_slice(b"_FVH");
    fs::write(&path, &image).unwrap();

    let memory = Memory::new();
    let (init_state, rom) = firmware::load(&memory, &path).unwrap();

    assert_eq!(rom.as_slice(), image.as_slice());

    let mut readback = vec![0u8; image.len()];
    memory.ram_bus().read(0, &mut readback).unwrap();
    assert_eq!(readback, image);

    let entries = memory.mem_region_entries();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].0, 0);
    assert_eq!(entries[0].1.size, image.len() as u64);
    assert_eq!(entries[0].1.type_, MemRegionType::Reserved);

    let expected_pstate =
        (Pstate::D | Pstate::A | Pstate::I | Pstate::F | Pstate::EL_H | Pstate::EL_BIT2).bits()
            as u64;
    assert_eq!(
        init_state.regs,
        vec![
            (Reg::X0, DEVICE_TREE_START),
            (Reg::X1, 0),
            (Reg::X2, 0),
            (Reg::X3, 0),
            (Reg::Pstate, expected_pstate),
            (Reg::Pc, 0),
        ]
    );
    assert!(init_state.sregs.is_empty());
}

#[test]
fn test_load_firmware_arm64_rejects_unaligned_and_empty() {
    let dir = TempDir::new().unwrap();
    let memory = Memory::new();

    let empty = dir.path().join("empty.fd");
    fs::write(&empty, []).unwrap();
    assert_matches!(
        firmware::load(&memory, &empty),
        Err(Error::AddMemSlot { .. })
    );

    let unaligned = dir.path().join("unaligned.fd");
    fs::write(&unaligned, [0u8; 512]).unwrap();
    assert_matches!(
        firmware::load(&memory, &unaligned),
        Err(Error::SizeNotAligned { size: 512, .. })
    );

    let oversized = dir.path().join("oversized.fd");
    let oversized_len = IO_START + PAGE_SIZE;
    File::create(&oversized)
        .unwrap()
        .set_len(oversized_len)
        .unwrap();
    assert_matches!(
        firmware::load(&memory, &oversized),
        Err(Error::AddMemSlot { source, .. })
            if matches!(*source, MemError::ExceedsLimit { addr: 0, size, .. } if size == oversized_len)
    );

    let missing = dir.path().join("missing.fd");
    assert_matches!(
        firmware::load(&memory, &missing),
        Err(Error::AccessFile { .. })
    );
}
