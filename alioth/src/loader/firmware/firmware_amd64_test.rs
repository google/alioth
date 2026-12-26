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

use assert_matches::assert_matches;
use tempfile::TempDir;

use crate::arch::layout::{MEM_64_START, PAGE_SIZE};
use crate::arch::msr::Msr;
use crate::arch::reg::{Cr0, DtReg, DtRegVal, Reg, Rflags, SReg, SegAccess, SegReg, SegRegVal};
use crate::loader::{Error, firmware};
use crate::mem::{MemRegionType, Memory};

#[test]
fn test_load_firmware_amd64() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("OVMF.fd");
    let size = PAGE_SIZE as usize * 2;
    let mut image = vec![0u8; size];
    image[0..4].copy_from_slice(b"_FVH");
    // Reset vector at top - 16 bytes (0xffff_fff0).
    let reset_vec = [0xeau8, 0x00, 0xe0, 0x00, 0xf0];
    image[size - 16..size - 16 + reset_vec.len()].copy_from_slice(&reset_vec);
    fs::write(&path, &image).unwrap();

    let memory = Memory::new();
    let (init_state, rom) = firmware::load(&memory, &path).unwrap();

    assert_eq!(rom.as_slice(), image.as_slice());

    let expected_gpa = MEM_64_START - size as u64;
    let mut readback = vec![0u8; size];
    memory.ram_bus().read(expected_gpa, &mut readback).unwrap();
    assert_eq!(readback, image);

    let mut read_reset = [0u8; 5];
    memory.ram_bus().read(0xffff_fff0, &mut read_reset).unwrap();
    assert_eq!(read_reset, reset_vec);

    let entries = memory.mem_region_entries();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].0, expected_gpa);
    assert_eq!(entries[0].1.size, size as u64);
    assert_eq!(entries[0].1.type_, MemRegionType::Reserved);

    // Intel SDM x86 power-on reset state.
    assert!(init_state.regs.contains(&(Reg::Rip, 0xfff0)));
    assert!(init_state.regs.contains(&(Reg::Rdx, 0x600)));
    assert!(
        init_state
            .regs
            .contains(&(Reg::Rflags, Rflags::RESERVED_1.bits() as u64))
    );
    assert!(
        init_state
            .sregs
            .contains(&(SReg::Cr0, (Cr0::ET | Cr0::NW | Cr0::CD).bits()))
    );
    assert_eq!(init_state.msrs, vec![(Msr::EFER, 0)]);
    let cs = init_state
        .seg_regs
        .iter()
        .find(|(r, _)| *r == SegReg::Cs)
        .unwrap()
        .1;
    assert_eq!(
        cs,
        SegRegVal {
            selector: 0xf000,
            base: 0xffff_0000,
            limit: 0xffff,
            access: SegAccess::from_bits(0x9a),
        }
    );
    assert_eq!(
        init_state.dt_regs,
        vec![
            (
                DtReg::Idtr,
                DtRegVal {
                    base: 0,
                    limit: 0xffff
                }
            ),
            (
                DtReg::Gdtr,
                DtRegVal {
                    base: 0,
                    limit: 0xffff
                }
            ),
        ]
    );
    assert!(init_state.initramfs.is_none());

    // Loading a second firmware image at the same top-of-4GiB range fails with overlap.
    assert_matches!(
        firmware::load(&memory, &path),
        Err(Error::AddMemSlot { .. })
    );
}

#[test]
fn test_load_firmware_amd64_errors() {
    let dir = TempDir::new().unwrap();
    let memory = Memory::new();

    let missing = dir.path().join("missing.fd");
    assert_matches!(
        firmware::load(&memory, &missing),
        Err(Error::AccessFile { .. })
    );

    let unaligned = dir.path().join("unaligned.fd");
    fs::write(&unaligned, [0u8; 512]).unwrap();
    assert_matches!(
        firmware::load(&memory, &unaligned),
        Err(Error::SizeNotAligned { size: 512, .. })
    );

    let empty = dir.path().join("empty.fd");
    fs::write(&empty, []).unwrap();
    assert_matches!(
        firmware::load(&memory, &empty),
        Err(Error::AddMemSlot { .. })
    );
}
