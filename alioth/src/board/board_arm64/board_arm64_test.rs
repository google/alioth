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

use std::mem::size_of;

use rstest::rstest;

use crate::arch::reg::MpidrEl1;
use crate::board::aarch64::{
    DSDT_OFFSET_PCI_QWORD_MEM_NON_PREF, DSDT_OFFSET_PCI_QWORD_MEM_PREF, DSDT_TEMPLATE,
    StaticUefiTables, encode_mpidr,
};
use crate::board::{self, CpuTopology};
use crate::utils;

#[rstest]
#[case(CpuTopology{smt: false, cores: 1, sockets: 1, ..Default::default()}, 1, 1)]
#[case(CpuTopology{smt: true, cores: 8, sockets: 1, thread_contiguous: false}, 8, 1)]
#[case(CpuTopology{smt: true, cores: 8, sockets: 4, thread_contiguous: false}, 45, (1 << 16) | (5 << 8) | 1)]
fn test_encode_mpidr(#[case] topology: CpuTopology, #[case] index: u16, #[case] mpidr: u64) {
    assert_eq!(encode_mpidr(&topology, index), MpidrEl1(mpidr));
}

#[test]
fn test_size() {
    assert_eq!(size_of::<StaticUefiTables>(), 232);
}

#[test]
fn test_dsdt_pci_qword_mem_offsets() {
    assert_eq!(utils::wrapping_sum(&DSDT_TEMPLATE), 0);

    const { assert!(DSDT_OFFSET_PCI_QWORD_MEM_PREF < DSDT_OFFSET_PCI_QWORD_MEM_NON_PREF) };
    assert_eq!(
        &DSDT_TEMPLATE[(DSDT_OFFSET_PCI_QWORD_MEM_PREF - 14)..(DSDT_OFFSET_PCI_QWORD_MEM_PREF - 8)],
        &[0x8A, 0x2B, 0x00, 0x00, 0x0C, 0x07]
    );
    assert_eq!(
        &DSDT_TEMPLATE
            [(DSDT_OFFSET_PCI_QWORD_MEM_NON_PREF - 14)..(DSDT_OFFSET_PCI_QWORD_MEM_NON_PREF - 8)],
        &[0x8A, 0x2B, 0x00, 0x00, 0x0C, 0x01]
    );

    let mut dsdt = DSDT_TEMPLATE;
    board::patch_dsdt_qword_mem(
        &mut dsdt,
        DSDT_OFFSET_PCI_QWORD_MEM_PREF,
        0x2_0000_0000,
        0x102_0000_0000,
    );
    board::patch_dsdt_qword_mem(
        &mut dsdt,
        DSDT_OFFSET_PCI_QWORD_MEM_NON_PREF,
        0x102_0000_0000,
        0x108_0000_0000,
    );
    let read_u64 = |off: usize| u64::from_le_bytes(*dsdt[off..(off + 8)].as_array().unwrap());
    assert_eq!(read_u64(DSDT_OFFSET_PCI_QWORD_MEM_PREF), 0x2_0000_0000);
    assert_eq!(
        read_u64(DSDT_OFFSET_PCI_QWORD_MEM_PREF + 8),
        0x101_FFFF_FFFF
    );
    assert_eq!(read_u64(DSDT_OFFSET_PCI_QWORD_MEM_PREF + 16), 0);
    assert_eq!(
        read_u64(DSDT_OFFSET_PCI_QWORD_MEM_PREF + 24),
        0x100_0000_0000
    );
    assert_eq!(
        read_u64(DSDT_OFFSET_PCI_QWORD_MEM_NON_PREF),
        0x102_0000_0000
    );
    assert_eq!(
        read_u64(DSDT_OFFSET_PCI_QWORD_MEM_NON_PREF + 8),
        0x107_FFFF_FFFF
    );
    assert_eq!(read_u64(DSDT_OFFSET_PCI_QWORD_MEM_NON_PREF + 16), 0);
    assert_eq!(
        read_u64(DSDT_OFFSET_PCI_QWORD_MEM_NON_PREF + 24),
        0x6_0000_0000
    );
}
