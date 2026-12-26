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
use std::path::Path;
use std::sync::Arc;

use parking_lot::Mutex;
use rstest::rstest;
use zerocopy::{FromBytes, transmute};

use crate::arch::layout::{
    ACPI_START, DEVICE_TREE_START, GIC_DIST_START, KERNEL_IMAGE_START, PCIE_CONFIG_START,
    RAM_32_START, UEFI_START,
};
use crate::arch::reg::MpidrEl1;
use crate::board::aarch64::{
    DSDT_OFFSET_PCI_QWORD_MEM_NON_PREF, DSDT_OFFSET_PCI_QWORD_MEM_PREF, DSDT_TEMPLATE,
    StaticUefiTables, encode_mpidr,
};
use crate::board::{self, Board, CpuTopology, tests as board_tests};
use crate::device::fw_cfg::FwCfg;
use crate::firmware::acpi::bindings::{
    AcpiMadtGenericDistributor, AcpiMadtType, AcpiSignature, AcpiTableFadt, AcpiTableHeader,
    AcpiTableMadt, AcpiTableRsdp, SIG_RSDP,
};
use crate::firmware::uefi::{
    EFI_SYSTEM_TABLE_SIGNATURE, EfiMemoryDesc, EfiMemoryType, GUID_ACPI_20_TABLE,
    GUID_EFI_RT_PROPERTIES_TABLE, GUID_LINUX_EFI_MEMRESERVE_TABLE,
};
use crate::hv::tests::TestHv;
use crate::loader::{Executable, InitState, PayloadSpec};
use crate::mem::MemRegionType;
use crate::pci::Bdf;
use crate::pci::pvpanic::PvPanic;
use crate::utils;

#[rstest]
#[case(CpuTopology{smt: false, cores: 1, sockets: 1, ..Default::default()}, 1, 1)]
#[case(CpuTopology{smt: true, cores: 8, sockets: 1, thread_contiguous: false}, 8, 1)]
#[case(CpuTopology{smt: true, cores: 8, sockets: 4, thread_contiguous: false}, 45, (1 << 16) | (5 << 8) | 1)]
fn test_encode_mpidr(#[case] topology: CpuTopology, #[case] index: u16, #[case] mpidr: u64) {
    assert_eq!(encode_mpidr(&topology, index), MpidrEl1::from_bits(mpidr));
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

#[rstest]
#[case::gicv3_its_smt(true, true, true, true, 7)]
#[case::gicv3_v2m_nosmt(true, false, true, false, 6)]
#[case::gicv2_nomsi(false, false, false, false, 6)]
fn test_arm64_direct_acpi_and_uefi_tables(
    #[case] gic_v3: bool,
    #[case] its: bool,
    #[case] v2m: bool,
    #[case] smt: bool,
    #[case] expected_xsdt_entries: usize,
) {
    let hv = TestHv {
        gic_v3,
        its,
        v2m,
        ipa_bits: 40,
    };
    let mut spec = board_tests::fixture_board_spec(4 << 20, 4, smt);
    spec.platform.acpi = true;
    let board = Board::new(&hv, spec).unwrap();
    board.arch_init().unwrap();
    *board.payload.write() = Some(PayloadSpec {
        executable: Some(Executable::Linux(Path::new("Image").into())),
        cmdline: Some("console=ttyAMA0".into()),
        ..Default::default()
    });
    board.init_devices().unwrap();

    // Direct ACPI boot splits the first 2 MiB as Acpi and the remainder as Ram,
    // plus the Reserved PCIe ECAM region added by init_devices().
    let entries = board.memory.mem_region_entries();
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].0, PCIE_CONFIG_START);
    assert_eq!(entries[0].1.type_, MemRegionType::Reserved);
    assert_eq!(entries[1].0, RAM_32_START);
    assert_eq!(entries[1].1.size, KERNEL_IMAGE_START - RAM_32_START);
    assert_eq!(entries[1].1.type_, MemRegionType::Acpi);
    assert_eq!(entries[2].1.type_, MemRegionType::Ram);

    let init_state = InitState {
        initramfs: Some(0x4030_0000..0x4031_0000),
        ..Default::default()
    };
    board.create_firmware_data(&init_state).unwrap();

    // Verify RSDP -> XSDT -> all ACPI tables (with checksum == 0) in guest RAM.
    let ram = board.memory.ram_bus();
    let mut rsdp_bytes = [0u8; size_of::<AcpiTableRsdp>()];
    ram.read(ACPI_START, &mut rsdp_bytes).unwrap();
    let rsdp = AcpiTableRsdp::read_from_bytes(&rsdp_bytes).unwrap();
    assert_eq!(rsdp.signature, SIG_RSDP);
    assert_eq!(utils::wrapping_sum(&rsdp_bytes[..20]), 0);
    assert_eq!(utils::wrapping_sum(&rsdp_bytes), 0);

    let xsdt_gpa: u64 = transmute!(rsdp.xsdt_physical_address);
    let mut xsdt_hdr_bytes = [0u8; size_of::<AcpiTableHeader>()];
    ram.read(xsdt_gpa, &mut xsdt_hdr_bytes).unwrap();
    let xsdt_hdr = AcpiTableHeader::read_from_bytes(&xsdt_hdr_bytes).unwrap();
    assert_eq!(xsdt_hdr.signature, AcpiSignature::XSDT);
    let mut xsdt_bytes = vec![0u8; xsdt_hdr.length as usize];
    ram.read(xsdt_gpa, &mut xsdt_bytes).unwrap();
    assert_eq!(utils::wrapping_sum(&xsdt_bytes), 0);

    let ptrs: Vec<u64> = xsdt_bytes[size_of::<AcpiTableHeader>()..]
        .as_chunks::<8>()
        .0
        .iter()
        .map(|&c| u64::from_le_bytes(c))
        .collect();
    assert_eq!(ptrs.len(), expected_xsdt_entries);

    let mut sigs = Vec::new();
    for &gpa in &ptrs {
        let mut hdr_bytes = [0u8; size_of::<AcpiTableHeader>()];
        ram.read(gpa, &mut hdr_bytes).unwrap();
        let hdr = AcpiTableHeader::read_from_bytes(&hdr_bytes).unwrap();
        let mut raw = vec![0u8; hdr.length as usize];
        ram.read(gpa, &mut raw).unwrap();
        assert_eq!(utils::wrapping_sum(&raw), 0);
        if hdr.signature == AcpiSignature::FADT {
            let fadt = AcpiTableFadt::read_from_bytes(&raw).unwrap();
            let dsdt_gpa: u64 = transmute!(fadt.xdsdt);
            let mut dsdt_hdr_bytes = [0u8; size_of::<AcpiTableHeader>()];
            ram.read(dsdt_gpa, &mut dsdt_hdr_bytes).unwrap();
            let dsdt_hdr = AcpiTableHeader::read_from_bytes(&dsdt_hdr_bytes).unwrap();
            let mut dsdt_raw = vec![0u8; dsdt_hdr.length as usize];
            ram.read(dsdt_gpa, &mut dsdt_raw).unwrap();
            assert_eq!(utils::wrapping_sum(&dsdt_raw), 0);
            assert!(dsdt_raw.windows(4).any(|w| w == b"C003"));
        }
        if hdr.signature == AcpiSignature::MADT {
            let gicd =
                AcpiMadtGenericDistributor::read_from_prefix(&raw[size_of::<AcpiTableMadt>()..])
                    .unwrap()
                    .0;
            assert_eq!(gicd.header.r#type, AcpiMadtType::GENERIC_DISTRIBUTOR);
            let gicd_base: u64 = transmute!(gicd.base_address);
            assert_eq!(gicd_base, GIC_DIST_START);
            assert_eq!(gicd.version, if gic_v3 { 3 } else { 2 });
        }
        sigs.push(hdr.signature);
    }
    assert!(sigs.contains(&AcpiSignature::FADT));
    assert!(sigs.contains(&AcpiSignature::MADT));
    assert!(sigs.contains(&AcpiSignature::MCFG));
    assert!(sigs.contains(&AcpiSignature::GTDT));
    assert!(sigs.contains(&AcpiSignature::SPCR));
    assert!(sigs.contains(&AcpiSignature::PPTT));
    assert_eq!(sigs.contains(&AcpiSignature::IORT), gic_v3 && its);

    // Verify synthetic UEFI tables + EFI memory map written at UEFI_START.
    let mut uefi_bytes = [0u8; size_of::<StaticUefiTables>()];
    ram.read(UEFI_START, &mut uefi_bytes).unwrap();
    let uefi = StaticUefiTables::read_from_bytes(&uefi_bytes).unwrap();
    assert_eq!(uefi.systab.hdr.signature, EFI_SYSTEM_TABLE_SIGNATURE);
    assert_eq!(uefi.systab.nr_tables, 3);
    assert_eq!(uefi.config_tables[0].guid, GUID_ACPI_20_TABLE);
    assert_eq!(uefi.config_tables[0].table, ACPI_START);
    assert_eq!(uefi.config_tables[1].guid, GUID_EFI_RT_PROPERTIES_TABLE);
    assert_eq!(uefi.config_tables[2].guid, GUID_LINUX_EFI_MEMRESERVE_TABLE);

    let mut mmap_bytes = [0u8; size_of::<EfiMemoryDesc>() * 2];
    ram.read(
        UEFI_START + size_of::<StaticUefiTables>() as u64,
        &mut mmap_bytes,
    )
    .unwrap();
    let d0 = EfiMemoryDesc::read_from_prefix(&mmap_bytes).unwrap().0;
    let d1 = EfiMemoryDesc::read_from_prefix(&mmap_bytes[size_of::<EfiMemoryDesc>()..])
        .unwrap()
        .0;
    assert_eq!(d0.ty, EfiMemoryType::ACPI_RECLAIM_MEMORY);
    assert_eq!(d1.ty, EfiMemoryType::CONVENTIONAL_MEMORY);

    // Verify DTB magic header was written at DEVICE_TREE_START.
    let mut fdt_magic = [0u8; 4];
    ram.read(DEVICE_TREE_START, &mut fdt_magic).unwrap();
    assert_eq!(u32::from_be_bytes(fdt_magic), 0xd00d_feed);
}

#[rstest]
#[case::dt_linux_gicv3_its(true, true, true, true, false, false)]
#[case::dt_linux_gicv2_v2m(false, false, true, false, false, false)]
#[case::firmware_acpi_fw_cfg(true, true, true, false, true, true)]
fn test_arm64_device_tree_and_firmware_boot(
    #[case] gic_v3: bool,
    #[case] its: bool,
    #[case] v2m: bool,
    #[case] smt: bool,
    #[case] firmware_boot: bool,
    #[case] acpi: bool,
) {
    let hv = TestHv {
        gic_v3,
        its,
        v2m,
        ipa_bits: 40,
    };
    let mut spec = board_tests::fixture_board_spec(4 << 20, 2, smt);
    spec.platform.acpi = acpi;
    let board = Board::new(&hv, spec).unwrap();
    board.arch_init().unwrap();
    *board.payload.write() = Some(if firmware_boot {
        PayloadSpec {
            firmware: Some(Path::new("AAVMF.fd").into()),
            ..Default::default()
        }
    } else {
        PayloadSpec {
            executable: Some(Executable::Linux(Path::new("Image").into())),
            cmdline: Some("earlycon".into()),
            ..Default::default()
        }
    });
    let fw_cfg = Arc::new(Mutex::new(
        FwCfg::new(board.memory.ram_bus(), vec![]).unwrap(),
    ));
    board.add_fw_cfg(fw_cfg);
    board
        .pci_bus
        .segment
        .add(Bdf::from_fields(0, 1, 0), Arc::new(PvPanic::new()));
    board.init_devices().unwrap();
    board.create_firmware_data(&InitState::default()).unwrap();

    // Verify valid FDT blob at DEVICE_TREE_START containing expected hardware nodes.
    let ram = board.memory.ram_bus();
    let mut hdr = [0u8; 8];
    ram.read(DEVICE_TREE_START, &mut hdr).unwrap();
    assert_eq!(
        u32::from_be_bytes(hdr[0..4].try_into().unwrap()),
        0xd00d_feed
    );
    let total_size = u32::from_be_bytes(hdr[4..8].try_into().unwrap()) as usize;
    let mut blob = vec![0u8; total_size];
    ram.read(DEVICE_TREE_START, &mut blob).unwrap();

    let has_str = |s: &[u8]| blob.windows(s.len()).any(|w| w == s);
    assert!(has_str(b"linux,dummy-virt\0"));
    assert!(has_str(b"arm,armv8-timer\0"));
    assert!(has_str(b"pci-host-ecam-generic\0"));
    assert!(has_str(b"qemu,fw-cfg-mmio\0"));
    if gic_v3 {
        assert!(has_str(b"arm,gic-v3\0"));
        assert!(has_str(b"arm,gic-v3-its\0"));
    } else {
        assert!(has_str(b"arm,cortex-a15-gic\0"));
        assert!(has_str(b"arm,gic-v2m-frame\0"));
    }
}
