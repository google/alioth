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

use std::collections::HashMap;
use std::ffi::CStr;
use std::mem::{offset_of, size_of};

use zerocopy::{FromBytes, FromZeros, IntoBytes, transmute};

use crate::device::fw_cfg::FwCfgContent;
use crate::device::fw_cfg::acpi::{
    self, ALLOC_ZONE_FSEG, ALLOC_ZONE_HIGH, AddChecksum, AddPointer, Allocate,
    COMMAND_ADD_CHECKSUM, COMMAND_ADD_POINTER, COMMAND_ALLOCATE, FW_CFG_FILENAME_ACPI_TABLES,
    FW_CFG_FILENAME_RSDP, FW_CFG_FILENAME_TABLE_LOADER,
};
use crate::firmware::acpi::AcpiTable;
use crate::firmware::acpi::bindings::{
    AcpiSignature, AcpiTableFadt, AcpiTableHeader, AcpiTableRsdp, AcpiTableXsdt, RSDP_REVISION,
    SIG_RSDP, XSDT_REVISION,
};
use crate::utils;

#[test]
fn test_size() {
    assert_eq!(size_of::<Allocate>(), 128);
    assert_eq!(size_of::<AddChecksum>(), 128);
    assert_eq!(size_of::<AddPointer>(), 128);
}

fn cstr_name(raw: &[u8]) -> String {
    CStr::from_bytes_until_nul(raw)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned()
}

/// Executes a QEMU fw_cfg ACPI table-loader command stream against synthetic guest
/// allocations and returns the final guest-memory bytes for each allocated file.
fn run_table_loader(
    loader_bytes: &[u8],
    files: &HashMap<String, Vec<u8>>,
    alloc_addrs: &HashMap<String, u64>,
) -> HashMap<String, Vec<u8>> {
    assert_eq!(loader_bytes.len() % 128, 0);
    let mut mem: HashMap<String, Vec<u8>> = HashMap::new();

    for cmd in loader_bytes.as_chunks::<128>().0 {
        let opcode = u32::read_from_prefix(cmd).unwrap().0;
        match opcode {
            COMMAND_ALLOCATE => {
                let alloc = Allocate::read_from_bytes(cmd).unwrap();
                let name = cstr_name(&alloc.file);
                assert_eq!(alloc.align, 4);
                let expected_zone = if name == FW_CFG_FILENAME_RSDP {
                    ALLOC_ZONE_FSEG
                } else {
                    ALLOC_ZONE_HIGH
                };
                assert_eq!(alloc.zone, expected_zone);
                mem.insert(name.clone(), files[&name].clone());
            }
            COMMAND_ADD_POINTER => {
                let ptr = AddPointer::read_from_bytes(cmd).unwrap();
                let dst = cstr_name(&ptr.dst);
                let src = cstr_name(&ptr.src);
                assert_eq!(ptr.size, 8);
                let src_base = alloc_addrs[&src];
                let dst_buf = mem.get_mut(&dst).unwrap();
                let off = ptr.offset as usize;
                let cur = u64::read_from_prefix(&dst_buf[off..]).unwrap().0;
                let updated = cur.wrapping_add(src_base);
                updated.write_to_prefix(&mut dst_buf[off..]).unwrap();
            }
            COMMAND_ADD_CHECKSUM => {
                let cksum = AddChecksum::read_from_bytes(cmd).unwrap();
                let file = cstr_name(&cksum.file);
                let buf = mem.get_mut(&file).unwrap();
                let start = cksum.start as usize;
                let len = cksum.len as usize;
                let off = cksum.offset as usize;
                let sum = utils::wrapping_sum(&buf[start..start + len]);
                buf[off] = buf[off].wrapping_sub(sum);
            }
            other => panic!("unexpected table-loader opcode {other:#x}"),
        }
    }
    mem
}

#[test]
fn test_create_acpi_loader_executes_relocation_and_checksums() {
    let mut xsdt = AcpiTableXsdt::new_box_zeroed_with_elems(1).unwrap();
    let xsdt_len = size_of_val(&*xsdt);
    let offset_fadt = xsdt_len;
    let fadt_len = size_of::<AcpiTableFadt>();
    let offset_dsdt = offset_fadt + fadt_len;
    let dsdt_payload = [0x14u8, 0x09, 0x5f, 0x53, 0x35, 0x5f, 0x0a, 0x05];
    let dsdt_len = size_of::<AcpiTableHeader>() + dsdt_payload.len();

    xsdt.header = AcpiTableHeader {
        signature: AcpiSignature::XSDT,
        length: xsdt_len as u32,
        revision: XSDT_REVISION,
        oem_id: *b"ALIOTH",
        ..Default::default()
    };
    xsdt.entries[0] = transmute!(offset_fadt as u64);

    let mut fadt = AcpiTableFadt::new_zeroed();
    fadt.header = AcpiTableHeader {
        signature: AcpiSignature::FADT,
        length: fadt_len as u32,
        revision: 6,
        oem_id: *b"ALIOTH",
        ..Default::default()
    };
    fadt.xdsdt = transmute!(offset_dsdt as u64);

    let dsdt_hdr = AcpiTableHeader {
        signature: AcpiSignature::DSDT,
        length: dsdt_len as u32,
        revision: 2,
        oem_id: *b"ALIOTH",
        ..Default::default()
    };

    let mut tables = Vec::new();
    tables.extend_from_slice(xsdt.as_bytes());
    tables.extend_from_slice(fadt.as_bytes());
    tables.extend_from_slice(dsdt_hdr.as_bytes());
    tables.extend_from_slice(&dsdt_payload);

    let rsdp = AcpiTableRsdp {
        signature: SIG_RSDP,
        oem_id: *b"ALIOTH",
        revision: RSDP_REVISION,
        length: size_of::<AcpiTableRsdp>() as u32,
        xsdt_physical_address: transmute!(0u64),
        ..Default::default()
    };
    let ptr_xsdt_fadt = size_of::<AcpiTableHeader>();
    let ptr_fadt_dsdt = offset_fadt + offset_of!(AcpiTableFadt, xdsdt);
    let mut acpi_table = AcpiTable {
        rsdp,
        tables,
        table_pointers: vec![ptr_xsdt_fadt, ptr_fadt_dsdt],
        table_checksums: vec![
            (0, xsdt_len),
            (offset_fadt, fadt_len),
            (offset_dsdt, dsdt_len),
        ],
    };
    // Pre-relocate and populate checksums to verify create_acpi_loader resets both to 0.
    acpi_table.relocate(0x8_0024);
    acpi_table.update_checksums();

    let [loader_item, rsdp_item, tables_item] = acpi::create_acpi_loader(acpi_table);
    assert_eq!(loader_item.name, FW_CFG_FILENAME_TABLE_LOADER);
    assert_eq!(rsdp_item.name, FW_CFG_FILENAME_RSDP);
    assert_eq!(tables_item.name, FW_CFG_FILENAME_ACPI_TABLES);

    let FwCfgContent::Bytes(loader_bytes) = loader_item.content else {
        panic!("expected bytes for loader");
    };
    let FwCfgContent::Bytes(rsdp_bytes) = rsdp_item.content else {
        panic!("expected bytes for rsdp");
    };
    let FwCfgContent::Bytes(tables_bytes) = tables_item.content else {
        panic!("expected bytes for tables");
    };

    // Unrelocated inputs have zeroed base pointers and zeroed checksums.
    let rsdp_in = AcpiTableRsdp::read_from_bytes(&rsdp_bytes).unwrap();
    let rsdp_xsdt_in: u64 = transmute!(rsdp_in.xsdt_physical_address);
    assert_eq!(rsdp_xsdt_in, 0);
    assert_eq!(rsdp_in.checksum, 0);
    assert_eq!(rsdp_in.extended_checksum, 0);

    let files = HashMap::from([
        (FW_CFG_FILENAME_RSDP.to_owned(), rsdp_bytes),
        (FW_CFG_FILENAME_ACPI_TABLES.to_owned(), tables_bytes),
    ]);
    let rsdp_gpa = 0x000f_0000u64;
    let tables_gpa = 0x7ffe_0000u64;
    let alloc_addrs = HashMap::from([
        (FW_CFG_FILENAME_RSDP.to_owned(), rsdp_gpa),
        (FW_CFG_FILENAME_ACPI_TABLES.to_owned(), tables_gpa),
    ]);

    let final_mem = run_table_loader(&loader_bytes, &files, &alloc_addrs);
    let final_rsdp = &final_mem[FW_CFG_FILENAME_RSDP];
    let final_tables = &final_mem[FW_CFG_FILENAME_ACPI_TABLES];

    let parsed_rsdp = AcpiTableRsdp::read_from_bytes(final_rsdp).unwrap();
    let xsdt_addr: u64 = transmute!(parsed_rsdp.xsdt_physical_address);
    assert_eq!(xsdt_addr, tables_gpa);
    assert_eq!(utils::wrapping_sum(&final_rsdp[..20]), 0);
    assert_eq!(utils::wrapping_sum(final_rsdp), 0);

    assert_eq!(
        u64::read_from_prefix(&final_tables[ptr_xsdt_fadt..])
            .unwrap()
            .0,
        tables_gpa + offset_fadt as u64
    );
    assert_eq!(
        u64::read_from_prefix(&final_tables[ptr_fadt_dsdt..])
            .unwrap()
            .0,
        tables_gpa + offset_dsdt as u64
    );
    for (start, len) in [
        (0, xsdt_len),
        (offset_fadt, fadt_len),
        (offset_dsdt, dsdt_len),
    ] {
        assert_eq!(utils::wrapping_sum(&final_tables[start..start + len]), 0);
    }
}

#[test]
fn test_create_acpi_loader_minimal_no_extra_tables() {
    let rsdp = AcpiTableRsdp {
        signature: SIG_RSDP,
        oem_id: *b"ALIOTH",
        revision: RSDP_REVISION,
        length: size_of::<AcpiTableRsdp>() as u32,
        ..Default::default()
    };
    let acpi_table = AcpiTable {
        rsdp,
        tables: vec![0u8; 36],
        table_pointers: vec![],
        table_checksums: vec![],
    };
    let [loader_item, rsdp_item, tables_item] = acpi::create_acpi_loader(acpi_table);
    let FwCfgContent::Bytes(loader_bytes) = loader_item.content else {
        panic!("expected bytes");
    };
    let FwCfgContent::Bytes(rsdp_bytes) = rsdp_item.content else {
        panic!("expected bytes");
    };
    let FwCfgContent::Bytes(tables_bytes) = tables_item.content else {
        panic!("expected bytes");
    };
    let files = HashMap::from([
        (FW_CFG_FILENAME_RSDP.to_owned(), rsdp_bytes),
        (FW_CFG_FILENAME_ACPI_TABLES.to_owned(), tables_bytes),
    ]);
    let alloc_addrs = HashMap::from([
        (FW_CFG_FILENAME_RSDP.to_owned(), 0xf_1000),
        (FW_CFG_FILENAME_ACPI_TABLES.to_owned(), 0x4000_0000),
    ]);
    let final_mem = run_table_loader(&loader_bytes, &files, &alloc_addrs);
    let final_rsdp = &final_mem[FW_CFG_FILENAME_RSDP];
    let parsed = AcpiTableRsdp::read_from_bytes(final_rsdp).unwrap();
    let xsdt_addr: u64 = transmute!(parsed.xsdt_physical_address);
    assert_eq!(xsdt_addr, 0x4000_0000);
    assert_eq!(utils::wrapping_sum(&final_rsdp[..20]), 0);
    assert_eq!(utils::wrapping_sum(final_rsdp), 0);
}
