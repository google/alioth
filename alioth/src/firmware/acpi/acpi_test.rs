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

use std::mem::offset_of;

use zerocopy::{FromBytes, FromZeros, IntoBytes, transmute};

use crate::firmware::acpi::AcpiTable;
use crate::firmware::acpi::bindings::{
    AcpiSignature, AcpiTableFadt, AcpiTableHeader, AcpiTableRsdp, AcpiTableXsdt, RSDP_REVISION,
    SIG_RSDP, XSDT_REVISION,
};
use crate::utils;

fn build_sample_acpi_table() -> (AcpiTable, usize, usize, usize) {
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
    let table = AcpiTable {
        rsdp,
        tables,
        table_pointers: vec![ptr_xsdt_fadt, ptr_fadt_dsdt],
        table_checksums: vec![
            (0, xsdt_len),
            (offset_fadt, fadt_len),
            (offset_dsdt, dsdt_len),
        ],
    };
    (table, offset_fadt, offset_dsdt, dsdt_len)
}

fn assert_all_checksums_valid(table: &AcpiTable) {
    assert_eq!(utils::wrapping_sum(&table.rsdp().as_bytes()[..20]), 0);
    assert_eq!(utils::wrapping_sum(table.rsdp().as_bytes()), 0);
    for &(start, len) in table.checksums() {
        assert_eq!(utils::wrapping_sum(&table.tables()[start..start + len]), 0);
    }
}

#[test]
fn test_acpi_table_relocate_and_checksums() {
    let (mut acpi, offset_fadt, offset_dsdt, _) = build_sample_acpi_table();
    let ptr_xsdt_fadt = acpi.pointers()[0];
    let ptr_fadt_dsdt = acpi.pointers()[1];

    acpi.update_checksums();
    assert_all_checksums_valid(&acpi);

    // Relocate to a high address and incrementally recompute checksums without clearing first.
    let base_high = 0x4010_0000u64;
    acpi.relocate(base_high);
    acpi.update_checksums();

    let rsdp_xsdt: u64 = transmute!(acpi.rsdp().xsdt_physical_address);
    assert_eq!(rsdp_xsdt, base_high);
    assert_eq!(
        u64::read_from_prefix(&acpi.tables()[ptr_xsdt_fadt..])
            .unwrap()
            .0,
        base_high + offset_fadt as u64
    );
    assert_eq!(
        u64::read_from_prefix(&acpi.tables()[ptr_fadt_dsdt..])
            .unwrap()
            .0,
        base_high + offset_dsdt as u64
    );
    assert_all_checksums_valid(&acpi);

    // Relocate to a lower address and then back to 0 (matching fw_cfg loader preparation).
    let base_low = 0x8_0024u64;
    acpi.relocate(base_low);
    acpi.update_checksums();
    assert_all_checksums_valid(&acpi);

    acpi.relocate(0);
    acpi.clear_checksums();
    assert_eq!(acpi.rsdp().checksum, 0);
    assert_eq!(acpi.rsdp().extended_checksum, 0);
    for &(start, _) in acpi.checksums() {
        assert_eq!(
            acpi.tables()[start + offset_of!(AcpiTableHeader, checksum)],
            0
        );
    }
    assert_eq!(
        u64::read_from_prefix(&acpi.tables()[ptr_xsdt_fadt..])
            .unwrap()
            .0,
        offset_fadt as u64
    );
    assert_eq!(
        u64::read_from_prefix(&acpi.tables()[ptr_fadt_dsdt..])
            .unwrap()
            .0,
        offset_dsdt as u64
    );

    let expected_tables = acpi.tables().to_vec();
    let (rsdp, tables) = acpi.take();
    assert_eq!(rsdp.signature, SIG_RSDP);
    assert_eq!(tables, expected_tables);
}
