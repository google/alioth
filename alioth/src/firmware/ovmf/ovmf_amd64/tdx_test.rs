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

use assert_matches::assert_matches;
use zerocopy::{FromBytes, IntoBytes};

use crate::firmware::Error;
use crate::firmware::ovmf::x86_64::tdx::{
    self, GUID_TDX_METADATA_OFFSET, TDVF_SIGNATURE, TDVF_VERSION, TdvfMetadata, TdvfSectionAttr,
    TdvfSectionEntry, TdvfSectionType,
};
use crate::firmware::ovmf::x86_64::tests::build_ovmf_blob;
use crate::firmware::uefi::{
    HobGenericHeader, HobHandoffInfoTable, HobResourceDesc, HobResourceType, HobType,
};
use crate::mem::{MemRegionEntry, MemRegionType};

#[test]
fn test_create_hob() {
    let mut buffer = [0u64; 512];
    let buffer = buffer.as_mut_bytes();
    let hob_phys = 0x100000;
    let mut entries = [
        (
            0x0,
            MemRegionEntry {
                size: 0x40000000,
                type_: MemRegionType::Ram,
            },
        ),
        (
            0xe0000000,
            MemRegionEntry {
                size: 0x10000000,
                type_: MemRegionType::Reserved,
            },
        ),
        (
            0xfec00000,
            MemRegionEntry {
                size: 0x100,
                type_: MemRegionType::Hidden,
            },
        ),
        (
            0xffe00000,
            MemRegionEntry {
                size: 0x200000,
                type_: MemRegionType::Reserved,
            },
        ),
    ];
    let mut accepted = [(0, 0xa0000), (0x100000, 0x2000), (0x102000, 0x1000)];
    tdx::create_hob(buffer, hob_phys, &mut entries, &mut accepted).unwrap();
    let (table, remain) = HobHandoffInfoTable::ref_from_prefix(buffer).unwrap();
    assert_matches!(
        table,
        HobHandoffInfoTable {
            hdr: HobGenericHeader {
                r#type: HobType::HANDOFF,
                length: 0x38,
                ..
            },
            version: 9,
            end_of_hob_list: 0x100130,
            ..
        }
    );
    let (resources, remain) = <[HobResourceDesc]>::ref_from_prefix_with_elems(remain, 5).unwrap();
    assert_matches!(
        resources,
        [
            HobResourceDesc {
                hdr: HobGenericHeader {
                    r#type: HobType::RESOURCE_DESCRIPTOR,
                    length: 0x30,
                    ..
                },
                r#type: HobResourceType::SYSTEM_MEMORY,
                address: 0,
                len: 0xa0000,
                ..
            },
            HobResourceDesc {
                hdr: HobGenericHeader {
                    r#type: HobType::RESOURCE_DESCRIPTOR,
                    length: 0x30,
                    ..
                },
                r#type: HobResourceType::MEMORY_UNACCEPTED,
                address: 0xa0000,
                len: 0x60000,
                ..
            },
            HobResourceDesc {
                hdr: HobGenericHeader {
                    r#type: HobType::RESOURCE_DESCRIPTOR,
                    length: 0x30,
                    ..
                },
                r#type: HobResourceType::SYSTEM_MEMORY,
                address: 0x100000,
                len: 0x2000,
                ..
            },
            HobResourceDesc {
                hdr: HobGenericHeader {
                    r#type: HobType::RESOURCE_DESCRIPTOR,
                    length: 0x30,
                    ..
                },
                r#type: HobResourceType::SYSTEM_MEMORY,
                address: 0x102000,
                len: 0x1000,
                ..
            },
            HobResourceDesc {
                hdr: HobGenericHeader {
                    r#type: HobType::RESOURCE_DESCRIPTOR,
                    length: 0x30,
                    ..
                },
                r#type: HobResourceType::MEMORY_UNACCEPTED,
                address: 0x103000,
                len: 0x3fefd000,
                ..
            },
        ]
    );
    let (end, _) = HobGenericHeader::ref_from_prefix(remain).unwrap();
    assert_matches!(
        end,
        HobGenericHeader {
            r#type: HobType::END_OF_HOB_LIST,
            length: 0x8,
            ..
        }
    );
}

#[test]
fn test_parse_tdx_entries() {
    let sections = [
        TdvfSectionEntry {
            data_offset: 0,
            data_size: 0x400000,
            address: 0xffc00000,
            size: 0x400000,
            r#type: TdvfSectionType::BFV,
            attributes: TdvfSectionAttr::MR_EXTEND,
        },
        TdvfSectionEntry {
            data_offset: 0,
            data_size: 0,
            address: 0x809000,
            size: 0x2000,
            r#type: TdvfSectionType::TD_HOB,
            attributes: TdvfSectionAttr::empty(),
        },
        TdvfSectionEntry {
            data_offset: 0,
            data_size: 0,
            address: 0x810000,
            size: 0x10000,
            r#type: TdvfSectionType::TEMP_MEM,
            attributes: TdvfSectionAttr::PAGE_AUG,
        },
    ];
    let hdr = TdvfMetadata {
        signature: TDVF_SIGNATURE,
        length: (size_of::<TdvfMetadata>() + size_of_val(&sections)) as u32,
        version: TDVF_VERSION,
        number_of_entries: sections.len() as u32,
    };
    let mut prefix = Vec::new();
    prefix.extend_from_slice(hdr.as_bytes());
    prefix.extend_from_slice(sections.as_bytes());

    let probe = build_ovmf_blob(&prefix, &[(&GUID_TDX_METADATA_OFFSET, &0u32.to_le_bytes())]);
    let offset_r = (probe.as_bytes().len() as u32).to_le_bytes();
    let blob = build_ovmf_blob(&prefix, &[(&GUID_TDX_METADATA_OFFSET, &offset_r)]);

    let parsed = tdx::parse_entries(blob.as_bytes()).unwrap();
    assert_eq!(parsed.len(), 3);
    assert_eq!(parsed[0].r#type, TdvfSectionType::BFV);
    assert_eq!(parsed[0].attributes, TdvfSectionAttr::MR_EXTEND);
    assert_eq!(parsed[1].r#type, TdvfSectionType::TD_HOB);
    assert_eq!(parsed[2].address, 0x810000);
    assert_eq!(parsed[2].attributes, TdvfSectionAttr::PAGE_AUG);

    // Zero entries.
    let empty_hdr = TdvfMetadata {
        signature: TDVF_SIGNATURE,
        length: size_of::<TdvfMetadata>() as u32,
        version: TDVF_VERSION,
        number_of_entries: 0,
    };
    let probe = build_ovmf_blob(
        empty_hdr.as_bytes(),
        &[(&GUID_TDX_METADATA_OFFSET, &0u32.to_le_bytes())],
    );
    let offset_r = (probe.as_bytes().len() as u32).to_le_bytes();
    let blob = build_ovmf_blob(
        empty_hdr.as_bytes(),
        &[(&GUID_TDX_METADATA_OFFSET, &offset_r)],
    );
    assert!(tdx::parse_entries(blob.as_bytes()).unwrap().is_empty());
}

#[test]
fn test_parse_tdx_entries_errors() {
    // Missing GUID.
    let missing = build_ovmf_blob(&[], &[]);
    assert_matches!(
        tdx::parse_entries(missing.as_bytes()),
        Err(Error::MissingMetadata {
            name: "TdvfMetadata",
            ..
        })
    );

    // Non-4-byte offset entry.
    let bad_entry = build_ovmf_blob(&[], &[(&GUID_TDX_METADATA_OFFSET, &[1, 2])]);
    assert_matches!(
        tdx::parse_entries(bad_entry.as_bytes()),
        Err(Error::InvalidLayout { .. })
    );

    // Reverse offset exceeding blob length must not panic.
    let oob = build_ovmf_blob(&[], &[(&GUID_TDX_METADATA_OFFSET, &u32::MAX.to_le_bytes())]);
    assert_matches!(
        tdx::parse_entries(oob.as_bytes()),
        Err(Error::InvalidLayout { .. })
    );

    // Reverse offset smaller than header.
    let tiny = build_ovmf_blob(&[], &[(&GUID_TDX_METADATA_OFFSET, &8u32.to_le_bytes())]);
    assert_matches!(
        tdx::parse_entries(tiny.as_bytes()),
        Err(Error::InvalidLayout { .. })
    );

    // Bad signature.
    let bad_sig = TdvfMetadata {
        signature: u32::from_le_bytes(*b"BAD!"),
        length: size_of::<TdvfMetadata>() as u32,
        version: TDVF_VERSION,
        number_of_entries: 0,
    };
    let probe = build_ovmf_blob(
        bad_sig.as_bytes(),
        &[(&GUID_TDX_METADATA_OFFSET, &0u32.to_le_bytes())],
    );
    let offset_r = (probe.as_bytes().len() as u32).to_le_bytes();
    let blob = build_ovmf_blob(
        bad_sig.as_bytes(),
        &[(&GUID_TDX_METADATA_OFFSET, &offset_r)],
    );
    assert_matches!(
        tdx::parse_entries(blob.as_bytes()),
        Err(Error::MissingTdvfSignature { got, .. }) if got == u32::from_le_bytes(*b"BAD!")
    );

    // Unsupported version.
    let bad_ver = TdvfMetadata {
        signature: TDVF_SIGNATURE,
        length: size_of::<TdvfMetadata>() as u32,
        version: 2,
        number_of_entries: 0,
    };
    let probe = build_ovmf_blob(
        bad_ver.as_bytes(),
        &[(&GUID_TDX_METADATA_OFFSET, &0u32.to_le_bytes())],
    );
    let offset_r = (probe.as_bytes().len() as u32).to_le_bytes();
    let blob = build_ovmf_blob(
        bad_ver.as_bytes(),
        &[(&GUID_TDX_METADATA_OFFSET, &offset_r)],
    );
    assert_matches!(
        tdx::parse_entries(blob.as_bytes()),
        Err(Error::MissingTdvfVersion { got: 2, .. })
    );

    // Truncated entries.
    let truncated = TdvfMetadata {
        signature: TDVF_SIGNATURE,
        length: size_of::<TdvfMetadata>() as u32,
        version: TDVF_VERSION,
        number_of_entries: 1000,
    };
    let probe = build_ovmf_blob(
        truncated.as_bytes(),
        &[(&GUID_TDX_METADATA_OFFSET, &0u32.to_le_bytes())],
    );
    let offset_r = (probe.as_bytes().len() as u32).to_le_bytes();
    let blob = build_ovmf_blob(
        truncated.as_bytes(),
        &[(&GUID_TDX_METADATA_OFFSET, &offset_r)],
    );
    assert_matches!(
        tdx::parse_entries(blob.as_bytes()),
        Err(Error::InvalidLayout { .. })
    );
}

#[test]
fn test_create_hob_multi_region_and_spanning() {
    // Unsorted disjoint RAM regions with accepted memory solely in high RAM.
    let mut buffer = [0u64; 128];
    let mut entries = [
        (
            0x1_0000_0000,
            MemRegionEntry {
                size: 0x20_0000,
                type_: MemRegionType::Ram,
            },
        ),
        (
            0x0,
            MemRegionEntry {
                size: 0x10_0000,
                type_: MemRegionType::Ram,
            },
        ),
    ];
    let mut accepted = [(0x1_0008_0000, 0x8_0000)];
    tdx::create_hob(
        buffer.as_mut_bytes(),
        0x20_0000,
        &mut entries,
        &mut accepted,
    )
    .unwrap();

    let (_, remain) = HobHandoffInfoTable::ref_from_prefix(buffer.as_bytes()).unwrap();
    let (resources, remain) = <[HobResourceDesc]>::ref_from_prefix_with_elems(remain, 4).unwrap();
    assert_eq!(
        resources
            .iter()
            .map(|r| (r.r#type, r.address, r.len))
            .collect::<Vec<_>>(),
        vec![
            (HobResourceType::MEMORY_UNACCEPTED, 0x0, 0x10_0000),
            (HobResourceType::MEMORY_UNACCEPTED, 0x1_0000_0000, 0x8_0000),
            (HobResourceType::SYSTEM_MEMORY, 0x1_0008_0000, 0x8_0000),
            (HobResourceType::MEMORY_UNACCEPTED, 0x1_0010_0000, 0x10_0000),
        ]
    );
    let (end, _) = HobGenericHeader::ref_from_prefix(remain).unwrap();
    assert_eq!(end.r#type, HobType::END_OF_HOB_LIST);

    // Single accepted range spanning two contiguous RAM regions.
    let mut buffer = [0u64; 128];
    let mut entries = [
        (
            0x0,
            MemRegionEntry {
                size: 0x10_0000,
                type_: MemRegionType::Ram,
            },
        ),
        (
            0x10_0000,
            MemRegionEntry {
                size: 0x10_0000,
                type_: MemRegionType::Ram,
            },
        ),
    ];
    let mut accepted = [(0x8_0000, 0x10_0000)];
    tdx::create_hob(
        buffer.as_mut_bytes(),
        0x20_0000,
        &mut entries,
        &mut accepted,
    )
    .unwrap();
    let (_, remain) = HobHandoffInfoTable::ref_from_prefix(buffer.as_bytes()).unwrap();
    let (resources, _) = <[HobResourceDesc]>::ref_from_prefix_with_elems(remain, 4).unwrap();
    assert_eq!(
        resources
            .iter()
            .map(|r| (r.r#type, r.address, r.len))
            .collect::<Vec<_>>(),
        vec![
            (HobResourceType::MEMORY_UNACCEPTED, 0x0, 0x8_0000),
            (HobResourceType::SYSTEM_MEMORY, 0x8_0000, 0x8_0000),
            (HobResourceType::SYSTEM_MEMORY, 0x10_0000, 0x8_0000),
            (HobResourceType::MEMORY_UNACCEPTED, 0x18_0000, 0x8_0000),
        ]
    );
}

#[test]
fn test_create_hob_errors() {
    let mut buffer = [0u64; 64];

    // Accepted section inside hole between two RAM regions.
    let mut entries = [
        (
            0x0,
            MemRegionEntry {
                size: 0x10_0000,
                type_: MemRegionType::Ram,
            },
        ),
        (
            0x20_0000,
            MemRegionEntry {
                size: 0x10_0000,
                type_: MemRegionType::Ram,
            },
        ),
    ];
    let mut accepted = [(0x15_0000, 0x1000)];
    assert_matches!(
        tdx::create_hob(buffer.as_mut_bytes(), 0x1000, &mut entries, &mut accepted),
        Err(Error::UncoveredTdvfSection { .. })
    );

    // Accepted section extending past last RAM region.
    let mut entries = [(
        0x0,
        MemRegionEntry {
            size: 0x10_0000,
            type_: MemRegionType::Ram,
        },
    )];
    let mut accepted = [(0x8_0000, 0x10_0000)];
    assert_matches!(
        tdx::create_hob(buffer.as_mut_bytes(), 0x1000, &mut entries, &mut accepted),
        Err(Error::UncoveredTdvfSection { .. })
    );

    // Buffer too small for HobHandoffInfoTable or unaligned.
    let mut small = [0u64; 4];
    let mut entries = [(
        0x0,
        MemRegionEntry {
            size: 0x10_0000,
            type_: MemRegionType::Ram,
        },
    )];
    assert_matches!(
        tdx::create_hob(small.as_mut_bytes(), 0x1000, &mut entries, &mut []),
        Err(Error::InvalidLayout { .. })
    );
    assert_matches!(
        tdx::create_hob(
            &mut buffer.as_mut_bytes()[1..],
            0x1000,
            &mut entries,
            &mut []
        ),
        Err(Error::InvalidLayout { .. })
    );

    // Buffer fits header (56B) but not resource descriptor (48B).
    let mut no_res_room = [0u64; 8];
    assert_matches!(
        tdx::create_hob(no_res_room.as_mut_bytes(), 0x1000, &mut entries, &mut []),
        Err(Error::WriteHob { .. })
    );

    // Buffer fits header (56B) + 1 resource descriptor (48B) = 104B, no room for 8B END_OF_HOB_LIST.
    let mut no_end_room = [0u64; 13];
    assert_matches!(
        tdx::create_hob(no_end_room.as_mut_bytes(), 0x1000, &mut entries, &mut []),
        Err(Error::WriteHob { .. })
    );
}
