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
use zerocopy::IntoBytes;

use crate::firmware::Error;
use crate::firmware::ovmf::x86_64::sev::{
    self, GUID_SEV_ES_RESET_BLOCK, GUID_SEV_METADATA, SEV_SIGNATURE, SevDescType, SevMetaData,
    SevMetadataDesc,
};
use crate::firmware::ovmf::x86_64::tests::build_ovmf_blob;

#[test]
fn test_parse_sev_ap_eip() {
    let valid = build_ovmf_blob(
        &[],
        &[(&GUID_SEV_ES_RESET_BLOCK, &0xffff_1234u32.to_le_bytes())],
    );
    assert_eq!(
        sev::parse_sev_ap_eip(valid.as_bytes()).unwrap(),
        0xffff_1234
    );

    let missing = build_ovmf_blob(&[], &[]);
    assert_matches!(
        sev::parse_sev_ap_eip(missing.as_bytes()),
        Err(Error::MissingMetadata {
            name: "SevEsResetBlock",
            ..
        })
    );

    let bad_len = build_ovmf_blob(&[], &[(&GUID_SEV_ES_RESET_BLOCK, &[1, 2])]);
    assert_matches!(
        sev::parse_sev_ap_eip(bad_len.as_bytes()),
        Err(Error::InvalidLayout { .. })
    );
}

#[test]
fn test_parse_sev_desc() {
    let descs = [
        SevMetadataDesc {
            base: 0x800000,
            len: 0x10000,
            type_: SevDescType::SNP_DESC_MEM,
        },
        SevMetadataDesc {
            base: 0x810000,
            len: 0x1000,
            type_: SevDescType::SNP_SECRETS,
        },
        SevMetadataDesc {
            base: 0x811000,
            len: 0x1000,
            type_: SevDescType::CPUID,
        },
    ];
    let hdr = SevMetaData {
        signature: SEV_SIGNATURE,
        len: (size_of::<SevMetaData>() + size_of_val(&descs)) as u32,
        version: 1,
        num_desc: descs.len() as u32,
    };
    let mut prefix = Vec::new();
    prefix.extend_from_slice(hdr.as_bytes());
    prefix.extend_from_slice(descs.as_bytes());

    // Build once to learn total_len, then rebuild with offset_r = total_len (pointing to offset 0).
    let probe = build_ovmf_blob(&prefix, &[(&GUID_SEV_METADATA, &0u32.to_le_bytes())]);
    let offset_r = (probe.as_bytes().len() as u32).to_le_bytes();
    let blob = build_ovmf_blob(&prefix, &[(&GUID_SEV_METADATA, &offset_r)]);

    let parsed = sev::parse_desc(blob.as_bytes()).unwrap();
    assert_eq!(parsed.len(), 3);
    assert_eq!(parsed[0].base, 0x800000);
    assert_eq!(parsed[0].len, 0x10000);
    assert_eq!(parsed[0].type_, SevDescType::SNP_DESC_MEM);
    assert_eq!(parsed[1].type_, SevDescType::SNP_SECRETS);
    assert_eq!(parsed[2].type_, SevDescType::CPUID);

    // Zero descriptors.
    let empty_hdr = SevMetaData {
        signature: SEV_SIGNATURE,
        len: size_of::<SevMetaData>() as u32,
        version: 1,
        num_desc: 0,
    };
    let probe = build_ovmf_blob(
        empty_hdr.as_bytes(),
        &[(&GUID_SEV_METADATA, &0u32.to_le_bytes())],
    );
    let offset_r = (probe.as_bytes().len() as u32).to_le_bytes();
    let blob = build_ovmf_blob(empty_hdr.as_bytes(), &[(&GUID_SEV_METADATA, &offset_r)]);
    assert!(sev::parse_desc(blob.as_bytes()).unwrap().is_empty());
}

#[test]
fn test_parse_sev_desc_errors() {
    // Missing metadata GUID.
    let missing = build_ovmf_blob(&[], &[]);
    assert_matches!(
        sev::parse_desc(missing.as_bytes()),
        Err(Error::MissingMetadata {
            name: "SevMetadata",
            ..
        })
    );

    // Non-4-byte offset entry.
    let bad_entry = build_ovmf_blob(&[], &[(&GUID_SEV_METADATA, &[1, 2])]);
    assert_matches!(
        sev::parse_desc(bad_entry.as_bytes()),
        Err(Error::InvalidLayout { .. })
    );

    // Reverse offset exceeding blob length must not panic.
    let oob_offset = build_ovmf_blob(&[], &[(&GUID_SEV_METADATA, &u32::MAX.to_le_bytes())]);
    assert_matches!(
        sev::parse_desc(oob_offset.as_bytes()),
        Err(Error::InvalidLayout { .. })
    );

    // Reverse offset too small to hold SevMetaData header.
    let tiny_offset = build_ovmf_blob(&[], &[(&GUID_SEV_METADATA, &4u32.to_le_bytes())]);
    assert_matches!(
        sev::parse_desc(tiny_offset.as_bytes()),
        Err(Error::InvalidLayout { .. })
    );

    // Wrong signature.
    let bad_sig = SevMetaData {
        signature: u32::from_le_bytes(*b"XXXX"),
        len: size_of::<SevMetaData>() as u32,
        version: 1,
        num_desc: 0,
    };
    let probe = build_ovmf_blob(
        bad_sig.as_bytes(),
        &[(&GUID_SEV_METADATA, &0u32.to_le_bytes())],
    );
    let offset_r = (probe.as_bytes().len() as u32).to_le_bytes();
    let blob = build_ovmf_blob(bad_sig.as_bytes(), &[(&GUID_SEV_METADATA, &offset_r)]);
    assert_matches!(
        sev::parse_desc(blob.as_bytes()),
        Err(Error::MissingAmdSevSignature { got, .. }) if got == u32::from_le_bytes(*b"XXXX")
    );

    // num_desc exceeds remaining bytes.
    let truncated = SevMetaData {
        signature: SEV_SIGNATURE,
        len: size_of::<SevMetaData>() as u32,
        version: 1,
        num_desc: 1000,
    };
    let probe = build_ovmf_blob(
        truncated.as_bytes(),
        &[(&GUID_SEV_METADATA, &0u32.to_le_bytes())],
    );
    let offset_r = (probe.as_bytes().len() as u32).to_le_bytes();
    let blob = build_ovmf_blob(truncated.as_bytes(), &[(&GUID_SEV_METADATA, &offset_r)]);
    assert_matches!(
        sev::parse_desc(blob.as_bytes()),
        Err(Error::InvalidLayout { .. })
    );
}
