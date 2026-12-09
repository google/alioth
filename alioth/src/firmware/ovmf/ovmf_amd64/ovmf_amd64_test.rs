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

use zerocopy::{FromZeros, IntoBytes};

use crate::firmware::ovmf::x86_64::{self, GUID_TABLE_FOOTER, OFFSET_R_LENGTH_GUID_TABLE};
use crate::firmware::uefi::GUID_SIZE;

const RESET_VECTOR_TAIL_SIZE: usize = OFFSET_R_LENGTH_GUID_TABLE - (size_of::<u16>() + GUID_SIZE);

/// Builds an 8-byte-aligned OVMF firmware blob with `prefix` at offset 0 and a
/// valid EDK2 GUIDed footer table containing `entries` at the end.
pub(super) fn build_ovmf_blob(prefix: &[u8], entries: &[(&[u8; GUID_SIZE], &[u8])]) -> Vec<u64> {
    let mut table = Vec::new();
    for (guid, content) in entries {
        table.extend_from_slice(content);
        let entry_len = (content.len() + size_of::<u16>() + GUID_SIZE) as u16;
        table.extend_from_slice(&entry_len.to_le_bytes());
        table.extend_from_slice(*guid);
    }
    let table_len = (table.len() + size_of::<u16>() + GUID_SIZE) as u16;
    table.extend_from_slice(&table_len.to_le_bytes());
    table.extend_from_slice(&GUID_TABLE_FOOTER);

    let unpadded_len = prefix.len() + table.len() + RESET_VECTOR_TAIL_SIZE;
    let total_len = unpadded_len.next_multiple_of(size_of::<u64>());
    let pad = total_len - unpadded_len;

    let mut words = vec![0u64; total_len / size_of::<u64>()];
    let bytes = words.as_mut_bytes();
    bytes[..prefix.len()].copy_from_slice(prefix);
    let table_start = prefix.len() + pad;
    bytes[table_start..table_start + table.len()].copy_from_slice(&table);
    words
}

fn build_raw_blob(prefix_len: usize, entries: &[(&[u8; GUID_SIZE], &[u8])]) -> Vec<u8> {
    let mut blob = vec![0u8; prefix_len];
    let table_start = blob.len();
    for (guid, content) in entries {
        blob.extend_from_slice(content);
        let entry_len = (content.len() + size_of::<u16>() + GUID_SIZE) as u16;
        blob.extend_from_slice(&entry_len.to_le_bytes());
        blob.extend_from_slice(*guid);
    }
    let table_len = (blob.len() - table_start + size_of::<u16>() + GUID_SIZE) as u16;
    blob.extend_from_slice(&table_len.to_le_bytes());
    blob.extend_from_slice(&GUID_TABLE_FOOTER);
    blob.extend_from_slice(&[0u8; RESET_VECTOR_TAIL_SIZE]);
    blob
}

#[test]
fn test_parse_data_multi_entry_and_missing() {
    let guid_a = [0x11u8; GUID_SIZE];
    let guid_b = [0x22u8; GUID_SIZE];
    let guid_c = [0x33u8; GUID_SIZE];
    let guid_missing = [0x44u8; GUID_SIZE];

    let blob = build_raw_blob(
        32,
        &[
            (&guid_a, &[]),
            (&guid_b, &[1, 2, 3, 4]),
            (&guid_c, &[0xaa; 12]),
        ],
    );
    assert_eq!(x86_64::parse_data(&blob, &guid_a), Some(&[][..]));
    assert_eq!(x86_64::parse_data(&blob, &guid_b), Some(&[1, 2, 3, 4][..]));
    assert_eq!(x86_64::parse_data(&blob, &guid_c), Some(&[0xaa; 12][..]));
    assert_eq!(x86_64::parse_data(&blob, &guid_missing), None);

    // Zero prefix: stepping past the first entry hits checked_sub underflow.
    let zero_prefix = build_raw_blob(0, &[(&guid_b, &[1, 2, 3, 4])]);
    assert_eq!(
        x86_64::parse_data(&zero_prefix, &guid_b),
        Some(&[1, 2, 3, 4][..])
    );
    assert_eq!(x86_64::parse_data(&zero_prefix, &guid_missing), None);

    // Empty table (only footer).
    let empty_table = build_raw_blob(32, &[]);
    assert_eq!(x86_64::parse_data(&empty_table, &guid_a), None);
}

#[test]
fn test_parse_data_malformed_inputs() {
    let target = [0x55u8; GUID_SIZE];
    let other = [0x66u8; GUID_SIZE];

    // Shorter than footer offset.
    assert_eq!(x86_64::parse_data(&[], &target), None);
    assert_eq!(
        x86_64::parse_data(&[0u8; OFFSET_R_LENGTH_GUID_TABLE - 1], &target),
        None
    );

    // Wrong footer GUID.
    let mut bad_footer = build_raw_blob(32, &[(&target, &[1, 2, 3, 4])]);
    let footer_len_off = bad_footer.len() - OFFSET_R_LENGTH_GUID_TABLE;
    bad_footer[footer_len_off + 2] ^= 0xff;
    assert_eq!(x86_64::parse_data(&bad_footer, &target), None);

    // table_len smaller than footer (18 bytes).
    let mut small_table_len = build_raw_blob(32, &[(&target, &[1, 2, 3, 4])]);
    small_table_len[footer_len_off..footer_len_off + 2].copy_from_slice(&17u16.to_le_bytes());
    assert_eq!(x86_64::parse_data(&small_table_len, &target), None);

    // table_len larger than blob prefix.
    let mut huge_table_len = build_raw_blob(4, &[(&target, &[1, 2, 3, 4])]);
    let off = huge_table_len.len() - OFFSET_R_LENGTH_GUID_TABLE;
    huge_table_len[off..off + 2].copy_from_slice(&1000u16.to_le_bytes());
    assert_eq!(x86_64::parse_data(&huge_table_len, &target), None);

    // Matched entry with len_entry < 18.
    let mut short_entry = build_raw_blob(32, &[(&target, &[1, 2, 3, 4])]);
    let entry_len_off = short_entry.len() - OFFSET_R_LENGTH_GUID_TABLE - (GUID_SIZE + 2);
    short_entry[entry_len_off..entry_len_off + 2].copy_from_slice(&10u16.to_le_bytes());
    assert_eq!(x86_64::parse_data(&short_entry, &target), None);

    // Matched entry claiming content larger than available prefix.
    let mut huge_entry = build_raw_blob(0, &[(&target, &[1, 2, 3, 4])]);
    let entry_len_off = huge_entry.len() - OFFSET_R_LENGTH_GUID_TABLE - (GUID_SIZE + 2);
    huge_entry[entry_len_off..entry_len_off + 2].copy_from_slice(&500u16.to_le_bytes());
    assert_eq!(x86_64::parse_data(&huge_entry, &target), None);

    // Non-matching entry with len_entry == 0 must return None instead of looping forever.
    let mut zero_entry = build_raw_blob(32, &[(&other, &[1, 2, 3, 4])]);
    let entry_len_off = zero_entry.len() - OFFSET_R_LENGTH_GUID_TABLE - (GUID_SIZE + 2);
    zero_entry[entry_len_off..entry_len_off + 2].copy_from_slice(&0u16.to_le_bytes());
    assert_eq!(x86_64::parse_data(&zero_entry, &target), None);

    // Ensure helper returns 8-byte aligned slice cleanly.
    let aligned = build_ovmf_blob(&u64::new_zeroed().to_le_bytes(), &[(&target, &[9, 8])]);
    assert_eq!(
        x86_64::parse_data(aligned.as_bytes(), &target),
        Some(&[9, 8][..])
    );
}
