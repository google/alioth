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
use std::io::ErrorKind;
use std::os::unix::fs::FileExt;
use std::path::Path;

use alioth::blk::Error as BlkError;
use alioth::blk::qcow2::{QCOW2_MAGIC, Qcow2Hdr, Qcow2IncompatibleFeatures};
use alioth::utils::endian::Bu64;
use assert_matches::assert_matches;
use miniz_oxide::deflate;
use rstest::rstest;
use tempfile::TempDir;
use zerocopy::{FromZeros, IntoBytes};

use crate::img::{self, Command, ConvertArgs, Error, ImageFormat, ImgArgs};

const COPIED: u64 = 1 << 63;
const COMPRESSED: u64 = 1 << 62;
const ZERO_CLUSTER: u64 = 1;

fn qcow2_hdr(cluster_bits: u32) -> Qcow2Hdr {
    let mut hdr = Qcow2Hdr::new_zeroed();
    hdr.magic = QCOW2_MAGIC;
    hdr.version = 3.into();
    hdr.cluster_bits = cluster_bits.into();
    hdr.header_length = (size_of::<Qcow2Hdr>() as u32).into();
    hdr
}

#[rstest]
#[case(0)]
#[case(8)]
#[case(22)]
#[case(63)]
#[case(64)]
#[case(u32::MAX)]
fn test_convert_qcow2_invalid_cluster_bits(#[case] cluster_bits: u32) {
    let dir = TempDir::new().unwrap();
    let input = dir.path().join("input.qcow2");
    let output = dir.path().join("output.raw");

    let mut hdr = qcow2_hdr(cluster_bits);
    hdr.size = (1 << 20).into();
    fs::write(&input, hdr.as_bytes()).unwrap();

    assert_matches!(
        img::convert_qcow2_to_raw(&input, &output, false),
        Err(Error::Blk {
            source: BlkError::InvalidClusterBits { bits, .. },
            ..
        }) if bits == cluster_bits
    );
}

#[rstest]
#[case(9)]
#[case(16)]
#[case(21)]
fn test_convert_qcow2_to_raw(#[case] cluster_bits: u32) {
    let dir = TempDir::new().unwrap();
    let input = dir.path().join("input.qcow2");
    let output = dir.path().join("output.raw");

    // Guest cluster 0 is unallocated and guest cluster 1 maps to data_offset.
    let cluster_size = 1u64 << cluster_bits;
    let l1_offset = cluster_size;
    let l2_offset = 2 * cluster_size;
    let data_offset = 3 * cluster_size;

    let mut hdr = qcow2_hdr(cluster_bits);
    hdr.size = (2 * cluster_size).into();
    hdr.l1_size = 1.into();
    hdr.l1_table_offset = l1_offset.into();
    let l1_entry = Bu64::from(l2_offset | COPIED);
    let l2_entry = Bu64::from(data_offset | COPIED);
    let data: Vec<u8> = (0..cluster_size).map(|i| i as u8).collect();

    let f = File::create(&input).unwrap();
    f.write_all_at(hdr.as_bytes(), 0).unwrap();
    f.write_all_at(l1_entry.as_bytes(), l1_offset).unwrap();
    f.write_all_at(l2_entry.as_bytes(), l2_offset + 8).unwrap();
    f.write_all_at(&data, data_offset).unwrap();

    img::convert_qcow2_to_raw(&input, &output, false).unwrap();

    let raw = fs::read(&output).unwrap();
    let (cluster0, cluster1) = raw.split_at(cluster_size as usize);
    assert!(cluster0.iter().all(|&b| b == 0));
    assert!(cluster1 == data);
}

#[test]
fn test_convert_qcow2_header_validation() {
    let dir = TempDir::new().unwrap();
    let input = dir.path().join("bad.qcow2");
    let output = dir.path().join("out.raw");

    // Bad magic
    let mut hdr = qcow2_hdr(9);
    hdr.magic = *b"BAD!";
    fs::write(&input, hdr.as_bytes()).unwrap();
    assert_matches!(
        img::convert_qcow2_to_raw(&input, &output, false),
        Err(Error::Blk {
            source: BlkError::InvalidMagic { magic, found, .. },
            ..
        }) if magic == QCOW2_MAGIC && found == *b"BAD!"
    );

    // Version 3 with unsupported incompatible feature set
    let mut hdr = qcow2_hdr(9);
    hdr.incompatible_features = Qcow2IncompatibleFeatures::CORRUPT.bits().into();
    fs::write(&input, hdr.as_bytes()).unwrap();
    assert_matches!(
        img::convert_qcow2_to_raw(&input, &output, false),
        Err(Error::Blk {
            source: BlkError::UnsupportedFeatures { features, .. },
            ..
        }) if features == Qcow2IncompatibleFeatures::CORRUPT
    );

    // Huge l1_size rejected before allocation (no OOM).
    let mut hdr = qcow2_hdr(9);
    hdr.size = 512.into();
    hdr.l1_size = u32::MAX.into();
    hdr.l1_table_offset = 512.into();
    fs::write(&input, hdr.as_bytes()).unwrap();
    assert_matches!(
        img::convert_qcow2_to_raw(&input, &output, false),
        Err(Error::Blk {
            source: BlkError::CorruptImage { .. },
            ..
        })
    );

    // Version 2 ignores v3 incompatible_features field
    let mut hdr = qcow2_hdr(9);
    hdr.version = 2.into();
    hdr.incompatible_features = Qcow2IncompatibleFeatures::CORRUPT.bits().into();
    hdr.size = 512.into();
    hdr.l1_size = 1.into();
    hdr.l1_table_offset = 512.into();
    fs::write(&input, hdr.as_bytes()).unwrap();
    img::convert_qcow2_to_raw(&input, &output, false).unwrap();
    assert_eq!(fs::read(&output).unwrap(), vec![0u8; 512]);
}

#[test]
fn test_convert_qcow2_compressed_and_sparse_clusters() {
    let dir = TempDir::new().unwrap();
    let input = dir.path().join("sparse_cmpr.qcow2");
    let output = dir.path().join("out.raw");

    // cluster_bits = 9 => cluster_size = 512, l2_size = 64 entries (32 KiB per L1 entry).
    // size_bits = 1, offset_bits = 61 for Qcow2CmprDesc.
    let cluster_bits = 9u32;
    let cluster_size = 1u64 << cluster_bits;
    let l2_size = cluster_size / 8;

    let l1_offset = cluster_size;
    let l2_offset = 2 * cluster_size;
    let shared_data_offset = 3 * cluster_size;
    let cmpr_small_offset = 4 * cluster_size;
    let cmpr_large_offset = 5 * cluster_size;

    let mut hdr = qcow2_hdr(cluster_bits);
    hdr.size = (2 * l2_size * cluster_size).into();
    hdr.l1_size = 2.into();
    hdr.l1_table_offset = l1_offset.into();

    let shared_payload = vec![0x5au8; cluster_size as usize];
    let cmpr_small_payload: Vec<u8> = (0..cluster_size).map(|i| (i % 7) as u8).collect();
    let cmpr_small_bytes = deflate::compress_to_vec(&cmpr_small_payload, 6);
    assert!(cmpr_small_bytes.len() <= cluster_size as usize);

    let cmpr_large_payload: Vec<u8> = (0..cluster_size).map(|i| ((i * 37) ^ 0xa5) as u8).collect();
    let cmpr_large_bytes = deflate::compress_to_vec(&cmpr_large_payload, 6);

    let f = File::create(&input).unwrap();
    // Reserve space through cmpr_large_offset + 2 sectors (1024 bytes).
    f.set_len(cmpr_large_offset + 2 * cluster_size).unwrap();
    f.write_all_at(hdr.as_bytes(), 0).unwrap();

    // L1[0] = 0 (unallocated), L1[1] -> l2_offset
    f.write_all_at(Bu64::from(l2_offset | COPIED).as_bytes(), l1_offset + 8)
        .unwrap();

    // L2[0]: explicit zero cluster (even with non-zero host offset)
    f.write_all_at(
        Bu64::from(shared_data_offset | ZERO_CLUSTER).as_bytes(),
        l2_offset,
    )
    .unwrap();
    // L2[1]: shared cluster (COPIED/rc1 = 0, non-zero offset)
    f.write_all_at(Bu64::from(shared_data_offset).as_bytes(), l2_offset + 8)
        .unwrap();
    // L2[2]: compressed cluster fitting within 1 sector (size == cluster_size)
    f.write_all_at(
        Bu64::from(COMPRESSED | cmpr_small_offset).as_bytes(),
        l2_offset + 16,
    )
    .unwrap();
    // L2[3]: compressed cluster spanning 2 sectors (sectors = 1 => size == 1024 > cluster_size)
    f.write_all_at(
        Bu64::from(COMPRESSED | (1u64 << 61) | cmpr_large_offset).as_bytes(),
        l2_offset + 24,
    )
    .unwrap();

    f.write_all_at(&shared_payload, shared_data_offset).unwrap();
    f.write_all_at(&cmpr_small_bytes, cmpr_small_offset)
        .unwrap();
    f.write_all_at(&cmpr_large_bytes, cmpr_large_offset)
        .unwrap();

    img::exec(ImgArgs {
        cmd: Command::Convert(ConvertArgs {
            source_format: "qcow2".into(),
            target_format: "raw".into(),
            backing_files: false,
            input: input.into_boxed_path(),
            output: output.clone().into_boxed_path(),
        }),
    })
    .unwrap();

    let raw = fs::read(&output).unwrap();
    let l1_region_size = (l2_size * cluster_size) as usize;
    let cs = cluster_size as usize;
    assert!(raw[..l1_region_size].iter().all(|&b| b == 0));
    assert!(
        raw[l1_region_size..l1_region_size + cs]
            .iter()
            .all(|&b| b == 0)
    );
    assert_eq!(
        raw[l1_region_size + cs..l1_region_size + 2 * cs],
        shared_payload
    );
    assert_eq!(
        raw[l1_region_size + 2 * cs..l1_region_size + 3 * cs],
        cmpr_small_payload
    );
    assert_eq!(
        raw[l1_region_size + 3 * cs..l1_region_size + 4 * cs],
        cmpr_large_payload
    );
}

#[test]
fn test_convert_qcow2_corrupt_compressed_cluster() {
    let dir = TempDir::new().unwrap();
    let input = dir.path().join("corrupt.qcow2");
    let output = dir.path().join("out.raw");

    let cluster_size = 512u64;
    let mut hdr = qcow2_hdr(9);
    hdr.size = cluster_size.into();
    hdr.l1_size = 1.into();
    hdr.l1_table_offset = cluster_size.into();

    let f = File::create(&input).unwrap();
    f.set_len(4 * cluster_size).unwrap();
    f.write_all_at(hdr.as_bytes(), 0).unwrap();
    f.write_all_at(
        Bu64::from((2 * cluster_size) | COPIED).as_bytes(),
        cluster_size,
    )
    .unwrap();
    f.write_all_at(
        Bu64::from(COMPRESSED | (3 * cluster_size)).as_bytes(),
        2 * cluster_size,
    )
    .unwrap();
    // Invalid deflate block type (bits 1..=2 == 0b11).
    f.write_all_at(&[0xffu8; 64], 3 * cluster_size).unwrap();

    assert_matches!(
        img::convert_qcow2_to_raw(&input, &output, false),
        Err(Error::System { error, .. }) if error.kind() == ErrorKind::InvalidData
    );
}

#[rstest]
#[case("raw", "qcow2", ImageFormat::Raw, ImageFormat::Qcow2)]
#[case("raw", "raw", ImageFormat::Raw, ImageFormat::Raw)]
#[case("qcow2", "qcow2", ImageFormat::Qcow2, ImageFormat::Qcow2)]
fn test_exec_unsupported_conversion(
    #[case] src: &str,
    #[case] dst: &str,
    #[case] expected_from: ImageFormat,
    #[case] expected_to: ImageFormat,
) {
    let args = ImgArgs {
        cmd: Command::Convert(ConvertArgs {
            source_format: src.into(),
            target_format: dst.into(),
            backing_files: false,
            input: Path::new("in.img").into(),
            output: Path::new("out.img").into(),
        }),
    };
    assert_matches!(
        img::exec(args),
        Err(Error::Conversion { from, to, .. }) if from == expected_from && to == expected_to
    );
}

#[rstest]
#[case("vmdk", "raw")]
#[case("qcow2", "vmdk")]
fn test_exec_unknown_format(#[case] src: &str, #[case] dst: &str) {
    let args = ImgArgs {
        cmd: Command::Convert(ConvertArgs {
            source_format: src.into(),
            target_format: dst.into(),
            backing_files: false,
            input: Path::new("in.img").into(),
            output: Path::new("out.img").into(),
        }),
    };
    assert_matches!(img::exec(args), Err(Error::ParseArg { .. }));
}

#[test]
fn test_convert_qcow2_many_clusters_and_late_error() {
    let dir = TempDir::new().unwrap();
    let input = dir.path().join("input.qcow2");
    let output = dir.path().join("output.raw");

    // Enough clusters for several workers, the last one being partial.
    let cluster_size = 512u64;
    let l2_size = cluster_size / 8;
    let num_l2 = 8;
    let num_clusters = num_l2 * l2_size;
    let l1_offset = cluster_size;
    let l2_offset = 2 * cluster_size;
    let data_offset = l2_offset + num_l2 * cluster_size;
    let virtual_size = num_clusters * cluster_size - 100;

    let mut hdr = qcow2_hdr(9);
    hdr.size = virtual_size.into();
    hdr.l1_size = (num_l2 as u32).into();
    hdr.l1_table_offset = l1_offset.into();

    let f = File::create(&input).unwrap();
    f.write_all_at(hdr.as_bytes(), 0).unwrap();
    for i in 0..num_l2 {
        let l1_entry = Bu64::from((l2_offset + i * cluster_size) | COPIED);
        f.write_all_at(l1_entry.as_bytes(), l1_offset + i * 8)
            .unwrap();
    }
    let mut expected = vec![0u8; (num_clusters * cluster_size) as usize];
    // Every third cluster is unallocated.
    for i in (0..num_clusters).filter(|i| i % 3 != 0) {
        let offset = data_offset + i * cluster_size;
        let l2_entry = Bu64::from(offset | COPIED);
        f.write_all_at(l2_entry.as_bytes(), l2_offset + i * 8)
            .unwrap();
        let start = (i * cluster_size) as usize;
        let data = &mut expected[start..start + cluster_size as usize];
        data[(i % cluster_size) as usize..].fill(i as u8 | 1);
        f.write_all_at(data, offset).unwrap();
    }
    expected.truncate(virtual_size as usize);

    img::convert_qcow2_to_raw(&input, &output, false).unwrap();
    assert!(fs::read(&output).unwrap() == expected);

    // An unaligned data offset near the end fails the whole conversion.
    let bad_entry = Bu64::from((data_offset + 0x200) | 0x100 | COPIED);
    f.write_all_at(bad_entry.as_bytes(), l2_offset + (num_clusters - 2) * 8)
        .unwrap();
    assert_matches!(
        img::convert_qcow2_to_raw(&input, &output, false),
        Err(Error::System { error, .. }) if error.kind() == ErrorKind::InvalidData
    );
}

#[rstest]
#[case(0)]
#[case(512)]
#[case(1024)]
#[case(1500)]
fn test_is_zero(#[case] len: usize) {
    let mut buf = vec![0u8; len];
    assert!(img::is_zero(&buf));
    for i in 0..len {
        buf[i] = 0x80;
        assert!(!img::is_zero(&buf));
        buf[i] = 0;
    }
}
