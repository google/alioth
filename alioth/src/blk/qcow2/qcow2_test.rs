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
use std::mem::offset_of;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::process::Command;

use assert_matches::assert_matches;
use miniz_oxide::deflate;
use rstest::rstest;
use tempfile::TempDir;
use zerocopy::{FromZeros, IntoBytes};

use crate::blk::Error;
use crate::blk::qcow2::cache::TableCache;
use crate::blk::qcow2::{
    QCOW2_MAGIC, QCOW2_MAX_BACKING_DEPTH, QCOW2_OFLAG_COMPRESSED, QCOW2_OFLAG_COPIED,
    QCOW2_V2_HDR_SIZE, QCOW2_V3_MIN_HDR_SIZE, Qcow2, Qcow2CmprDesc, Qcow2Compression, Qcow2ExtHdr,
    Qcow2ExtType, Qcow2Hdr, Qcow2IncompatibleFeatures, Qcow2L1, Qcow2L2, Qcow2Options,
    Qcow2StdDesc, refcount,
};
use crate::utils::endian::Bu64;

fn open_ro(path: &Path) -> crate::blk::Result<Qcow2> {
    Qcow2::open(
        path,
        Qcow2Options {
            readonly: true,
            ..Default::default()
        },
    )
}

fn open_ro_backing(path: &Path) -> crate::blk::Result<Qcow2> {
    Qcow2::open(
        path,
        Qcow2Options {
            readonly: true,
            max_backing_depth: Some(QCOW2_MAX_BACKING_DEPTH),
        },
    )
}

fn open_rw(path: &Path) -> crate::blk::Result<Qcow2> {
    Qcow2::open(path, Qcow2Options::default())
}

fn open_rw_backing(path: &Path) -> crate::blk::Result<Qcow2> {
    Qcow2::open(
        path,
        Qcow2Options {
            readonly: false,
            max_backing_depth: Some(QCOW2_MAX_BACKING_DEPTH),
        },
    )
}

/// Creates a spec-compliant empty QCOW2 image (v2 or v3) with:
/// - cluster 0: header (plus optional backing file extension & name)
/// - cluster 1: refcount table
/// - cluster 2: refcount block 0 (clusters 0..4 marked refcount=1)
/// - cluster 3: L1 table (zeroed)
pub(crate) fn create_empty_qcow2(
    path: &Path,
    version: u32,
    cluster_bits: u32,
    refcount_order: u32,
    virtual_size: u64,
    backing: Option<(&str, Option<&str>)>,
) {
    let cluster_size = 1u64 << cluster_bits;
    let l2_entries = cluster_size / 8;
    let l1_size = virtual_size.div_ceil(cluster_size).div_ceil(l2_entries) as u32;
    let l1_clusters = (l1_size as u64 * 8).div_ceil(cluster_size);

    let rt_offset = cluster_size;
    let rb0_offset = 2 * cluster_size;
    let l1_offset = if l1_size > 0 { 3 * cluster_size } else { 0 };

    let mut hdr = Qcow2Hdr::new_zeroed();
    hdr.magic = QCOW2_MAGIC;
    hdr.version = version.into();
    hdr.cluster_bits = cluster_bits.into();
    hdr.size = virtual_size.into();
    hdr.l1_size = l1_size.into();
    hdr.l1_table_offset = l1_offset.into();
    hdr.refcount_table_offset = rt_offset.into();
    hdr.refcount_table_clusters = 1.into();
    if version >= 3 {
        hdr.refcount_order = refcount_order.into();
        hdr.header_length = (size_of::<Qcow2Hdr>() as u32).into();
        hdr.compression_type = Qcow2Compression::DEFLATE;
    }

    let hdr_len = if version == 2 {
        QCOW2_V2_HDR_SIZE
    } else {
        size_of::<Qcow2Hdr>()
    };

    let f = File::create(path).unwrap();
    let mut pos = hdr_len as u64;
    if let Some((backing_name, backing_fmt)) = backing {
        if let Some(fmt) = backing_fmt {
            let ext = Qcow2ExtHdr {
                magic: Qcow2ExtType::BACKING_FILE_FORMAT.raw().into(),
                length: (fmt.len() as u32).into(),
            };
            f.write_all_at(ext.as_bytes(), pos).unwrap();
            pos += size_of::<Qcow2ExtHdr>() as u64;
            f.write_all_at(fmt.as_bytes(), pos).unwrap();
            pos += (fmt.len() as u64).next_multiple_of(8);
        }
        let end_ext = Qcow2ExtHdr {
            magic: Qcow2ExtType::END.raw().into(),
            length: 0.into(),
        };
        f.write_all_at(end_ext.as_bytes(), pos).unwrap();
        pos += size_of::<Qcow2ExtHdr>() as u64;

        hdr.backing_file_offset = pos.into();
        hdr.backing_file_size = (backing_name.len() as u32).into();
        f.write_all_at(backing_name.as_bytes(), pos).unwrap();
    }

    f.write_all_at(&hdr.as_bytes()[..hdr_len], 0).unwrap();

    // Refcount table entry 0 -> cluster 2 (refcount block 0).
    let rt0 = Bu64::from(rb0_offset);
    f.write_all_at(rt0.as_bytes(), rt_offset).unwrap();

    // Refcount block 0: header (0), refcount table (1), rb0 (2), L1 table (3..3+l1_clusters).
    let mut rb0 = vec![0u8; cluster_size as usize];
    let eff_order = if version == 2 { 4 } else { refcount_order };
    for c in 0..(3 + l1_clusters) {
        refcount::write_entry(&mut rb0, c as usize, eff_order, 1);
    }
    f.write_all_at(&rb0, rb0_offset).unwrap();

    if l1_size > 0 {
        f.write_all_at(&vec![0u8; l1_size as usize * 8], l1_offset)
            .unwrap();
    }
}

fn has_qemu_img() -> bool {
    Command::new("qemu-img")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

fn run_qemu_img(args: &[&str]) {
    let out = Command::new("qemu-img")
        .args(args)
        .output()
        .expect("failed to execute qemu-img");
    assert!(
        out.status.success(),
        "qemu-img {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

fn assert_qemu_img_check_clean(path: &Path) {
    let out = Command::new("qemu-img")
        .args(["check", "--output=json"])
        .arg(path)
        .output()
        .expect("failed to execute qemu-img check");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "qemu-img check failed on {path:?}:\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stdout.contains("\"check-errors\": 0")
            && !stdout.contains("\"corruptions\"")
            && !stdout.contains("\"leaks\""),
        "qemu-img check reported errors/leaks on {path:?}:\n{stdout}"
    );
}

fn assert_qemu_img_compare_equal(qcow2_path: &Path, raw_path: &Path) {
    let out = Command::new("qemu-img")
        .args(["compare", "-f", "qcow2", "-F", "raw"])
        .arg(qcow2_path)
        .arg(raw_path)
        .output()
        .expect("failed to execute qemu-img compare");
    assert!(
        out.status.success(),
        "qemu-img compare mismatch:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

#[rstest]
#[case(Qcow2L1(0xfe002cd | (1 << 63)), 0xfe00200)]
#[case(Qcow2L1(0xfe003ff | (1 << 63)), 0xfe00200)]
fn test_l1entry_l2_offset(#[case] entry: Qcow2L1, #[case] offset: u64) {
    assert_eq!(entry.l2_offset(), offset)
}

#[rstest]
#[case(Qcow2StdDesc(0xfe00201), 0xfe00200)]
#[case(Qcow2StdDesc(0xfe003ff), 0xfe00200)]
fn test_std_desc_cluster_offset(#[case] desc: Qcow2StdDesc, #[case] offset: u64) {
    assert_eq!(desc.cluster_offset(), offset)
}

#[rstest]
#[case(Qcow2CmprDesc(0x100210), 0x100210, 0x1f0)]
#[case(Qcow2CmprDesc(0x100200 | (1 << 54)), 0x100200, 0x400)]
fn test_cmpr_desc_offset_size(#[case] desc: Qcow2CmprDesc, #[case] offset: u64, #[case] size: u64) {
    assert_eq!(desc.offset_size(16), (offset, size))
}

#[test]
fn test_table_cache_lru_eviction() {
    let mut cache = TableCache::new(2);
    cache.insert(10, "a");
    cache.insert(20, "b");
    // Touch key 10 so key 20 becomes LRU.
    assert_eq!(cache.get_mut(10), Some(&mut "a"));
    cache.insert(30, "c");
    assert_eq!(cache.get_mut(20), None);
    assert_eq!(cache.get_mut(10), Some(&mut "a"));
    assert_eq!(cache.get_mut(30), Some(&mut "c"));

    cache.remove(10);
    assert_eq!(cache.get_mut(10), None);
    assert_eq!(cache.get_mut(30), Some(&mut "c"));
    // Removing a missing key does nothing.
    cache.remove(10);
}

#[rstest]
#[case(0, &[0, 1, 0, 1, 1, 0, 1, 1, 0])]
#[case(1, &[0, 1, 2, 3, 1, 2, 0, 3])]
#[case(2, &[0, 1, 7, 15, 3, 12])]
#[case(3, &[0, 1, 42, 255])]
#[case(4, &[0, 1, 0x1234, 0xffff])]
#[case(5, &[0, 1, 0x1234_5678, u32::MAX as u64])]
#[case(6, &[0, 1, 0x0123_4567_89ab_cdef, u64::MAX])]
fn test_refcount_entry_roundtrip(#[case] order: u32, #[case] values: &[u64]) {
    let mut block = vec![0u8; 64];
    for (idx, &val) in values.iter().enumerate() {
        let (off, len) = refcount::write_entry(&mut block, idx, order, val);
        assert!(off + len <= block.len());
    }
    for (idx, &val) in values.iter().enumerate() {
        assert_eq!(refcount::read_entry(&block, idx, order), val);
    }
}

#[test]
fn test_header_validation_errors() {
    let dir = TempDir::new().unwrap();

    // Bad magic.
    let bad_magic = dir.path().join("bad_magic.qcow2");
    let mut hdr = Qcow2Hdr::new_zeroed();
    hdr.magic = *b"NOPE";
    fs::write(&bad_magic, hdr.as_bytes()).unwrap();
    assert_matches!(open_ro(&bad_magic), Err(Error::InvalidMagic { .. }));

    // Truncated headers: < v2 size, v3 with only v2 bytes, and v3 declaring 112-byte
    // header_length in a 104-byte file.
    let trunc_v2 = dir.path().join("trunc_v2.qcow2");
    create_empty_qcow2(&trunc_v2, 2, 16, 4, 65536, None);
    File::options()
        .write(true)
        .open(&trunc_v2)
        .unwrap()
        .set_len(40)
        .unwrap();
    assert_matches!(
        open_ro(&trunc_v2),
        Err(Error::System { error, .. }) if error.kind() == ErrorKind::UnexpectedEof
    );

    let trunc_v3_min = dir.path().join("trunc_v3_min.qcow2");
    create_empty_qcow2(&trunc_v3_min, 3, 16, 4, 65536, None);
    File::options()
        .write(true)
        .open(&trunc_v3_min)
        .unwrap()
        .set_len(QCOW2_V2_HDR_SIZE as u64)
        .unwrap();
    assert_matches!(
        open_ro(&trunc_v3_min),
        Err(Error::System { error, .. }) if error.kind() == ErrorKind::UnexpectedEof
    );

    let trunc_v3_ext = dir.path().join("trunc_v3_ext.qcow2");
    create_empty_qcow2(&trunc_v3_ext, 3, 16, 4, 65536, None);
    File::options()
        .write(true)
        .open(&trunc_v3_ext)
        .unwrap()
        .set_len(QCOW2_V3_MIN_HDR_SIZE as u64)
        .unwrap();
    assert_matches!(
        open_ro(&trunc_v3_ext),
        Err(Error::System { error, .. }) if error.kind() == ErrorKind::UnexpectedEof
    );

    // Valid v3 image with header_length == 104 followed by a non-zero byte at offset 104
    // must not leak that trailing byte into compression_type.
    let v3_104 = dir.path().join("v3_104.qcow2");
    create_empty_qcow2(&v3_104, 3, 16, 4, 65536, None);
    {
        let f = File::options().write(true).open(&v3_104).unwrap();
        f.write_all_at(
            &(QCOW2_V3_MIN_HDR_SIZE as u32).to_be_bytes(),
            offset_of!(Qcow2Hdr, header_length) as u64,
        )
        .unwrap();
        let end = Qcow2ExtHdr {
            magic: Qcow2ExtType::END.raw().into(),
            length: 0u32.into(),
        };
        // Non-zero unknown extension header at byte 104 (first byte 0x01 == ZSTD)
        // followed by END marker.
        let unknown = Qcow2ExtHdr {
            magic: 0x0102_0304u32.into(),
            length: 0u32.into(),
        };
        let mut ext_bytes = Vec::new();
        ext_bytes.extend_from_slice(unknown.as_bytes());
        ext_bytes.extend_from_slice(end.as_bytes());
        f.write_all_at(&ext_bytes, QCOW2_V3_MIN_HDR_SIZE as u64)
            .unwrap();
    }
    assert!(open_ro(&v3_104).is_ok());

    // Unsupported version.
    let bad_ver = dir.path().join("bad_ver.qcow2");
    create_empty_qcow2(&bad_ver, 3, 16, 4, 65536, None);
    File::options()
        .write(true)
        .open(&bad_ver)
        .unwrap()
        .write_all_at(&4u32.to_be_bytes(), offset_of!(Qcow2Hdr, version) as u64)
        .unwrap();
    assert_matches!(
        open_ro(&bad_ver),
        Err(Error::UnsupportedVersion { version: 4, .. })
    );

    // Invalid cluster_bits.
    let bad_cbits = dir.path().join("bad_cbits.qcow2");
    create_empty_qcow2(&bad_cbits, 3, 16, 4, 65536, None);
    File::options()
        .write(true)
        .open(&bad_cbits)
        .unwrap()
        .write_all_at(
            &22u32.to_be_bytes(),
            offset_of!(Qcow2Hdr, cluster_bits) as u64,
        )
        .unwrap();
    assert_matches!(
        open_ro(&bad_cbits),
        Err(Error::InvalidClusterBits { bits: 22, .. })
    );

    // Encrypted image.
    let encrypted = dir.path().join("encrypted.qcow2");
    create_empty_qcow2(&encrypted, 3, 16, 4, 65536, None);
    File::options()
        .write(true)
        .open(&encrypted)
        .unwrap()
        .write_all_at(
            &2u32.to_be_bytes(),
            offset_of!(Qcow2Hdr, crypt_method) as u64,
        )
        .unwrap();
    assert_matches!(
        open_ro(&encrypted),
        Err(Error::UnsupportedEncryption { method: 2, .. })
    );

    // Invalid v3 header_length (not multiple of 8).
    let bad_hlen = dir.path().join("bad_hlen.qcow2");
    create_empty_qcow2(&bad_hlen, 3, 16, 4, 65536, None);
    File::options()
        .write(true)
        .open(&bad_hlen)
        .unwrap()
        .write_all_at(
            &((QCOW2_V3_MIN_HDR_SIZE as u32) + 4).to_be_bytes(),
            offset_of!(Qcow2Hdr, header_length) as u64,
        )
        .unwrap();
    assert_matches!(
        open_ro(&bad_hlen),
        Err(Error::InvalidHeaderLength { length: 108, .. })
    );

    // Incompatible features: CORRUPT rejected even readonly; DIRTY allowed readonly but rejected rw.
    let dirty = dir.path().join("dirty.qcow2");
    create_empty_qcow2(&dirty, 3, 16, 4, 65536, None);
    File::options()
        .write(true)
        .open(&dirty)
        .unwrap()
        .write_all_at(
            &Qcow2IncompatibleFeatures::DIRTY.bits().to_be_bytes(),
            offset_of!(Qcow2Hdr, incompatible_features) as u64,
        )
        .unwrap();
    assert!(open_ro(&dirty).is_ok());
    assert_matches!(
        open_rw(&dirty),
        Err(Error::UnsupportedFeatures { features, .. })
            if features == Qcow2IncompatibleFeatures::DIRTY
    );

    let ext_l2 = dir.path().join("ext_l2.qcow2");
    create_empty_qcow2(&ext_l2, 3, 16, 4, 65536, None);
    File::options()
        .write(true)
        .open(&ext_l2)
        .unwrap()
        .write_all_at(
            &Qcow2IncompatibleFeatures::EXTERNAL_L2.bits().to_be_bytes(),
            offset_of!(Qcow2Hdr, incompatible_features) as u64,
        )
        .unwrap();
    assert_matches!(
        open_ro(&ext_l2),
        Err(Error::UnsupportedFeatures { features, .. })
            if features == Qcow2IncompatibleFeatures::EXTERNAL_L2
    );

    // Non-DEFLATE compression_type without incompatible bit still rejected.
    let zstd = dir.path().join("zstd.qcow2");
    create_empty_qcow2(&zstd, 3, 16, 4, 65536, None);
    File::options()
        .write(true)
        .open(&zstd)
        .unwrap()
        .write_all_at(
            &[Qcow2Compression::ZSTD.raw()],
            offset_of!(Qcow2Hdr, compression_type) as u64,
        )
        .unwrap();
    assert_matches!(
        open_ro(&zstd),
        Err(Error::UnsupportedCompression { compression, .. })
            if compression == Qcow2Compression::ZSTD
    );

    // Invalid refcount_order.
    let bad_rc = dir.path().join("bad_rc.qcow2");
    create_empty_qcow2(&bad_rc, 3, 16, 4, 65536, None);
    File::options()
        .write(true)
        .open(&bad_rc)
        .unwrap()
        .write_all_at(
            &7u32.to_be_bytes(),
            offset_of!(Qcow2Hdr, refcount_order) as u64,
        )
        .unwrap();
    assert_matches!(
        open_ro(&bad_rc),
        Err(Error::InvalidRefcountOrder { order: 7, .. })
    );

    // Snapshots allowed readonly, rejected rw without clearing autoclear_features.
    let snaps = dir.path().join("snaps.qcow2");
    create_empty_qcow2(&snaps, 3, 16, 4, 65536, None);
    let ac_off = offset_of!(Qcow2Hdr, autoclear_features) as u64;
    {
        let f = File::options().write(true).open(&snaps).unwrap();
        f.write_all_at(
            &1u32.to_be_bytes(),
            offset_of!(Qcow2Hdr, nb_snapshots) as u64,
        )
        .unwrap();
        f.write_all_at(&0x1234u64.to_be_bytes(), ac_off).unwrap();
    }
    assert!(open_ro(&snaps).is_ok());
    assert_matches!(open_rw(&snaps), Err(Error::SnapshotsNotSupported { .. }));
    let mut snap_ac = [0u8; 8];
    File::open(&snaps)
        .unwrap()
        .read_exact_at(&mut snap_ac, ac_off)
        .unwrap();
    assert_eq!(u64::from_be_bytes(snap_ac), 0x1234);

    // Autoclear features preserved on ro open and cleared on rw open.
    let autoclear = dir.path().join("autoclear.qcow2");
    create_empty_qcow2(&autoclear, 3, 16, 4, 65536, None);
    File::options()
        .write(true)
        .open(&autoclear)
        .unwrap()
        .write_all_at(&0xdead_beefu64.to_be_bytes(), ac_off)
        .unwrap();
    {
        let _ro = open_ro(&autoclear).unwrap();
    }
    let mut ac_bytes = [0u8; 8];
    File::open(&autoclear)
        .unwrap()
        .read_exact_at(&mut ac_bytes, ac_off)
        .unwrap();
    assert_eq!(u64::from_be_bytes(ac_bytes), 0xdead_beef);
    {
        let _rw = open_rw(&autoclear).unwrap();
    }
    File::open(&autoclear)
        .unwrap()
        .read_exact_at(&mut ac_bytes, ac_off)
        .unwrap();
    assert_eq!(u64::from_be_bytes(ac_bytes), 0);

    // Non-zero backing_file_size with zero backing_file_offset is rejected.
    let bad_backing_sz = dir.path().join("bad_backing_sz.qcow2");
    create_empty_qcow2(&bad_backing_sz, 3, 16, 4, 65536, None);
    File::options()
        .write(true)
        .open(&bad_backing_sz)
        .unwrap()
        .write_all_at(
            &8u32.to_be_bytes(),
            offset_of!(Qcow2Hdr, backing_file_size) as u64,
        )
        .unwrap();
    assert_matches!(
        open_ro_backing(&bad_backing_sz),
        Err(Error::CorruptImage { .. })
    );

    // Backing files rejected unless explicitly enabled.
    let bad_backing_fmt = dir.path().join("bad_backing_fmt.qcow2");
    let dummy_base = dir.path().join("base.vmdk");
    fs::write(&dummy_base, [0u8; 512]).unwrap();
    create_empty_qcow2(
        &bad_backing_fmt,
        3,
        16,
        4,
        65536,
        Some(("base.vmdk", Some("vmdk"))),
    );
    assert_matches!(
        open_ro(&bad_backing_fmt),
        Err(Error::BackingFilesDisabled { .. })
    );
    assert_matches!(
        open_ro_backing(&bad_backing_fmt),
        Err(Error::UnsupportedBackingFormat { format, .. }) if format == "vmdk"
    );

    // Cyclic backing file chain hits depth limit.
    let cyc_a = dir.path().join("cyc_a.qcow2");
    let cyc_b = dir.path().join("cyc_b.qcow2");
    create_empty_qcow2(
        &cyc_a,
        3,
        16,
        4,
        65536,
        Some(("cyc_b.qcow2", Some("qcow2"))),
    );
    create_empty_qcow2(
        &cyc_b,
        3,
        16,
        4,
        65536,
        Some(("cyc_a.qcow2", Some("qcow2"))),
    );
    assert_matches!(
        open_ro_backing(&cyc_a),
        Err(Error::BackingDepthExceeded { .. })
    );

    // L1 table validation: reserved bits, copied flag on unallocated entry, L2 overlapping L1,
    // and duplicate L2 entries.
    let cluster_size = 4096u64;
    let l1_off = 3 * cluster_size;
    let l1_bad = dir.path().join("l1_bad.qcow2");
    let check_l1 = |entries: &[u64]| {
        create_empty_qcow2(
            &l1_bad,
            3,
            12,
            4,
            (cluster_size / 8) * cluster_size * 2,
            None,
        );
        let f = File::options().write(true).open(&l1_bad).unwrap();
        for (i, &val) in entries.iter().enumerate() {
            f.write_all_at(Bu64::from(val).as_bytes(), l1_off + i as u64 * 8)
                .unwrap();
        }
        assert_matches!(open_ro(&l1_bad), Err(Error::CorruptImage { .. }));
    };
    check_l1(&[(4 * cluster_size) | 1]); // reserved low bit
    check_l1(&[(4 * cluster_size) | (1 << 56)]); // reserved high bit
    check_l1(&[QCOW2_OFLAG_COPIED]); // copied flag with zero L2 offset
    check_l1(&[l1_off | QCOW2_OFLAG_COPIED]); // L2 overlaps L1
    check_l1(&[
        (4 * cluster_size) | QCOW2_OFLAG_COPIED,
        (4 * cluster_size) | QCOW2_OFLAG_COPIED,
    ]); // duplicate L2 offset
}

#[rstest]
#[case::v2_512(2, 9, 4)]
#[case::v3_512(3, 9, 4)]
#[case::v3_4k(3, 12, 4)]
#[case::v3_64k(3, 16, 4)]
#[case::v3_rc1(3, 12, 0)]
#[case::v3_rc2(3, 12, 1)]
#[case::v3_rc4(3, 12, 2)]
#[case::v3_rc8(3, 12, 3)]
#[case::v3_rc32(3, 12, 5)]
#[case::v3_rc64(3, 12, 6)]
fn test_sparse_write_partial_rmw_and_reopen(
    #[case] version: u32,
    #[case] cluster_bits: u32,
    #[case] refcount_order: u32,
) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("disk.qcow2");
    let cluster_size = 1u64 << cluster_bits;
    let virtual_size = cluster_size * 10;
    create_empty_qcow2(
        &path,
        version,
        cluster_bits,
        refcount_order,
        virtual_size,
        None,
    );

    let mut expected = vec![0u8; virtual_size as usize];
    {
        let mut img = open_rw(&path).unwrap();
        assert_eq!(img.size(), virtual_size);

        // Unallocated reads return zeros.
        let mut buf = vec![0xaa; virtual_size as usize];
        img.read_at(&mut buf, 0).unwrap();
        assert_eq!(buf, expected);

        // Full-cluster write at cluster 1.
        let c1_data: Vec<u8> = (0..cluster_size as usize)
            .map(|i| (i * 3 + 7) as u8)
            .collect();
        img.write_at(&c1_data, cluster_size).unwrap();
        expected[cluster_size as usize..(2 * cluster_size) as usize].copy_from_slice(&c1_data);

        // Spanning write across clusters 3, 4, and 5 (starting mid-cluster 3).
        let span_off = 3 * cluster_size + 128;
        let span_len = (2 * cluster_size) as usize + 64;
        let span_data: Vec<u8> = (0..span_len).map(|i| ((i ^ 0x5a) & 0xff) as u8).collect();
        img.write_at(&span_data, span_off).unwrap();
        expected[span_off as usize..span_off as usize + span_len].copy_from_slice(&span_data);

        // Partial overwrite inside cluster 4 (already allocated -> in-place write).
        let patch_off = 4 * cluster_size + 32;
        let patch = [0xeeu8; 96];
        img.write_at(&patch, patch_off).unwrap();
        expected[patch_off as usize..patch_off as usize + patch.len()].copy_from_slice(&patch);

        // `map_single_cluster` succeeds for allocated cluster 4, returns None for unallocated cluster 0 or spanning range.
        assert!(img.map_single_cluster(0, 512, false).unwrap().is_none());
        assert!(
            img.map_single_cluster(4 * cluster_size, 512, true)
                .unwrap()
                .is_some()
        );
        assert!(
            img.map_single_cluster(4 * cluster_size - 256, 512, false)
                .unwrap()
                .is_none()
        );

        img.flush().unwrap();
    }

    // Reopen readonly and verify full contents persisted.
    let mut img = open_ro(&path).unwrap();
    let mut actual = vec![0u8; virtual_size as usize];
    img.read_at(&mut actual, 0).unwrap();
    assert_eq!(actual, expected);

    // Readonly rejects writes.
    assert_eq!(
        img.write_at(&[1u8; 512], 0).unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
}

#[test]
fn test_compressed_cluster_read_and_cow_overwrite() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("compressed.qcow2");
    let cluster_bits = 12; // 4 KiB
    let cluster_size = 1u64 << cluster_bits;
    let virtual_size = cluster_size * 4;
    create_empty_qcow2(&path, 3, cluster_bits, 4, virtual_size, None);

    // Craft a compressed cluster at an unaligned offset inside cluster 5 (0x5123),
    // with L2 table at cluster 4 (0x4000).
    let l2_offset = 4 * cluster_size;
    let cmpr_offset = 5 * cluster_size + 0x123;
    let original_cluster: Vec<u8> = (0..cluster_size as usize)
        .map(|i| if i < 2048 { 0x41 } else { (i % 13) as u8 })
        .collect();
    let compressed = deflate::compress_to_vec(&original_cluster, 6);
    assert!(compressed.len() < cluster_size as usize);

    let end_off = cmpr_offset + compressed.len() as u64;
    let start_sector = cmpr_offset / 512;
    let end_sector = (end_off - 1) / 512;
    let extra_sectors = end_sector - start_sector;
    let size_bits = cluster_bits - 8;
    let offset_bits = 62 - size_bits;
    let l2_val = QCOW2_OFLAG_COMPRESSED | (extra_sectors << offset_bits) | cmpr_offset;

    {
        let f = File::options().read(true).write(true).open(&path).unwrap();
        // L1[0] -> l2_offset | COPIED.
        f.write_all_at(
            Bu64::from(l2_offset | QCOW2_OFLAG_COPIED).as_bytes(),
            3 * cluster_size,
        )
        .unwrap();
        // L2[1] -> compressed cluster descriptor (guest cluster 1).
        f.write_all_at(Bu64::from(l2_val).as_bytes(), l2_offset + 8)
            .unwrap();
        // Write compressed payload.
        f.write_all_at(&compressed, cmpr_offset).unwrap();
        // Update refcounts in rb0 (cluster 2): cluster 4 (L2) = 1, clusters spanning compressed data = 1.
        let mut rb0 = vec![0u8; cluster_size as usize];
        f.read_exact_at(&mut rb0, 2 * cluster_size).unwrap();
        refcount::write_entry(&mut rb0, 4, 4, 1);
        let first_c = cmpr_offset >> cluster_bits;
        let last_c =
            (cmpr_offset + ((extra_sectors + 1) * 512 - (cmpr_offset & 511)) - 1) >> cluster_bits;
        for c in first_c..=last_c {
            refcount::write_entry(&mut rb0, c as usize, 4, 1);
        }
        f.write_all_at(&rb0, 2 * cluster_size).unwrap();
    }

    let mut img = open_rw(&path).unwrap();
    // Compressed cluster must not take single-cluster direct fast path.
    assert!(
        img.map_single_cluster(cluster_size, 512, false)
            .unwrap()
            .is_none()
    );

    // Read sub-range and full compressed cluster.
    let mut read_buf = vec![0u8; cluster_size as usize];
    img.read_at(&mut read_buf, cluster_size).unwrap();
    assert_eq!(read_buf, original_cluster);

    // The decompressed cluster is kept, and serves the following reads.
    let desc = Qcow2L2(l2_val).desc();
    assert_eq!(
        img.inner.cmpr_cache.get_mut(desc).map(|c| c.to_vec()),
        Some(original_cluster.clone())
    );
    for (sector, expected) in original_cluster.chunks(512).enumerate() {
        let mut buf = [0u8; 512];
        img.read_at(&mut buf, cluster_size + sector as u64 * 512)
            .unwrap();
        assert_eq!(buf, expected);
    }

    // Partial write triggers COW decompression + allocation + freeing old compressed cluster.
    let patch = [0x99u8; 512];
    img.write_at(&patch, cluster_size + 512).unwrap();
    let mut expected = original_cluster;
    expected[512..1024].copy_from_slice(&patch);
    assert!(img.inner.cmpr_cache.get_mut(desc).is_none());

    img.read_at(&mut read_buf, cluster_size).unwrap();
    assert_eq!(read_buf, expected);

    // Now the cluster is standard allocated with rc1=1 -> single-cluster fast path hits!
    assert!(
        img.map_single_cluster(cluster_size, 512, true)
            .unwrap()
            .is_some()
    );

    // Verify old compressed cluster refcount was decremented back to 0.
    let old_rc = img
        .refcounts
        .as_mut()
        .unwrap()
        .get_refcount(&img.inner.file, cmpr_offset >> cluster_bits)
        .unwrap();
    assert_eq!(old_rc, 0);
}

#[test]
fn test_zero_clusters_and_backing_chain() {
    let dir = TempDir::new().unwrap();
    let cluster_bits = 12; // 4 KiB
    let cluster_size = 1u64 << cluster_bits;

    // Base raw image (smaller than overlay: only 2 clusters).
    let base_raw = dir.path().join("base.raw");
    let mut base_bytes = vec![0x11u8; cluster_size as usize];
    base_bytes.extend_from_slice(&vec![0x22u8; cluster_size as usize]);
    fs::write(&base_raw, &base_bytes).unwrap();

    // Mid QCOW2 overlay (3 clusters) backed by base.raw.
    let mid_path = dir.path().join("mid.qcow2");
    create_empty_qcow2(
        &mid_path,
        3,
        cluster_bits,
        4,
        cluster_size * 3,
        Some(("base.raw", Some("raw"))),
    );
    {
        let mut mid = open_rw_backing(&mid_path).unwrap();
        // Overwrite first 512 bytes of cluster 1 in mid (COW from base.raw).
        mid.write_at(&[0x33u8; 512], cluster_size).unwrap();
        // Write cluster 2 (beyond base.raw).
        mid.write_at(&[0x44u8; 512], 2 * cluster_size).unwrap();
    }

    // Top QCOW2 overlay (4 clusters) backed by mid.qcow2.
    let top_path = dir.path().join("top.qcow2");
    create_empty_qcow2(
        &top_path,
        3,
        cluster_bits,
        4,
        cluster_size * 4,
        Some(("mid.qcow2", Some("qcow2"))),
    );

    // Manually set a plain zero cluster at cluster 0 and a preallocated zero cluster at cluster 2
    // (with non-zero stale host bytes!) in top.qcow2 to verify zero-bit semantics.
    {
        let f = File::options()
            .read(true)
            .write(true)
            .open(&top_path)
            .unwrap();
        let l2_off = 4 * cluster_size;
        let prealloc_off = 5 * cluster_size;
        f.write_all_at(
            Bu64::from(l2_off | QCOW2_OFLAG_COPIED).as_bytes(),
            3 * cluster_size,
        )
        .unwrap();
        // L2[0]: plain zero cluster (zero=1, offset=0) -> must mask base.raw's 0x11!
        f.write_all_at(Bu64::from(1u64).as_bytes(), l2_off).unwrap();
        // L2[2]: preallocated zero cluster (zero=1, offset=prealloc_off, rc1=1) -> must read 0s despite 0xff on disk!
        f.write_all_at(
            Bu64::from(prealloc_off | QCOW2_OFLAG_COPIED | 1).as_bytes(),
            l2_off + 16,
        )
        .unwrap();
        f.write_all_at(&vec![0xffu8; cluster_size as usize], prealloc_off)
            .unwrap();
        let mut rb0 = vec![0u8; cluster_size as usize];
        f.read_exact_at(&mut rb0, 2 * cluster_size).unwrap();
        refcount::write_entry(&mut rb0, 4, 4, 1);
        refcount::write_entry(&mut rb0, 5, 4, 1);
        f.write_all_at(&rb0, 2 * cluster_size).unwrap();
    }

    let mut top = open_rw_backing(&top_path).unwrap();
    let mut buf = vec![0xaau8; (cluster_size * 4) as usize];
    top.read_at(&mut buf, 0).unwrap();

    // Cluster 0: plain zero masks base.raw.
    assert!(buf[..cluster_size as usize].iter().all(|&b| b == 0));
    // Cluster 1: first 512 bytes from mid (0x33), rest from base.raw (0x22).
    assert!(
        buf[cluster_size as usize..cluster_size as usize + 512]
            .iter()
            .all(|&b| b == 0x33)
    );
    assert!(
        buf[cluster_size as usize + 512..(2 * cluster_size) as usize]
            .iter()
            .all(|&b| b == 0x22)
    );
    // Cluster 2: preallocated zero masks mid.qcow2 and stale host bytes.
    assert!(
        buf[(2 * cluster_size) as usize..(3 * cluster_size) as usize]
            .iter()
            .all(|&b| b == 0)
    );
    // Cluster 3: beyond backing chain -> zeros.
    assert!(buf[(3 * cluster_size) as usize..].iter().all(|&b| b == 0));

    // Partial write to preallocated zero cluster 2 must reuse cluster 5 and zero the untouched part.
    top.write_at(&[0x77u8; 512], 2 * cluster_size + 512)
        .unwrap();
    let mut c2 = vec![0u8; cluster_size as usize];
    top.read_at(&mut c2, 2 * cluster_size).unwrap();
    assert!(c2[..512].iter().all(|&b| b == 0));
    assert!(c2[512..1024].iter().all(|&b| b == 0x77));
    assert!(c2[1024..].iter().all(|&b| b == 0));
    assert_eq!(
        top.map_single_cluster(2 * cluster_size, 512, true).unwrap(),
        Some(5 * cluster_size)
    );

    // Partial write to cluster 1 in top performs COW from mid+base without modifying mid or base.
    top.write_at(&[0x88u8; 256], cluster_size + 256).unwrap();
    let mut c1 = vec![0u8; cluster_size as usize];
    top.read_at(&mut c1, cluster_size).unwrap();
    assert!(c1[..256].iter().all(|&b| b == 0x33));
    assert!(c1[256..512].iter().all(|&b| b == 0x88));
    assert!(c1[512..].iter().all(|&b| b == 0x22));

    // Verify base.raw was untouched.
    assert_eq!(fs::read(&base_raw).unwrap(), base_bytes);
}

#[test]
fn test_refcount_table_growth() {
    // cluster_size = 512, refcount_order = 6 (64-bit refcounts):
    // - 64 entries per refcount block
    // - 64 entries per refcount table cluster -> initial table covers 4096 clusters (2 MiB).
    // Writing 4200 guest clusters forces allocating many refcount blocks AND growing the refcount table!
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("grow_rt.qcow2");
    let cluster_bits = 9;
    let cluster_size = 1u64 << cluster_bits;
    let num_clusters = 4200u64;
    let virtual_size = num_clusters * cluster_size;
    create_empty_qcow2(&path, 3, cluster_bits, 6, virtual_size, None);

    {
        let mut img = open_rw(&path).unwrap();
        let mut sector = [0u8; 512];
        for i in 0..num_clusters {
            sector[..8].copy_from_slice(&i.to_le_bytes());
            sector[504..512].copy_from_slice(&(!i).to_le_bytes());
            img.write_at(&sector, i * cluster_size).unwrap();
        }
        // Old refcount table cluster (cluster 1) should have been freed back to rc=0 (or reused).
        assert!(img.refcounts.as_ref().unwrap().table_clusters() >= 2);
        img.flush().unwrap();
    }

    // Reopen and verify every single written cluster.
    let mut img = open_ro(&path).unwrap();
    let mut sector = [0u8; 512];
    for i in 0..num_clusters {
        img.read_at(&mut sector, i * cluster_size).unwrap();
        assert_eq!(&sector[..8], &i.to_le_bytes());
        assert_eq!(&sector[504..512], &(!i).to_le_bytes());
    }
}

#[test]
fn test_unaligned_virtual_size() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("unaligned.qcow2");
    create_empty_qcow2(&path, 3, 12, 4, 461, None);

    let mut img = open_rw(&path).unwrap();
    assert_eq!(img.size(), 461);

    // Writing a full 512-byte sector succeeds; reading 512 bytes returns 461 written bytes + zero tail.
    let mut write_buf = [0xa5u8; 512];
    write_buf[461..].fill(0xff);
    img.write_at(&write_buf, 0).unwrap();

    let mut read_buf = [0x5au8; 512];
    img.read_at(&mut read_buf, 0).unwrap();
    assert!(read_buf[..461].iter().all(|&b| b == 0xa5));
    assert!(read_buf[461..].iter().all(|&b| b == 0));

    // Reading past virtual_size by a full sector fails with UnexpectedEof.
    let mut big = [0u8; 1024];
    assert_eq!(
        img.read_at(&mut big, 0).unwrap_err().kind(),
        ErrorKind::UnexpectedEof
    );
}
#[test]
fn test_corrupt_l2_entries_rejected() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("corrupt_l2.qcow2");
    let cluster_bits = 12;
    let cluster_size = 1u64 << cluster_bits;
    create_empty_qcow2(&path, 3, cluster_bits, 4, cluster_size * 4, None);

    let l2_off = 4 * cluster_size;
    {
        let f = File::options().read(true).write(true).open(&path).unwrap();
        f.write_all_at(
            Bu64::from(l2_off | QCOW2_OFLAG_COPIED).as_bytes(),
            3 * cluster_size,
        )
        .unwrap();
        // L2[0]: copied flag set with cluster_offset == 0 (must not read header cluster 0).
        f.write_all_at(Bu64::from(QCOW2_OFLAG_COPIED).as_bytes(), l2_off)
            .unwrap();
        // L2[1]: reserved bits set in standard L2 entry.
        f.write_all_at(
            Bu64::from((5 * cluster_size) | QCOW2_OFLAG_COPIED | (1 << 56)).as_bytes(),
            l2_off + 8,
        )
        .unwrap();
        // L2[2]: compressed cluster pointing inside header cluster 0.
        f.write_all_at(Bu64::from(QCOW2_OFLAG_COMPRESSED).as_bytes(), l2_off + 16)
            .unwrap();
        // L2[3]: standard cluster pointing onto L1 table (metadata overlap).
        f.write_all_at(
            Bu64::from((3 * cluster_size) | QCOW2_OFLAG_COPIED).as_bytes(),
            l2_off + 24,
        )
        .unwrap();
        let mut rb0 = vec![0u8; cluster_size as usize];
        f.read_exact_at(&mut rb0, 2 * cluster_size).unwrap();
        refcount::write_entry(&mut rb0, 4, 4, 1);
        f.write_all_at(&rb0, 2 * cluster_size).unwrap();
    }

    {
        let mut img = open_ro(&path).unwrap();
        let mut buf = vec![0u8; cluster_size as usize];
        for cluster in 0..3u64 {
            let err = img.read_at(&mut buf, cluster * cluster_size).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidData);
        }
    }

    // Writing to corrupt L2 entries or metadata-overlapping data cluster is rejected.
    let mut img = open_rw(&path).unwrap();
    let payload = vec![0x42u8; cluster_size as usize];
    for cluster in 0..4u64 {
        let err = img.write_at(&payload, cluster * cluster_size).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
    }
    assert_eq!(
        img.map_single_cluster(3 * cluster_size, 512, true)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidData
    );
}

#[test]
fn test_refcount_bounds_and_metadata_overlap_rejected() {
    let dir = TempDir::new().unwrap();
    let cluster_bits = 12;
    let cluster_size = 1u64 << cluster_bits;
    let path = dir.path().join("bad_rc_meta.qcow2");

    // Refcount table offset near u64::MAX must be rejected instead of overflowing.
    create_empty_qcow2(&path, 3, cluster_bits, 4, cluster_size * 4, None);
    File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .write_all_at(
            &(!(cluster_size - 1)).to_be_bytes(),
            offset_of!(Qcow2Hdr, refcount_table_offset) as u64,
        )
        .unwrap();
    assert_matches!(open_rw(&path), Err(Error::CorruptImage { .. }));

    // Refcount block entry >= QCOW2_MAX_HOST_OFFSET must be rejected.
    create_empty_qcow2(&path, 3, cluster_bits, 4, cluster_size * 4, None);
    File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .write_all_at(Bu64::from(1u64 << 56).as_bytes(), cluster_size + 8)
        .unwrap();
    assert_matches!(open_rw(&path), Err(Error::CorruptImage { .. }));

    // Refcount block overlapping L1 table must be rejected.
    create_empty_qcow2(&path, 3, cluster_bits, 4, cluster_size * 4, None);
    File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .write_all_at(Bu64::from(3 * cluster_size).as_bytes(), cluster_size + 8)
        .unwrap();
    assert_matches!(open_rw(&path), Err(Error::CorruptImage { .. }));

    // Refcount table overlapping L1 table must be rejected.
    create_empty_qcow2(&path, 3, cluster_bits, 4, cluster_size * 4, None);
    File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .write_all_at(
            &(3 * cluster_size).to_be_bytes(),
            offset_of!(Qcow2Hdr, refcount_table_offset) as u64,
        )
        .unwrap();
    assert_matches!(open_rw(&path), Err(Error::CorruptImage { .. }));
}

#[test]
fn test_qemu_img_interop_v2_v3_compressed_backing_and_growth() {
    if !has_qemu_img() {
        return;
    }
    let dir = TempDir::new().unwrap();

    // 1. Create a patterned raw image and convert it to a compressed v3 QCOW2 image.
    let base_raw = dir.path().join("base.raw");
    let raw_size = 512 * 1024; // 512 KiB (8 x 64 KiB clusters)
    let mut ground_truth = vec![0u8; raw_size];
    for (i, b) in ground_truth.iter_mut().enumerate() {
        // Highly compressible pattern with distinct per-sector tags.
        *b = if i % 64 < 48 {
            ((i / 65536) as u8).wrapping_mul(17)
        } else {
            ((i / 512) ^ (i & 0xff)) as u8
        };
    }
    // Leave cluster 3 all zeros so qemu-img keeps it sparse/zero.
    ground_truth[3 * 65536..4 * 65536].fill(0);
    fs::write(&base_raw, &ground_truth).unwrap();

    let cmpr_qcow2 = dir.path().join("compressed.qcow2");
    run_qemu_img(&[
        "convert",
        "-f",
        "raw",
        "-O",
        "qcow2",
        "-c",
        base_raw.to_str().unwrap(),
        cmpr_qcow2.to_str().unwrap(),
    ]);

    // Read compressed image and verify byte-for-byte match, then perform partial & full COW writes.
    {
        let mut img = open_rw(&cmpr_qcow2).unwrap();
        let mut read_back = vec![0u8; raw_size];
        img.read_at(&mut read_back, 0).unwrap();
        assert_eq!(read_back, ground_truth);

        // Partial overwrite inside compressed cluster 1.
        let p1 = vec![0xabu8; 4096];
        img.write_at(&p1, 65536 + 2048).unwrap();
        ground_truth[65536 + 2048..65536 + 6144].copy_from_slice(&p1);

        // Multi-cluster spanning write across compressed cluster 2 and sparse cluster 3.
        let p2: Vec<u8> = (0..8192).map(|i| (i % 251) as u8).collect();
        img.write_at(&p2, 3 * 65536 - 4096).unwrap();
        ground_truth[3 * 65536 - 4096..3 * 65536 + 4096].copy_from_slice(&p2);

        img.flush().unwrap();
    }
    let expected_cmpr_raw = dir.path().join("expected_cmpr.raw");
    fs::write(&expected_cmpr_raw, &ground_truth).unwrap();
    assert_qemu_img_check_clean(&cmpr_qcow2);
    assert_qemu_img_compare_equal(&cmpr_qcow2, &expected_cmpr_raw);

    // 2. Backing file overlay (v3 and v2) created by qemu-img.
    for (name, compat) in [("overlay_v3.qcow2", "1.1"), ("overlay_v2.qcow2", "0.10")] {
        let overlay = dir.path().join(name);
        run_qemu_img(&[
            "create",
            "-f",
            "qcow2",
            "-o",
            &format!("compat={compat}"),
            "-b",
            "compressed.qcow2",
            "-F",
            "qcow2",
            overlay.to_str().unwrap(),
        ]);
        let mut overlay_truth = ground_truth.clone();
        {
            let mut img = open_rw_backing(&overlay).unwrap();
            let mut read_back = vec![0u8; raw_size];
            img.read_at(&mut read_back, 0).unwrap();
            assert_eq!(read_back, overlay_truth);

            // Partial COW write in cluster 0 and full overwrite of cluster 5.
            let patch = vec![0xcdu8; 1024];
            img.write_at(&patch, 1024).unwrap();
            overlay_truth[1024..2048].copy_from_slice(&patch);

            let full = vec![0xefu8; 65536];
            img.write_at(&full, 5 * 65536).unwrap();
            overlay_truth[5 * 65536..6 * 65536].copy_from_slice(&full);
            img.flush().unwrap();
        }
        let expected_overlay_raw = dir.path().join(format!("{name}.raw"));
        fs::write(&expected_overlay_raw, &overlay_truth).unwrap();
        assert_qemu_img_check_clean(&overlay);
        assert_qemu_img_compare_equal(&overlay, &expected_overlay_raw);
    }

    // 3. Refcount table growth on real qemu-img image (512B clusters, 64-bit refcounts, 2200 KiB).
    let grow_qcow2 = dir.path().join("qemu_grow.qcow2");
    let grow_size = 2200 * 1024usize;
    run_qemu_img(&[
        "create",
        "-f",
        "qcow2",
        "-o",
        "cluster_size=512,refcount_bits=64",
        grow_qcow2.to_str().unwrap(),
        &grow_size.to_string(),
    ]);
    let mut grow_truth = vec![0u8; grow_size];
    {
        let mut img = open_rw(&grow_qcow2).unwrap();
        let mut chunk = [0u8; 4096];
        for off in (0..grow_size).step_by(4096) {
            for (j, b) in chunk.iter_mut().enumerate() {
                *b = ((off / 4096 + j) & 0xff) as u8;
            }
            img.write_at(&chunk, off as u64).unwrap();
            grow_truth[off..off + 4096].copy_from_slice(&chunk);
        }
        img.flush().unwrap();
    }
    let grow_raw = dir.path().join("qemu_grow.raw");
    fs::write(&grow_raw, &grow_truth).unwrap();
    assert_qemu_img_check_clean(&grow_qcow2);
    assert_qemu_img_compare_equal(&grow_qcow2, &grow_raw);
}
