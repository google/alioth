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
    Qcow2ExtType, Qcow2Hdr, Qcow2IncompatibleFeatures, Qcow2L1, Qcow2Options, Qcow2StdDesc,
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

/// Creates a spec-compliant empty QCOW2 image (v2 or v3) with:
/// - cluster 0: header (plus optional backing file extension & name)
/// - cluster 1: refcount table
/// - cluster 2: refcount block 0 (clusters 0..4 marked refcount=1)
/// - cluster 3: L1 table (zeroed)
fn create_empty_qcow2(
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

    let rb0 = vec![0u8; cluster_size as usize];
    f.write_all_at(&rb0, rb0_offset).unwrap();

    if l1_size > 0 {
        f.write_all_at(&vec![0u8; l1_size as usize * 8], l1_offset)
            .unwrap();
    }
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

#[test]
fn test_compressed_cluster_read() {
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
        f.write_all_at(
            Bu64::from(l2_offset | QCOW2_OFLAG_COPIED).as_bytes(),
            3 * cluster_size,
        )
        .unwrap();
        f.write_all_at(Bu64::from(l2_val).as_bytes(), l2_offset + 8)
            .unwrap();
        f.write_all_at(&compressed, cmpr_offset).unwrap();
    }

    let mut img = open_ro(&path).unwrap();
    assert!(
        img.map_single_cluster(cluster_size, 512, false)
            .unwrap()
            .is_none()
    );

    let mut read_buf = vec![0u8; cluster_size as usize];
    img.read_at(&mut read_buf, cluster_size).unwrap();
    assert_eq!(read_buf, original_cluster);
}

#[test]
fn test_zero_clusters_and_backing_read() {
    let dir = TempDir::new().unwrap();
    let cluster_bits = 12; // 4 KiB
    let cluster_size = 1u64 << cluster_bits;

    let base_raw = dir.path().join("base.raw");
    let mut base_bytes = vec![0x11u8; cluster_size as usize];
    base_bytes.extend_from_slice(&vec![0x22u8; cluster_size as usize]);
    fs::write(&base_raw, &base_bytes).unwrap();

    let top_path = dir.path().join("top.qcow2");
    create_empty_qcow2(
        &top_path,
        3,
        cluster_bits,
        4,
        cluster_size * 4,
        Some(("base.raw", Some("raw"))),
    );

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
        // L2[0]: plain zero cluster masks base.raw.
        f.write_all_at(Bu64::from(1u64).as_bytes(), l2_off).unwrap();
        // L2[2]: preallocated zero cluster masks stale host bytes.
        f.write_all_at(
            Bu64::from(prealloc_off | QCOW2_OFLAG_COPIED | 1).as_bytes(),
            l2_off + 16,
        )
        .unwrap();
        f.write_all_at(&vec![0xffu8; cluster_size as usize], prealloc_off)
            .unwrap();
    }

    let mut top = open_ro_backing(&top_path).unwrap();
    let mut buf = vec![0xaau8; (cluster_size * 4) as usize];
    top.read_at(&mut buf, 0).unwrap();

    assert!(buf[..cluster_size as usize].iter().all(|&b| b == 0));
    assert!(
        buf[cluster_size as usize..(2 * cluster_size) as usize]
            .iter()
            .all(|&b| b == 0x22)
    );
    assert!(
        buf[(2 * cluster_size) as usize..(3 * cluster_size) as usize]
            .iter()
            .all(|&b| b == 0)
    );
    assert!(buf[(3 * cluster_size) as usize..].iter().all(|&b| b == 0));
}

#[test]
fn test_unaligned_virtual_size_read() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("unaligned.qcow2");
    create_empty_qcow2(&path, 3, 12, 4, 461, None);

    let mut img = open_ro(&path).unwrap();
    assert_eq!(img.size(), 461);

    let mut read_buf = [0x5au8; 512];
    img.read_at(&mut read_buf, 0).unwrap();
    assert!(read_buf.iter().all(|&b| b == 0));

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
        let f = File::options().write(true).open(&path).unwrap();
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
    }

    let mut img = open_ro(&path).unwrap();
    let mut buf = vec![0u8; cluster_size as usize];
    for cluster in 0..3u64 {
        let err = img.read_at(&mut buf, cluster * cluster_size).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
    }
}
