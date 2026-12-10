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

use alioth_macros::Layout;
use bitfield::bitfield;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

use crate::utils::endian::{Bu32, Bu64};
use crate::{bitflags, consts};

#[repr(C)]
#[derive(Debug, Clone, Layout, KnownLayout, Immutable, FromBytes, IntoBytes)]
/// Qcow2 Header
///
/// [Specification](https://qemu-project.gitlab.io/qemu/interop/qcow2.html#header)
pub struct Qcow2Hdr {
    pub magic: [u8; 4],
    pub version: Bu32,
    pub backing_file_offset: Bu64,
    pub backing_file_size: Bu32,
    pub cluster_bits: Bu32,
    pub size: Bu64,
    pub crypt_method: Bu32,
    pub l1_size: Bu32,
    pub l1_table_offset: Bu64,
    pub refcount_table_offset: Bu64,
    pub refcount_table_clusters: Bu32,
    pub nb_snapshots: Bu32,
    pub snapshots_offset: Bu64,
    pub incompatible_features: Bu64,
    pub compatible_features: Bu64,
    pub autoclear_features: Bu64,
    pub refcount_order: Bu32,
    pub header_length: Bu32,
    pub compression_type: Qcow2Compression,
    pub padding: [u8; 7],
}

/// Qcow2 Magic Number "QFI\xfb"
pub const QCOW2_MAGIC: [u8; 4] = *b"QFI\xfb";

/// Fixed size of a QCOW2 version 2 header in bytes.
pub const QCOW2_V2_HDR_SIZE: usize = 72;

/// Minimum size of a QCOW2 version 3 header in bytes.
pub const QCOW2_V3_MIN_HDR_SIZE: usize = 104;

/// Minimum cluster bits (512-byte clusters) required by the specification.
pub const QCOW2_MIN_CLUSTER_BITS: u32 = 9;

/// Maximum cluster bits (2 MiB clusters).
///
/// The specification sets no upper bound, but QEMU cannot open images with
/// larger clusters, so this is the de facto limit.
pub const QCOW2_MAX_CLUSTER_BITS: u32 = 21;

/// Maximum refcount order (64-bit refcount entries) permitted by the specification.
pub const QCOW2_MAX_REFCOUNT_ORDER: u32 = 6;

/// Maximum backing file name length permitted by the specification.
pub const QCOW2_MAX_BACKING_FILE_SIZE: u32 = 1023;

/// Maximum L1 table size in bytes (matches QEMU's 32 MiB limit).
pub const QCOW2_MAX_L1_TABLE_BYTES: u64 = 32 << 20;

/// Maximum refcount table size in bytes (matches QEMU's 8 MiB limit).
pub const QCOW2_MAX_REFCOUNT_TABLE_BYTES: u64 = 8 << 20;

/// Exclusive upper bound on host offsets representable in L1/L2 descriptors (56 bits).
pub const QCOW2_MAX_HOST_OFFSET: u64 = 1 << 56;

/// Bit 63 in L1 and L2 entries: set when the referenced cluster has refcount == 1.
pub const QCOW2_OFLAG_COPIED: u64 = 1 << 63;

/// Bit 62 in L2 entries: set for compressed clusters.
pub const QCOW2_OFLAG_COMPRESSED: u64 = 1 << 62;

/// Bits 9..=55 mask for host cluster offsets in L1 and standard L2 entries.
pub const QCOW2_OFFSET_MASK: u64 = 0x00ff_ffff_ffff_fe00;

/// Reserved bits in L1 table entries (bits 0..=8 and 56..=62; must be zero).
pub const QCOW2_L1_RESERVED_MASK: u64 = !(QCOW2_OFLAG_COPIED | QCOW2_OFFSET_MASK);

/// Reserved bits in standard (uncompressed) L2 table entries (bits 1..=8 and 56..=61; must be zero).
pub const QCOW2_L2_STD_RESERVED_MASK: u64 =
    !(QCOW2_OFLAG_COPIED | QCOW2_OFLAG_COMPRESSED | QCOW2_OFFSET_MASK | 1);

/// Bits 9..=63 mask for refcount block offsets in refcount table entries.
pub const QCOW2_REFCOUNT_TABLE_OFFSET_MASK: u64 = !0x1ff;

bitflags! {
    pub struct Qcow2IncompatibleFeatures(u64) {
        DIRTY = 1 << 0;
        CORRUPT = 1 << 1;
        EXTERNAL_DATA = 1 << 2;
        COMPRESSION = 1 << 3;
        EXTERNAL_L2 = 1 << 4;
    }
}

bitflags! {
    pub struct Qcow2CompatibleFeatures(u64) {
        LAZY_REFCOUNTS = 1 << 0;
    }
}

consts! {
    pub struct Qcow2Compression(u8) {
        DEFLATE = 0;
        ZSTD = 1;
    }
}

consts! {
    pub struct Qcow2ExtType(u32) {
        END = 0;
        BACKING_FILE_FORMAT = 0xe279_2aca;
        FEATURE_NAME_TABLE = 0x6803_f857;
        BITMAPS = 0x2385_2875;
        FDE_HEADER = 0x0537_be77;
        EXTERNAL_DATA_FILE = 0x4441_5441;
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Immutable, FromBytes, IntoBytes)]
pub struct Qcow2ExtHdr {
    pub magic: Bu32,
    pub length: Bu32,
}

bitfield! {
    /// QCOW2 L1 Table Entry
    #[derive(Copy, Clone, Default, PartialEq, Eq, Hash, KnownLayout, Immutable, FromBytes, IntoBytes)]
    #[repr(transparent)]
    pub struct Qcow2L1(pub u64);
    impl Debug;
    pub rc1, _: 63;
    pub offset, _: 55, 9;
}

impl Qcow2L1 {
    pub fn l2_offset(&self) -> u64 {
        self.0 & QCOW2_OFFSET_MASK
    }
}

bitfield! {
    #[derive(Copy, Clone, Default, PartialEq, Eq, Hash, KnownLayout, Immutable, FromBytes, IntoBytes)]
    #[repr(transparent)]
    pub struct Qcow2L2(pub u64);
    impl Debug;
    pub desc, _: 61, 0;
    pub compressed, _: 62;
    pub rc1, _: 63;
}

bitfield! {
    #[derive(Copy, Clone, Default, PartialEq, Eq, Hash, KnownLayout, Immutable, FromBytes, IntoBytes)]
    #[repr(transparent)]
    pub struct Qcow2StdDesc(pub u64);
    impl Debug;
    pub offset, _: 55, 9;
    pub zero, _: 0;
}

impl Qcow2StdDesc {
    pub fn cluster_offset(&self) -> u64 {
        self.0 & QCOW2_OFFSET_MASK
    }
}

pub const QCOW2_CMPR_SECTOR_SIZE: u64 = 512;

#[derive(Debug)]
pub struct Qcow2CmprDesc(pub u64);

impl Qcow2CmprDesc {
    /// Returns the host offset and size of the compressed data.
    ///
    /// `cluster_bits` must be within
    /// [`QCOW2_MIN_CLUSTER_BITS`]..=[`QCOW2_MAX_CLUSTER_BITS`].
    pub fn offset_size(&self, cluster_bits: u32) -> (u64, u64) {
        debug_assert!((QCOW2_MIN_CLUSTER_BITS..=QCOW2_MAX_CLUSTER_BITS).contains(&cluster_bits));
        let size_bits = cluster_bits - 8;
        let offset_bits = 62 - size_bits;
        let offset = self.0 & ((1 << offset_bits) - 1);
        let sectors = (self.0 >> offset_bits) & ((1 << size_bits) - 1);
        let size = (1 + sectors) * QCOW2_CMPR_SECTOR_SIZE - (offset & (QCOW2_CMPR_SECTOR_SIZE - 1));
        (offset, size)
    }
}
