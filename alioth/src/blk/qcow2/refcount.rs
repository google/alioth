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

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, ErrorKind};
use std::mem::offset_of;
use std::ops::Range;
use std::os::unix::fs::FileExt;

use zerocopy::{FromZeros, IntoBytes};

use crate::blk::qcow2::cache::TableCache;
use crate::blk::qcow2::format::{
    QCOW2_MAX_HOST_OFFSET, QCOW2_MAX_REFCOUNT_TABLE_BYTES, QCOW2_REFCOUNT_TABLE_OFFSET_MASK,
    Qcow2Hdr, Qcow2L1,
};
use crate::blk::{self, Result, error};
use crate::utils::endian::Bu64;

const REFCOUNT_BLOCK_CACHE_CAPACITY: usize = 16;

#[derive(Debug)]
pub(super) struct RefcountTable {
    table: Vec<u64>,
    table_offset: u64,
    table_clusters: u32,
    cluster_bits: u32,
    cluster_size: u64,
    refcount_order: u32,
    rb_entries: u64,
    max_refcount: u64,
    cache: TableCache<Box<[u8]>>,
    free_cluster_index: u64,
    l1_clusters: Range<u64>,
    meta_clusters: BTreeSet<u64>,
}

impl RefcountTable {
    pub(super) fn load(file: &File, hdr: &Qcow2Hdr, l1_table: &[Qcow2L1]) -> Result<Self> {
        let table_offset = hdr.refcount_table_offset.to_ne();
        let table_clusters = hdr.refcount_table_clusters.to_ne();
        let cluster_bits = hdr.cluster_bits.to_ne();
        let refcount_order = if hdr.version.to_ne() == 2 {
            4
        } else {
            hdr.refcount_order.to_ne()
        };
        let cluster_size = 1u64 << cluster_bits;
        let cluster_mask = cluster_size - 1;
        let l1_clusters = if l1_table.is_empty() {
            0..0
        } else {
            let start = hdr.l1_table_offset.to_ne() >> cluster_bits;
            let l1_bytes = (l1_table.len() as u64) * size_of::<Bu64>() as u64;
            let count = l1_bytes.div_ceil(cluster_size);
            start..start + count
        };
        if table_clusters == 0 || table_offset == 0 || (table_offset & cluster_mask) != 0 {
            return error::CorruptImage {
                reason: "invalid refcount table offset or size",
            }
            .fail();
        }
        let Some(table_bytes) = (table_clusters as u64).checked_mul(cluster_size) else {
            return error::CorruptImage {
                reason: "refcount table byte size overflow",
            }
            .fail();
        };
        if table_bytes > QCOW2_MAX_REFCOUNT_TABLE_BYTES {
            return error::CorruptImage {
                reason: "refcount table exceeds maximum size",
            }
            .fail();
        }
        if table_offset
            .checked_add(table_bytes)
            .is_none_or(|end| end > QCOW2_MAX_HOST_OFFSET)
        {
            return error::CorruptImage {
                reason: "refcount table offset exceeds maximum host offset",
            }
            .fail();
        }
        let rt_start = table_offset >> cluster_bits;
        let rt_end = rt_start + table_clusters as u64;
        if !l1_clusters.is_empty() && rt_start < l1_clusters.end && l1_clusters.start < rt_end {
            return error::CorruptImage {
                reason: "refcount table overlaps L1 table",
            }
            .fail();
        }

        let mut meta_clusters = BTreeSet::new();
        for &l1_entry in l1_table {
            let l2_off = l1_entry.l2_offset();
            if l2_off != 0 {
                let l2_cluster = l2_off >> cluster_bits;
                if (rt_start..rt_end).contains(&l2_cluster) {
                    return error::CorruptImage {
                        reason: "L2 table overlaps refcount table",
                    }
                    .fail();
                }
                meta_clusters.insert(l2_cluster);
            }
        }

        let entries = (table_bytes / size_of::<Bu64>() as u64) as usize;
        let mut raw = vec![Bu64::new_zeroed(); entries];
        blk::read_at_zero_eof(file, raw.as_mut_bytes(), table_offset)?;

        let mut table = Vec::with_capacity(entries);
        for entry in raw {
            let val = entry.to_ne();
            if val != 0 {
                if (val & !QCOW2_REFCOUNT_TABLE_OFFSET_MASK) != 0
                    || (val & cluster_mask) != 0
                    || val
                        .checked_add(cluster_size)
                        .is_none_or(|end| end > QCOW2_MAX_HOST_OFFSET)
                {
                    return error::CorruptImage {
                        reason: "unaligned or invalid refcount table entry",
                    }
                    .fail();
                }
                let rb_cluster = val >> cluster_bits;
                if rb_cluster == 0
                    || l1_clusters.contains(&rb_cluster)
                    || (rt_start..rt_end).contains(&rb_cluster)
                    || !meta_clusters.insert(rb_cluster)
                {
                    return error::CorruptImage {
                        reason: "refcount block overlaps QCOW2 metadata",
                    }
                    .fail();
                }
            }
            table.push(val);
        }

        if table.first().copied().unwrap_or(0) == 0 {
            return error::CorruptImage {
                reason: "missing initial refcount block",
            }
            .fail();
        }

        let rb_entries = (cluster_size * 8) >> refcount_order;
        let max_refcount = u64::MAX >> (64 - (1u32 << refcount_order));

        Ok(Self {
            table,
            table_offset,
            table_clusters,
            cluster_bits,
            cluster_size,
            refcount_order,
            rb_entries,
            max_refcount,
            cache: TableCache::new(REFCOUNT_BLOCK_CACHE_CAPACITY),
            free_cluster_index: 1,
            l1_clusters,
            meta_clusters,
        })
    }

    fn overlaps_metadata(&self, first_cluster: u64, count: u64) -> bool {
        let Some(end_cluster) = first_cluster.checked_add(count) else {
            return true;
        };
        if first_cluster == 0 {
            return true;
        }
        if !self.l1_clusters.is_empty()
            && first_cluster < self.l1_clusters.end
            && self.l1_clusters.start < end_cluster
        {
            return true;
        }
        let rt_start = self.table_offset >> self.cluster_bits;
        let rt_end = rt_start + self.table_clusters as u64;
        if first_cluster < rt_end && rt_start < end_cluster {
            return true;
        }
        if count == 1 {
            self.meta_clusters.contains(&first_cluster)
        } else {
            self.meta_clusters
                .range(first_cluster..end_cluster)
                .next()
                .is_some()
        }
    }

    pub(super) fn check_data_overlap(&self, first_cluster: u64, count: u64) -> io::Result<()> {
        if self.overlaps_metadata(first_cluster, count) {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "data cluster overlaps QCOW2 metadata",
            ));
        }
        Ok(())
    }

    pub(super) fn register_l2_table(&mut self, l2_offset: u64) {
        self.meta_clusters.insert(l2_offset >> self.cluster_bits);
    }

    #[cfg(test)]
    pub(super) fn table_clusters(&self) -> u32 {
        self.table_clusters
    }

    fn load_block(&mut self, file: &File, rb_offset: u64) -> io::Result<&mut [u8]> {
        let cluster_size = self.cluster_size as usize;
        let block = self.cache.get_or_load(rb_offset, || {
            let mut buf = vec![0u8; cluster_size].into_boxed_slice();
            blk::read_at_zero_eof(file, &mut buf, rb_offset)?;
            Ok::<_, io::Error>(buf)
        })?;
        Ok(block.as_mut())
    }

    pub(super) fn get_refcount(&mut self, file: &File, cluster_index: u64) -> io::Result<u64> {
        let rt_idx = (cluster_index / self.rb_entries) as usize;
        let rb_idx = (cluster_index % self.rb_entries) as usize;
        let Some(&rb_offset) = self.table.get(rt_idx) else {
            return Ok(0);
        };
        if rb_offset == 0 {
            return Ok(0);
        }
        let order = self.refcount_order;
        let block = self.load_block(file, rb_offset)?;
        Ok(read_entry(block, rb_idx, order))
    }

    /// Adjusts the reference count of `cluster_index` by `delta` and persists
    /// the modified refcount block entry to disk.
    pub(super) fn update_refcount(
        &mut self,
        file: &File,
        cluster_index: u64,
        delta: i64,
    ) -> io::Result<u64> {
        let rt_idx = (cluster_index / self.rb_entries) as usize;
        let rb_idx = (cluster_index % self.rb_entries) as usize;
        let rb_offset = self.table.get(rt_idx).copied().unwrap_or(0);
        if rb_offset == 0 {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "refcount block missing for cluster refcount update",
            ));
        }
        let order = self.refcount_order;
        let max_rc = self.max_refcount;
        let block = self.load_block(file, rb_offset)?;
        let old_rc = read_entry(block, rb_idx, order);
        let new_rc = if delta >= 0 {
            let add = delta as u64;
            let Some(sum) = old_rc.checked_add(add) else {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "qcow2 refcount overflow",
                ));
            };
            if sum > max_rc {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "qcow2 refcount exceeds refcount_bits limit",
                ));
            }
            sum
        } else {
            let sub = delta.unsigned_abs();
            let Some(diff) = old_rc.checked_sub(sub) else {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "qcow2 refcount underflow",
                ));
            };
            diff
        };
        let (byte_off, byte_len) = write_entry(block, rb_idx, order, new_rc);
        file.write_all_at(
            &block[byte_off..byte_off + byte_len],
            rb_offset + byte_off as u64,
        )?;
        if new_rc == 0 && cluster_index > 0 && cluster_index < self.free_cluster_index {
            self.free_cluster_index = cluster_index;
        }
        Ok(new_rc)
    }

    /// Allocates a single free host cluster, sets its refcount to 1 on disk,
    /// and returns its cluster-aligned host byte offset.
    pub(super) fn alloc_cluster(&mut self, file: &File) -> io::Result<u64> {
        let mut c = self.free_cluster_index.max(1);
        loop {
            let Some(host_off) = c.checked_mul(self.cluster_size) else {
                return Err(io::Error::other("qcow2 host cluster offset overflow"));
            };
            if host_off >= QCOW2_MAX_HOST_OFFSET {
                return Err(io::Error::other("qcow2 image exceeded maximum host offset"));
            }
            let rt_idx = (c / self.rb_entries) as usize;
            let rb_idx = (c % self.rb_entries) as usize;

            if rt_idx >= self.table.len() {
                self.grow_table(file, rt_idx)?;
                c = self.free_cluster_index.max(1);
                continue;
            }

            let rb_offset = self.table[rt_idx];
            if rb_offset == 0 {
                return self.alloc_in_new_block(file, rt_idx);
            }

            let order = self.refcount_order;
            let rb_entries_u64 = self.rb_entries;
            let rb_entries = rb_entries_u64 as usize;
            let cluster_size = self.cluster_size;
            let free_idx = {
                let block = self.load_block(file, rb_offset)?;
                (rb_idx..rb_entries).find(|&i| read_entry(block, i, order) == 0)
            };
            if let Some(free_idx) = free_idx {
                let alloc_c = rt_idx as u64 * rb_entries_u64 + free_idx as u64;
                let Some(alloc_off) = alloc_c.checked_mul(cluster_size) else {
                    return Err(io::Error::other("qcow2 host cluster offset overflow"));
                };
                if alloc_off >= QCOW2_MAX_HOST_OFFSET {
                    return Err(io::Error::other("qcow2 image exceeded maximum host offset"));
                }
                if self.overlaps_metadata(alloc_c, 1) {
                    return Err(io::Error::new(
                        ErrorKind::InvalidData,
                        "qcow2 metadata cluster has zero refcount",
                    ));
                }
                let block = self.load_block(file, rb_offset)?;
                let (byte_off, byte_len) = write_entry(block, free_idx, order, 1);
                file.write_all_at(
                    &block[byte_off..byte_off + byte_len],
                    rb_offset + byte_off as u64,
                )?;
                self.free_cluster_index = alloc_c + 1;
                return Ok(alloc_off);
            }

            c = (rt_idx as u64 + 1) * self.rb_entries;
        }
    }

    /// Allocates a new refcount block at `rt_idx` and immediately allocates one
    /// data/metadata cluster from it.
    fn alloc_in_new_block(&mut self, file: &File, rt_idx: usize) -> io::Result<u64> {
        debug_assert_eq!(self.table[rt_idx], 0);
        let block_start = rt_idx as u64 * self.rb_entries;
        let rb_cluster = block_start.max(1);
        let data_cluster = rb_cluster + 1;
        let Some(data_off) = data_cluster.checked_mul(self.cluster_size) else {
            return Err(io::Error::other("qcow2 host cluster offset overflow"));
        };
        if data_off >= QCOW2_MAX_HOST_OFFSET {
            return Err(io::Error::other("qcow2 image exceeded maximum host offset"));
        }
        self.check_data_overlap(rb_cluster, 2)?;

        let rb_offset = rb_cluster << self.cluster_bits;
        let mut block = vec![0u8; self.cluster_size as usize].into_boxed_slice();
        write_entry(
            &mut block,
            (rb_cluster - block_start) as usize,
            self.refcount_order,
            1,
        );
        write_entry(
            &mut block,
            (data_cluster - block_start) as usize,
            self.refcount_order,
            1,
        );
        file.write_all_at(&block, rb_offset)?;
        self.cache.insert(rb_offset, block);

        let entry = Bu64::from(rb_offset);
        file.write_all_at(
            entry.as_bytes(),
            self.table_offset + rt_idx as u64 * size_of::<Bu64>() as u64,
        )?;
        self.table[rt_idx] = rb_offset;
        self.meta_clusters.insert(rb_cluster);
        self.free_cluster_index = data_cluster + 1;
        Ok(data_off)
    }

    /// Relocates and expands the refcount table so it covers at least
    /// `required_rt_idx`, freeing the old refcount table clusters afterward.
    fn grow_table(&mut self, file: &File, required_rt_idx: usize) -> io::Result<()> {
        let entries_per_cluster = (self.cluster_size / size_of::<Bu64>() as u64) as usize;
        let old_rt_entries = self.table.len();
        let old_rt_offset = self.table_offset;
        let old_rt_clusters = self.table_clusters;
        let first_free_cluster = old_rt_entries as u64 * self.rb_entries;

        let min_entries = (required_rt_idx + 1).max(old_rt_entries + 1);
        let mut new_rt_clusters = (old_rt_clusters as u64)
            .saturating_mul(2)
            .max((min_entries as u64).div_ceil(entries_per_cluster as u64));

        let new_rb_count = loop {
            let Some(new_rt_bytes) = new_rt_clusters.checked_mul(self.cluster_size) else {
                return Err(io::Error::other("qcow2 refcount table size overflow"));
            };
            if new_rt_bytes > QCOW2_MAX_REFCOUNT_TABLE_BYTES {
                return Err(io::Error::other(
                    "qcow2 refcount table exceeds maximum size",
                ));
            }
            // `k` refcount blocks must cover `new_rt_clusters + k` clusters.
            let k = new_rt_clusters.div_ceil(self.rb_entries - 1).max(1);
            let needed_entries = old_rt_entries as u64 + k;
            let new_rt_entries = new_rt_clusters * entries_per_cluster as u64;
            if new_rt_entries >= needed_entries {
                break k;
            }
            new_rt_clusters = needed_entries.div_ceil(entries_per_cluster as u64);
        };

        let total_new_clusters = new_rt_clusters + new_rb_count;
        let Some(end_off) =
            (first_free_cluster + total_new_clusters).checked_mul(self.cluster_size)
        else {
            return Err(io::Error::other("qcow2 refcount table offset overflow"));
        };
        if end_off > QCOW2_MAX_HOST_OFFSET {
            return Err(io::Error::other("qcow2 image exceeded maximum host offset"));
        }
        self.check_data_overlap(first_free_cluster, total_new_clusters)?;

        let new_rt_entries = (new_rt_clusters * entries_per_cluster as u64) as usize;
        let mut new_table = vec![0u64; new_rt_entries];
        new_table[..old_rt_entries].copy_from_slice(&self.table);

        // Write the new refcount blocks covering the new refcount table and themselves.
        for i in 0..new_rb_count {
            let rb_cluster = first_free_cluster + new_rt_clusters + i;
            let rb_offset = rb_cluster << self.cluster_bits;
            new_table[old_rt_entries + i as usize] = rb_offset;

            let mut block = vec![0u8; self.cluster_size as usize].into_boxed_slice();
            let block_start = (old_rt_entries as u64 + i) * self.rb_entries;
            let used_end =
                (first_free_cluster + total_new_clusters).min(block_start + self.rb_entries);
            for c in block_start..used_end {
                write_entry(
                    &mut block,
                    (c - block_start) as usize,
                    self.refcount_order,
                    1,
                );
            }
            file.write_all_at(&block, rb_offset)?;
            self.cache.insert(rb_offset, block);
        }

        // Write the new refcount table contiguously starting at `first_free_cluster`.
        let new_rt_offset = first_free_cluster << self.cluster_bits;
        let raw_table: Vec<Bu64> = new_table.iter().copied().map(Bu64::from).collect();
        file.write_all_at(raw_table.as_bytes(), new_rt_offset)?;

        // Update refcount_table_offset and refcount_table_clusters in the header.
        const RT_OFFSET_POS: u64 = offset_of!(Qcow2Hdr, refcount_table_offset) as u64;
        const _: () = assert!(
            offset_of!(Qcow2Hdr, refcount_table_offset) + 8
                == offset_of!(Qcow2Hdr, refcount_table_clusters)
        );
        let mut hdr_patch = [0u8; 12];
        hdr_patch[..8].copy_from_slice(&new_rt_offset.to_be_bytes());
        hdr_patch[8..12].copy_from_slice(&(new_rt_clusters as u32).to_be_bytes());
        file.write_all_at(&hdr_patch, RT_OFFSET_POS)?;

        self.table = new_table;
        self.table_offset = new_rt_offset;
        self.table_clusters = new_rt_clusters as u32;
        for i in 0..new_rb_count {
            self.meta_clusters
                .insert(first_free_cluster + new_rt_clusters + i);
        }
        self.free_cluster_index = first_free_cluster + total_new_clusters;

        // Release old refcount table clusters so they are not leaked.
        let old_first = old_rt_offset >> self.cluster_bits;
        for c in old_first..old_first + old_rt_clusters as u64 {
            self.update_refcount(file, c, -1)?;
        }
        Ok(())
    }
}

pub(super) fn read_entry(block: &[u8], idx: usize, order: u32) -> u64 {
    match order {
        0 => ((block[idx / 8] >> (idx % 8)) & 0x1) as u64,
        1 => ((block[idx / 4] >> ((idx % 4) * 2)) & 0x3) as u64,
        2 => ((block[idx / 2] >> ((idx % 2) * 4)) & 0xf) as u64,
        3 => block[idx] as u64,
        4 => u16::from_be_bytes([block[idx * 2], block[idx * 2 + 1]]) as u64,
        5 => {
            let off = idx * 4;
            u32::from_be_bytes(block[off..off + 4].try_into().unwrap()) as u64
        }
        6 => {
            let off = idx * 8;
            u64::from_be_bytes(block[off..off + 8].try_into().unwrap())
        }
        _ => unreachable!("validated refcount_order {order}"),
    }
}

pub(super) fn write_entry(block: &mut [u8], idx: usize, order: u32, val: u64) -> (usize, usize) {
    match order {
        0 => {
            let off = idx / 8;
            let shift = idx % 8;
            block[off] = (block[off] & !(1 << shift)) | (((val as u8) & 1) << shift);
            (off, 1)
        }
        1 => {
            let off = idx / 4;
            let shift = (idx % 4) * 2;
            block[off] = (block[off] & !(0x3 << shift)) | (((val as u8) & 0x3) << shift);
            (off, 1)
        }
        2 => {
            let off = idx / 2;
            let shift = (idx % 2) * 4;
            block[off] = (block[off] & !(0xf << shift)) | (((val as u8) & 0xf) << shift);
            (off, 1)
        }
        3 => {
            block[idx] = val as u8;
            (idx, 1)
        }
        4 => {
            let off = idx * 2;
            block[off..off + 2].copy_from_slice(&(val as u16).to_be_bytes());
            (off, 2)
        }
        5 => {
            let off = idx * 4;
            block[off..off + 4].copy_from_slice(&(val as u32).to_be_bytes());
            (off, 4)
        }
        6 => {
            let off = idx * 8;
            block[off..off + 8].copy_from_slice(&val.to_be_bytes());
            (off, 8)
        }
        _ => unreachable!("validated refcount_order {order}"),
    }
}
