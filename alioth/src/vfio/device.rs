// Copyright 2024 Google LLC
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

use std::fmt::Debug;
use std::fs::File;
use std::iter::FusedIterator;
use std::mem::size_of;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::fs::FileExt;
use std::sync::Arc;

use libc::_SC_PAGESIZE;
use zerocopy::{FromBytes, FromZeros, IntoBytes};

use crate::errors::BoxTrace;
use crate::mem;
use crate::sync::notifier::Notifier;
use crate::sys::vfio::{
    DeviceFeature, VfioDeviceFeature, VfioDeviceFeatureDmaBuf, VfioDeviceFeatureFlag,
    VfioDeviceInfo, VfioInfoCapHeader, VfioIrqInfo, VfioIrqSet, VfioIrqSetData, VfioIrqSetFlag,
    VfioRegionDmaRange, VfioRegionInfo, VfioRegionInfoCap, VfioRegionInfoCapSparseMmap,
    VfioRegionInfoCaps, VfioRegionInfoFlag, VfioRegionSparseMmapArea, vfio_device_feature,
    vfio_device_get_info, vfio_device_get_irq_info, vfio_device_get_region_info, vfio_device_reset,
    vfio_device_set_irqs,
};
use crate::vfio::{Result, error};

/// Maximum `vfio_region_info` buffer size (including capability chain) accepted
/// from kernel VFIO.
const MAX_REGION_INFO_SIZE: usize = 1 << 20;

/// Returns the host page size in bytes.
pub(crate) fn host_page_size() -> u64 {
    let size = unsafe { libc::sysconf(_SC_PAGESIZE) };
    assert!(size > 0 && (size as u64).is_power_of_two());
    size as u64
}

/// A sub-region of a device region that can be directly `mmap()`ed into host
/// memory.
#[derive(Debug, Clone)]
pub struct RegionMmap {
    /// Offset of the mappable area within the region (BAR).
    pub offset: u64,
    /// Size of the mappable area in bytes.
    pub size: u64,
    /// Offset within `fd` passed to `mmap()`.
    pub fd_offset: u64,
    /// Backing file descriptor, shared when multiple areas reference the same fd.
    pub fd: Arc<File>,
}

/// Metadata and mappable sub-regions of a VFIO device region.
#[derive(Debug)]
pub struct RegionInfo {
    pub info: VfioRegionInfo,
    /// Sorted, non-overlapping mappable sub-regions of this region.
    pub mmaps: Vec<RegionMmap>,
}

/// Iterator over the capability chain in a raw `vfio_region_info` buffer.
///
/// Each item yields the parsed [`VfioInfoCapHeader`] and the slice of `buf`
/// starting at that capability, or an error if an offset is out of bounds,
/// truncated, or moves backwards.
pub(crate) struct RegionCapIter<'a> {
    index: u32,
    buf: &'a [u8],
    offset: usize,
}

impl<'a> RegionCapIter<'a> {
    pub fn new(info: &VfioRegionInfo, buf: &'a [u8]) -> Self {
        let offset = if info.flags.contains(VfioRegionInfoFlag::CAPS) {
            info.cap_offset as usize
        } else {
            0
        };
        Self {
            index: info.index,
            buf,
            offset,
        }
    }
}

impl<'a> Iterator for RegionCapIter<'a> {
    type Item = Result<(VfioInfoCapHeader, &'a [u8])>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.offset == 0 {
            return None;
        }
        let offset = self.offset;
        let min_offset = size_of::<VfioRegionInfo>();
        if offset < min_offset || offset > self.buf.len() {
            self.offset = 0;
            return Some(
                error::RegionCap {
                    index: self.index,
                    detail: "capability offset out of bounds",
                }
                .fail(),
            );
        }
        let cap_bytes = &self.buf[offset..];
        let Ok((hdr, _)) = VfioInfoCapHeader::read_from_prefix(cap_bytes) else {
            self.offset = 0;
            return Some(
                error::RegionCap {
                    index: self.index,
                    detail: "truncated capability header",
                }
                .fail(),
            );
        };
        let next = hdr.next as usize;
        if next != 0 && next < offset + size_of::<VfioInfoCapHeader>() {
            self.offset = 0;
            return Some(
                error::RegionCap {
                    index: self.index,
                    detail: "capability next offset goes backwards",
                }
                .fail(),
            );
        }
        self.offset = next;
        Some(Ok((hdr, cap_bytes)))
    }
}

impl FusedIterator for RegionCapIter<'_> {}

/// Parses a `VFIO_REGION_INFO_CAP_SPARSE_MMAP` capability into validated
/// `(offset, size, fd_offset)` tuples.
///
/// Zero-sized areas are skipped for compatibility with kernel VFIO drivers.
/// Unaligned or out-of-bounds areas fail with an error.
pub(crate) fn parse_sparse_mmap_cap(
    info: &VfioRegionInfo,
    hdr: VfioInfoCapHeader,
    cap_bytes: &[u8],
) -> Result<Vec<(u64, u64, u64)>> {
    if hdr.version != 1 {
        return error::RegionCap {
            index: info.index,
            detail: "unsupported sparse mmap capability version",
        }
        .fail();
    }
    let Ok((cap, rest)) = VfioRegionInfoCapSparseMmap::read_from_prefix(cap_bytes) else {
        return error::RegionCap {
            index: info.index,
            detail: "truncated sparse mmap capability",
        }
        .fail();
    };
    let area_size = size_of::<VfioRegionSparseMmapArea>();
    let Some(areas_len) = (cap.nr_areas as usize).checked_mul(area_size) else {
        return error::RegionCap {
            index: info.index,
            detail: "sparse mmap area count overflow",
        }
        .fail();
    };
    let Some(areas_bytes) = rest.get(..areas_len) else {
        return error::RegionCap {
            index: info.index,
            detail: "sparse mmap areas exceed buffer",
        }
        .fail();
    };

    let page_mask = host_page_size() - 1;
    let mut areas = Vec::with_capacity(cap.nr_areas as usize);
    for chunk in areas_bytes.chunks_exact(area_size) {
        let (area, _) = VfioRegionSparseMmapArea::read_from_prefix(chunk).unwrap();
        if area.size == 0 {
            continue;
        }
        if area
            .offset
            .checked_add(area.size)
            .is_none_or(|end| end > info.size)
        {
            log::error!(
                "vfio: region {}: sparse mmap area ({area:x?}) exceeds region size {:#x}",
                info.index,
                info.size,
            );
            return error::SparseMmapArea {
                index: info.index,
                detail: "exceeds region size",
            }
            .fail();
        }
        let Some(fd_offset) = info
            .offset
            .checked_add(area.offset)
            .filter(|&off| i64::try_from(off).is_ok())
        else {
            log::error!(
                "vfio: region {}: sparse mmap area ({area:x?}) fd_offset overflows i64 (region offset={:#x})",
                info.index,
                info.offset,
            );
            return error::SparseMmapArea {
                index: info.index,
                detail: "fd_offset overflow",
            }
            .fail();
        };
        if (area.offset | area.size | fd_offset) & page_mask != 0 {
            log::error!(
                "vfio: region {}: sparse mmap area ({area:x?}, fd_offset={fd_offset:#x}) is not aligned to page size {:#x}",
                info.index,
                page_mask + 1,
            );
            return error::SparseMmapArea {
                index: info.index,
                detail: "not page-aligned",
            }
            .fail();
        }
        areas.push((area.offset, area.size, fd_offset));
    }
    Ok(areas)
}

/// Sorts `mmaps` by region offset and rejects overlapping areas.
pub(crate) fn sort_and_validate_mmaps(index: u32, mmaps: &mut [RegionMmap]) -> Result<()> {
    mmaps.sort_by_key(|m| m.offset);
    for pair in mmaps.windows(2) {
        let prev_end = pair[0].offset + pair[0].size;
        if prev_end > pair[1].offset {
            log::error!(
                "vfio: region {index}: sparse mmap area (offset={:#x}, size={:#x}) overlaps previous area (offset={:#x}, size={:#x})",
                pair[1].offset,
                pair[1].size,
                pair[0].offset,
                pair[0].size,
            );
            return error::SparseMmapArea {
                index,
                detail: "overlaps another area",
            }
            .fail();
        }
    }
    Ok(())
}

pub(crate) fn build_kernel_region_info(
    info: VfioRegionInfo,
    buf: &[u8],
    fd: &Arc<File>,
) -> Result<RegionInfo> {
    let mut sparse_cap = None;
    for cap in RegionCapIter::new(&info, buf) {
        let (hdr, cap_bytes) = cap?;
        if hdr.id == VfioRegionInfoCap::SPARSE_MMAP.raw() {
            if sparse_cap.is_some() {
                return error::RegionCap {
                    index: info.index,
                    detail: "duplicate sparse mmap capability",
                }
                .fail();
            }
            sparse_cap = Some((hdr, cap_bytes));
        }
    }

    let mmaps = if !info.flags.contains(VfioRegionInfoFlag::MMAP) || info.size == 0 {
        vec![]
    } else if let Some((hdr, cap_bytes)) = sparse_cap {
        let raw_areas = parse_sparse_mmap_cap(&info, hdr, cap_bytes)?;
        if raw_areas.is_empty() {
            vec![]
        } else {
            let mut mmaps: Vec<RegionMmap> = raw_areas
                .into_iter()
                .map(|(offset, size, fd_offset)| RegionMmap {
                    offset,
                    size,
                    fd_offset,
                    fd: fd.clone(),
                })
                .collect();
            sort_and_validate_mmaps(info.index, &mut mmaps)?;
            mmaps
        }
    } else {
        if i64::try_from(info.offset).is_err() {
            log::error!(
                "vfio: region {}: fd_offset {:#x} overflows i64 (size={:#x})",
                info.index,
                info.offset,
                info.size,
            );
            return error::SparseMmapArea {
                index: info.index,
                detail: "fd_offset overflow",
            }
            .fail();
        }
        vec![RegionMmap {
            offset: 0,
            size: info.size,
            fd_offset: info.offset,
            fd: fd.clone(),
        }]
    };

    Ok(RegionInfo { info, mmaps })
}

/// A sub-region of a device region whose accesses the hypervisor can signal
/// with a notifier, instead of exiting to the VMM and forwarding them to the
/// device.
#[derive(Debug)]
pub struct RegionNotifier {
    /// Offset of the sub-region within the region.
    pub offset: u64,
    /// Access size the notifier covers, 0 if any size matches.
    pub size: u8,
    /// Value the access must carry to signal the notifier, if any.
    pub datamatch: Option<u64>,
    /// The notifier, shared since a device may back several sub-regions with
    /// the same file descriptor.
    pub notifier: Arc<Notifier>,
}

pub trait Device: Debug + Send + Sync + 'static {
    fn get_info(&self) -> Result<VfioDeviceInfo>;
    fn get_region_info(&self, index: u32) -> Result<RegionInfo>;
    fn get_irq_info(&self, index: u32) -> Result<VfioIrqInfo>;
    fn reset(&self) -> Result<()>;

    fn set_irq_eventfd(
        &self,
        index: u32,
        start: u32,
        eventfds: &[Option<BorrowedFd<'_>>],
    ) -> Result<()>;

    fn disable_irq(&self, index: u32) -> Result<()>;

    fn read_region(&self, region: &VfioRegionInfo, offset: u64, buf: &mut [u8]) -> Result<()>;
    fn write_region(&self, region: &VfioRegionInfo, offset: u64, buf: &[u8]) -> Result<()>;

    fn get_dma_buf_fd(&self, index: u32, offset: u64, size: usize) -> Result<OwnedFd>;

    /// Returns the sub-regions of region `index` that the VMM should watch
    /// with a notifier rather than emulate.
    ///
    /// Kernel VFIO devices have nothing to offer here: `VFIO_DEVICE_IOEVENTFD`
    /// goes the other way round, it hands an eventfd to the kernel so that it
    /// writes a fixed value to the device when the VMM signals it.
    fn get_region_notifiers(&self, _index: u32) -> Result<Vec<RegionNotifier>> {
        Ok(vec![])
    }

    // Helper methods for single-value read/write
    fn read(&self, region: &VfioRegionInfo, offset: u64, size: u8) -> mem::Result<u64> {
        let mut bytes = [0u8; 8];
        let Some(buf) = bytes.get_mut(0..size as usize) else {
            log::error!(
                "vfio: invalid read: index = {}, offset = {offset:#x}, size = {size:#x}",
                region.index
            );
            return Ok(0);
        };
        self.read_region(region, offset, buf)
            .box_trace(crate::mem::error::Mmio)?;
        Ok(u64::from_ne_bytes(bytes))
    }

    fn write(&self, region: &VfioRegionInfo, offset: u64, size: u8, val: u64) -> mem::Result<()> {
        let bytes = val.to_ne_bytes();
        let Some(buf) = bytes.get(..size as usize) else {
            log::error!(
                "vfio: invalid write: index = {}, offset = {offset:#x}, size = {size:#x}, val = {val:#x}",
                region.index
            );
            return Ok(());
        };
        self.write_region(region, offset, buf)
            .box_trace(crate::mem::error::Mmio)?;
        Ok(())
    }
}

#[derive(Debug)]
#[repr(transparent)]
pub(crate) struct Kdev {
    fd: File,
}

impl AsFd for Kdev {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl Kdev {
    pub fn new(fd: File) -> Self {
        Self { fd }
    }

    pub fn clone_file(self: &Arc<Self>) -> Arc<File> {
        let ptr = Arc::into_raw(Arc::clone(self)).cast::<File>();
        // SAFETY: `Kdev` is `#[repr(transparent)]` over `File` and has no
        // custom `Drop` impl, so both types have identical layout and drop
        // behavior, and `ptr` came from `Arc<Kdev>::into_raw`.
        unsafe { Arc::from_raw(ptr) }
    }
}

impl Kdev {
    pub fn get_info(&self) -> Result<VfioDeviceInfo> {
        let mut info = VfioDeviceInfo {
            argsz: size_of::<VfioDeviceInfo>() as u32,
            ..Default::default()
        };
        unsafe { vfio_device_get_info(&self.fd, &mut info) }?;
        Ok(info)
    }

    pub fn get_region_info(self: &Arc<Self>, index: u32) -> Result<RegionInfo> {
        let min_size = size_of::<VfioRegionInfo>();
        let mut req_size = min_size;
        let mut retried = false;
        let buf = loop {
            let cap_words = (req_size - min_size).div_ceil(size_of::<u64>());
            let Ok(mut buf) = VfioRegionInfoCaps::new_box_zeroed_with_elems(cap_words) else {
                return error::RegionCap {
                    index,
                    detail: "failed to allocate VfioRegionInfoCaps",
                }
                .fail();
            };
            buf.info.argsz = req_size as u32;
            buf.info.index = index;
            unsafe { vfio_device_get_region_info(&self.fd, &mut buf) }?;

            let argsz = buf.info.argsz as usize;
            if argsz < min_size || argsz > MAX_REGION_INFO_SIZE {
                return error::RegionCap {
                    index,
                    detail: "invalid argsz",
                }
                .fail();
            }
            if argsz > req_size {
                if retried {
                    return error::RegionCap {
                        index,
                        detail: "argsz grew on retry",
                    }
                    .fail();
                }
                req_size = argsz;
                retried = true;
                continue;
            }
            break buf;
        };
        build_kernel_region_info(buf.info.clone(), buf.as_bytes(), &self.clone_file())
    }

    pub fn get_irq_info(&self, index: u32) -> Result<VfioIrqInfo> {
        let mut irq_info = VfioIrqInfo {
            argsz: size_of::<VfioIrqInfo>() as u32,
            index,
            ..Default::default()
        };
        unsafe { vfio_device_get_irq_info(&self.fd, &mut irq_info) }?;
        Ok(irq_info)
    }

    pub fn reset(&self) -> Result<()> {
        unsafe { vfio_device_reset(&self.fd) }?;
        Ok(())
    }

    pub fn set_irq_eventfd(
        &self,
        index: u32,
        start: u32,
        eventfds: &[Option<BorrowedFd<'_>>],
    ) -> Result<()> {
        let mut raw_fds = [-1; 2048];
        for (raw_fd, eventfd) in raw_fds.iter_mut().zip(eventfds) {
            *raw_fd = eventfd.map(|fd| fd.as_raw_fd()).unwrap_or(-1);
        }
        let irq_set = VfioIrqSet {
            argsz: (size_of::<VfioIrqSet<0>>() + eventfds.len() * size_of::<i32>()) as u32,
            flags: VfioIrqSetFlag::DATA_EVENTFD | VfioIrqSetFlag::ACTION_TRIGGER,
            index,
            start,
            count: eventfds.len() as u32,
            data: VfioIrqSetData { eventfds: raw_fds },
        };
        unsafe { vfio_device_set_irqs(&self.fd, &irq_set) }?;
        Ok(())
    }

    pub fn disable_irq(&self, index: u32) -> Result<()> {
        let irq_set = VfioIrqSet {
            argsz: size_of::<VfioIrqSet<0>>() as u32,
            flags: VfioIrqSetFlag::DATA_NONE | VfioIrqSetFlag::ACTION_TRIGGER,
            index,
            start: 0,
            count: 0,
            data: VfioIrqSetData { eventfds: [] },
        };
        unsafe { vfio_device_set_irqs(&self.fd, &irq_set) }?;
        Ok(())
    }

    pub fn read_region(&self, region: &VfioRegionInfo, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.fd.read_exact_at(buf, region.offset + offset)?;
        Ok(())
    }

    pub fn write_region(&self, region: &VfioRegionInfo, offset: u64, buf: &[u8]) -> Result<()> {
        self.fd.write_all_at(buf, region.offset + offset)?;
        Ok(())
    }

    pub fn get_dma_buf_fd(&self, index: u32, offset: u64, size: usize) -> Result<OwnedFd> {
        let req = VfioDeviceFeature {
            argsz: size_of::<VfioDeviceFeature<VfioDeviceFeatureDmaBuf<1>>>() as u32,
            flags: VfioDeviceFeatureFlag::new(DeviceFeature::DMA_BUF, true, false, false),
            data: VfioDeviceFeatureDmaBuf {
                region_index: index,
                open_flags: (libc::O_RDWR | libc::O_CLOEXEC) as u32,
                flags: 0,
                nr_ranges: 1,
                dma_ranges: [VfioRegionDmaRange {
                    offset,
                    length: size as u64,
                }],
            },
        };
        let fd = unsafe { vfio_device_feature(&self.fd, &req) }?;
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

#[cfg(test)]
#[path = "device_test.rs"]
pub(crate) mod tests;
