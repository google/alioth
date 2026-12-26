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

use std::cmp::{max, min};
use std::collections::HashSet;
use std::fs::File;
use std::mem::size_of;
use std::ops::Range;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, OnceLock, Weak};

use libc::{PROT_READ, PROT_WRITE};
use parking_lot::{Mutex, RwLock};
use zerocopy::{FromBytes, IntoBytes};

use crate::device::Pause;
use crate::errors::BoxTrace;
use crate::hv::{IrqFd, MsiSender, NotifierRegistry};
use crate::mem::emulated::{Action, Mmio, MmioBus};
use crate::mem::mapped::ArcMemPages;
use crate::mem::{IoRegion, MemRange, MemRegion, MemRegionCallback, MemRegionEntry, MemRegionType};
use crate::pci::cap::{
    MsiCapHdr, MsiCapMmio, MsixCap, MsixCapMmio, MsixTableEntry, MsixTableMmio, MsixTableMmioEntry,
    NullCap, PciCap, PciCapHdr, PciCapId, PcieExtCapHdr, PcieExtCapId,
};
use crate::pci::config::{
    BAR_IO, BAR_MEM_MASK, Command, CommonHeader, ConfigHeader, DeviceHeader, EmulatedHeader,
    HeaderType, PciConfig, PciConfigArea, Status,
};
use crate::pci::{self, Pci, PciBar};
use crate::sys::vfio::{
    VfioDeviceInfoFlag, VfioPciIrq, VfioPciRegion, VfioRegionInfo, VfioRegionInfoFlag,
};
use crate::vfio::device::{Device, RegionInfo, RegionMmap, RegionNotifier};
use crate::vfio::{PciConfigMaskSpec, PciConfigMirrorSpec, Result, VfioPciSpec, error};
use crate::{align_down, align_up, mem, sys};

const PCI_CONFIG_HEADER_LEN: usize = 0x40;
const PCIE_EXT_CAP_START: usize = 0x100;
const PCIE_CONFIG_LEN: usize = 0x1000;
const MAX_MSIX_VECTORS: u16 = 2048;

fn round_up_range(range: &Range<u64>, page_shift: u32, max_end: u64) -> Range<u64> {
    if range.is_empty() {
        return 0..0;
    }
    let start = align_down!(range.start, page_shift).min(max_end);
    let end = align_up!(range.end, page_shift).min(max_end);
    if start < end { start..end } else { 0..0 }
}

fn ranges_overlap(a: &Range<u64>, b: &Range<u64>) -> bool {
    !a.is_empty() && !b.is_empty() && a.start < b.end && b.start < a.end
}

fn create_mapped_bar_pages(
    fd: Arc<File>,
    region_flags: VfioRegionInfoFlag,
    offset: u64,
    size: usize,
    dma_buf: Option<OwnedFd>,
) -> Result<(ArcMemPages, Option<OwnedFd>)> {
    let mut prot = 0;
    if region_flags.contains(VfioRegionInfoFlag::READ) {
        prot |= PROT_READ;
    }
    if region_flags.contains(VfioRegionInfoFlag::WRITE) {
        prot |= PROT_WRITE;
    }
    let mapped_pages = ArcMemPages::from_file(fd, offset as i64, size, prot)?;
    Ok((mapped_pages, dma_buf))
}

fn create_dev_mem_range<D>(
    dev: &VfioDev<D>,
    region_info: &VfioRegionInfo,
    slice: RegionMmap,
) -> Result<MemRange>
where
    D: Device,
{
    let size = slice.size as usize;
    let dma_buf = match dev
        .dev
        .get_dma_buf_fd(region_info.index, slice.offset, size)
    {
        Ok(fd) => Some(fd),
        Err(e) => {
            log::warn!("{}: failed to get dma buf fd: {e:?}", dev.name);
            None
        }
    };
    let (pages, dma_buf) =
        create_mapped_bar_pages(slice.fd, region_info.flags, slice.fd_offset, size, dma_buf)?;
    Ok(MemRange::DevMem { pages, dma_buf })
}

fn create_emulated_range<D>(
    dev: Arc<VfioDev<D>>,
    region_info: Arc<VfioRegionInfo>,
    offset: u64,
    size: u64,
) -> MemRange
where
    D: Device,
{
    let pth = PthBarRegion {
        cdev: dev,
        size: size as usize,
        offset,
        region: region_info,
    };
    MemRange::Emulated(Arc::new(pth))
}

fn normalize_excluded_ranges<'a>(
    raw_ranges: impl IntoIterator<Item = &'a Range<u64>>,
    region_size: u64,
) -> Vec<Range<u64>> {
    let page_shift = sys::host_page_size().trailing_zeros();
    let mut ranges: Vec<Range<u64>> = raw_ranges
        .into_iter()
        .map(|r| round_up_range(r, page_shift, region_size))
        .filter(|r| !r.is_empty())
        .collect();
    ranges.sort_by_key(|r| r.start);
    let mut merged: Vec<Range<u64>> = Vec::with_capacity(ranges.len());
    for range in ranges {
        if let Some(last) = merged.last_mut()
            && range.start <= last.end
        {
            last.end = max(last.end, range.end);
        } else {
            merged.push(range);
        }
    }
    merged
}

enum BarSlice {
    DevMem(RegionMmap),
    Trapped(Range<u64>),
}

impl BarSlice {
    fn start(&self) -> u64 {
        match self {
            BarSlice::DevMem(m) => m.offset,
            BarSlice::Trapped(r) => r.start,
        }
    }
}

fn split_bar_ranges(mmaps: Vec<RegionMmap>, excluded: Vec<Range<u64>>) -> Vec<BarSlice> {
    let mut slices = Vec::with_capacity(mmaps.len() + excluded.len());
    for m in mmaps {
        let mut cur_off = m.offset;
        let cur_end = m.offset + m.size;
        let mut cur_fd_off = m.fd_offset;
        for ex in &excluded {
            if ex.end <= cur_off {
                continue;
            }
            if ex.start >= cur_end {
                break;
            }
            if ex.start > cur_off {
                slices.push(BarSlice::DevMem(RegionMmap {
                    offset: cur_off,
                    size: ex.start - cur_off,
                    fd_offset: cur_fd_off,
                    fd: m.fd.clone(),
                }));
            }
            if ex.end >= cur_end {
                cur_off = cur_end;
                break;
            }
            cur_fd_off += ex.end - cur_off;
            cur_off = ex.end;
        }
        if cur_off < cur_end {
            slices.push(BarSlice::DevMem(RegionMmap {
                offset: cur_off,
                size: cur_end - cur_off,
                fd_offset: cur_fd_off,
                fd: m.fd,
            }));
        }
    }
    slices.extend(excluded.into_iter().map(BarSlice::Trapped));
    slices.sort_by_key(BarSlice::start);
    slices
}

type ConfigRef<D> = OnceLock<Weak<PciPthConfig<D>>>;

#[derive(Debug)]
struct ConfigMirror<D> {
    range: Range<u64>,
    config: Arc<ConfigRef<D>>,
}

impl<D> Clone for ConfigMirror<D> {
    fn clone(&self) -> Self {
        ConfigMirror {
            range: self.range.clone(),
            config: self.config.clone(),
        }
    }
}

fn create_splitted_bar_region<I, M, D>(
    dev: Arc<VfioDev<D>>,
    region_info: RegionInfo,
    table_range: Range<u64>,
    pba_range: Range<u64>,
    config_mirrors: Vec<ConfigMirror<D>>,
    msix_table: Arc<MsixTableMmio<I>>,
    msi_sender: Arc<M>,
) -> Result<MemRegion>
where
    I: IrqFd,
    M: MsiSender<IrqFd = I>,
    D: Device,
{
    let info = Arc::new(region_info.info);
    let raw_ranges = [&table_range, &pba_range]
        .into_iter()
        .chain(config_mirrors.iter().map(|mirror| &mirror.range));
    let excluded = normalize_excluded_ranges(raw_ranges, info.size);
    let slices = split_bar_ranges(region_info.mmaps, excluded);
    if !slices.iter().any(|s| matches!(s, BarSlice::DevMem(_))) {
        log::warn!("{}: region {} is not mappable", dev.name, info.index);
    }

    let mut region = MemRegion {
        callbacks: Mutex::new(vec![]),
        entries: vec![MemRegionEntry {
            size: info.size,
            type_: MemRegionType::Hidden,
        }],
        ranges: vec![],
    };

    let mut pos: u64 = 0;
    for slice in slices {
        let start = slice.start();
        if start > pos {
            region.ranges.push(create_emulated_range(
                dev.clone(),
                info.clone(),
                pos,
                start - pos,
            ));
        }
        match slice {
            BarSlice::Trapped(ex) => {
                let config_mirrors = config_mirrors
                    .iter()
                    .filter(|mirror| ranges_overlap(&mirror.range, &ex))
                    .cloned()
                    .collect();
                region
                    .ranges
                    .push(MemRange::Emulated(Arc::new(TrappedBarMmio {
                        table: msix_table.clone(),
                        table_range: table_range.clone(),
                        msi_sender: msi_sender.clone(),
                        pba: Arc::new([]),
                        pba_range: pba_range.clone(),
                        config_mirrors,
                        cdev: dev.clone(),
                        region: info.clone(),
                        region_start: ex.start,
                        region_size: ex.end - ex.start,
                    })));
                pos = ex.end;
            }
            BarSlice::DevMem(mmap) => {
                let end = mmap.offset + mmap.size;
                region.ranges.push(create_dev_mem_range(&dev, &info, mmap)?);
                pos = end;
            }
        }
    }
    if pos < info.size {
        region.ranges.push(create_emulated_range(
            dev.clone(),
            info.clone(),
            pos,
            info.size - pos,
        ));
    }
    Ok(region)
}

fn create_bar_region<I, M, D>(
    cdev: Arc<VfioDev<D>>,
    region_info: RegionInfo,
    msix_cap: Option<&MsixCap>,
    msix_table: Arc<MsixTableMmio<I>>,
    msi_sender: Arc<M>,
    mirror_specs: &[PciConfigMirrorSpec],
    config: &Arc<ConfigRef<D>>,
) -> Result<MemRegion>
where
    I: IrqFd,
    M: MsiSender<IrqFd = I>,
    D: Device,
{
    let index = region_info.info.index;
    let (table_range, pba_range) = if let Some(msix_cap) = msix_cap {
        let num_msix_entries = msix_cap.control.table_len() as u64 + 1;
        let table_offset = msix_cap.table_offset.offset() as u64;
        let pba_offset = msix_cap.pba_offset.offset() as u64;
        let table_range = if msix_cap.table_offset.bar() == index {
            table_offset..(table_offset + size_of::<MsixTableEntry>() as u64 * num_msix_entries)
        } else {
            0..0
        };
        let pba_range = if msix_cap.pba_offset.bar() == index {
            pba_offset..(pba_offset + (align_up!(num_msix_entries, 6) >> 3))
        } else {
            0..0
        };
        (table_range, pba_range)
    } else {
        (0..0, 0..0)
    };

    let mut config_mirrors: Vec<ConfigMirror<D>> = Vec::with_capacity(mirror_specs.len());
    for &mirror in mirror_specs {
        let Some(end) = mirror
            .start
            .checked_add(u64::from(mirror.size))
            .filter(|&end| end <= region_info.info.size)
        else {
            return error::InvalidConfigMirror {
                mirror,
                detail: "mirror range exceeds BAR size",
            }
            .fail();
        };
        let range = mirror.start..end;
        if ranges_overlap(&range, &table_range) || ranges_overlap(&range, &pba_range) {
            return error::InvalidConfigMirror {
                mirror,
                detail: "mirror range overlaps MSI-X table or PBA",
            }
            .fail();
        }
        if config_mirrors
            .iter()
            .any(|other| ranges_overlap(&range, &other.range))
        {
            return error::InvalidConfigMirror {
                mirror,
                detail: "mirror range overlaps another mirror",
            }
            .fail();
        }
        config_mirrors.push(ConfigMirror {
            range,
            config: config.clone(),
        });
    }

    create_splitted_bar_region(
        cdev,
        region_info,
        table_range,
        pba_range,
        config_mirrors,
        msix_table,
        msi_sender,
    )
}

#[derive(Debug)]
struct VfioDev<D> {
    name: Arc<str>,
    dev: D,
    flags: VfioDeviceInfoFlag,
}

impl<D> VfioDev<D>
where
    D: Device,
{
    fn reset(&self) -> Result<()> {
        if self.flags.contains(VfioDeviceInfoFlag::RESET) {
            self.dev.reset()?;
        }
        Ok(())
    }
}

#[derive(Debug)]
struct PthConfigArea<D> {
    offset: u64, // offset in config space
    region: Arc<VfioRegionInfo>,
    size: u64,
    dev: Arc<VfioDev<D>>,
}

impl<D> Mmio for PthConfigArea<D>
where
    D: Device,
{
    fn size(&self) -> u64 {
        self.size
    }

    fn read(&self, offset: u64, size: u8) -> mem::Result<u64> {
        self.dev.dev.read(&self.region, self.offset + offset, size)
    }

    fn write(&self, offset: u64, size: u8, val: u64) -> mem::Result<Action> {
        self.dev
            .dev
            .write(&self.region, self.offset + offset, size, val)?;
        Ok(Action::None)
    }
}

impl<D> PciConfigArea for PthConfigArea<D>
where
    D: Device,
{
    fn reset(&self) -> pci::Result<()> {
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfigBytePolicy {
    Passthrough,
    ReadOnly,
    Zero,
    Fixed(u8),
}

#[derive(Debug)]
struct MaskedConfigArea<D> {
    offset: u64,
    region: Arc<VfioRegionInfo>,
    dev: Arc<VfioDev<D>>,
    policies: Box<[ConfigBytePolicy]>,
}

impl<D> Mmio for MaskedConfigArea<D>
where
    D: Device,
{
    fn size(&self) -> u64 {
        self.policies.len() as u64
    }

    fn read(&self, offset: u64, size: u8) -> mem::Result<u64> {
        let len = usize::from(size);
        let Ok(start) = usize::try_from(offset) else {
            return Ok(0);
        };
        if len == 0 || len > size_of::<u64>() {
            return Ok(0);
        }
        let Some(slice) = start
            .checked_add(len)
            .and_then(|end| self.policies.get(start..end))
        else {
            log::warn!(
                "{}: ignoring out-of-bounds config read at {:#x}, size={size}",
                self.dev.name,
                self.offset + offset
            );
            return Ok(0);
        };
        let mut bytes = [0u8; size_of::<u64>()];
        let mut i = 0;
        while i < len {
            match slice[i] {
                ConfigBytePolicy::Zero => {
                    i += 1;
                }
                ConfigBytePolicy::Fixed(b) => {
                    bytes[i] = b;
                    i += 1;
                }
                ConfigBytePolicy::Passthrough | ConfigBytePolicy::ReadOnly => {
                    let run_start = i;
                    while i < len
                        && matches!(
                            slice[i],
                            ConfigBytePolicy::Passthrough | ConfigBytePolicy::ReadOnly
                        )
                    {
                        i += 1;
                    }
                    self.dev
                        .dev
                        .read_region(
                            &self.region,
                            self.offset + offset + run_start as u64,
                            &mut bytes[run_start..i],
                        )
                        .box_trace(mem::error::Mmio)?;
                }
            }
        }
        Ok(u64::from_le_bytes(bytes))
    }

    fn write(&self, offset: u64, size: u8, val: u64) -> mem::Result<Action> {
        let len = usize::from(size);
        let Ok(start) = usize::try_from(offset) else {
            return Ok(Action::None);
        };
        if len == 0 || len > size_of::<u64>() {
            return Ok(Action::None);
        }
        let Some(slice) = start
            .checked_add(len)
            .and_then(|end| self.policies.get(start..end))
        else {
            log::warn!(
                "{}: ignoring out-of-bounds config write at {:#x}, size={size}, val={val:#x}",
                self.dev.name,
                self.offset + offset
            );
            return Ok(Action::None);
        };
        let bytes = val.to_le_bytes();
        let mut i = 0;
        while i < len {
            if slice[i] != ConfigBytePolicy::Passthrough {
                i += 1;
                continue;
            }
            let run_start = i;
            while i < len && slice[i] == ConfigBytePolicy::Passthrough {
                i += 1;
            }
            self.dev
                .dev
                .write_region(
                    &self.region,
                    self.offset + offset + run_start as u64,
                    &bytes[run_start..i],
                )
                .box_trace(mem::error::Mmio)?;
        }
        Ok(Action::None)
    }
}

impl<D> PciConfigArea for MaskedConfigArea<D>
where
    D: Device,
{
    fn reset(&self) -> pci::Result<()> {
        Ok(())
    }
}

/// A capability in the capability list of a device.
#[derive(Debug, Clone, Copy)]
struct StdCap {
    offset: usize,
    id: PciCapId,
    next: u8,
}

/// Returns the capabilities of a device in the order of its capability list.
fn walk_std_caps(name: &str, buf: &[u8], cap_ptr: u8) -> Vec<StdCap> {
    let mut caps = Vec::new();
    let mut seen = [false; 256];
    // The bottom two bits of a capability pointer are reserved.
    let mut offset = usize::from(cap_ptr & !0b11);
    while offset != 0 {
        if seen[offset] {
            log::error!("{name}: cyclic capability list at offset {offset:#x}");
            break;
        }
        seen[offset] = true;
        let Some(cap_buf) = buf.get(offset..) else {
            log::error!("{name}: invalid cap offset: {offset:#x}");
            break;
        };
        let Ok((hdr, _)) = PciCapHdr::ref_from_prefix(cap_buf) else {
            log::error!("{name}: invalid cap header at offset: {offset:#x}");
            break;
        };
        caps.push(StdCap {
            offset,
            id: hdr.id,
            next: hdr.next,
        });
        offset = usize::from(hdr.next & !0b11);
    }
    caps
}

/// A capability in the PCIe extended capability list of a device.
#[derive(Debug, Clone, Copy)]
struct ExtCap {
    offset: usize,
    hdr: PcieExtCapHdr,
}

/// Returns the PCIe extended capabilities of a device in the order of its
/// extended capability list.
fn walk_ext_caps(buf: &[u8]) -> Vec<ExtCap> {
    let mut caps = Vec::new();
    if buf.len() < PCIE_CONFIG_LEN {
        return caps;
    }
    let mut seen: HashSet<usize> = HashSet::new();
    let mut offset = PCIE_EXT_CAP_START;
    while offset >= PCIE_EXT_CAP_START
        && offset + 4 <= PCIE_CONFIG_LEN
        && caps.len() < 128
        && seen.insert(offset)
    {
        let Ok((hdr, _)) = PcieExtCapHdr::read_from_prefix(&buf[offset..]) else {
            break;
        };
        let raw = hdr.into_bits();
        if raw == 0 || raw == u32::MAX {
            break;
        }
        caps.push(ExtCap { offset, hdr });
        // The bottom two bits of a next capability offset are reserved.
        offset = usize::from(hdr.next() & !0b11);
    }
    caps
}

/// Returns the size of a capability, or `None` if it is unknown.
fn std_cap_size(id: PciCapId, cap_buf: &[u8]) -> Option<usize> {
    match id {
        PciCapId::PM | PciCapId::VPD => Some(8),
        PciCapId::MSI => MsiCapHdr::read_from_prefix(cap_buf)
            .ok()
            .map(|(hdr, _)| hdr.control.cap_size() as usize),
        PciCapId::VENDOR => cap_buf
            .get(2)
            .copied()
            .map(usize::from)
            .filter(|&len| len >= 3),
        PciCapId::MSIX => Some(size_of::<MsixCap>()),
        PciCapId::AF => Some(6),
        _ => None,
    }
}

/// Returns the size of a PCIe extended capability, or `None` if it is unknown.
fn pcie_ext_cap_size(id: PcieExtCapId, cap_buf: &[u8]) -> Option<usize> {
    match id {
        PcieExtCapId::ARI | PcieExtCapId::ATS | PcieExtCapId::PASID => Some(8),
        PcieExtCapId::PRI => Some(0x10),
        PcieExtCapId::SRIOV => Some(0x40),
        PcieExtCapId::REBAR | PcieExtCapId::VF_REBAR => {
            // PCIe Base Spec 7.8.6: Control register at +0x08, bits [7:5] = NumBars (1..=6).
            let num_bars = usize::from((cap_buf.get(8)? >> 5) & 0x7);
            (1..=6).contains(&num_bars).then_some(4 + 8 * num_bars)
        }
        _ => None,
    }
}

fn is_default_hidden_ext_cap(id: PcieExtCapId) -> bool {
    matches!(
        id,
        PcieExtCapId::SRIOV
            | PcieExtCapId::REBAR
            | PcieExtCapId::VF_REBAR
            | PcieExtCapId::ARI
            | PcieExtCapId::PRI
            | PcieExtCapId::ATS
            | PcieExtCapId::PASID
    )
}

/// Zeroes the hidden capability at `start` in the guest's view.
///
/// A capability of unknown size is masked up to the next capability, or up to
/// `limit` if no capability follows it.
fn mask_hidden_cap_range(
    policies: &mut [ConfigBytePolicy],
    start: usize,
    len: Option<usize>,
    sorted_cap_offsets: &[usize],
    limit: usize,
) {
    let next_cap = sorted_cap_offsets
        .iter()
        .copied()
        .find(|&off| off > start)
        .unwrap_or(limit);
    let end = len.map_or(next_cap, |len| min(start.saturating_add(len), next_cap));
    let end = min(end, min(limit, policies.len()));
    if start < end {
        policies[start..end].fill(ConfigBytePolicy::Zero);
    }
}

/// Hides the capabilities whose IDs are in `hide_caps` from the guest.
///
/// Returns the capabilities that stay visible, linked to each other.
fn filter_std_caps(
    name: &str,
    buf: &[u8],
    caps: Vec<StdCap>,
    hide_caps: &[u8],
    header: &mut DeviceHeader,
    policies: &mut [ConfigBytePolicy],
) -> Vec<StdCap> {
    let is_hidden = |cap: &StdCap| hide_caps.contains(&cap.id.raw());
    if !caps.iter().any(is_hidden) {
        return caps;
    }

    let mut all_std_offsets: Vec<usize> = caps.iter().map(|c| c.offset).collect();
    all_std_offsets.sort_unstable();

    let mut kept = Vec::with_capacity(caps.len());
    for cap in caps {
        if is_hidden(&cap) {
            let len = std_cap_size(cap.id, &buf[cap.offset..]);
            log::debug!(
                "{name}: hiding PCI cap {:?} at {:#x} (len={len:?})",
                cap.id,
                cap.offset,
            );
            mask_hidden_cap_range(
                policies,
                cap.offset,
                len,
                &all_std_offsets,
                PCIE_EXT_CAP_START,
            );
        } else {
            kept.push(cap);
        }
    }

    header.capability_pointer = kept.first().map_or(0, |cap| cap.offset as u8);
    if kept.is_empty() {
        header.common.status.remove(Status::CAP);
    }
    for i in 0..kept.len() {
        let new_next = kept.get(i + 1).map_or(0u8, |next| next.offset as u8);
        let cap = &mut kept[i];
        if new_next != cap.next {
            policies[cap.offset + 1] = ConfigBytePolicy::Fixed(new_next);
            cap.next = new_next;
        }
    }
    kept
}

/// Hides the PCIe extended capabilities that are neither emulated nor safe to
/// pass through, and those whose IDs are in `hide_ext_caps`, from the guest.
fn filter_ext_caps(
    name: &str,
    buf: &[u8],
    hide_ext_caps: &[u16],
    policies: &mut [ConfigBytePolicy],
) {
    let ext_caps = walk_ext_caps(buf);
    let mut all_ext_offsets: Vec<usize> = ext_caps.iter().map(|c| c.offset).collect();
    all_ext_offsets.sort_unstable();

    let mut kept_ext: Vec<ExtCap> = Vec::with_capacity(ext_caps.len());
    for node in ext_caps {
        let id = node.hdr.id();
        if hide_ext_caps.contains(&id.raw()) || is_default_hidden_ext_cap(id) {
            let len = pcie_ext_cap_size(id, &buf[node.offset..]);
            log::debug!(
                "{name}: hiding PCIe ext cap {id:?} at {:#x} (len={len:?})",
                node.offset,
            );
            mask_hidden_cap_range(
                policies,
                node.offset,
                len,
                &all_ext_offsets,
                PCIE_CONFIG_LEN,
            );
        } else {
            kept_ext.push(node);
        }
    }

    if let Some(first) = kept_ext.first()
        && first.offset != PCIE_EXT_CAP_START
    {
        let null_hdr = PcieExtCapHdr::from_fields(PcieExtCapId::NULL, 0, first.offset as u16);
        for (dst, byte) in policies[PCIE_EXT_CAP_START..PCIE_EXT_CAP_START + 4]
            .iter_mut()
            .zip(null_hdr.into_bits().to_le_bytes())
        {
            *dst = ConfigBytePolicy::Fixed(byte);
        }
    }

    for i in 0..kept_ext.len() {
        let new_next = kept_ext.get(i + 1).map_or(0u16, |next| next.offset as u16);
        let node = &kept_ext[i];
        if new_next != node.hdr.next() {
            let mut patched = node.hdr;
            patched.set_next(new_next);
            for (dst, byte) in policies[node.offset..node.offset + 4]
                .iter_mut()
                .zip(patched.into_bits().to_le_bytes())
            {
                *dst = ConfigBytePolicy::Fixed(byte);
            }
        }
    }
}

fn apply_config_masks(
    masks: &[PciConfigMaskSpec],
    config_size: u64,
    emulated_caps: &[(u64, Box<dyn PciConfigArea>)],
    policies: &mut [ConfigBytePolicy],
) -> Result<()> {
    for &mask in masks {
        if usize::from(mask.start) < PCI_CONFIG_HEADER_LEN {
            return error::InvalidConfigMask {
                mask,
                detail: "mask start must be >= 0x40",
            }
            .fail();
        }
        if mask.size == 0 {
            return error::InvalidConfigMask {
                mask,
                detail: "mask size must be non-zero",
            }
            .fail();
        }
        let end = u64::from(mask.start)
            .checked_add(u64::from(mask.size))
            .filter(|&end| end <= config_size)
            .ok_or_else(|| {
                error::InvalidConfigMask {
                    mask,
                    detail: "mask range exceeds PCI config space size",
                }
                .build()
            })?;
        let range = u64::from(mask.start)..end;
        if emulated_caps
            .iter()
            .any(|(off, cap)| ranges_overlap(&range, &(*off..*off + Mmio::size(&**cap))))
        {
            return error::InvalidConfigMask {
                mask,
                detail: "mask range overlaps emulated capability",
            }
            .fail();
        }
        for policy in &mut policies[usize::from(mask.start)..end as usize] {
            if mask.readonly {
                if *policy == ConfigBytePolicy::Passthrough {
                    *policy = ConfigBytePolicy::ReadOnly;
                }
            } else {
                *policy = ConfigBytePolicy::Zero;
            }
        }
    }
    Ok(())
}

fn push_config_gap<D: Device>(
    extra_areas: &mut MmioBus<Box<dyn PciConfigArea>>,
    dev: &Arc<VfioDev<D>>,
    region: &Arc<VfioRegionInfo>,
    policies: &[ConfigBytePolicy],
    start: u64,
    end: u64,
) -> Result<()> {
    if start >= end {
        return Ok(());
    }
    let slice = &policies[start as usize..end as usize];
    let area: Box<dyn PciConfigArea> = if slice.iter().all(|p| *p == ConfigBytePolicy::Passthrough)
    {
        Box::new(PthConfigArea {
            offset: start,
            size: end - start,
            dev: dev.clone(),
            region: region.clone(),
        })
    } else {
        Box::new(MaskedConfigArea {
            offset: start,
            region: region.clone(),
            dev: dev.clone(),
            policies: slice.into(),
        })
    };
    extra_areas.add(start, area)?;
    Ok(())
}

#[derive(Debug)]
pub struct PciPthConfig<D> {
    header: EmulatedHeader,
    extra: MmioBus<Box<dyn PciConfigArea>>,
    dev: Arc<VfioDev<D>>,
}

impl<D> Mmio for PciPthConfig<D>
where
    D: Device,
{
    fn read(&self, offset: u64, size: u8) -> mem::Result<u64> {
        if offset < self.header.size() {
            Mmio::read(&self.header, offset, size)
        } else {
            self.extra.read(offset, size)
        }
    }

    fn size(&self) -> u64 {
        4096
    }

    fn write(&self, offset: u64, size: u8, val: u64) -> mem::Result<Action> {
        if offset < self.header.size() {
            Mmio::write(&self.header, offset, size, val)
        } else {
            self.extra.write(offset, size, val)
        }
    }
}

impl<D> PciConfig for PciPthConfig<D>
where
    D: Device,
{
    fn get_header(&self) -> &EmulatedHeader {
        &self.header
    }

    fn reset(&self) -> pci::Result<()> {
        self.header.reset()?;
        for (_, area) in self.extra.inner.iter() {
            area.reset()?;
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct PthBarRegion<D> {
    cdev: Arc<VfioDev<D>>,
    size: usize,
    offset: u64,
    region: Arc<VfioRegionInfo>,
}

impl<D> Mmio for PthBarRegion<D>
where
    D: Device,
{
    fn size(&self) -> u64 {
        self.size as u64
    }

    fn read(&self, offset: u64, size: u8) -> mem::Result<u64> {
        let addr = self.offset + offset;
        log::trace!(
            "{}: emulated read at region {}, offset {addr:#x}, size={size}",
            self.cdev.name,
            self.region.index,
        );
        self.cdev.dev.read(&self.region, addr, size)
    }

    fn write(&self, offset: u64, size: u8, val: u64) -> mem::Result<Action> {
        let addr = self.offset + offset;
        log::trace!(
            "{}: emulated write at region {}, offset {addr:#x}, val={val:#x}, size={size}",
            self.cdev.name,
            self.region.index
        );
        self.cdev.dev.write(&self.region, addr, size, val)?;
        Ok(Action::None)
    }
}

/// Registers the notifiers of a device region while its BAR is mapped, so
/// that accesses the device wants to watch never reach the emulation path.
#[derive(Debug)]
struct RegionNotifierCallback<R> {
    name: Arc<str>,
    index: u32,
    registry: R,
    notifiers: Vec<RegionNotifier>,
}

impl<R> MemRegionCallback for RegionNotifierCallback<R>
where
    R: NotifierRegistry,
{
    fn mapped(&self, addr: u64) -> mem::Result<()> {
        for n in &self.notifiers {
            let gpa = addr + n.offset;
            self.registry
                .register(&n.notifier, gpa, n.size, n.datamatch)?;
            log::info!(
                "{}: BAR {}: notifier registered at {gpa:#x}",
                self.name,
                self.index
            );
        }
        Ok(())
    }

    fn unmapped(&self, addr: u64) -> mem::Result<()> {
        for n in &self.notifiers {
            let gpa = addr + n.offset;
            self.registry
                .deregister(&n.notifier, gpa, n.size, n.datamatch)?;
            log::info!(
                "{}: BAR {}: notifier de-registered from {gpa:#x}",
                self.name,
                self.index
            );
        }
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct VfioPciDevOptions {
    pub pci: VfioPciSpec,
}

#[derive(Debug)]
pub struct VfioPciDev<M, D>
where
    M: MsiSender,
{
    config: Arc<PciPthConfig<D>>,
    msix_table: Arc<MsixTableMmio<M::IrqFd>>,
}

impl<M, D> Pause for VfioPciDev<M, D>
where
    M: MsiSender,
    D: Device,
{
}

impl<M, D> Pci for VfioPciDev<M, D>
where
    D: Device,
    M: MsiSender,
{
    fn name(&self) -> &str {
        &self.config.dev.name
    }

    fn config(&self) -> &dyn PciConfig {
        &*self.config
    }

    fn reset(&self) -> pci::Result<()> {
        let ret = VfioPciDev::reset(self);
        ret.box_trace(pci::error::Reset)?;
        Ok(())
    }
}

impl<M, D> VfioPciDev<M, D>
where
    M: MsiSender,
    D: Device,
{
    pub fn new<R>(
        name: Arc<str>,
        dev: D,
        msi_sender: M,
        notifier_reg: Option<R>,
        opts: VfioPciDevOptions,
    ) -> Result<VfioPciDev<M, D>>
    where
        R: NotifierRegistry,
    {
        let flags = dev.get_info()?.flags;

        let cdev = Arc::new(VfioDev { dev, name, flags });

        let msi_sender = Arc::new(msi_sender);

        let region_config = Arc::new(cdev.dev.get_region_info(VfioPciRegion::CONFIG.raw())?.info);

        let config_mirrors = opts.pci.config_mirrors;
        for &mirror in &config_mirrors {
            let detail = if mirror.bar >= 6 {
                "BAR index must be 0..6"
            } else if mirror.size == 0 {
                "mirror size must be non-zero"
            } else if u64::from(mirror.size) > region_config.size {
                "mirror size exceeds PCI config space size"
            } else {
                continue;
            };
            return error::InvalidConfigMirror { mirror, detail }.fail();
        }

        if let Some(count) = opts.pci.max_msix_vectors
            && (count == 0 || count > MAX_MSIX_VECTORS)
        {
            return error::InvalidMaxMsixVectors { count }.fail();
        }

        let pci_command = Command::IO | Command::MEM | Command::BUS_MASTER | Command::INTX_DISABLE;
        cdev.dev.write(
            &region_config,
            CommonHeader::OFFSET_COMMAND as u64,
            CommonHeader::SIZE_COMMAND as u8,
            pci_command.bits() as _,
        )?;

        let mut buf = vec![0u32; region_config.size as usize >> 2];
        let buf = buf.as_mut_bytes();
        cdev.dev.read_region(&region_config, 0, buf)?;

        let (mut dev_header, _) = DeviceHeader::read_from_prefix(buf).unwrap();
        let header_type = dev_header.common.header_type.raw() & !(1 << 7);
        if header_type != HeaderType::DEVICE.raw() {
            return error::NotSupportedHeader { ty: header_type }.fail();
        }
        dev_header.common.header_type = HeaderType::DEVICE;
        dev_header.intx_pin = 0;
        dev_header.intx_line = 0;
        dev_header.expansion_rom = 0;
        dev_header.common.command = Command::empty();

        let mut policies = vec![ConfigBytePolicy::Passthrough; region_config.size as usize];
        let mut emulated_caps: Vec<(u64, Box<dyn PciConfigArea>)> = vec![];

        let std_caps = if dev_header.common.status.contains(Status::CAP) {
            walk_std_caps(&cdev.name, buf, dev_header.capability_pointer)
        } else {
            Vec::new()
        };
        // The hardware MSI-X table and PBA stay trapped in the BARs even if
        // MSI-X is capped or hidden from the guest.
        let hw_msix_cap = std_caps
            .iter()
            .rfind(|cap| cap.id == PciCapId::MSIX)
            .and_then(|cap| MsixCap::read_from_prefix(&buf[cap.offset..]).ok())
            .map(|(cap, _)| cap);
        let std_caps = filter_std_caps(
            &cdev.name,
            buf,
            std_caps,
            &opts.pci.hide_caps,
            &mut dev_header,
            &mut policies,
        );

        let mut msix_info: Option<(usize, MsixCap)> = None;
        let mut msi_info: Option<(usize, MsiCapHdr)> = None;
        for cap in &std_caps {
            let cap_buf = &buf[cap.offset..];
            if cap.id == PciCapId::MSIX {
                if let Ok((mut c, _)) = MsixCap::read_from_prefix(cap_buf) {
                    c.header.next = cap.next;
                    c.control.set_enabled(false);
                    c.control.set_masked(false);
                    if let Some(max_vectors) = opts.pci.max_msix_vectors {
                        let hw_count = c.control.table_len() + 1;
                        let guest_count = min(hw_count, max_vectors);
                        c.control.set_table_len(guest_count - 1);
                    }
                    msix_info = Some((cap.offset, c));
                } else {
                    log::error!(
                        "{}: MSIX capability is at an invalid offset: {:#x}",
                        cdev.name,
                        cap.offset
                    );
                }
            } else if cap.id == PciCapId::MSI {
                if let Ok((mut c, _)) = MsiCapHdr::read_from_prefix(cap_buf) {
                    log::info!("{}: MSI cap header: {c:#x?}", cdev.name);
                    c.header.next = cap.next;
                    c.control.set_enable(false);
                    c.control.set_ext_msg_data_cap(true);
                    let multi_msg_cap = min(5, c.control.multi_msg_cap());
                    c.control.set_multi_msg_cap(multi_msg_cap);
                    msi_info = Some((cap.offset, c));
                } else {
                    log::error!(
                        "{}: MSI capability is at an invalid offset: {:#x}",
                        cdev.name,
                        cap.offset
                    );
                }
            }
        }

        let mut guest_msix_count = 0u16;
        if let Some((offset, cap)) = msix_info {
            guest_msix_count = cap.control.table_len() + 1;
            let msix_cap_mmio = MsixCapMmio::new(cap);
            emulated_caps.push((offset as u64, Box::new(msix_cap_mmio)));
            if let Some((offset, hdr)) = msi_info {
                let null_cap = NullCap {
                    size: hdr.control.cap_size(),
                    next: hdr.header.next,
                };
                emulated_caps.push((offset as u64, Box::new(null_cap)));
            }
        } else if let Some((offset, hdr)) = msi_info {
            let count = 1 << hdr.control.multi_msg_cap();
            let irqfds = (0..count)
                .map(|_| msi_sender.create_irqfd())
                .collect::<Result<Box<_>, _>>()?;

            let mut eventfds = vec![];
            for irqfd in &irqfds {
                eventfds.push(Some(irqfd.as_fd()));
            }
            cdev.dev
                .set_irq_eventfd(VfioPciIrq::MSI.raw(), 0, &eventfds)?;

            let mut msi_cap_mmio = MsiCapMmio::new(hdr.control, irqfds);
            msi_cap_mmio.set_next(hdr.header.next);
            emulated_caps.push((offset as u64, Box::new(msi_cap_mmio)));
        }

        filter_ext_caps(&cdev.name, buf, &opts.pci.hide_ext_caps, &mut policies);

        apply_config_masks(
            &opts.pci.config_masks,
            region_config.size,
            &emulated_caps,
            &mut policies,
        )?;

        let mut extra_areas: MmioBus<Box<dyn PciConfigArea>> = MmioBus::new();
        emulated_caps.sort_by_key(|(offset, _)| *offset);
        let mut area_end = PCI_CONFIG_HEADER_LEN as u64;
        for (offset, cap) in emulated_caps {
            push_config_gap(
                &mut extra_areas,
                &cdev,
                &region_config,
                &policies,
                area_end,
                offset,
            )?;
            area_end = offset + Mmio::size(&*cap);
            extra_areas.add(offset, cap)?;
        }
        push_config_gap(
            &mut extra_areas,
            &cdev,
            &region_config,
            &policies,
            area_end,
            region_config.size,
        )?;

        cdev.reset()?;

        let msix_entries = RwLock::new(
            (0..guest_msix_count)
                .map(|_| MsixTableMmioEntry::Entry(MsixTableEntry::default()))
                .collect(),
        );

        let msix_table = Arc::new(MsixTableMmio {
            entries: msix_entries,
        });

        let mut bars = [const { PciBar::Empty }; 6];
        let bar_vals = dev_header.bars;
        dev_header.bars = [0; 6];
        let config_ref = Arc::new(OnceLock::new());

        for index in VfioPciRegion::BAR0.raw()..=VfioPciRegion::BAR5.raw() {
            let region_info = cdev.dev.get_region_info(index)?;
            let region_size = region_info.info.size;
            let bar_mirrors: Vec<_> = config_mirrors
                .iter()
                .filter(|mirror| u32::from(mirror.bar) == index)
                .copied()
                .collect();
            if region_size == 0 {
                if let Some(&mirror) = bar_mirrors.first() {
                    return error::InvalidConfigMirror {
                        mirror,
                        detail: "target BAR is empty",
                    }
                    .fail();
                }
                continue;
            }
            let bar_val = bar_vals[index as usize];
            let is_io = bar_val & BAR_IO == BAR_IO;
            let mut notifiers = match &notifier_reg {
                Some(_) => cdev.dev.get_region_notifiers(index)?,
                None => vec![],
            };
            if is_io {
                if let Some(&mirror) = bar_mirrors.first() {
                    return error::InvalidConfigMirror {
                        mirror,
                        detail: "target BAR is a port IO BAR",
                    }
                    .fail();
                }
                if !region_info.mmaps.is_empty() {
                    log::warn!(
                        "{}: BAR {index}: ignoring {} mmap areas of a port IO BAR",
                        cdev.name,
                        region_info.mmaps.len()
                    );
                }
                if !notifiers.is_empty() {
                    // A notifier of a port IO BAR would need
                    // KVM_IOEVENTFD_FLAG_PIO, which crate::hv cannot express.
                    log::warn!(
                        "{}: BAR {index}: ignoring {} notifiers of a port IO BAR",
                        cdev.name,
                        notifiers.len()
                    );
                }
                let pth = PthBarRegion {
                    cdev: cdev.clone(),
                    size: region_size as usize,
                    offset: 0,
                    region: Arc::new(region_info.info),
                };
                dev_header.bars[index as usize] = BAR_IO;
                bars[index as usize] = PciBar::Io(Arc::new(IoRegion::new(Arc::new(pth))));
                continue;
            }
            let mut region = create_bar_region(
                cdev.clone(),
                region_info,
                hw_msix_cap.as_ref(),
                msix_table.clone(),
                msi_sender.clone(),
                &bar_mirrors,
                &config_ref,
            )?;
            if let Some(registry) = &notifier_reg
                && !notifiers.is_empty()
            {
                // The device is not trusted to stay within its own region.
                notifiers.retain(|n| {
                    let within = n
                        .offset
                        .checked_add(max(n.size, 1) as u64)
                        .is_some_and(|end| end <= region_size);
                    if !within {
                        log::error!(
                            "{}: BAR {index}: notifier at {:#x} exceeds the BAR size {region_size:#x}",
                            cdev.name,
                            n.offset,
                        );
                    }
                    within
                });
                if !notifiers.is_empty() {
                    let callbacks = region.callbacks.get_mut();
                    callbacks.push(Box::new(RegionNotifierCallback {
                        name: cdev.name.clone(),
                        index,
                        registry: registry.clone(),
                        notifiers,
                    }));
                }
            }
            dev_header.bars[index as usize] = bar_val & BAR_MEM_MASK;
            bars[index as usize] = PciBar::Mem(Arc::new(region));
        }

        let config = Arc::new(PciPthConfig {
            header: EmulatedHeader::new(ConfigHeader::Device(dev_header), bars),
            extra: extra_areas,
            dev: cdev,
        });
        // The mirrors live in the BARs owned by `config`, so they only get a
        // weak reference to it to avoid a reference cycle.
        let _ = config_ref.set(Arc::downgrade(&config));

        Ok(VfioPciDev { config, msix_table })
    }

    fn reset(&self) -> Result<()> {
        let is_irqfd = |e| matches!(e, &MsixTableMmioEntry::IrqFd(_));
        if self.msix_table.entries.read().iter().any(is_irqfd) {
            let dev = &self.config.dev;
            if let Err(e) = dev.dev.disable_irq(VfioPciIrq::MSIX.raw()) {
                log::error!("{}: failed to disable MSIX IRQs: {e:?}", dev.name)
            }
        }

        self.msix_table.reset();
        self.config.dev.reset()
    }
}

#[derive(Debug)]
struct TrappedBarMmio<M, D>
where
    M: MsiSender,
{
    table: Arc<MsixTableMmio<M::IrqFd>>,
    msi_sender: Arc<M>,
    table_range: Range<u64>,
    #[allow(dead_code)]
    pba: Arc<[AtomicU64]>, // TODO
    pba_range: Range<u64>,
    config_mirrors: Vec<ConfigMirror<D>>,
    cdev: Arc<VfioDev<D>>,
    region: Arc<VfioRegionInfo>,
    region_start: u64,
    region_size: u64,
}

impl<M, D> TrappedBarMmio<M, D>
where
    M: MsiSender,
    D: Device,
{
    fn find_config_mirror(&self, access: &Range<u64>) -> Option<&ConfigMirror<D>> {
        self.config_mirrors
            .iter()
            .find(|mirror| ranges_overlap(access, &mirror.range))
    }

    fn enable_irqfd(&self, index: usize) -> Result<()> {
        let mut entries = self.table.entries.write();
        let Some(entry) = entries.get_mut(index) else {
            log::error!(
                "{}: MSIX-X index {index} is out of range ({})",
                self.cdev.name,
                entries.len()
            );
            return Ok(());
        };
        let MsixTableMmioEntry::Entry(e) = &*entry else {
            return Ok(());
        };
        if e.control.masked() {
            return Ok(());
        }

        log::debug!("{}: enabling irqfd for MSI-X {index}", self.cdev.name);
        let irqfd = self.msi_sender.create_irqfd()?;
        irqfd.set_addr_hi(e.addr_hi)?;
        irqfd.set_addr_lo(e.addr_lo)?;
        irqfd.set_data(e.data)?;
        irqfd.set_masked(false)?;
        *entry = MsixTableMmioEntry::IrqFd(irqfd);

        // If a device IRQ has flag NORESIZE, it must be disabled before a new
        // subindex can be enabled.
        // However if this IRQ has been disabled, VFIO returns error if we try
        // to call disable_all_irqs(). This happens when the guest enables a
        // subindex for the first time.
        // As long as the following set_irqs() succeeds, we can safely ignore
        // the error here.
        let _ = self.cdev.dev.disable_irq(VfioPciIrq::MSIX.raw());

        let mut eventfds = vec![None; entries.len()];
        let mut count = 0;
        for (index, (entry, fd)) in entries.iter().zip(&mut eventfds).enumerate() {
            if let MsixTableMmioEntry::IrqFd(irqfd) = entry {
                *fd = Some(irqfd.as_fd());
                count = index + 1;
            }
        }
        eventfds.truncate(count);
        self.cdev
            .dev
            .set_irq_eventfd(VfioPciIrq::MSIX.raw(), 0, &eventfds)
    }
}

impl<M, D> Mmio for TrappedBarMmio<M, D>
where
    M: MsiSender,
    D: Device,
{
    fn size(&self) -> u64 {
        self.region_size
    }

    fn read(&self, offset: u64, size: u8) -> mem::Result<u64> {
        let addr = self.region_start + offset;
        let end = addr + u64::from(size);
        let access = addr..end;
        let name = &self.cdev.name;

        if let Some(mirror) = self.find_config_mirror(&access) {
            if addr < mirror.range.start || end > mirror.range.end {
                log::warn!(
                    "{name}: ignoring read straddling PCI config mirror at {addr:#x}, size={size}",
                );
                return Ok(0);
            }
            let Some(config) = mirror.config.get().and_then(Weak::upgrade) else {
                log::error!("{name}: PCI config mirror target is unavailable");
                return Ok(0);
            };
            return config.read(addr - mirror.range.start, size);
        }

        if ranges_overlap(&access, &self.table_range) {
            if addr < self.table_range.start || end > self.table_range.end {
                log::warn!(
                    "{name}: ignoring read straddling MSI-X table at {addr:#x}, size={size}",
                );
                return Ok(0);
            }
            self.table.read(addr - self.table_range.start, size)
        } else if ranges_overlap(&access, &self.pba_range) {
            log::error!("{name}: reading pba at {addr:#x}, size={size}: unimplemented",);
            Ok(0)
        } else {
            log::trace!("{name}: emulated BAR read at {addr:#x}, size={size}",);
            self.cdev.dev.read(&self.region, addr, size)
        }
    }

    fn write(&self, offset: u64, size: u8, val: u64) -> mem::Result<Action> {
        let addr = self.region_start + offset;
        let end = addr + u64::from(size);
        let access = addr..end;
        let name = &self.cdev.name;

        if let Some(mirror) = self.find_config_mirror(&access) {
            if addr < mirror.range.start || end > mirror.range.end {
                log::warn!(
                    "{name}: ignoring write straddling PCI config mirror at {addr:#x}, size={size}, val={val:#x}",
                );
                return Ok(Action::None);
            }
            let Some(config) = mirror.config.get().and_then(Weak::upgrade) else {
                log::error!("{name}: PCI config mirror target is unavailable");
                return Ok(Action::None);
            };
            return config.write(addr - mirror.range.start, size, val);
        }

        if ranges_overlap(&access, &self.table_range) {
            if addr < self.table_range.start || end > self.table_range.end {
                log::warn!(
                    "{name}: ignoring write straddling MSI-X table at {addr:#x}, size={size}, val={val:#x}",
                );
                return Ok(Action::None);
            }
            let table_off = addr - self.table_range.start;
            if self.table.write_val(table_off, size, val)? {
                self.enable_irqfd(table_off as usize / size_of::<MsixTableEntry>())
                    .box_trace(mem::error::Mmio)?;
            }
        } else if ranges_overlap(&access, &self.pba_range) {
            log::error!(
                "{name}: writing pba at {addr:#x}, size={size}, val={val:#x}: unimplemented",
            );
        } else {
            log::trace!("{name}: emulated BAR write at {addr:#x}, size={size}, val={val:#x}",);
            self.cdev.dev.write(&self.region, addr, size, val)?;
        }
        Ok(Action::None)
    }
}

#[cfg(test)]
#[path = "pci_test.rs"]
mod tests;
