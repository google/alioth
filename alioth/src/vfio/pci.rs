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
use std::fs::File;
use std::mem::size_of;
use std::ops::Range;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::AtomicU64;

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
    NullCap, PciCap, PciCapHdr, PciCapId,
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
use crate::vfio::{Result, error};
use crate::{align_down, align_up, mem, sys};

fn round_up_range(range: Range<usize>, page_shift: u32, max_end: usize) -> Range<usize> {
    if range.is_empty() {
        return 0..0;
    }
    let start = align_down!(range.start, page_shift).min(max_end);
    let end = align_up!(range.end, page_shift).min(max_end);
    if start < end { start..end } else { 0..0 }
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

fn normalize_msix_excluded(
    table_range: &Range<usize>,
    pba_range: &Range<usize>,
    region_size: usize,
) -> Vec<Range<usize>> {
    let page_shift = sys::host_page_size().trailing_zeros();
    let mut ranges: Vec<Range<usize>> = [
        round_up_range(table_range.clone(), page_shift, region_size),
        round_up_range(pba_range.clone(), page_shift, region_size),
    ]
    .into_iter()
    .filter(|r| !r.is_empty())
    .collect();
    ranges.sort_by_key(|r| r.start);
    if ranges.len() == 2 && ranges[1].start <= ranges[0].end {
        let end = max(ranges[0].end, ranges[1].end);
        ranges[0].end = end;
        ranges.pop();
    }
    ranges
}

fn subtract_excluded_ranges(mmaps: Vec<RegionMmap>, excluded: &[Range<usize>]) -> Vec<RegionMmap> {
    let mut slices = Vec::with_capacity(mmaps.len());
    for m in mmaps {
        let mut cur_off = m.offset;
        let cur_end = m.offset + m.size;
        let mut cur_fd_off = m.fd_offset;
        for ex in excluded {
            let ex_start = ex.start as u64;
            let ex_end = ex.end as u64;
            if ex_end <= cur_off {
                continue;
            }
            if ex_start >= cur_end {
                break;
            }
            if ex_start > cur_off {
                slices.push(RegionMmap {
                    offset: cur_off,
                    size: ex_start - cur_off,
                    fd_offset: cur_fd_off,
                    fd: m.fd.clone(),
                });
            }
            if ex_end >= cur_end {
                cur_off = cur_end;
                break;
            }
            cur_fd_off += ex_end - cur_off;
            cur_off = ex_end;
        }
        if cur_off < cur_end {
            slices.push(RegionMmap {
                offset: cur_off,
                size: cur_end - cur_off,
                fd_offset: cur_fd_off,
                fd: m.fd,
            });
        }
    }
    slices
}

fn create_splitted_bar_region<I, M, D>(
    dev: Arc<VfioDev<D>>,
    region_info: RegionInfo,
    table_range: Range<usize>,
    pba_range: Range<usize>,
    msix_table: Arc<MsixTableMmio<I>>,
    msi_sender: Arc<M>,
) -> Result<MemRegion>
where
    I: IrqFd,
    M: MsiSender<IrqFd = I>,
    D: Device,
{
    let info = Arc::new(region_info.info);
    let msix_excluded = normalize_msix_excluded(&table_range, &pba_range, info.size as usize);
    let dev_mem_slices = subtract_excluded_ranges(region_info.mmaps, &msix_excluded);
    if dev_mem_slices.is_empty() {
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
    let mut msix_iter = msix_excluded.into_iter().peekable();
    let mut dev_mem_iter = dev_mem_slices.into_iter().peekable();
    loop {
        let next_is_msix = match (msix_iter.peek(), dev_mem_iter.peek()) {
            (Some(msix), Some(dev_mem)) => (msix.start as u64) < dev_mem.offset,
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (None, None) => break,
        };
        if next_is_msix {
            let ex = msix_iter.next().unwrap();
            let ex_start = ex.start as u64;
            let ex_end = ex.end as u64;
            if ex_start > pos {
                region.ranges.push(create_emulated_range(
                    dev.clone(),
                    info.clone(),
                    pos,
                    ex_start - pos,
                ));
            }
            region.ranges.push(MemRange::Emulated(Arc::new(MsixBarMmio {
                table: msix_table.clone(),
                table_range: table_range.clone(),
                msi_sender: msi_sender.clone(),
                pba: Arc::new([]),
                pba_range: pba_range.clone(),
                cdev: dev.clone(),
                region: info.clone(),
                region_start: ex.start,
                region_size: ex.end - ex.start,
            })));
            pos = ex_end;
        } else {
            let slice = dev_mem_iter.next().unwrap();
            if slice.offset > pos {
                region.ranges.push(create_emulated_range(
                    dev.clone(),
                    info.clone(),
                    pos,
                    slice.offset - pos,
                ));
            }
            let slice_end = slice.offset + slice.size;
            region
                .ranges
                .push(create_dev_mem_range(&dev, &info, slice)?);
            pos = slice_end;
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
    index: u32,
    region_info: RegionInfo,
    msix_cap: Option<&MsixCap>,
    msix_table: Arc<MsixTableMmio<I>>,
    msi_sender: Arc<M>,
) -> Result<MemRegion>
where
    I: IrqFd,
    M: MsiSender<IrqFd = I>,
    D: Device,
{
    let (msix_table_offset, msix_pba_offset, msix_control) = if let Some(msix_cap) = msix_cap {
        (msix_cap.table_offset, msix_cap.pba_offset, msix_cap.control)
    } else {
        return create_splitted_bar_region(cdev, region_info, 0..0, 0..0, msix_table, msi_sender);
    };
    let num_msix_entries = msix_control.table_len() as usize + 1;
    let table_offset = msix_table_offset.0 as usize & !0b111;
    let pba_offset = msix_pba_offset.0 as usize & !0b111;
    let table_range = table_offset..(table_offset + size_of::<MsixTableEntry>() * num_msix_entries);
    let pba_range = pba_offset..(pba_offset + (align_up!(num_msix_entries, 6) >> 3));

    if msix_table_offset.bar() == index && msix_pba_offset.bar() == index {
        create_splitted_bar_region(
            cdev,
            region_info,
            table_range,
            pba_range,
            msix_table,
            msi_sender,
        )
    } else if msix_table_offset.bar() == index {
        create_splitted_bar_region(cdev, region_info, table_range, 0..0, msix_table, msi_sender)
    } else if msix_pba_offset.bar() == index {
        create_splitted_bar_region(cdev, region_info, 0..0, pba_range, msix_table, msi_sender)
    } else {
        create_splitted_bar_region(cdev, region_info, 0..0, 0..0, msix_table, msi_sender)
    }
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

#[derive(Debug)]
pub struct VfioPciDev<M, D>
where
    M: MsiSender,
{
    config: PciPthConfig<D>,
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
        &self.config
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
    ) -> Result<VfioPciDev<M, D>>
    where
        R: NotifierRegistry,
    {
        let flags = dev.get_info()?.flags;

        let cdev = Arc::new(VfioDev { dev, name, flags });

        let msi_sender = Arc::new(msi_sender);

        let region_config = Arc::new(cdev.dev.get_region_info(VfioPciRegion::CONFIG.raw())?.info);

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

        let mut masked_caps: Vec<(u64, Box<dyn PciConfigArea>)> = vec![];
        let mut msix_info = None;
        let mut msi_info = None;

        if dev_header.common.status.contains(Status::CAP) {
            let mut cap_offset = dev_header.capability_pointer as usize;
            while cap_offset != 0 {
                let Some(cap_buf) = buf.get(cap_offset..) else {
                    log::error!("{}: invalid cap offset: {cap_offset:#x}", cdev.name);
                    break;
                };
                let Ok((cap_header, _)) = PciCapHdr::ref_from_prefix(cap_buf) else {
                    log::error!(
                        "{}: invalid cap header at offset: {cap_offset:#x}",
                        cdev.name
                    );
                    break;
                };
                if cap_header.id == PciCapId::MSIX {
                    if let Ok((mut c, _)) = MsixCap::read_from_prefix(cap_buf) {
                        c.control.set_enabled(false);
                        c.control.set_masked(false);
                        msix_info = Some((cap_offset, c.clone()));
                    } else {
                        log::error!(
                            "{}: MSIX capability is at an invalid offset: {cap_offset:#x}",
                            cdev.name
                        );
                    }
                } else if cap_header.id == PciCapId::MSI {
                    if let Ok((mut c, _)) = MsiCapHdr::read_from_prefix(cap_buf) {
                        log::info!("{}: MSI cap header: {c:#x?}", cdev.name);
                        c.control.set_enable(false);
                        c.control.set_ext_msg_data_cap(true);
                        let multi_msg_cap = min(5, c.control.multi_msg_cap());
                        c.control.set_multi_msg_cap(multi_msg_cap);
                        msi_info = Some((cap_offset, c));
                    } else {
                        log::error!(
                            "{}: MSI capability is at an invalid offset: {cap_offset:#x}",
                            cdev.name
                        );
                    }
                }
                cap_offset = cap_header.next as usize;
            }
        }

        let mut msix_cap = None;
        if let Some((offset, cap)) = msix_info {
            msix_cap = Some(cap.clone());
            let msix_cap_mmio = MsixCapMmio::new(cap);
            masked_caps.push((offset as u64, Box::new(msix_cap_mmio)));
            if let Some((offset, hdr)) = msi_info {
                let null_cap = NullCap {
                    size: hdr.control.cap_size(),
                    next: hdr.header.next,
                };
                masked_caps.push((offset as u64, Box::new(null_cap)));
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
            masked_caps.push((offset as u64, Box::new(msi_cap_mmio)));
        }

        let mut extra_areas: MmioBus<Box<dyn PciConfigArea>> = MmioBus::new();
        masked_caps.sort_by_key(|(offset, _)| *offset);
        let mut area_end = 0x40;
        for (offset, cap) in masked_caps {
            if area_end < offset {
                extra_areas.add(
                    area_end,
                    Box::new(PthConfigArea {
                        offset: area_end,
                        size: offset - area_end,
                        dev: cdev.clone(),
                        region: region_config.clone(),
                    }),
                )?;
            }
            area_end = offset + Mmio::size(&*cap);
            extra_areas.add(offset, cap)?;
        }
        if area_end < region_config.size {
            extra_areas.add(
                area_end,
                Box::new(PthConfigArea {
                    offset: area_end,
                    size: region_config.size - area_end,
                    dev: cdev.clone(),
                    region: region_config.clone(),
                }),
            )?;
        }

        cdev.reset()?;

        let msix_count = match &msix_cap {
            Some(cap) => cap.control.table_len() + 1,
            None => 0,
        };
        let msix_entries = RwLock::new(
            (0..msix_count)
                .map(|_| MsixTableMmioEntry::Entry(MsixTableEntry::default()))
                .collect(),
        );

        let msix_table = Arc::new(MsixTableMmio {
            entries: msix_entries,
        });

        let mut bars = [const { PciBar::Empty }; 6];
        let bar_vals = dev_header.bars;
        dev_header.bars = [0; 6];

        for index in VfioPciRegion::BAR0.raw()..=VfioPciRegion::BAR5.raw() {
            let region_info = cdev.dev.get_region_info(index)?;
            let region_size = region_info.info.size;
            if region_size == 0 {
                continue;
            }
            let bar_val = bar_vals[index as usize];
            let is_io = bar_val & BAR_IO == BAR_IO;
            let mut notifiers = match &notifier_reg {
                Some(_) => cdev.dev.get_region_notifiers(index)?,
                None => vec![],
            };
            if is_io {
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
                index,
                region_info,
                msix_cap.as_ref(),
                msix_table.clone(),
                msi_sender.clone(),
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

        Ok(VfioPciDev {
            config: PciPthConfig {
                header: EmulatedHeader::new(ConfigHeader::Device(dev_header), bars),
                extra: extra_areas,
                dev: cdev,
            },
            msix_table,
        })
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
struct MsixBarMmio<M, D>
where
    M: MsiSender,
{
    table: Arc<MsixTableMmio<M::IrqFd>>,
    msi_sender: Arc<M>,
    table_range: Range<usize>,
    #[allow(dead_code)]
    pba: Arc<[AtomicU64]>, // TODO
    pba_range: Range<usize>,
    cdev: Arc<VfioDev<D>>,
    region: Arc<VfioRegionInfo>,
    region_start: usize,
    region_size: usize,
}

impl<M, D> MsixBarMmio<M, D>
where
    M: MsiSender,
    D: Device,
{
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

impl<M, D> Mmio for MsixBarMmio<M, D>
where
    M: MsiSender,
    D: Device,
{
    fn size(&self) -> u64 {
        self.region_size as u64
    }

    fn read(&self, offset: u64, size: u8) -> mem::Result<u64> {
        let offset = self.region_start + offset as usize;
        let name = &self.cdev.name;
        if offset < self.table_range.end && offset + size as usize > self.table_range.start {
            let offset = offset - self.table_range.start;
            self.table.read(offset as u64, size)
        } else if self.pba_range.contains(&offset) {
            log::error!("{name}: reading pba at {offset:#x}, size={size}: unimplemented",);
            Ok(0)
        } else {
            log::trace!("{name}: emulated BAR read at {offset:#x}, size={size}",);
            self.cdev.dev.read(&self.region, offset as u64, size)
        }
    }

    fn write(&self, offset: u64, size: u8, val: u64) -> mem::Result<Action> {
        let offset = self.region_start + offset as usize;
        let name = &self.cdev.name;
        if offset < self.table_range.end && offset + size as usize > self.table_range.start {
            let offset = offset - self.table_range.start;
            if self.table.write_val(offset as u64, size, val)? {
                self.enable_irqfd(offset / size_of::<MsixTableEntry>())
                    .box_trace(mem::error::Mmio)?;
            }
        } else if self.pba_range.contains(&offset) {
            log::error!(
                "{name}: writing pba at {offset:#x}, size={size}, val={val:#x}: unimplemented",
            );
        } else {
            log::trace!("{name}: emulated BAR write at {offset:#x}, size={size}, val={val:#x}",);
            self.cdev
                .dev
                .write(&self.region, offset as u64, size, val)?;
        }
        Ok(Action::None)
    }
}

#[cfg(test)]
#[path = "pci_test.rs"]
mod tests;
