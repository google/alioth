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

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::any::type_name;
use core::fmt::{self, Debug, Display, Formatter};

use crate::sync::Mutex;

use crate::host::{self, GpaMapFlags, VmEntry, VmmHostCore};
use crate::hw::layout::{MEM_64_START, MMIO_32_END, MMIO_32_START, PAGE_SIZE};

pub mod addressable;
pub mod mapped;
pub mod mmio;

use addressable::{Addressable, SlotBackend};
use mapped::{ArcMemPages, RamBus};
use mmio::{Mmio, MmioBus, MmioRange};

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum IoExitOutcome {
    Continue(VmEntry),
    Shutdown,
    Reboot,
}

#[derive(Debug)]
pub enum Action {
    Shutdown,
    ChangeLayout { callback: Box<dyn ChangeLayout> },
}

pub trait ChangeLayout: Debug + Send + Sync + 'static {
    fn change(&self, memory: &Memory) -> Result<()>;
}

#[derive(Debug)]
pub enum Error {
    Overlap {
        new_item: [u64; 2],
        exist_item: [u64; 2],
    },
    OutOfRange {
        addr: u64,
        size: u64,
    },
    ExceedLimit {
        offset: usize,
        limit: usize,
    },
    NotMapped(u64),
    ZeroMemorySize,
    LockPoisoned,
    CanotAllocate,
    Hv(host::Error),
    Action(Action),
    NotAligned,
    NotContinuous,
    ZeroSizedSlot,
    MemRegionEntryMismatch,
    MemRangeMismatch,
}

impl Display for Error {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Overlap {
                new_item,
                exist_item,
            } => write!(f, "{new_item:#x?} overlaps with {exist_item:#x?}"),
            Self::OutOfRange { addr, size } => {
                write!(f, "(addr={addr:#x}, size={size:#x}) is out of range")
            }
            Self::ExceedLimit { offset, limit } => {
                write!(f, "offset {offset:#x} exceeds limit {limit:#x}")
            }
            Self::NotMapped(addr) => write!(f, "{addr:#x} is not mapped"),
            Self::ZeroMemorySize => f.write_str("zero memory size"),
            Self::LockPoisoned => f.write_str("lock poisoned"),
            Self::CanotAllocate => f.write_str("cannot allocate"),
            Self::Hv(e) => write!(f, "{e}"),
            Self::Action(a) => write!(f, "cannot handle action: {a:x?}"),
            Self::NotAligned => f.write_str("not aligned"),
            Self::NotContinuous => f.write_str("not backed by continuous host memory"),
            Self::ZeroSizedSlot => f.write_str("adding a slot of size 0"),
            Self::MemRegionEntryMismatch => {
                f.write_str("total length of region entries does not match mem range size")
            }
            Self::MemRangeMismatch => {
                f.write_str("total length of backends does not match the mem range size")
            }
        }
    }
}

impl core::error::Error for Error {}

impl From<host::Error> for Error {
    fn from(e: host::Error) -> Self {
        Self::Hv(e)
    }
}

pub type Result<T, E = Error> = core::result::Result<T, E>;

#[derive(Debug)]
pub enum MemRange {
    Mapped(ArcMemPages),
    /// Direct Stage-2 MMIO BAR mapping (`gpa_map` with `GpaMapFlags::BAR_MMIO`), kept strictly out
    /// of `RamBus` guest-RAM lookups.
    DevMem(ArcMemPages),
    Emulated(MmioRange),
    Span(u64),
}

impl MemRange {
    pub fn size(&self) -> u64 {
        match self {
            MemRange::Mapped(pages) | MemRange::DevMem(pages) => pages.size(),
            MemRange::Emulated(range) => SlotBackend::size(range),
            MemRange::Span(size) => *size,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemRegionType {
    Hidden,
    Ram,
    Reserved,
    Acpi,
    Pmem,
}

#[derive(Debug, Clone, Copy)]
pub struct MemRegionEntry {
    pub size: u64,
    pub type_: MemRegionType,
}

pub trait MemRegionCallback: Debug + Send + Sync + 'static {
    fn mapped(&self, addr: u64) -> Result<()>;
    fn unmapped(&self) -> Result<()> {
        log::debug!("{} unmapped", type_name::<Self>());
        Ok(())
    }
}

#[derive(Debug)]
pub struct MemRegion {
    pub size: u64,
    pub ranges: Vec<MemRange>,
    pub entries: Vec<MemRegionEntry>,
    pub callbacks: Mutex<Vec<Box<dyn MemRegionCallback>>>,
}

impl MemRegion {
    pub fn with_mapped(pages: ArcMemPages, type_: MemRegionType) -> MemRegion {
        let size = pages.size();
        MemRegion {
            size,
            ranges: vec![MemRange::Mapped(pages)],
            entries: vec![MemRegionEntry { type_, size }],
            callbacks: Mutex::new(vec![]),
        }
    }

    pub fn with_emulated(range: MmioRange, type_: MemRegionType) -> MemRegion {
        let size = SlotBackend::size(&range);
        MemRegion {
            size,
            ranges: vec![MemRange::Emulated(range)],
            entries: vec![MemRegionEntry { type_, size }],
            callbacks: Mutex::new(vec![]),
        }
    }

    pub fn validate(&self) -> Result<()> {
        let entries_size = self.entries.iter().fold(0u64, |accu, e| accu + e.size);
        if entries_size != self.size {
            return Err(Error::MemRegionEntryMismatch);
        }
        let ranges_size = self.ranges.iter().fold(0u64, |accu, r| accu + r.size());
        if ranges_size > self.size {
            return Err(Error::MemRangeMismatch);
        }
        Ok(())
    }
}

impl SlotBackend for Arc<MemRegion> {
    fn size(&self) -> u64 {
        self.size
    }
}

#[derive(Debug)]
pub struct IoRegion {
    pub range: MmioRange,
    pub callbacks: Mutex<Vec<Box<dyn MemRegionCallback>>>,
}

impl IoRegion {
    pub fn new(range: MmioRange) -> IoRegion {
        IoRegion {
            range,
            callbacks: Mutex::new(vec![]),
        }
    }
}

impl SlotBackend for Arc<IoRegion> {
    fn size(&self) -> u64 {
        SlotBackend::size(&self.range)
    }
}

#[derive(Debug, Clone, Copy)]
pub enum AddrOpt {
    Any,
    Fixed(u64),
    Below4G,
    Above4G,
}

#[derive(Debug)]
pub struct Memory {
    ram_bus: Arc<RamBus>,
    mmio_bus: MmioBus,
    regions: Mutex<Addressable<Arc<MemRegion>>>,
    io_bus: MmioBus,
    io_regions: Mutex<Addressable<Arc<IoRegion>>>,
}

impl Memory {
    pub fn new(hv: Arc<dyn VmmHostCore>) -> Self {
        Memory {
            ram_bus: Arc::new(RamBus::new(hv)),
            mmio_bus: MmioBus::new(),
            regions: Mutex::new(Addressable::new()),
            io_bus: MmioBus::new(),
            io_regions: Mutex::new(Addressable::new()),
        }
    }

    pub fn alloc_anon_mem(&self, size: u64) -> Result<ArcMemPages> {
        self.ram_bus.alloc_anon_mem(size)
    }

    pub fn reset(&self) -> Result<()> {
        self.clear()?;
        Ok(())
    }

    pub fn ram_bus(&self) -> Arc<RamBus> {
        self.ram_bus.clone()
    }

    fn alloc(
        regions: &mut Addressable<Arc<MemRegion>>,
        addr: AddrOpt,
        region: Arc<MemRegion>,
    ) -> Result<u64> {
        match addr {
            AddrOpt::Fixed(addr) => {
                let _region = regions.add(addr, region)?;
                Ok(addr)
            }
            AddrOpt::Any | AddrOpt::Above4G => {
                let align = core::cmp::max(region.size.next_power_of_two(), PAGE_SIZE);
                regions.add_within(MEM_64_START, u64::MAX, align, region)
            }
            AddrOpt::Below4G => {
                let align = core::cmp::max(region.size.next_power_of_two(), PAGE_SIZE);
                regions.add_within(MMIO_32_START, MMIO_32_END - 1, align, region)
            }
        }
    }

    pub fn add_region(&self, addr: AddrOpt, region: Arc<MemRegion>) -> Result<u64> {
        region.validate()?;
        let mut regions = self.regions.lock();
        let addr = Self::alloc(&mut regions, addr, region.clone())?;
        let mut offset = 0u64;
        for range in &region.ranges {
            match range {
                MemRange::Emulated(r) => self.mmio_bus.add(addr + offset, r.clone())?,
                MemRange::Mapped(r) => self.ram_bus.add(addr + offset, r.clone())?,
                MemRange::DevMem(r) => self.ram_bus.hv().gpa_map(
                    addr + offset,
                    r.size(),
                    r.mem_obj_id(),
                    r.mem_obj_offset(),
                    GpaMapFlags::BAR_MMIO,
                )?,
                MemRange::Span(_) => {}
            }
            offset += range.size();
        }
        let callbacks = region.callbacks.lock();
        for callback in callbacks.iter() {
            callback.mapped(addr)?;
        }
        Ok(addr)
    }

    fn unmap_region(&self, addr: u64, region: &MemRegion) -> Result<()> {
        let mut offset = 0u64;
        for range in &region.ranges {
            match range {
                MemRange::Emulated(_) => {
                    self.mmio_bus.remove(addr + offset)?;
                }
                MemRange::Mapped(_) => {
                    self.ram_bus.remove(addr + offset)?;
                }
                MemRange::DevMem(r) => {
                    self.ram_bus.hv().gpa_unmap(addr + offset, r.size())?;
                }
                MemRange::Span(_) => {}
            };
            offset += range.size();
        }
        let callbacks = region.callbacks.lock();
        for callback in callbacks.iter() {
            callback.unmapped()?;
        }
        Ok(())
    }

    pub fn remove_region(&self, addr: u64) -> Result<Arc<MemRegion>> {
        let mut regions = self.regions.lock();
        let region = regions.remove(addr)?;
        self.unmap_region(addr, &region)?;
        Ok(region)
    }

    // TODO can be optimized
    fn clear(&self) -> Result<()> {
        let mut regions = self.regions.lock();
        let regions = regions.drain(..);
        for (addr, region) in regions {
            self.unmap_region(addr, &region)?;
        }
        {
            let mut io_regions = self.io_regions.lock();
            let io_regions = io_regions.drain(..);
            for (port, io_region) in io_regions {
                self.unmap_io_region(port as u16, &io_region)?;
            }
        }
        Ok(())
    }

    pub fn mem_region_entries(&self) -> Vec<(u64, MemRegionEntry)> {
        let mut entries = vec![];
        let regions = self.regions.lock();
        for (start, region) in regions.iter() {
            let mut offset = 0u64;
            for entry in region.entries.iter() {
                entries.push((start + offset, *entry));
                offset += entry.size as u64;
            }
        }
        entries
    }

    pub fn add_io_dev(&self, port: Option<u16>, dev: MmioRange) -> Result<u16, Error> {
        self.add_io_region(port, Arc::new(IoRegion::new(dev)))
    }

    pub fn add_io_region(&self, port: Option<u16>, region: Arc<IoRegion>) -> Result<u16, Error> {
        let mut regions = self.io_regions.lock();
        let assigned_port = match port {
            Some(p) => {
                regions.add(p as u64, region.clone())?;
                p
            }
            None => {
                let align = (Mmio::size(&region.range) as u64).next_power_of_two().max(4);
                regions.add_within(0x1000, 0xffff, align, region.clone())? as u16
            }
        };
        self.io_bus
            .add(assigned_port as u64, region.range.clone())?;
        let callbacks = region.callbacks.lock();
        for callback in callbacks.iter() {
            callback.mapped(assigned_port as u64)?;
        }
        Ok(assigned_port)
    }

    fn unmap_io_region(&self, port: u16, region: &IoRegion) -> Result<()> {
        self.io_bus.remove(port as u64)?;
        let callbacks = region.callbacks.lock();
        for callback in callbacks.iter() {
            callback.unmapped()?;
        }
        Ok(())
    }

    pub fn remove_io_region(&self, port: u16) -> Result<Arc<IoRegion>> {
        let mut io_regions = self.io_regions.lock();
        let io_region = io_regions.remove(port as u64)?;
        self.unmap_io_region(port, &io_region)?;
        Ok(io_region)
    }
}

impl Drop for Memory {
    fn drop(&mut self) {
        if let Err(e) = self.clear() {
            log::info!("dropping memory: {e}")
        }
    }
}

impl Memory {
    fn handle_action(&self, action: Action) -> Result<IoExitOutcome> {
        match action {
            Action::Shutdown => Ok(IoExitOutcome::Shutdown),
            Action::ChangeLayout { callback } => {
                callback.change(self)?;
                Ok(IoExitOutcome::Continue(VmEntry::None))
            }
        }
    }

    pub fn handle_mmio(&self, gpa: u64, write: Option<u64>, size: u8) -> Result<IoExitOutcome> {
        if let Some(val) = write {
            match self.mmio_bus.write(gpa, size, val) {
                Ok(()) => Ok(IoExitOutcome::Continue(VmEntry::None)),
                Err(Error::Action(action)) => self.handle_action(action),
                Err(e) => Err(e),
            }
        } else {
            let data = self.mmio_bus.read(gpa, size)?;
            Ok(IoExitOutcome::Continue(VmEntry::Mmio { data }))
        }
    }

    pub fn handle_io(&self, port: u16, write: Option<u32>, size: u8) -> Result<IoExitOutcome> {
        if port == 0x600 || port == 0x601 {
            log::warn!("port = {port:#x}, val = {write:#x?}, size = {size}");
            if write == Some(0x34) {
                return Ok(IoExitOutcome::Shutdown);
            }
            return Ok(IoExitOutcome::Continue(if write.is_some() {
                VmEntry::None
            } else {
                VmEntry::Io { data: 0 }
            }));
        }
        // TODO: add an IO device
        if port == 0x604 && write == Some(0x1) {
            return Ok(IoExitOutcome::Reboot);
        }
        if let Some(val) = write {
            match self.io_bus.write(port as u64, size, val as u64) {
                Ok(()) => Ok(IoExitOutcome::Continue(VmEntry::None)),
                Err(Error::Action(action)) => self.handle_action(action),
                Err(e) => Err(e),
            }
        } else {
            // Return 0 on unmapped CMOS RTC ports (0x70/0x71) so guests probing without ACPI
            // never see RTC_UIP (0x80) stuck high and spin for ~1.24s per probe; float all
            // other unmapped ISA/PIO ports high to all-ones.
            let unmapped = if port == 0x70 || port == 0x71 {
                0
            } else {
                match size {
                    1 => 0xff,
                    2 => 0xffff,
                    _ => 0xffff_ffff,
                }
            };
            let data = self.io_bus.read_or(port as u64, size, unmapped)? as u32;
            Ok(IoExitOutcome::Continue(VmEntry::Io { data }))
        }
    }
}

#[cfg(test)]
mod test {
    use alloc::sync::Arc;

    use crate::host::test::FakeHost;
    use crate::mem::mmio::Mmio;
    use crate::mem::{AddrOpt, MMIO_32_START, MemRegion, MemRegionType, Memory, Result};

    #[test]
    fn test_memory_add_remove() {
        #[derive(Debug)]
        struct TestMmio {
            size: usize,
        }

        impl Mmio for TestMmio {
            fn read(&self, _offset: usize, _size: u8) -> Result<u64> {
                Ok(0)
            }
            fn write(&self, _offset: usize, _size: u8, _val: u64) -> Result<()> {
                Ok(())
            }
            fn size(&self) -> usize {
                self.size
            }
        }

        let memory = Memory::new(FakeHost::new_arc());
        assert_eq!(
            memory
                .add_region(
                    AddrOpt::Below4G,
                    Arc::new(MemRegion::with_emulated(
                        Arc::new(TestMmio { size: 0x1000 }),
                        MemRegionType::Reserved
                    )),
                )
                .unwrap(),
            MMIO_32_START as u64
        );
        assert_eq!(
            memory
                .add_region(
                    AddrOpt::Below4G,
                    Arc::new(MemRegion::with_emulated(
                        Arc::new(TestMmio { size: 0x1000 }),
                        MemRegionType::Reserved
                    )),
                )
                .unwrap(),
            MMIO_32_START as u64 + 0x1000,
        );
        memory.remove_region(MMIO_32_START as u64).unwrap();

        assert_eq!(
            memory
                .add_region(
                    AddrOpt::Below4G,
                    Arc::new(MemRegion::with_emulated(
                        Arc::new(TestMmio { size: 0x1000 }),
                        MemRegionType::Reserved
                    )),
                )
                .unwrap(),
            MMIO_32_START as u64,
        );
    }
}
