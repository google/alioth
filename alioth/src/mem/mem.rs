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

pub mod addressable;
pub mod emulated;
pub mod mapped;

use std::any::{Any, type_name};
use std::fmt::Debug;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::Arc;

use parking_lot::{Mutex, RwLock};
use serde::Deserialize;
use serde_aco::Help;
use snafu::Snafu;

#[cfg(target_arch = "aarch64")]
use crate::arch::layout::IO_START;
use crate::errors::{DebugTrace, trace_error};
use crate::hv::{Vm, VmEntry};

use self::addressable::{Addressable, SlotBackend};
use self::emulated::{Action, Mmio, MmioBus};
use self::mapped::{ArcMemPages, Ram, RamBus};

#[trace_error]
#[derive(Snafu, DebugTrace)]
#[snafu(module, visibility(pub), context(suffix(false)))]
pub enum Error {
    #[snafu(display("Hypervisor internal error"), context(false))]
    HvError { source: Box<crate::hv::Error> },
    #[snafu(display("Cannot add a zero-sized slot"))]
    ZeroSizedSlot,
    #[snafu(display("(addr={addr:#x}, size={size:#x}) exceeds the address limit"))]
    ExceedsLimit { addr: u64, size: u64 },
    #[snafu(display("{new_item:#x?} overlaps with {exist_item:#x?}"))]
    Overlap {
        new_item: [u64; 2],
        exist_item: [u64; 2],
    },
    #[snafu(display("{addr:#x} is not mapped"))]
    NotMapped { addr: u64 },
    #[snafu(display("Sum of backend range sizes {sum:#x} exceeds the region total size"))]
    BackendTooBig { sum: u64, size: u64 },
    #[snafu(display("address {addr:#x} is not {align}-byte aligned"))]
    NotAligned { addr: u64, align: usize },
    #[snafu(display(
        "Guest address {addr:#x} (size = {:#x}) is not backed by continuous host memory"
    ))]
    NotContinuous { addr: u64, size: u64 },
    #[snafu(display("Error from OS"), context(false))]
    System { error: std::io::Error },
    #[snafu(display("Failed to write data to destination"))]
    Write { error: std::io::Error },
    #[snafu(display("Failed to read data from source"))]
    Read { error: std::io::Error },
    #[snafu(display("Failed to do MMIO"))]
    Mmio {
        source: Box<dyn DebugTrace + Send + Sync + 'static>,
    },
    #[snafu(display("Failed to change memory layout"))]
    ChangeLayout {
        source: Box<dyn DebugTrace + Send + Sync + 'static>,
    },
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

fn default_memory_size() -> u64 {
    1 << 30
}

#[derive(Debug, Default, PartialEq, Eq, Deserialize, Help)]
pub struct MemSpec {
    /// Total guest memory size in bytes. [default: 1G]
    #[serde(default = "default_memory_size")]
    pub size: u64,
    /// Host backend [default: anon]
    #[serde(default)]
    pub backend: MemBackend,
    /// mmap() guest memory with MAP_SHARED or MAP_PRIVATE.
    /// [default: false]
    #[serde(default)]
    pub shared: bool,
    /// Enable transparent hugepage. [default: false]
    #[cfg(target_os = "linux")]
    #[serde(default, alias = "thp")]
    pub transparent_hugepage: bool,
}

#[derive(Debug, Default, PartialEq, Eq, Deserialize, Help)]
pub enum MemBackend {
    /// Anonymous memory by MAP_ANONYMOUS.
    #[default]
    #[serde(alias = "anon")]
    Anonymous,
    /// Anonymous file by memfd_create(). Always uses MAP_SHARED.
    #[cfg(target_os = "linux")]
    #[serde(alias = "memfd")]
    Memfd,
}

impl MemSpec {
    pub fn has_shared_fd(&self) -> bool {
        match &self.backend {
            #[cfg(target_os = "linux")]
            MemBackend::Memfd => true,
            MemBackend::Anonymous => false,
        }
    }
}

#[derive(Debug)]
pub enum MemRange {
    Ram(ArcMemPages),
    DevMem {
        pages: ArcMemPages,
        dma_buf: Option<OwnedFd>,
    },
    Emulated(Arc<dyn Mmio>),
    Span(u64),
}

impl MemRange {
    pub fn size(&self) -> u64 {
        match self {
            MemRange::Ram(pages) | MemRange::DevMem { pages, .. } => pages.size(),
            MemRange::Emulated(range) => Mmio::size(range),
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

pub trait MemRegionCallback: Debug + Send + Sync + Any + 'static {
    fn mapped(&self, addr: u64) -> Result<()>;
    fn unmapped(&self, addr: u64) -> Result<()> {
        log::debug!("{} unmapped from {addr:#x}", type_name::<Self>());
        Ok(())
    }
}

#[derive(Debug)]
pub struct MemRegion {
    pub ranges: Vec<MemRange>,
    pub entries: Vec<MemRegionEntry>,
    pub callbacks: Mutex<Vec<Box<dyn MemRegionCallback>>>,
}

impl MemRegion {
    pub fn size(&self) -> u64 {
        self.entries.iter().fold(0, |accu, e| accu + e.size)
    }

    pub fn with_ram(pages: ArcMemPages, type_: MemRegionType) -> MemRegion {
        let size = pages.size();
        MemRegion {
            ranges: vec![MemRange::Ram(pages)],
            entries: vec![MemRegionEntry { type_, size }],
            callbacks: Mutex::new(vec![]),
        }
    }

    pub fn with_dev_mem(pages: ArcMemPages, type_: MemRegionType) -> MemRegion {
        let size = pages.size();
        MemRegion {
            ranges: vec![MemRange::DevMem {
                pages,
                dma_buf: None,
            }],
            entries: vec![MemRegionEntry { type_, size }],
            callbacks: Mutex::new(vec![]),
        }
    }

    pub fn with_emulated(range: Arc<dyn Mmio>, type_: MemRegionType) -> MemRegion {
        let size = Mmio::size(&range);
        MemRegion {
            ranges: vec![MemRange::Emulated(range)],
            entries: vec![MemRegionEntry { type_, size }],
            callbacks: Mutex::new(vec![]),
        }
    }

    pub fn validate(&self) -> Result<()> {
        let entries_size = self.size();
        let ranges_size = self.ranges.iter().fold(0, |accu, r| accu + r.size());
        if ranges_size > entries_size {
            return error::BackendTooBig {
                sum: ranges_size,
                size: entries_size,
            }
            .fail();
        }
        Ok(())
    }
}

impl SlotBackend for Arc<MemRegion> {
    fn size(&self) -> u64 {
        MemRegion::size(self.as_ref())
    }
}

#[derive(Debug)]
pub struct IoRegion {
    pub range: Arc<dyn Mmio>,
    pub callbacks: Mutex<Vec<Box<dyn MemRegionCallback>>>,
}

impl IoRegion {
    pub fn new(range: Arc<dyn Mmio>) -> IoRegion {
        IoRegion {
            range,
            callbacks: Mutex::new(vec![]),
        }
    }
}

impl SlotBackend for Arc<IoRegion> {
    fn size(&self) -> u64 {
        Mmio::size(self.range.as_ref())
    }
}

pub trait LayoutChanged: Debug + Send + Sync + 'static {
    fn ram_added(&self, gpa: u64, pages: &ArcMemPages) -> Result<()>;
    fn ram_removed(&self, gpa: u64, pages: &ArcMemPages) -> Result<()>;
    fn dev_mem_added(&self, gpa: u64, pages: &ArcMemPages, fd: Option<BorrowedFd>) -> Result<()>;
    fn dev_mem_removed(&self, gpa: u64, pages: &ArcMemPages, fd: Option<BorrowedFd>) -> Result<()>;
}

pub trait LayoutUpdated: Debug + Send + Sync + 'static {
    fn ram_updated(&self, ram: &Ram) -> Result<()>;
}

#[derive(Debug, Default)]
struct LayoutCallbacks {
    changed: Vec<Box<dyn LayoutChanged>>,
    updated: Vec<Box<dyn LayoutUpdated>>,
}

/// Iterates over the RAM-backed ranges of `region` placed at `addr`.
fn ram_ranges(addr: u64, region: &MemRegion) -> impl Iterator<Item = (u64, &ArcMemPages)> {
    let ranges = region.ranges.iter().scan(addr, |gpa, range| {
        let start = *gpa;
        *gpa += range.size();
        Some((start, range))
    });
    ranges.filter_map(|(gpa, range)| match range {
        MemRange::Ram(pages) | MemRange::DevMem { pages, .. } => Some((gpa, pages)),
        MemRange::Emulated(_) | MemRange::Span(_) => None,
    })
}

// lock order: region -> callbacks -> bus
#[derive(Debug, Default)]
pub struct Memory {
    regions: Mutex<Addressable<Arc<MemRegion>>>,
    callbacks: Mutex<LayoutCallbacks>,
    ram_bus: Arc<RamBus>,
    mmio_bus: RwLock<MmioBus>,

    #[cfg(target_arch = "x86_64")]
    io_bus: RwLock<MmioBus>,
    io_regions: Mutex<Addressable<Arc<IoRegion>>>,
}

impl Memory {
    pub fn new() -> Self {
        Memory::default()
    }

    pub fn register_change_callback(&self, callback: Box<dyn LayoutChanged>) -> Result<()> {
        let regions = self.regions.lock();
        for (addr, region) in regions.iter() {
            let mut offset = 0;
            for range in &region.ranges {
                let gpa = addr + offset;
                match range {
                    MemRange::Ram(r) => callback.ram_added(gpa, r)?,
                    MemRange::DevMem { pages, dma_buf } => {
                        callback.dev_mem_added(gpa, pages, dma_buf.as_ref().map(AsFd::as_fd))?
                    }
                    MemRange::Span(_) | MemRange::Emulated(_) => {}
                }
                offset += range.size();
            }
        }
        let mut callbacks = self.callbacks.lock();
        callbacks.changed.push(callback);
        Ok(())
    }

    pub fn register_update_callback(&self, callback: Box<dyn LayoutUpdated>) -> Result<()> {
        let _regions = self.regions.lock();
        let mut callbacks = self.callbacks.lock();
        let ram = self.ram_bus.load();
        callback.ram_updated(&ram)?;
        callbacks.updated.push(callback);
        Ok(())
    }

    pub fn reset(&self) -> Result<()> {
        self.clear()?;
        Ok(())
    }

    pub fn ram_bus(&self) -> Arc<RamBus> {
        self.ram_bus.clone()
    }

    pub fn add_mmio_dev(&self, addr: u64, dev: Arc<dyn Mmio>) -> Result<()> {
        let region = MemRegion::with_emulated(dev, MemRegionType::Hidden);
        self.add_region(addr, Arc::new(region))
    }

    pub fn add_region(&self, addr: u64, region: Arc<MemRegion>) -> Result<()> {
        region.validate()?;
        let mut regions = self.regions.lock();
        regions.add(addr, region.clone())?;
        let callbacks = self.callbacks.lock();
        let ram_ranges: Vec<_> = ram_ranges(addr, &region).collect();
        let ram_updated = !ram_ranges.is_empty();
        if ram_updated {
            self.ram_bus.update(|ram| {
                for (gpa, pages) in ram_ranges {
                    ram.add(gpa, pages.clone())?;
                }
                Ok(())
            })?;
        }
        let mut offset = 0;
        for range in &region.ranges {
            let gpa = addr + offset;
            match range {
                MemRange::Emulated(r) => {
                    let mut mmio_bus = self.mmio_bus.write();
                    mmio_bus.add(gpa, r.clone())?
                }
                MemRange::Ram(r) => {
                    for callback in &callbacks.changed {
                        callback.ram_added(gpa, r)?;
                    }
                }
                MemRange::DevMem { pages: r, dma_buf } => {
                    for callback in &callbacks.changed {
                        callback.dev_mem_added(gpa, r, dma_buf.as_ref().map(AsFd::as_fd))?;
                    }
                }
                MemRange::Span(_) => {}
            }
            offset += range.size();
        }
        if ram_updated {
            let ram = self.ram_bus.load();
            for update_callback in &callbacks.updated {
                update_callback.ram_updated(&ram)?;
            }
        }
        let region_callbacks = region.callbacks.lock();
        for callback in region_callbacks.iter() {
            callback.mapped(addr)?;
        }
        Ok(())
    }

    fn unmap_region(&self, addr: u64, region: &MemRegion) -> Result<()> {
        let callbacks = self.callbacks.lock();
        let ram_ranges: Vec<_> = ram_ranges(addr, region).collect();
        let ram_updated = !ram_ranges.is_empty();
        if ram_updated {
            self.ram_bus.update(|ram| {
                for (gpa, _) in ram_ranges {
                    ram.remove(gpa)?;
                }
                Ok(())
            })?;
        }
        let mut offset = 0;
        for range in &region.ranges {
            let gpa = addr + offset;
            match range {
                MemRange::Emulated(_) => {
                    let mut mmio_bus = self.mmio_bus.write();
                    mmio_bus.remove(gpa)?;
                }
                MemRange::Ram(r) => {
                    for callback in callbacks.changed.iter().rev() {
                        callback.ram_removed(gpa, r)?;
                    }
                }
                MemRange::DevMem { pages, dma_buf } => {
                    for callback in callbacks.changed.iter().rev() {
                        callback.dev_mem_removed(gpa, pages, dma_buf.as_ref().map(AsFd::as_fd))?;
                    }
                }
                MemRange::Span(_) => {}
            };
            offset += range.size();
        }
        if ram_updated {
            let ram = self.ram_bus.load();
            for callback in &callbacks.updated {
                callback.ram_updated(&ram)?;
            }
        }
        let region_callbacks = region.callbacks.lock();
        for callback in region_callbacks.iter() {
            callback.unmapped(addr)?;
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
        let mut io_regions = self.io_regions.lock();
        let io_regions = io_regions.drain(..);
        for (port, io_region) in io_regions {
            self.unmap_io_region(port as u16, &io_region)?;
        }
        Ok(())
    }

    pub fn mem_region_entries(&self) -> Vec<(u64, MemRegionEntry)> {
        let mut entries = vec![];
        let regions = self.regions.lock();
        for (start, region) in regions.iter() {
            let mut offset = 0;
            for entry in region.entries.iter() {
                entries.push((start + offset, *entry));
                offset += entry.size;
            }
        }
        entries
    }

    pub fn io_region_entries(&self) -> Vec<(u64, u64)> {
        let mut entries = vec![];
        let regions = self.io_regions.lock();
        for (start, region) in regions.iter() {
            entries.push((start, region.size()));
        }
        entries
    }

    pub fn add_io_dev(&self, port: u16, dev: Arc<dyn Mmio>) -> Result<()> {
        self.add_io_region(port, Arc::new(IoRegion::new(dev)))
    }

    pub fn add_io_region(&self, port: u16, region: Arc<IoRegion>) -> Result<()> {
        let mut regions = self.io_regions.lock();
        regions.add(port as u64, region.clone())?;
        #[cfg(target_arch = "x86_64")]
        {
            let mut io_bus = self.io_bus.write();
            io_bus.add(port as u64, region.range.clone())?;
        }
        #[cfg(target_arch = "aarch64")]
        {
            let mut mmio_bus = self.mmio_bus.write();
            mmio_bus.add(IO_START + port as u64, region.range.clone())?;
        }
        let callbacks = region.callbacks.lock();
        for callback in callbacks.iter() {
            callback.mapped(port as u64)?;
        }
        Ok(())
    }

    fn unmap_io_region(&self, port: u16, region: &IoRegion) -> Result<()> {
        #[cfg(target_arch = "x86_64")]
        {
            let mut io_bus = self.io_bus.write();
            io_bus.remove(port as u64)?;
        }
        #[cfg(target_arch = "aarch64")]
        {
            let mut mmio_bus = self.mmio_bus.write();
            mmio_bus.remove(IO_START + port as u64)?;
        }
        let callbacks = region.callbacks.lock();
        for callback in callbacks.iter() {
            callback.unmapped(port as u64)?;
        }
        Ok(())
    }

    pub fn remove_io_region(&self, port: u16) -> Result<Arc<IoRegion>> {
        let mut io_regions = self.io_regions.lock();
        let io_region = io_regions.remove(port as u64)?;
        self.unmap_io_region(port, &io_region)?;
        Ok(io_region)
    }

    pub fn mark_private_memory<V: Vm>(
        &self,
        vm: &V,
        gpa: u64,
        size: u64,
        private: bool,
    ) -> Result<()> {
        let regions = self.regions.lock();
        let end = gpa + size;
        let mut start = gpa;
        'out: while let Some((mut addr, region)) = regions.search_next(start) {
            let next_start = addr + region.size();
            for range in &region.ranges {
                let (MemRange::DevMem { pages, .. } | MemRange::Ram(pages)) = range else {
                    addr += range.size();
                    continue;
                };
                let range_end = addr + pages.size();
                if range_end <= start {
                    addr = range_end;
                    continue;
                }
                let gpa_start = std::cmp::max(addr, start);
                let gpa_end = std::cmp::min(end, range_end);
                if gpa_start >= gpa_end {
                    break 'out;
                }
                vm.mark_private_memory(gpa_start, gpa_end - gpa_start, private)?;
                start = gpa_end;
                addr = range_end;
            }
            if next_start >= end {
                break;
            }
            start = next_start;
        }
        Ok(())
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
    fn handle_action(&self, action: Action, none: VmEntry) -> Result<VmEntry> {
        match action {
            Action::None => Ok(none),
            Action::Shutdown => Ok(VmEntry::Shutdown),
            Action::Reset => Ok(VmEntry::Reboot),
            Action::ChangeLayout { callback } => {
                callback.change(self)?;
                Ok(none)
            }
        }
    }

    pub fn handle_mmio(&self, gpa: u64, write: Option<u64>, size: u8) -> Result<VmEntry> {
        let mmio_bus = self.mmio_bus.read();
        if let Some(val) = write {
            let action = mmio_bus.write(gpa, size, val)?;
            drop(mmio_bus);
            self.handle_action(action, VmEntry::None)
        } else {
            let data = mmio_bus.read(gpa, size)?;
            Ok(VmEntry::Mmio { data })
        }
    }

    #[cfg(target_arch = "x86_64")]
    pub fn handle_io(&self, port: u16, write: Option<u32>, size: u8) -> Result<VmEntry> {
        let io_bus = self.io_bus.read();
        if let Some(val) = write {
            let action = io_bus.write(port as u64, size, val as u64)?;
            drop(io_bus);
            self.handle_action(action, VmEntry::Io { data: None })
        } else {
            let data = io_bus.read(port as u64, size)? as u32;
            Ok(VmEntry::Io { data: Some(data) })
        }
    }
}

#[derive(Debug)]
pub struct MarkPrivateMemory<V> {
    pub vm: Arc<V>,
}

impl<V> LayoutChanged for MarkPrivateMemory<V>
where
    V: Vm,
{
    fn ram_added(&self, gpa: u64, pages: &ArcMemPages) -> Result<()> {
        self.vm.mark_private_memory(gpa, pages.size(), true)?;
        Ok(())
    }

    fn ram_removed(&self, _: u64, _: &ArcMemPages) -> Result<()> {
        Ok(())
    }

    fn dev_mem_added(&self, _: u64, _: &ArcMemPages, _: Option<BorrowedFd>) -> Result<()> {
        Ok(())
    }

    fn dev_mem_removed(&self, _: u64, _: &ArcMemPages, _: Option<BorrowedFd>) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
#[path = "mem_test.rs"]
mod tests;
