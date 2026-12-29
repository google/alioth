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

use std::cmp::max;
use std::fmt::Debug;
use std::iter::zip;
use std::mem::size_of;
use std::sync::Arc;

use alioth_macros::Layout;
use parking_lot::RwLock;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

use crate::mem::MemRegionCallback;
use crate::mem::addressable::SlotBackend;
use crate::mem::emulated::{Action, ChangeLayout, Mmio};
use crate::pci::cap::PciCapList;
use crate::pci::{Bdf, PciBar, Result};
use crate::{assign_bits, bitflags, consts, impl_mmio_for_zerocopy, mask_bits, mem};

pub trait PciConfigArea: Mmio {
    fn reset(&self) -> Result<()>;
}

impl Mmio for Box<dyn PciConfigArea> {
    fn read(&self, offset: u64, size: u8) -> mem::Result<u64> {
        Mmio::read(self.as_ref(), offset, size)
    }

    fn write(&self, offset: u64, size: u8, val: u64) -> mem::Result<Action> {
        Mmio::write(self.as_ref(), offset, size, val)
    }

    fn size(&self) -> u64 {
        Mmio::size(self.as_ref())
    }
}

impl SlotBackend for Box<dyn PciConfigArea> {
    fn size(&self) -> u64 {
        Mmio::size(self.as_ref())
    }
}

bitflags! {
    pub struct Command(u16) {
        INTX_DISABLE = 1 << 10;
        SERR = 1 << 8;
        PARITY_ERR = 1 << 6;
        BUS_MASTER = 1 << 2;
        MEM = 1 << 1;
        IO = 1 << 0;
        WRITABLE_BITS = Self::INTX_DISABLE.bits()
            | Self::SERR.bits()
            | Self::PARITY_ERR.bits()
            | Self::BUS_MASTER.bits()
            | Self::MEM.bits()
            | Self::IO.bits();
    }
}

bitflags! {
    pub struct Status(u16) {
        PARITY_ERR = 1 << 15;
        SYSTEM_ERR = 1 << 14;
        RECEIVED_MASTER_ABORT = 1 << 13;
        RECEIVED_TARGET_ABORT = 1 << 12;
        SIGNALED_TARGET_ABORT = 1 << 11;
        MASTER_PARITY_ERR = 1 << 8;
        CAP = 1 << 4;
        INTX = 1 << 3;
        IMMEDIATE_READINESS = 1 << 0;
        RW1C_BITS = Self::PARITY_ERR.bits()
            | Self::SYSTEM_ERR.bits()
            | Self::RECEIVED_MASTER_ABORT.bits()
            | Self::RECEIVED_TARGET_ABORT.bits()
            | Self::SIGNALED_TARGET_ABORT.bits()
            | Self::MASTER_PARITY_ERR.bits();
    }
}

consts! {
    pub struct HeaderType(u8) {
        DEVICE = 0;
        BRIDGE = 1;
    }
}

#[derive(Debug, Clone, Default, FromBytes, Immutable, KnownLayout, IntoBytes, Layout)]
#[repr(C, align(8))]
pub struct CommonHeader {
    pub vendor: u16,
    pub device: u16,
    pub command: Command,
    pub status: Status,
    pub revision: u8,
    pub prog_if: u8,
    pub subclass: u8,
    pub class: u8,
    pub cache_line_size: u8,
    pub latency_timer: u8,
    pub header_type: HeaderType,
    pub bist: u8,
}

#[derive(Debug, Clone, Default, FromBytes, Immutable, KnownLayout, IntoBytes, Layout)]
#[repr(C, align(8))]
pub struct DeviceHeader {
    pub common: CommonHeader,
    pub bars: [u32; 6],
    pub cardbus_cis_pointer: u32,
    pub subsystem_vendor: u16,
    pub subsystem: u16,
    pub expansion_rom: u32,
    pub capability_pointer: u8,
    pub reserved: [u8; 7],
    pub intx_line: u8,
    pub intx_pin: u8,
    pub min_gnt: u8,
    pub max_lat: u8,
}
impl_mmio_for_zerocopy!(DeviceHeader);

pub const fn offset_bar(index: usize) -> usize {
    size_of::<CommonHeader>() + index * size_of::<u32>()
}

pub const OFFSET_BAR0: usize = offset_bar(0);
pub const OFFSET_BAR5: usize = offset_bar(5);

pub const BAR_PREFETCHABLE: u32 = 0b1000;
pub const BAR_MEM64: u32 = 0b0100;
pub const BAR_MEM32: u32 = 0b0000;
pub const BAR_IO: u32 = 0b01;

pub const BAR_IO_MASK: u32 = 0b11;
pub const BAR_MEM_MASK: u32 = 0b1111;

/// The registers of a configuration space header that has `N` BARs.
///
/// Command, Status and the BARs work the same way in every header layout
/// and are emulated by [`EmulatedHeader`]. The layout handles the rest of
/// its registers.
pub trait HeaderRegs<const N: usize>: Debug + Send + Sync + 'static {
    fn common(&self) -> &CommonHeader;
    fn common_mut(&mut self) -> &mut CommonHeader;
    fn bars(&self) -> &[u32; N];
    fn bars_mut(&mut self) -> &mut [u32; N];
    fn read(&self, offset: u64, size: u8) -> mem::Result<u64>;
    /// Handles a write that does not go to Command, Status or a BAR.
    fn write_other(&mut self, bdf: Bdf, offset: usize, size: usize, val: u64);
}

impl HeaderRegs<6> for DeviceHeader {
    fn common(&self) -> &CommonHeader {
        &self.common
    }

    fn common_mut(&mut self) -> &mut CommonHeader {
        &mut self.common
    }

    fn bars(&self) -> &[u32; 6] {
        &self.bars
    }

    fn bars_mut(&mut self) -> &mut [u32; 6] {
        &mut self.bars
    }

    fn read(&self, offset: u64, size: u8) -> mem::Result<u64> {
        Mmio::read(self, offset, size)
    }

    fn write_other(&mut self, bdf: Bdf, offset: usize, size: usize, val: u64) {
        match (offset, size) {
            DeviceHeader::LAYOUT_EXPANSION_ROM => {
                log::info!("{bdf}: write {val:#010x} to expansion_rom: ignored");
            }
            _ => {
                log::warn!(
                    "{bdf}: unknown write: offset = {offset:#x}, size = {size}, val = {val:#x}"
                );
            }
        }
    }
}

#[derive(Debug)]
struct UpdateCommandCallback<const N: usize> {
    pci_bars: [PciBar; N],
    bars: [u32; N],
    changed: Command,
    current: Command,
}

impl<const N: usize> ChangeLayout for UpdateCommandCallback<N> {
    fn change(&self, memory: &mem::Memory) -> mem::Result<()> {
        for (i, (pci_bar, bar)) in zip(&self.pci_bars, self.bars).enumerate() {
            match pci_bar {
                PciBar::Empty => {}
                PciBar::Mem(region) => {
                    if !self.changed.contains(Command::MEM) {
                        continue;
                    }
                    let mut addr = (bar & !BAR_MEM_MASK) as u64;
                    if bar & BAR_MEM64 == BAR_MEM64 {
                        addr |= (self.bars[i + 1] as u64) << 32;
                    }
                    if self.current.contains(Command::MEM) {
                        memory.add_region(addr, region.clone())?;
                    } else {
                        memory.remove_region(addr)?;
                    }
                }
                PciBar::Io(region) => {
                    if !self.changed.contains(Command::IO) {
                        continue;
                    }
                    let port = (bar & !BAR_IO_MASK) as u16;
                    if self.current.contains(Command::IO) {
                        memory.add_io_region(port, region.clone())?;
                    } else {
                        memory.remove_io_region(port)?;
                    }
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug)]
struct MoveBarCallback {
    bdf: Bdf,
    src: u64,
    dst: u64,
}

impl ChangeLayout for MoveBarCallback {
    fn change(&self, memory: &mem::Memory) -> mem::Result<()> {
        log::debug!(
            "{}: moving bar from {:#x} to {:#x}...",
            self.bdf,
            self.src,
            self.dst
        );
        if self.src as u32 & BAR_IO == BAR_IO {
            let src_port = self.src & !(BAR_IO_MASK as u64);
            let dst_port = self.dst & !(BAR_IO_MASK as u64);
            let region = memory.remove_io_region(src_port as u16)?;
            memory.add_io_region(dst_port as u16, region)?;
        } else {
            let src_addr = self.src & !(BAR_MEM_MASK as u64);
            let dst_addr = self.dst & !(BAR_MEM_MASK as u64);
            let region = memory.remove_region(src_addr)?;
            memory.add_region(dst_addr, region)?;
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct HeaderData<H, const N: usize> {
    header: H,
    bar_masks: [u32; N],
    bdf: Bdf,
}

impl<H: HeaderRegs<N>, const N: usize> HeaderData<H, N> {
    pub fn set_bar(&mut self, index: usize, val: u32) -> (u32, u32) {
        let mask = self.bar_masks[index];
        let old_val = self.header.bars()[index];
        let masked_val = mask_bits!(old_val, val, mask);
        self.header.bars_mut()[index] = masked_val;
        log::info!(
            "{}: bar {index}: set to {val:#010x}, update: {old_val:#010x} -> {masked_val:#010x}",
            self.bdf
        );
        (old_val, masked_val)
    }

    pub fn get_bar(&self, index: usize) -> (u32, u32) {
        (self.header.bars()[index], self.bar_masks[index])
    }

    pub fn set_command(&mut self, command: Command) {
        self.header.common_mut().command = command;
    }

    fn write_command(&mut self, val: u16, pci_bars: &[PciBar; N]) -> Option<Box<dyn ChangeLayout>> {
        let bdf = self.bdf;
        let val = Command::from_bits_retain(val);
        let common = self.header.common_mut();
        let old = common.command;
        assign_bits!(common.command, val, Command::WRITABLE_BITS);
        let current = common.command;
        log::trace!("{bdf}: write command: {val:x?}\n   {old:x?}\n-> {current:x?}",);
        let changed = old ^ current;
        if !(changed & (Command::MEM | Command::IO)).is_empty() {
            Some(Box::new(UpdateCommandCallback {
                pci_bars: pci_bars.clone(),
                bars: *self.header.bars(),
                changed,
                current,
            }))
        } else {
            None
        }
    }

    fn write_status(&mut self, val: u16) {
        let bdf = self.bdf;
        let val = Status::from_bits_retain(val);
        let common = self.header.common_mut();
        let old = common.status;
        common.status &= !(val & Status::RW1C_BITS);
        log::trace!(
            "{bdf}: write status: {val:x?}\n   {old:x?}\n-> {:x?}",
            common.status,
        );
    }

    fn write_bar(
        &mut self,
        bar_index: usize,
        val: u32,
        pci_bars: &[PciBar; N],
    ) -> Option<Box<dyn ChangeLayout>> {
        let bdf = self.bdf;
        let bars = self.header.bars();
        let mask = self.bar_masks[bar_index];
        let old_val = bars[bar_index];
        let masked_val = mask_bits!(old_val, val, mask);
        if old_val == masked_val {
            return None;
        }
        log::info!(
            "{bdf}: updating bar {bar_index}: {old_val:#010x} -> {masked_val:#010x}, mask={mask:#010x}",
        );
        let command = self.header.common().command;
        match &pci_bars[bar_index] {
            PciBar::Io(_) if command.contains(Command::IO) => Some(Box::new(MoveBarCallback {
                bdf,
                src: old_val as u64,
                dst: masked_val as u64,
            })),
            PciBar::Mem(_) if command.contains(Command::MEM) => {
                let hi_32 = if old_val & BAR_MEM64 == BAR_MEM64 {
                    (bars[bar_index + 1] as u64) << 32
                } else {
                    0
                };
                Some(Box::new(MoveBarCallback {
                    bdf,
                    src: old_val as u64 | hi_32,
                    dst: masked_val as u64 | hi_32,
                }))
            }
            PciBar::Empty
                if command.contains(Command::MEM)
                    && bar_index > 0
                    && bars[bar_index - 1] & BAR_MEM64 == BAR_MEM64 =>
            {
                let lo_32 = bars[bar_index - 1] as u64;
                Some(Box::new(MoveBarCallback {
                    bdf,
                    src: lo_32 | ((old_val as u64) << 32),
                    dst: lo_32 | ((masked_val as u64) << 32),
                }))
            }
            _ => {
                self.header.bars_mut()[bar_index] = masked_val;
                log::info!(
                    "{bdf}: bar {bar_index}: write {val:#010x}, update: {old_val:#010x} -> {masked_val:#010x}"
                );
                None
            }
        }
    }
}

#[derive(Debug)]
struct BarCallback<H, const N: usize> {
    index: u8,
    header: Arc<RwLock<HeaderData<H, N>>>,
}

impl<H: HeaderRegs<N>, const N: usize> MemRegionCallback for BarCallback<H, N> {
    fn mapped(&self, addr: u64) -> mem::Result<()> {
        let mut header = self.header.write();
        let (old, _) = header.get_bar(self.index as usize);
        header.set_bar(self.index as usize, addr as u32);
        if old & (BAR_IO | BAR_MEM64) == BAR_MEM64 {
            header.set_bar(self.index as usize + 1, (addr >> 32) as u32);
        }
        Ok(())
    }
}

pub trait PciConfigHeader: PciConfigArea {
    fn set_bdf(&self, bdf: Bdf);
    fn num_bars(&self) -> usize;
    /// Returns the value and the writable mask of a BAR.
    fn get_bar(&self, index: usize) -> (u32, u32);
    /// Writes a BAR and returns its old and its new value.
    fn set_bar(&self, index: usize, val: u32) -> (u32, u32);
}

/// An emulated configuration space header with the registers `H` and `N`
/// BARs.
#[derive(Debug)]
pub struct EmulatedHeader<H, const N: usize> {
    pub data: Arc<RwLock<HeaderData<H, N>>>,
    pub bars: [PciBar; N],
}

pub type EmulatedDeviceHeader = EmulatedHeader<DeviceHeader, 6>;

impl<H: HeaderRegs<N>, const N: usize> EmulatedHeader<H, N> {
    pub fn new(header: H, bars: [PciBar; N]) -> Self {
        let mut bar_masks = [0u32; N];
        let mut mask_hi = 0;
        for ((bar, &val), mask) in bars.iter().zip(header.bars()).zip(&mut bar_masks) {
            match bar {
                PciBar::Empty => {
                    *mask = mask_hi;
                    mask_hi = 0;
                }
                PciBar::Io(region) => {
                    debug_assert_eq!(val & BAR_IO_MASK, BAR_IO);
                    let size = max(region.size().next_power_of_two(), 1 << 2);
                    *mask = !(size - 1) as u32;
                }
                PciBar::Mem(region) => {
                    debug_assert_ne!(val & BAR_IO_MASK, BAR_IO);
                    let size = max(region.size().next_power_of_two(), 4 << 10);
                    let mask_64 = !(size - 1);
                    *mask = mask_64 as u32;
                    if BAR_MEM64 & val == BAR_MEM64 {
                        mask_hi = (mask_64 >> 32) as u32;
                    }
                }
            }
        }

        let data = Arc::new(RwLock::new(HeaderData {
            header,
            bar_masks,
            bdf: Bdf(0),
        }));

        for (index, bar) in bars.iter().enumerate() {
            let callbacks = match bar {
                PciBar::Empty => continue,
                PciBar::Mem(region) => &region.callbacks,
                PciBar::Io(region) => &region.callbacks,
            };
            callbacks.lock().push(Box::new(BarCallback {
                index: index as u8,
                header: data.clone(),
            }));
        }

        Self { data, bars }
    }

    pub fn set_bdf(&self, bdf: Bdf) {
        self.data.write().bdf = bdf
    }

    pub fn set_command(&self, command: Command) {
        let mut header = self.data.write();
        header.set_command(command)
    }
}

impl<H: HeaderRegs<N>, const N: usize> Mmio for EmulatedHeader<H, N> {
    fn size(&self) -> u64 {
        0x40
    }

    fn read(&self, offset: u64, size: u8) -> mem::Result<u64> {
        let data = self.data.read();
        data.header.read(offset, size)
    }

    fn write(&self, offset: u64, size: u8, val: u64) -> mem::Result<Action> {
        let mut data = self.data.write();
        let callback = match (offset as usize, size as usize) {
            CommonHeader::LAYOUT_COMMAND => data.write_command(val as u16, &self.bars),
            CommonHeader::LAYOUT_STATUS => {
                data.write_status(val as u16);
                None
            }
            (offset, 4) if (OFFSET_BAR0..=offset_bar(N - 1)).contains(&offset) => {
                let bar_index = (offset - OFFSET_BAR0) >> 2;
                data.write_bar(bar_index, val as u32, &self.bars)
            }
            (offset, size) => {
                let bdf = data.bdf;
                data.header.write_other(bdf, offset, size, val);
                None
            }
        };
        if let Some(callback) = callback {
            Ok(Action::ChangeLayout { callback })
        } else {
            Ok(Action::None)
        }
    }
}

impl<H: HeaderRegs<N>, const N: usize> PciConfigArea for EmulatedHeader<H, N> {
    fn reset(&self) -> Result<()> {
        let mut header = self.data.write();
        header.set_command(Command::empty());
        Ok(())
    }
}

impl<H: HeaderRegs<N>, const N: usize> PciConfigHeader for EmulatedHeader<H, N> {
    fn set_bdf(&self, bdf: Bdf) {
        self.data.write().bdf = bdf
    }

    fn num_bars(&self) -> usize {
        N
    }

    fn get_bar(&self, index: usize) -> (u32, u32) {
        self.data.read().get_bar(index)
    }

    fn set_bar(&self, index: usize, val: u32) -> (u32, u32) {
        self.data.write().set_bar(index, val)
    }
}

pub trait PciConfig: Mmio {
    fn get_header(&self) -> &dyn PciConfigHeader;
    fn reset(&self) -> Result<()>;
}

#[derive(Debug)]
pub struct EmulatedConfig<H = EmulatedDeviceHeader> {
    pub header: H,
    pub caps: PciCapList,
}

impl<H: PciConfigHeader> Mmio for EmulatedConfig<H> {
    fn read(&self, offset: u64, size: u8) -> mem::Result<u64> {
        if offset < self.header.size() {
            self.header.read(offset, size)
        } else {
            self.caps.read(offset, size)
        }
    }

    fn write(&self, offset: u64, size: u8, val: u64) -> mem::Result<Action> {
        if offset < self.header.size() {
            self.header.write(offset, size, val)
        } else {
            self.caps.write(offset, size, val)
        }
    }

    fn size(&self) -> u64 {
        4096
    }
}

impl EmulatedConfig {
    pub fn new_device(
        mut header: DeviceHeader,
        bars: [PciBar; 6],
        caps: PciCapList,
    ) -> EmulatedConfig {
        if !caps.is_empty() {
            header.common.status |= Status::CAP;
            header.capability_pointer = size_of::<DeviceHeader>() as u8;
        }
        EmulatedConfig {
            header: EmulatedDeviceHeader::new(header, bars),
            caps,
        }
    }
}

impl<H: PciConfigHeader> PciConfig for EmulatedConfig<H> {
    fn get_header(&self) -> &dyn PciConfigHeader {
        &self.header
    }

    fn reset(&self) -> Result<()> {
        self.header.reset()?;
        self.caps.reset()
    }
}

#[cfg(test)]
#[path = "config_test.rs"]
pub(super) mod tests;
