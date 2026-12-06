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

use std::fs::File;
use std::io::Result;
use std::mem::size_of;
use std::os::unix::fs::FileExt;
use std::path::Path;

use parking_lot::Mutex;
use zerocopy::{FromBytes, IntoBytes};

use crate::arch::layout::{
    PORT_FW_CFG_DATA, PORT_FW_CFG_DMA_HI, PORT_FW_CFG_DMA_LO, PORT_FW_CFG_SELECTOR,
};
use crate::device::fw_cfg::{
    FW_CFG_KERNEL_DATA, FW_CFG_KERNEL_SIZE, FW_CFG_SETUP_DATA, FW_CFG_SETUP_SIZE, FwCfg,
    FwCfgContent, FwCfgItem,
};
use crate::loader::linux::bootparams::{
    BootE820Entry, BootParams, E820_ACPI, E820_PMEM, E820_RAM, E820_RESERVED,
};
use crate::mem::emulated::{Action, Mmio};
use crate::mem::{self, MemRegionEntry, MemRegionType};

impl FwCfg {
    pub(crate) fn add_e820(&mut self, mem_regions: &[(u64, MemRegionEntry)]) -> Result<()> {
        let mut bytes = vec![];
        for (addr, region) in mem_regions.iter() {
            let type_ = match region.type_ {
                MemRegionType::Ram => E820_RAM,
                MemRegionType::Reserved => E820_RESERVED,
                MemRegionType::Acpi => E820_ACPI,
                MemRegionType::Pmem => E820_PMEM,
                MemRegionType::Hidden => continue,
            };
            let entry = BootE820Entry {
                addr: *addr,
                size: region.size,
                type_,
            };
            bytes.extend_from_slice(entry.as_bytes());
        }
        let item = FwCfgItem {
            name: "etc/e820".to_owned(),
            content: FwCfgContent::Bytes(bytes),
        };
        self.add_item(item)
    }

    pub fn add_kernel_data(&mut self, p: &Path) -> Result<()> {
        let file = File::open(p)?;
        let mut buffer = vec![0u8; size_of::<BootParams>()];
        file.read_exact_at(&mut buffer, 0)?;
        let bp = BootParams::mut_from_bytes(&mut buffer).unwrap();
        if bp.hdr.setup_sects == 0 {
            bp.hdr.setup_sects = 4;
        }
        bp.hdr.type_of_loader = 0xff;
        let kernel_start = (bp.hdr.setup_sects as usize + 1) * 512;
        self.known_items[FW_CFG_SETUP_SIZE as usize] =
            FwCfgContent::Lu32((buffer.len() as u32).into());
        self.known_items[FW_CFG_SETUP_DATA as usize] = FwCfgContent::Bytes(buffer);
        self.known_items[FW_CFG_KERNEL_SIZE as usize] =
            FwCfgContent::Lu32((file.metadata()?.len() as u32 - kernel_start as u32).into());
        self.known_items[FW_CFG_KERNEL_DATA as usize] =
            FwCfgContent::File(kernel_start as u64, file);
        Ok(())
    }
}

impl Mmio for Mutex<FwCfg> {
    fn size(&self) -> u64 {
        16
    }

    fn read(&self, offset: u64, size: u8) -> mem::Result<u64> {
        let mut fw_cfg = self.lock();
        let port = offset as u16 + PORT_FW_CFG_SELECTOR;
        let ret = match (port, size) {
            (PORT_FW_CFG_SELECTOR, _) => {
                log::error!("fw_cfg: selector register is write-only.");
                0
            }
            (PORT_FW_CFG_DATA, 1) => fw_cfg.read_data() as u64,
            (PORT_FW_CFG_DMA_HI, 4) => {
                let addr = fw_cfg.dma_address;
                let addr_hi = (addr >> 32) as u32;
                addr_hi.to_be() as u64
            }
            (PORT_FW_CFG_DMA_LO, 4) => {
                let addr = fw_cfg.dma_address;
                let addr_lo = (addr & 0xffff_ffff) as u32;
                addr_lo.to_be() as u64
            }
            _ => {
                log::error!("fw_cfg: read unknown port {port:#x} with size {size}.");
                0
            }
        };
        Ok(ret)
    }

    fn write(&self, offset: u64, size: u8, val: u64) -> mem::Result<Action> {
        let mut fw_cfg = self.lock();
        let port = offset as u16 + PORT_FW_CFG_SELECTOR;
        match (port, size) {
            (PORT_FW_CFG_SELECTOR, 2) => {
                fw_cfg.selector = val as u16;
                fw_cfg.data_offset = 0;
            }
            (PORT_FW_CFG_DATA, 1) => fw_cfg.write_data(val as u8),
            (PORT_FW_CFG_DMA_HI, 4) => {
                fw_cfg.dma_address &= 0xffff_ffff;
                fw_cfg.dma_address |= (u32::from_be(val as u32) as u64) << 32;
            }
            (PORT_FW_CFG_DMA_LO, 4) => {
                fw_cfg.dma_address &= !0xffff_ffff;
                fw_cfg.dma_address |= u32::from_be(val as u32) as u64;
                fw_cfg.do_dma();
            }
            _ => log::error!(
                "fw_cfg: write 0x{val:0width$x} to unknown port {port:#x}.",
                width = 2 * size as usize,
            ),
        };
        Ok(Action::None)
    }
}

#[cfg(test)]
#[path = "fw_cfg_amd64_test.rs"]
pub(super) mod tests;
