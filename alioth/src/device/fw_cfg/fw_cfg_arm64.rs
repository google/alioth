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
use std::io::{ErrorKind, Result};
use std::path::Path;

use parking_lot::Mutex;

use crate::arch::layout::FW_CFG_SIZE;
use crate::device::fw_cfg::{FW_CFG_KERNEL_DATA, FW_CFG_KERNEL_SIZE, FwCfg, FwCfgContent};
use crate::mem;
use crate::mem::emulated::{Action, Mmio};

const MMIO_FW_CFG_DATA: u64 = 0x00;
const MMIO_FW_CFG_SELECTOR: u64 = 0x08;
const MMIO_FW_CFG_DMA: u64 = 0x10;
const MMIO_FW_CFG_DMA_LO: u64 = 0x14;

impl FwCfg {
    pub fn add_kernel_data(&mut self, p: &Path) -> Result<()> {
        let file = File::open(p)?;
        let kernel_size =
            u32::try_from(file.metadata()?.len()).map_err(|_| ErrorKind::InvalidInput)?;
        self.known_items[FW_CFG_KERNEL_SIZE as usize] = FwCfgContent::Lu32(kernel_size.into());
        self.known_items[FW_CFG_KERNEL_DATA as usize] = FwCfgContent::File(0, file);
        Ok(())
    }
}

impl Mmio for Mutex<FwCfg> {
    fn size(&self) -> u64 {
        FW_CFG_SIZE
    }

    fn read(&self, offset: u64, size: u8) -> mem::Result<u64> {
        let mut fw_cfg = self.lock();
        let ret = match (offset, size) {
            (MMIO_FW_CFG_DATA, 1 | 2 | 4 | 8) => {
                let mut buf = [0u8; 8];
                for b in &mut buf[..size as usize] {
                    *b = fw_cfg.read_data();
                }
                u64::from_le_bytes(buf)
            }
            (MMIO_FW_CFG_SELECTOR, _) => {
                log::error!("fw_cfg: selector register is write-only.");
                0
            }
            (MMIO_FW_CFG_DMA, 8) => fw_cfg.dma_address.to_be(),
            (MMIO_FW_CFG_DMA, 4) => ((fw_cfg.dma_address >> 32) as u32).to_be() as u64,
            (MMIO_FW_CFG_DMA_LO, 4) => (fw_cfg.dma_address as u32).to_be() as u64,
            _ => {
                log::error!("fw_cfg: read unknown offset {offset:#x} with size {size}.");
                0
            }
        };
        Ok(ret)
    }

    fn write(&self, offset: u64, size: u8, val: u64) -> mem::Result<Action> {
        let mut fw_cfg = self.lock();
        match (offset, size) {
            (MMIO_FW_CFG_DATA, 1 | 2 | 4 | 8) => {
                for b in &val.to_le_bytes()[..size as usize] {
                    fw_cfg.write_data(*b);
                }
            }
            (MMIO_FW_CFG_SELECTOR, 2) => {
                fw_cfg.selector = u16::from_be(val as u16);
                fw_cfg.data_offset = 0;
            }
            (MMIO_FW_CFG_DMA, 8) => {
                fw_cfg.dma_address = u64::from_be(val);
                fw_cfg.do_dma();
            }
            (MMIO_FW_CFG_DMA, 4) => {
                fw_cfg.dma_address &= 0xffff_ffff;
                fw_cfg.dma_address |= (u32::from_be(val as u32) as u64) << 32;
            }
            (MMIO_FW_CFG_DMA_LO, 4) => {
                fw_cfg.dma_address &= !0xffff_ffff;
                fw_cfg.dma_address |= u32::from_be(val as u32) as u64;
                fw_cfg.do_dma();
            }
            _ => log::error!(
                "fw_cfg: write 0x{val:0width$x} to unknown offset {offset:#x} with size {size}.",
                width = 2 * size as usize,
            ),
        }
        Ok(Action::None)
    }
}

#[cfg(test)]
#[path = "fw_cfg_arm64_test.rs"]
pub(super) mod tests;
