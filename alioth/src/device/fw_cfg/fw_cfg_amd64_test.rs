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

use parking_lot::Mutex;

use crate::arch::layout::{PORT_FW_CFG_DMA_HI, PORT_FW_CFG_DMA_LO, PORT_FW_CFG_SELECTOR};
use crate::device::fw_cfg::FwCfg;
use crate::mem::emulated::Mmio;

pub(in crate::device::fw_cfg) fn select_item(dev: &Mutex<FwCfg>, selector: u16) {
    dev.write(0, 2, selector as u64).unwrap();
}

pub(in crate::device::fw_cfg) fn trigger_dma(dev: &Mutex<FwCfg>, dma_gpa: u64) {
    let dma_hi_off = (PORT_FW_CFG_DMA_HI - PORT_FW_CFG_SELECTOR) as u64;
    let dma_lo_off = (PORT_FW_CFG_DMA_LO - PORT_FW_CFG_SELECTOR) as u64;
    let hi = (dma_gpa >> 32) as u32;
    let lo = (dma_gpa & 0xffff_ffff) as u32;
    if hi != 0 {
        dev.write(dma_hi_off, 4, hi.to_be() as u64).unwrap();
    }
    dev.write(dma_lo_off, 4, lo.to_be() as u64).unwrap();
}
