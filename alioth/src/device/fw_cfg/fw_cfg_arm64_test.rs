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

use std::fs;
use std::io::Read;

use assert_matches::assert_matches;
use parking_lot::Mutex;
use tempfile::TempDir;

use crate::arch::layout::FW_CFG_SIZE;
use crate::device::fw_cfg::aarch64::{
    MMIO_FW_CFG_DATA, MMIO_FW_CFG_DMA, MMIO_FW_CFG_DMA_LO, MMIO_FW_CFG_SELECTOR,
};
use crate::device::fw_cfg::{
    FW_CFG_FILE_DIR, FW_CFG_FILE_FIRST, FW_CFG_ID, FW_CFG_KERNEL_DATA, FW_CFG_KERNEL_SIZE,
    FW_CFG_SIGNATURE, FwCfg, FwCfgContent, FwCfgDmaAccess, FwCfgItem, SELECTOR_WR, tests,
};
use crate::mem::emulated::{Action, Mmio};

pub(in crate::device::fw_cfg) fn select_item(dev: &Mutex<FwCfg>, selector: u16) {
    dev.write(MMIO_FW_CFG_SELECTOR, 2, selector.to_be() as u64)
        .unwrap();
}

pub(in crate::device::fw_cfg) fn trigger_dma(dev: &Mutex<FwCfg>, dma_gpa: u64) {
    dev.write(MMIO_FW_CFG_DMA, 8, dma_gpa.to_be()).unwrap();
}

#[test]
fn test_fw_cfg_mmio_registers_and_dma() {
    let bus = tests::create_test_ram_bus();
    let item = FwCfgItem {
        name: "etc/test-item".to_owned(),
        content: FwCfgContent::Slice(b"0123456789abcdef"),
    };
    let dev = Mutex::new(FwCfg::new(bus.clone(), vec![item]).unwrap());
    assert_eq!(dev.size(), FW_CFG_SIZE);

    // Probe signature ("QEMU" via 32-bit read, matching EDK2 QemuFwCfgMmioPei).
    select_item(&dev, FW_CFG_SIGNATURE);
    let sig32 = dev.read(MMIO_FW_CFG_DATA, 4).unwrap() as u32;
    assert_eq!(sig32.to_le_bytes(), *b"QEMU");

    // 64-bit read of full signature ("QEMU CFG").
    select_item(&dev, FW_CFG_SIGNATURE);
    let sig64 = dev.read(MMIO_FW_CFG_DATA, 8).unwrap();
    assert_eq!(sig64.to_le_bytes(), *b"QEMU CFG");

    // Feature bitmap reports DMA support (bit 1).
    select_item(&dev, FW_CFG_ID);
    let features = dev.read(MMIO_FW_CFG_DATA, 4).unwrap() as u32;
    assert_eq!(features, 0b11);

    // Mixed 1/2/4/8-byte data reads stream consecutive bytes in little-endian lanes.
    select_item(&dev, FW_CFG_FILE_FIRST);
    assert_eq!(
        dev.read(MMIO_FW_CFG_DATA, 8).unwrap().to_le_bytes(),
        *b"01234567"
    );
    assert_eq!(
        (dev.read(MMIO_FW_CFG_DATA, 4).unwrap() as u32).to_le_bytes(),
        *b"89ab"
    );
    assert_eq!(
        (dev.read(MMIO_FW_CFG_DATA, 2).unwrap() as u16).to_le_bytes(),
        *b"cd"
    );
    assert_eq!(dev.read(MMIO_FW_CFG_DATA, 1).unwrap() as u8, b'e');
    assert_eq!(dev.read(MMIO_FW_CFG_DATA, 1).unwrap() as u8, b'f');

    // File directory lookup (count + entry header) via big-endian selector.
    select_item(&dev, FW_CFG_FILE_DIR);
    let count = u32::from_be(dev.read(MMIO_FW_CFG_DATA, 4).unwrap() as u32);
    assert_eq!(count, 1);
    let file_size = u32::from_be(dev.read(MMIO_FW_CFG_DATA, 4).unwrap() as u32);
    assert_eq!(file_size, 16);
    let file_sel = u16::from_be(dev.read(MMIO_FW_CFG_DATA, 2).unwrap() as u16);
    assert_eq!(file_sel, FW_CFG_FILE_FIRST);

    // 64-bit big-endian DMA write at +0x10 (AArch64 EDK2 path) above 4 GiB.
    let high_dma_gpa = 0x2_0000_0000;
    let high_buf_gpa = 0x2_0000_0100;
    let access = FwCfgDmaAccess {
        control: (((FW_CFG_FILE_FIRST as u32) << 16) | (1 << 3) | (1 << 1)).into(),
        length: 8u32.into(),
        address: high_buf_gpa.into(),
    };
    bus.write_t(high_dma_gpa, &access).unwrap();
    trigger_dma(&dev, high_dma_gpa);
    let resp: FwCfgDmaAccess = bus.read_t(high_dma_gpa).unwrap();
    assert_eq!(u32::from(resp.control), 0);
    assert_eq!(bus.read_t::<[u8; 8]>(high_buf_gpa).unwrap(), *b"01234567");

    // Split 32-bit DMA write (+0x10 hi, +0x14 lo).
    let low_dma_gpa = 0x1000;
    let low_buf_gpa = 0x1100;
    let access = FwCfgDmaAccess {
        control: (((FW_CFG_SIGNATURE as u32) << 16) | (1 << 3) | (1 << 1)).into(),
        length: 4u32.into(),
        address: low_buf_gpa.into(),
    };
    bus.write_t(low_dma_gpa, &access).unwrap();
    dev.write(MMIO_FW_CFG_DMA, 4, 0u32.to_be() as u64).unwrap();
    dev.write(MMIO_FW_CFG_DMA_LO, 4, (low_dma_gpa as u32).to_be() as u64)
        .unwrap();
    let resp: FwCfgDmaAccess = bus.read_t(low_dma_gpa).unwrap();
    assert_eq!(u32::from(resp.control), 0);
    assert_eq!(bus.read_t::<[u8; 4]>(low_buf_gpa).unwrap(), *b"QEMU");

    // DMA_HI write (without triggering) + 8B/4B DMA register readbacks.
    dev.write(MMIO_FW_CFG_DMA, 4, 0x1234_5678u32.to_be() as u64)
        .unwrap();
    assert_eq!(
        u32::from_be(dev.read(MMIO_FW_CFG_DMA, 4).unwrap() as u32),
        0x1234_5678
    );
    assert_eq!(
        u32::from_be(dev.read(MMIO_FW_CFG_DMA_LO, 4).unwrap() as u32),
        0
    );
    assert_eq!(
        u64::from_be(dev.read(MMIO_FW_CFG_DMA, 8).unwrap()),
        0x1234_5678_0000_0000
    );

    // Write-only selector reads 0; data writes & invalid offsets/widths are safe no-ops.
    assert_eq!(dev.read(MMIO_FW_CFG_SELECTOR, 2).unwrap(), 0);
    select_item(&dev, FW_CFG_SIGNATURE | SELECTOR_WR);
    assert_matches!(
        dev.write(MMIO_FW_CFG_DATA, 4, 0x1122_3344),
        Ok(Action::None)
    );
    assert_eq!(dev.read(0x20, 4).unwrap(), 0);
    assert_matches!(dev.write(0x20, 4, 0), Ok(Action::None));
}

#[test]
fn test_fw_cfg_arm64_add_kernel_data() {
    let dir = TempDir::new().unwrap();
    let kernel_path = dir.path().join("Image");
    fs::write(&kernel_path, b"arm64-kernel-img").unwrap();

    let bus = tests::create_test_ram_bus();
    let mut fw_cfg = FwCfg::new(bus, vec![]).unwrap();
    fw_cfg.add_kernel_data(&kernel_path).unwrap();

    let mut size_buf = [0u8; 4];
    fw_cfg.known_items[FW_CFG_KERNEL_SIZE as usize]
        .access(0)
        .read_exact(&mut size_buf)
        .unwrap();
    assert_eq!(u32::from_le_bytes(size_buf), 16);

    let mut data_buf = Vec::new();
    fw_cfg.known_items[FW_CFG_KERNEL_DATA as usize]
        .access(0)
        .read_to_end(&mut data_buf)
        .unwrap();
    assert_eq!(data_buf, b"arm64-kernel-img");

    assert!(fw_cfg.add_kernel_data(&dir.path().join("missing")).is_err());
}
