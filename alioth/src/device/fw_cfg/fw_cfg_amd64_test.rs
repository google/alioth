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
use zerocopy::FromBytes;

use crate::arch::layout::{
    PORT_FW_CFG_DATA, PORT_FW_CFG_DMA_HI, PORT_FW_CFG_DMA_LO, PORT_FW_CFG_SELECTOR,
};
use crate::device::fw_cfg::{
    FW_CFG_FILE_FIRST, FW_CFG_ID, FW_CFG_KERNEL_DATA, FW_CFG_KERNEL_SIZE, FW_CFG_SETUP_DATA,
    FW_CFG_SETUP_SIZE, FW_CFG_SIGNATURE, FwCfg, SELECTOR_WR, tests,
};
use crate::loader::linux::bootparams::{
    BootE820Entry, BootParams, E820_ACPI, E820_PMEM, E820_RAM, E820_RESERVED,
};
use crate::mem::emulated::{Action, Mmio};
use crate::mem::{MemRegionEntry, MemRegionType};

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

#[test]
fn test_fw_cfg_pio_registers_and_edge_cases() {
    let bus = tests::create_test_ram_bus();
    let dev = Mutex::new(FwCfg::new(bus, vec![]).unwrap());
    assert_eq!(dev.size(), 16);

    let data_off = (PORT_FW_CFG_DATA - PORT_FW_CFG_SELECTOR) as u64;
    let dma_hi_off = (PORT_FW_CFG_DMA_HI - PORT_FW_CFG_SELECTOR) as u64;
    let dma_lo_off = (PORT_FW_CFG_DMA_LO - PORT_FW_CFG_SELECTOR) as u64;

    // Stream signature bytes and verify trailing 0 past EOF.
    select_item(&dev, FW_CFG_SIGNATURE);
    let mut sig = [0u8; 9];
    for b in &mut sig {
        *b = dev.read(data_off, 1).unwrap() as u8;
    }
    assert_eq!(&sig[..8], b"QEMU CFG");
    assert_eq!(sig[8], 0);

    // Feature bitmap reports DMA support (0b11).
    select_item(&dev, FW_CFG_ID);
    let mut feat = [0u8; 4];
    for b in &mut feat {
        *b = dev.read(data_off, 1).unwrap() as u8;
    }
    assert_eq!(u32::from_le_bytes(feat), 0b11);

    // Nonexistent selector streams 0.
    select_item(&dev, FW_CFG_FILE_FIRST + 5);
    assert_eq!(dev.read(data_off, 1).unwrap(), 0);

    // DMA_HI write (without triggering DMA) + DMA_HI / DMA_LO big-endian readback.
    dev.write(dma_hi_off, 4, 0x1234_5678u32.to_be() as u64)
        .unwrap();
    assert_eq!(
        u32::from_be(dev.read(dma_hi_off, 4).unwrap() as u32),
        0x1234_5678
    );
    assert_eq!(u32::from_be(dev.read(dma_lo_off, 4).unwrap() as u32), 0);

    // Write-only selector reads 0; data writes (with and without SELECTOR_WR) are safe no-ops.
    assert_eq!(dev.read(0, 2).unwrap(), 0);
    select_item(&dev, FW_CFG_SIGNATURE);
    assert_matches!(dev.write(data_off, 1, 0xaa), Ok(Action::None));
    select_item(&dev, FW_CFG_SIGNATURE | SELECTOR_WR);
    assert_matches!(dev.write(data_off, 1, 0xbb), Ok(Action::None));

    // Invalid offsets / widths return 0 / Action::None without panicking.
    assert_eq!(dev.read(data_off, 2).unwrap(), 0);
    assert_eq!(dev.read(2, 1).unwrap(), 0);
    assert_matches!(dev.write(0, 4, 0), Ok(Action::None));
    assert_matches!(dev.write(2, 1, 0), Ok(Action::None));
}

#[test]
fn test_fw_cfg_add_e820_and_kernel_data() {
    let dir = TempDir::new().unwrap();
    let bus = tests::create_test_ram_bus();
    let mut fw_cfg = FwCfg::new(bus, vec![]).unwrap();

    // E820 omits Hidden and maps the remaining 4 types accurately.
    let regions = [
        (
            0x0,
            MemRegionEntry {
                size: 0x8000_0000,
                type_: MemRegionType::Ram,
            },
        ),
        (
            0x8000_0000,
            MemRegionEntry {
                size: 0x1000,
                type_: MemRegionType::Reserved,
            },
        ),
        (
            0x8001_0000,
            MemRegionEntry {
                size: 0x2000,
                type_: MemRegionType::Acpi,
            },
        ),
        (
            0x9000_0000,
            MemRegionEntry {
                size: 0x1000,
                type_: MemRegionType::Hidden,
            },
        ),
        (
            0x1_0000_0000,
            MemRegionEntry {
                size: 0x1000_0000,
                type_: MemRegionType::Pmem,
            },
        ),
    ];
    fw_cfg.add_e820(&regions).unwrap();

    let e820_item = &fw_cfg.items[0];
    assert_eq!(e820_item.name, "etc/e820");
    let mut e820_raw = Vec::new();
    e820_item
        .content
        .access(0)
        .read_to_end(&mut e820_raw)
        .unwrap();
    let entries = <[BootE820Entry]>::ref_from_bytes(&e820_raw).unwrap();
    assert_eq!(entries.len(), 4);
    let summary: Vec<(u64, u64, u32)> = entries.iter().map(|e| (e.addr, e.size, e.type_)).collect();
    assert_eq!(
        summary,
        vec![
            (0x0, 0x8000_0000, E820_RAM),
            (0x8000_0000, 0x1000, E820_RESERVED),
            (0x8001_0000, 0x2000, E820_ACPI),
            (0x1_0000_0000, 0x1000_0000, E820_PMEM),
        ]
    );

    // Kernel with setup_sects == 0 defaults to 4 (payload offset = 2560).
    let k0_path = dir.path().join("bzImage0");
    let mut k0 = vec![0u8; size_of::<BootParams>() + 128];
    k0[2560..2568].copy_from_slice(b"KERN_DEF");
    fs::write(&k0_path, &k0).unwrap();
    fw_cfg.add_kernel_data(&k0_path).unwrap();

    let mut setup_buf = Vec::new();
    fw_cfg.known_items[FW_CFG_SETUP_DATA as usize]
        .access(0)
        .read_to_end(&mut setup_buf)
        .unwrap();
    let bp = BootParams::ref_from_bytes(&setup_buf).unwrap();
    let setup_sects = bp.hdr.setup_sects;
    let type_of_loader = bp.hdr.type_of_loader;
    assert_eq!(setup_sects, 4);
    assert_eq!(type_of_loader, 0xff);
    assert_eq!(
        fw_cfg.known_items[FW_CFG_SETUP_SIZE as usize]
            .size()
            .unwrap(),
        4
    );
    let mut ksize_bytes = [0u8; 4];
    fw_cfg.known_items[FW_CFG_KERNEL_SIZE as usize]
        .access(0)
        .read_exact(&mut ksize_bytes)
        .unwrap();
    assert_eq!(u32::from_le_bytes(ksize_bytes), (k0.len() - 2560) as u32);
    let mut kdata = [0u8; 8];
    fw_cfg.known_items[FW_CFG_KERNEL_DATA as usize]
        .access(0)
        .read_exact(&mut kdata)
        .unwrap();
    assert_eq!(&kdata, b"KERN_DEF");

    // Kernel with explicit setup_sects == 10 (payload offset = 5632).
    let k10_path = dir.path().join("bzImage10");
    let mut k10 = vec![0u8; 6000];
    BootParams::mut_from_prefix(&mut k10)
        .unwrap()
        .0
        .hdr
        .setup_sects = 10;
    k10[5632..5640].copy_from_slice(b"KERN_S10");
    fs::write(&k10_path, &k10).unwrap();
    fw_cfg.add_kernel_data(&k10_path).unwrap();

    let mut kdata = [0u8; 8];
    fw_cfg.known_items[FW_CFG_KERNEL_DATA as usize]
        .access(0)
        .read_exact(&mut kdata)
        .unwrap();
    assert_eq!(&kdata, b"KERN_S10");

    // Missing and truncated kernel files return errors.
    assert!(fw_cfg.add_kernel_data(&dir.path().join("missing")).is_err());
    let short_path = dir.path().join("short");
    fs::write(&short_path, [0u8; 64]).unwrap();
    assert!(fw_cfg.add_kernel_data(&short_path).is_err());
}
