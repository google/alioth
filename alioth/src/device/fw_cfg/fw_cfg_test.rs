// Copyright 2025 Google LLC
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

use std::fs::{self, File};
use std::io::{self, ErrorKind, Read};
use std::mem::size_of;
use std::path::Path;
use std::sync::Arc;

use assert_matches::assert_matches;
use libc::{PROT_READ, PROT_WRITE};
use parking_lot::Mutex;
use rstest::rstest;
use serde::Deserialize;
use serde::de::value::{Error as DeValueError, StrDeserializer};
use tempfile::TempDir;

use crate::device::Pause;
use crate::device::fw_cfg::arch::tests as arch_tests;
use crate::device::fw_cfg::{
    FW_CFG_CMDLINE_DATA, FW_CFG_CMDLINE_SIZE, FW_CFG_FILE_DIR, FW_CFG_FILE_FIRST,
    FW_CFG_INITRD_DATA, FW_CFG_INITRD_SIZE, FW_CFG_NB_CPUS, FW_CFG_RAM_SIZE, FW_CFG_SIGNATURE,
    FwCfg, FwCfgContent, FwCfgContentSpec, FwCfgDmaAccess, FwCfgItem, FwCfgItemSpec,
    HardwareInfoHeader, HardwareInfoType, HostBridgeFlags, HostBridgeInfo,
};
use crate::firmware::acpi::AcpiTable;
use crate::firmware::acpi::bindings::{AcpiTableRsdp, RSDP_REVISION, SIG_RSDP};
use crate::mem::mapped::{ArcMemPages, RamBus};

fn create_file_with_content(content: &str) -> io::Result<File> {
    let tmp_dir = TempDir::new()?;

    let file_path = tmp_dir.path().join("test_file");
    fs::write(&file_path, content)?;

    File::open(&file_path)
}

#[rstest]
#[case(FwCfgContent::Bytes(vec![0x01, 0x02, 0x03]), 3)]
#[case(FwCfgContent::default(), 0)]
#[case(FwCfgContent::Slice(b"abcd"), 4)]
#[case(FwCfgContent::Lu16(1234.into()), 2)]
#[case(FwCfgContent::Lu32(1234.into()), 4)]
#[case(FwCfgContent::Lu64(1234.into()), 8)]
fn test_fw_cfg_content_size(#[case] content: FwCfgContent, #[case] size: u32) {
    assert_matches!(content.size(), Ok(v) if v == size);
}

#[test]
fn test_fw_cfg_content_file_size() {
    let file = create_file_with_content("test content").unwrap();

    let fw_cfg_content = FwCfgContent::File(1, file);
    assert_matches!(fw_cfg_content.size(), Ok(11));
}

#[rstest]
#[case(FwCfgContent::Bytes(vec![0x01, 0x02, 0x03]), 2, Some(0x03))]
#[case(FwCfgContent::default(), 1, None)]
#[case(FwCfgContent::Slice(b"abcd"), 0, Some(b'a'))]
#[case(FwCfgContent::Lu16(0x12_u16.into()), 0, Some(0x12))]
#[case(FwCfgContent::Lu32(0xabcd_u32.into()), 1, Some(0xab))]
#[case(FwCfgContent::Lu64(0xef_abcd_u64.into()), 2, Some(0xef))]
fn test_fw_cfg_content_read(
    #[case] content: FwCfgContent,
    #[case] offset: u32,
    #[case] byte: Option<u8>,
) {
    assert_eq!(content.read(offset), byte);
}

#[test]
fn test_fw_cfg_content_file_read() {
    let file = create_file_with_content("test content").unwrap();

    let fw_cfg_content = FwCfgContent::File(1, file);
    assert_matches!(fw_cfg_content.read(1), Some(b's'));

    assert_matches!(fw_cfg_content.read(20), None);
}

#[rstest]
#[case(FwCfgContent::Bytes(vec![0x01, 0x02, 0x03]), 2, &[0x03])]
#[case(FwCfgContent::Bytes(vec![0x01, 0x02, 0x03]), 4, &[])]
#[case(FwCfgContent::default(), 1, &[])]
#[case(FwCfgContent::Slice(b"abcd"), 0, b"abcd")]
#[case(FwCfgContent::Lu16(0xabcd_u16.into()), 0, &[0xcd, 0xab])]
#[case(FwCfgContent::Lu16(0xabcd_u16.into()), 2, &[])]
#[case(FwCfgContent::Lu32(0x1234_abcd_u32.into()), 0, &[0xcd, 0xab, 0x34, 0x12])]
#[case(FwCfgContent::Lu32(0x1234_abcd_u32.into()), 5, &[])]
#[case(FwCfgContent::Lu64(0xfcfe_1234_abcd_u64.into()), 0, &[0xcd, 0xab, 0x34, 0x12, 0xfe, 0xfc])]
#[case(FwCfgContent::Lu64(0xfcfe_1234_abcd_u64.into()), 8, &[])]
fn test_fw_cfg_content_access(
    #[case] content: FwCfgContent,
    #[case] offset: u32,
    #[case] result: &[u8],
) {
    let mut buf = vec![0u8; 16];
    let _ = content.access(offset).read(&mut buf);
    assert_eq!(&buf[..result.len()], result);
}

#[test]
fn test_fw_cfg_content_file_access() {
    let file = create_file_with_content("test ").unwrap();

    let fw_cfg_content = FwCfgContent::File(1, file);

    let mut buf = vec![0u8; 16];
    let _ = fw_cfg_content.access(1).read(&mut buf);
    assert_eq!(&buf[..4], [b's', b't', b' ', 0]);

    let mut buf = vec![0u8; 16];
    let _ = fw_cfg_content.access(120).read(&mut buf);
    assert_eq!(&buf[..4], [0, 0, 0, 0]);
}

#[test]
fn test_fw_cfg_content_access_advances_offset_and_eof() {
    let content = FwCfgContent::Slice(b"abcdef");
    let mut access = content.access(1);

    let mut first = [0u8; 2];
    assert_eq!(access.read(&mut first).unwrap(), 2);
    assert_eq!(&first, b"bc");

    let mut second = [0u8; 4];
    assert_eq!(access.read(&mut second).unwrap(), 3);
    assert_eq!(&second[..3], b"def");

    let mut eof = [0xffu8; 4];
    assert_eq!(access.read(&mut eof).unwrap(), 0);
}

pub(super) fn create_test_ram_bus() -> Arc<RamBus> {
    const PAGE_SIZE: usize = 0x1000;
    let bus = Arc::new(RamBus::new());
    let prot = PROT_READ | PROT_WRITE;
    let low_mem = ArcMemPages::from_anonymous(PAGE_SIZE, Some(prot), None).unwrap();
    let high_mem = ArcMemPages::from_anonymous(PAGE_SIZE, Some(prot), None).unwrap();
    bus.update(|ram| ram.add(0x1000, low_mem)).unwrap();
    bus.update(|ram| ram.add(0x2_0000_0000, high_mem)).unwrap();
    bus
}

fn run_dma(dev: &Mutex<FwCfg>, bus: &RamBus, dma_gpa: u64, access: &FwCfgDmaAccess) -> u32 {
    bus.write_t(dma_gpa, access).unwrap();
    arch_tests::trigger_dma(dev, dma_gpa);
    let resp: FwCfgDmaAccess = bus.read_t(dma_gpa).unwrap();
    resp.control.into()
}

#[test]
fn test_fw_cfg_dma_read_zero_fills_past_eof() {
    let bus = create_test_ram_bus();
    let item = FwCfgItem {
        name: "test/short".to_owned(),
        content: FwCfgContent::Slice(b"hi"),
    };
    let dev = Mutex::new(FwCfg::new(bus.clone(), vec![item]).unwrap());
    let dma_gpa = 0x1000;
    let buf_gpa = 0x1100;

    // Unset known item (empty slice): destination buffer must be zero-filled.
    bus.write_t(buf_gpa, &0xdead_beef_u32).unwrap();
    arch_tests::select_item(&dev, FW_CFG_INITRD_SIZE);
    let access = FwCfgDmaAccess {
        control: (1u32 << 1).into(), // READ
        length: 4u32.into(),
        address: buf_gpa.into(),
    };
    assert_eq!(run_dma(&dev, &bus, dma_gpa, &access), 0);
    assert_eq!(bus.read_t::<u32>(buf_gpa).unwrap(), 0);

    // Partial read past EOF: copies item bytes and zero-fills remainder.
    bus.write_t(buf_gpa, &[0xaa_u8; 6]).unwrap();
    arch_tests::select_item(&dev, FW_CFG_FILE_FIRST);
    let access = FwCfgDmaAccess {
        control: (1u32 << 1).into(), // READ
        length: 6u32.into(),
        address: buf_gpa.into(),
    };
    assert_eq!(run_dma(&dev, &bus, dma_gpa, &access), 0);
    assert_eq!(
        bus.read_t::<[u8; 6]>(buf_gpa).unwrap(),
        [b'h', b'i', 0, 0, 0, 0]
    );
}

#[test]
fn test_fw_cfg_dma_resets_address_after_transfer() {
    let bus = create_test_ram_bus();
    let dev = Mutex::new(FwCfg::new(bus.clone(), vec![]).unwrap());

    // Perform a >4 GiB DMA transfer (writes both DMA_HI and DMA_LO).
    let high_dma_gpa = 0x2_0000_0000;
    let high_buf_gpa = 0x2_0000_0100;
    arch_tests::select_item(&dev, FW_CFG_SIGNATURE);
    let high_access = FwCfgDmaAccess {
        control: (1u32 << 1).into(), // READ
        length: 4u32.into(),
        address: high_buf_gpa.into(),
    };
    assert_eq!(run_dma(&dev, &bus, high_dma_gpa, &high_access), 0);
    assert_eq!(bus.read_t::<[u8; 4]>(high_buf_gpa).unwrap(), *b"QEMU");

    // Follow with a 32-bit DMA transfer (writes only DMA_LO); upper bits must be 0.
    let low_dma_gpa = 0x1000;
    let low_buf_gpa = 0x1100;
    arch_tests::select_item(&dev, FW_CFG_SIGNATURE);
    let low_access = FwCfgDmaAccess {
        control: (1u32 << 1).into(), // READ
        length: 4u32.into(),
        address: low_buf_gpa.into(),
    };
    assert_eq!(run_dma(&dev, &bus, low_dma_gpa, &low_access), 0);
    assert_eq!(bus.read_t::<[u8; 4]>(low_buf_gpa).unwrap(), *b"QEMU");
}

#[test]
fn test_fw_cfg_dma_select() {
    let bus = create_test_ram_bus();
    let item = FwCfgItem {
        name: "test/item".to_owned(),
        content: FwCfgContent::Slice(b"abcd"),
    };
    let dev = Mutex::new(FwCfg::new(bus.clone(), vec![item]).unwrap());
    let dma_gpa = 0x1000;
    let buf_gpa = 0x1100;

    // Advance offset on FW_CFG_FILE_FIRST via SKIP, then re-select via DMA SELECT | READ.
    arch_tests::select_item(&dev, FW_CFG_FILE_FIRST);
    let skip_access = FwCfgDmaAccess {
        control: (1u32 << 2).into(), // SKIP
        length: 2u32.into(),
        address: 0u64.into(),
    };
    assert_eq!(run_dma(&dev, &bus, dma_gpa, &skip_access), 0);

    let select_read = FwCfgDmaAccess {
        control: (((FW_CFG_FILE_FIRST as u32) << 16) | (1 << 3) | (1 << 1)).into(),
        length: 4u32.into(),
        address: buf_gpa.into(),
    };
    assert_eq!(run_dma(&dev, &bus, dma_gpa, &select_read), 0);
    assert_eq!(bus.read_t::<[u8; 4]>(buf_gpa).unwrap(), *b"abcd");

    // Select-only DMA succeeds and resets offset.
    let select_only = FwCfgDmaAccess {
        control: (((FW_CFG_SIGNATURE as u32) << 16) | (1 << 3)).into(),
        length: 0u32.into(),
        address: 0u64.into(),
    };
    assert_eq!(run_dma(&dev, &bus, dma_gpa, &select_only), 0);

    let read_after_select = FwCfgDmaAccess {
        control: (1u32 << 1).into(), // READ
        length: 4u32.into(),
        address: buf_gpa.into(),
    };
    assert_eq!(run_dma(&dev, &bus, dma_gpa, &read_after_select), 0);
    assert_eq!(bus.read_t::<[u8; 4]>(buf_gpa).unwrap(), *b"QEMU");
}

#[test]
fn test_fw_cfg_dma_write_unsupported_and_skip_saturates() {
    let bus = create_test_ram_bus();
    let dev = Mutex::new(FwCfg::new(bus.clone(), vec![]).unwrap());
    let dma_gpa = 0x1000;
    let buf_gpa = 0x1100;

    // Unsupported DMA WRITE sets error bit instead of panicking.
    let write_access = FwCfgDmaAccess {
        control: (1u32 << 4).into(), // WRITE
        length: 4u32.into(),
        address: buf_gpa.into(),
    };
    assert_eq!(run_dma(&dev, &bus, dma_gpa, &write_access), 1);

    // Large DMA SKIP saturates data_offset instead of overflowing.
    arch_tests::select_item(&dev, FW_CFG_SIGNATURE);
    let skip_access = FwCfgDmaAccess {
        control: (1u32 << 2).into(), // SKIP
        length: u32::MAX.into(),
        address: 0u64.into(),
    };
    assert_eq!(run_dma(&dev, &bus, dma_gpa, &skip_access), 0);
    assert_eq!(run_dma(&dev, &bus, dma_gpa, &skip_access), 0);
}

#[test]
fn test_fw_cfg_add_host_bridge_info() {
    assert_eq!(size_of::<HardwareInfoHeader>(), 16);
    assert_eq!(size_of::<HostBridgeInfo>(), 120);

    let bus = create_test_ram_bus();
    let mut fw_cfg = FwCfg::new(bus.clone(), vec![]).unwrap();
    let info = HostBridgeInfo {
        version: 0,
        attributes: 0,
        flags: HostBridgeFlags::empty(),
        bus_nr_start: 0,
        bus_nr_last: 0,
        padding: [0; 2],
        io_start: 0x1000,
        io_size: 0xf000,
        mem_start: 0xa000_0000,
        mem_size: 0x2000_0000,
        pmem_start: 0x8000_0000,
        pmem_size: 0x2000_0000,
        mem_above_4g_start: 0x1_0000_0000,
        mem_above_4g_size: 0x4000_0000,
        pmem_above_4g_start: 0x1_4000_0000,
        pmem_above_4g_size: 0x100_0000_0000,
        pcie_config_start: 0xe000_0000,
        pcie_config_size: 0x1000_0000,
    };
    fw_cfg.add_host_bridge_info(&info).unwrap();

    let dev = Mutex::new(fw_cfg);
    let dma_gpa = 0x1000;
    let buf_gpa = 0x1100;
    let total_len = size_of::<HardwareInfoHeader>() + size_of::<HostBridgeInfo>();
    let read_access = FwCfgDmaAccess {
        control: (((FW_CFG_FILE_FIRST as u32) << 16) | (1 << 3) | (1 << 1)).into(),
        length: (total_len as u32).into(),
        address: buf_gpa.into(),
    };
    assert_eq!(run_dma(&dev, &bus, dma_gpa, &read_access), 0);

    let mut raw = Vec::with_capacity(total_len);
    bus.read_range(buf_gpa, total_len as u64, &mut raw).unwrap();
    let read_u64 = |off: usize| u64::from_le_bytes(*raw[off..(off + 8)].as_array().unwrap());
    assert_eq!(read_u64(0), HardwareInfoType::HOST_BRIDGE.raw());
    assert_eq!(read_u64(8), 120);
    assert_eq!(read_u64(16 + 40), 0xa000_0000);
    assert_eq!(read_u64(16 + 56), 0x8000_0000);
    assert_eq!(read_u64(16 + 72), 0x1_0000_0000);
    assert_eq!(read_u64(16 + 88), 0x1_4000_0000);
    assert_eq!(read_u64(16 + 96), 0x100_0000_0000);
}

#[test]
fn test_fw_cfg_add_item_replaces_existing() {
    let bus = create_test_ram_bus();
    let mut fw_cfg = FwCfg::new(
        bus.clone(),
        vec![FwCfgItem {
            name: "etc/table-loader".to_owned(),
            content: FwCfgContent::Slice(b"old"),
        }],
    )
    .unwrap();

    fw_cfg
        .add_item(FwCfgItem {
            name: "etc/table-loader".to_owned(),
            content: FwCfgContent::Slice(b"updated"),
        })
        .unwrap();

    let dev = Mutex::new(fw_cfg);
    let dma_gpa = 0x1000;
    let buf_gpa = 0x1100;

    let read_dir = FwCfgDmaAccess {
        control: (((FW_CFG_FILE_DIR as u32) << 16) | (1 << 3) | (1 << 1)).into(),
        length: 10u32.into(),
        address: buf_gpa.into(),
    };
    assert_eq!(run_dma(&dev, &bus, dma_gpa, &read_dir), 0);
    let dir: [u8; 10] = bus.read_t(buf_gpa).unwrap();
    assert_eq!(u32::from_be_bytes(*dir[0..4].as_array().unwrap()), 1);
    assert_eq!(u32::from_be_bytes(*dir[4..8].as_array().unwrap()), 7);
    assert_eq!(
        u16::from_be_bytes(*dir[8..10].as_array().unwrap()),
        FW_CFG_FILE_FIRST
    );

    let read_item = FwCfgDmaAccess {
        control: (((FW_CFG_FILE_FIRST as u32) << 16) | (1 << 3) | (1 << 1)).into(),
        length: 7u32.into(),
        address: buf_gpa.into(),
    };
    assert_eq!(run_dma(&dev, &bus, dma_gpa, &read_item), 0);
    assert_eq!(bus.read_t::<[u8; 7]>(buf_gpa).unwrap(), *b"updated");
}

#[test]
fn test_fw_cfg_known_items_acpi_and_pause() {
    let dir = TempDir::new().unwrap();
    let initrd_path = dir.path().join("initrd.cpio");
    fs::write(&initrd_path, b"initrd-bytes").unwrap();

    let bus = create_test_ram_bus();
    let mut fw_cfg = FwCfg::new(bus.clone(), vec![]).unwrap();
    fw_cfg.add_ram_size(4 << 30);
    fw_cfg.add_cpu_count(8);
    fw_cfg.add_initramfs_data(&initrd_path).unwrap();
    fw_cfg.add_kernel_cmdline("console=ttyS0").unwrap();

    // Missing initramfs and NUL-containing cmdline return errors.
    assert!(
        fw_cfg
            .add_initramfs_data(&dir.path().join("missing"))
            .is_err()
    );
    assert_eq!(
        fw_cfg.add_kernel_cmdline("bad\0arg").unwrap_err().kind(),
        ErrorKind::InvalidInput
    );

    let rsdp = AcpiTableRsdp {
        signature: SIG_RSDP,
        oem_id: *b"ALIOTH",
        revision: RSDP_REVISION,
        length: size_of::<AcpiTableRsdp>() as u32,
        ..Default::default()
    };
    fw_cfg
        .add_acpi(AcpiTable {
            rsdp,
            tables: vec![0u8; 36],
            table_pointers: vec![],
            table_checksums: vec![],
        })
        .unwrap();

    let dev = Mutex::new(fw_cfg);
    assert_matches!(dev.pause(), Ok(()));
    assert_matches!(dev.resume(), Ok(()));

    let dma_gpa = 0x1000;
    let buf_gpa = 0x1100;
    let dma_read = |sel: u16, len: u32| {
        let access = FwCfgDmaAccess {
            control: (((sel as u32) << 16) | (1 << 3) | (1 << 1)).into(),
            length: len.into(),
            address: buf_gpa.into(),
        };
        assert_eq!(run_dma(&dev, &bus, dma_gpa, &access), 0);
    };

    dma_read(FW_CFG_RAM_SIZE, 8);
    assert_eq!(bus.read_t::<u64>(buf_gpa).unwrap(), 4 << 30);

    dma_read(FW_CFG_NB_CPUS, 2);
    assert_eq!(bus.read_t::<u16>(buf_gpa).unwrap(), 8);

    dma_read(FW_CFG_INITRD_SIZE, 4);
    assert_eq!(bus.read_t::<u32>(buf_gpa).unwrap(), 12);
    dma_read(FW_CFG_INITRD_DATA, 12);
    assert_eq!(bus.read_t::<[u8; 12]>(buf_gpa).unwrap(), *b"initrd-bytes");

    dma_read(FW_CFG_CMDLINE_SIZE, 4);
    assert_eq!(bus.read_t::<u32>(buf_gpa).unwrap(), 14);
    dma_read(FW_CFG_CMDLINE_DATA, 14);
    assert_eq!(
        bus.read_t::<[u8; 14]>(buf_gpa).unwrap(),
        *b"console=ttyS0\0"
    );

    // add_acpi registered 3 files in FW_CFG_FILE_DIR.
    dma_read(FW_CFG_FILE_DIR, 4);
    let count = u32::from_be(bus.read_t::<u32>(buf_gpa).unwrap());
    assert_eq!(count, 3);
}

#[test]
fn test_fw_cfg_dma_error_paths() {
    let bus = create_test_ram_bus();
    let dev = Mutex::new(FwCfg::new(bus.clone(), vec![]).unwrap());
    let dma_gpa = 0x1000;
    let buf_gpa = 0x1100;

    // Nonexistent selector returns error bit.
    let bad_sel = FwCfgDmaAccess {
        control: ((((FW_CFG_FILE_FIRST + 99) as u32) << 16) | (1 << 3) | (1 << 1)).into(),
        length: 4u32.into(),
        address: buf_gpa.into(),
    };
    assert_eq!(run_dma(&dev, &bus, dma_gpa, &bad_sel), 1);

    // Unmapped destination buffer GPA returns error bit without panicking.
    let bad_dest = FwCfgDmaAccess {
        control: (((FW_CFG_SIGNATURE as u32) << 16) | (1 << 3) | (1 << 1)).into(),
        length: 4u32.into(),
        address: 0xdead_0000u64.into(),
    };
    assert_eq!(run_dma(&dev, &bus, dma_gpa, &bad_dest), 1);

    // Empty control word (no read/write/skip/select) sets error bit.
    let empty_ctrl = FwCfgDmaAccess {
        control: 0u32.into(),
        length: 4u32.into(),
        address: buf_gpa.into(),
    };
    assert_eq!(run_dma(&dev, &bus, dma_gpa, &empty_ctrl), 1);

    // Unmapped DMA descriptor GPA logs error and resets dma_address so subsequent DMA works.
    arch_tests::trigger_dma(&dev, 0xdead_0000);
    let valid_read = FwCfgDmaAccess {
        control: (((FW_CFG_SIGNATURE as u32) << 16) | (1 << 3) | (1 << 1)).into(),
        length: 4u32.into(),
        address: buf_gpa.into(),
    };
    assert_eq!(run_dma(&dev, &bus, dma_gpa, &valid_read), 0);
    assert_eq!(bus.read_t::<[u8; 4]>(buf_gpa).unwrap(), *b"QEMU");
}

#[test]
fn test_fw_cfg_item_spec_serde_and_build() {
    let dir = TempDir::new().unwrap();
    let file_path = dir.path().join("payload.bin");
    fs::write(&file_path, b"from-file").unwrap();

    // Valid string & file specs.
    let str_spec: FwCfgItemSpec = serde_aco::from_arg("name=opt/str,string=hello").unwrap();
    assert_eq!(
        str_spec,
        FwCfgItemSpec {
            name: "opt/str".to_owned(),
            content: FwCfgContentSpec::String("hello".to_owned()),
        }
    );
    let item = str_spec.build().unwrap();
    assert_eq!(item.name, "opt/str");
    assert_eq!(item.content.size().unwrap(), 5);

    let file_spec = FwCfgItemSpec {
        name: "opt/file".to_owned(),
        content: FwCfgContentSpec::File(file_path.into_boxed_path()),
    };
    let item = file_spec.build().unwrap();
    assert_eq!(item.content.size().unwrap(), 9);
    assert_eq!(item.content.read(0), Some(b'f'));

    let missing_spec = FwCfgItemSpec {
        name: "opt/missing".to_owned(),
        content: FwCfgContentSpec::File(Path::new("/nonexistent/fw_cfg_file").into()),
    };
    assert!(missing_spec.build().is_err());

    // Deserialization validation errors.
    for bad in [
        "name=a,name=b,string=x",
        "name=a,string=x,string=y",
        "name=a,file=x,file=y",
        "name=a,string=x,file=y",
        "string=x",
        "name=a",
    ] {
        assert!(serde_aco::from_arg::<FwCfgItemSpec>(bad).is_err(), "{bad}");
    }

    // Non-map input exercises SpecVisitor::expecting.
    let de = StrDeserializer::<DeValueError>::new("not-a-struct");
    assert!(FwCfgItemSpec::deserialize(de).is_err());
}
