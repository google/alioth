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

use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use assert_matches::assert_matches;
use rstest::rstest;
use zerocopy::{FromBytes, IntoBytes};

use crate::hv::tests::{RegisteredAddr, TestMsiSender, TestNotifierRegistry};
use crate::mem::MemRange;
use crate::mem::emulated::{Action, Mmio};
use crate::pci::cap::{
    MsiCapHdr, MsiMsgCtrl, MsixCap, MsixCapOffset, MsixMsgCtrl, PciCapHdr, PciCapId, PcieExtCapHdr,
    PcieExtCapId,
};
use crate::pci::config::{
    self, BAR_IO, BAR_MEM32, BAR_MEM64, BAR_PREFETCHABLE, Command, CommonHeader, DeviceHeader,
    HeaderType, Status,
};
use crate::pci::{Pci, PciBar};
use crate::sys;
use crate::sys::vfio::{VfioDeviceInfoFlag, VfioPciIrq, VfioPciRegion, VfioRegionInfoFlag};
use crate::vfio::device::RegionMmap;
use crate::vfio::device::tests::MockVfioDevice;
use crate::vfio::pci::{
    PthBarRegion, VfioDev, VfioPciDev, VfioPciDevOptions, walk_ext_caps, walk_std_caps,
};
use crate::vfio::{Error, PciConfigMaskSpec, PciConfigMirrorSpec, VfioPciSpec};

/// No hypervisor notifier support, i.e. everything is emulated.
fn no_registry() -> Option<TestNotifierRegistry> {
    None
}

fn create_mock_pci_config_space() -> Vec<u8> {
    let mut config = vec![0u8; 4096];

    let header = DeviceHeader {
        common: CommonHeader {
            vendor: 0x1ae0,
            device: 0x1234,
            command: Command::empty(),
            status: Status::CAP,
            revision: 0x01,
            prog_if: 0,
            subclass: 0x00,
            class: 0x02, // Network controller
            cache_line_size: 0,
            latency_timer: 0,
            header_type: HeaderType::DEVICE,
            bist: 0,
        },
        bars: [0; 6],
        cardbus_cis_pointer: 0,
        subsystem_vendor: 0x8086,
        subsystem: 0x5678,
        expansion_rom: 0,
        capability_pointer: 0x40,
        reserved: [0; 7],
        intx_line: 0,
        intx_pin: 1,
        min_gnt: 0,
        max_lat: 0,
    };
    config[0..64].copy_from_slice(header.as_bytes());

    // MSI-X capability at offset 0x40
    let msix_cap = MsixCap {
        header: PciCapHdr {
            id: PciCapId::MSIX,
            next: 0,
        },
        control: MsixMsgCtrl::new(4),             // 4 entries
        table_offset: MsixCapOffset::new(0, 0),   // BAR 0, offset 0
        pba_offset: MsixCapOffset::new(0x800, 0), // BAR 0, offset 0x800
    };
    config[0x40..0x40 + std::mem::size_of::<MsixCap>()].copy_from_slice(msix_cap.as_bytes());

    config
}

#[test]
fn test_vfio_pci_dev_creation_and_config() {
    let mock = Arc::new(MockVfioDevice::default());
    let config_bytes = create_mock_pci_config_space();
    mock.add_config(config_bytes);
    mock.add_bar(
        VfioPciRegion::BAR0.raw(),
        0x10000,
        VfioRegionInfoFlag::READ | VfioRegionInfoFlag::WRITE,
        0x1_0000,
    );

    let msi_sender = TestMsiSender::default();
    let dev = VfioPciDev::new(
        Arc::from("test-vfio-pci"),
        mock.clone(),
        msi_sender,
        no_registry(),
        VfioPciDevOptions::default(),
    )
    .unwrap();

    // Verify name
    assert_eq!(dev.name(), "test-vfio-pci");

    // Verify device reset was called
    assert_eq!(mock.resets.load(Ordering::SeqCst), 1);

    // Verify PCI config reads
    let config = dev.config();
    assert_matches!(config.read(0x00, 2), Ok(0x1ae0)); // Vendor ID
    assert_matches!(config.read(0x02, 2), Ok(0x1234)); // Device ID
    assert_matches!(config.read(0x08, 1), Ok(0x01)); // Revision
    assert_matches!(config.read(0x0a, 2), Ok(0x0200)); // Class / Subclass

    // Verify PCI config writes
    assert_matches!(config.write(0x00, 2, 0x1234), Ok(_));
    assert_matches!(config.read(0x00, 2), Ok(0x1ae0)); // Vendor ID

    // Verify command register was initialized with INTX_DISABLE on backend
    let cmd_val = {
        let regions = mock.regions.read();
        let config_data = &regions[&VfioPciRegion::CONFIG.raw()].1;
        u16::from_le_bytes(*config_data[4..6].as_array().unwrap())
    };
    let expected_cmd = Command::IO | Command::MEM | Command::BUS_MASTER | Command::INTX_DISABLE;
    assert_eq!(cmd_val, expected_cmd.bits());

    // Config space write and read (extra config area)
    assert_matches!(config.write(0x100, 4, 0xcafe_babe), Ok(Action::None));
    assert_matches!(config.read(0x100, 4), Ok(0xcafe_babe));

    // Reset via Pci trait
    assert_matches!(Pci::reset(&dev), Ok(()));
    assert_eq!(mock.resets.load(Ordering::SeqCst), 2);
}

#[test]
fn test_vfio_pci_dev_unsupported_header_type() {
    let mock = Arc::new(MockVfioDevice::default());
    let mut config_bytes = create_mock_pci_config_space();
    // Set header type to PCI-to-PCI bridge (0x01)
    config_bytes[0x0e] = 0x01;

    mock.add_config(config_bytes);

    let res = VfioPciDev::new(
        Arc::from("test-vfio"),
        mock,
        TestMsiSender::default(),
        no_registry(),
        VfioPciDevOptions::default(),
    );
    assert_matches!(res, Err(Error::NotSupportedHeader { ty: 1, .. }));
}

#[test]
fn test_vfio_pci_dev_msix_bar_and_irqfd() {
    let mock = Arc::new(MockVfioDevice::default());
    let config_bytes = create_mock_pci_config_space();
    mock.add_config(config_bytes);
    mock.add_bar(
        VfioPciRegion::BAR0.raw(),
        0x10000,
        VfioRegionInfoFlag::READ | VfioRegionInfoFlag::WRITE,
        0x1_0000,
    );

    let msi_sender = TestMsiSender::default();
    let dev = VfioPciDev::new(
        Arc::from("test-vfio"),
        mock.clone(),
        msi_sender,
        no_registry(),
        VfioPciDevOptions::default(),
    )
    .unwrap();

    let PciBar::Mem(bar0) = &dev.config.header.bars[0] else {
        panic!("expected Mem BAR for BAR 0");
    };

    // BAR 0 should have Emulated range for MSI-X table & PBA (page 0) and Emulated/DevMem for remainder
    let MemRange::Emulated(msix_bar_mmio) = &bar0.ranges[0] else {
        panic!("expected Emulated range for MSI-X table in BAR 0");
    };

    // Test writing to MSI-X table: entry 0
    // addr_lo = 0xfee0_0000, addr_hi = 0, data = 0x20, control = 0 (unmasked)
    assert_matches!(msix_bar_mmio.write(0x00, 4, 0xfee0_0000), Ok(Action::None));
    assert_matches!(msix_bar_mmio.write(0x04, 4, 0), Ok(Action::None));
    assert_matches!(msix_bar_mmio.write(0x08, 4, 0x20), Ok(Action::None));
    // Unmasking triggers irqfd enablement
    assert_matches!(msix_bar_mmio.write(0x0c, 4, 0), Ok(Action::None));

    // Verify MSI-X eventfd was set on mock device
    let events = mock.irq_eventfds.lock().clone();
    assert!(!events.is_empty());
    assert_eq!(events.last().unwrap().0, VfioPciIrq::MSIX.raw());
    assert_eq!(events.last().unwrap().1, 0); // start = 0
    assert_eq!(events.last().unwrap().2.len(), 1); // 1 active entry

    // Test reading back from MSI-X table
    assert_matches!(msix_bar_mmio.read(0x00, 4), Ok(0xfee0_0000));
    assert_matches!(msix_bar_mmio.read(0x08, 4), Ok(0x20));

    // Test reading / writing PBA area (offset 0x800)
    assert_matches!(msix_bar_mmio.read(0x800, 4), Ok(0));
    assert_matches!(msix_bar_mmio.write(0x800, 4, 0), Ok(Action::None));

    // Test reading / writing emulated region outside table/PBA within page 0 (e.g. offset 0x900)
    assert_matches!(msix_bar_mmio.write(0x900, 4, 0x1122_3344), Ok(Action::None));
    assert_matches!(msix_bar_mmio.read(0x900, 4), Ok(0x1122_3344));

    // Test reset disables active MSI-X IRQs
    assert_matches!(Pci::reset(&dev), Ok(()));
    let disabled = mock.disabled_irqs.lock().clone();
    assert!(disabled.contains(&VfioPciIrq::MSIX.raw()));
}

#[test]
fn test_vfio_pci_dev_msi_only() {
    let mock = Arc::new(MockVfioDevice::default());
    let mut config = vec![0u8; 4096];

    let header = DeviceHeader {
        common: CommonHeader {
            vendor: 0x10ec,
            device: 0x8168,
            status: Status::CAP,
            header_type: HeaderType::DEVICE,
            ..Default::default()
        },
        capability_pointer: 0x50,
        ..Default::default()
    };
    config[0..64].copy_from_slice(header.as_bytes());

    // MSI capability at offset 0x50 (Id: 0x05, next: 0)
    let mut msi_cap = MsiCapHdr {
        header: PciCapHdr {
            id: PciCapId::MSI,
            next: 0,
        },
        control: MsiMsgCtrl::new(),
    };
    msi_cap.control.set_multi_msg_cap(2); // 4 messages
    config[0x50..0x50 + std::mem::size_of::<MsiCapHdr>()].copy_from_slice(msi_cap.as_bytes());

    mock.add_config(config);

    let msi_sender = TestMsiSender::default();
    let dev = VfioPciDev::new(
        Arc::from("test-msi"),
        mock.clone(),
        msi_sender,
        no_registry(),
        VfioPciDevOptions::default(),
    )
    .unwrap();

    // Verify MSI irq eventfds were registered
    let events = mock.irq_eventfds.lock().clone();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].0, VfioPciIrq::MSI.raw());
    assert_eq!(events[0].2.len(), 4); // 4 messages

    // Verify MSI capability MMIO at offset 0x50
    let config = dev.config();
    assert_matches!(config.read(0x50, 1), Ok(val) if val == PciCapId::MSI.raw() as u64);
}

#[test]
fn test_vfio_pci_dev_both_msi_and_msix() {
    let mock = Arc::new(MockVfioDevice::default());
    let mut config = vec![0u8; 4096];

    let header = DeviceHeader {
        common: CommonHeader {
            vendor: 0x1af4,
            device: 0x1000,
            status: Status::CAP,
            header_type: HeaderType::DEVICE,
            ..Default::default()
        },
        capability_pointer: 0x40,
        ..Default::default()
    };
    config[0..64].copy_from_slice(header.as_bytes());

    // MSI at 0x40 -> points to MSI-X at 0x60
    let msi_cap = MsiCapHdr {
        header: PciCapHdr {
            id: PciCapId::MSI,
            next: 0x60,
        },
        control: MsiMsgCtrl::new(),
    };
    config[0x40..0x40 + std::mem::size_of::<MsiCapHdr>()].copy_from_slice(msi_cap.as_bytes());

    // MSI-X at 0x60 -> next 0
    let msix_cap = MsixCap {
        header: PciCapHdr {
            id: PciCapId::MSIX,
            next: 0,
        },
        control: MsixMsgCtrl::new(4),
        table_offset: MsixCapOffset::new(0, 0),
        pba_offset: MsixCapOffset::new(0x1000, 0),
    };
    config[0x60..0x60 + std::mem::size_of::<MsixCap>()].copy_from_slice(msix_cap.as_bytes());

    mock.add_config(config);
    mock.add_bar(
        VfioPciRegion::BAR0.raw(),
        0x10000,
        VfioRegionInfoFlag::READ | VfioRegionInfoFlag::WRITE,
        0,
    );

    let dev = VfioPciDev::new(
        Arc::from("test-both"),
        mock,
        TestMsiSender::default(),
        no_registry(),
        VfioPciDevOptions::default(),
    )
    .unwrap();

    let config = dev.config();
    // MSI at 0x40 was masked with NullCap (id reads 0, next reads 0x60)
    assert_matches!(config.read(0x40, 1), Ok(0));
    assert_matches!(config.read(0x41, 1), Ok(0x60));
    // MSI-X at 0x60 is active
    assert_matches!(config.read(0x60, 1), Ok(val) if val == PciCapId::MSIX.raw() as u64);
}

#[test]
fn test_vfio_pci_dev_bar_types_and_splitting() {
    let mock = Arc::new(MockVfioDevice::default());
    let mut config = create_mock_pci_config_space();

    // Set BAR 0 as Mem32, BAR 1 as IO BAR
    let (mut header, _) = DeviceHeader::read_from_prefix(&config).unwrap();
    header.bars[0] = BAR_MEM32;
    header.bars[1] = BAR_IO;
    config[0..64].copy_from_slice(header.as_bytes());

    mock.add_config(config);
    mock.add_bar(
        VfioPciRegion::BAR0.raw(),
        0x10000,
        VfioRegionInfoFlag::READ | VfioRegionInfoFlag::WRITE,
        0,
    );
    mock.add_bar(
        VfioPciRegion::BAR1.raw(),
        0x100,
        VfioRegionInfoFlag::READ | VfioRegionInfoFlag::WRITE,
        0,
    );

    let dev = VfioPciDev::new(
        Arc::from("test-bars"),
        mock,
        TestMsiSender::default(),
        no_registry(),
        VfioPciDevOptions::default(),
    )
    .unwrap();

    // BAR 0 should be PciBar::Mem with 2 ranges (page 0 emulated table/PBA, and remaining range)
    let PciBar::Mem(bar0) = &dev.config.header.bars[0] else {
        panic!("expected Mem BAR for BAR 0");
    };
    assert_eq!(bar0.ranges.len(), 2);

    // BAR 1 should be PciBar::Io
    assert_matches!(dev.config.header.bars[1], PciBar::Io(_));
}

#[test]
fn test_pth_bar_region_mmio() {
    let mock = Arc::new(MockVfioDevice::default());
    let region_info = mock.add_bar(
        0,
        0x1000,
        VfioRegionInfoFlag::READ | VfioRegionInfoFlag::WRITE,
        0x1000,
    );

    let vfio_dev = Arc::new(VfioDev {
        name: Arc::from("test-dev"),
        dev: mock.clone(),
        flags: VfioDeviceInfoFlag::empty(),
    });

    let pth = PthBarRegion {
        cdev: vfio_dev,
        size: 0x1000,
        offset: 0,
        region: Arc::new(region_info),
    };

    assert_eq!(pth.size(), 0x1000);
    assert_matches!(pth.write(0x10, 4, 0x1234_5678), Ok(Action::None));
    assert_matches!(pth.read(0x10, 4), Ok(0x1234_5678));
}

#[test]
fn test_vfio_pci_dev_mmap_bar() {
    let mock = Arc::new(MockVfioDevice::default());
    let mut config = create_mock_pci_config_space();
    // Clear MSI-X capability so BAR 0 is not split
    let (mut header, _) = DeviceHeader::read_from_prefix(&config).unwrap();
    header.common.status = Status::empty();
    header.capability_pointer = 0;
    config[0..64].copy_from_slice(header.as_bytes());

    mock.add_config(config);

    // Create temp file for mmap
    let tmp_file = tempfile::tempfile().unwrap();
    tmp_file.set_len(0x10000).unwrap();
    mock.mmap_fds.write().insert(0, Arc::new(tmp_file));

    // BAR 0 with MMAP flag
    mock.add_bar(
        VfioPciRegion::BAR0.raw(),
        0x10000,
        VfioRegionInfoFlag::READ | VfioRegionInfoFlag::WRITE | VfioRegionInfoFlag::MMAP,
        0,
    );

    let dev = VfioPciDev::new(
        Arc::from("test-mmap"),
        mock,
        TestMsiSender::default(),
        no_registry(),
        VfioPciDevOptions::default(),
    )
    .unwrap();
    assert_eq!(dev.config.header.bars.len(), 6);
    let PciBar::Mem(bar0) = &dev.config.header.bars[0] else {
        panic!("expected Mem BAR");
    };
    assert_matches!(bar0.ranges[0], MemRange::DevMem { .. });
}

#[test]
fn test_vfio_pci_dev_bar_mem64() {
    let mock = Arc::new(MockVfioDevice::default());
    let mut config = create_mock_pci_config_space();

    let (mut header, _) = DeviceHeader::read_from_prefix(&config).unwrap();
    header.bars[0] = crate::pci::config::BAR_MEM64;
    header.bars[1] = 0;
    config[0..64].copy_from_slice(header.as_bytes());

    mock.add_config(config);
    mock.add_bar(
        VfioPciRegion::BAR0.raw(),
        0x20000,
        VfioRegionInfoFlag::READ | VfioRegionInfoFlag::WRITE,
        0,
    );

    let dev = VfioPciDev::new(
        Arc::from("test-bar64"),
        mock,
        TestMsiSender::default(),
        no_registry(),
        VfioPciDevOptions::default(),
    )
    .unwrap();
    assert_matches!(dev.config.header.bars[0], PciBar::Mem(_));
    assert_matches!(dev.config.header.bars[1], PciBar::Empty);
}

#[rstest]
#[case(0x82)] // offset beyond config space
#[case(0x7f)] // insufficient config space
fn test_vfio_pci_cap_parsing_malformed(#[case] offset: u8) {
    let mock = Arc::new(MockVfioDevice::default());
    let mut config = create_mock_pci_config_space();
    config.resize(0x80, 0);

    let (mut header, _) = DeviceHeader::read_from_prefix(&config).unwrap();
    header.capability_pointer = offset;
    config[0..64].copy_from_slice(header.as_bytes());

    mock.add_config(config);

    // Should complete successfully without infinite loop or panic
    let dev = VfioPciDev::new(
        Arc::from("test-malformed-cap"),
        mock,
        TestMsiSender::default(),
        no_registry(),
        VfioPciDevOptions::default(),
    )
    .unwrap();
    assert_eq!(dev.name(), "test-malformed-cap");
}

#[test]
fn test_vfio_pci_cap_list_cycle_and_reserved_pointer_bits() {
    let mock = Arc::new(MockVfioDevice::default());
    let mut config = create_mock_pci_config_space();
    // The capabilities pointer and the next pointer of the MSI-X capability
    // at 0x40 have their reserved bits set, and the vendor specific
    // capability at 0x50 points back to the MSI-X capability.
    config[0x34] = 0x43;
    config[0x41] = 0x52;
    config[0x50] = PciCapId::VENDOR.raw();
    config[0x51] = 0x40;

    let caps = walk_std_caps("test-cap-cycle", &config, config[0x34]);
    let caps: Vec<_> = caps.iter().map(|cap| (cap.offset, cap.id)).collect();
    assert_eq!(caps, [(0x40, PciCapId::MSIX), (0x50, PciCapId::VENDOR)]);

    // Creating the device does not get stuck in the cycle.
    mock.add_config(config);
    mock.add_bar(
        VfioPciRegion::BAR0.raw(),
        0x10000,
        VfioRegionInfoFlag::READ | VfioRegionInfoFlag::WRITE,
        0,
    );
    let dev = VfioPciDev::new(
        Arc::from("test-cap-cycle"),
        mock,
        TestMsiSender::default(),
        no_registry(),
        VfioPciDevOptions::default(),
    )
    .unwrap();
    assert_eq!(dev.name(), "test-cap-cycle");
}

#[test]
fn test_vfio_pci_disjoint_and_reversed_msix_bar() {
    let mock = Arc::new(MockVfioDevice::default());
    let mut config = create_mock_pci_config_space();

    // Table at 0x20000, PBA at 0x10000 on BAR 0 of size 0x40000
    let msix_cap = MsixCap {
        header: PciCapHdr {
            id: PciCapId::MSIX,
            next: 0,
        },
        control: MsixMsgCtrl::new(4),                 // 4 entries
        table_offset: MsixCapOffset::new(0x20000, 0), // BAR 0, offset 0x20000
        pba_offset: MsixCapOffset::new(0x10000, 0),   // BAR 0, offset 0x10000
    };
    config[0x40..0x40 + std::mem::size_of::<MsixCap>()].copy_from_slice(msix_cap.as_bytes());

    mock.add_config(config);
    mock.add_bar(
        VfioPciRegion::BAR0.raw(),
        0x40000,
        VfioRegionInfoFlag::READ | VfioRegionInfoFlag::WRITE,
        0,
    );

    let dev = VfioPciDev::new(
        Arc::from("test-disjoint-bar"),
        mock.clone(),
        TestMsiSender::default(),
        no_registry(),
        VfioPciDevOptions::default(),
    )
    .unwrap();
    let PciBar::Mem(bar0) = &dev.config.header.bars[0] else {
        panic!("expected Mem BAR");
    };

    // BAR 0 should be split: [PthBarRegion, Emulated(PBA), PthBarRegion, Emulated(Table), PthBarRegion]
    assert_eq!(bar0.ranges.len(), 5);

    let MemRange::Emulated(table_mmio) = &bar0.ranges[3] else {
        panic!("expected Emulated table mmio");
    };
    assert!(table_mmio.size() > 0);

    // 1. Write masked entry (control = 1) -> does not activate irqfd
    table_mmio.write(0x20000 - 0x20000, 4, 0xfee0_0000).unwrap(); // addr_lo
    table_mmio.write(0x20004 - 0x20000, 4, 0x0).unwrap(); // addr_hi
    table_mmio.write(0x20008 - 0x20000, 4, 0x40).unwrap(); // data
    table_mmio.write(0x2000c - 0x20000, 4, 0x1).unwrap(); // control (masked)
    assert!(mock.irq_eventfds.lock().is_empty());

    // 2. Unmask entry (control = 0) -> activates irqfd
    table_mmio.write(0x2000c - 0x20000, 4, 0x0).unwrap();
    assert_eq!(mock.irq_eventfds.lock().len(), 1);

    // 3. Write again while already IrqFd (control = 0)
    table_mmio.write(0x2000c - 0x20000, 4, 0x0).unwrap();
    assert_eq!(mock.irq_eventfds.lock().len(), 1);
}

#[test]
fn test_vfio_pci_bar_notifiers() {
    let mock = Arc::new(MockVfioDevice::default());
    mock.add_config(create_mock_pci_config_space());
    mock.add_bar(
        VfioPciRegion::BAR0.raw(),
        0x1000,
        VfioRegionInfoFlag::READ | VfioRegionInfoFlag::WRITE,
        0,
    );
    mock.add_notifier(VfioPciRegion::BAR0.raw(), 0x10, 4, None);
    mock.add_notifier(VfioPciRegion::BAR0.raw(), 0x20, 2, Some(0xbeef));
    // Out of the BAR, the server is not trusted to stay within bounds.
    mock.add_notifier(VfioPciRegion::BAR0.raw(), 0x1000, 4, None);
    mock.add_notifier(VfioPciRegion::BAR0.raw(), u64::MAX, 4, None);

    let registry = TestNotifierRegistry::default();
    let dev = VfioPciDev::new(
        Arc::from("test-notifiers"),
        mock.clone(),
        TestMsiSender::default(),
        Some(registry.clone()),
        VfioPciDevOptions::default(),
    )
    .unwrap();

    let PciBar::Mem(bar0) = &dev.config.header.bars[0] else {
        panic!("expected Mem BAR");
    };
    let callbacks = bar0.callbacks.lock();
    // One callback updates the BAR register, the other one the notifiers.
    assert_eq!(callbacks.len(), 2);

    let bar_addr = 0x8000_0000;
    for callback in callbacks.iter() {
        callback.mapped(bar_addr).unwrap();
    }
    let expected = vec![
        RegisteredAddr {
            gpa: bar_addr + 0x10,
            len: 4,
            data: None,
        },
        RegisteredAddr {
            gpa: bar_addr + 0x20,
            len: 2,
            data: Some(0xbeef),
        },
    ];
    assert_eq!(*registry.registered.lock(), expected);

    for callback in callbacks.iter() {
        callback.unmapped(bar_addr).unwrap();
    }
    assert_eq!(*registry.deregistered.lock(), expected);
}

#[test]
fn test_vfio_pci_bar_notifiers_without_registry() {
    let mock = Arc::new(MockVfioDevice::default());
    mock.add_config(create_mock_pci_config_space());
    mock.add_bar(
        VfioPciRegion::BAR0.raw(),
        0x1000,
        VfioRegionInfoFlag::READ | VfioRegionInfoFlag::WRITE,
        0,
    );
    mock.add_notifier(VfioPciRegion::BAR0.raw(), 0x10, 4, None);

    let dev = VfioPciDev::new(
        Arc::from("test-no-registry"),
        mock.clone(),
        TestMsiSender::default(),
        no_registry(),
        VfioPciDevOptions::default(),
    )
    .unwrap();

    let PciBar::Mem(bar0) = &dev.config.header.bars[0] else {
        panic!("expected Mem BAR");
    };
    assert_eq!(bar0.callbacks.lock().len(), 1);
}

#[test]
fn test_vfio_pci_sparse_multi_fd_bar_and_gaps() {
    let page = sys::host_page_size();
    let mock = Arc::new(MockVfioDevice::default());
    let mut config = create_mock_pci_config_space();
    // Clear MSI-X capability so only sparse mmap drives splitting.
    let (mut header, _) = DeviceHeader::read_from_prefix(&config).unwrap();
    header.common.status = Status::empty();
    header.capability_pointer = 0;
    config[0..64].copy_from_slice(header.as_bytes());
    mock.add_config(config);

    // Two distinct backing files with recognizable contents at non-zero fd_offsets.
    let mut file0 = tempfile::tempfile().unwrap();
    file0.write_all(&vec![0x11u8; page as usize]).unwrap();
    file0.write_all(&vec![0x22u8; page as usize]).unwrap();
    let fd0 = Arc::new(file0);

    let mut file1 = tempfile::tempfile().unwrap();
    file1.write_all(&vec![0x33u8; page as usize]).unwrap();
    file1.write_all(&vec![0x44u8; (page * 2) as usize]).unwrap();
    let fd1 = Arc::new(file1);

    let bar_size = page * 8;
    mock.add_bar(
        VfioPciRegion::BAR0.raw(),
        bar_size,
        VfioRegionInfoFlag::READ | VfioRegionInfoFlag::WRITE | VfioRegionInfoFlag::MMAP,
        0,
    );
    mock.sparse_mmaps.write().insert(
        VfioPciRegion::BAR0.raw(),
        vec![
            RegionMmap {
                offset: page,
                size: page,
                fd_offset: page,
                fd: fd0,
            },
            RegionMmap {
                offset: page * 4,
                size: page * 2,
                fd_offset: page,
                fd: fd1,
            },
        ],
    );

    let dev = VfioPciDev::new(
        Arc::from("test-sparse-bar"),
        mock,
        TestMsiSender::default(),
        no_registry(),
        VfioPciDevOptions::default(),
    )
    .unwrap();

    let PciBar::Mem(bar0) = &dev.config.header.bars[0] else {
        panic!("expected Mem BAR");
    };
    // Layout: [Gap 0..1p, DevMem 1p..2p (fd0@1p), Gap 2p..4p, DevMem 4p..6p (fd1@1p), Gap 6p..8p]
    assert_eq!(bar0.ranges.len(), 5);
    assert_matches!(&bar0.ranges[0], MemRange::Emulated(e) if e.size() == page);
    assert_matches!(&bar0.ranges[1], MemRange::DevMem { pages, .. } if pages.size() == page && pages.as_slice()[0] == 0x22);
    assert_matches!(&bar0.ranges[2], MemRange::Emulated(e) if e.size() == page * 2);
    assert_matches!(&bar0.ranges[3], MemRange::DevMem { pages, .. } if pages.size() == page * 2 && pages.as_slice()[0] == 0x44);
    assert_matches!(&bar0.ranges[4], MemRange::Emulated(e) if e.size() == page * 2);

    // Emulated gap reads/writes hit the backend at the right region offsets.
    let MemRange::Emulated(gap2) = &bar0.ranges[2] else {
        unreachable!();
    };
    assert_matches!(gap2.write(0x10, 4, 0xdead_beef), Ok(Action::None));
    assert_matches!(gap2.read(0x10, 4), Ok(0xdead_beef));
}

#[test]
fn test_vfio_pci_sparse_bar_split_by_msix() {
    let page = sys::host_page_size();
    let mock = Arc::new(MockVfioDevice::default());
    let mut config = create_mock_pci_config_space();
    // Place MSI-X table and PBA in page 2 of BAR 0.
    let msix_cap = MsixCap {
        header: PciCapHdr {
            id: PciCapId::MSIX,
            next: 0,
        },
        control: MsixMsgCtrl::new(4),
        table_offset: MsixCapOffset::new((page * 2) as u32, 0),
        pba_offset: MsixCapOffset::new((page * 2 + 0x800) as u32, 0),
    };
    config[0x40..0x40 + std::mem::size_of::<MsixCap>()].copy_from_slice(msix_cap.as_bytes());
    mock.add_config(config);

    // Backing file with distinct byte per page: page 0 = 0xa0, page 1 = 0xa1,
    // page 2 = 0xa2, page 3 = 0xa3, page 4 = 0xa4.
    let mut file = tempfile::tempfile().unwrap();
    for i in 0..5u8 {
        file.write_all(&vec![0xa0 + i; page as usize]).unwrap();
    }
    let fd = Arc::new(file);

    mock.add_bar(
        VfioPciRegion::BAR0.raw(),
        page * 6,
        VfioRegionInfoFlag::READ | VfioRegionInfoFlag::WRITE | VfioRegionInfoFlag::MMAP,
        0,
    );
    // Sparse area [1p..4p) backed at fd_offset = 1p overlaps MSI-X at [2p..3p).
    mock.sparse_mmaps.write().insert(
        VfioPciRegion::BAR0.raw(),
        vec![RegionMmap {
            offset: page,
            size: page * 3,
            fd_offset: page,
            fd,
        }],
    );

    let dev = VfioPciDev::new(
        Arc::from("test-sparse-msix"),
        mock,
        TestMsiSender::default(),
        no_registry(),
        VfioPciDevOptions::default(),
    )
    .unwrap();

    let PciBar::Mem(bar0) = &dev.config.header.bars[0] else {
        panic!("expected Mem BAR");
    };
    // Layout: [Gap 0..1p, DevMem 1p..2p (0xa1), MSI-X 2p..3p, DevMem 3p..4p (0xa3), Gap 4p..6p]
    assert_eq!(bar0.ranges.len(), 5);
    assert_matches!(&bar0.ranges[0], MemRange::Emulated(e) if e.size() == page);
    assert_matches!(&bar0.ranges[1], MemRange::DevMem { pages, .. } if pages.size() == page && pages.as_slice()[0] == 0xa1);
    assert_matches!(&bar0.ranges[2], MemRange::Emulated(e) if e.size() == page);
    assert_matches!(&bar0.ranges[3], MemRange::DevMem { pages, .. } if pages.size() == page && pages.as_slice()[0] == 0xa3);
    assert_matches!(&bar0.ranges[4], MemRange::Emulated(e) if e.size() == page * 2);
}

#[test]
fn test_vfio_pci_io_bar_ignores_mmap() {
    let page = sys::host_page_size();
    let mock = Arc::new(MockVfioDevice::default());
    let mut config = create_mock_pci_config_space();
    let (mut header, _) = DeviceHeader::read_from_prefix(&config).unwrap();
    header.common.status = Status::empty();
    header.capability_pointer = 0;
    header.bars[0] = BAR_IO;
    config[0..64].copy_from_slice(header.as_bytes());
    mock.add_config(config);

    let tmp_file = tempfile::tempfile().unwrap();
    tmp_file.set_len(page).unwrap();
    mock.mmap_fds.write().insert(0, Arc::new(tmp_file));
    mock.add_bar(
        VfioPciRegion::BAR0.raw(),
        page,
        VfioRegionInfoFlag::READ | VfioRegionInfoFlag::WRITE | VfioRegionInfoFlag::MMAP,
        0,
    );

    let dev = VfioPciDev::new(
        Arc::from("test-io-mmap"),
        mock,
        TestMsiSender::default(),
        no_registry(),
        VfioPciDevOptions::default(),
    )
    .unwrap();
    assert_matches!(dev.config.header.bars[0], PciBar::Io(_));
}

#[test]
fn test_vfio_pci_clears_host_bar_addresses_and_sizes_large_bar64() {
    let mock = Arc::new(MockVfioDevice::default());
    let mut config = create_mock_pci_config_space();
    let (mut header, _) = DeviceHeader::read_from_prefix(&config).unwrap();
    header.common.status = Status::empty();
    header.capability_pointer = 0;
    // Simulate host physical addresses in BARs, including a >4 GiB non-power-of-two
    // 64-bit prefetchable BAR (e.g., 0x45_6300_0000 -> 512 GiB mask) whose host HPA
    // has non-zero bits below the BAR alignment boundary.
    header.bars[0] = 0xf000_0000 | BAR_MEM32;
    header.bars[1] = 0x0000_e001; // IO BAR with host port
    header.bars[2] = 0xdead_0000; // unused BAR with stale bits
    header.bars[4] = 0x0400_0000 | BAR_MEM64 | BAR_PREFETCHABLE;
    header.bars[5] = 0x0000_0040;
    header.expansion_rom = 0xfe00_0001;
    header.intx_line = 11;
    config[0..64].copy_from_slice(header.as_bytes());
    mock.add_config(config);

    mock.add_region(
        VfioPciRegion::BAR0.raw(),
        0x10000,
        VfioRegionInfoFlag::READ | VfioRegionInfoFlag::WRITE,
        0,
        vec![],
    );
    mock.add_region(
        VfioPciRegion::BAR1.raw(),
        0x100,
        VfioRegionInfoFlag::READ | VfioRegionInfoFlag::WRITE,
        0,
        vec![],
    );
    mock.add_region(
        VfioPciRegion::BAR4.raw(),
        0x45_6300_0000,
        VfioRegionInfoFlag::READ | VfioRegionInfoFlag::WRITE,
        0,
        vec![],
    );

    let dev = VfioPciDev::new(
        Arc::from("test-large-bar64"),
        mock,
        TestMsiSender::default(),
        no_registry(),
        VfioPciDevOptions::default(),
    )
    .unwrap();

    let cfg = dev.config();

    // Host HPA bits must be cleared, keeping only BAR type/flags.
    assert_matches!(cfg.read(config::offset_bar(0) as u64, 4), Ok(val) if val == BAR_MEM32 as u64);
    assert_matches!(cfg.read(config::offset_bar(1) as u64, 4), Ok(val) if val == BAR_IO as u64);
    assert_matches!(cfg.read(config::offset_bar(2) as u64, 4), Ok(0));
    assert_matches!(cfg.read(config::offset_bar(3) as u64, 4), Ok(0));
    assert_matches!(
        cfg.read(config::offset_bar(4) as u64, 4),
        Ok(val) if val == (BAR_MEM64 | BAR_PREFETCHABLE) as u64
    );
    assert_matches!(cfg.read(config::offset_bar(5) as u64, 4), Ok(0));
    assert_matches!(
        cfg.read(DeviceHeader::OFFSET_EXPANSION_ROM as u64, 4),
        Ok(0)
    );
    assert_matches!(cfg.read(DeviceHeader::OFFSET_INTX_LINE as u64, 1), Ok(0));

    // Guest PCI BAR sizing probes (write 0xffffffff) must report exact sizes without stale host bits.
    for (bar, expected) in [
        (0, (0xffff_0000 | BAR_MEM32) as u64),
        (1, (0xffff_ff00 | BAR_IO) as u64),
        (2, 0),
        (4, (BAR_MEM64 | BAR_PREFETCHABLE) as u64),
        (5, 0xffff_ff80),
    ] {
        assert_matches!(
            cfg.write(config::offset_bar(bar) as u64, 4, 0xffff_ffff),
            Ok(Action::None)
        );
        assert_matches!(
            cfg.read(config::offset_bar(bar) as u64, 4),
            Ok(val) if val == expected
        );
    }

    // Programming aligned guest GPA 0x180_0000_0000 must not retain stale host bits.
    assert_matches!(
        cfg.write(config::offset_bar(4) as u64, 4, 0x0000_0000),
        Ok(Action::None)
    );
    assert_matches!(
        cfg.write(config::offset_bar(5) as u64, 4, 0x0000_0180),
        Ok(Action::None)
    );
    assert_matches!(
        cfg.read(config::offset_bar(4) as u64, 4),
        Ok(val) if val == (BAR_MEM64 | BAR_PREFETCHABLE) as u64
    );
    assert_matches!(cfg.read(config::offset_bar(5) as u64, 4), Ok(0x0000_0180));
}

#[test]
fn test_vfio_pci_msix_bar_straddling_access() {
    let mock = Arc::new(MockVfioDevice::default());
    let mut config = create_mock_pci_config_space();

    // Table at 0x800 and PBA at 0xc00, both in the middle of page 0 of BAR 0.
    let msix_cap = MsixCap {
        header: PciCapHdr {
            id: PciCapId::MSIX,
            next: 0,
        },
        control: MsixMsgCtrl::new(4),               // 4 entries
        table_offset: MsixCapOffset::new(0x800, 0), // BAR 0, offset 0x800
        pba_offset: MsixCapOffset::new(0xc00, 0),   // BAR 0, offset 0xc00
    };
    config[0x40..0x40 + std::mem::size_of::<MsixCap>()].copy_from_slice(msix_cap.as_bytes());

    mock.add_config(config);
    mock.add_bar(
        VfioPciRegion::BAR0.raw(),
        0x10000,
        VfioRegionInfoFlag::READ | VfioRegionInfoFlag::WRITE,
        0,
    );

    let dev = VfioPciDev::new(
        Arc::from("test-msix-straddle"),
        mock.clone(),
        TestMsiSender::default(),
        no_registry(),
        VfioPciDevOptions::default(),
    )
    .unwrap();
    let PciBar::Mem(bar0) = &dev.config.header.bars[0] else {
        panic!("expected Mem BAR for BAR 0");
    };
    let MemRange::Emulated(page0) = &bar0.ranges[0] else {
        panic!("expected Emulated range for page 0");
    };

    // Entry 0 of the table: addr_lo = 0xfee0_0000.
    assert_matches!(page0.write(0x800, 4, 0xfee0_0000), Ok(Action::None));

    // Accesses crossing the start (0x800) or the end (0x840) of the table are ignored.
    assert_matches!(page0.read(0x7fe, 4), Ok(0));
    assert_matches!(page0.write(0x7fe, 4, 0xaaaa_bbbb), Ok(Action::None));
    assert_matches!(page0.read(0x7fc, 8), Ok(0));
    assert_matches!(
        page0.write(0x7fc, 8, 0x1111_2222_3333_4444),
        Ok(Action::None)
    );
    assert_matches!(page0.read(0x83e, 4), Ok(0));
    assert_matches!(page0.write(0x83e, 4, 0xcccc_dddd), Ok(Action::None));
    assert_matches!(page0.read(0x800, 4), Ok(0xfee0_0000));

    // An access reaching into the PBA (0xc00) is handled as a PBA access.
    assert_matches!(page0.read(0xbfe, 4), Ok(0));
    assert_matches!(page0.write(0xbfe, 4, 0xeeee_ffff), Ok(Action::None));

    // None of the accesses above reaches the device.
    let regions = mock.regions.read();
    let data = &regions[&VfioPciRegion::BAR0.raw()].1;
    assert!(data[0x7f8..0x848].iter().all(|b| *b == 0));
    assert!(data[0xbf8..0xc08].iter().all(|b| *b == 0));
}

#[test]
fn test_vfio_pci_config_mirror_carves_mmap_and_routes_rw() {
    let page = sys::host_page_size();
    let mock = Arc::new(MockVfioDevice::default());
    let mut config = create_mock_pci_config_space();
    // Clear MSI-X capability so only the config mirror splits BAR 0.
    let (mut header, _) = DeviceHeader::read_from_prefix(&config).unwrap();
    header.common.status = Status::empty();
    header.capability_pointer = 0;
    config[0..64].copy_from_slice(header.as_bytes());
    mock.add_config(config);

    // Backing file with recognizable bytes per page; page 2 is where the mirror sits.
    let mut file = tempfile::tempfile().unwrap();
    for i in 0..4u8 {
        file.write_all(&vec![0x50 + i; page as usize]).unwrap();
    }
    mock.mmap_fds.write().insert(0, Arc::new(file));
    mock.add_bar(
        VfioPciRegion::BAR0.raw(),
        page * 4,
        VfioRegionInfoFlag::READ | VfioRegionInfoFlag::WRITE | VfioRegionInfoFlag::MMAP,
        0,
    );

    let mirror = PciConfigMirrorSpec {
        bar: 0,
        start: page * 2,
        size: 4096,
    };
    let dev = VfioPciDev::new(
        Arc::from("test-config-mirror"),
        mock.clone(),
        TestMsiSender::default(),
        no_registry(),
        VfioPciDevOptions {
            pci: VfioPciSpec {
                config_mirrors: vec![mirror],
                ..Default::default()
            },
        },
    )
    .unwrap();

    let weak_config = Arc::downgrade(&dev.config);

    let PciBar::Mem(bar0) = &dev.config.header.bars[0] else {
        panic!("expected Mem BAR for BAR 0");
    };
    // Layout: [DevMem 0..2p, Emulated(mirror) 2p..3p, DevMem 3p..4p]
    assert_eq!(bar0.ranges.len(), 3);
    assert_matches!(&bar0.ranges[0], MemRange::DevMem { pages, .. } if pages.size() == page * 2 && pages.as_slice()[0] == 0x50);
    let MemRange::Emulated(mirror_mmio) = &bar0.ranges[1] else {
        panic!("expected Emulated range for config mirror page");
    };
    assert_eq!(mirror_mmio.size(), page);
    assert_matches!(&bar0.ranges[2], MemRange::DevMem { pages, .. } if pages.size() == page && pages.as_slice()[0] == 0x53);

    // Reads through the BAR mirror return emulated PCI config space, not raw BAR contents.
    assert_matches!(mirror_mmio.read(0x00, 2), Ok(0x1ae0)); // Vendor ID
    assert_matches!(mirror_mmio.read(0x02, 2), Ok(0x1234)); // Device ID
    assert_matches!(mirror_mmio.read(0x04, 2), Ok(0)); // Emulated Command starts cleared

    // Writes to COMMAND through the mirror update emulated config and propagate ChangeLayout.
    assert_matches!(
        mirror_mmio.write(0x04, 2, Command::MEM.bits() as u64),
        Ok(Action::ChangeLayout { .. })
    );
    assert_matches!(
        dev.config().read(0x04, 2),
        Ok(val) if val == Command::MEM.bits() as u64
    );

    // Writes to extended config space through the mirror hit config space, not BAR0 backend.
    assert_matches!(mirror_mmio.write(0x100, 4, 0xdead_beef), Ok(Action::None));
    assert_matches!(dev.config().read(0x100, 4), Ok(0xdead_beef));
    assert_matches!(mirror_mmio.read(0x100, 4), Ok(0xdead_beef));
    let bar0_raw = {
        let regions = mock.regions.read();
        let data = &regions[&VfioPciRegion::BAR0.raw()].1;
        let off = (page * 2 + 0x100) as usize;
        u32::from_le_bytes(data[off..off + 4].try_into().unwrap())
    };
    assert_eq!(bar0_raw, 0);

    // Verify no Arc reference cycle: dropping VfioPciDev releases PciPthConfig.
    drop(dev);
    assert_eq!(weak_config.strong_count(), 0);
}

#[test]
fn test_vfio_pci_config_mirror_subpage_and_straddling() {
    let page = sys::host_page_size();
    let mock = Arc::new(MockVfioDevice::default());
    let mut config = create_mock_pci_config_space();
    let (mut header, _) = DeviceHeader::read_from_prefix(&config).unwrap();
    header.common.status = Status::empty();
    header.capability_pointer = 0;
    config[0..64].copy_from_slice(header.as_bytes());
    mock.add_config(config);
    mock.add_bar(
        VfioPciRegion::BAR0.raw(),
        page * 2,
        VfioRegionInfoFlag::READ | VfioRegionInfoFlag::WRITE,
        0,
    );

    // Sub-page mirror at [0x100..0x200) inside page 0.
    let mirror = PciConfigMirrorSpec {
        bar: 0,
        start: 0x100,
        size: 0x100,
    };
    let dev = VfioPciDev::new(
        Arc::from("test-config-mirror-subpage"),
        mock.clone(),
        TestMsiSender::default(),
        no_registry(),
        VfioPciDevOptions {
            pci: VfioPciSpec {
                config_mirrors: vec![mirror],
                ..Default::default()
            },
        },
    )
    .unwrap();

    let PciBar::Mem(bar0) = &dev.config.header.bars[0] else {
        panic!("expected Mem BAR for BAR 0");
    };
    let MemRange::Emulated(page0) = &bar0.ranges[0] else {
        panic!("expected Emulated range for page 0");
    };

    // Mirror accesses are routed to the emulated PCI config space.
    assert_matches!(page0.read(0x100, 2), Ok(0x1ae0));
    assert_matches!(page0.read(0x102, 2), Ok(0x1234));
    assert_matches!(
        page0.write(0x104, 2, Command::MEM.bits() as u64),
        Ok(Action::ChangeLayout { .. })
    );
    assert_matches!(
        dev.config().read(0x04, 2),
        Ok(val) if val == Command::MEM.bits() as u64
    );

    // Registers outside [0x100..0x200) on the same page pass through to BAR 0 backend.
    assert_matches!(page0.write(0x040, 4, 0x1122_3344), Ok(Action::None));
    assert_matches!(page0.read(0x040, 4), Ok(0x1122_3344));
    assert_matches!(page0.write(0x300, 4, 0x5566_7788), Ok(Action::None));
    assert_matches!(page0.read(0x300, 4), Ok(0x5566_7788));

    // Straddling accesses across start or end boundary are safely ignored (no panic, no passthrough).
    assert_matches!(page0.write(0x0fe, 4, 0xaaaa_bbbb), Ok(Action::None));
    assert_matches!(page0.read(0x0fe, 4), Ok(0));
    assert_matches!(page0.write(0x1fe, 4, 0xcccc_dddd), Ok(Action::None));
    assert_matches!(page0.read(0x1fe, 4), Ok(0));

    // Nothing but the pass-through writes reaches the device.
    let regions = mock.regions.read();
    let data = &regions[&VfioPciRegion::BAR0.raw()].1;
    assert!(data[0x0fc..0x204].iter().all(|b| *b == 0));
}

#[test]
fn test_vfio_pci_config_mirror_multiple() {
    let page = sys::host_page_size();
    let mock = Arc::new(MockVfioDevice::default());
    // MSI-X table at [0..0x40) and PBA at [0x800..0x808) of BAR 0.
    mock.add_config(create_mock_pci_config_space());
    mock.add_bar(
        VfioPciRegion::BAR0.raw(),
        page * 4,
        VfioRegionInfoFlag::READ | VfioRegionInfoFlag::WRITE,
        0,
    );

    // A 256-byte mirror sharing page 0 with the MSI-X table, and a 4 KiB mirror in page 2.
    let mirror_lo = PciConfigMirrorSpec {
        bar: 0,
        start: 0x100,
        size: 0x100,
    };
    let mirror_hi = PciConfigMirrorSpec {
        bar: 0,
        start: page * 2,
        size: 4096,
    };
    let dev = VfioPciDev::new(
        Arc::from("test-config-mirrors"),
        mock.clone(),
        TestMsiSender::default(),
        no_registry(),
        VfioPciDevOptions {
            pci: VfioPciSpec {
                config_mirrors: vec![mirror_hi, mirror_lo],
                ..Default::default()
            },
        },
    )
    .unwrap();

    let PciBar::Mem(bar0) = &dev.config.header.bars[0] else {
        panic!("expected Mem BAR for BAR 0");
    };
    // Layout: [Trapped 0..p, PthBarRegion p..2p, Trapped 2p..3p, PthBarRegion 3p..4p]
    assert_eq!(bar0.ranges.len(), 4);
    let MemRange::Emulated(page0) = &bar0.ranges[0] else {
        panic!("expected Emulated range for page 0");
    };
    let MemRange::Emulated(page2) = &bar0.ranges[2] else {
        panic!("expected Emulated range for page 2");
    };
    assert_eq!(page0.size(), page);
    assert_eq!(page2.size(), page);

    // Both mirrors expose the same emulated PCI config space.
    assert_matches!(page0.read(0x100, 2), Ok(0x1ae0));
    assert_matches!(page2.read(0x00, 2), Ok(0x1ae0));
    assert_matches!(
        page2.write(0x04, 2, Command::MEM.bits() as u64),
        Ok(Action::ChangeLayout { .. })
    );
    assert_matches!(
        page0.read(0x104, 2),
        Ok(val) if val == Command::MEM.bits() as u64
    );

    // The MSI-X table sharing page 0 with the low mirror is still emulated.
    assert_matches!(page0.write(0x00, 4, 0xfee0_0000), Ok(Action::None));
    assert_matches!(page0.read(0x00, 4), Ok(0xfee0_0000));

    // The rest of page 0 passes through to BAR 0 backend.
    assert_matches!(page0.write(0x300, 4, 0x5566_7788), Ok(Action::None));
    assert_matches!(page0.read(0x300, 4), Ok(0x5566_7788));

    // Nothing but the pass-through write reaches the device.
    let regions = mock.regions.read();
    let data = &regions[&VfioPciRegion::BAR0.raw()].1;
    let hi = (page * 2) as usize;
    assert!(data[..0x300].iter().all(|b| *b == 0));
    assert_eq!(data[0x300..0x304], 0x5566_7788u32.to_le_bytes());
    assert!(data[hi..hi + 4096].iter().all(|b| *b == 0));
}

// Each case lists the mirrors as (bar, start, size).
#[rstest]
#[case(&[(6, 0, 4096)], "BAR index must be 0..6")]
#[case(&[(0, 0x1000, 0)], "mirror size must be non-zero")]
#[case(&[(0, 0x1000, 8192)], "mirror size exceeds PCI config space size")]
#[case(&[(2, 0, 4096)], "target BAR is empty")]
#[case(&[(1, 0, 0x40)], "target BAR is a port IO BAR")]
#[case(&[(0, u64::MAX, 4096)], "mirror range exceeds BAR size")]
#[case(&[(0, 0xf800, 4096)], "mirror range exceeds BAR size")]
#[case(&[(0, 0, 4096)], "mirror range overlaps MSI-X table or PBA")]
#[case(&[(0, 0x1000, 4096), (0, 0x1800, 0x100)], "mirror range overlaps another mirror")]
#[case(&[(0, 0x1000, 4096), (2, 0, 4096)], "target BAR is empty")]
fn test_vfio_pci_config_mirror_validation_errors(
    #[case] mirrors: &[(u8, u64, u32)],
    #[case] expected: &str,
) {
    let mock = Arc::new(MockVfioDevice::default());
    let mut config = create_mock_pci_config_space();
    let (mut header, _) = DeviceHeader::read_from_prefix(&config).unwrap();
    header.bars[0] = BAR_MEM32;
    header.bars[1] = BAR_IO;
    config[0..64].copy_from_slice(header.as_bytes());
    mock.add_config(config);
    mock.add_bar(
        VfioPciRegion::BAR0.raw(),
        0x10000,
        VfioRegionInfoFlag::READ | VfioRegionInfoFlag::WRITE,
        0,
    );
    mock.add_bar(
        VfioPciRegion::BAR1.raw(),
        0x100,
        VfioRegionInfoFlag::READ | VfioRegionInfoFlag::WRITE,
        0,
    );

    let config_mirrors = mirrors
        .iter()
        .map(|&(bar, start, size)| PciConfigMirrorSpec { bar, start, size })
        .collect();
    let res = VfioPciDev::new(
        Arc::from("test-invalid-mirror"),
        mock,
        TestMsiSender::default(),
        no_registry(),
        VfioPciDevOptions {
            pci: VfioPciSpec {
                config_mirrors,
                ..Default::default()
            },
        },
    );
    assert_matches!(res, Err(Error::InvalidConfigMirror { detail, .. }) if detail == expected);
}

fn write_ext_cap_hdr(config: &mut [u8], offset: usize, id: u16, version: u8, next: u16) {
    let hdr = PcieExtCapHdr::from_fields(PcieExtCapId::from(id), version, next);
    config[offset..offset + 4].copy_from_slice(&hdr.into_bits().to_le_bytes());
}

fn walk_guest_ext_caps(cfg: &dyn Mmio) -> Vec<(u64, PcieExtCapHdr)> {
    let mut caps = Vec::new();
    let mut off = 0x100u64;
    for _ in 0..64 {
        let raw = cfg.read(off, 4).unwrap() as u32;
        if raw == 0 || raw == u32::MAX {
            break;
        }
        let hdr = PcieExtCapHdr::from_bits(raw);
        caps.push((off, hdr));
        let next = hdr.next() as u64;
        if next == 0 {
            break;
        }
        off = next;
    }
    caps
}

#[test]
fn test_vfio_pci_default_ext_cap_filtering_and_user_hide_ext_caps() {
    let mock = Arc::new(MockVfioDevice::default());
    let mut config = create_mock_pci_config_space();

    // 0x100: AER (0x0001) -> 0x140: REBAR (0x0015, 2 BARs = 20B)
    // -> 0x180: ARI (0x000e) -> 0x200: SRIOV (0x0010, 64B with VF BARs)
    // -> 0x280: PRI (0x0013, 16B) -> 0x2c0: ATS (0x000f)
    // -> 0x2d0: PASID (0x001b) -> 0x300: VSEC (0x000b) -> 0x320: DVSEC (0x0023, user-hidden)
    // -> 0x340: VF_REBAR (0x0024, 1 BAR = 12B) -> 0
    write_ext_cap_hdr(&mut config, 0x100, 0x0001, 1, 0x140);
    config[0x104..0x108].copy_from_slice(&0x1111_2222u32.to_le_bytes());

    write_ext_cap_hdr(&mut config, 0x140, PcieExtCapId::REBAR.raw(), 1, 0x180);
    config[0x144..0x148].copy_from_slice(&0xaaaa_bbbbu32.to_le_bytes());
    config[0x148] = 2 << 5; // NumBars = 2 -> 4 + 8*2 = 20 bytes (0x140..0x154)
    config[0x150..0x154].copy_from_slice(&0xcccc_ddddu32.to_le_bytes());
    config[0x154..0x158].copy_from_slice(&0x5566_7788u32.to_le_bytes());

    write_ext_cap_hdr(&mut config, 0x180, PcieExtCapId::ARI.raw(), 1, 0x200);
    config[0x184..0x188].copy_from_slice(&0x1234_5678u32.to_le_bytes());

    write_ext_cap_hdr(&mut config, 0x200, PcieExtCapId::SRIOV.raw(), 1, 0x280);
    config[0x224..0x228].copy_from_slice(&0x6340_000cu32.to_le_bytes());
    config[0x23c..0x240].copy_from_slice(&0xdead_beefu32.to_le_bytes());

    write_ext_cap_hdr(&mut config, 0x280, PcieExtCapId::PRI.raw(), 1, 0x2c0);
    config[0x28c..0x290].copy_from_slice(&0x0000_0040u32.to_le_bytes());

    write_ext_cap_hdr(&mut config, 0x2c0, PcieExtCapId::ATS.raw(), 1, 0x2d0);
    config[0x2c4..0x2c8].copy_from_slice(&0x8000_0001u32.to_le_bytes());

    write_ext_cap_hdr(&mut config, 0x2d0, PcieExtCapId::PASID.raw(), 1, 0x300);
    config[0x2d4..0x2d8].copy_from_slice(&0x0001_1400u32.to_le_bytes());

    write_ext_cap_hdr(&mut config, 0x300, 0x000b, 1, 0x320);
    config[0x304..0x308].copy_from_slice(&0xfeed_faceu32.to_le_bytes());

    write_ext_cap_hdr(&mut config, 0x320, 0x0023, 1, 0x340);
    config[0x324..0x328].copy_from_slice(&0x1357_9bdfu32.to_le_bytes());
    config[0x33c..0x340].copy_from_slice(&0x0246_8aceu32.to_le_bytes());

    write_ext_cap_hdr(&mut config, 0x340, PcieExtCapId::VF_REBAR.raw(), 1, 0);
    config[0x348] = 1 << 5; // 1 BAR -> 12 bytes (0x340..0x34c)

    mock.add_config(config);
    mock.add_bar(
        VfioPciRegion::BAR0.raw(),
        0x10000,
        VfioRegionInfoFlag::READ | VfioRegionInfoFlag::WRITE,
        0,
    );

    let dev = VfioPciDev::new(
        Arc::from("test-ext-filter"),
        mock.clone(),
        TestMsiSender::default(),
        no_registry(),
        VfioPciDevOptions {
            pci: VfioPciSpec {
                hide_ext_caps: vec![0x0023],
                ..Default::default()
            },
        },
    )
    .unwrap();

    let cfg = dev.config();
    let chain = walk_guest_ext_caps(cfg);
    assert_eq!(chain.len(), 2);
    assert_eq!(
        (chain[0].0, chain[0].1.id().raw(), chain[0].1.next()),
        (0x100, 0x0001, 0x300)
    );
    assert_eq!(
        (chain[1].0, chain[1].1.id().raw(), chain[1].1.next()),
        (0x300, 0x000b, 0)
    );

    assert_matches!(cfg.read(0x104, 4), Ok(0x1111_2222));
    assert_matches!(cfg.read(0x304, 4), Ok(0xfeed_face));
    assert_matches!(cfg.read(0x154, 4), Ok(0x5566_7788));

    for off in [
        0x140u64, 0x144, 0x148, 0x150, 0x180, 0x184, 0x200, 0x224, 0x23c, 0x280, 0x28c, 0x2c0,
        0x2c4, 0x2d0, 0x2d4, 0x320, 0x324, 0x33c, 0x340, 0x348,
    ] {
        assert_matches!(cfg.read(off, 4), Ok(0), "offset {off:#x} should read 0");
    }

    // Writes to hidden SR-IOV registers are dropped without modifying backend.
    assert_matches!(cfg.write(0x208, 4, 0x0000_0001), Ok(Action::None));
    let raw_sriov_ctrl = {
        let regions = mock.regions.read();
        let data = &regions[&VfioPciRegion::CONFIG.raw()].1;
        u32::from_le_bytes(data[0x208..0x20c].try_into().unwrap())
    };
    assert_eq!(raw_sriov_ctrl, 0);

    // The registers of a hidden capability of unknown size are masked up to
    // the next capability.
    assert_matches!(cfg.write(0x324, 4, 0xffff_ffff), Ok(Action::None));
    let raw_dvsec = {
        let regions = mock.regions.read();
        let data = &regions[&VfioPciRegion::CONFIG.raw()].1;
        u32::from_le_bytes(data[0x324..0x328].try_into().unwrap())
    };
    assert_eq!(raw_dvsec, 0x1357_9bdf);
}

#[test]
fn test_vfio_pci_hide_head_ext_cap_inserts_null_header_or_zeros_empty() {
    let mock = Arc::new(MockVfioDevice::default());
    let mut config = create_mock_pci_config_space();
    write_ext_cap_hdr(&mut config, 0x100, PcieExtCapId::SRIOV.raw(), 1, 0x180);
    config[0x124..0x128].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    write_ext_cap_hdr(&mut config, 0x180, 0x000b, 1, 0);
    config[0x184..0x188].copy_from_slice(&0xabcd_ef01u32.to_le_bytes());
    mock.add_config(config);
    mock.add_bar(
        VfioPciRegion::BAR0.raw(),
        0x10000,
        VfioRegionInfoFlag::READ | VfioRegionInfoFlag::WRITE,
        0,
    );

    let dev = VfioPciDev::new(
        Arc::from("test-head-null"),
        mock,
        TestMsiSender::default(),
        no_registry(),
        VfioPciDevOptions::default(),
    )
    .unwrap();
    let cfg = dev.config();
    let chain = walk_guest_ext_caps(cfg);
    assert_eq!(chain.len(), 2);
    assert_eq!(chain[0].0, 0x100);
    assert_eq!(chain[0].1.id(), PcieExtCapId::NULL);
    assert_eq!(chain[0].1.version(), 0);
    assert_eq!(chain[0].1.next(), 0x180);
    assert_eq!(chain[1].0, 0x180);
    assert_eq!(chain[1].1.id().raw(), 0x000b);
    assert_eq!(chain[1].1.next(), 0);
    assert_matches!(cfg.read(0x124, 4), Ok(0));
    assert_matches!(cfg.read(0x184, 4), Ok(0xabcd_ef01));

    let mock2 = Arc::new(MockVfioDevice::default());
    let mut config2 = create_mock_pci_config_space();
    write_ext_cap_hdr(&mut config2, 0x100, PcieExtCapId::SRIOV.raw(), 1, 0);
    mock2.add_config(config2);
    mock2.add_bar(
        VfioPciRegion::BAR0.raw(),
        0x10000,
        VfioRegionInfoFlag::READ | VfioRegionInfoFlag::WRITE,
        0,
    );
    let dev2 = VfioPciDev::new(
        Arc::from("test-all-hidden"),
        mock2,
        TestMsiSender::default(),
        no_registry(),
        VfioPciDevOptions::default(),
    )
    .unwrap();
    assert_matches!(dev2.config().read(0x100, 4), Ok(0));
    assert!(walk_guest_ext_caps(dev2.config()).is_empty());
}

#[test]
fn test_vfio_pci_ext_cap_list_cycle_and_reserved_pointer_bits() {
    let mock = Arc::new(MockVfioDevice::default());
    let mut config = create_mock_pci_config_space();
    // The next pointer of the first capability has its reserved bits set, and
    // the second capability points back to the first one.
    write_ext_cap_hdr(&mut config, 0x100, 0x0001, 1, 0x143);
    write_ext_cap_hdr(&mut config, 0x140, 0x000b, 1, 0x100);

    let caps = walk_ext_caps(&config);
    let caps: Vec<_> = caps.iter().map(|cap| cap.offset).collect();
    assert_eq!(caps, [0x100, 0x140]);

    mock.add_config(config);
    mock.add_bar(
        VfioPciRegion::BAR0.raw(),
        0x10000,
        VfioRegionInfoFlag::READ | VfioRegionInfoFlag::WRITE,
        0,
    );
    let dev = VfioPciDev::new(
        Arc::from("test-ext-cap-cycle"),
        mock,
        TestMsiSender::default(),
        no_registry(),
        VfioPciDevOptions::default(),
    )
    .unwrap();

    // The guest sees a well-formed list.
    let chain = walk_guest_ext_caps(dev.config());
    assert_eq!(chain.len(), 2);
    assert_eq!((chain[0].0, chain[0].1.next()), (0x100, 0x140));
    assert_eq!((chain[1].0, chain[1].1.next()), (0x140, 0));
}

#[test]
fn test_vfio_pci_hide_std_caps_and_msi_fallback() {
    let page = sys::host_page_size();
    let mock = Arc::new(MockVfioDevice::default());
    let mut config = create_mock_pci_config_space();
    config[0x40..0x60].fill(0);
    config[0x40] = PciCapId::PM.raw(); // PM -> 0x50
    config[0x41] = 0x50;
    config[0x42..0x44].copy_from_slice(&0x0003u16.to_le_bytes());
    config[0x50] = PciCapId::VPD.raw(); // VPD -> 0x60
    config[0x51] = 0x60;
    config[0x54..0x58].copy_from_slice(&0x1122_3344u32.to_le_bytes());
    let mut msi_cap = MsiCapHdr {
        header: PciCapHdr {
            id: PciCapId::MSI,
            next: 0x80,
        },
        control: MsiMsgCtrl::new(),
    };
    msi_cap.control.set_multi_msg_cap(1); // 2 vectors
    config[0x60..0x60 + std::mem::size_of::<MsiCapHdr>()].copy_from_slice(msi_cap.as_bytes());
    let msix_cap = MsixCap {
        header: PciCapHdr {
            id: PciCapId::MSIX,
            next: 0,
        },
        control: MsixMsgCtrl::new(4),
        table_offset: MsixCapOffset::new(page as u32, 0),
        pba_offset: MsixCapOffset::new((page + 0x800) as u32, 0),
    };
    config[0x80..0x80 + std::mem::size_of::<MsixCap>()].copy_from_slice(msix_cap.as_bytes());
    mock.add_config(config);

    let tmp_file = tempfile::tempfile().unwrap();
    tmp_file.set_len(page * 3).unwrap();
    mock.mmap_fds.write().insert(0, Arc::new(tmp_file));
    mock.add_bar(
        VfioPciRegion::BAR0.raw(),
        page * 3,
        VfioRegionInfoFlag::READ | VfioRegionInfoFlag::WRITE | VfioRegionInfoFlag::MMAP,
        0,
    );

    let dev = VfioPciDev::new(
        Arc::from("test-hide-std"),
        mock.clone(),
        TestMsiSender::default(),
        no_registry(),
        VfioPciDevOptions {
            pci: VfioPciSpec {
                hide_caps: vec![PciCapId::VPD.raw(), PciCapId::MSIX.raw()],
                ..Default::default()
            },
        },
    )
    .unwrap();

    let cfg = dev.config();
    assert_matches!(cfg.read(0x34, 1), Ok(0x40));
    assert_matches!(cfg.read(0x40, 4), Ok(0x0003_6001));
    assert_matches!(cfg.read(0x50, 4), Ok(0));
    assert_matches!(cfg.read(0x54, 4), Ok(0));
    assert_matches!(cfg.read(0x80, 4), Ok(0));
    assert_matches!(cfg.read(0x60, 1), Ok(val) if val == PciCapId::MSI.raw() as u64);
    assert_matches!(cfg.read(0x61, 1), Ok(0));
    let events = mock.irq_eventfds.lock().clone();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].0, VfioPciIrq::MSI.raw());
    assert_eq!(events[0].2.len(), 2);

    // Hardware MSI-X table/PBA at BAR0 page 1 is STILL carved out of DevMem.
    let PciBar::Mem(bar0) = &dev.config.header.bars[0] else {
        panic!("expected Mem BAR for BAR 0");
    };
    assert_eq!(bar0.ranges.len(), 3);
    assert_matches!(&bar0.ranges[0], MemRange::DevMem { pages, .. } if pages.size() == page);
    assert_matches!(&bar0.ranges[1], MemRange::Emulated(e) if e.size() == page);
    assert_matches!(&bar0.ranges[2], MemRange::DevMem { pages, .. } if pages.size() == page);

    // Hiding the only cap clears Status::CAP and capability_pointer.
    let mock2 = Arc::new(MockVfioDevice::default());
    mock2.add_config(create_mock_pci_config_space());
    mock2.add_bar(
        VfioPciRegion::BAR0.raw(),
        page,
        VfioRegionInfoFlag::READ | VfioRegionInfoFlag::WRITE,
        0,
    );
    let dev2 = VfioPciDev::new(
        Arc::from("test-hide-all-std"),
        mock2,
        TestMsiSender::default(),
        no_registry(),
        VfioPciDevOptions {
            pci: VfioPciSpec {
                hide_caps: vec![PciCapId::MSIX.raw()],
                ..Default::default()
            },
        },
    )
    .unwrap();
    assert_matches!(dev2.config().read(0x34, 1), Ok(0));
    let status = Status::from_bits_retain(dev2.config().read(0x06, 2).unwrap() as u16);
    assert!(!status.contains(Status::CAP));
}

#[test]
fn test_vfio_pci_hide_caps_of_unknown_size() {
    let mock = Arc::new(MockVfioDevice::default());
    let mut config = create_mock_pci_config_space();
    // 0x40: PM -> 0x60: PCI Express (0x10) -> 0x90: vendor specific, 8 bytes
    // -> 0xa0: PCI-X (0x07) -> 0
    config[0x40..0x100].fill(0);
    config[0x40] = PciCapId::PM.raw();
    config[0x41] = 0x60;
    config[0x60] = 0x10;
    config[0x61] = 0x90;
    config[0x64..0x68].copy_from_slice(&0x1122_3344u32.to_le_bytes());
    config[0x8c..0x90].copy_from_slice(&0x5566_7788u32.to_le_bytes());
    config[0x90] = PciCapId::VENDOR.raw();
    config[0x91] = 0xa0;
    config[0x92] = 8;
    config[0x94..0x98].copy_from_slice(&0x99aa_bbccu32.to_le_bytes());
    config[0x98..0x9c].copy_from_slice(&0xddee_ff00u32.to_le_bytes());
    config[0xa0] = 0x07;
    config[0xfc..0x100].copy_from_slice(&0x0bad_cafeu32.to_le_bytes());
    mock.add_config(config);
    mock.add_bar(
        VfioPciRegion::BAR0.raw(),
        0x10000,
        VfioRegionInfoFlag::READ | VfioRegionInfoFlag::WRITE,
        0,
    );

    let dev = VfioPciDev::new(
        Arc::from("test-hide-unknown-size"),
        mock.clone(),
        TestMsiSender::default(),
        no_registry(),
        VfioPciDevOptions {
            pci: VfioPciSpec {
                hide_caps: vec![0x10, 0x07],
                ..Default::default()
            },
        },
    )
    .unwrap();

    let cfg = dev.config();
    // The remaining capabilities are linked to each other: PM -> vendor -> 0.
    assert_matches!(cfg.read(0x41, 1), Ok(0x90));
    assert_matches!(cfg.read(0x90, 2), Ok(0x0009));
    assert_matches!(cfg.read(0x94, 4), Ok(0x99aa_bbcc));

    // The PCI Express capability is masked up to the next capability.
    for off in [0x60u64, 0x64, 0x8c] {
        assert_matches!(cfg.read(off, 4), Ok(0), "offset {off:#x} should read 0");
    }
    assert_matches!(cfg.write(0x64, 4, 0xffff_ffff), Ok(Action::None));
    let raw_pcie = {
        let regions = mock.regions.read();
        let data = &regions[&VfioPciRegion::CONFIG.raw()].1;
        u32::from_le_bytes(data[0x64..0x68].try_into().unwrap())
    };
    assert_eq!(raw_pcie, 0x1122_3344);

    // Registers after the vendor specific capability are still passed through.
    assert_matches!(cfg.read(0x98, 4), Ok(0xddee_ff00));

    // The PCI-X capability is the last one: it is masked up to the end of the
    // standard configuration space.
    for off in [0xa0u64, 0xfc] {
        assert_matches!(cfg.read(off, 4), Ok(0), "offset {off:#x} should read 0");
    }
}

#[test]
fn test_vfio_pci_config_masks_and_mirror_consistency() {
    let page = sys::host_page_size();
    let mock = Arc::new(MockVfioDevice::default());
    let mut config = create_mock_pci_config_space();
    config[0x200..0x204].copy_from_slice(&0x4433_2211u32.to_le_bytes());
    config[0x204..0x208].copy_from_slice(&0x8877_6655u32.to_le_bytes());
    write_ext_cap_hdr(&mut config, 0x100, 0x0001, 1, 0x300);
    write_ext_cap_hdr(&mut config, 0x300, PcieExtCapId::SRIOV.raw(), 1, 0);
    config[0x324..0x328].copy_from_slice(&0x6340_000cu32.to_le_bytes());
    mock.add_config(config);
    mock.add_bar(
        VfioPciRegion::BAR0.raw(),
        page * 3,
        VfioRegionInfoFlag::READ | VfioRegionInfoFlag::WRITE,
        0,
    );

    let dev = VfioPciDev::new(
        Arc::from("test-config-masks"),
        mock.clone(),
        TestMsiSender::default(),
        no_registry(),
        VfioPciDevOptions {
            pci: VfioPciSpec {
                config_mirrors: vec![PciConfigMirrorSpec {
                    bar: 0,
                    start: page * 2,
                    size: 4096,
                }],
                config_masks: vec![
                    PciConfigMaskSpec {
                        start: 0x201,
                        size: 1,
                        readonly: true,
                    },
                    PciConfigMaskSpec {
                        start: 0x202,
                        size: 1,
                        readonly: false,
                    },
                    PciConfigMaskSpec {
                        start: 0x100,
                        size: 0x300,
                        readonly: true,
                    },
                ],
                ..Default::default()
            },
        },
    )
    .unwrap();

    let cfg = dev.config();
    assert_matches!(cfg.read(0x200, 4), Ok(0x4400_2211));
    assert_matches!(cfg.write(0x200, 4, 0xaaaa_bbbb), Ok(Action::None));
    assert_matches!(cfg.read(0x200, 4), Ok(0x4400_2211));
    assert_matches!(cfg.write(0x400, 4, 0x1357_2468), Ok(Action::None));
    assert_matches!(cfg.read(0x400, 4), Ok(0x1357_2468));

    assert_matches!(cfg.read(0x100, 4), Ok(0x0001_0001));
    assert_matches!(cfg.read(0x300, 4), Ok(0));
    assert_matches!(cfg.read(0x324, 4), Ok(0));

    let PciBar::Mem(bar0) = &dev.config.header.bars[0] else {
        panic!("expected Mem BAR for BAR 0");
    };
    let MemRange::Emulated(mirror_mmio) = bar0.ranges.last().unwrap() else {
        panic!("expected Emulated range for config mirror");
    };
    assert_matches!(mirror_mmio.read(0x100, 4), Ok(0x0001_0001));
    assert_matches!(mirror_mmio.read(0x200, 4), Ok(0x4400_2211));
    assert_matches!(mirror_mmio.read(0x300, 4), Ok(0));
    assert_matches!(mirror_mmio.read(0x324, 4), Ok(0));

    let mock2 = Arc::new(MockVfioDevice::default());
    let mut config2 = create_mock_pci_config_space();
    config2[0x200..0x204].copy_from_slice(&0x4433_2211u32.to_le_bytes());
    mock2.add_config(config2);
    mock2.add_bar(
        VfioPciRegion::BAR0.raw(),
        page,
        VfioRegionInfoFlag::READ | VfioRegionInfoFlag::WRITE,
        0,
    );
    let dev2 = VfioPciDev::new(
        Arc::from("test-mixed-write"),
        mock2.clone(),
        TestMsiSender::default(),
        no_registry(),
        VfioPciDevOptions {
            pci: VfioPciSpec {
                config_masks: vec![
                    PciConfigMaskSpec {
                        start: 0x201,
                        size: 1,
                        readonly: true,
                    },
                    PciConfigMaskSpec {
                        start: 0x202,
                        size: 1,
                        readonly: false,
                    },
                ],
                ..Default::default()
            },
        },
    )
    .unwrap();
    assert_matches!(dev2.config().write(0x200, 4, 0xddcc_bbaa), Ok(Action::None));
    let backend_dword = {
        let regions = mock2.regions.read();
        let data = &regions[&VfioPciRegion::CONFIG.raw()].1;
        u32::from_le_bytes(data[0x200..0x204].try_into().unwrap())
    };
    assert_eq!(backend_dword, 0xdd33_22aa);
    assert_matches!(dev2.config().read(0x200, 4), Ok(0xdd00_22aa));
}

#[rstest]
#[case(PciConfigMaskSpec { start: 0x00, size: 4, readonly: false })]
#[case(PciConfigMaskSpec { start: 0x3f, size: 2, readonly: false })]
#[case(PciConfigMaskSpec { start: 0x100, size: 0, readonly: false })]
#[case(PciConfigMaskSpec { start: 0xffc, size: 8, readonly: false })]
#[case(PciConfigMaskSpec { start: 0x40, size: 4, readonly: false })]
fn test_vfio_pci_config_mask_validation_errors(#[case] mask: PciConfigMaskSpec) {
    let mock = Arc::new(MockVfioDevice::default());
    mock.add_config(create_mock_pci_config_space());
    mock.add_bar(
        VfioPciRegion::BAR0.raw(),
        0x10000,
        VfioRegionInfoFlag::READ | VfioRegionInfoFlag::WRITE,
        0,
    );
    let res = VfioPciDev::new(
        Arc::from("test-invalid-mask"),
        mock,
        TestMsiSender::default(),
        no_registry(),
        VfioPciDevOptions {
            pci: VfioPciSpec {
                config_masks: vec![mask],
                ..Default::default()
            },
        },
    );
    assert_matches!(res, Err(Error::InvalidConfigMask { .. }));
}

#[test]
fn test_vfio_pci_max_msix_vectors_caps_guest_and_carves_full_hw_table() {
    let page = sys::host_page_size();
    let mock = Arc::new(MockVfioDevice::default());
    let mut config = create_mock_pci_config_space();
    let msix_cap = MsixCap {
        header: PciCapHdr {
            id: PciCapId::MSIX,
            next: 0,
        },
        control: MsixMsgCtrl::new(512),
        table_offset: MsixCapOffset::new(0, 0),
        pba_offset: MsixCapOffset::new((page * 3) as u32, 0),
    };
    config[0x40..0x40 + std::mem::size_of::<MsixCap>()].copy_from_slice(msix_cap.as_bytes());
    mock.add_config(config);

    let tmp_file = tempfile::tempfile().unwrap();
    tmp_file.set_len(page * 5).unwrap();
    mock.mmap_fds.write().insert(0, Arc::new(tmp_file));
    mock.add_bar(
        VfioPciRegion::BAR0.raw(),
        page * 5,
        VfioRegionInfoFlag::READ | VfioRegionInfoFlag::WRITE | VfioRegionInfoFlag::MMAP,
        0,
    );

    let dev = VfioPciDev::new(
        Arc::from("test-cap-msix"),
        mock.clone(),
        TestMsiSender::default(),
        no_registry(),
        VfioPciDevOptions {
            pci: VfioPciSpec {
                max_msix_vectors: Some(32),
                ..Default::default()
            },
        },
    )
    .unwrap();

    let ctrl = MsixMsgCtrl::from_bits(dev.config().read(0x42, 2).unwrap() as u16);
    assert_eq!(ctrl.table_len() + 1, 32);
    assert_eq!(dev.msix_table.entries.read().len(), 32);

    let expected_table_bytes = (512u64 * 16).div_ceil(page) * page;
    let PciBar::Mem(bar0) = &dev.config.header.bars[0] else {
        panic!("expected Mem BAR for BAR 0");
    };
    let MemRange::Emulated(table_mmio) = &bar0.ranges[0] else {
        panic!("expected Emulated range for MSI-X table");
    };
    assert_eq!(table_mmio.size(), expected_table_bytes);

    assert_matches!(table_mmio.write(32 * 16 + 12, 4, 0), Ok(Action::None));
    assert!(mock.irq_eventfds.lock().is_empty());

    for invalid in [0u16, 2049] {
        let m = Arc::new(MockVfioDevice::default());
        m.add_config(create_mock_pci_config_space());
        let res = VfioPciDev::new(
            Arc::from("test-invalid-msix"),
            m,
            TestMsiSender::default(),
            no_registry(),
            VfioPciDevOptions {
                pci: VfioPciSpec {
                    max_msix_vectors: Some(invalid),
                    ..Default::default()
                },
            },
        );
        assert_matches!(res, Err(Error::InvalidMaxMsixVectors { count, .. }) if count == invalid);
    }
}
