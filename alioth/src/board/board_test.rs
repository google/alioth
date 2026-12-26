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

use std::collections::HashMap;
use std::fs;
use std::sync::Arc;

use assert_matches::assert_matches;
use parking_lot::Mutex;
use rstest::rstest;
use tempfile::TempDir;
use zerocopy::{IntoBytes, transmute};

use crate::arch::layout::{
    MEM_64_START, PCIE_CONFIG_END, PCIE_CONFIG_START, PCIE_MMIO_32_NON_PREFETCHABLE_END,
    PCIE_MMIO_32_NON_PREFETCHABLE_START, PCIE_MMIO_32_PREFETCHABLE_END,
    PCIE_MMIO_32_PREFETCHABLE_START, RAM_32_SIZE,
};
use crate::board::{self, Board, BoardSpec, CpuSpec, CpuTopology, Error, PcieMmio64};
use crate::device::fw_cfg::{
    FW_CFG_CMDLINE_SIZE, FW_CFG_INITRD_SIZE, FW_CFG_KERNEL_SIZE, FwCfg, HostBridgeFlags,
};
use crate::firmware::acpi::bindings::{
    AcpiSignature, MCFG_REVISION, RSDP_REVISION, SIG_RSDP, XSDT_REVISION,
};
use crate::hv::tests::TestHv;
use crate::loader::{Executable, PayloadSpec};
use crate::mem::emulated::Mmio;
use crate::mem::{MemBackend, MemSpec};
use crate::pci::Bdf;
use crate::pci::pvpanic::PvPanic;
use crate::utils;

#[rstest]
#[case(CpuSpec {
    count: 2,
    topology: CpuTopology {
        smt: false,
        cores: 2,
        sockets: 1,
        ..Default::default()
    },
}, true)]
#[case(CpuSpec {
    count: 2,
    topology: CpuTopology {
        smt: true,
        cores: 2,
        sockets: 1,
        ..Default::default()
    },
}, false)]
#[case(CpuSpec {
    count: 0,
    topology: CpuTopology {
        smt: false,
        cores: 0,
        sockets: 1,
        ..Default::default()
    },
}, false)]
fn test_cpu_topology_validate(#[case] spec: CpuSpec, #[case] expected: bool) {
    assert_eq!(spec.validate(), expected);
}

#[rstest]
#[case(CpuTopology{smt: false, cores: 1, sockets: 1, thread_contiguous: false}, 0, (0, 0, 0))]
#[case(CpuTopology{smt: true, cores: 2, sockets: 1, thread_contiguous: false}, 0, (0, 0, 0))]
#[case(CpuTopology{smt: true, cores: 2, sockets: 1, thread_contiguous: false}, 1, (0, 1, 0))]
#[case(CpuTopology{smt: true, cores: 2, sockets: 1, thread_contiguous: false}, 2, (0, 0, 1))]
#[case(CpuTopology{smt: true, cores: 2, sockets: 1, thread_contiguous: false}, 3, (0, 1, 1))]
#[case(CpuTopology{smt: true, cores: 6, sockets: 2, thread_contiguous: false}, 4, (0, 4, 0))]
#[case(CpuTopology{smt: true, cores: 6, sockets: 2, thread_contiguous: false}, 11, (1, 5, 0))]
#[case(CpuTopology{smt: true, cores: 6, sockets: 2, thread_contiguous: false}, 14, (0, 2, 1))]
#[case(CpuTopology{smt: true, cores: 6, sockets: 2, thread_contiguous: false}, 23, (1, 5, 1))]
#[case(CpuTopology{smt: true, cores: 2, sockets: 1, thread_contiguous: true}, 0, (0, 0, 0))]
#[case(CpuTopology{smt: true, cores: 2, sockets: 1, thread_contiguous: true}, 1, (0, 0, 1))]
#[case(CpuTopology{smt: true, cores: 2, sockets: 1, thread_contiguous: true}, 2, (0, 1, 0))]
#[case(CpuTopology{smt: true, cores: 2, sockets: 1, thread_contiguous: true}, 3, (0, 1, 1))]
#[case(CpuTopology{smt: true, cores: 6, sockets: 2, thread_contiguous: true}, 4, (0, 2, 0))]
#[case(CpuTopology{smt: true, cores: 6, sockets: 2, thread_contiguous: true}, 11, (0, 5, 1))]
#[case(CpuTopology{smt: true, cores: 6, sockets: 2, thread_contiguous: true}, 14, (1, 1, 0))]
#[case(CpuTopology{smt: true, cores: 6, sockets: 2, thread_contiguous: true}, 23, (1, 5, 1))]
fn test_cpu_topology_encode_decode(
    #[case] topology: CpuTopology,
    #[case] index: u16,
    #[case] ids: (u8, u16, u8),
) {
    assert_eq!(topology.encode(index), ids);
    let (socket_id, core_id, thread_id) = ids;
    assert_eq!(topology.decode(socket_id, core_id, thread_id), index);
}

#[rstest]
// 4 GiB RAM (ram_end = 6 GiB), 46-bit PA (64 TiB), small 64-bit non-pref BAR.
#[case(
    6 << 30,
    46,
    4 << 10,
    ((64 << 40) - (1 << 30), 64 << 40),
    (6 << 30, (64 << 40) - (1 << 30))
)]
// 32 GiB RAM (ram_end = 34 GiB), 36-bit IPA (64 GiB), no 64-bit non-pref BARs.
#[case(
    34 << 30,
    36,
    0,
    (63 << 30, 64 << 30),
    (34 << 30, 63 << 30)
)]
// Tight 36-bit IPA (58 GiB ram_end -> 6 GiB avail): min_non_pref scales to 512 MiB.
#[case(
    58 << 30,
    36,
    0,
    ((64 << 30) - (512 << 20), 64 << 30),
    (58 << 30, (64 << 30) - (512 << 20))
)]
// 2 TiB RAM (ram_end = 2 TiB + 2 GiB), 46-bit PA (64 TiB), multi-GPU VRUltra.
#[case(
    (2 << 40) + (2 << 30),
    46,
    0,
    ((64 << 40) - (1 << 30), 64 << 40),
    ((2 << 40) + (2 << 30), (64 << 40) - (1 << 30))
)]
// 2 TiB RAM, 48-bit ARM64 IPA (256 TiB).
#[case(
    (2 << 40) + (2 << 30),
    48,
    0,
    ((256 << 40) - (1 << 30), 256 << 40),
    ((2 << 40) + (2 << 30), (256 << 40) - (1 << 30))
)]
// Huge 16 GiB boot 64-bit non-pref BAR gets 2x headroom (32 GiB) at top of 64 TiB.
#[case(
    18 << 30,
    46,
    16 << 30,
    ((64 << 40) - (32 << 30), 64 << 40),
    (18 << 30, (64 << 40) - (32 << 30))
)]
// Non-power-of-two boot non-pref usage (16 GiB + 4 KiB) rounds 2x headroom up to 64 GiB.
#[case(
    4 << 30,
    46,
    (16 << 30) + (4 << 10),
    ((64 << 40) - (64 << 30), 64 << 40),
    (4 << 30, (64 << 40) - (64 << 30))
)]
// Huge boot non-pref BAR (> half_avail) still gets satisfied while keeping pref non-empty.
#[case(
    34 << 30,
    36,
    16 << 30,
    (48 << 30, 64 << 30),
    (34 << 30, 48 << 30)
)]
// Non-1GiB-aligned ram_end rounds up to next 1 GiB boundary.
#[case(
    (4 << 30) + (512 << 20),
    39,
    0,
    ((512 << 30) - (1 << 30), 512 << 30),
    (5 << 30, (512 << 30) - (1 << 30))
)]
fn test_compute_pcie_mmio_64_ranges(
    #[case] ram_end: u64,
    #[case] effective_phys_bits: u8,
    #[case] non_pref_used: u64,
    #[case] expected_non_pref: (u64, u64),
    #[case] expected_pref: (u64, u64),
) {
    let PcieMmio64 { non_pref, pref } =
        board::compute_pcie_mmio_64_ranges(ram_end, effective_phys_bits, non_pref_used).unwrap();
    assert_eq!(non_pref, expected_non_pref);
    assert_eq!(pref, expected_pref);
    assert!(pref.0 < pref.1);
    assert!(non_pref.0 < non_pref.1);
    assert_eq!(pref.1, non_pref.0);
    let non_pref_size = non_pref.1 - non_pref.0;
    assert!(non_pref_size.is_power_of_two());
    assert_eq!(non_pref.0 % non_pref_size, 0);
}

#[rstest]
#[case(64 << 30, 36)]
#[case(65 << 30, 36)]
#[case(4 << 30, 0)]
#[case(4 << 30, 64)]
#[case(u64::MAX, 48)]
fn test_compute_pcie_mmio_64_ranges_insufficient(
    #[case] ram_end: u64,
    #[case] effective_phys_bits: u8,
) {
    assert_matches!(
        board::compute_pcie_mmio_64_ranges(ram_end, effective_phys_bits, 0),
        Err(Error::InsufficientAddressSpace { .. })
    );
}

pub(super) fn fixture_board_spec(mem_size: u64, count: u16, smt: bool) -> BoardSpec {
    let cores = if smt { count / 2 } else { count };
    BoardSpec {
        mem: MemSpec {
            size: mem_size,
            ..Default::default()
        },
        cpu: CpuSpec {
            count,
            topology: CpuTopology {
                smt,
                cores,
                sockets: 1,
                thread_contiguous: false,
            },
        },
        ..Default::default()
    }
}

#[rstest]
#[case(0, MEM_64_START)]
#[case(RAM_32_SIZE, MEM_64_START)]
#[case(RAM_32_SIZE + (2 << 30), MEM_64_START + (2 << 30))]
#[case(u64::MAX, u64::MAX)]
fn test_board_spec_ram_end(#[case] mem_size: u64, #[case] expected: u64) {
    let spec = fixture_board_spec(mem_size, 2, false);
    assert_eq!(spec.ram_end(), expected);
}

#[test]
fn test_board_spec_validate_and_cpu_spec_default() {
    let spec = fixture_board_spec(4 << 20, 2, false);
    assert_matches!(spec.validate(), Ok(()));

    let bad = BoardSpec::default();
    assert_matches!(bad.validate(), Err(Error::InvalidCpuTopology { .. }));
    assert_matches!(
        Board::new(&TestHv::default(), bad).err(),
        Some(Error::InvalidCpuTopology { .. })
    );

    let parsed: CpuSpec = serde_aco::from_args("", &HashMap::new()).unwrap();
    assert_eq!(parsed.count, 1);
}

#[cfg(target_arch = "x86_64")]
fn read_fw_cfg_u32(fw_cfg: &Mutex<FwCfg>, selector: u16) -> u32 {
    fw_cfg.write(0, 2, selector as u64).unwrap();
    let mut bytes = [0u8; 4];
    for b in &mut bytes {
        *b = fw_cfg.read(1, 1).unwrap() as u8;
    }
    u32::from_le_bytes(bytes)
}

#[cfg(target_arch = "aarch64")]
fn read_fw_cfg_u32(fw_cfg: &Mutex<FwCfg>, selector: u16) -> u32 {
    fw_cfg.write(0x08, 2, (selector.to_be()) as u64).unwrap();
    fw_cfg.read(0x00, 4).unwrap() as u32
}

#[test]
fn test_board_init_devices_fw_cfg_host_bridge_and_common_acpi() {
    let hv = TestHv::default();
    let mut spec = fixture_board_spec(4 << 20, 2, false);
    spec.mem.shared = true;
    #[cfg(target_os = "linux")]
    {
        spec.mem.backend = MemBackend::Memfd;
    }
    #[cfg(not(target_os = "linux"))]
    {
        spec.mem.backend = MemBackend::Anonymous;
    }
    let board = Board::new(&hv, spec).unwrap();

    // Attach a real PCI device so assign_resources exercises PCI BAR & ECAM setup.
    board
        .pci_bus
        .segment
        .add(Bdf::from_fields(0, 1, 0), Arc::new(PvPanic::new()));
    board.init_devices().unwrap();

    // Host bridge info reflects the computed 64-bit PCIe MMIO ranges and 32-bit layout.
    let info = board
        .host_bridge_info(HostBridgeFlags::DMA_ABOVE_4G, 0, 0x1000, 0xf000)
        .unwrap();
    assert_eq!(info.flags, HostBridgeFlags::DMA_ABOVE_4G);
    assert_eq!(info.io_start, 0x1000);
    assert_eq!(info.io_size, 0xf000);
    assert_eq!(info.mem_start, PCIE_MMIO_32_NON_PREFETCHABLE_START);
    assert_eq!(
        info.mem_size,
        PCIE_MMIO_32_NON_PREFETCHABLE_END - PCIE_MMIO_32_NON_PREFETCHABLE_START
    );
    assert_eq!(info.pmem_start, PCIE_MMIO_32_PREFETCHABLE_START);
    assert_eq!(
        info.pmem_size,
        PCIE_MMIO_32_PREFETCHABLE_END - PCIE_MMIO_32_PREFETCHABLE_START
    );
    assert_eq!(info.pcie_config_start, PCIE_CONFIG_START);
    assert_eq!(info.pcie_config_size, PCIE_CONFIG_END - PCIE_CONFIG_START);
    assert!(info.pmem_above_4g_size > 0);
    assert!(info.mem_above_4g_size > 0);
    assert_eq!(
        info.pmem_above_4g_start + info.pmem_above_4g_size,
        info.mem_above_4g_start
    );

    // setup_fw_cfg is a no-op without an attached fw_cfg, and populates kernel/cmdline/initrd when attached.
    let dir = TempDir::new().unwrap();
    let kernel_path = dir.path().join("vmlinuz");
    let initrd_path = dir.path().join("initrd.img");
    fs::write(&kernel_path, vec![0u8; 4096]).unwrap();
    fs::write(&initrd_path, b"initramfs-payload").unwrap();
    let payload = PayloadSpec {
        executable: Some(Executable::Linux(kernel_path.into_boxed_path())),
        cmdline: Some("console=ttyS0".into()),
        initramfs: Some(initrd_path.into_boxed_path()),
        firmware: None,
    };
    board.setup_fw_cfg(&payload).unwrap();

    let fw_cfg = Arc::new(Mutex::new(
        FwCfg::new(board.memory.ram_bus(), vec![]).unwrap(),
    ));
    board.add_fw_cfg(fw_cfg.clone());
    board.setup_fw_cfg(&payload).unwrap();
    assert!(read_fw_cfg_u32(&fw_cfg, FW_CFG_KERNEL_SIZE) > 0);
    assert_eq!(
        read_fw_cfg_u32(&fw_cfg, FW_CFG_CMDLINE_SIZE),
        "console=ttyS0\0".len() as u32
    );
    assert_eq!(
        read_fw_cfg_u32(&fw_cfg, FW_CFG_INITRD_SIZE),
        b"initramfs-payload".len() as u32
    );

    // Verify common ACPI builders (RSDP, XSDT, MCFG).
    let rsdp = board.create_rsdp(0x1234_5678);
    assert_eq!(rsdp.signature, SIG_RSDP);
    assert_eq!(rsdp.revision, RSDP_REVISION);
    let xsdt_addr: u64 = transmute!(rsdp.xsdt_physical_address);
    assert_eq!(xsdt_addr, 0x1234_5678);

    let xsdt = board.create_xsdt(&[0x100, 0x200, 0x300]);
    assert_eq!(xsdt.header.signature, AcpiSignature::XSDT);
    assert_eq!(xsdt.header.revision, XSDT_REVISION);
    assert_eq!(xsdt.entries.len(), 3);
    let entries: Vec<u64> = xsdt.entries.iter().map(|&e| transmute!(e)).collect();
    assert_eq!(entries, [0x100, 0x200, 0x300]);

    let mcfg = board.create_mcfg();
    assert_eq!(mcfg.header.signature, AcpiSignature::MCFG);
    assert_eq!(mcfg.header.revision, MCFG_REVISION);
    assert_eq!(utils::wrapping_sum(mcfg.as_bytes()), 0);
    let ecam_addr: u64 = transmute!(mcfg.allocations[0].address);
    assert_eq!(ecam_addr, PCIE_CONFIG_START);
}
