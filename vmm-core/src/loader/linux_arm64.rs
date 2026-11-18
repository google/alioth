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

//! Minimal `#![no_std]` ARM64 Linux `Image` loader and Flattened Device Tree (`.dtb`) builder.
//!
//! Follows the Linux ARM64 Booting specification (`Documentation/arch/arm64/booting.rst`):
//! - Parses the 64-byte `Image` header (`magic == 0x644d_5241` `"ARM\x64"` at offset `0x38`).
//! - Places the kernel at `(ram_base aligned to 2 MiB) + text_offset`.
//! - Places an optional `initramfs` and a generated big-endian `.dtb` (FDT v17, `0xd00d_feed`)
//!   describing `/cpus`, `/memory`, `/chosen`, `/psci`, `/timer`, `/intc` (GICv3 + optional ITS),
//!   and `/pcie` (ECAM).
//! - Initializes BSP registers to `X0 = dtb_gpa`, `X1..X3 = 0`, `PC = kernel_gpa`,
//!   `PSTATE = 0x3c5` (`EL1h` with `DAIF` masked).

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use zerocopy::{AsBytes, FromBytes, FromZeroes};

use crate::align_up;
use crate::host::abi::HvArchHeader;
use crate::host::arch::Aarch64Reg;
use crate::host::{RegEntry, RegId, RegVal};
use crate::hw::layout::{KERNEL_CMD_LINE_LIMIT, MMIO_32_END, MMIO_32_START, PCIE_CONFIG_START};
use crate::loader::{Error, InitState, PayloadReader, Result, search_initramfs_address};
use crate::mem::mapped::{ByteRead, RamBus};
use crate::mem::{MemRegionEntry, MemRegionType};

/// `"ARM\x64"` little-endian magic at offset `0x38` in an ARM64 `Image` header.
pub const ARM64_IMAGE_MAGIC: u32 = 0x644d_5241;

/// Initial `PSTATE` for ARM64 Linux boot: `PSR_MODE_EL1h (0x5) | D | A | I | F (0x3c0)`.
pub const ARM64_BOOT_PSTATE: u64 = 0x3c5;

/// Standard FDT header magic (`0xd00d_feed`, big-endian).
pub const FDT_MAGIC: u32 = 0xd00d_feed;

const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_END: u32 = 9;

const PHANDLE_GIC: u32 = 1;
const PHANDLE_ITS: u32 = 2;

#[repr(C)]
#[derive(Debug, Default, Copy, Clone, FromZeroes, FromBytes, AsBytes)]
pub struct Arm64ImageHeader {
    pub code0: u32,
    pub code1: u32,
    pub text_offset: u64,
    pub image_size: u64,
    pub flags: u64,
    pub res2: u64,
    pub res3: u64,
    pub res4: u64,
    pub magic: u32,
    pub res5: u32,
}

struct FdtBuilder {
    struct_buf: Vec<u8>,
    strings_buf: Vec<u8>,
    string_offsets: Vec<(&'static str, u32)>,
}

impl FdtBuilder {
    fn new() -> Self {
        Self {
            struct_buf: Vec::with_capacity(2048),
            strings_buf: Vec::with_capacity(512),
            string_offsets: Vec::with_capacity(32),
        }
    }

    #[inline]
    fn push_u32(&mut self, val: u32) {
        self.struct_buf.extend_from_slice(&val.to_be_bytes());
    }

    fn intern_string(&mut self, name: &'static str) -> u32 {
        for &(s, off) in &self.string_offsets {
            if s == name {
                return off;
            }
        }
        let off = self.strings_buf.len() as u32;
        self.strings_buf.extend_from_slice(name.as_bytes());
        self.strings_buf.push(0);
        self.string_offsets.push((name, off));
        off
    }

    fn begin_node(&mut self, name: &str) {
        self.push_u32(FDT_BEGIN_NODE);
        self.struct_buf.extend_from_slice(name.as_bytes());
        self.struct_buf.push(0);
        while !self.struct_buf.len().is_multiple_of(4) {
            self.struct_buf.push(0);
        }
    }

    fn end_node(&mut self) {
        self.push_u32(FDT_END_NODE);
    }

    fn prop_bytes(&mut self, name: &'static str, val: &[u8]) {
        let name_off = self.intern_string(name);
        self.push_u32(FDT_PROP);
        self.push_u32(val.len() as u32);
        self.push_u32(name_off);
        self.struct_buf.extend_from_slice(val);
        while !self.struct_buf.len().is_multiple_of(4) {
            self.struct_buf.push(0);
        }
    }

    fn prop_empty(&mut self, name: &'static str) {
        self.prop_bytes(name, &[]);
    }

    fn prop_u32(&mut self, name: &'static str, val: u32) {
        self.prop_bytes(name, &val.to_be_bytes());
    }

    fn prop_u64(&mut self, name: &'static str, val: u64) {
        self.prop_bytes(name, &val.to_be_bytes());
    }

    fn prop_cells(&mut self, name: &'static str, cells: &[u32]) {
        let mut raw = Vec::with_capacity(cells.len() * 4);
        for &c in cells {
            raw.extend_from_slice(&c.to_be_bytes());
        }
        self.prop_bytes(name, &raw);
    }

    fn prop_str(&mut self, name: &'static str, s: &str) {
        let mut raw = Vec::with_capacity(s.len() + 1);
        raw.extend_from_slice(s.as_bytes());
        raw.push(0);
        self.prop_bytes(name, &raw);
    }

    fn finish(mut self) -> Vec<u8> {
        self.push_u32(FDT_END);

        let hdr_len = 40usize;
        let mem_rsvmap_off = 40usize;
        let mem_rsvmap_len = 16usize; // single terminating (0u64, 0u64) entry
        let off_dt_struct = hdr_len + mem_rsvmap_len;
        let size_dt_struct = self.struct_buf.len();
        let off_dt_strings = off_dt_struct + size_dt_struct;
        let size_dt_strings = self.strings_buf.len();
        let totalsize = off_dt_strings + size_dt_strings;

        let mut dtb = Vec::with_capacity(totalsize);
        dtb.extend_from_slice(&FDT_MAGIC.to_be_bytes());
        dtb.extend_from_slice(&(totalsize as u32).to_be_bytes());
        dtb.extend_from_slice(&(off_dt_struct as u32).to_be_bytes());
        dtb.extend_from_slice(&(off_dt_strings as u32).to_be_bytes());
        dtb.extend_from_slice(&(mem_rsvmap_off as u32).to_be_bytes());
        dtb.extend_from_slice(&17u32.to_be_bytes()); // version 17
        dtb.extend_from_slice(&16u32.to_be_bytes()); // last_comp_version 16
        dtb.extend_from_slice(&0u32.to_be_bytes()); // boot_cpuid_phys
        dtb.extend_from_slice(&(size_dt_strings as u32).to_be_bytes());
        dtb.extend_from_slice(&(size_dt_struct as u32).to_be_bytes());
        dtb.extend_from_slice(&[0u8; 16]); // empty mem_rsvmap terminator
        dtb.extend_from_slice(&self.struct_buf);
        dtb.extend_from_slice(&self.strings_buf);
        dtb
    }
}

fn build_arm64_dtb(
    num_cpus: u32,
    arch_hdr: &HvArchHeader,
    mem_regions: &[(u64, MemRegionEntry)],
    cmd_line: Option<&str>,
    initramfs_range: Option<&core::ops::Range<u64>>,
) -> Vec<u8> {
    let mut fdt = FdtBuilder::new();
    fdt.begin_node("");
    fdt.prop_u32("#address-cells", 2);
    fdt.prop_u32("#size-cells", 2);
    fdt.prop_str("compatible", "linux,dummy-virt");
    fdt.prop_u32("interrupt-parent", PHANDLE_GIC);

    // `/chosen`
    fdt.begin_node("chosen");
    if let Some(cmd) = cmd_line
        && !cmd.is_empty()
    {
        fdt.prop_str("bootargs", cmd);
    }
    if let Some(r) = initramfs_range {
        fdt.prop_u64("linux,initrd-start", r.start);
        fdt.prop_u64("linux,initrd-end", r.end);
    }
    fdt.end_node();

    // `/memory@...`
    for &(addr, region) in mem_regions {
        if region.type_ != MemRegionType::Ram || region.size == 0 {
            continue;
        }
        let node_name = format!("memory@{addr:x}");
        fdt.begin_node(&node_name);
        fdt.prop_str("device_type", "memory");
        fdt.prop_cells(
            "reg",
            &[
                (addr >> 32) as u32,
                addr as u32,
                (region.size >> 32) as u32,
                region.size as u32,
            ],
        );
        fdt.end_node();
    }

    // `/cpus`
    fdt.begin_node("cpus");
    fdt.prop_u32("#address-cells", 1);
    fdt.prop_u32("#size-cells", 0);
    for cpu in 0..num_cpus.max(1) {
        let cpu_name = format!("cpu@{cpu:x}");
        fdt.begin_node(&cpu_name);
        fdt.prop_str("device_type", "cpu");
        fdt.prop_str("compatible", "arm,armv8");
        if num_cpus > 1 {
            fdt.prop_str("enable-method", "psci");
        }
        fdt.prop_u32("reg", cpu);
        fdt.end_node();
    }
    fdt.end_node();

    // `/psci`
    fdt.begin_node("psci");
    fdt.prop_str("compatible", "arm,psci-1.0");
    fdt.prop_str("method", "hvc");
    fdt.end_node();

    // `/timer` (GIC PPIs: sec-phys 13, nonsec-phys 14, virt 11, hyp-phys 10; level-low = 0x8)
    fdt.begin_node("timer");
    fdt.prop_str("compatible", "arm,armv8-timer");
    fdt.prop_empty("always-on");
    if arch_hdr.timer_freq_hz != 0 && arch_hdr.timer_freq_hz <= u32::MAX as u64 {
        fdt.prop_u32("clock-frequency", arch_hdr.timer_freq_hz as u32);
    }
    fdt.prop_cells(
        "interrupts",
        &[
            1, 13, 0x8, // secure phys
            1, 14, 0x8, // non-secure phys
            1, 11, 0x8, // virt
            1, 10, 0x8, // hyp
        ],
    );
    fdt.end_node();

    // `/intc` (ARM GICv3 + optional GICv3 ITS)
    let dist_gpa = if arch_hdr.gic_dist_gpa != 0 {
        arch_hdr.gic_dist_gpa
    } else {
        0x0800_0000
    };
    let redist_gpa = if arch_hdr.gic_redist_gpa != 0 {
        arch_hdr.gic_redist_gpa
    } else {
        0x080a_0000
    };
    let redist_size = (num_cpus.max(1) as u64) * 0x2_0000;
    let intc_name = format!("intc@{dist_gpa:x}");
    fdt.begin_node(&intc_name);
    fdt.prop_str("compatible", "arm,gic-v3");
    fdt.prop_empty("interrupt-controller");
    fdt.prop_u32("phandle", PHANDLE_GIC);
    fdt.prop_u32("#interrupt-cells", 3);
    fdt.prop_u32("#address-cells", 2);
    fdt.prop_u32("#size-cells", 2);
    fdt.prop_empty("ranges");
    fdt.prop_cells(
        "reg",
        &[
            (dist_gpa >> 32) as u32,
            dist_gpa as u32,
            0,
            0x1_0000,
            (redist_gpa >> 32) as u32,
            redist_gpa as u32,
            (redist_size >> 32) as u32,
            redist_size as u32,
        ],
    );
    if arch_hdr.gic_its_gpa != 0 {
        let its = arch_hdr.gic_its_gpa;
        let its_name = format!("its@{its:x}");
        fdt.begin_node(&its_name);
        fdt.prop_str("compatible", "arm,gic-v3-its");
        fdt.prop_empty("msi-controller");
        fdt.prop_u32("#msi-cells", 1);
        fdt.prop_u32("phandle", PHANDLE_ITS);
        fdt.prop_cells(
            "reg",
            &[(its >> 32) as u32, its as u32, 0, 0x2_0000],
        );
        fdt.end_node();
    }
    fdt.end_node();

    // `/pcie@...` (generic ECAM host bridge)
    let pcie_name = format!("pcie@{PCIE_CONFIG_START:x}");
    let mmio32_size = MMIO_32_END - MMIO_32_START;
    fdt.begin_node(&pcie_name);
    fdt.prop_str("compatible", "pci-host-ecam-generic");
    fdt.prop_str("device_type", "pci");
    fdt.prop_u32("#address-cells", 3);
    fdt.prop_u32("#size-cells", 2);
    fdt.prop_cells("bus-range", &[0, 0]);
    fdt.prop_empty("dma-coherent");
    fdt.prop_cells(
        "reg",
        &[
            (PCIE_CONFIG_START >> 32) as u32,
            PCIE_CONFIG_START as u32,
            0,
            0x1000_0000,
        ],
    );
    fdt.prop_cells(
        "ranges",
        &[
            0x0200_0000,
            (MMIO_32_START >> 32) as u32,
            MMIO_32_START as u32,
            (MMIO_32_START >> 32) as u32,
            MMIO_32_START as u32,
            (mmio32_size >> 32) as u32,
            mmio32_size as u32,
        ],
    );
    if arch_hdr.gic_its_gpa != 0 {
        fdt.prop_cells("msi-map", &[0, PHANDLE_ITS, 0, 0x1_0000]);
    }
    fdt.end_node();

    fdt.end_node();
    fdt.finish()
}

pub fn load(
    memory: &RamBus,
    mem_regions: &[(u64, MemRegionEntry)],
    num_cpus: u32,
    arch_hdr: &HvArchHeader,
    kernel: &mut PayloadReader<'_>,
    cmd_line: Option<&str>,
    initramfs: Option<&mut PayloadReader<'_>>,
) -> Result<InitState> {
    if let Some(cmd) = cmd_line
        && cmd.len() > KERNEL_CMD_LINE_LIMIT
    {
        return Err(Error::CmdLineTooLong(cmd.len(), KERNEL_CMD_LINE_LIMIT));
    }

    kernel.seek_to(0);
    let mut hdr = Arm64ImageHeader::new_zeroed();
    kernel.read_exact_into(hdr.as_bytes_mut())?;
    if hdr.magic != ARM64_IMAGE_MAGIC {
        return Err(Error::MissingMagic {
            magic: ARM64_IMAGE_MAGIC as u64,
            found: hdr.magic as u64,
        });
    }

    let (ram_base, ram_entry) = mem_regions
        .iter()
        .copied()
        .find(|(_, e)| e.type_ == MemRegionType::Ram && e.size > 0)
        .ok_or(Error::NoEntryPoint)?;

    let text_offset = if hdr.image_size == 0 {
        0x8_0000
    } else {
        hdr.text_offset
    };
    let kernel_file_size = kernel.size();
    let effective_img_size = hdr
        .image_size
        .max(kernel_file_size)
        .max(0x20_0000);

    let aligned_ram_base = align_up!(ram_base, 0x20_0000);
    let kernel_gpa = aligned_ram_base + text_offset;
    let kernel_end = kernel_gpa
        .checked_add(effective_img_size)
        .ok_or(Error::NoEntryPoint)?;
    if kernel_end > ram_base + ram_entry.size {
        return Err(Error::CannotLoadInitramfs);
    }

    kernel.seek_to(0);
    memory.write_range(kernel_gpa, kernel_file_size as usize, kernel)?;

    let initramfs_range = if let Some(initramfs) = initramfs {
        initramfs.seek_to(0);
        let initramfs_size = initramfs.size();
        let addr_max = ram_base + ram_entry.size - 1;
        let initramfs_gpa = search_initramfs_address(mem_regions, initramfs_size, addr_max)?;
        if initramfs_gpa < kernel_end {
            return Err(Error::CannotLoadInitramfs);
        }
        memory.write_range(initramfs_gpa, initramfs_size as usize, initramfs)?;
        Some(initramfs_gpa..(initramfs_gpa + initramfs_size))
    } else {
        None
    };

    let dtb = build_arm64_dtb(
        num_cpus,
        arch_hdr,
        mem_regions,
        cmd_line,
        initramfs_range.as_ref(),
    );
    let dtb_gpa = align_up!(kernel_end, 0x20_0000);
    let dtb_end = dtb_gpa + dtb.len() as u64;
    if dtb_end > ram_base + ram_entry.size
        || initramfs_range
            .as_ref()
            .is_some_and(|r| dtb_end > r.start)
    {
        return Err(Error::CannotLoadInitramfs);
    }
    memory.write_range(dtb_gpa, dtb.len(), dtb.as_slice())?;

    let arch_regs = vec![
        RegEntry::from_pair(RegId::Aarch64Gpr(Aarch64Reg::X(0)), RegVal::Scalar(dtb_gpa)),
        RegEntry::from_pair(RegId::Aarch64Gpr(Aarch64Reg::X(1)), RegVal::Scalar(0)),
        RegEntry::from_pair(RegId::Aarch64Gpr(Aarch64Reg::X(2)), RegVal::Scalar(0)),
        RegEntry::from_pair(RegId::Aarch64Gpr(Aarch64Reg::X(3)), RegVal::Scalar(0)),
        RegEntry::from_pair(
            RegId::Aarch64Gpr(Aarch64Reg::Pc),
            RegVal::Scalar(kernel_gpa),
        ),
        RegEntry::from_pair(
            RegId::Aarch64Gpr(Aarch64Reg::Pstate),
            RegVal::Scalar(ARM64_BOOT_PSTATE),
        ),
    ];

    Ok(InitState {
        arch_regs,
        initramfs: initramfs_range,
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;
    use zerocopy::AsBytes;

    use super::*;
    use crate::host::abi::{
        ARCH_AARCH64, CoreToIoEntry, IRQCHIP_ARM_GICV3, IoToCoreEntry, ShmBootInfo,
        ShmDeviceMsixRouting, ShmVirtioDeviceSpec, ShmVirtioQueueConfig,
    };
    use crate::host::test::FakeHost;
    use crate::host::{HvResult, PayloadKind, VmmCoreBridge};
    use crate::mem::mapped::ArcMemPages;

    struct SliceBridge {
        kernel: Vec<u8>,
        initramfs: Vec<u8>,
    }

    impl VmmCoreBridge for SliceBridge {
        fn boot_info(
            &self,
            _out_info: &mut ShmBootInfo,
            _out_devs: &mut [ShmVirtioDeviceSpec],
        ) -> HvResult<usize> {
            Ok(0)
        }
        fn read_payload(
            &self,
            kind: PayloadKind,
            offset: u64,
            dst: &mut [u8],
        ) -> HvResult<usize> {
            let src = match kind {
                PayloadKind::Kernel => &self.kernel,
                PayloadKind::Initramfs => &self.initramfs,
                PayloadKind::Firmware => &[][..],
            };
            let off = offset as usize;
            if off >= src.len() {
                return Ok(0);
            }
            let n = dst.len().min(src.len() - off);
            dst[..n].copy_from_slice(&src[off..off + n]);
            Ok(n)
        }
        fn configure_device_queues(
            &self,
            _dev: u32,
            _queues: &[ShmVirtioQueueConfig],
        ) -> HvResult<()> {
            Ok(())
        }
        fn update_irq_route(&self, _dev: u32, _routing: &ShmDeviceMsixRouting) -> HvResult<()> {
            Ok(())
        }
        fn send_io_cmd(&self, _entry: &CoreToIoEntry) -> HvResult<()> {
            Ok(())
        }
        fn recv_io_cmd(&self, _out: &mut IoToCoreEntry) -> HvResult<bool> {
            Ok(false)
        }
    }

    #[test]
    fn test_arm64_image_and_dtb_loader() {
        let hv = FakeHost::new_arc();
        let ram = RamBus::new(hv.clone());
        let ram_base = 0x4000_0000u64;
        let ram_size = 64u64 << 20;
        let pages = ArcMemPages::alloc(hv, ram_size).unwrap();
        ram.add(ram_base, pages).unwrap();

        let mut kernel = vec![0xaa; 0x10_000];
        let hdr = Arm64ImageHeader {
            code0: 0x1400_0000,
            code1: 0,
            text_offset: 0x8_0000,
            image_size: 0x40_0000,
            flags: 0x2,
            magic: ARM64_IMAGE_MAGIC,
            ..Default::default()
        };
        kernel[..64].copy_from_slice(hdr.as_bytes());
        let initramfs = vec![0x55; 4096];

        let bridge = SliceBridge { kernel, initramfs };
        let mut k_reader = PayloadReader::new(&bridge, PayloadKind::Kernel, 0x10_000);
        let mut i_reader = PayloadReader::new(&bridge, PayloadKind::Initramfs, 4096);
        let arch_hdr = HvArchHeader {
            guest_arch: ARCH_AARCH64,
            max_gpa_bits: 48,
            irqchip_model: IRQCHIP_ARM_GICV3,
            _pad: 0,
            timer_freq_hz: 24_000_000,
            gic_dist_gpa: 0x0800_0000,
            gic_redist_gpa: 0x080a_0000,
            gic_its_gpa: 0x0808_0000,
        };
        let regions = [(
            ram_base,
            MemRegionEntry {
                size: ram_size,
                type_: MemRegionType::Ram,
            },
        )];

        let state = load(
            &ram,
            &regions,
            2,
            &arch_hdr,
            &mut k_reader,
            Some("console=ttyAMA0"),
            Some(&mut i_reader),
        )
        .unwrap();

        assert_eq!(state.arch_regs.len(), 6);
        let (id0, RegVal::Scalar(dtb_gpa)) = state.arch_regs[0].to_pair().unwrap() else {
            panic!("expected X0 dtb_gpa");
        };
        assert_eq!(id0, RegId::Aarch64Gpr(Aarch64Reg::X(0)));
        let (id_pc, RegVal::Scalar(pc)) = state.arch_regs[4].to_pair().unwrap() else {
            panic!("expected PC");
        };
        assert_eq!(id_pc, RegId::Aarch64Gpr(Aarch64Reg::Pc));
        assert_eq!(pc, ram_base + 0x8_0000);

        // Verify FDT header magic (0xd00d_feed big-endian) in Guest RAM at `dtb_gpa`.
        let magic_be: u32 = ram.read(dtb_gpa).unwrap();
        assert_eq!(u32::from_be(magic_be), FDT_MAGIC);
        assert!(state.initramfs.is_some());
    }
}
