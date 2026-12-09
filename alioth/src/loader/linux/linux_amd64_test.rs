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
use std::path::Path;
use std::sync::Arc;

use assert_matches::assert_matches;
use tempfile::TempDir;
use zerocopy::{FromZeros, IntoBytes};

use crate::arch::layout::{
    APIC_START, BOOT_GDT_START, BOOT_PAGING_START, EBDA_START, KERNEL_CMDLINE_LIMIT,
    KERNEL_CMDLINE_START, KERNEL_IMAGE_START, LINUX_BOOT_PARAMS_START,
};
use crate::arch::msr::{ApicBase, Efer, Msr};
use crate::arch::paging::Entry;
use crate::arch::reg::{Cr0, Cr4, DtReg, Reg, Rflags, SReg, SegReg};
use crate::loader::linux::bootparams::{
    BootParams, E820_ACPI, E820_PMEM, E820_RAM, E820_RESERVED, MAGIC_AA55, MAGIC_HDRS,
    SETUP_HEADER_OFFSET, SetupHeader, XLoadFlags,
};
use crate::loader::{Error, linux};
use crate::mem::mapped::ArcMemPages;
use crate::mem::{MemRegion, MemRegionEntry, MemRegionType, Memory};

fn valid_setup_header() -> SetupHeader {
    let mut hdr = SetupHeader::new_zeroed();
    hdr.setup_sects = 2;
    hdr.boot_flag = MAGIC_AA55;
    hdr.header = MAGIC_HDRS;
    hdr.version = 0x020f;
    hdr.xloadflags = XLoadFlags::XLF_KERNEL_64.bits();
    hdr.relocatable_kernel = 1;
    hdr.cmdline_size = 2048;
    hdr.initrd_addr_max = 0x7fff_ffff;
    hdr.kernel_alignment = 0x20_0000;
    hdr.init_size = 0x10_0000;
    hdr
}

fn write_bzimage(path: &Path, hdr: &SetupHeader, payload: &[u8]) {
    let setup_sects = if hdr.setup_sects == 0 {
        4
    } else {
        hdr.setup_sects as usize
    };
    let payload_offset = (setup_sects + 1) * 512;
    let mut image = vec![0u8; payload_offset + payload.len()];
    let hdr_off = SETUP_HEADER_OFFSET as usize;
    image[hdr_off..hdr_off + size_of::<SetupHeader>()].copy_from_slice(hdr.as_bytes());
    image[payload_offset..].copy_from_slice(payload);
    fs::write(path, image).unwrap();
}

fn fixture_memory() -> Memory {
    let memory = Memory::new();
    let low_pages = ArcMemPages::from_anonymous(0x1_0000, None, None).unwrap();
    memory
        .add_region(
            0,
            Arc::new(MemRegion::with_ram(low_pages, MemRegionType::Ram)),
        )
        .unwrap();
    let kernel_pages = ArcMemPages::from_anonymous(0x20_0000, None, None).unwrap();
    memory
        .add_region(
            KERNEL_IMAGE_START,
            Arc::new(MemRegion::with_ram(kernel_pages, MemRegionType::Ram)),
        )
        .unwrap();
    memory
}

#[test]
fn test_load_bzimage_full_with_e820_cmdline_and_initramfs() {
    let dir = TempDir::new().unwrap();
    let kernel_path = dir.path().join("bzImage");
    let initramfs_path = dir.path().join("initramfs.cpio");

    let hdr = valid_setup_header();
    let payload: Vec<u8> = (0..4096).map(|i| (i * 13) as u8).collect();
    write_bzimage(&kernel_path, &hdr, &payload);

    let initramfs_bytes = b"070701-synthetic-initramfs-payload".to_vec();
    fs::write(&initramfs_path, &initramfs_bytes).unwrap();

    let memory = fixture_memory();
    let ram_bus = memory.ram_bus();
    let mem_regions = [
        (
            0x0,
            MemRegionEntry {
                size: 0x1000,
                type_: MemRegionType::Reserved,
            },
        ),
        (
            EBDA_START,
            MemRegionEntry {
                size: 0x1000,
                type_: MemRegionType::Acpi,
            },
        ),
        (
            KERNEL_IMAGE_START,
            MemRegionEntry {
                size: 0x20_0000,
                type_: MemRegionType::Ram,
            },
        ),
        (
            0xfec0_0000,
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

    let cmdline = "console=ttyS0 root=/dev/vda";
    let init = linux::load(
        &ram_bus,
        &mem_regions,
        &kernel_path,
        Some(cmdline),
        Some(&initramfs_path),
    )
    .unwrap();

    // Kernel payload loaded at KERNEL_IMAGE_START.
    let mut read_kernel = vec![0u8; payload.len()];
    ram_bus.read(KERNEL_IMAGE_START, &mut read_kernel).unwrap();
    assert_eq!(read_kernel, payload);

    // NUL-terminated cmdline at KERNEL_CMDLINE_START.
    let mut read_cmd = vec![0u8; cmdline.len() + 1];
    ram_bus.read(KERNEL_CMDLINE_START, &mut read_cmd).unwrap();
    assert_eq!(&read_cmd[..cmdline.len()], cmdline.as_bytes());
    assert_eq!(read_cmd[cmdline.len()], 0);

    // Initramfs loaded at 4-KiB aligned GPA within RAM region and <= initrd_addr_max.
    let initramfs_range = init.initramfs.clone().unwrap();
    assert_eq!(initramfs_range.start & 0xfff, 0);
    assert_eq!(
        initramfs_range.end - initramfs_range.start,
        initramfs_bytes.len() as u64
    );
    assert!(initramfs_range.start >= KERNEL_IMAGE_START);
    assert!(initramfs_range.end <= KERNEL_IMAGE_START + 0x20_0000);
    let mut read_initrd = vec![0u8; initramfs_bytes.len()];
    ram_bus
        .read(initramfs_range.start, &mut read_initrd)
        .unwrap();
    assert_eq!(read_initrd, initramfs_bytes);

    // Verify BootParams written at LINUX_BOOT_PARAMS_START.
    let bp: BootParams = ram_bus.read_t(LINUX_BOOT_PARAMS_START).unwrap();
    let type_of_loader = bp.hdr.type_of_loader;
    let cmdline_ptr = bp.hdr.cmdline_ptr;
    let ext_cmdline_ptr = bp.ext_cmdline_ptr;
    let ramdisk_image = bp.hdr.ramdisk_image;
    let ext_ramdisk_image = bp.ext_ramdisk_image;
    let ramdisk_size = bp.hdr.ramdisk_size;
    let ext_ramdisk_size = bp.ext_ramdisk_size;
    let acpi_rsdp_addr = bp.acpi_rsdp_addr;
    assert_eq!(type_of_loader, 0xff);
    assert_eq!(
        ((ext_cmdline_ptr as u64) << 32) | cmdline_ptr as u64,
        KERNEL_CMDLINE_START
    );
    assert_eq!(
        ((ext_ramdisk_image as u64) << 32) | ramdisk_image as u64,
        initramfs_range.start
    );
    assert_eq!(
        ((ext_ramdisk_size as u64) << 32) | ramdisk_size as u64,
        initramfs_bytes.len() as u64
    );
    assert_eq!(acpi_rsdp_addr, EBDA_START);

    // E820 excludes Hidden region: 4 written entries, not 5.
    assert_eq!(bp.e820_entries, 4);
    let e820_types: Vec<u32> = (0..4).map(|i| bp.e820_table[i].type_).collect();
    assert_eq!(
        e820_types,
        vec![E820_RESERVED, E820_ACPI, E820_RAM, E820_PMEM]
    );

    // Identity paging: PML4[0] -> PDPT, PDPT[0] -> 1 GiB huge page at 0.
    let pml4e: u64 = ram_bus.read_t(BOOT_PAGING_START).unwrap();
    assert_eq!(
        pml4e,
        (BOOT_PAGING_START + 0x1000) | (Entry::P | Entry::RW).bits() as u64
    );
    let pdpte0: u64 = ram_bus.read_t(BOOT_PAGING_START + 0x1000).unwrap();
    assert_eq!(pdpte0, (Entry::P | Entry::RW | Entry::PS).bits() as u64);

    // GDT written at BOOT_GDT_START matching GDTR.
    let gdt: [u64; 6] = ram_bus.read_t(BOOT_GDT_START).unwrap();
    assert_eq!(gdt[0], 0);
    assert_eq!(gdt[1], 0);
    assert_ne!(gdt[2], 0);
    let gdtr = init
        .dt_regs
        .iter()
        .find(|(r, _)| *r == DtReg::Gdtr)
        .unwrap()
        .1;
    assert_eq!(gdtr.base, BOOT_GDT_START);
    assert_eq!(gdtr.limit, size_of_val(&gdt) as u16 - 1);

    // 64-bit entry registers, control registers, and MSRs.
    assert!(init.regs.contains(&(Reg::Rip, KERNEL_IMAGE_START + 0x200)));
    assert!(init.regs.contains(&(Reg::Rsi, LINUX_BOOT_PARAMS_START)));
    assert!(
        init.regs
            .contains(&(Reg::Rflags, Rflags::RESERVED_1.bits() as u64))
    );
    assert!(
        init.sregs
            .contains(&(SReg::Cr0, (Cr0::NE | Cr0::PE | Cr0::PG).bits()))
    );
    assert!(init.sregs.contains(&(SReg::Cr3, BOOT_PAGING_START)));
    assert!(init.sregs.contains(&(SReg::Cr4, Cr4::PAE.bits())));
    assert!(
        init.msrs
            .contains(&(Msr::EFER, (Efer::LMA | Efer::LME).bits()))
    );
    let mut expected_apic = ApicBase(APIC_START);
    expected_apic.set_bsp(true);
    expected_apic.set_xapic(true);
    expected_apic.set_x2apic(true);
    assert!(init.msrs.contains(&(Msr::APIC_BASE, expected_apic.0)));
    assert!(init.seg_regs.iter().any(|(r, _)| *r == SegReg::Cs));
}

#[test]
fn test_load_bzimage_legacy_setup_sects_and_multi_gib_paging() {
    let dir = TempDir::new().unwrap();
    let kernel_path = dir.path().join("bzImage");

    let mut hdr = valid_setup_header();
    hdr.setup_sects = 0; // Backwards-compatible default of 4 sectors => payload at 2560
    hdr.init_size = 0x5000_0000; // > 1 GiB => 2 1-GiB PDPT entries
    let payload = b"legacy-setup-sects-payload".to_vec();
    write_bzimage(&kernel_path, &hdr, &payload);

    let memory = fixture_memory();
    let ram_bus = memory.ram_bus();
    let init = linux::load(&ram_bus, &[], &kernel_path, None, None).unwrap();

    assert!(init.initramfs.is_none());
    let mut read_kernel = vec![0u8; payload.len()];
    ram_bus.read(KERNEL_IMAGE_START, &mut read_kernel).unwrap();
    assert_eq!(read_kernel, payload);

    let bp: BootParams = ram_bus.read_t(LINUX_BOOT_PARAMS_START).unwrap();
    let setup_sects = bp.hdr.setup_sects;
    let cmdline_ptr = bp.hdr.cmdline_ptr;
    assert_eq!(setup_sects, 4);
    assert_eq!(cmdline_ptr, 0);

    let pdpt_start = BOOT_PAGING_START + 0x1000;
    let pdpte0: u64 = ram_bus.read_t(pdpt_start).unwrap();
    let pdpte1: u64 = ram_bus.read_t(pdpt_start + 8).unwrap();
    let flags = (Entry::P | Entry::RW | Entry::PS).bits() as u64;
    assert_eq!(pdpte0, flags);
    assert_eq!(pdpte1, (1u64 << 30) | flags);
}

#[test]
fn test_load_bzimage_header_errors() {
    let dir = TempDir::new().unwrap();
    let kernel_path = dir.path().join("bad.bzImage");
    let memory = fixture_memory();
    let ram_bus = memory.ram_bus();

    let mut hdr = valid_setup_header();
    hdr.boot_flag = 0x1234;
    write_bzimage(&kernel_path, &hdr, &[0u8; 64]);
    assert_matches!(
        linux::load(&ram_bus, &[], &kernel_path, None, None),
        Err(Error::MissingMagic { magic, found: 0x1234, .. }) if magic == MAGIC_AA55 as u64
    );

    let mut hdr = valid_setup_header();
    hdr.header = 0xdead_beef;
    write_bzimage(&kernel_path, &hdr, &[0u8; 64]);
    assert_matches!(
        linux::load(&ram_bus, &[], &kernel_path, None, None),
        Err(Error::MissingMagic { magic, found: 0xdead_beef, .. }) if magic == MAGIC_HDRS as u64
    );

    let mut hdr = valid_setup_header();
    hdr.version = 0x020b;
    write_bzimage(&kernel_path, &hdr, &[0u8; 64]);
    assert_matches!(
        linux::load(&ram_bus, &[], &kernel_path, None, None),
        Err(Error::TooOld {
            name: "bzimage",
            min: 0x020c,
            found: 0x020b,
            ..
        })
    );

    let mut hdr = valid_setup_header();
    hdr.xloadflags = 0;
    write_bzimage(&kernel_path, &hdr, &[0u8; 64]);
    assert_matches!(
        linux::load(&ram_bus, &[], &kernel_path, None, None),
        Err(Error::Not64Bit { .. })
    );

    let mut hdr = valid_setup_header();
    hdr.relocatable_kernel = 0;
    write_bzimage(&kernel_path, &hdr, &[0u8; 64]);
    assert_matches!(
        linux::load(&ram_bus, &[], &kernel_path, None, None),
        Err(Error::NotRelocatable { .. })
    );
}

#[test]
fn test_load_bzimage_file_cmdline_and_initramfs_errors() {
    let dir = TempDir::new().unwrap();
    let memory = fixture_memory();
    let ram_bus = memory.ram_bus();

    // Missing kernel file.
    let missing = dir.path().join("missing.bzImage");
    assert_matches!(
        linux::load(&ram_bus, &[], &missing, None, None),
        Err(Error::AccessFile { .. })
    );

    // Truncated kernel file (< 0x1f1 + SetupHeader).
    let truncated = dir.path().join("trunc.bzImage");
    fs::write(&truncated, [0u8; 64]).unwrap();
    assert_matches!(
        linux::load(&ram_bus, &[], &truncated, None, None),
        Err(Error::AccessFile { .. })
    );

    // Cmdline exceeding hdr.cmdline_size.
    let kernel_path = dir.path().join("bzImage");
    let mut hdr = valid_setup_header();
    hdr.cmdline_size = 8;
    write_bzimage(&kernel_path, &hdr, &[0u8; 64]);
    assert_matches!(
        linux::load(&ram_bus, &[], &kernel_path, Some("123456789"), None),
        Err(Error::CmdLineTooLong {
            len: 9,
            limit: 8,
            ..
        })
    );

    // Cmdline exceeding KERNEL_CMDLINE_LIMIT - 1 even when hdr.cmdline_size is huge.
    let mut hdr = valid_setup_header();
    hdr.cmdline_size = u32::MAX - 1;
    write_bzimage(&kernel_path, &hdr, &[0u8; 64]);
    let huge_cmd = "a".repeat(KERNEL_CMDLINE_LIMIT as usize);
    assert_matches!(
        linux::load(&ram_bus, &[], &kernel_path, Some(&huge_cmd), None),
        Err(Error::CmdLineTooLong { .. })
    );

    // Missing initramfs file.
    let missing_initrd = dir.path().join("missing.cpio");
    assert_matches!(
        linux::load(&ram_bus, &[], &kernel_path, None, Some(&missing_initrd)),
        Err(Error::AccessFile { .. })
    );

    // Initramfs cannot fit into empty mem_regions.
    let initrd = dir.path().join("initrd.cpio");
    fs::write(&initrd, b"data").unwrap();
    assert_matches!(
        linux::load(&ram_bus, &[], &kernel_path, None, Some(&initrd)),
        Err(Error::CannotLoadInitramfs { .. })
    );
}
