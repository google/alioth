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
use std::sync::Arc;

use assert_matches::assert_matches;
use tempfile::TempDir;
use zerocopy::{FromZeros, IntoBytes};

use crate::arch::layout::{
    APIC_START, BOOT_GDT_START, EBDA_START, HVM_START_INFO_START, KERNEL_CMDLINE_LIMIT,
    KERNEL_CMDLINE_START,
};
use crate::arch::msr::{ApicBase, Msr};
use crate::arch::reg::{Cr0, DtReg, Reg, Rflags, SReg, SegReg};
use crate::loader::Error;
use crate::loader::elf::{
    ELF_HEADER_MAGIC, ELF_IDENT_CLASS_64, ELF_IDENT_LITTLE_ENDIAN, Elf64Header, Elf64Note,
    Elf64ProgramHeader, Elf64SectionHeader, PT_LOAD, PT_NOTE, SHT_NOTE,
};
use crate::loader::xen::start_info::{
    HvmMemmapTableEntry, HvmModlistEntry, HvmStartInfo, XEN_HVM_MEMMAP_TYPE_ACPI,
    XEN_HVM_MEMMAP_TYPE_PMEM, XEN_HVM_MEMMAP_TYPE_RAM, XEN_HVM_MEMMAP_TYPE_RESERVED,
    XEN_HVM_START_INFO_V1, XEN_HVM_START_MAGIC_VALUE,
};
use crate::loader::xen::{self, XEN_ELFNOTE_PHYS32_ENTRY};
use crate::mem::mapped::ArcMemPages;
use crate::mem::{MemRegion, MemRegionEntry, MemRegionType, Memory};

fn fixture_memory() -> Memory {
    let memory = Memory::new();
    let low_pages = ArcMemPages::from_anonymous(0x1_0000, None, None).unwrap();
    memory
        .add_region(
            0,
            Arc::new(MemRegion::with_ram(low_pages, MemRegionType::Ram)),
        )
        .unwrap();
    let kernel_pages = ArcMemPages::from_anonymous(0x10_0000, None, None).unwrap();
    memory
        .add_region(
            0x10_0000,
            Arc::new(MemRegion::with_ram(kernel_pages, MemRegionType::Ram)),
        )
        .unwrap();
    memory
}

fn append_note(buf: &mut Vec<u8>, name: &[u8], desc: &[u8], type_: u32, align: usize) {
    let hdr = Elf64Note {
        name_sz: name.len() as u32,
        desc_sz: desc.len() as u32,
        type_,
    };
    buf.extend_from_slice(hdr.as_bytes());
    buf.extend_from_slice(name);
    let name_pad = name.len().next_multiple_of(align) - name.len();
    buf.resize(buf.len() + name_pad, 0);
    buf.extend_from_slice(desc);
    let desc_pad = desc.len().next_multiple_of(align) - desc.len();
    buf.resize(buf.len() + desc_pad, 0);
}

fn build_elf(
    phdrs: &[Elf64ProgramHeader],
    shdrs: &[Elf64SectionHeader],
    blobs: &[(u64, &[u8])],
) -> Vec<u8> {
    let ph_off = size_of::<Elf64Header>() as u64;
    let sh_off = ph_off + size_of_val(phdrs) as u64;
    let mut max_end = sh_off as usize + size_of_val(shdrs);
    for (off, data) in blobs {
        max_end = max_end.max(*off as usize + data.len());
    }
    let mut img = vec![0u8; max_end];
    let hdr = Elf64Header {
        ident_magic: ELF_HEADER_MAGIC,
        ident_class: ELF_IDENT_CLASS_64,
        ident_data: ELF_IDENT_LITTLE_ENDIAN,
        ph_off,
        sh_off: if shdrs.is_empty() { 0 } else { sh_off },
        eh_sz: size_of::<Elf64Header>() as u16,
        ph_ent_sz: size_of::<Elf64ProgramHeader>() as u16,
        ph_num: phdrs.len() as u16,
        sh_ent_sz: size_of::<Elf64SectionHeader>() as u16,
        sh_num: shdrs.len() as u16,
        ..Default::default()
    };
    img[..size_of::<Elf64Header>()].copy_from_slice(hdr.as_bytes());
    let ph_end = ph_off as usize + size_of_val(phdrs);
    img[ph_off as usize..ph_end].copy_from_slice(phdrs.as_bytes());
    if !shdrs.is_empty() {
        let sh_end = sh_off as usize + size_of_val(shdrs);
        img[sh_off as usize..sh_end].copy_from_slice(shdrs.as_bytes());
    }
    for (off, data) in blobs {
        let start = *off as usize;
        img[start..start + data.len()].copy_from_slice(data);
    }
    img
}

#[test]
fn test_load_pvh_pt_note_cmdline_initramfs_and_memmap() {
    let dir = TempDir::new().unwrap();
    let kernel_path = dir.path().join("vmlinux");
    let initrd_path = dir.path().join("initramfs.cpio");

    let code_bytes: Vec<u8> = (0..256).map(|i| i as u8).collect();
    let mut note_bytes = Vec::new();
    // 1) Unrelated note type (skipped)
    append_note(
        &mut note_bytes,
        b"Xen\0",
        &0xdead_beefu32.to_le_bytes(),
        1,
        4,
    );
    // 2) PVH note with unsupported 2-byte desc_sz (skipped)
    append_note(
        &mut note_bytes,
        b"Xen\0",
        &0x1234u16.to_le_bytes(),
        XEN_ELFNOTE_PHYS32_ENTRY,
        4,
    );
    // 3) Valid 4-byte PVH entry point
    let entry_addr = 0x0010_1234u32;
    append_note(
        &mut note_bytes,
        b"Xen\0",
        &entry_addr.to_le_bytes(),
        XEN_ELFNOTE_PHYS32_ENTRY,
        4,
    );

    let phdrs = [
        Elf64ProgramHeader {
            type_: PT_LOAD,
            offset: 0x1000,
            paddr: 0x10_0000,
            file_sz: code_bytes.len() as u64,
            mem_sz: code_bytes.len() as u64,
            align: 0x1000,
            ..Default::default()
        },
        Elf64ProgramHeader {
            type_: PT_NOTE,
            offset: 0x2000,
            paddr: 0x10_2000,
            file_sz: note_bytes.len() as u64,
            mem_sz: note_bytes.len() as u64,
            align: 4,
            ..Default::default()
        },
    ];
    let elf = build_elf(&phdrs, &[], &[(0x1000, &code_bytes), (0x2000, &note_bytes)]);
    fs::write(&kernel_path, elf).unwrap();

    let initrd_bytes = b"pvh-initramfs-payload".to_vec();
    fs::write(&initrd_path, &initrd_bytes).unwrap();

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
            0x10_0000,
            MemRegionEntry {
                size: 0x10_0000,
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

    let cmdline = "console=ttyS0";
    let init = xen::load(
        &ram_bus,
        &mem_regions,
        &kernel_path,
        Some(cmdline),
        Some(&initrd_path),
    )
    .unwrap();

    // PT_LOAD payload written at paddr.
    let mut read_code = vec![0u8; code_bytes.len()];
    ram_bus.read(0x10_0000, &mut read_code).unwrap();
    assert_eq!(read_code, code_bytes);

    // NUL-terminated cmdline written at KERNEL_CMDLINE_START.
    let mut read_cmd = vec![0u8; cmdline.len() + 1];
    ram_bus.read(KERNEL_CMDLINE_START, &mut read_cmd).unwrap();
    assert_eq!(&read_cmd[..cmdline.len()], cmdline.as_bytes());
    assert_eq!(read_cmd[cmdline.len()], 0);

    // Initramfs loaded and recorded in HvmStartInfo modlist.
    let initrd_range = init.initramfs.clone().unwrap();
    let mut read_initrd = vec![0u8; initrd_bytes.len()];
    ram_bus.read(initrd_range.start, &mut read_initrd).unwrap();
    assert_eq!(read_initrd, initrd_bytes);

    let start_info: HvmStartInfo = ram_bus.read_t(HVM_START_INFO_START).unwrap();
    assert_eq!(start_info.magic, XEN_HVM_START_MAGIC_VALUE);
    assert_eq!(start_info.version, XEN_HVM_START_INFO_V1);
    assert_eq!(start_info.nr_modules, 1);
    assert_eq!(start_info.cmdline_paddr, KERNEL_CMDLINE_START);
    assert_eq!(start_info.rsdp_paddr, EBDA_START);
    assert_eq!(start_info.memmap_entries, 4);

    let modlist: HvmModlistEntry = ram_bus.read_t(start_info.modlist_paddr).unwrap();
    assert_eq!(modlist.paddr, initrd_range.start);
    assert_eq!(modlist.size, initrd_bytes.len() as u64);

    let memmap: [HvmMemmapTableEntry; 4] = ram_bus.read_t(start_info.memmap_paddr).unwrap();
    assert_eq!(
        memmap.map(|e| (e.addr, e.size, e.type_)),
        [
            (0x0, 0x1000, XEN_HVM_MEMMAP_TYPE_RESERVED),
            (EBDA_START, 0x1000, XEN_HVM_MEMMAP_TYPE_ACPI),
            (0x10_0000, 0x10_0000, XEN_HVM_MEMMAP_TYPE_RAM),
            (0x1_0000_0000, 0x1000_0000, XEN_HVM_MEMMAP_TYPE_PMEM),
        ]
    );

    // Xen PVH 32-bit flat protected mode InitState.
    assert!(init.regs.contains(&(Reg::Rip, entry_addr as u64)));
    assert!(init.regs.contains(&(Reg::Rbx, HVM_START_INFO_START)));
    assert!(
        init.regs
            .contains(&(Reg::Rflags, Rflags::RESERVED_1.bits() as u64))
    );
    assert_eq!(
        init.sregs,
        vec![(SReg::Cr0, Cr0::PE.bits()), (SReg::Cr4, 0)]
    );
    let mut expected_apic = ApicBase(APIC_START);
    expected_apic.set_bsp(true);
    expected_apic.set_xapic(true);
    expected_apic.set_x2apic(true);
    assert_eq!(
        init.msrs,
        vec![(Msr::APIC_BASE, expected_apic.0), (Msr::EFER, 0)]
    );
    assert!(init.seg_regs.iter().any(|(r, _)| *r == SegReg::Cs));
    let gdtr = init
        .dt_regs
        .iter()
        .find(|(r, _)| *r == DtReg::Gdtr)
        .unwrap()
        .1;
    assert_eq!(gdtr.base, BOOT_GDT_START);
}

#[test]
fn test_load_pvh_sht_note_fallback_64bit_entry_and_bss_segment() {
    let dir = TempDir::new().unwrap();
    let kernel_path = dir.path().join("vmlinux_sht");

    let entry_addr = 0x0010_5678u64;
    let mut note_bytes = Vec::new();
    append_note(
        &mut note_bytes,
        b"Xen\0",
        &entry_addr.to_le_bytes(),
        XEN_ELFNOTE_PHYS32_ENTRY,
        8,
    );

    // BSS-only PT_LOAD (file_sz == 0) and no PT_NOTE -> falls back to SHT_NOTE.
    let phdrs = [Elf64ProgramHeader {
        type_: PT_LOAD,
        offset: 0x1000,
        paddr: 0x10_0000,
        file_sz: 0,
        mem_sz: 0x1000,
        align: 0x1000,
        ..Default::default()
    }];
    let shdrs = [
        Elf64SectionHeader {
            type_: 1, // SHT_PROGBITS (skipped)
            ..Default::default()
        },
        Elf64SectionHeader {
            type_: SHT_NOTE,
            offset: 0x1000,
            size: note_bytes.len() as u64,
            addr_align: 8,
            ..Default::default()
        },
    ];
    let elf = build_elf(&phdrs, &shdrs, &[(0x1000, &note_bytes)]);
    fs::write(&kernel_path, elf).unwrap();

    let memory = fixture_memory();
    let ram_bus = memory.ram_bus();
    let init = xen::load(&ram_bus, &[], &kernel_path, None, None).unwrap();

    assert!(init.regs.contains(&(Reg::Rip, entry_addr)));
    assert!(init.initramfs.is_none());
    let start_info: HvmStartInfo = ram_bus.read_t(HVM_START_INFO_START).unwrap();
    assert_eq!(start_info.nr_modules, 0);
    assert_eq!(start_info.modlist_paddr, 0);
}

#[test]
fn test_load_pvh_errors() {
    let dir = TempDir::new().unwrap();
    let memory = fixture_memory();
    let ram_bus = memory.ram_bus();

    // Missing file.
    assert_matches!(
        xen::load(&ram_bus, &[], &dir.path().join("missing"), None, None),
        Err(Error::AccessFile { .. })
    );

    // Bad ELF magic.
    let bad_magic = dir.path().join("bad_magic");
    let mut hdr = Elf64Header::new_zeroed();
    hdr.ident_magic = *b"NOPE";
    fs::write(&bad_magic, hdr.as_bytes()).unwrap();
    assert_matches!(
        xen::load(&ram_bus, &[], &bad_magic, None, None),
        Err(Error::MissingMagic { .. })
    );

    // 32-bit ELF rejected.
    let elf32 = dir.path().join("elf32");
    let mut hdr = Elf64Header::new_zeroed();
    hdr.ident_magic = ELF_HEADER_MAGIC;
    hdr.ident_class = 1;
    hdr.ident_data = ELF_IDENT_LITTLE_ENDIAN;
    fs::write(&elf32, hdr.as_bytes()).unwrap();
    assert_matches!(
        xen::load(&ram_bus, &[], &elf32, None, None),
        Err(Error::Not64Bit { .. })
    );

    // Non-power-of-2 note alignment returns InvalidData wrapped in AccessFile.
    let bad_align = dir.path().join("bad_align");
    let phdrs = [Elf64ProgramHeader {
        type_: PT_NOTE,
        offset: 0x1000,
        paddr: 0x10_0000,
        file_sz: 16,
        mem_sz: 16,
        align: 3,
        ..Default::default()
    }];
    fs::write(&bad_align, build_elf(&phdrs, &[], &[(0x1000, &[0u8; 16])])).unwrap();
    assert_matches!(
        xen::load(&ram_bus, &[], &bad_align, None, None),
        Err(Error::AccessFile { .. })
    );

    // No PVH entry point in PT_NOTE or SHT_NOTE.
    let no_entry = dir.path().join("no_entry");
    let mut other_note = Vec::new();
    append_note(&mut other_note, b"GNU\0", &[1, 2, 3, 4], 99, 4);
    let shdrs = [Elf64SectionHeader {
        type_: SHT_NOTE,
        offset: 0x1000,
        size: other_note.len() as u64,
        addr_align: 4,
        ..Default::default()
    }];
    fs::write(&no_entry, build_elf(&[], &shdrs, &[(0x1000, &other_note)])).unwrap();
    assert_matches!(
        xen::load(&ram_bus, &[], &no_entry, None, None),
        Err(Error::NoEntryPoint { .. })
    );

    // Valid PVH ELF for cmdline and initramfs failure tests.
    let valid_elf = dir.path().join("valid");
    let mut note = Vec::new();
    append_note(
        &mut note,
        b"Xen\0",
        &0x10_0000u32.to_le_bytes(),
        XEN_ELFNOTE_PHYS32_ENTRY,
        4,
    );
    let phdrs = [Elf64ProgramHeader {
        type_: PT_NOTE,
        offset: 0x1000,
        paddr: 0x10_0000,
        file_sz: note.len() as u64,
        mem_sz: note.len() as u64,
        align: 4,
        ..Default::default()
    }];
    fs::write(&valid_elf, build_elf(&phdrs, &[], &[(0x1000, &note)])).unwrap();

    let long_cmd = "x".repeat(KERNEL_CMDLINE_LIMIT as usize);
    assert_matches!(
        xen::load(&ram_bus, &[], &valid_elf, Some(&long_cmd), None),
        Err(Error::CmdLineTooLong { .. })
    );

    let missing_initrd = dir.path().join("missing.cpio");
    assert_matches!(
        xen::load(&ram_bus, &[], &valid_elf, None, Some(&missing_initrd)),
        Err(Error::AccessFile { .. })
    );

    let initrd = dir.path().join("initrd.cpio");
    fs::write(&initrd, b"data").unwrap();
    assert_matches!(
        xen::load(&ram_bus, &[], &valid_elf, None, Some(&initrd)),
        Err(Error::CannotLoadInitramfs { .. })
    );
}
