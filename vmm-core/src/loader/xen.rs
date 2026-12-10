// Copyright 2024 Google LLC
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

use alloc::vec;
use core::mem::{offset_of, size_of, size_of_val};

use zerocopy::{AsBytes, FromBytes, FromZeroes};

use crate::align_up;
use crate::hw::layout::{
    BOOT_GDT_START, EBDA_START, HVM_START_INFO_START, KERNEL_CMD_LINE_LIMIT, KERNEL_CMD_LINE_START,
};
use crate::hw::reg::{Cr0, Rflags, SegAccess};
use crate::host::arch::{DtReg, DtRegVal, Reg, SReg, SegReg, SegRegVal};
use crate::loader::elf::{
    ELF_HEADER_MAGIC, ELF_IDENT_CLASS_64, ELF_IDENT_LITTLE_ENDIAN, Elf64Header, Elf64Note,
    Elf64ProgramHeader, Elf64SectionHeader, PT_LOAD, PT_NOTE, SHT_NOTE,
};
use crate::loader::{Error, InitState, PayloadReader, Result, search_initramfs_address};
use crate::mem::mapped::{ByteRead, RamBus};
use crate::mem::{MemRegionEntry, MemRegionType};

pub const XEN_HVM_START_MAGIC_VALUE: u32 = 0x336ec578;
pub const XEN_HVM_START_INFO_V1: u32 = 1;

#[repr(C)]
#[derive(Debug, Clone, Default, AsBytes, FromZeroes, FromBytes)]
pub struct HvmStartInfo {
    pub magic: u32,
    pub version: u32,
    pub flags: u32,
    pub nr_modules: u32,
    pub modlist_paddr: u64,
    pub cmdline_paddr: u64,
    pub rsdp_paddr: u64,
    pub memmap_paddr: u64,
    pub memmap_entries: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Default, AsBytes, FromZeroes, FromBytes)]
pub struct HvmModlistEntry {
    pub paddr: u64,
    pub size: u64,
    pub cmdline_paddr: u64,
    pub reserved: u64,
}

pub const XEN_HVM_MEMMAP_TYPE_RAM: u32 = 1;
pub const XEN_HVM_MEMMAP_TYPE_RESERVED: u32 = 2;
pub const XEN_HVM_MEMMAP_TYPE_ACPI: u32 = 3;
pub const XEN_HVM_MEMMAP_TYPE_NVS: u32 = 4;
pub const XEN_HVM_MEMMAP_TYPE_UNUSABLE: u32 = 5;
pub const XEN_HVM_MEMMAP_TYPE_DISABLED: u32 = 6;
pub const XEN_HVM_MEMMAP_TYPE_PMEM: u32 = 7;

#[repr(C)]
#[derive(Debug, Clone, Default, AsBytes, FromZeroes, FromBytes)]
pub struct HvmMemmapTableEntry {
    pub addr: u64,
    pub size: u64,
    pub type_: u32,
    pub reserved: u32,
}

pub const XEN_ELFNOTE_PHYS32_ENTRY: u32 = 18;

#[repr(C)]
#[derive(Debug, AsBytes, Default)]
struct StartInfoPage {
    start_info: HvmStartInfo,
    initramfs: HvmModlistEntry,
    memory_map: [HvmMemmapTableEntry; 32],
}

fn search_pvh_note(
    file: &mut PayloadReader<'_>,
    offset: u64,
    size: u64,
    align: u64,
) -> Result<Option<u64>> {
    let mut pos = 0;
    while pos < size {
        file.seek_to(offset + pos);
        let mut header = Elf64Note::new_zeroed();
        file.read_exact_into(header.as_bytes_mut())?;
        pos += size_of::<Elf64Note>() as u64;
        pos += align_up!(header.desc_sz as u64, align);
        pos += align_up!(header.name_sz as u64, align);
        if header.type_ != XEN_ELFNOTE_PHYS32_ENTRY {
            continue;
        }
        file.skip(align_up!(header.name_sz as u64, align));
        match header.desc_sz {
            4 => {
                let mut entry_point = 0u32;
                file.read_exact_into(entry_point.as_bytes_mut())?;
                return Ok(Some(entry_point as u64));
            }
            8 => {
                let mut entry_point = 0u64;
                file.read_exact_into(entry_point.as_bytes_mut())?;
                return Ok(Some(entry_point));
            }
            _ => {}
        }
    }

    Ok(None)
}

// https://xenbits.xen.org/docs/4.18-testing/misc/pvh.html
pub fn load(
    memory: &RamBus,
    mem_regions: &[(u64, MemRegionEntry)],
    kernel_file: &mut PayloadReader<'_>,
    cmd_line: Option<&str>,
    initramfs: Option<&mut PayloadReader<'_>>,
) -> Result<InitState> {
    kernel_file.seek_to(0);

    // load kernel
    let mut elf_header = Elf64Header::new_zeroed();
    kernel_file.read_exact_into(elf_header.as_bytes_mut())?;
    if elf_header.ident_magic != ELF_HEADER_MAGIC {
        return Err(Error::MissingMagic {
            magic: u32::from_ne_bytes(ELF_HEADER_MAGIC) as u64,
            found: u32::from_ne_bytes(elf_header.ident_magic) as u64,
        });
    }
    assert_eq!(elf_header.ident_class, ELF_IDENT_CLASS_64);
    assert_eq!(elf_header.ident_data, ELF_IDENT_LITTLE_ENDIAN);

    let mut pvh_entry = None;

    kernel_file.seek_to(elf_header.ph_off);
    let mut program_header = Elf64ProgramHeader::new_vec_zeroed(elf_header.ph_num as usize);
    kernel_file.read_exact_into(program_header.as_bytes_mut())?;
    for program_header in program_header.iter() {
        if program_header.type_ == PT_NOTE && pvh_entry.is_none() {
            pvh_entry = search_pvh_note(
                kernel_file,
                program_header.offset,
                program_header.file_sz,
                program_header.align,
            )?;
        }
        if program_header.type_ == PT_LOAD && program_header.file_sz > 0 {
            let addr = program_header.paddr;
            let size = program_header.file_sz as usize;
            kernel_file.seek_to(program_header.offset);
            memory.write_range(addr, size, &mut *kernel_file)?;
            log::info!("loaded at {:#x?}-{:#x?}", addr, addr + size as u64);
        }
    }

    if pvh_entry.is_none() && elf_header.sh_num > 0 {
        kernel_file.seek_to(elf_header.sh_off);
        let mut sections = Elf64SectionHeader::new_vec_zeroed(elf_header.sh_num as usize);
        kernel_file.read_exact_into(sections.as_bytes_mut())?;
        for section in sections.iter() {
            if section.type_ != SHT_NOTE {
                continue;
            }
            pvh_entry = search_pvh_note(
                kernel_file,
                section.offset,
                section.size,
                section.addr_align,
            )?;
            if pvh_entry.is_some() {
                break;
            }
        }
    }

    let Some(entry_point) = pvh_entry else {
        return Err(Error::NoEntryPoint);
    };
    log::info!("PVH entry = {entry_point:#x?}");

    let mut start_info_page = StartInfoPage {
        start_info: HvmStartInfo {
            magic: XEN_HVM_START_MAGIC_VALUE,
            version: XEN_HVM_START_INFO_V1,
            cmdline_paddr: KERNEL_CMD_LINE_START,
            rsdp_paddr: EBDA_START,
            ..Default::default()
        },
        ..Default::default()
    };

    // load cmd line
    if let Some(cmd_line) = cmd_line {
        if cmd_line.len() >= KERNEL_CMD_LINE_LIMIT {
            return Err(Error::CmdLineTooLong(
                cmd_line.len() + 1,
                KERNEL_CMD_LINE_LIMIT,
            ));
        }
        memory.write_range(KERNEL_CMD_LINE_START, cmd_line.len(), cmd_line.as_bytes())?;
        memory.write(KERNEL_CMD_LINE_START + cmd_line.len() as u64, &0u8)?;
        start_info_page.start_info.cmdline_paddr = KERNEL_CMD_LINE_START;
    }

    // load initramfs
    let initramfs_range;
    if let Some(initramfs) = initramfs {
        initramfs.seek_to(0);
        let initramfs_size = initramfs.size() as usize;
        let initramfs_gpa = search_initramfs_address(mem_regions, initramfs_size as u64, 2 << 30)?;
        let initramfs_end = initramfs_gpa + initramfs_size as u64;
        memory.write_range(initramfs_gpa, initramfs_size, initramfs)?;
        start_info_page.start_info.nr_modules = 1;
        start_info_page.start_info.modlist_paddr =
            HVM_START_INFO_START + offset_of!(StartInfoPage, initramfs) as u64;
        start_info_page.initramfs.paddr = initramfs_gpa;
        start_info_page.initramfs.size = initramfs_size as u64;
        log::info!(
            "initramfs loaded at {:#x} - {:#x}, ",
            initramfs_gpa,
            initramfs_end - 1
        );
        initramfs_range = Some(initramfs_gpa..initramfs_end);
    } else {
        initramfs_range = None;
    }

    // setup memory mapping table
    let mut index = 0;
    for (addr, region) in mem_regions.iter() {
        let type_ = match region.type_ {
            MemRegionType::Ram => XEN_HVM_MEMMAP_TYPE_RAM,
            MemRegionType::Reserved => XEN_HVM_MEMMAP_TYPE_RESERVED,
            MemRegionType::Acpi => XEN_HVM_MEMMAP_TYPE_ACPI,
            MemRegionType::Pmem => XEN_HVM_MEMMAP_TYPE_PMEM,
            MemRegionType::Hidden => continue,
        };
        start_info_page.memory_map[index] = HvmMemmapTableEntry {
            addr: *addr,
            size: region.size,
            type_,
            reserved: 0,
        };
        index += 1;
    }
    start_info_page.start_info.memmap_entries = index as u32;
    start_info_page.start_info.memmap_paddr =
        HVM_START_INFO_START + offset_of!(StartInfoPage, memory_map) as u64;

    memory.write(HVM_START_INFO_START, &start_info_page)?;

    // set up gdt
    let boot_cs = SegRegVal {
        selector: 0x10,
        base: 0,
        limit: 0xffff_ffff,
        access: SegAccess(0xc09b),
    };
    let boot_ds = SegRegVal {
        selector: 0x18,
        base: 0,
        limit: 0xffff_ffff,
        access: SegAccess(0xc093),
    };
    let boot_tr = SegRegVal {
        selector: 0x20,
        base: 0,
        limit: 0x67,
        access: SegAccess(0x8b),
    };
    let boot_ldtr = SegRegVal {
        selector: 0x28,
        base: 0,
        limit: 0,
        access: SegAccess(0x82),
    };
    let gdt = [
        0,
        0,
        boot_cs.to_desc(),
        boot_ds.to_desc(),
        boot_tr.to_desc(),
        boot_ldtr.to_desc(),
    ];
    let gdtr = DtRegVal {
        base: BOOT_GDT_START,
        limit: size_of_val(&gdt) as u16 - 1,
    };
    memory.write(BOOT_GDT_START, &gdt)?;

    let idtr = DtRegVal { base: 0, limit: 0 };

    Ok(InitState {
        regs: vec![
            (Reg::Rbx, HVM_START_INFO_START),
            (Reg::Rflags, Rflags::RESERVED_1.bits() as u64),
            (Reg::Rip, entry_point),
        ],
        sregs: vec![
            (SReg::Cr0, Cr0::PE.bits() as u64),
            (SReg::Cr4, 0),
            (SReg::Efer, 0),
        ],
        seg_regs: vec![
            (SegReg::Cs, boot_cs),
            (SegReg::Ds, boot_ds),
            (SegReg::Es, boot_ds),
            (SegReg::Fs, boot_ds),
            (SegReg::Gs, boot_ds),
            (SegReg::Ss, boot_ds),
            (SegReg::Tr, boot_tr),
            (SegReg::Ldtr, boot_ldtr),
        ],
        dt_regs: vec![(DtReg::Gdtr, gdtr), (DtReg::Idtr, idtr)],
        arch_regs: alloc::vec::Vec::new(),
        initramfs: initramfs_range,
    })
}

#[cfg(test)]
mod test {
    use alloc::sync::Arc;
    use alloc::vec;
    use core::mem::size_of;

    use zerocopy::AsBytes;

    use super::{
        HvmMemmapTableEntry, HvmModlistEntry, HvmStartInfo, XEN_ELFNOTE_PHYS32_ENTRY, load,
    };
    use crate::host::abi::{CoreToIoEntry, IoToCoreEntry, ShmBootInfo, ShmDeviceMsixRouting,
        ShmVirtioDeviceSpec, ShmVirtioQueueConfig};
    use crate::host::{HvResult, PayloadKind, SegReg, VmmCoreBridge, test::FakeHost};
    use crate::hw::layout::KERNEL_CMD_LINE_START;
    use crate::loader::PayloadReader;
    use crate::loader::elf::{
        ELF_HEADER_MAGIC, ELF_IDENT_CLASS_64, ELF_IDENT_LITTLE_ENDIAN, Elf64Header, Elf64Note,
        Elf64ProgramHeader, PT_LOAD, PT_NOTE,
    };
    use crate::mem::mapped::RamBus;
    use crate::mem::{MemRegionEntry, MemRegionType};

    struct VecBridge(alloc::vec::Vec<u8>);

    impl VmmCoreBridge for VecBridge {
        fn boot_info(&self, _: &mut ShmBootInfo, _: &mut [ShmVirtioDeviceSpec]) -> HvResult<usize> {
            Ok(0)
        }
        fn read_payload(&self, _kind: PayloadKind, offset: u64, dst: &mut [u8]) -> HvResult<usize> {
            let start = offset as usize;
            if start >= self.0.len() {
                return Ok(0);
            }
            let n = dst.len().min(self.0.len() - start);
            dst[..n].copy_from_slice(&self.0[start..start + n]);
            Ok(n)
        }
        fn configure_device_queues(&self, _: u32, _: &[ShmVirtioQueueConfig]) -> HvResult<()> {
            Ok(())
        }
        fn update_irq_route(&self, _: u32, _: &ShmDeviceMsixRouting) -> HvResult<()> {
            Ok(())
        }
        fn send_io_cmd(&self, _: &CoreToIoEntry) -> HvResult<()> {
            Ok(())
        }
        fn recv_io_cmd(&self, _: &mut IoToCoreEntry) -> HvResult<bool> {
            Ok(false)
        }
    }

    #[test]
    fn test_size() {
        assert_eq!(size_of::<HvmStartInfo>(), 0x38);
        assert_eq!(size_of::<HvmModlistEntry>(), 0x20);
        assert_eq!(size_of::<HvmMemmapTableEntry>(), 0x18);
    }

    #[test]
    fn test_pvh_flat_limits_pt_load_and_cmdline_nul() {
        let mut elf = vec![0u8; 0x1000];
        let eh = Elf64Header {
            ident_magic: ELF_HEADER_MAGIC,
            ident_class: ELF_IDENT_CLASS_64,
            ident_data: ELF_IDENT_LITTLE_ENDIAN,
            ident_version: 1,
            type_: 2,
            machine: 0x3e,
            version: 1,
            eh_sz: size_of::<Elf64Header>() as u16,
            ph_off: 0x40,
            ph_ent_sz: size_of::<Elf64ProgramHeader>() as u16,
            ph_num: 2,
            ..Default::default()
        };
        elf[..size_of::<Elf64Header>()].copy_from_slice(eh.as_bytes());

        // PH 0: PT_NOTE with paddr=0x20000 (must NOT be copied as RAM because type != PT_LOAD)
        let note_off = 0x200u64;
        let note = Elf64Note {
            name_sz: 4,
            desc_sz: 4,
            type_: XEN_ELFNOTE_PHYS32_ENTRY,
        };
        elf[note_off as usize..note_off as usize + size_of::<Elf64Note>()]
            .copy_from_slice(note.as_bytes());
        elf[note_off as usize + 12..note_off as usize + 16].copy_from_slice(b"Xen\0");
        elf[note_off as usize + 16..note_off as usize + 20]
            .copy_from_slice(&0x10_0000u32.to_le_bytes());

        let ph_note = Elf64ProgramHeader {
            type_: PT_NOTE,
            offset: note_off,
            paddr: 0x2_0000,
            file_sz: 20,
            mem_sz: 20,
            align: 4,
            ..Default::default()
        };
        // PH 1: PT_LOAD at paddr=0x10_0000
        let ph_load = Elf64ProgramHeader {
            type_: PT_LOAD,
            offset: 0x400,
            paddr: 0x10_0000,
            file_sz: 4,
            mem_sz: 4,
            align: 0x1000,
            ..Default::default()
        };
        elf[0x400..0x404].copy_from_slice(&[0xf4, 0xf4, 0xf4, 0xf4]);
        let ph_sz = size_of::<Elf64ProgramHeader>();
        elf[0x40..0x40 + ph_sz].copy_from_slice(ph_note.as_bytes());
        elf[0x40 + ph_sz..0x40 + 2 * ph_sz].copy_from_slice(ph_load.as_bytes());

        let hv = Arc::new(FakeHost::default());
        let ram = RamBus::new(hv);
        let pages = ram.alloc_anon_mem(2 << 20).unwrap();
        ram.add(0, pages).unwrap();
        // Pre-fill cmdline area with non-zero byte to ensure explicit NUL write.
        ram.write_range(KERNEL_CMD_LINE_START, 16, &[0x55u8; 16][..])
            .unwrap();

        let bridge = VecBridge(elf);
        let mut reader = PayloadReader::new(&bridge, PayloadKind::Kernel, bridge.0.len() as u64);
        let regions = [(
            0u64,
            MemRegionEntry {
                size: 2 << 20,
                type_: MemRegionType::Ram,
            },
        )];
        let init = load(&ram, &regions, &mut reader, Some("console=debug"), None).unwrap();

        for (seg, val) in &init.seg_regs {
            if matches!(
                seg,
                SegReg::Cs | SegReg::Ds | SegReg::Es | SegReg::Fs | SegReg::Gs | SegReg::Ss
            ) {
                assert_eq!(val.limit, 0xffff_ffff);
            }
        }
        // PT_LOAD loaded, PT_NOTE skipped (0x2_0000 kept 0).
        let word: [u8; 4] = ram.read(0x10_0000).unwrap();
        assert_eq!(word, [0xf4, 0xf4, 0xf4, 0xf4]);
        let skipped: [u8; 4] = ram.read(0x2_0000).unwrap();
        assert_eq!(skipped, [0, 0, 0, 0]);
        // Trailing NUL byte written after cmdline.
        let nul: u8 = ram.read(KERNEL_CMD_LINE_START + "console=debug".len() as u64).unwrap();
        assert_eq!(nul, 0);
    }
}
