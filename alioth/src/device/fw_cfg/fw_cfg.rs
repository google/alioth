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

#[cfg(target_arch = "aarch64")]
#[path = "fw_cfg_arm64.rs"]
mod aarch64;
pub mod acpi;
#[cfg(target_arch = "x86_64")]
#[path = "fw_cfg_amd64.rs"]
mod x86_64;

use std::ffi::CString;
use std::fs::File;
use std::io::{self, ErrorKind, Read, Result};
use std::mem::{size_of, size_of_val};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::Arc;
use std::{cmp, fmt};

use alioth_macros::Layout;
use bitfields::bitfield;
use parking_lot::Mutex;
use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_aco::Help;
use zerocopy::{FromBytes, Immutable, IntoBytes};

use crate::device::{self, MmioDev, Pause};
use crate::firmware::acpi::AcpiTable;
use crate::mem::mapped::RamBus;
use crate::utils::endian::{Bu16, Bu32, Bu64, Lu16, Lu32, Lu64};
use crate::{bitflags, consts};

#[cfg(all(test, target_arch = "aarch64"))]
use self::aarch64 as arch;
use self::acpi::create_acpi_loader;
#[cfg(all(test, target_arch = "x86_64"))]
use self::x86_64 as arch;

pub const SELECTOR_WR: u16 = 1 << 14;

pub const FW_CFG_SIGNATURE: u16 = 0x00;
pub const FW_CFG_ID: u16 = 0x01;
pub const FW_CFG_UUID: u16 = 0x02;
pub const FW_CFG_RAM_SIZE: u16 = 0x03;
pub const FW_CFG_NOGRAPHIC: u16 = 0x04;
pub const FW_CFG_NB_CPUS: u16 = 0x05;
pub const FW_CFG_MACHINE_ID: u16 = 0x06;
pub const FW_CFG_KERNEL_ADDR: u16 = 0x07;
pub const FW_CFG_KERNEL_SIZE: u16 = 0x08;
pub const FW_CFG_KERNEL_CMDLINE: u16 = 0x09;
pub const FW_CFG_INITRD_ADDR: u16 = 0x0a;
pub const FW_CFG_INITRD_SIZE: u16 = 0x0b;
pub const FW_CFG_BOOT_DEVICE: u16 = 0x0c;
pub const FW_CFG_NUMA: u16 = 0x0d;
pub const FW_CFG_BOOT_MENU: u16 = 0x0e;
pub const FW_CFG_MAX_CPUS: u16 = 0x0f;
pub const FW_CFG_KERNEL_ENTRY: u16 = 0x10;
pub const FW_CFG_KERNEL_DATA: u16 = 0x11;
pub const FW_CFG_INITRD_DATA: u16 = 0x12;
pub const FW_CFG_CMDLINE_ADDR: u16 = 0x13;
pub const FW_CFG_CMDLINE_SIZE: u16 = 0x14;
pub const FW_CFG_CMDLINE_DATA: u16 = 0x15;
pub const FW_CFG_SETUP_ADDR: u16 = 0x16;
pub const FW_CFG_SETUP_SIZE: u16 = 0x17;
pub const FW_CFG_SETUP_DATA: u16 = 0x18;
pub const FW_CFG_FILE_DIR: u16 = 0x19;
pub const FW_CFG_KNOWN_ITEMS: usize = 0x20;

pub const FW_CFG_FILE_FIRST: u16 = 0x20;
pub const FW_CFG_DMA_SIGNATURE: [u8; 8] = *b"QEMU CFG";
pub const FW_CFG_FEATURE: [u8; 4] = [0b11, 0, 0, 0];

pub const FILE_NAME_SIZE: usize = 56;

consts! {
    pub struct HardwareInfoType(u64) {
        HOST_BRIDGE = 1;
    }
}

bitflags! {
    pub struct HostBridgeFlags(u32) {
        DMA_ABOVE_4G = 1 << 0;
        NO_EXTENDED_CONFIG_SPACE = 1 << 1;
        COMBINE_MEM_PMEM = 1 << 2;
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, IntoBytes, Immutable)]
struct HardwareInfoHeader {
    type_: HardwareInfoType,
    size: u64,
}

/// EDK2 OvmfPkg `HOST_BRIDGE_INFO` structure passed via `etc/hardware-info`.
#[repr(C)]
#[derive(Debug, Default, Clone, Copy, IntoBytes, Immutable)]
pub struct HostBridgeInfo {
    pub version: u64,
    pub attributes: u64,
    pub flags: HostBridgeFlags,
    pub bus_nr_start: u8,
    pub bus_nr_last: u8,
    pub padding: [u8; 2],
    pub io_start: u64,
    pub io_size: u64,
    pub mem_start: u64,
    pub mem_size: u64,
    pub pmem_start: u64,
    pub pmem_size: u64,
    pub mem_above_4g_start: u64,
    pub mem_above_4g_size: u64,
    pub pmem_above_4g_start: u64,
    pub pmem_above_4g_size: u64,
    pub pcie_config_start: u64,
    pub pcie_config_size: u64,
}

fn create_file_name(name: &str) -> [u8; FILE_NAME_SIZE] {
    let mut c_name = [0u8; FILE_NAME_SIZE];
    let c_len = std::cmp::min(FILE_NAME_SIZE - 1, name.len());
    c_name[0..c_len].copy_from_slice(&name.as_bytes()[0..c_len]);
    c_name
}

#[derive(Debug)]
pub enum FwCfgContent {
    Bytes(Vec<u8>),
    Slice(&'static [u8]),
    File(u64, File),
    Lu16(Lu16),
    Lu32(Lu32),
    Lu64(Lu64),
}

struct FwCfgContentAccess<'a> {
    content: &'a FwCfgContent,
    offset: u32,
}

impl Read for FwCfgContentAccess<'_> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        fn read_from_bytes(bytes: &[u8], offset: u32, buf: &mut [u8]) -> Result<usize> {
            bytes.get(offset as usize..).unwrap_or(&[]).read(buf)
        }
        let n = match self.content {
            FwCfgContent::File(offset, f) => f.read_at(buf, offset + self.offset as u64)?,
            FwCfgContent::Bytes(b) => read_from_bytes(b, self.offset, buf)?,
            FwCfgContent::Slice(b) => read_from_bytes(b, self.offset, buf)?,
            FwCfgContent::Lu16(n) => read_from_bytes(n.as_bytes(), self.offset, buf)?,
            FwCfgContent::Lu32(n) => read_from_bytes(n.as_bytes(), self.offset, buf)?,
            FwCfgContent::Lu64(n) => read_from_bytes(n.as_bytes(), self.offset, buf)?,
        };
        self.offset = self.offset.saturating_add(n as u32);
        Ok(n)
    }
}

impl Default for FwCfgContent {
    fn default() -> Self {
        FwCfgContent::Slice(&[])
    }
}

impl FwCfgContent {
    fn size(&self) -> Result<u32> {
        let ret = match self {
            FwCfgContent::Bytes(v) => v.len(),
            FwCfgContent::File(offset, f) => (f.metadata()?.len() - offset) as usize,
            FwCfgContent::Slice(s) => s.len(),
            FwCfgContent::Lu16(n) => size_of_val(n),
            FwCfgContent::Lu32(n) => size_of_val(n),
            FwCfgContent::Lu64(n) => size_of_val(n),
        };
        u32::try_from(ret).map_err(|_| std::io::ErrorKind::InvalidInput.into())
    }

    fn access(&self, offset: u32) -> FwCfgContentAccess<'_> {
        FwCfgContentAccess {
            content: self,
            offset,
        }
    }

    fn read(&self, offset: u32) -> Option<u8> {
        match self {
            FwCfgContent::Bytes(b) => b.get(offset as usize).copied(),
            FwCfgContent::Slice(s) => s.get(offset as usize).copied(),
            FwCfgContent::File(o, f) => {
                let mut buf = [0u8];
                match f.read_exact_at(&mut buf, o + offset as u64) {
                    Ok(_) => Some(buf[0]),
                    Err(e) => {
                        log::error!("fw_cfg: reading {f:?}: {e:?}");
                        None
                    }
                }
            }
            FwCfgContent::Lu16(n) => n.as_bytes().get(offset as usize).copied(),
            FwCfgContent::Lu32(n) => n.as_bytes().get(offset as usize).copied(),
            FwCfgContent::Lu64(n) => n.as_bytes().get(offset as usize).copied(),
        }
    }
}

#[derive(Debug, Default)]
pub struct FwCfgItem {
    pub name: String,
    pub content: FwCfgContent,
}

/// https://www.qemu.org/docs/master/specs/fw_cfg.html
#[derive(Debug)]
pub struct FwCfg {
    selector: u16,
    data_offset: u32,
    dma_address: u64,
    items: Vec<FwCfgItem>,                           // 0x20 and above
    known_items: [FwCfgContent; FW_CFG_KNOWN_ITEMS], // 0x0 to 0x19
    memory: Arc<RamBus>,
}

#[repr(C)]
#[derive(Debug, IntoBytes, FromBytes, Immutable, Layout)]
struct FwCfgDmaAccess {
    control: Bu32,
    length: Bu32,
    address: Bu64,
}

#[bitfield(u32)]
struct AccessControl {
    pub error: bool,
    pub read: bool,
    pub skip: bool,
    pub select: bool,
    pub write: bool,
    #[bits(11)]
    __: u16,
    #[bits(16)]
    pub selector: u32,
}

#[repr(C)]
#[derive(Debug, IntoBytes, Immutable)]
struct FwCfgFilesHeader {
    count: Bu32,
}

#[repr(C)]
#[derive(Debug, IntoBytes, Immutable)]
struct FwCfgFile {
    size: Bu32,
    select: Bu16,
    _reserved: u16,
    name: [u8; FILE_NAME_SIZE],
}

impl FwCfg {
    pub fn new(memory: Arc<RamBus>, items: Vec<FwCfgItem>) -> Result<Self> {
        const DEFAULT_ITEM: FwCfgContent = FwCfgContent::Slice(&[]);
        let mut known_items = [DEFAULT_ITEM; FW_CFG_KNOWN_ITEMS];
        known_items[FW_CFG_SIGNATURE as usize] = FwCfgContent::Slice(&FW_CFG_DMA_SIGNATURE);
        known_items[FW_CFG_ID as usize] = FwCfgContent::Slice(&FW_CFG_FEATURE);
        let file_buf = Vec::from(FwCfgFilesHeader { count: 0.into() }.as_bytes());
        known_items[FW_CFG_FILE_DIR as usize] = FwCfgContent::Bytes(file_buf);

        let mut dev = Self {
            selector: 0,
            data_offset: 0,
            dma_address: 0,
            memory,
            items: vec![],
            known_items,
        };
        for item in items {
            dev.add_item(item)?;
        }
        Ok(dev)
    }

    fn get_file_dir_mut(&mut self) -> &mut Vec<u8> {
        let FwCfgContent::Bytes(file_buf) = &mut self.known_items[FW_CFG_FILE_DIR as usize] else {
            unreachable!("fw_cfg: selector {FW_CFG_FILE_DIR:#x} should be FwCfgContent::Byte!")
        };
        file_buf
    }

    fn update_count(&mut self) {
        let header = FwCfgFilesHeader {
            count: (self.items.len() as u32).into(),
        };
        self.get_file_dir_mut()[0..4].copy_from_slice(header.as_bytes());
    }

    pub fn add_ram_size(&mut self, size: u64) {
        self.known_items[FW_CFG_RAM_SIZE as usize] = FwCfgContent::Lu64(size.into());
    }

    pub fn add_cpu_count(&mut self, count: u16) {
        self.known_items[FW_CFG_NB_CPUS as usize] = FwCfgContent::Lu16(count.into());
    }

    pub fn add_acpi(&mut self, acpi_table: AcpiTable) -> Result<()> {
        let [table_loader, acpi_rsdp, apci_tables] = create_acpi_loader(acpi_table);
        self.add_item(table_loader)?;
        self.add_item(acpi_rsdp)?;
        self.add_item(apci_tables)
    }

    pub fn add_host_bridge_info(&mut self, info: &HostBridgeInfo) -> Result<()> {
        let header = HardwareInfoHeader {
            type_: HardwareInfoType::HOST_BRIDGE,
            size: size_of::<HostBridgeInfo>() as u64,
        };
        let mut bytes =
            Vec::with_capacity(size_of::<HardwareInfoHeader>() + size_of::<HostBridgeInfo>());
        bytes.extend_from_slice(header.as_bytes());
        bytes.extend_from_slice(info.as_bytes());
        self.add_item(FwCfgItem {
            name: "etc/hardware-info".to_owned(),
            content: FwCfgContent::Bytes(bytes),
        })
    }

    pub fn add_initramfs_data(&mut self, p: &Path) -> Result<()> {
        let file = File::open(p)?;
        let initramfs_size = file.metadata()?.len() as u32;
        self.known_items[FW_CFG_INITRD_SIZE as usize] = FwCfgContent::Lu32(initramfs_size.into());
        self.known_items[FW_CFG_INITRD_DATA as usize] = FwCfgContent::File(0, file);
        Ok(())
    }

    pub fn add_kernel_cmdline(&mut self, s: &str) -> Result<()> {
        let Ok(c_str) = CString::new(s) else {
            return Err(ErrorKind::InvalidInput.into());
        };
        let bytes = c_str.into_bytes_with_nul();
        self.known_items[FW_CFG_CMDLINE_SIZE as usize] =
            FwCfgContent::Lu32((bytes.len() as u32).into());
        self.known_items[FW_CFG_CMDLINE_DATA as usize] = FwCfgContent::Bytes(bytes);
        Ok(())
    }

    pub fn add_item(&mut self, item: FwCfgItem) -> Result<()> {
        let size = item.content.size()?;
        if let Some(index) = self.items.iter().position(|e| e.name == item.name) {
            let entry_offset = size_of::<FwCfgFilesHeader>() + index * size_of::<FwCfgFile>();
            let cfg_file = FwCfgFile {
                size: size.into(),
                select: (FW_CFG_FILE_FIRST + index as u16).into(),
                _reserved: 0,
                name: create_file_name(&item.name),
            };
            let entry_end = entry_offset + size_of::<FwCfgFile>();
            self.get_file_dir_mut()[entry_offset..entry_end].copy_from_slice(cfg_file.as_bytes());
            self.items[index] = item;
            return Ok(());
        }
        let index = self.items.len();
        let c_name = create_file_name(&item.name);
        let cfg_file = FwCfgFile {
            size: size.into(),
            select: (FW_CFG_FILE_FIRST + index as u16).into(),
            _reserved: 0,
            name: c_name,
        };
        self.get_file_dir_mut()
            .extend_from_slice(cfg_file.as_bytes());
        self.items.push(item);
        self.update_count();
        Ok(())
    }

    fn dma_read_content(
        &self,
        content: &FwCfgContent,
        offset: u32,
        len: u32,
        address: u64,
    ) -> Result<u32> {
        let content_size = content.size()?.saturating_sub(offset);
        let op_size = cmp::min(content_size, len);
        let r = self.memory.write_range(
            address,
            len as u64,
            content.access(offset).chain(io::repeat(0)),
        );
        match r {
            Err(e) => {
                log::error!("fw_cfg: dma read error: {e:x?}");
                Err(ErrorKind::InvalidInput.into())
            }
            Ok(()) => Ok(op_size),
        }
    }

    fn dma_read(&mut self, selector: u16, len: u32, address: u64) -> Result<()> {
        let op_size = if let Some(content) = self.known_items.get(selector as usize) {
            self.dma_read_content(content, self.data_offset, len, address)
        } else if let Some(item) = self.items.get((selector - FW_CFG_FILE_FIRST) as usize) {
            self.dma_read_content(&item.content, self.data_offset, len, address)
        } else {
            log::error!("fw_cfg: selector {selector:#x} does not exist.");
            Err(ErrorKind::NotFound.into())
        }?;
        self.data_offset += op_size;
        Ok(())
    }

    fn dma_write(&self, _selector: u16, _len: u32, _address: u64) -> Result<()> {
        Err(ErrorKind::Unsupported.into())
    }

    fn do_dma(&mut self) {
        let dma_address = self.dma_address;
        self.dma_address = 0;
        let dma_access: FwCfgDmaAccess = match self.memory.read_t(dma_address) {
            Ok(access) => access,
            Err(e) => {
                log::error!("fw_cfg: invalid address of dma access {dma_address:#x}: {e:?}");
                return;
            }
        };
        let control = AccessControl::from_bits(dma_access.control.into());
        if control.select() {
            self.selector = control.selector() as u16;
            self.data_offset = 0;
        }
        let len = dma_access.length.to_ne();
        let addr = dma_access.address.to_ne();
        let ret = if control.read() {
            self.dma_read(self.selector, len, addr)
        } else if control.write() {
            self.dma_write(self.selector, len, addr)
        } else if control.skip() {
            self.data_offset = self.data_offset.saturating_add(len);
            Ok(())
        } else if control.select() {
            Ok(())
        } else {
            Err(ErrorKind::InvalidData.into())
        };
        let mut access_resp = AccessControl::new();
        if let Err(e) = ret {
            log::error!("fw_cfg: dma operation {dma_access:x?}: {e:x?}");
            access_resp.set_error(true);
        }
        if let Err(e) = self.memory.write_t(
            dma_address + FwCfgDmaAccess::OFFSET_CONTROL as u64,
            &Bu32::from(access_resp.into_bits()),
        ) {
            log::error!("fw_cfg: finishing dma: {e:?}")
        }
    }

    fn read_data(&mut self) -> u8 {
        let ret = if let Some(content) = self.known_items.get(self.selector as usize) {
            content.read(self.data_offset)
        } else if let Some(item) = self.items.get((self.selector - FW_CFG_FILE_FIRST) as usize) {
            item.content.read(self.data_offset)
        } else {
            log::error!("fw_cfg: selector {:#x} does not exist.", self.selector);
            None
        };
        if let Some(val) = ret {
            self.data_offset += 1;
            val
        } else {
            0
        }
    }

    fn write_data(&self, _val: u8) {
        if self.selector & SELECTOR_WR != SELECTOR_WR {
            log::error!("fw_cfg: data is read only");
            return;
        }
        log::warn!("fw_cfg: write data no op.")
    }
}

impl Pause for Mutex<FwCfg> {
    fn pause(&self) -> device::Result<()> {
        Ok(())
    }

    fn resume(&self) -> device::Result<()> {
        Ok(())
    }
}

impl MmioDev for Mutex<FwCfg> {}

#[derive(Debug, PartialEq, Eq, Deserialize, Help)]
pub enum FwCfgContentSpec {
    /// Path to a file with binary contents.
    #[serde(alias = "file")]
    File(Box<Path>),
    /// A UTF-8 encoded string.
    #[serde(alias = "string")]
    String(String),
}

#[derive(Debug, PartialEq, Eq, Help)]
pub struct FwCfgItemSpec {
    /// Selector key of an item.
    pub name: String,
    /// Item content.
    #[serde_aco(flatten)]
    pub content: FwCfgContentSpec,
}

impl<'de> Deserialize<'de> for FwCfgItemSpec {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(field_identifier, rename_all = "lowercase")]
        enum Field {
            Name,
            File,
            String,
        }

        struct SpecVisitor;

        impl<'de> Visitor<'de> for SpecVisitor {
            type Value = FwCfgItemSpec;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("struct FwCfgItemSpec")
            }

            fn visit_map<V>(self, mut map: V) -> std::result::Result<Self::Value, V::Error>
            where
                V: MapAccess<'de>,
            {
                let mut name = None;
                let mut content = None;
                while let Some(key) = map.next_key()? {
                    match key {
                        Field::Name => {
                            if name.is_some() {
                                return Err(de::Error::duplicate_field("file"));
                            }
                            name = Some(map.next_value()?);
                        }
                        Field::String => {
                            if content.is_some() {
                                return Err(de::Error::duplicate_field("string,file"));
                            }
                            content = Some(FwCfgContentSpec::String(map.next_value()?));
                        }
                        Field::File => {
                            if content.is_some() {
                                return Err(de::Error::duplicate_field("string,file"));
                            }
                            content = Some(FwCfgContentSpec::File(map.next_value()?));
                        }
                    }
                }
                let name = name.ok_or_else(|| de::Error::missing_field("name"))?;
                let content = content.ok_or_else(|| de::Error::missing_field("file,string"))?;
                Ok(FwCfgItemSpec { name, content })
            }
        }

        const FIELDS: &[&str] = &["name", "file", "string"];
        deserializer.deserialize_struct("FwCfgItemSpec", FIELDS, SpecVisitor)
    }
}

impl FwCfgItemSpec {
    pub fn build(self) -> Result<FwCfgItem> {
        match self.content {
            FwCfgContentSpec::File(file) => {
                let f = File::open(file)?;
                Ok(FwCfgItem {
                    name: self.name,
                    content: FwCfgContent::File(0, f),
                })
            }
            FwCfgContentSpec::String(string) => Ok(FwCfgItem {
                name: self.name,
                content: FwCfgContent::Bytes(string.into()),
            }),
        }
    }
}

#[cfg(test)]
#[path = "fw_cfg_test.rs"]
mod tests;
