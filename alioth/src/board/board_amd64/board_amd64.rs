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

mod sev;
mod tdx;

use std::arch::x86_64::{__cpuid, CpuidResult};
use std::cmp::min;
use std::collections::HashMap;
use std::mem::{offset_of, size_of, size_of_val};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64};

use parking_lot::Mutex;
use snafu::ResultExt;
use zerocopy::{FromZeros, IntoBytes, transmute};

use crate::arch::cpuid::{
    Cpuid1Ecx, Cpuid7Index0Ecx, CpuidExt1Edx, CpuidExt1fEbx, CpuidExt8Eax, CpuidIn,
};
use crate::arch::layout::{
    APIC_START, BIOS_DATA_END, EBDA_END, EBDA_START, IOAPIC_START, MEM_64_START, PCIE_CONFIG_END,
    PCIE_CONFIG_START, PCIE_MMIO_32_NON_PREFETCHABLE_END, PCIE_MMIO_32_NON_PREFETCHABLE_START,
    PCIE_MMIO_32_PREFETCHABLE_END, PCIE_MMIO_32_PREFETCHABLE_START, PORT_ACPI_RESET,
    PORT_ACPI_SLEEP_CONTROL, PORT_ACPI_SLEEP_STATUS, PORT_ACPI_TIMER, RAM_32_SIZE,
};
use crate::board::{self, Board, BoardSpec, CpuTopology, Result, default_acpi_header, error};
use crate::device::fw_cfg::{HostBridgeFlags, HostBridgeInfo};
use crate::device::ioapic::IoApic;
use crate::firmware::acpi::AcpiTable;
use crate::firmware::acpi::bindings::{
    AcpiAccessWidth, AcpiFadtFlag, AcpiGenericAddress, AcpiMadtIoApic, AcpiMadtLocalX2apic,
    AcpiMadtType, AcpiSignature, AcpiSpaceId, AcpiSubtableHeader, AcpiTableFadt, AcpiTableHeader,
    AcpiTableMadt, AcpiTableRsdp, AcpiTableXsdt3, FADT_MAJOR_VERSION, FADT_MINOR_VERSION,
    MADT_REVISION, XSDT_REVISION,
};
use crate::firmware::acpi::reg::{AcpiPmTimer, FADT_RESET_VAL, FadtReset, FadtSleepControl};
use crate::hv::{CocoSpec, Hypervisor, Vm};
use crate::loader::{Executable, InitState, PayloadSpec};
use crate::mem::{MemRange, MemRegion, MemRegionEntry, MemRegionType};
use crate::utils::wrapping_sum;

pub struct ArchBoard<V>
where
    V: Vm,
{
    pub(crate) cpuids: HashMap<CpuidIn, CpuidResult>,
    pub(crate) sev_ap_eip: AtomicU32,
    pub(crate) tdx_hob: AtomicU64,
    pub(crate) io_apic: Arc<IoApic<V::MsiSender>>,
}

fn add_topology(cpuids: &mut HashMap<CpuidIn, CpuidResult>, func: u32, levels: &[(u8, u16)]) {
    let edx = 0; // patched later in init_vcpu()
    for (index, (level, count)) in levels.iter().chain(&[(0, 0)]).enumerate() {
        let eax = count.next_power_of_two().trailing_zeros();
        let ebx = *count as u32;
        let ecx = ((*level as u32) << 8) | (index as u32);
        cpuids.insert(
            CpuidIn {
                func,
                index: Some(index as u32),
            },
            CpuidResult { eax, ebx, ecx, edx },
        );
    }
}

impl<V: Vm> ArchBoard<V> {
    pub fn new<H>(hv: &H, vm: &V, spec: &BoardSpec) -> Result<Self>
    where
        H: Hypervisor<Vm = V>,
    {
        let mut cpuids = hv.get_supported_cpuids(spec.coco.as_ref())?;

        let threads_per_core = 1 + spec.cpu.topology.smt as u16;
        let threads_per_socket = spec.cpu.topology.cores * threads_per_core;

        add_topology(
            &mut cpuids,
            0xb,
            &[(1, threads_per_core), (2, threads_per_socket)],
        );

        let leaf0 = CpuidIn {
            func: 0,
            index: None,
        };
        let Some(out) = cpuids.get_mut(&leaf0) else {
            return error::MissingCpuid { leaf: leaf0 }.fail();
        };
        let vendor = [out.ebx, out.edx, out.ecx];
        match vendor.as_bytes() {
            b"GenuineIntel" => add_topology(
                &mut cpuids,
                0x1f,
                &[(1, threads_per_core), (2, threads_per_socket)],
            ),
            b"AuthenticAMD" => add_topology(
                &mut cpuids,
                0x8000_0026,
                &[
                    (1, threads_per_core),
                    (2, threads_per_socket),
                    (3, threads_per_socket),
                    (4, threads_per_socket),
                ],
            ),
            _ => {}
        }

        let leaf1 = CpuidIn {
            func: 0x1,
            index: None,
        };
        let Some(out) = cpuids.get_mut(&leaf1) else {
            return error::MissingCpuid { leaf: leaf1 }.fail();
        };
        out.ecx |= (Cpuid1Ecx::TSC_DEADLINE | Cpuid1Ecx::HYPERVISOR).bits();

        let leaf_8000_0000 = __cpuid(0x8000_0000);
        cpuids.insert(
            CpuidIn {
                func: 0x8000_0000,
                index: None,
            },
            leaf_8000_0000,
        );
        // 0x8000_0002 to 0x8000_0004: processor name
        // 0x8000_0005: L1 cache/LTB
        // 0x8000_0006: L2 cache/TLB and L3 cache
        for func in 0x8000_0002..=0x8000_0006 {
            let host_cpuid = __cpuid(func);
            cpuids.insert(CpuidIn { func, index: None }, host_cpuid);
        }

        if let Some(coco) = &spec.coco
            && matches!(coco, CocoSpec::AmdSev { .. } | CocoSpec::AmdSnp { .. })
        {
            sev::adjust_cpuid(coco, &mut cpuids)?;
        }

        Ok(Self {
            cpuids,
            sev_ap_eip: AtomicU32::new(0),
            tdx_hob: AtomicU64::new(0),
            io_apic: Arc::new(IoApic::new(vm.create_msi_sender()?)),
        })
    }
}

pub(crate) fn effective_phys_bits(
    cpuids: &HashMap<CpuidIn, CpuidResult>,
    coco: Option<&CocoSpec>,
    firmware_boot: bool,
) -> u8 {
    let ext8 = cpuids
        .get(&CpuidIn {
            func: 0x8000_0008,
            index: None,
        })
        .map(|out| CpuidExt8Eax(out.eax))
        .unwrap_or(CpuidExt8Eax(36));
    let host_phys_bits = ext8.phys_bits();
    let guest_phys_bits = ext8.guest_phys_bits();
    let mut phys_bits = if host_phys_bits == 0 {
        36
    } else if guest_phys_bits != 0 {
        min(host_phys_bits, guest_phys_bits)
    } else {
        host_phys_bits
    };

    match coco {
        Some(CocoSpec::AmdSev { .. } | CocoSpec::AmdSnp { .. }) => {
            if let Some(out) = cpuids.get(&CpuidIn {
                func: 0x8000_001f,
                index: None,
            }) {
                let ebx = CpuidExt1fEbx(out.ebx);
                let reduced = phys_bits.saturating_sub(ebx.phys_addr_reduction());
                let cbit_pos = ebx.cbit_pos();
                phys_bits = if cbit_pos > 0 {
                    min(reduced, cbit_pos)
                } else {
                    reduced
                };
            }
        }
        Some(CocoSpec::IntelTdx { .. }) => {
            let gpaw = if guest_phys_bits != 0 {
                guest_phys_bits
            } else {
                48
            };
            phys_bits = min(phys_bits, gpaw.saturating_sub(1));
        }
        None => {}
    }

    let has_1g_page = cpuids
        .get(&CpuidIn {
            func: 0x8000_0001,
            index: None,
        })
        .is_some_and(|out| CpuidExt1Edx::from_bits_retain(out.edx).contains(CpuidExt1Edx::PDPE1GB));
    if !has_1g_page {
        phys_bits = min(phys_bits, 40);
    }

    let has_la57 = cpuids
        .get(&CpuidIn {
            func: 0x7,
            index: Some(0),
        })
        .is_some_and(|out| {
            Cpuid7Index0Ecx::from_bits_retain(out.ecx).contains(Cpuid7Index0Ecx::LA57)
        });
    let is_sev = matches!(
        coco,
        Some(CocoSpec::AmdSev { .. } | CocoSpec::AmdSnp { .. })
    );
    if firmware_boot || !has_la57 || is_sev {
        // Standard OVMF/AVMF builds use 4-level paging (PcdUse5LevelPageTable=FALSE)
        // and cap PhysMemAddressWidth at 46 bits; 4-level Linux kernels also use
        // MAX_PHYSMEM_BITS=46.
        phys_bits = min(phys_bits, 46);
    } else if guest_phys_bits == 0 {
        // Without GuestPhysBits from the hypervisor, cap 5-level paging at 48 bits
        // in case the host uses 4-level EPT/NPT.
        phys_bits = min(phys_bits, 48);
    } else {
        phys_bits = min(phys_bits, 52);
    }

    phys_bits
}

fn encode_x2apic_id(topology: &CpuTopology, index: u16) -> u32 {
    let (socket_id, core_id, thread_id) = topology.encode(index);

    let thread_width = topology.smt as u32;
    let cores_per_socket = topology.cores as u32;
    let core_width = cores_per_socket.next_power_of_two().trailing_zeros();

    (socket_id as u32) << (core_width + thread_width)
        | (core_id as u32) << thread_width
        | (thread_id as u32)
}

impl<V> Board<V>
where
    V: Vm,
{
    pub fn encode_cpu_identity(&self, index: u16) -> u64 {
        encode_x2apic_id(&self.spec.cpu.topology, index) as u64
    }

    pub(crate) fn setup_fw_cfg(&self, payload: &PayloadSpec) -> Result<()> {
        let Some(dev) = &*self.fw_cfg.lock() else {
            return Ok(());
        };
        let mut dev = dev.lock();
        if let Some(Executable::Linux(image)) = &payload.executable {
            dev.add_kernel_data(image).context(error::FwCfg)?;
        };
        if let Some(cmdline) = &payload.cmdline {
            dev.add_kernel_cmdline(cmdline).context(error::FwCfg)?;
        };
        if let Some(initramfs) = &payload.initramfs {
            dev.add_initramfs_data(initramfs).context(error::FwCfg)?;
        };
        Ok(())
    }

    pub(crate) fn effective_phys_bits(&self) -> u8 {
        effective_phys_bits(
            &self.arch.cpuids,
            self.spec.coco.as_ref(),
            self.is_firmware_boot(),
        )
    }

    fn is_firmware_boot(&self) -> bool {
        self.payload
            .read()
            .as_ref()
            .is_some_and(|p| p.firmware.is_some())
    }

    pub fn create_ram(&self) -> Result<()> {
        let spec = &self.spec;
        let memory = &self.memory;

        let low_mem_size = std::cmp::min(spec.mem.size, RAM_32_SIZE);
        let pages_low = self.create_ram_pages(low_mem_size, c"ram-low")?;
        let region_low = MemRegion {
            ranges: vec![MemRange::Ram(pages_low.clone())],
            entries: if !self.is_firmware_boot() {
                vec![
                    MemRegionEntry {
                        size: BIOS_DATA_END,
                        type_: MemRegionType::Reserved,
                    },
                    MemRegionEntry {
                        size: EBDA_START - BIOS_DATA_END,
                        type_: MemRegionType::Ram,
                    },
                    MemRegionEntry {
                        size: EBDA_END - EBDA_START,
                        type_: MemRegionType::Acpi,
                    },
                    MemRegionEntry {
                        size: low_mem_size - EBDA_END,
                        type_: MemRegionType::Ram,
                    },
                ]
            } else {
                vec![MemRegionEntry {
                    size: low_mem_size,
                    type_: MemRegionType::Ram,
                }]
            },
            callbacks: Mutex::new(vec![]),
        };
        memory.add_region(0, Arc::new(region_low))?;

        if spec.mem.size > RAM_32_SIZE {
            let mem_hi_size = spec.mem.size - RAM_32_SIZE;
            let mem_hi = self.create_ram_pages(mem_hi_size, c"ram-high")?;
            let region_hi = MemRegion::with_ram(mem_hi.clone(), MemRegionType::Ram);
            memory.add_region(MEM_64_START, Arc::new(region_hi))?;
        }
        Ok(())
    }

    pub fn coco_init(&self) -> Result<()> {
        let Some(coco) = &self.spec.coco else {
            return Ok(());
        };
        match coco {
            CocoSpec::AmdSev { policy } => self.sev_init(*policy)?,
            CocoSpec::AmdSnp { policy } => self.snp_init(*policy)?,
            CocoSpec::IntelTdx { attr } => self.tdx_init(*attr)?,
        }
        Ok(())
    }

    fn patch_dsdt(&self, data: &mut [u8; DSDT_TEMPLATE.len()]) -> Result<()> {
        let mmio64 = self.pcie_mmio_64_ranges()?;
        board::patch_dsdt_qword_mem(
            data,
            DSDT_OFFSET_PCI_QWORD_MEM_NON_PREF,
            mmio64.non_pref.0,
            mmio64.non_pref.1,
        );
        board::patch_dsdt_qword_mem(
            data,
            DSDT_OFFSET_PCI_QWORD_MEM_PREF,
            mmio64.pref.0,
            mmio64.pref.1,
        );
        let sum = wrapping_sum(&*data);
        let checksum = &mut data[offset_of!(AcpiTableHeader, checksum)];
        *checksum = checksum.wrapping_sub(sum);
        Ok(())
    }

    // https://uefi.org/htmlspecs/ACPI_Spec_6_4_html/05_ACPI_Software_Programming_Model/ACPI_Software_Programming_Model.html#extended-system-description-table-fields-xsdt
    fn create_xsdt(&self, entries: [u64; 3]) -> AcpiTableXsdt3 {
        let total_length = size_of::<AcpiTableHeader>() + size_of::<u64>() * 3;
        let entries = entries.map(|e| transmute!(e));
        AcpiTableXsdt3 {
            header: AcpiTableHeader {
                signature: AcpiSignature::XSDT,
                length: total_length as u32,
                revision: XSDT_REVISION,
                ..default_acpi_header()
            },
            entries,
        }
    }

    // https://uefi.org/htmlspecs/ACPI_Spec_6_4_html/05_ACPI_Software_Programming_Model/ACPI_Software_Programming_Model.html#fadt-format
    fn create_fadt(&self, dsdt_addr: u64) -> AcpiTableFadt {
        AcpiTableFadt {
            header: AcpiTableHeader {
                signature: AcpiSignature::FADT,
                revision: FADT_MAJOR_VERSION,
                length: size_of::<AcpiTableFadt>() as u32,
                ..default_acpi_header()
            },
            reset_register: AcpiGenericAddress {
                space_id: AcpiSpaceId::SYSTEM_IO,
                bit_width: 8,
                bit_offset: 0,
                access_width: AcpiAccessWidth::BYTE,
                address: transmute!(PORT_ACPI_RESET as u64),
            },
            reset_value: FADT_RESET_VAL,
            xpm_timer_block: AcpiGenericAddress {
                space_id: AcpiSpaceId::SYSTEM_IO,
                bit_width: 32,
                bit_offset: 0,
                access_width: AcpiAccessWidth::DWORD,
                address: transmute!(PORT_ACPI_TIMER as u64),
            },
            sleep_control: AcpiGenericAddress {
                space_id: AcpiSpaceId::SYSTEM_IO,
                bit_width: 8,
                bit_offset: 0,
                access_width: AcpiAccessWidth::BYTE,
                address: transmute!(PORT_ACPI_SLEEP_CONTROL as u64),
            },
            sleep_status: AcpiGenericAddress {
                space_id: AcpiSpaceId::SYSTEM_IO,
                bit_width: 8,
                bit_offset: 0,
                access_width: AcpiAccessWidth::BYTE,
                address: transmute!(PORT_ACPI_SLEEP_STATUS as u64),
            },
            flags: AcpiFadtFlag::HW_REDUCED_ACPI
                | AcpiFadtFlag::RESET_REG_SUP
                | AcpiFadtFlag::TMR_VAL_EXT,
            minor_revision: FADT_MINOR_VERSION,
            hypervisor_id: *b"ALIOTH  ",
            xdsdt: transmute!(dsdt_addr),
            ..Default::default()
        }
    }

    // https://uefi.org/specs/ACPI/6.5/05_ACPI_Software_Programming_Model.html#multiple-apic-description-table-madt
    fn create_madt(&self) -> (AcpiTableMadt, AcpiMadtIoApic, Vec<AcpiMadtLocalX2apic>) {
        let total_length = size_of::<AcpiTableMadt>()
            + size_of::<AcpiMadtIoApic>()
            + self.spec.cpu.count as usize * size_of::<AcpiMadtLocalX2apic>();
        let mut checksum = 0u8;

        let mut madt = AcpiTableMadt {
            header: AcpiTableHeader {
                signature: AcpiSignature::MADT,
                length: total_length as u32,
                revision: MADT_REVISION,
                ..default_acpi_header()
            },
            address: APIC_START as u32,
            flags: 0,
        };
        checksum = checksum.wrapping_sub(wrapping_sum(madt.as_bytes()));

        let io_apic = AcpiMadtIoApic {
            header: AcpiSubtableHeader {
                r#type: AcpiMadtType::IO_APIC,
                length: size_of::<AcpiMadtIoApic>() as u8,
            },
            id: 0,
            address: IOAPIC_START as u32,
            global_irq_base: 0,
            ..Default::default()
        };
        checksum = checksum.wrapping_sub(wrapping_sum(io_apic.as_bytes()));

        let mut x2apics = vec![];
        for index in 0..self.spec.cpu.count {
            let x2apic = AcpiMadtLocalX2apic {
                header: AcpiSubtableHeader {
                    r#type: AcpiMadtType::LOCAL_X2APIC,
                    length: size_of::<AcpiMadtLocalX2apic>() as u8,
                },
                local_apic_id: self.encode_cpu_identity(index) as u32,
                uid: index as u32,
                lapic_flags: 1,
                ..Default::default()
            };
            checksum = checksum.wrapping_sub(wrapping_sum(x2apic.as_bytes()));
            x2apics.push(x2apic);
        }
        madt.header.checksum = checksum;

        (madt, io_apic, x2apics)
    }

    fn create_acpi(&self) -> Result<AcpiTable> {
        let mut table_bytes = Vec::new();
        let mut pointers = vec![];
        let mut checksums = vec![];

        let mut xsdt: AcpiTableXsdt3 = AcpiTableXsdt3::new_zeroed();
        let offset_xsdt = 0;
        table_bytes.extend(xsdt.as_bytes());

        let offset_dsdt = offset_xsdt + size_of_val(&xsdt);
        let mut dsdt = DSDT_TEMPLATE;
        self.patch_dsdt(&mut dsdt)?;
        table_bytes.extend(dsdt);

        let offset_fadt = offset_dsdt + size_of_val(&DSDT_TEMPLATE);
        debug_assert_eq!(offset_fadt % 4, 0);
        let fadt = self.create_fadt(offset_dsdt as u64);
        let pointer_fadt_to_dsdt = offset_fadt + offset_of!(AcpiTableFadt, xdsdt);
        table_bytes.extend(fadt.as_bytes());
        pointers.push(pointer_fadt_to_dsdt);
        checksums.push((offset_fadt, size_of_val(&fadt)));

        let offset_madt = offset_fadt + size_of_val(&fadt);
        debug_assert_eq!(offset_madt % 4, 0);
        let (madt, madt_ioapic, madt_apics) = self.create_madt();
        table_bytes.extend(madt.as_bytes());
        table_bytes.extend(madt_ioapic.as_bytes());
        for apic in madt_apics {
            table_bytes.extend(apic.as_bytes());
        }

        let offset_mcfg = offset_madt + madt.header.length as usize;
        debug_assert_eq!(offset_mcfg % 4, 0);
        let mcfg = self.create_mcfg();
        table_bytes.extend(mcfg.as_bytes());

        debug_assert_eq!(offset_xsdt % 4, 0);
        let xsdt_entries = [offset_fadt as u64, offset_madt as u64, offset_mcfg as u64];
        xsdt = self.create_xsdt(xsdt_entries);
        xsdt.write_to_prefix(&mut table_bytes).unwrap();
        for index in 0..xsdt_entries.len() {
            pointers.push(offset_xsdt + offset_of!(AcpiTableXsdt3, entries) + index * 8);
        }
        checksums.push((offset_xsdt, size_of_val(&xsdt)));

        let rsdp = self.create_rsdp(offset_xsdt as u64);

        Ok(AcpiTable {
            rsdp,
            tables: table_bytes,
            table_checksums: checksums,
            table_pointers: pointers,
        })
    }

    pub fn create_firmware_data(&self, _init_state: &InitState) -> Result<()> {
        let mut acpi_table = self.create_acpi()?;
        let memory = &self.memory;
        memory.add_io_dev(PORT_ACPI_RESET, Arc::new(FadtReset))?;
        memory.add_io_dev(PORT_ACPI_SLEEP_CONTROL, Arc::new(FadtSleepControl))?;
        memory.add_io_dev(PORT_ACPI_TIMER, Arc::new(AcpiPmTimer::new()))?;
        if !self.is_firmware_boot() {
            let ram = memory.ram_bus();
            acpi_table.relocate(EBDA_START + size_of::<AcpiTableRsdp>() as u64);
            acpi_table.update_checksums();
            ram.write_range(
                EBDA_START,
                size_of::<AcpiTableRsdp>() as u64,
                acpi_table.rsdp().as_bytes(),
            )?;
            ram.write_range(
                EBDA_START + size_of::<AcpiTableRsdp>() as u64,
                acpi_table.tables().len() as u64,
                acpi_table.tables(),
            )?;
        }
        if let Some(fw_cfg) = &*self.fw_cfg.lock() {
            let mut dev = fw_cfg.lock();
            dev.add_acpi(acpi_table).context(error::FwCfg)?;
            let mmio64 = self.pcie_mmio_64_ranges()?;
            dev.add_host_bridge_info(&HostBridgeInfo {
                version: 0,
                attributes: 0,
                flags: HostBridgeFlags::empty(),
                bus_nr_start: 0,
                bus_nr_last: 0,
                padding: [0; 2],
                io_start: 0x1000,
                io_size: 0xf000,
                mem_start: PCIE_MMIO_32_NON_PREFETCHABLE_START,
                mem_size: PCIE_MMIO_32_NON_PREFETCHABLE_END - PCIE_MMIO_32_NON_PREFETCHABLE_START,
                pmem_start: PCIE_MMIO_32_PREFETCHABLE_START,
                pmem_size: PCIE_MMIO_32_PREFETCHABLE_END - PCIE_MMIO_32_PREFETCHABLE_START,
                mem_above_4g_start: mmio64.non_pref.0,
                mem_above_4g_size: mmio64.non_pref.1 - mmio64.non_pref.0,
                pmem_above_4g_start: mmio64.pref.0,
                pmem_above_4g_size: mmio64.pref.1 - mmio64.pref.0,
                pcie_config_start: PCIE_CONFIG_START,
                pcie_config_size: PCIE_CONFIG_END - PCIE_CONFIG_START,
            })
            .context(error::FwCfg)?;
            let mem_regions = memory.mem_region_entries();
            dev.add_e820(&mem_regions).context(error::FwCfg)?;
            dev.add_ram_size(self.spec.mem.size);
            dev.add_cpu_count(self.spec.cpu.count);
        }
        Ok(())
    }

    pub fn arch_init(&self) -> Result<()> {
        let io_apic = self.arch.io_apic.clone();
        self.mmio_devs.write().push((IOAPIC_START, io_apic));
        Ok(())
    }
}

const DSDT_TEMPLATE: [u8; 436] = [
    0x44, 0x53, 0x44, 0x54, 0xB4, 0x01, 0x00, 0x00, 0x02, 0x67, 0x41, 0x4C, 0x49, 0x4F, 0x54, 0x48,
    0x41, 0x4C, 0x49, 0x4F, 0x54, 0x48, 0x56, 0x4D, 0x01, 0x00, 0x00, 0x00, 0x49, 0x4E, 0x54, 0x4C,
    0x12, 0x12, 0x25, 0x20, 0x5B, 0x82, 0x37, 0x2E, 0x5F, 0x53, 0x42, 0x5F, 0x43, 0x4F, 0x4D, 0x31,
    0x08, 0x5F, 0x48, 0x49, 0x44, 0x0C, 0x41, 0xD0, 0x05, 0x01, 0x08, 0x5F, 0x55, 0x49, 0x44, 0x01,
    0x08, 0x5F, 0x53, 0x54, 0x41, 0x0A, 0x0F, 0x08, 0x5F, 0x43, 0x52, 0x53, 0x11, 0x10, 0x0A, 0x0D,
    0x47, 0x01, 0xF8, 0x03, 0xF8, 0x03, 0x00, 0x08, 0x22, 0x10, 0x00, 0x79, 0x00, 0x5B, 0x82, 0x27,
    0x2E, 0x5F, 0x53, 0x42, 0x5F, 0x52, 0x54, 0x43, 0x30, 0x08, 0x5F, 0x48, 0x49, 0x44, 0x0C, 0x41,
    0xD0, 0x0B, 0x00, 0x08, 0x5F, 0x43, 0x52, 0x53, 0x11, 0x0D, 0x0A, 0x0A, 0x47, 0x01, 0x70, 0x00,
    0x70, 0x00, 0x00, 0x02, 0x79, 0x00, 0x08, 0x5F, 0x53, 0x35, 0x5F, 0x12, 0x04, 0x01, 0x0A, 0x05,
    0x5B, 0x82, 0x42, 0x12, 0x2E, 0x5F, 0x53, 0x42, 0x5F, 0x50, 0x43, 0x49, 0x30, 0x08, 0x5F, 0x48,
    0x49, 0x44, 0x0C, 0x41, 0xD0, 0x0A, 0x08, 0x08, 0x5F, 0x43, 0x49, 0x44, 0x0C, 0x41, 0xD0, 0x0A,
    0x03, 0x08, 0x5F, 0x53, 0x45, 0x47, 0x00, 0x08, 0x5F, 0x55, 0x49, 0x44, 0x00, 0x14, 0x32, 0x5F,
    0x44, 0x53, 0x4D, 0x04, 0xA0, 0x29, 0x93, 0x68, 0x11, 0x13, 0x0A, 0x10, 0xD0, 0x37, 0xC9, 0xE5,
    0x53, 0x35, 0x7A, 0x4D, 0x91, 0x17, 0xEA, 0x4D, 0x19, 0xC3, 0x43, 0x4D, 0xA0, 0x09, 0x93, 0x6A,
    0x00, 0xA4, 0x11, 0x03, 0x01, 0x21, 0xA0, 0x07, 0x93, 0x6A, 0x0A, 0x05, 0xA4, 0x00, 0xA4, 0x00,
    0x08, 0x5F, 0x43, 0x52, 0x53, 0x11, 0x4E, 0x0B, 0x0A, 0xBA, 0x88, 0x0D, 0x00, 0x02, 0x0C, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x47, 0x01, 0xF8, 0x0C, 0xF8, 0x0C,
    0x01, 0x08, 0x87, 0x17, 0x00, 0x00, 0x0C, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80,
    0xFF, 0xFF, 0xFF, 0x9F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x87, 0x17, 0x00, 0x00,
    0x0C, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xA0, 0xFF, 0xFF, 0xFF, 0xBF, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x8A, 0x2B, 0x00, 0x00, 0x0C, 0x07, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF,
    0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x01, 0x00, 0x00, 0x8A, 0x2B, 0x00, 0x00, 0x0C, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0x3F, 0x01, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00,
    0x00, 0x00, 0x88, 0x0D, 0x00, 0x01, 0x0C, 0x03, 0x00, 0x00, 0x00, 0x10, 0xFF, 0xFF, 0x00, 0x00,
    0x00, 0xF0, 0x79, 0x00,
];

const DSDT_OFFSET_PCI_QWORD_MEM_PREF: usize = 0x154;
const DSDT_OFFSET_PCI_QWORD_MEM_NON_PREF: usize = 0x182;

#[cfg(test)]
#[path = "board_amd64_test.rs"]
mod tests;
