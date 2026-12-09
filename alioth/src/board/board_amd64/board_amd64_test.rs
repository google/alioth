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

use std::arch::x86_64::CpuidResult;
use std::collections::HashMap;
use std::mem::offset_of;

use rstest::rstest;

use crate::arch::cpuid::{Cpuid7Index0Ecx, CpuidExt1Edx, CpuidExt1fEbx, CpuidExt8Eax, CpuidIn};
use crate::arch::sev::SnpPolicy;
use crate::arch::tdx::TdAttr;
use crate::board::x86_64::{
    self, DSDT_OFFSET_PCI_QWORD_MEM_NON_PREF, DSDT_OFFSET_PCI_QWORD_MEM_PREF, DSDT_TEMPLATE,
    encode_x2apic_id,
};
use crate::board::{self, CpuTopology};
use crate::firmware::acpi::bindings::AcpiTableHeader;
use crate::hv::CocoSpec;
use crate::utils;

#[rstest]
#[case(CpuTopology{smt: false, cores: 1, sockets: 1, ..Default::default()}, 0, 0)]
#[case(CpuTopology{smt: true, cores: 2, sockets: 1, thread_contiguous: false}, 0, 0)]
#[case(CpuTopology{smt: true, cores: 2, sockets: 1, thread_contiguous: false}, 1, 2)]
#[case(CpuTopology{smt: true, cores: 2, sockets: 1, thread_contiguous: false}, 2, 1)]
#[case(CpuTopology{smt: true, cores: 2, sockets: 1, thread_contiguous: false}, 3, 3)]
#[case(CpuTopology{smt: true, cores: 2, sockets: 1, thread_contiguous: true}, 0, 0)]
#[case(CpuTopology{smt: true, cores: 2, sockets: 1, thread_contiguous: true}, 1, 1)]
#[case(CpuTopology{smt: true, cores: 2, sockets: 1, thread_contiguous: true}, 2, 2)]
#[case(CpuTopology{smt: true, cores: 2, sockets: 1, thread_contiguous: true}, 3, 3)]
#[case(CpuTopology{smt: true, cores: 6, sockets: 2, thread_contiguous: false}, 4, 8)]
#[case(CpuTopology{smt: true, cores: 6, sockets: 2, thread_contiguous: false}, 11, 26)]
#[case(CpuTopology{smt: true, cores: 6, sockets: 2, thread_contiguous: false}, 14, 5)]
#[case(CpuTopology{smt: true, cores: 6, sockets: 2, thread_contiguous: false}, 23, 27)]
fn test_encode_x2apic(#[case] topology: CpuTopology, #[case] index: u16, #[case] x2apic: u32) {
    assert_eq!(encode_x2apic_id(&topology, index), x2apic)
}

#[test]
fn test_dsdt_pci_qword_mem_offsets() {
    assert_eq!(DSDT_TEMPLATE.len() % 4, 0);
    assert_eq!(utils::wrapping_sum(&DSDT_TEMPLATE), 0);

    // Prefetchable QWordMemory descriptor comes first (Prefetchable|ReadWrite 0x07),
    // followed by non-prefetchable (NonCacheable|ReadWrite 0x01).
    const { assert!(DSDT_OFFSET_PCI_QWORD_MEM_PREF < DSDT_OFFSET_PCI_QWORD_MEM_NON_PREF) };
    assert_eq!(
        &DSDT_TEMPLATE[(DSDT_OFFSET_PCI_QWORD_MEM_PREF - 14)..(DSDT_OFFSET_PCI_QWORD_MEM_PREF - 8)],
        &[0x8A, 0x2B, 0x00, 0x00, 0x0C, 0x07]
    );
    assert_eq!(
        &DSDT_TEMPLATE
            [(DSDT_OFFSET_PCI_QWORD_MEM_NON_PREF - 14)..(DSDT_OFFSET_PCI_QWORD_MEM_NON_PREF - 8)],
        &[0x8A, 0x2B, 0x00, 0x00, 0x0C, 0x01]
    );

    let mut dsdt = DSDT_TEMPLATE;
    board::patch_dsdt_qword_mem(
        &mut dsdt,
        DSDT_OFFSET_PCI_QWORD_MEM_PREF,
        0x2_0000_0000,
        0x102_0000_0000,
    );
    board::patch_dsdt_qword_mem(
        &mut dsdt,
        DSDT_OFFSET_PCI_QWORD_MEM_NON_PREF,
        0x102_0000_0000,
        0x108_0000_0000,
    );
    let sum = utils::wrapping_sum(&dsdt);
    let checksum = &mut dsdt[offset_of!(AcpiTableHeader, checksum)];
    *checksum = checksum.wrapping_sub(sum);
    assert_eq!(utils::wrapping_sum(&dsdt), 0);

    let read_u64 = |off: usize| u64::from_le_bytes(*dsdt[off..(off + 8)].as_array().unwrap());
    assert_eq!(read_u64(DSDT_OFFSET_PCI_QWORD_MEM_PREF), 0x2_0000_0000);
    assert_eq!(
        read_u64(DSDT_OFFSET_PCI_QWORD_MEM_PREF + 8),
        0x101_FFFF_FFFF
    );
    assert_eq!(read_u64(DSDT_OFFSET_PCI_QWORD_MEM_PREF + 16), 0);
    assert_eq!(
        read_u64(DSDT_OFFSET_PCI_QWORD_MEM_PREF + 24),
        0x100_0000_0000
    );
    assert_eq!(
        read_u64(DSDT_OFFSET_PCI_QWORD_MEM_NON_PREF),
        0x102_0000_0000
    );
    assert_eq!(
        read_u64(DSDT_OFFSET_PCI_QWORD_MEM_NON_PREF + 8),
        0x107_FFFF_FFFF
    );
    assert_eq!(read_u64(DSDT_OFFSET_PCI_QWORD_MEM_NON_PREF + 16), 0);
    assert_eq!(
        read_u64(DSDT_OFFSET_PCI_QWORD_MEM_NON_PREF + 24),
        0x6_0000_0000
    );
}

fn make_cpuids(
    host_phys_bits: u8,
    guest_phys_bits: u8,
    has_1g_page: bool,
    has_la57: bool,
    sev_ebx: Option<CpuidExt1fEbx>,
) -> HashMap<CpuidIn, CpuidResult> {
    let mut cpuids = HashMap::new();
    cpuids.insert(
        CpuidIn {
            func: 0x8000_0008,
            index: None,
        },
        CpuidResult {
            eax: CpuidExt8Eax::new(host_phys_bits, 48, guest_phys_bits).0,
            ebx: 0,
            ecx: 0,
            edx: 0,
        },
    );
    cpuids.insert(
        CpuidIn {
            func: 0x8000_0001,
            index: None,
        },
        CpuidResult {
            eax: 0,
            ebx: 0,
            ecx: 0,
            edx: if has_1g_page {
                CpuidExt1Edx::PDPE1GB.bits()
            } else {
                0
            },
        },
    );
    cpuids.insert(
        CpuidIn {
            func: 0x7,
            index: Some(0),
        },
        CpuidResult {
            eax: 0,
            ebx: 0,
            ecx: if has_la57 {
                Cpuid7Index0Ecx::LA57.bits()
            } else {
                0
            },
            edx: 0,
        },
    );
    if let Some(ebx) = sev_ebx {
        cpuids.insert(
            CpuidIn {
                func: 0x8000_001f,
                index: None,
            },
            CpuidResult {
                eax: 0,
                ebx: ebx.0,
                ecx: 0,
                edx: 0,
            },
        );
    }
    cpuids
}

#[rstest]
// Intel client (39-bit PA, 1G pages, no LA57).
#[case(make_cpuids(39, 0, true, false, None), None, false, 39)]
// 48-bit host without LA57 -> capped at 46-bit (4-level paging).
#[case(make_cpuids(48, 0, true, false, None), None, false, 46)]
// 52-bit host with LA57, no GuestPhysBits -> capped at 48-bit (4-level EPT safe).
#[case(make_cpuids(52, 0, true, true, None), None, false, 48)]
// 52-bit host with LA57 and GuestPhysBits=52, direct kernel boot -> 52-bit.
#[case(make_cpuids(52, 52, true, true, None), None, false, 52)]
// 52-bit host with LA57 and GuestPhysBits=52, firmware boot (AVMF 4-level) -> 46-bit.
#[case(make_cpuids(52, 52, true, true, None), None, true, 46)]
// Missing 1 GiB pages -> capped at 40-bit.
#[case(make_cpuids(48, 48, false, true, None), None, false, 40)]
// AMD SEV-SNP (48-bit PA, C-bit at 47, reduction 1) -> 46-bit.
#[case(
    make_cpuids(48, 0, true, true, Some(CpuidExt1fEbx::new(47, 1, 0))),
    Some(CocoSpec::AmdSnp { policy: SnpPolicy(0) }),
    false,
    46
)]
// AMD SEV-SNP on 40-bit host with C-bit at 39 -> 39-bit.
#[case(
    make_cpuids(40, 0, true, false, Some(CpuidExt1fEbx::new(39, 1, 0))),
    Some(CocoSpec::AmdSnp { policy: SnpPolicy(0) }),
    false,
    39
)]
// Intel TDX default GPAW-48 (shared bit 47) with LA57 direct boot -> 47-bit.
#[case(
    make_cpuids(52, 0, true, true, None),
    Some(CocoSpec::IntelTdx { attr: TdAttr::empty() }),
    false,
    47
)]
// Intel TDX GPAW-52 (shared bit 51) with LA57 direct boot -> 51-bit.
#[case(
    make_cpuids(52, 52, true, true, None),
    Some(CocoSpec::IntelTdx { attr: TdAttr::empty() }),
    false,
    51
)]
// Intel TDX firmware boot (TDVF/AVMF 4-level) -> 46-bit.
#[case(
    make_cpuids(52, 52, true, true, None),
    Some(CocoSpec::IntelTdx { attr: TdAttr::empty() }),
    true,
    46
)]
// Missing CPUID leaf 0x8000_0008 falls back to 36-bit.
#[case(HashMap::new(), None, false, 36)]
fn test_effective_phys_bits(
    #[case] cpuids: HashMap<CpuidIn, CpuidResult>,
    #[case] coco: Option<CocoSpec>,
    #[case] firmware_boot: bool,
    #[case] expected: u8,
) {
    assert_eq!(
        x86_64::effective_phys_bits(&cpuids, coco.as_ref(), firmware_boot),
        expected
    );
}
