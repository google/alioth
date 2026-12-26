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

use std::arch::x86_64::{__cpuid, CpuidResult};
use std::collections::HashMap;
use std::mem::{offset_of, size_of};
use std::path::Path;
use std::sync::Arc;

use assert_matches::assert_matches;
use parking_lot::Mutex;
use rstest::rstest;
use zerocopy::{FromBytes, transmute};

use crate::arch::cpuid::{
    Cpuid1Ecx, Cpuid7Index0Ebx, Cpuid7Index0Ecx, Cpuid7Index0Edx, CpuidExt1Edx, CpuidExt1fEAx,
    CpuidExt1fEbx, CpuidExt8Eax, CpuidExt8Ebx, CpuidExt21EAx, CpuidIn,
};
use crate::arch::layout::{
    APIC_START, BIOS_DATA_END, EBDA_END, EBDA_START, IOAPIC_START, PCIE_CONFIG_START,
    PORT_ACPI_RESET, PORT_ACPI_SLEEP_CONTROL, PORT_ACPI_TIMER,
};
use crate::arch::sev::{SevPolicy, SnpPolicy};
use crate::arch::tdx::TdAttr;
use crate::board::x86_64::{
    self, ArchBoard, DSDT_OFFSET_PCI_QWORD_MEM_NON_PREF, DSDT_OFFSET_PCI_QWORD_MEM_PREF,
    DSDT_TEMPLATE, add_topology, encode_x2apic_id, sev,
};
use crate::board::{self, Board, CpuTopology, Error, tests as board_tests};
use crate::device::fw_cfg::{FW_CFG_FILE_DIR, FwCfg};
use crate::firmware::acpi::bindings::{
    AcpiMadtIoApic, AcpiMadtLocalX2apic, AcpiMadtType, AcpiSignature, AcpiTableFadt,
    AcpiTableHeader, AcpiTableMadt, AcpiTableRsdp, SIG_RSDP,
};
use crate::firmware::acpi::reg::FADT_RESET_VAL;
use crate::hv::tests::{TestHv, TestVm};
use crate::hv::{CocoSpec, VmEntry};
use crate::loader::{InitState, PayloadSpec};
use crate::mem::MemRegionType;
use crate::mem::emulated::Mmio;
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
            eax: CpuidExt8Eax::from_fields(host_phys_bits, 48, guest_phys_bits).into_bits(),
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
                ebx: ebx.into_bits(),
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
    make_cpuids(48, 0, true, true, Some(CpuidExt1fEbx::from_fields(47, 1, 0))),
    Some(CocoSpec::AmdSnp { policy: SnpPolicy::new() }),
    false,
    46
)]
// AMD SEV-SNP on 40-bit host with C-bit at 39 -> 39-bit.
#[case(
    make_cpuids(40, 0, true, false, Some(CpuidExt1fEbx::from_fields(39, 1, 0))),
    Some(CocoSpec::AmdSnp { policy: SnpPolicy::new() }),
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
// host_phys_bits == 0 falls back to 36-bit.
#[case(make_cpuids(0, 0, true, false, None), None, false, 36)]
// AMD SEV when CPUID leaf 0x8000_001f is absent still caps at 46-bit.
#[case(
    make_cpuids(48, 0, true, true, None),
    Some(CocoSpec::AmdSev { policy: SevPolicy::new() }),
    false,
    46
)]
// AMD SNP with cbit_pos == 0 applies phys_addr_reduction directly.
#[case(
    make_cpuids(40, 0, true, false, Some(CpuidExt1fEbx::from_fields(0, 2, 0))),
    Some(CocoSpec::AmdSnp { policy: SnpPolicy::new() }),
    false,
    38
)]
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

#[test]
fn test_add_topology_leaf_encoding() {
    let mut cpuids = HashMap::new();
    add_topology(&mut cpuids, 0xb, &[(1, 2), (2, 12)]);

    let l0 = cpuids[&CpuidIn {
        func: 0xb,
        index: Some(0),
    }];
    assert_eq!((l0.eax, l0.ebx, l0.ecx, l0.edx), (1, 2, (1 << 8), 0));

    let l1 = cpuids[&CpuidIn {
        func: 0xb,
        index: Some(1),
    }];
    assert_eq!((l1.eax, l1.ebx, l1.ecx, l1.edx), (4, 12, (2 << 8) | 1, 0));

    // Terminating entry has level type 0 and count 0.
    let end = cpuids[&CpuidIn {
        func: 0xb,
        index: Some(2),
    }];
    assert_eq!((end.eax, end.ebx, end.ecx, end.edx), (0, 0, 2, 0));
}

#[test]
fn test_sev_and_snp_adjust_cpuid() {
    let host_cbit = CpuidExt1fEbx::from_bits(__cpuid(0x8000_001f).ebx).cbit_pos();

    // Missing leaf 0x8000_001f fails with MissingCpuid.
    let mut empty = HashMap::new();
    assert_matches!(
        sev::adjust_cpuid(&CocoSpec::AmdSev { policy: SevPolicy::new() }, &mut empty),
        Err(Error::MissingCpuid { leaf, .. }) if leaf == CpuidIn { func: 0x8000_001f, index: None }
    );

    let full_cpuids = || {
        let mut m = HashMap::new();
        m.insert(
            CpuidIn {
                func: 0x8000_001f,
                index: None,
            },
            CpuidResult {
                eax: 0xffff,
                ebx: 0xffff,
                ecx: 0x1234,
                edx: 0x5678,
            },
        );
        m.insert(
            CpuidIn {
                func: 0x1,
                index: None,
            },
            CpuidResult {
                eax: 0,
                ebx: 0,
                ecx: (Cpuid1Ecx::TSC_DEADLINE | Cpuid1Ecx::HYPERVISOR).bits(),
                edx: 0,
            },
        );
        m.insert(
            CpuidIn {
                func: 0x7,
                index: Some(0),
            },
            CpuidResult {
                eax: 0,
                ebx: Cpuid7Index0Ebx::TSC_ADJUST.bits() | (1 << 31),
                ecx: 0,
                edx: (Cpuid7Index0Edx::IBRS_IBPB
                    | Cpuid7Index0Edx::SPEC_CTRL_ST_PREDICTORS
                    | Cpuid7Index0Edx::L1D_FLUSH_INTERFACE
                    | Cpuid7Index0Edx::ARCH_CAPABILITIES
                    | Cpuid7Index0Edx::CORE_CAPABILITIES
                    | Cpuid7Index0Edx::SPEC_CTRL_SSBD)
                    .bits()
                    | (1 << 0),
            },
        );
        m.insert(
            CpuidIn {
                func: 0x8000_0008,
                index: None,
            },
            CpuidResult {
                eax: 0,
                ebx: CpuidExt8Ebx::SSBD_VIRT_SPEC_CTRL.bits() | (1 << 0),
                ecx: 0,
                edx: 0,
            },
        );
        m.insert(
            CpuidIn {
                func: 0x8000_0021,
                index: None,
            },
            CpuidResult {
                eax: (CpuidExt21EAx::NO_SMM_CTL_MSR | CpuidExt21EAx::CPUID_USER_DIS).bits()
                    | (1 << 0),
                ebx: 0,
                ecx: 0,
                edx: 0,
            },
        );
        for index in 0..=4 {
            m.insert(
                CpuidIn {
                    func: 0x8000_0026,
                    index: Some(index),
                },
                CpuidResult {
                    eax: 1,
                    ebx: 1,
                    ecx: index,
                    edx: 0,
                },
            );
        }
        m
    };

    // SEV without ES leaves non-0x8000_001f leaves untouched.
    let mut cpuids = full_cpuids();
    sev::adjust_cpuid(
        &CocoSpec::AmdSev {
            policy: SevPolicy::new(),
        },
        &mut cpuids,
    )
    .unwrap();
    let ext1f = cpuids[&CpuidIn {
        func: 0x8000_001f,
        index: None,
    }];
    assert_eq!(ext1f.eax, CpuidExt1fEAx::SEV.bits());
    assert_eq!(
        ext1f.ebx,
        CpuidExt1fEbx::from_fields(host_cbit, 1, 0).into_bits()
    );
    assert_eq!((ext1f.ecx, ext1f.edx), (0, 0));
    assert_ne!(
        cpuids[&CpuidIn {
            func: 0x1,
            index: None
        }]
            .ecx
            & Cpuid1Ecx::TSC_DEADLINE.bits(),
        0
    );
    assert!(cpuids.contains_key(&CpuidIn {
        func: 0x8000_0026,
        index: Some(0),
    }));

    // SEV-ES sets SEV | SEV_ES.
    let mut es_policy = SevPolicy::new();
    es_policy.set_es(true);
    let mut cpuids = full_cpuids();
    sev::adjust_cpuid(&CocoSpec::AmdSev { policy: es_policy }, &mut cpuids).unwrap();
    assert_eq!(
        cpuids[&CpuidIn {
            func: 0x8000_001f,
            index: None,
        }]
            .eax,
        (CpuidExt1fEAx::SEV | CpuidExt1fEAx::SEV_ES).bits()
    );

    // SEV-SNP sets SEV|SEV_ES|SEV_SNP, strips prohibited bits while preserving unrelated bits,
    // and removes 0x8000_0026 subleaves 0..=4.
    let mut cpuids = full_cpuids();
    sev::adjust_cpuid(
        &CocoSpec::AmdSnp {
            policy: SnpPolicy::new(),
        },
        &mut cpuids,
    )
    .unwrap();
    assert_eq!(
        cpuids[&CpuidIn {
            func: 0x8000_001f,
            index: None,
        }]
            .eax,
        (CpuidExt1fEAx::SEV | CpuidExt1fEAx::SEV_ES | CpuidExt1fEAx::SEV_SNP).bits()
    );
    assert_eq!(
        cpuids[&CpuidIn {
            func: 0x1,
            index: None
        }]
            .ecx,
        Cpuid1Ecx::HYPERVISOR.bits()
    );
    assert_eq!(
        cpuids[&CpuidIn {
            func: 0x7,
            index: Some(0),
        }]
            .ebx,
        1 << 31
    );
    assert_eq!(
        cpuids[&CpuidIn {
            func: 0x7,
            index: Some(0),
        }]
            .edx,
        1 << 0
    );
    assert_eq!(
        cpuids[&CpuidIn {
            func: 0x8000_0008,
            index: None,
        }]
            .ebx,
        1 << 0
    );
    assert_eq!(
        cpuids[&CpuidIn {
            func: 0x8000_0021,
            index: None,
        }]
            .eax,
        1 << 0
    );
    for index in 0..=4 {
        assert!(!cpuids.contains_key(&CpuidIn {
            func: 0x8000_0026,
            index: Some(index),
        }));
    }

    // SEV-SNP succeeds even when optional leaves are absent.
    let mut minimal = HashMap::from([(
        CpuidIn {
            func: 0x8000_001f,
            index: None,
        },
        CpuidResult {
            eax: 0,
            ebx: 0,
            ecx: 0,
            edx: 0,
        },
    )]);
    sev::adjust_cpuid(
        &CocoSpec::AmdSnp {
            policy: SnpPolicy::new(),
        },
        &mut minimal,
    )
    .unwrap();
    assert_eq!(
        minimal[&CpuidIn {
            func: 0x8000_001f,
            index: None,
        }]
            .eax,
        (CpuidExt1fEAx::SEV | CpuidExt1fEAx::SEV_ES | CpuidExt1fEAx::SEV_SNP).bits()
    );
}

#[test]
fn test_arch_board_new_vendors_and_missing_leaves() {
    let spec = board_tests::fixture_board_spec(4 << 20, 4, true);
    let vm = TestVm::default();

    // Missing leaf 0 -> MissingCpuid.
    let mut hv = TestHv::default();
    hv.cpuids.remove(&CpuidIn {
        func: 0,
        index: None,
    });
    assert_matches!(
        ArchBoard::new(&hv, &vm, &spec).err(),
        Some(Error::MissingCpuid { leaf, .. }) if leaf == CpuidIn { func: 0, index: None }
    );

    // Missing leaf 1 -> MissingCpuid.
    let mut hv = TestHv::default();
    hv.cpuids.remove(&CpuidIn {
        func: 1,
        index: None,
    });
    assert_matches!(
        ArchBoard::new(&hv, &vm, &spec).err(),
        Some(Error::MissingCpuid { leaf, .. }) if leaf == CpuidIn { func: 1, index: None }
    );

    // GenuineIntel adds leaf 0xb and 0x1f and sets HYPERVISOR | TSC_DEADLINE on leaf 1.
    let hv = TestHv::default();
    let intel = ArchBoard::new(&hv, &vm, &spec).unwrap();
    assert!(intel.cpuids.contains_key(&CpuidIn {
        func: 0xb,
        index: Some(0),
    }));
    assert!(intel.cpuids.contains_key(&CpuidIn {
        func: 0x1f,
        index: Some(0),
    }));
    assert!(!intel.cpuids.contains_key(&CpuidIn {
        func: 0x8000_0026,
        index: Some(0),
    }));
    let l1_ecx = intel.cpuids[&CpuidIn {
        func: 1,
        index: None,
    }]
        .ecx;
    assert_eq!(
        l1_ecx & (Cpuid1Ecx::TSC_DEADLINE | Cpuid1Ecx::HYPERVISOR).bits(),
        (Cpuid1Ecx::TSC_DEADLINE | Cpuid1Ecx::HYPERVISOR).bits()
    );

    // AuthenticAMD adds leaf 0x8000_0026 with 4 levels + terminator.
    let mut hv = TestHv::default();
    hv.cpuids.insert(
        CpuidIn {
            func: 0,
            index: None,
        },
        CpuidResult {
            eax: 0x10,
            ebx: u32::from_le_bytes(*b"Auth"),
            ecx: u32::from_le_bytes(*b"cAMD"),
            edx: u32::from_le_bytes(*b"enti"),
        },
    );
    let amd = ArchBoard::new(&hv, &vm, &spec).unwrap();
    assert!(amd.cpuids.contains_key(&CpuidIn {
        func: 0x8000_0026,
        index: Some(4),
    }));

    // AuthenticAMD + AmdSnp adjusts 0x8000_001f and strips 0x8000_0026.
    hv.cpuids.insert(
        CpuidIn {
            func: 0x8000_001f,
            index: None,
        },
        CpuidResult {
            eax: 0,
            ebx: 0,
            ecx: 0,
            edx: 0,
        },
    );
    let mut snp_spec = board_tests::fixture_board_spec(4 << 20, 2, false);
    snp_spec.coco = Some(CocoSpec::AmdSnp {
        policy: SnpPolicy::new(),
    });
    let snp = ArchBoard::new(&hv, &vm, &snp_spec).unwrap();
    assert!(!snp.cpuids.contains_key(&CpuidIn {
        func: 0x8000_0026,
        index: Some(0),
    }));
    assert_eq!(
        snp.cpuids[&CpuidIn {
            func: 0x8000_001f,
            index: None,
        }]
            .eax,
        (CpuidExt1fEAx::SEV | CpuidExt1fEAx::SEV_ES | CpuidExt1fEAx::SEV_SNP).bits()
    );

    // Unknown vendor still succeeds and populates leaf 0xb.
    let mut hv = TestHv::default();
    hv.cpuids.insert(
        CpuidIn {
            func: 0,
            index: None,
        },
        CpuidResult {
            eax: 1,
            ebx: u32::from_le_bytes(*b"Unkn"),
            ecx: u32::from_le_bytes(*b"Vend"),
            edx: u32::from_le_bytes(*b"own!"),
        },
    );
    let other = ArchBoard::new(&hv, &vm, &spec).unwrap();
    assert!(other.cpuids.contains_key(&CpuidIn {
        func: 0xb,
        index: Some(0),
    }));
}

#[test]
fn test_amd64_direct_boot_ram_and_acpi_tables_in_guest_memory() {
    let hv = TestHv::default();
    let spec = board_tests::fixture_board_spec(4 << 20, 4, true);
    let board = Board::new(&hv, spec).unwrap();
    board.arch_init().unwrap();
    assert!(
        board
            .mmio_devs
            .read()
            .iter()
            .any(|(addr, _)| *addr == IOAPIC_START)
    );
    board.init_devices().unwrap();

    // Direct kernel boot splits low RAM around BIOS data area and EBDA (ACPI).
    let entries = board.memory.mem_region_entries();
    assert_eq!(entries[0].0, 0);
    assert_eq!(entries[0].1.size, BIOS_DATA_END);
    assert_eq!(entries[0].1.type_, MemRegionType::Reserved);
    assert!(entries.iter().any(|(addr, e)| *addr == EBDA_START
        && e.size == EBDA_END - EBDA_START
        && e.type_ == MemRegionType::Acpi));

    board.create_firmware_data(&InitState::default()).unwrap();

    // ACPI PM timer, reset, and sleep control ports are registered and functional.
    assert_matches!(
        board.memory.handle_io(PORT_ACPI_TIMER, None, 4),
        Ok(VmEntry::Io { data: Some(_) })
    );
    assert_matches!(
        board
            .memory
            .handle_io(PORT_ACPI_RESET, Some(FADT_RESET_VAL as u32), 1),
        Ok(VmEntry::Reboot)
    );
    assert_matches!(
        board.memory.handle_io(PORT_ACPI_SLEEP_CONTROL, None, 1),
        Ok(VmEntry::Io { data: Some(0) })
    );

    // Walk RSDP -> XSDT -> {FADT -> DSDT, MADT, MCFG} directly from guest RAM and verify checksums.
    let ram = board.memory.ram_bus();
    let mut rsdp_bytes = [0u8; size_of::<AcpiTableRsdp>()];
    ram.read(EBDA_START, &mut rsdp_bytes).unwrap();
    let rsdp = AcpiTableRsdp::read_from_bytes(&rsdp_bytes).unwrap();
    assert_eq!(rsdp.signature, SIG_RSDP);
    assert_eq!(utils::wrapping_sum(&rsdp_bytes[..20]), 0);
    assert_eq!(utils::wrapping_sum(&rsdp_bytes), 0);

    let xsdt_gpa: u64 = transmute!(rsdp.xsdt_physical_address);
    let mut xsdt_hdr_bytes = [0u8; size_of::<AcpiTableHeader>()];
    ram.read(xsdt_gpa, &mut xsdt_hdr_bytes).unwrap();
    let xsdt_hdr = AcpiTableHeader::read_from_bytes(&xsdt_hdr_bytes).unwrap();
    assert_eq!(xsdt_hdr.signature, AcpiSignature::XSDT);
    let mut xsdt_bytes = vec![0u8; xsdt_hdr.length as usize];
    ram.read(xsdt_gpa, &mut xsdt_bytes).unwrap();
    assert_eq!(utils::wrapping_sum(&xsdt_bytes), 0);

    let entry_bytes = &xsdt_bytes[size_of::<AcpiTableHeader>()..];
    let table_ptrs: Vec<u64> = entry_bytes
        .as_chunks::<8>()
        .0
        .iter()
        .map(|&c| u64::from_le_bytes(c))
        .collect();
    assert_eq!(table_ptrs.len(), 3);

    let read_table = |gpa: u64| -> (AcpiTableHeader, Vec<u8>) {
        let mut hdr_bytes = [0u8; size_of::<AcpiTableHeader>()];
        ram.read(gpa, &mut hdr_bytes).unwrap();
        let hdr = AcpiTableHeader::read_from_bytes(&hdr_bytes).unwrap();
        let mut raw = vec![0u8; hdr.length as usize];
        ram.read(gpa, &mut raw).unwrap();
        assert_eq!(
            utils::wrapping_sum(&raw),
            0,
            "bad checksum for {:?}",
            hdr.signature
        );
        (hdr, raw)
    };

    // FADT -> DSDT.
    let (fadt_hdr, fadt_raw) = read_table(table_ptrs[0]);
    assert_eq!(fadt_hdr.signature, AcpiSignature::FADT);
    let fadt = AcpiTableFadt::read_from_bytes(&fadt_raw).unwrap();
    let dsdt_gpa: u64 = transmute!(fadt.xdsdt);
    let (dsdt_hdr, _) = read_table(dsdt_gpa);
    assert_eq!(dsdt_hdr.signature, AcpiSignature::DSDT);

    // MADT: IOAPIC + 4 Local x2APIC entries matching encode_cpu_identity.
    let (madt_hdr, madt_raw) = read_table(table_ptrs[1]);
    assert_eq!(madt_hdr.signature, AcpiSignature::MADT);
    let madt = AcpiTableMadt::read_from_prefix(&madt_raw).unwrap().0;
    assert_eq!(madt.address, APIC_START as u32);
    let mut off = size_of::<AcpiTableMadt>();
    let ioapic = AcpiMadtIoApic::read_from_prefix(&madt_raw[off..])
        .unwrap()
        .0;
    assert_eq!(ioapic.header.r#type, AcpiMadtType::IO_APIC);
    assert_eq!(ioapic.address, IOAPIC_START as u32);
    off += size_of::<AcpiMadtIoApic>();
    for cpu in 0..4u16 {
        let x2 = AcpiMadtLocalX2apic::read_from_prefix(&madt_raw[off..])
            .unwrap()
            .0;
        assert_eq!(x2.header.r#type, AcpiMadtType::LOCAL_X2APIC);
        assert_eq!(x2.uid, cpu as u32);
        assert_eq!(x2.local_apic_id, board.encode_cpu_identity(cpu) as u32);
        off += size_of::<AcpiMadtLocalX2apic>();
    }
    assert_eq!(off, madt_raw.len());

    // MCFG.
    let (mcfg_hdr, mcfg_raw) = read_table(table_ptrs[2]);
    assert_eq!(mcfg_hdr.signature, AcpiSignature::MCFG);
    let ecam_addr = u64::from_le_bytes(mcfg_raw[44..52].try_into().unwrap());
    assert_eq!(ecam_addr, PCIE_CONFIG_START);
}

#[test]
fn test_amd64_firmware_boot_ram_and_fw_cfg_tables() {
    let hv = TestHv::default();
    let spec = board_tests::fixture_board_spec(4 << 20, 2, false);
    let board = Board::new(&hv, spec).unwrap();
    *board.payload.write() = Some(PayloadSpec {
        firmware: Some(Path::new("OVMF.fd").into()),
        ..Default::default()
    });
    let fw_cfg = Arc::new(Mutex::new(
        FwCfg::new(board.memory.ram_bus(), vec![]).unwrap(),
    ));
    board.add_fw_cfg(fw_cfg.clone());
    board.init_devices().unwrap();

    // Firmware boot keeps low RAM as one contiguous Ram region (no EBDA ACPI split),
    // followed by the Reserved PCIe ECAM region added by init_devices().
    let entries = board.memory.mem_region_entries();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].0, 0);
    assert_eq!(entries[0].1.type_, MemRegionType::Ram);
    assert_eq!(entries[0].1.size, 4 << 20);
    assert_eq!(entries[1].0, PCIE_CONFIG_START);
    assert_eq!(entries[1].1.type_, MemRegionType::Reserved);

    board.create_firmware_data(&InitState::default()).unwrap();

    // Firmware boot does NOT write RSDP into EBDA guest RAM, and publishes ACPI/E820/host-bridge via fw_cfg.
    let mut ebda = [0u8; 8];
    board.memory.ram_bus().read(EBDA_START, &mut ebda).unwrap();
    assert_eq!(ebda, [0u8; 8]);

    // Read fw_cfg file directory and verify expected firmware files are registered.
    fw_cfg.write(0, 2, FW_CFG_FILE_DIR as u64).unwrap();
    let mut count_bytes = [0u8; 4];
    for b in &mut count_bytes {
        *b = fw_cfg.read(1, 1).unwrap() as u8;
    }
    let count = u32::from_be_bytes(count_bytes) as usize;
    let mut names = Vec::with_capacity(count);
    for _ in 0..count {
        let mut entry = [0u8; 64];
        for b in &mut entry {
            *b = fw_cfg.read(1, 1).unwrap() as u8;
        }
        let name_end = entry[8..].iter().position(|&b| b == 0).unwrap_or(56);
        names.push(String::from_utf8_lossy(&entry[8..8 + name_end]).into_owned());
    }
    for expected in [
        "acpi/rsdp",
        "acpi/tables",
        "etc/table-loader",
        "etc/e820",
        "etc/hardware-info",
    ] {
        assert!(
            names.iter().any(|n| n == expected),
            "missing fw_cfg file {expected} in {names:?}"
        );
    }
}
