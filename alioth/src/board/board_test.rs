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

use assert_matches::assert_matches;
use rstest::rstest;

use crate::board::{self, CpuSpec, CpuTopology, Error, PcieMmio64};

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
