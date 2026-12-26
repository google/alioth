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

#[cfg(target_os = "linux")]
use std::collections::HashMap;
use std::iter;
use std::sync::Arc;

use assert_matches::assert_matches;
#[cfg(target_os = "linux")]
use parking_lot::Mutex;

use crate::board::{Board, BoardSpec, CpuSpec, CpuTopology};
use crate::cpu::Context;
use crate::hv::tests::TestHv;
use crate::mem::MemSpec;
use crate::pci::Bdf;
use crate::pci::pvpanic::PvPanic;
use crate::virtio::dev::entropy::EntropySpec;
use crate::vm::{Error, Machine};

fn test_machine() -> Machine<TestHv> {
    let hv = TestHv::default();
    let spec = BoardSpec {
        mem: MemSpec {
            size: 4 << 20,
            ..Default::default()
        },
        cpu: CpuSpec {
            count: 1,
            topology: CpuTopology {
                smt: false,
                cores: 1,
                sockets: 1,
                thread_contiguous: false,
            },
        },
        ..Default::default()
    };
    let board = Board::new(&hv, spec).unwrap();
    let (_event_tx, event_rx) = flume::unbounded();
    Machine {
        ctx: Arc::new(Context::new(board)),
        event_rx,
        _event_tx,
        #[cfg(target_os = "linux")]
        iommu: Mutex::new(None),
        #[cfg(target_os = "linux")]
        vfio_ioases: Mutex::new(HashMap::new()),
        #[cfg(target_os = "linux")]
        vfio_containers: Mutex::new(HashMap::new()),
        #[cfg(target_os = "linux")]
        vfio_groups: Mutex::new(HashMap::new()),
    }
}

#[test]
fn test_add_pci_dev_slot_errors() {
    let vm = test_machine();
    let bdf = Bdf::from_fields(0, 1, 0);

    let slot = vm.ctx.board.pci_bus.reserve(Some(bdf)).unwrap();
    assert_matches!(
        vm.add_pci_dev(Some(bdf), Arc::new(PvPanic::new())),
        Err(Error::PciSlotInUse { bdf: got, .. }) if got == bdf
    );

    drop(slot);
    assert_matches!(vm.add_pci_dev(Some(bdf), Arc::new(PvPanic::new())), Ok(()));
    assert_matches!(
        vm.add_pci_dev(Some(bdf), Arc::new(PvPanic::new())),
        Err(Error::PciSlotInUse { bdf: got, .. }) if got == bdf
    );

    let _slots: Vec<_> = iter::from_fn(|| vm.ctx.board.pci_bus.reserve(None)).collect();
    assert_matches!(
        vm.add_pci_dev(None, Arc::new(PvPanic::new())),
        Err(Error::NoFreePciSlot { .. })
    );
    assert_matches!(
        vm.add_virtio_dev("entropy", EntropySpec::default()).err(),
        Some(Error::NoFreePciSlot { .. })
    );
}
