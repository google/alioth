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

use assert_matches::assert_matches;

use crate::firmware::acpi::reg::{AcpiPmTimer, FADT_RESET_VAL, FadtReset, FadtSleepControl};
use crate::mem::emulated::{Action, Mmio};

#[test]
fn test_fadt_reset() {
    let reset = FadtReset;
    assert_eq!(reset.size(), 1);
    assert_eq!(reset.read(0, 1).unwrap(), 0);
    assert_matches!(reset.write(0, 1, FADT_RESET_VAL as u64), Ok(Action::Reset));
    assert_matches!(
        reset.write(0, 1, 0x100 | FADT_RESET_VAL as u64),
        Ok(Action::Reset)
    );
    assert_matches!(reset.write(0, 1, 0), Ok(Action::None));
    assert_matches!(reset.write(0, 1, b'R' as u64), Ok(Action::None));
}

#[test]
fn test_fadt_sleep_control() {
    let sleep = FadtSleepControl;
    assert_eq!(sleep.size(), 1);
    assert_eq!(sleep.read(0, 1).unwrap(), 0);
    // SLP_EN (bit 5) = 1, SLP_TYPx (bits 4:2) = 5 (S5) => 0x34.
    assert_matches!(sleep.write(0, 1, (1 << 5) | (5 << 2)), Ok(Action::Shutdown));
    // SLP_TYPx = 5 without SLP_EN => no-op.
    assert_matches!(sleep.write(0, 1, 5 << 2), Ok(Action::None));
    // SLP_EN = 1 with non-S5 sleep type (S3 = 3) => no-op.
    assert_matches!(sleep.write(0, 1, (1 << 5) | (3 << 2)), Ok(Action::None));
    assert_matches!(sleep.write(0, 1, 0), Ok(Action::None));
}

#[test]
fn test_pm_timer() {
    let timer = AcpiPmTimer::default();
    assert_eq!(timer.size(), 4);
    let v1 = timer.read(0, 4).unwrap();
    let v2 = timer.read(0, 4).unwrap();
    assert!(v2 >= v1);
    assert!(v2 <= u32::MAX as u64);
    assert_matches!(timer.write(0, 4, 0xdead_beef), Ok(Action::None));
}
