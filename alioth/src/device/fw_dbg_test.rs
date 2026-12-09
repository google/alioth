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

use crate::device::Pause;
use crate::device::fw_dbg::FwDbg;
use crate::mem::emulated::{Action, Mmio};

#[test]
fn test_fw_dbg_signature_buffering_and_pause() {
    let dbg = FwDbg::new();
    assert_eq!(dbg.size(), 1);
    // Bochs/QEMU debugcon identification byte.
    assert_eq!(dbg.read(0, 1).unwrap(), 0xe9);

    for &b in b"hello" {
        assert_matches!(dbg.write(0, 1, b as u64), Ok(Action::None));
    }
    assert_eq!(dbg.buffer.lock().as_slice(), b"hello");

    // Newline flushes and clears the line buffer.
    assert_matches!(dbg.write(0, 1, b'\n' as u64), Ok(Action::None));
    assert!(dbg.buffer.lock().is_empty());

    // Empty line and invalid UTF-8 bytes do not panic.
    assert_matches!(dbg.write(0, 1, b'\n' as u64), Ok(Action::None));
    for &b in &[0xffu8, 0xfe, b'\n'] {
        assert_matches!(dbg.write(0, 1, b as u64), Ok(Action::None));
    }
    assert!(dbg.buffer.lock().is_empty());

    assert_matches!(dbg.pause(), Ok(()));
    assert_matches!(dbg.resume(), Ok(()));
}
