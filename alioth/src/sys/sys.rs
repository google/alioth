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

#[cfg(target_os = "linux")]
#[path = "linux/linux.rs"]
mod linux;
#[cfg(target_os = "macos")]
#[path = "macos/macos.rs"]
mod macos;

use libc::_SC_PAGESIZE;
#[cfg(target_os = "linux")]
pub use linux::*;
#[cfg(target_os = "macos")]
pub use macos::*;

/// Returns the host page size in bytes.
pub fn host_page_size() -> u64 {
    let size = unsafe { libc::sysconf(_SC_PAGESIZE) };
    assert!(size > 0 && (size as u64).is_power_of_two());
    size as u64
}
