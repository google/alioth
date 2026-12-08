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

use crate::sys::kvm::{KVMIO, KvmCpuid2, KvmIrqRouting, KvmMsrList, KvmMsrs};
use crate::sys::vhost::{MemoryMultipleRegion, VHOST_VIRTIO};

use super::{ioctl_io, ioctl_ior, ioctl_iow, ioctl_iow_size, ioctl_iowr, ioctl_iowr_size};

#[test]
fn test_codes() {
    assert_eq!(ioctl_io(KVMIO, 0x01), 0xae01);
    assert_eq!(ioctl_ior::<[u8; 320]>(KVMIO, 0xcc), 0x8140aecc);
    assert_eq!(ioctl_iow::<[u8; 320]>(KVMIO, 0xcd), 0x4140aecd);
    assert_eq!(ioctl_iowr::<[u8; 8]>(KVMIO, 0x05), 0xc008ae05);
    assert_eq!(
        ioctl_iowr_size(KVMIO, 0x02, ioctl_size_of!(KvmMsrList)),
        0xc004ae02
    );
    assert_eq!(
        ioctl_iowr_size(KVMIO, 0x05, ioctl_size_of!(KvmCpuid2)),
        0xc008ae05
    );
    assert_eq!(
        ioctl_iow_size(KVMIO, 0x6a, ioctl_size_of!(KvmIrqRouting)),
        0x4008ae6a
    );
    assert_eq!(
        ioctl_iowr_size(KVMIO, 0x88, ioctl_size_of!(KvmMsrs)),
        0xc008ae88
    );
    assert_eq!(
        ioctl_iow_size(KVMIO, 0x89, ioctl_size_of!(KvmMsrs)),
        0x4008ae89
    );
    assert_eq!(
        ioctl_iow_size(KVMIO, 0x90, ioctl_size_of!(KvmCpuid2)),
        0x4008ae90
    );
    assert_eq!(
        ioctl_iow_size(VHOST_VIRTIO, 0x03, ioctl_size_of!(MemoryMultipleRegion)),
        0x4008af03
    );
}
