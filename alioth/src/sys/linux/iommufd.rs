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

use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

use crate::sys::ioctl::ioctl_io;
use crate::sys::vfio::IommuIoasMapFlag;
use crate::{bitflags, consts, ioctl_write_ptr, ioctl_writeread};

pub const IOMMUFD_TYPE: u8 = b';';

#[repr(C)]
#[derive(Debug, Clone, Default)]
pub struct IommuIoasMapFile {
    pub size: u32,
    pub flags: IommuIoasMapFlag,
    pub ioas_id: u32,
    pub fd: i32,
    pub start: u64,
    pub length: u64,
    pub iova: u64,
}

bitflags! {
    pub struct IommuHwptAllocFlag(u32) {
        NEST_PARENT = 1 << 0;
        DIRTY_TRACKING = 1 << 1;
        FAULT_ID_VALID = 1 << 2;
        PASID = 1 << 3;
    }
}

consts! {
    pub struct IommuHwptDataType(u32) {
        NONE = 0;
        VTD_S1 = 1;
        ARM_SMMUV3 = 2;
        AMD_GUEST = 3;
    }
}

#[repr(C)]
#[derive(
    Debug, Default, Copy, Clone, PartialEq, Eq, FromBytes, Immutable, IntoBytes, KnownLayout,
)]
pub struct IommuHwptArmSmmuv3 {
    pub ste: [u64; 2],
}

#[repr(C)]
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
pub struct IommuHwptAlloc {
    pub size: u32,
    pub flags: IommuHwptAllocFlag,
    pub dev_id: u32,
    pub pt_id: u32,
    pub out_hwpt_id: u32,
    pub _reserved: u32,
    pub data_type: IommuHwptDataType,
    pub data_len: u32,
    pub data_uptr: u64,
    pub fault_id: u32,
    pub _reserved2: u32,
}

consts! {
    pub struct IommuHwInfoType(u32) {
        NONE = 0;
        INTEL_VTD = 1;
        ARM_SMMUV3 = 2;
        TEGRA241_CMDQV = 3;
        AMD = 4;
    }
}

bitflags! {
    pub struct IommuHwCapabilities(u64) {
        DIRTY_TRACKING = 1 << 0;
        PCI_PASID_EXEC = 1 << 1;
        PCI_PASID_PRIV = 1 << 2;
        PCI_ATS_NOT_SUPPORTED = 1 << 3;
    }
}

bitflags! {
    pub struct IommuHwInfoFlag(u32) {
        INPUT_TYPE = 1 << 0;
    }
}

#[repr(C)]
#[derive(
    Debug, Default, Copy, Clone, PartialEq, Eq, FromBytes, Immutable, IntoBytes, KnownLayout,
)]
pub struct IommuHwInfoArmSmmuv3 {
    pub flags: u32,
    pub _reserved: u32,
    pub idr: [u32; 6],
    pub iidr: u32,
    pub aidr: u32,
}

#[repr(C)]
#[derive(
    Debug, Default, Copy, Clone, PartialEq, Eq, FromBytes, Immutable, IntoBytes, KnownLayout,
)]
pub struct IommuHwInfoTegra241Cmdqv {
    pub flags: u32,
    pub version: u8,
    pub log2vcmdqs: u8,
    pub log2vsids: u8,
    pub _reserved: u8,
}

#[repr(C)]
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
pub struct IommuHwInfo {
    pub size: u32,
    pub flags: IommuHwInfoFlag,
    pub dev_id: u32,
    pub data_len: u32,
    pub data_uptr: u64,
    /// Bidirectional `in_data_type` / `out_data_type`.
    pub data_type: IommuHwInfoType,
    pub out_max_pasid_log2: u8,
    pub _reserved: [u8; 3],
    pub out_capabilities: IommuHwCapabilities,
}

consts! {
    pub struct IommuHwptInvalidateDataType(u32) {
        VTD_S1 = 0;
        VIOMMU_ARM_SMMUV3 = 1;
    }
}

#[repr(C)]
#[derive(
    Debug, Default, Copy, Clone, PartialEq, Eq, FromBytes, Immutable, IntoBytes, KnownLayout,
)]
pub struct IommuViommuArmSmmuv3Invalidate {
    pub cmd: [u64; 2],
}

#[repr(C)]
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
pub struct IommuHwptInvalidate {
    pub size: u32,
    pub hwpt_id: u32,
    pub data_uptr: u64,
    pub data_type: IommuHwptInvalidateDataType,
    pub entry_len: u32,
    pub entry_num: u32,
    pub _reserved: u32,
}

consts! {
    pub struct IommuViommuType(u32) {
        DEFAULT = 0;
        ARM_SMMUV3 = 1;
        TEGRA241_CMDQV = 2;
    }
}

#[repr(C)]
#[derive(
    Debug, Default, Copy, Clone, PartialEq, Eq, FromBytes, Immutable, IntoBytes, KnownLayout,
)]
pub struct IommuViommuTegra241Cmdqv {
    pub out_vintf_mmap_offset: u64,
    pub out_vintf_mmap_length: u64,
}

#[repr(C)]
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
pub struct IommuViommuAlloc {
    pub size: u32,
    pub flags: u32,
    pub type_: IommuViommuType,
    pub dev_id: u32,
    pub hwpt_id: u32,
    pub out_viommu_id: u32,
    pub data_len: u32,
    pub _reserved: u32,
    pub data_uptr: u64,
}

#[repr(C)]
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
pub struct IommuVdeviceAlloc {
    pub size: u32,
    pub viommu_id: u32,
    pub dev_id: u32,
    pub out_vdevice_id: u32,
    pub virt_id: u64,
}

bitflags! {
    pub struct IommuVeventqFlag(u32) {
        LOST_EVENTS = 1 << 0;
    }
}

consts! {
    pub struct IommuVeventqType(u32) {
        DEFAULT = 0;
        ARM_SMMUV3 = 1;
        TEGRA241_CMDQV = 2;
    }
}

#[repr(C)]
#[derive(
    Debug, Default, Copy, Clone, PartialEq, Eq, FromBytes, Immutable, IntoBytes, KnownLayout,
)]
pub struct IommufdVeventHeader {
    pub flags: IommuVeventqFlag,
    pub sequence: u32,
}

#[repr(C)]
#[derive(
    Debug, Default, Copy, Clone, PartialEq, Eq, FromBytes, Immutable, IntoBytes, KnownLayout,
)]
pub struct IommuVeventArmSmmuv3 {
    pub evt: [u64; 4],
}

#[repr(C)]
#[derive(
    Debug, Default, Copy, Clone, PartialEq, Eq, FromBytes, Immutable, IntoBytes, KnownLayout,
)]
pub struct IommuVeventTegra241Cmdqv {
    pub lvcmdq_err_map: [u64; 2],
}

#[repr(C)]
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
pub struct IommuVeventqAlloc {
    pub size: u32,
    pub flags: u32,
    pub viommu_id: u32,
    pub type_: IommuVeventqType,
    pub veventq_depth: u32,
    pub out_veventq_id: u32,
    pub out_veventq_fd: u32,
    pub _reserved: u32,
}

consts! {
    pub struct IommuHwQueueType(u32) {
        DEFAULT = 0;
        TEGRA241_CMDQV = 1;
    }
}

#[repr(C)]
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
pub struct IommuHwQueueAlloc {
    pub size: u32,
    pub flags: u32,
    pub viommu_id: u32,
    pub type_: IommuHwQueueType,
    pub index: u32,
    pub out_hw_queue_id: u32,
    pub nesting_parent_iova: u64,
    pub length: u64,
}

ioctl_writeread! {
    iommu_hwpt_alloc,
    ioctl_io(IOMMUFD_TYPE, 0x89),
    IommuHwptAlloc
}

ioctl_writeread! {
    iommu_get_hw_info,
    ioctl_io(IOMMUFD_TYPE, 0x8a),
    IommuHwInfo
}

ioctl_writeread! {
    iommu_hwpt_invalidate,
    ioctl_io(IOMMUFD_TYPE, 0x8d),
    IommuHwptInvalidate
}

ioctl_write_ptr! {
    iommu_ioas_map_file,
    ioctl_io(IOMMUFD_TYPE, 0x8f),
    IommuIoasMapFile
}

ioctl_writeread! {
    iommu_viommu_alloc,
    ioctl_io(IOMMUFD_TYPE, 0x90),
    IommuViommuAlloc
}

ioctl_writeread! {
    iommu_vdevice_alloc,
    ioctl_io(IOMMUFD_TYPE, 0x91),
    IommuVdeviceAlloc
}

ioctl_writeread! {
    iommu_veventq_alloc,
    ioctl_io(IOMMUFD_TYPE, 0x93),
    IommuVeventqAlloc
}

ioctl_writeread! {
    iommu_hw_queue_alloc,
    ioctl_io(IOMMUFD_TYPE, 0x94),
    IommuHwQueueAlloc
}

#[cfg(test)]
#[path = "iommufd_test.rs"]
mod tests;
