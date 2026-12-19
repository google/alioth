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

pub mod cdev;
pub mod container;
pub mod device;
pub mod group;
pub mod iommu;
pub mod pci;
#[path = "user/user.rs"]
pub mod user;

use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::{fs, io};

use serde::Deserialize;
use serde_aco::Help;
use snafu::{ResultExt, Snafu};

use crate::errors::{DebugTrace, trace_error};
use crate::sys::vfio::VfioIommu;

#[trace_error]
#[derive(Snafu, DebugTrace)]
#[snafu(module, context(suffix(false)))]
pub enum Error {
    #[snafu(display("Hypervisor internal error"), context(false))]
    HvError { source: Box<crate::hv::Error> },
    #[snafu(display("Failed to access guest memory"), context(false))]
    Memory { source: Box<crate::mem::Error> },
    #[snafu(display("Error from OS"), context(false))]
    System { error: std::io::Error },
    #[snafu(display("Cannot access device {path:?}"))]
    AccessDevice {
        path: Box<Path>,
        error: std::io::Error,
    },
    #[snafu(display("Not supported PCI header type {ty:#x}"))]
    NotSupportedHeader { ty: u8 },
    #[snafu(display("Setting container iommu to {new:?}, but it already has {current:?}"))]
    SetContainerIommu { current: VfioIommu, new: VfioIommu },
    #[snafu(display("vfio-user error"), context(false))]
    VfioUser { source: Box<user::Error> },
    #[snafu(display("Region {index}: invalid capability chain: {detail}"))]
    RegionCap { index: u32, detail: &'static str },
    #[snafu(display("Region {index}: invalid sparse mmap area: {detail}"))]
    SparseMmapArea { index: u32, detail: &'static str },
    #[snafu(display("Invalid PCI config mirror {mirror:?}: {detail}"))]
    InvalidConfigMirror {
        mirror: PciConfigMirrorSpec,
        detail: &'static str,
    },
    #[snafu(display("Invalid PCI config mask {mask:?}: {detail}"))]
    InvalidConfigMask {
        mask: PciConfigMaskSpec,
        detail: &'static str,
    },
    #[snafu(display("Invalid max MSI-X vector count {count}: must be 1..=2048"))]
    InvalidMaxMsixVectors { count: u16 },
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Resolves symlinks on a VFIO group character device and returns its device ID (`st_rdev`).
pub fn vfio_group_dev_id(path: &Path) -> Result<u64> {
    let resolve = || -> io::Result<u64> {
        let meta = fs::metadata(path)?;
        if !meta.file_type().is_char_device() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("VFIO group path {path:?} is not a character device"),
            ));
        }
        Ok(meta.rdev())
    };
    resolve().context(error::AccessDevice { path })
}

fn resolve_vfio_group_path_in(
    sysfs_pci_dir: &Path,
    dev_vfio_dir: &Path,
    device: &str,
) -> Result<PathBuf> {
    let iommu_group_link = sysfs_pci_dir.join(device).join("iommu_group");
    let target = fs::read_link(&iommu_group_link)?;
    let Some(group_id) = target.file_name() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Invalid IOMMU group symlink target {target:?}"),
        ))?;
    };
    Ok(dev_vfio_dir.join(group_id))
}

/// Resolves `/dev/vfio/<group>` for a host PCI device address from
/// `/sys/bus/pci/devices/<device>/iommu_group`.
pub fn resolve_vfio_group_path(device: &str) -> Result<PathBuf> {
    resolve_vfio_group_path_in(
        Path::new("/sys/bus/pci/devices"),
        Path::new("/dev/vfio"),
        device,
    )
}

const fn default_config_mirror_size() -> u32 {
    4096
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Help)]
pub struct PciConfigMirrorSpec {
    /// PCI BAR index (0..6) containing the config space mirror.
    pub bar: u8,
    /// Byte offset within the BAR where the mirror starts.
    pub start: u64,
    /// Size of the mirrored config space window in bytes. [default: 4096]
    #[serde(default = "default_config_mirror_size")]
    pub size: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Help)]
pub struct PciConfigMaskSpec {
    /// Starting byte offset in PCI config space (>= 0x40).
    pub start: u16,
    /// Number of bytes to mask (> 0).
    pub size: u16,
    /// Pass reads through and drop writes instead of zeroing reads. [default: false]
    #[serde(default)]
    pub readonly: bool,
}

#[derive(Debug, Default, PartialEq, Eq, Deserialize, Help)]
pub struct VfioPciSpec {
    /// BAR regions mirroring PCI config space (e.g. NVIDIA NV_PCFG).
    #[serde(default)]
    pub config_mirrors: Vec<PciConfigMirrorSpec>,
    /// Standard PCI capability IDs (0x00..=0xff) to hide from the guest.
    #[serde(default)]
    pub hide_caps: Vec<u8>,
    /// PCIe extended capability IDs (0x0000..=0xffff) to hide from the guest.
    #[serde(default)]
    pub hide_ext_caps: Vec<u16>,
    /// PCI config space byte ranges to mask (zero or read-only).
    #[serde(default)]
    pub config_masks: Vec<PciConfigMaskSpec>,
    /// Cap the number of MSI-X vectors exposed to the guest (1..=2048).
    #[serde(default)]
    pub max_msix_vectors: Option<u16>,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Help)]
pub struct VfioCdevSpec {
    /// Path to a VFIO cdev, e.g. /dev/vfio/devices/vfio0.
    pub path: Box<Path>,
    /// Name of the IO Address space to which this device should be attached.
    pub ioas: Option<Box<str>>,
    /// PCI passthrough device options.
    #[serde(default)]
    pub pci: VfioPciSpec,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Help)]
pub struct VfioIoasSpec {
    /// Name of the IO Address space.
    pub name: Box<str>,
    /// Path to the iommu device. [default: /dev/iommu]
    pub dev_iommu: Option<Box<Path>>,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Help)]
pub struct VfioLegacyDeviceSpec {
    /// Host PCI device address, e.g. 0000:06:0d.0.
    pub device: Box<str>,
    /// Path to the VFIO group file, e.g. /dev/vfio/12.
    /// Auto-detected from /sys/bus/pci/devices/<device>/iommu_group if omitted.
    #[serde(default)]
    pub group: Option<Box<Path>>,
    /// Name of the container to which this device should be attached.
    #[serde(default)]
    pub container: Option<Box<str>>,
    /// PCI passthrough device options.
    #[serde(default)]
    pub pci: VfioPciSpec,
}

/// DEPRECATED: Use `VfioLegacyDeviceSpec` instead.
#[derive(Debug, PartialEq, Eq, Deserialize, Help)]
pub struct VfioGroupSpec {
    /// Path to a VFIO group file, e.g. /dev/vfio/12.
    pub path: Box<Path>,
    /// Device ID, e.g. 0000:06:0d.0.
    #[serde(default)]
    pub devices: Vec<Box<str>>,
    /// Name of the container to which this device should be attached.
    #[serde(default)]
    pub container: Option<Box<str>>,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Help)]
pub struct VfioContainerSpec {
    /// Name of the Container.
    pub name: Box<str>,
    /// Path to the vfio device. [default: /dev/vfio/vfio]
    pub dev_vfio: Option<Box<Path>>,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Help)]
pub struct VfioUserSpec {
    /// Path to the vfio-user UNIX domain socket.
    pub socket: Box<Path>,
}

#[cfg(test)]
#[path = "vfio_test.rs"]
mod tests;
