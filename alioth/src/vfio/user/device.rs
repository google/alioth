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

use std::collections::HashMap;
use std::fmt::Debug;
use std::fs::File;
use std::io;
use std::io::ErrorKind;
use std::mem::size_of;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::sync::Arc;

use zerocopy::IntoBytes;

use crate::errors::BoxTrace;
use crate::mem;
use crate::mem::LayoutChanged;
use crate::mem::mapped::ArcMemPages;
use crate::sync::notifier::Notifier;
use crate::sys::vfio::{
    VfioDeviceInfo, VfioIrqInfo, VfioIrqSetFlag, VfioRegionInfo, VfioRegionInfoFlag,
};
use crate::vfio::device::{Device, RegionInfo, RegionMmap, RegionNotifier};
use crate::vfio::user::bindings::{
    VfioUserDmaMap, VfioUserDmaMapFlag, VfioUserDmaUnmap, VfioUserIoFdType, VfioUserIoeventFdFlag,
    VfioUserIrqSet, VfioUserRegionAccess,
};
use crate::vfio::user::conn::VfioUserSession;
use crate::vfio::{Result, error};

#[derive(Debug)]
pub struct VfioUserDevice {
    session: Arc<VfioUserSession>,
}

impl VfioUserDevice {
    pub fn new(session: Arc<VfioUserSession>) -> Result<Self> {
        Ok(VfioUserDevice { session })
    }
}

impl Device for VfioUserDevice {
    fn get_info(&self) -> Result<VfioDeviceInfo> {
        let resp = self.session.get_device_info()?;
        Ok(VfioDeviceInfo {
            argsz: size_of::<VfioDeviceInfo>() as u32,
            flags: resp.flags,
            num_irqs: resp.num_irqs,
            num_regions: resp.num_regions,
            cap_offset: 0,
            pad: 0,
        })
    }

    fn get_region_info(&self, index: u32) -> Result<RegionInfo> {
        let (info, resp_fd) = self.session.get_region_info(index)?;
        let mmaps = if info.flags.contains(VfioRegionInfoFlag::MMAP) && info.size > 0 {
            if let Some(fd) = resp_fd {
                if i64::try_from(info.offset).is_err() {
                    log::error!(
                        "vfio-user: region {}: fd_offset {:#x} overflows i64 (size={:#x})",
                        info.index,
                        info.offset,
                        info.size,
                    );
                    return error::SparseMmapArea {
                        index: info.index,
                        detail: "fd_offset overflow",
                    }
                    .fail();
                }
                vec![RegionMmap {
                    offset: 0,
                    size: info.size,
                    fd_offset: info.offset,
                    fd: Arc::new(File::from(fd)),
                }]
            } else {
                log::warn!(
                    "vfio-user: region {} has MMAP flag but server sent no fd",
                    info.index
                );
                vec![]
            }
        } else {
            vec![]
        };
        Ok(RegionInfo { info, mmaps })
    }

    fn get_irq_info(&self, index: u32) -> Result<VfioIrqInfo> {
        let resp = self.session.get_irq_info(index)?;
        Ok(resp)
    }

    fn reset(&self) -> Result<()> {
        self.session.reset()?;
        Ok(())
    }

    fn set_irq_eventfd(
        &self,
        index: u32,
        start: u32,
        eventfds: &[Option<BorrowedFd<'_>>],
    ) -> Result<()> {
        let mut send_fds = vec![];
        let mut fd_indices = vec![];
        for fd in eventfds {
            if let Some(f) = fd {
                fd_indices.push(send_fds.len() as i32);
                send_fds.push(*f);
            } else {
                fd_indices.push(-1);
            }
        }

        let irq_set = VfioUserIrqSet {
            argsz: (size_of::<VfioUserIrqSet>() + fd_indices.as_bytes().len()) as u32,
            flags: VfioIrqSetFlag::DATA_EVENTFD | VfioIrqSetFlag::ACTION_TRIGGER,
            index,
            start,
            count: eventfds.len() as u32,
        };

        self.session
            .set_irqs(&irq_set, fd_indices.as_bytes(), &send_fds)?;
        Ok(())
    }

    fn disable_irq(&self, index: u32) -> Result<()> {
        let irq_set = VfioUserIrqSet {
            argsz: size_of::<VfioUserIrqSet>() as u32,
            flags: VfioIrqSetFlag::DATA_NONE | VfioIrqSetFlag::ACTION_TRIGGER,
            index,
            start: 0,
            count: 0,
        };
        self.session.set_irqs(&irq_set, &[], &[])?;
        Ok(())
    }

    fn read_region(&self, region: &VfioRegionInfo, offset: u64, buf: &mut [u8]) -> Result<()> {
        let req = VfioUserRegionAccess {
            offset,
            region: region.index,
            count: buf.len() as u32,
        };
        self.session.read_region(&req, buf)?;
        Ok(())
    }

    fn write_region(&self, region: &VfioRegionInfo, offset: u64, buf: &[u8]) -> Result<()> {
        let req = VfioUserRegionAccess {
            offset,
            region: region.index,
            count: buf.len() as u32,
        };
        self.session.write_region(req, buf)?;
        Ok(())
    }

    fn get_dma_buf_fd(&self, _index: u32, _offset: u64, _size: usize) -> Result<OwnedFd> {
        Err(io::Error::new(
            ErrorKind::Unsupported,
            "dma-buf is not supported in vfio-user",
        )
        .into())
    }

    fn get_region_notifiers(&self, index: u32) -> Result<Vec<RegionNotifier>> {
        let (entries, mut fds) = self.session.get_region_io_fds(index)?;
        let mut notifiers = Vec::new();
        // The server may back several sub-regions with the same file
        // descriptor, in which case they all share one notifier.
        let mut shared: HashMap<u32, Arc<Notifier>> = HashMap::new();
        for entry in entries {
            if entry.type_ != VfioUserIoFdType::IOEVENTFD {
                // An ioregionfd needs a KVM feature that is not upstream, and a
                // shadow ioeventfd additionally needs the value of the write in
                // a shared buffer, which upstream KVM cannot provide either.
                log::warn!("region {index}: ignoring sub-region {entry:x?}: unsupported type");
                continue;
            }
            if entry.flags.contains(VfioUserIoeventFdFlag::PIO) {
                log::warn!("region {index}: ignoring sub-region {entry:x?}: port IO");
                continue;
            }
            let Ok(size) = u8::try_from(entry.size) else {
                log::warn!("region {index}: ignoring sub-region {entry:x?}: bad size");
                continue;
            };
            let notifier = match shared.get(&entry.fd_index) {
                Some(notifier) => notifier.clone(),
                None => {
                    let Some(Some(fd)) = fds.get_mut(entry.fd_index as usize).map(Option::take)
                    else {
                        log::warn!("region {index}: ignoring sub-region {entry:x?}: no fd");
                        continue;
                    };
                    let notifier = Arc::new(Notifier::try_from(fd)?);
                    shared.insert(entry.fd_index, notifier.clone());
                    notifier
                }
            };
            let datamatch = if entry.flags.contains(VfioUserIoeventFdFlag::DATA_MATCH) {
                Some(entry.datamatch)
            } else {
                None
            };
            log::debug!("region {index}: sub-region {entry:x?} -> {notifier:?}");
            notifiers.push(RegionNotifier {
                offset: entry.offset,
                size,
                datamatch,
                notifier,
            });
        }
        Ok(notifiers)
    }
}

#[derive(Debug)]
pub struct UpdateVfioUserMapping {
    session: Arc<VfioUserSession>,
}

impl UpdateVfioUserMapping {
    pub fn new(session: Arc<VfioUserSession>) -> Self {
        UpdateVfioUserMapping { session }
    }
}

impl LayoutChanged for UpdateVfioUserMapping {
    fn ram_added(&self, gpa: u64, pages: &ArcMemPages) -> mem::Result<()> {
        let Some((fd, offset)) = pages.fd() else {
            log::warn!("No fd for pages at gpa {gpa:#x}, skipping mapping");
            return Ok(());
        };
        let map = VfioUserDmaMap {
            argsz: size_of::<VfioUserDmaMap>() as u32,
            flags: VfioUserDmaMapFlag::READ | VfioUserDmaMapFlag::WRITE,
            offset,
            addr: gpa,
            size: pages.size(),
        };
        let ret = self.session.dma_map(&map, fd);
        ret.box_trace(mem::error::ChangeLayout)?;
        Ok(())
    }

    fn ram_removed(&self, gpa: u64, pages: &ArcMemPages) -> mem::Result<()> {
        if pages.fd().is_none() {
            log::warn!("No fd for pages at gpa {gpa:#x}, skipping unmapping");
            return Ok(());
        };
        let unmap = VfioUserDmaUnmap {
            argsz: size_of::<VfioUserDmaUnmap>() as u32,
            flags: 0,
            addr: gpa,
            size: pages.size(),
        };
        let ret = self.session.dma_unmap(&unmap);
        ret.box_trace(mem::error::ChangeLayout)?;
        Ok(())
    }

    fn dev_mem_added(
        &self,
        gpa: u64,
        pages: &ArcMemPages,
        _: Option<BorrowedFd>,
    ) -> mem::Result<()> {
        self.ram_added(gpa, pages)
    }

    fn dev_mem_removed(
        &self,
        gpa: u64,
        pages: &ArcMemPages,
        _: Option<BorrowedFd>,
    ) -> mem::Result<()> {
        self.ram_removed(gpa, pages)
    }
}

#[cfg(test)]
#[path = "device_test.rs"]
mod tests;
