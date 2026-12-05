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

use std::collections::HashSet;
use std::fs::File;
use std::mem::size_of;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::path::Path;
use std::sync::Arc;

use parking_lot::Mutex;
use snafu::ResultExt;

use crate::errors::BoxTrace;
use crate::mem::mapped::ArcMemPages;
use crate::mem::{self, LayoutChanged};
use crate::sys::iommufd::{IommuIoasMapFile, iommu_ioas_map_file};
use crate::sys::vfio::{
    IommuDestroy, IommuIoasAlloc, IommuIoasMap, IommuIoasMapFlag, IommuIoasUnmap, iommu_destroy,
    iommu_ioas_alloc, iommu_ioas_map, iommu_ioas_unmap,
};
use crate::vfio::{Result, error};

#[derive(Debug)]
pub struct Iommu {
    pub(super) fd: File,
}

impl Iommu {
    pub fn new(path: impl AsRef<Path>) -> Result<Self> {
        let fd = File::open(&path).context(error::AccessDevice {
            path: path.as_ref(),
        })?;
        Ok(Iommu { fd })
    }
}

#[derive(Debug)]
pub struct Ioas {
    pub(super) iommu: Arc<Iommu>,
    pub(super) id: u32,
}

impl Drop for Ioas {
    fn drop(&mut self) {
        if let Err(e) = self.reset() {
            log::error!("Removing mappings from ioas id {:#x}: {e}", self.id)
        }
        let destroy = IommuDestroy {
            size: size_of::<IommuDestroy>() as u32,
            id: self.id,
        };
        let ret = unsafe { iommu_destroy(&self.iommu.fd, &destroy) };
        if let Err(e) = ret {
            log::error!("Destroying ioas id {:#x}: {e}", self.id)
        }
    }
}

impl Ioas {
    pub fn alloc_on(iommu: Arc<Iommu>) -> Result<Self> {
        let mut alloc: IommuIoasAlloc = IommuIoasAlloc {
            size: size_of::<IommuIoasAlloc>() as u32,
            ..Default::default()
        };
        unsafe { iommu_ioas_alloc(&iommu.fd, &mut alloc) }?;
        Ok(Ioas {
            iommu,
            id: alloc.out_ioas_id,
        })
    }

    pub fn map(&self, user_va: usize, iova: u64, len: u64) -> Result<()> {
        let flags =
            IommuIoasMapFlag::READABLE | IommuIoasMapFlag::WRITEABLE | IommuIoasMapFlag::FIXED_IOVA;
        let ioas_map = IommuIoasMap {
            size: size_of::<IommuIoasMap>() as u32,
            flags,
            ioas_id: self.id,
            user_va: user_va as u64,
            length: len,
            iova,
            ..Default::default()
        };
        unsafe { iommu_ioas_map(&self.iommu.fd, &ioas_map) }?;
        log::debug!(
            "ioas-{}-{}: mapped: {iova:#018x} -> {user_va:#018x}, size = {len:#x}",
            self.iommu.fd.as_raw_fd(),
            self.id
        );
        Ok(())
    }

    pub fn map_file(&self, fd: BorrowedFd, start: u64, iova: u64, len: u64) -> Result<()> {
        let ioas_map_file = IommuIoasMapFile {
            size: size_of::<IommuIoasMapFile>() as u32,
            flags: IommuIoasMapFlag::READABLE
                | IommuIoasMapFlag::WRITEABLE
                | IommuIoasMapFlag::FIXED_IOVA,
            ioas_id: self.id,
            fd: fd.as_raw_fd(),
            start,
            length: len,
            iova,
        };
        unsafe { iommu_ioas_map_file(&self.iommu.fd, &ioas_map_file) }?;
        log::debug!(
            "ioas-{}-{}: mapped file: {iova:#018x} -> fd = {}, offset = {start:#x}, size = {len:#x}",
            self.iommu.fd.as_raw_fd(),
            self.id,
            fd.as_raw_fd(),
        );
        Ok(())
    }

    pub fn unmap(&self, iova: u64, len: u64) -> Result<()> {
        let ioas_unmap = IommuIoasUnmap {
            size: size_of::<IommuIoasUnmap>() as u32,
            ioas_id: self.id,
            iova,
            length: len,
        };
        unsafe { iommu_ioas_unmap(&self.iommu.fd, &ioas_unmap) }?;
        log::debug!(
            "ioas-{}-{}: unmapped: {iova:#018x}, size = {len:#x}",
            self.iommu.fd.as_raw_fd(),
            self.id,
        );
        Ok(())
    }

    pub fn reset(&self) -> Result<()> {
        self.unmap(0, u64::MAX)
    }
}

#[derive(Debug)]
pub struct UpdateIommuIoas {
    ioas: Arc<Ioas>,
    dev_mem_gpas: Mutex<HashSet<u64>>,
}

impl UpdateIommuIoas {
    pub fn new(ioas: Arc<Ioas>) -> Self {
        UpdateIommuIoas {
            ioas,
            dev_mem_gpas: Mutex::new(HashSet::new()),
        }
    }
}

impl LayoutChanged for UpdateIommuIoas {
    fn ram_added(&self, gpa: u64, pages: &ArcMemPages) -> mem::Result<()> {
        let ret = self.ioas.map(pages.addr(), gpa, pages.size());
        ret.box_trace(mem::error::ChangeLayout)?;
        Ok(())
    }

    fn ram_removed(&self, gpa: u64, pages: &ArcMemPages) -> mem::Result<()> {
        let ret = self.ioas.unmap(gpa, pages.size());
        ret.box_trace(mem::error::ChangeLayout)?;
        Ok(())
    }

    fn dev_mem_added(
        &self,
        gpa: u64,
        pages: &ArcMemPages,
        dma_buf: Option<BorrowedFd>,
    ) -> mem::Result<()> {
        let res = if let Some(fd) = dma_buf {
            self.ioas.map_file(fd, 0, gpa, pages.size())
        } else {
            self.ioas.map(pages.addr(), gpa, pages.size())
        };
        match res {
            Ok(()) => {
                self.dev_mem_gpas.lock().insert(gpa);
            }
            Err(e) => {
                log::warn!(
                    "ioas-{}-{}: failed to map device memory at {gpa:#x} (size={:#x}): {e:?}",
                    self.ioas.iommu.fd.as_raw_fd(),
                    self.ioas.id,
                    pages.size(),
                );
            }
        }
        Ok(())
    }

    fn dev_mem_removed(
        &self,
        gpa: u64,
        pages: &ArcMemPages,
        _: Option<BorrowedFd>,
    ) -> mem::Result<()> {
        if !self.dev_mem_gpas.lock().remove(&gpa) {
            return Ok(());
        }
        self.ioas
            .unmap(gpa, pages.size())
            .box_trace(mem::error::ChangeLayout)
    }
}

#[cfg(test)]
#[path = "iommu_test.rs"]
mod tests;
