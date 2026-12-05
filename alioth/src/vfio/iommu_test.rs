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

use std::os::fd::AsFd;
use std::sync::Arc;

use assert_matches::assert_matches;

use crate::mem::LayoutChanged;
use crate::mem::mapped::ArcMemPages;
use crate::vfio::iommu::{Ioas, Iommu, UpdateIommuIoas};

#[test]
fn test_update_iommu_ioas_dev_mem_failure_is_non_fatal() {
    let tmp_file = tempfile::NamedTempFile::new().unwrap();
    let iommu = Arc::new(Iommu::new(tmp_file.path()).unwrap());
    let ioas = Arc::new(Ioas { iommu, id: 1 });
    let updater = UpdateIommuIoas::new(ioas);
    let pages = ArcMemPages::from_anonymous(0x1000, None, None).unwrap();

    // ioctl on a regular file fails with ENOTTY; dev_mem_added logs a warning
    // and succeeds without recording the GPA, so dev_mem_removed skips unmap.
    assert_matches!(updater.dev_mem_added(0x1_0000_0000, &pages, None), Ok(()));
    assert_matches!(updater.dev_mem_removed(0x1_0000_0000, &pages, None), Ok(()));

    let dma_buf = tempfile::tempfile().unwrap();
    assert_matches!(
        updater.dev_mem_added(0x2_0000_0000, &pages, Some(dma_buf.as_fd())),
        Ok(())
    );
    assert_matches!(
        updater.dev_mem_removed(0x2_0000_0000, &pages, Some(dma_buf.as_fd())),
        Ok(())
    );
}
