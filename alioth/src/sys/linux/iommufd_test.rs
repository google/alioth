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

use std::mem::{align_of, offset_of, size_of};

use super::*;

const _: () = assert!(size_of::<IommuHwptArmSmmuv3>() == 16);
const _: () = assert!(align_of::<IommuHwptArmSmmuv3>() == 8);

const _: () = assert!(size_of::<IommuHwptAlloc>() == 48);
const _: () = assert!(align_of::<IommuHwptAlloc>() == 8);
const _: () = assert!(offset_of!(IommuHwptAlloc, out_hwpt_id) == 16);
const _: () = assert!(offset_of!(IommuHwptAlloc, data_uptr) == 32);
const _: () = assert!(offset_of!(IommuHwptAlloc, fault_id) == 40);

const _: () = assert!(size_of::<IommuHwInfoArmSmmuv3>() == 40);
const _: () = assert!(offset_of!(IommuHwInfoArmSmmuv3, idr) == 8);
const _: () = assert!(offset_of!(IommuHwInfoArmSmmuv3, iidr) == 32);
const _: () = assert!(offset_of!(IommuHwInfoArmSmmuv3, aidr) == 36);

const _: () = assert!(size_of::<IommuHwInfoTegra241Cmdqv>() == 8);
const _: () = assert!(offset_of!(IommuHwInfoTegra241Cmdqv, version) == 4);
const _: () = assert!(offset_of!(IommuHwInfoTegra241Cmdqv, log2vcmdqs) == 5);
const _: () = assert!(offset_of!(IommuHwInfoTegra241Cmdqv, log2vsids) == 6);

const _: () = assert!(size_of::<IommuHwInfo>() == 40);
const _: () = assert!(align_of::<IommuHwInfo>() == 8);
const _: () = assert!(offset_of!(IommuHwInfo, data_uptr) == 16);
const _: () = assert!(offset_of!(IommuHwInfo, data_type) == 24);
const _: () = assert!(offset_of!(IommuHwInfo, out_max_pasid_log2) == 28);
const _: () = assert!(offset_of!(IommuHwInfo, out_capabilities) == 32);

const _: () = assert!(size_of::<IommuViommuArmSmmuv3Invalidate>() == 16);
const _: () = assert!(size_of::<IommuHwptInvalidate>() == 32);
const _: () = assert!(offset_of!(IommuHwptInvalidate, data_uptr) == 8);
const _: () = assert!(offset_of!(IommuHwptInvalidate, data_type) == 16);
const _: () = assert!(offset_of!(IommuHwptInvalidate, entry_num) == 24);

const _: () = assert!(size_of::<IommuViommuTegra241Cmdqv>() == 16);
const _: () = assert!(size_of::<IommuViommuAlloc>() == 40);
const _: () = assert!(offset_of!(IommuViommuAlloc, out_viommu_id) == 20);
const _: () = assert!(offset_of!(IommuViommuAlloc, data_uptr) == 32);

const _: () = assert!(size_of::<IommuVdeviceAlloc>() == 24);
const _: () = assert!(offset_of!(IommuVdeviceAlloc, out_vdevice_id) == 12);
const _: () = assert!(offset_of!(IommuVdeviceAlloc, virt_id) == 16);

const _: () = assert!(size_of::<IommufdVeventHeader>() == 8);
const _: () = assert!(size_of::<IommuVeventArmSmmuv3>() == 32);
const _: () = assert!(size_of::<IommuVeventTegra241Cmdqv>() == 16);
const _: () = assert!(size_of::<IommuVeventqAlloc>() == 32);
const _: () = assert!(offset_of!(IommuVeventqAlloc, out_veventq_id) == 20);
const _: () = assert!(offset_of!(IommuVeventqAlloc, out_veventq_fd) == 24);

const _: () = assert!(size_of::<IommuHwQueueAlloc>() == 40);
const _: () = assert!(offset_of!(IommuHwQueueAlloc, out_hw_queue_id) == 20);
const _: () = assert!(offset_of!(IommuHwQueueAlloc, nesting_parent_iova) == 24);
const _: () = assert!(offset_of!(IommuHwQueueAlloc, length) == 32);
