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

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::iter::zip;
use std::mem::ManuallyDrop;
use std::sync::Arc;

use parking_lot::{Mutex, RwLock};

use crate::mem::emulated::{Action, Mmio};
use crate::pci::config::{BAR_IO, BAR_MEM64, BAR_PREFETCHABLE};
use crate::pci::{Bdf, Pci, Result};
use crate::{align_up, mem};

struct BarAlloc<'a> {
    bdf: Bdf,
    dev: &'a Arc<dyn Pci>,
    index: usize,
    is_mem64: bool,
    size: u64,
}

fn collect_bars(devices: &HashMap<Bdf, Option<Arc<dyn Pci>>>) -> [Vec<BarAlloc<'_>>; 5] {
    let mut bar_lists = [const { vec![] }; 5];
    for (bdf, dev) in devices.iter() {
        let Some(dev) = dev else {
            continue;
        };
        let config = dev.config();
        let header = config.get_header().data.read();
        let mut index = 0;
        while index < 6 {
            let bar_index = index;
            index += 1;
            let (val, mask) = header.get_bar(bar_index);
            let is_io = val & BAR_IO == BAR_IO;
            let is_mem64 = !is_io && val & BAR_MEM64 == BAR_MEM64;
            let mut mask = mask as u64;
            if is_mem64 {
                if bar_index + 1 >= 6 {
                    log::error!("{bdf}: BAR {bar_index} is 64-bit at the last BAR slot");
                    continue;
                }
                let (_, mask_hi) = header.get_bar(bar_index + 1);
                mask |= (mask_hi as u64) << 32;
                index += 1;
            }
            if mask == 0 {
                continue;
            }
            let is_prefetchable = val & BAR_PREFETCHABLE == BAR_PREFETCHABLE;
            let bar_list = if is_io {
                &mut bar_lists[0]
            } else if is_mem64 && is_prefetchable {
                &mut bar_lists[4]
            } else if is_mem64 {
                &mut bar_lists[3]
            } else if is_prefetchable {
                &mut bar_lists[2]
            } else {
                &mut bar_lists[1]
            };
            bar_list.push(BarAlloc {
                bdf: *bdf,
                dev,
                index: bar_index,
                is_mem64,
                size: mask.isolate_lowest_one(),
            });
        }
    }
    for bar_list in bar_lists.iter_mut() {
        bar_list.sort_by_key(|bar| (u64::MAX - bar.size, bar.bdf, bar.index));
    }
    bar_lists
}

fn place_bars(bar_list: &[BarAlloc<'_>], start: u64, end: u64) {
    if start >= end {
        for bar in bar_list {
            log::error!(
                "{}: cannot map BAR {} into address range {start:#x}..{end:#x}",
                bar.bdf,
                bar.index
            );
        }
        return;
    }

    // Free intervals [lo, hi), sorted ascending and non-overlapping.
    // Scanning lowest-first lets smaller BARs reuse alignment slack left ahead
    // of larger BARs instead of being pushed above them.
    let mut free = vec![(start, end)];
    for bar in bar_list {
        let align_shift = bar.size.trailing_zeros();
        let placed = free.iter().enumerate().find_map(|(idx, &(lo, hi))| {
            let aligned = align_up!(lo, align_shift);
            if aligned < lo {
                return None;
            }
            let next = aligned.checked_add(bar.size)?;
            (next <= hi).then_some((idx, aligned, next))
        });
        let Some((idx, aligned_addr, next_addr)) = placed else {
            log::error!(
                "{}: cannot map BAR {} into address range {start:#x}..{end:#x}",
                bar.bdf,
                bar.index
            );
            continue;
        };
        let (lo, hi) = free[idx];
        match (aligned_addr > lo, next_addr < hi) {
            (true, true) => {
                free[idx] = (lo, aligned_addr);
                free.insert(idx + 1, (next_addr, hi));
            }
            (true, false) => free[idx] = (lo, aligned_addr),
            (false, true) => free[idx] = (next_addr, hi),
            (false, false) => {
                free.remove(idx);
            }
        }
        let config = bar.dev.config();
        let mut header = config.get_header().data.write();
        header.set_bar(bar.index, aligned_addr as u32);
        if bar.is_mem64 {
            header.set_bar(bar.index + 1, (aligned_addr >> 32) as u32);
        }
    }
}

#[derive(Debug)]
#[must_use = "dropping a ReservedSlot releases the reserved BDF"]
pub struct ReservedSlot<'a> {
    segment: &'a PciSegment,
    bdf: Bdf,
}

impl ReservedSlot<'_> {
    pub fn bdf(&self) -> Bdf {
        self.bdf
    }

    pub fn insert(self, dev: Arc<dyn Pci>) {
        let this = ManuallyDrop::new(self);
        let prev = this.segment.devices.write().insert(this.bdf, Some(dev));
        debug_assert!(matches!(prev, Some(None)));
    }
}

impl Drop for ReservedSlot<'_> {
    fn drop(&mut self) {
        let prev = self.segment.devices.write().remove(&self.bdf);
        debug_assert!(matches!(prev, Some(None)));
    }
}

#[derive(Debug)]
pub struct PciSegment {
    devices: RwLock<HashMap<Bdf, Option<Arc<dyn Pci>>>>,
    next_bdf: Mutex<Bdf>,
}

impl PciSegment {
    pub fn new() -> Self {
        Self {
            devices: RwLock::new(HashMap::new()),
            next_bdf: Mutex::new(Bdf::from_fields(0, 0, 0)),
        }
    }

    pub fn max_bus(&self) -> Option<u8> {
        let devices = self.devices.read();
        devices
            .iter()
            .filter_map(|(bdf, dev)| dev.is_some().then_some(bdf.bus()))
            .max()
    }

    pub fn add(&self, bdf: Bdf, dev: Arc<dyn Pci>) -> Option<Arc<dyn Pci>> {
        match self.devices.write().entry(bdf) {
            Entry::Vacant(entry) => {
                entry.insert(Some(dev));
                None
            }
            Entry::Occupied(_) => Some(dev),
        }
    }

    pub fn reserve(&self, bdf: Option<Bdf>) -> Option<ReservedSlot<'_>> {
        match bdf {
            Some(bdf) => match self.devices.write().entry(bdf) {
                Entry::Vacant(entry) => {
                    entry.insert(None);
                    Some(ReservedSlot { segment: self, bdf })
                }
                Entry::Occupied(_) => None,
            },
            None => {
                let mut next_bdf = self.next_bdf.lock();
                let mut devices = self.devices.write();
                let init = *next_bdf;
                loop {
                    let bdf = *next_bdf;
                    *next_bdf = Bdf::from_bits(next_bdf.into_bits().wrapping_add(8));
                    if let Entry::Vacant(entry) = devices.entry(bdf) {
                        entry.insert(None);
                        break Some(ReservedSlot { segment: self, bdf });
                    }
                    if *next_bdf == init {
                        break None;
                    }
                }
            }
        }
    }

    /// Assigns addresses to all devices' base address registers.
    ///
    /// `compute_resources` receives the total size of all 64-bit
    /// non-prefetchable BARs on this segment (which pack with zero internal
    /// padding when placed largest-first at a base aligned to the largest BAR)
    /// and returns 5 `(start, end)` tuples corresponding to:
    ///
    /// - IO space,
    /// - 32-bit non-prefetchable memory space,
    /// - 32-bit prefetchable memory space,
    /// - 64-bit non-prefetchable memory space,
    /// - 64-bit prefetchable memory space,
    ///
    /// respectively.
    pub fn assign_resources<E>(
        &self,
        compute_resources: impl FnOnce(u64) -> Result<[(u64, u64); 5], E>,
    ) -> Result<[(u64, u64); 5], E> {
        let devices = self.devices.read();
        let bar_lists = collect_bars(&devices);
        let non_pref_64 = bar_lists[3]
            .iter()
            .fold(0u64, |acc, bar| acc.saturating_add(bar.size));
        let resources = compute_resources(non_pref_64)?;
        for (bar_list, (start, end)) in zip(bar_lists, resources) {
            place_bars(&bar_list, start, end);
        }
        Ok(resources)
    }

    pub fn reset(&self) -> Result<()> {
        let devices = self.devices.read();
        for dev in devices.values().flatten() {
            dev.reset()?;
            dev.config().reset()?;
        }
        Ok(())
    }
}

impl Default for PciSegment {
    fn default() -> Self {
        Self::new()
    }
}

impl Mmio for PciSegment {
    fn size(&self) -> u64 {
        // 256 MiB: 256 buses, 32 devices, 8 functions
        256 * 32 * 8 * 4096
    }

    fn read(&self, offset: u64, size: u8) -> Result<u64, mem::Error> {
        let bdf = Bdf::from_bits((offset >> 12) as u16);
        let devices = self.devices.read();
        if let Some(Some(dev)) = devices.get(&bdf) {
            dev.config().read(offset & 0xfff, size)
        } else {
            Ok(u64::MAX)
        }
    }

    fn write(&self, offset: u64, size: u8, val: u64) -> mem::Result<Action> {
        let bdf = Bdf::from_bits((offset >> 12) as u16);
        let devices = self.devices.read();
        if let Some(Some(dev)) = devices.get(&bdf) {
            dev.config().write(offset & 0xfff, size, val)
        } else {
            Ok(Action::None)
        }
    }
}

#[cfg(test)]
#[path = "segment_test.rs"]
mod tests;
