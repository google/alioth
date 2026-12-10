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

use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};

use bitfield::bitfield;
use zerocopy::{FromBytes, IntoBytes};

use crate::consts;
use crate::mem::mapped::Ram;
use crate::virtio::queue::{DescChain, DescFlag, QueueReg, RingAddrs, VirtQueue};
use crate::virtio::{Result, error};

/// The maximum size of a packed virtqueue (VirtIO spec 1.4, Sec 2.8).
///
/// [`WrappedIndex`] has 15 bits for the offset into the ring.
const PACKED_QUEUE_SIZE_MAX: u16 = 1 << 15;

#[repr(C, align(16))]
#[derive(Debug, Default, FromBytes, IntoBytes)]
struct Desc {
    pub addr: u64,
    pub len: u32,
    pub id: u16,
    pub flag: AtomicU16,
}

bitfield! {
    #[derive(Copy, Clone, Default, PartialEq, Eq, Hash)]
    pub struct WrappedIndex(pub u16);
    impl Debug;
    pub u16, offset, set_offset : 14, 0;
    pub wrap_counter, set_warp_counter: 15;
}

impl WrappedIndex {
    const INIT: WrappedIndex = WrappedIndex(1 << 15);

    fn wrapping_add(&self, delta: u16, size: u16) -> WrappedIndex {
        let mut offset = self.offset() + delta;
        let mut wrap_counter = self.wrap_counter();
        if offset >= size {
            offset -= size;
            wrap_counter = !wrap_counter;
        }
        let mut r = WrappedIndex(offset);
        r.set_warp_counter(wrap_counter);
        r
    }

    fn wrapping_sub(&self, delta: u16, size: u16) -> WrappedIndex {
        let mut offset = self.offset();
        let mut wrap_counter = self.wrap_counter();
        if offset >= delta {
            offset -= delta;
        } else {
            offset += size - delta;
            wrap_counter = !wrap_counter;
        }
        let mut r = WrappedIndex(offset);
        r.set_warp_counter(wrap_counter);
        r
    }
}

consts! {
    struct EventFlag(u16) {
        ENABLE = 0;
        DISABLE = 1;
        DESC = 2;
    }
}

#[repr(C)]
struct DescEvent {
    index: AtomicU16,
    flag: AtomicU16,
}

#[derive(Debug)]
pub struct PackedQueue {
    size: u16,
    desc: *mut Desc,
    enable_event_idx: bool,
    notification: *mut DescEvent,
    interrupt: *mut DescEvent,
    /// The snapshot the pointers above point into.
    ram: Arc<Ram>,
}

impl PackedQueue {
    /// Creates the queue from its registers, or returns `None` if the queue
    /// is disabled.
    pub fn new(reg: &QueueReg, ram: &Arc<Ram>, event_idx: bool) -> Result<Option<PackedQueue>> {
        let Some(addrs) = RingAddrs::load(reg) else {
            return Ok(None);
        };
        <PackedQueue as VirtQueue>::new(&addrs, ram, event_idx).map(Some)
    }

    fn flag_is_avail(&self, flag: DescFlag, wrap_counter: bool) -> bool {
        flag.contains(DescFlag::AVAIL) == wrap_counter
            && flag.contains(DescFlag::USED) != wrap_counter
    }
}

impl VirtQueue for PackedQueue {
    type Index = WrappedIndex;

    const INIT_INDEX: WrappedIndex = WrappedIndex::INIT;
    // VirtIO spec 1.4, Sec 2.8.1: both driver and device ring wrap counters
    // are initialized to 1. For packed rings, vhost and vhost-user
    // SET_VRING_BASE encode the avail index in bits 0..16 and the used
    // index in bits 16..32, each laid out like `WrappedIndex`.
    const INIT_VHOST_BASE: u32 = (WrappedIndex::INIT.0 as u32) << 16 | WrappedIndex::INIT.0 as u32;

    fn new(addrs: &RingAddrs, ram: &Arc<Ram>, event_idx: bool) -> Result<Self> {
        let size = addrs.size;
        if size == 0 || size > PACKED_QUEUE_SIZE_MAX {
            return error::InvalidQueueSize { size }.fail();
        }
        let notification: *mut DescEvent = ram.get_ptr(addrs.device)?;
        Ok(PackedQueue {
            size,
            // The queue accesses descriptors up to the queue size, so the
            // whole ring must be in guest memory.
            desc: ram.get_array_ptr(addrs.desc, size as u64)?,
            enable_event_idx: event_idx,
            notification,
            interrupt: ram.get_ptr(addrs.driver)?,
            ram: ram.clone(),
        })
    }

    fn ram(&self) -> &Arc<Ram> {
        &self.ram
    }

    fn desc_avail(&self, index: WrappedIndex) -> bool {
        let flag =
            unsafe { &(*self.desc.offset(index.offset() as isize)).flag }.load(Ordering::Acquire);
        self.flag_is_avail(DescFlag::from_bits_retain(flag), index.wrap_counter())
    }

    fn get_avail<'m>(&self, index: Self::Index, ram: &'m Ram) -> Result<Option<DescChain<'m>>> {
        if !self.desc_avail(index) {
            return Ok(None);
        }
        let mut readable = Vec::new();
        let mut writeable = Vec::new();
        let mut delta = 0;
        let mut offset = index.offset();
        let id = loop {
            let desc = unsafe { self.desc.offset(offset as isize).read_volatile() };
            let flag = DescFlag::from_bits_retain(desc.flag.into_inner());
            if flag.contains(DescFlag::INDIRECT) {
                // An indirect descriptor cannot be in a list (VirtIO spec
                // 1.4, Sec 2.8.19).
                if delta > 0 || flag.contains(DescFlag::NEXT) {
                    return error::UnexpectedIndirectDesc.fail();
                }
                let num = desc.len as usize / size_of::<Desc>();
                // A driver cannot create a chain longer than allowed by the
                // device (VirtIO spec 1.4, Sec 2.8.19). Like a split queue,
                // allow up to the queue size.
                if num > self.size as usize {
                    return error::DescChainTooLong { size: self.size }.fail();
                }
                for i in 0..num {
                    let addr = desc.addr + (i * size_of::<Desc>()) as u64;
                    let desc: Desc = ram.read_t(addr)?;
                    let flag = DescFlag::from_bits_retain(desc.flag.into_inner());
                    if flag.contains(DescFlag::WRITE) {
                        writeable.push((desc.addr, desc.len as u64));
                    } else {
                        readable.push((desc.addr, desc.len as u64));
                    }
                }
            } else if flag.contains(DescFlag::WRITE) {
                writeable.push((desc.addr, desc.len as u64));
            } else {
                readable.push((desc.addr, desc.len as u64));
            }
            delta += 1;
            if !flag.contains(DescFlag::NEXT) {
                break desc.id;
            }
            // A chain takes consecutive descriptors, so it cannot be longer
            // than the ring. Stopping there also keeps the offset of the
            // next chain within the ring.
            if delta == self.size {
                return error::DescChainTooLong { size: self.size }.fail();
            }
            offset = (offset + 1) % self.size;
        };
        Ok(Some(DescChain {
            id,
            delta,
            readable: ram.translate_iov(&readable)?,
            writable: ram.translate_iov_mut(&writeable)?,
            ram,
        }))
    }

    fn set_used(&self, index: Self::Index, id: u16, len: u32) {
        let mut flag = DescFlag::empty();
        if index.wrap_counter() {
            flag |= DescFlag::USED | DescFlag::AVAIL;
        }
        if len > 0 {
            flag |= DescFlag::WRITE;
        }
        unsafe {
            let first = self.desc.offset(index.offset() as isize);
            (&raw mut (*first).id).write_volatile(id);
            (&raw mut (*first).len).write_volatile(len);
            (*first).flag.store(flag.bits(), Ordering::Release);
        }
    }

    fn enable_notification(&self, enabled: bool) {
        let flag = if enabled {
            EventFlag::ENABLE
        } else {
            EventFlag::DISABLE
        };
        unsafe { &*self.notification }
            .flag
            .store(flag.raw(), Ordering::Relaxed)
    }

    fn interrupt_enabled(&self, index: Self::Index, delta: u16) -> bool {
        let flag = EventFlag(unsafe { &*self.interrupt }.flag.load(Ordering::Acquire));
        if self.enable_event_idx && flag == EventFlag::DESC {
            if delta >= self.size {
                return true;
            }
            let event_index =
                WrappedIndex(unsafe { &*self.interrupt }.index.load(Ordering::Relaxed));
            let prev_used_index = index.wrapping_sub(delta, self.size);
            let base = prev_used_index.offset();
            let end = base + delta;
            let mut offset = event_index.offset();
            if event_index.wrap_counter() != prev_used_index.wrap_counter() {
                offset += self.size;
            }
            base <= offset && offset < end
        } else {
            flag == EventFlag::ENABLE
        }
    }

    fn index_add(&self, index: Self::Index, delta: u16) -> Self::Index {
        index.wrapping_add(delta, self.size)
    }
}

#[cfg(test)]
#[path = "packed_test.rs"]
mod tests;
