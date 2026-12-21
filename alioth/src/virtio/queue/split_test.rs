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

use std::collections::HashMap;
use std::mem::size_of;
use std::sync::atomic::Ordering;

use assert_matches::assert_matches;
use rstest::rstest;
use zerocopy::IntoBytes;

use crate::mem;
use crate::virtio::Error;
use crate::virtio::queue::VirtQueue;
use crate::virtio::queue::split::{AvailHeader, Desc, DescFlag, SplitQueue, UsedElem, UsedHeader};
use crate::virtio::queue::tests::{GuestQueue, UsedDesc, VirtQueueGuest};
use crate::virtio::tests::{DATA_ADDR, MEM_SIZE, QUEUE_SIZE, fixture_queues, fixture_ram_bus};

impl VirtQueueGuest for SplitQueue {
    fn add_desc(
        &mut self,
        index: u16,
        ids: &[u16],
        readable: &[(u64, u32)],
        writable: &[(u64, u32)],
    ) -> u16 {
        let writable_count = writable.len();
        let ids_r = ids.iter().rev();
        let mut last_id = 0;
        for (i, ((addr, len), id)) in readable.iter().chain(writable).rev().zip(ids_r).enumerate() {
            let mut flag = DescFlag::empty();
            if i > 0 {
                flag |= DescFlag::NEXT;
            }
            if i < writable_count {
                flag |= DescFlag::WRITE;
            }
            let desc = Desc {
                addr: *addr,
                len: *len,
                flag: flag.bits(),
                next: last_id,
            };
            *unsafe { &mut *self.desc.offset(*id as isize) } = desc;
            last_id = *id;
        }
        let avail_idx = self.avail_index();
        assert_eq!(index, avail_idx);
        *unsafe { &mut *self.avail_ring.offset((avail_idx % self.size) as isize) } = last_id;
        unsafe { &*self.avail_hdr }
            .idx
            .store(avail_idx.wrapping_add(1), Ordering::Release);
        1
    }

    fn get_used(&mut self, index: u16, _: &HashMap<u16, Vec<u16>>) -> Option<UsedDesc> {
        let used_idx = unsafe { &*self.used_hdr }.idx.load(Ordering::Acquire);
        let delta = used_idx.wrapping_sub(index);
        if delta == 0 || delta > self.size {
            return None;
        }
        let desc = unsafe { &mut *self.used_ring.offset((index % self.size) as isize) };
        let id = desc.id as u16;
        let len = desc.len;
        Some(UsedDesc { id, len, delta: 1 })
    }

    fn notification_enabled(&self) -> bool {
        match self.avail_event {
            Some(avail_event) => {
                unsafe { &*avail_event }.load(Ordering::Relaxed) == self.avail_index()
            }
            None => unsafe { &*self.used_hdr }.flags.load(Ordering::Relaxed) == 0,
        }
    }

    fn enable_interrupt(&mut self, enabled: bool, index: Self::Index) {
        if let Some(used_event) = self.used_event {
            let idx = if enabled {
                index
            } else {
                index.wrapping_sub(1)
            };
            unsafe { &*used_event }.store(idx, Ordering::Relaxed);
        } else {
            unsafe { &*self.avail_hdr }
                .flags
                .store(!enabled as u16, Ordering::Relaxed)
        }
    }
}

#[test]
fn disabled_queue() {
    let ram_bus = fixture_ram_bus();
    let queues = fixture_queues(1);
    let ram = ram_bus.load();
    let reg = &queues[0];
    reg.enabled.store(false, Ordering::Relaxed);
    let split_queue = SplitQueue::new(reg, &ram, false);
    assert_matches!(split_queue, Ok(None));
}

#[test]
fn invalid_queue_size() {
    let ram_bus = fixture_ram_bus();
    let queues = fixture_queues(1);
    let ram = ram_bus.load();
    let reg = &queues[0];

    reg.size.store(0, Ordering::Relaxed);
    let split_queue = SplitQueue::new(reg, &ram, false);
    assert_matches!(split_queue, Err(Error::InvalidQueueSize { size: 0, .. }));

    reg.size.store(3, Ordering::Relaxed);
    let split_queue = SplitQueue::new(reg, &ram, false);
    assert_matches!(split_queue, Err(Error::InvalidQueueSize { size: 3, .. }));
}

#[derive(Debug, Clone, Copy)]
enum Ring {
    Desc,
    Avail,
    Used,
}

#[rstest]
#[case(Ring::Desc, QUEUE_SIZE, true)]
#[case(Ring::Desc, QUEUE_SIZE - 1, false)]
#[case(Ring::Desc, 1, false)]
#[case(Ring::Avail, QUEUE_SIZE, true)]
#[case(Ring::Avail, QUEUE_SIZE - 1, false)]
#[case(Ring::Avail, 1, false)]
#[case(Ring::Used, QUEUE_SIZE, true)]
#[case(Ring::Used, QUEUE_SIZE - 1, false)]
#[case(Ring::Used, 1, false)]
fn ring_at_end_of_memory(#[case] ring: Ring, #[case] entries: u16, #[case] valid: bool) {
    let ram_bus = fixture_ram_bus();
    let queues = fixture_queues(1);
    let ram = ram_bus.load();
    let reg = &queues[0];

    // Place the ring so that only its first `entries` entries are in guest
    // memory.
    let end = MEM_SIZE as u64;
    let entries = entries as u64;
    let (field, gpa) = match ring {
        Ring::Desc => (&reg.desc, end - entries * size_of::<Desc>() as u64),
        Ring::Avail => {
            let ring_size = entries * size_of::<u16>() as u64;
            (
                &reg.driver,
                end - ring_size - size_of::<AvailHeader>() as u64,
            )
        }
        Ring::Used => {
            let ring_size = entries * size_of::<UsedElem>() as u64;
            (
                &reg.device,
                end - ring_size - size_of::<UsedHeader>() as u64,
            )
        }
    };
    field.store(gpa, Ordering::Relaxed);

    let split_queue = SplitQueue::new(reg, &ram, false);
    if valid {
        assert_matches!(split_queue, Ok(Some(_)));
    } else {
        assert_matches!(
            split_queue,
            Err(Error::Memory { source, .. }) if matches!(*source, mem::Error::NotContinuous { .. })
        );
    }
}

#[test]
fn enabled_queue() {
    let ram_bus = fixture_ram_bus();
    let queues = fixture_queues(1);
    let ram = ram_bus.load();
    let reg = &queues[0];
    let q = SplitQueue::new(reg, &ram, false).unwrap().unwrap();
    let mut guest_q = GuestQueue::split(reg, &ram);

    let str_0 = "Hello, World!";
    let str_1 = "Goodbye, World!";
    let str_2 = "Bose-Einstein condensate";
    let addr_0 = DATA_ADDR;
    let addr_1 = addr_0 + str_0.len() as u64;
    let addr_2 = addr_1 + str_1.len() as u64;
    ram.write(addr_0, str_0.as_bytes()).unwrap();
    ram.write(addr_1, str_1.as_bytes()).unwrap();

    let id = guest_q.add_desc(
        &[(addr_0, str_0.len() as u32), (addr_1, str_1.len() as u32)],
        &[],
    );
    assert_eq!(q.avail_index(), 1);
    assert!(q.desc_avail(0));
    let chain = q.get_avail(0, &ram).unwrap().unwrap();
    assert_eq!(chain.id, 0);
    assert_eq!(&*chain.readable[0], str_0.as_bytes());
    assert_eq!(&*chain.readable[1], str_1.as_bytes());
    assert_eq!(chain.writable.len(), 0);
    assert!(guest_q.get_used().is_none());
    q.set_used(0, chain.id, 0);
    assert!(!q.desc_avail(1));
    let used = guest_q.get_used().unwrap();
    assert_eq!(used.id, id);
    assert_eq!(used.delta, 1);
    assert_eq!(used.len, 0);

    let id = guest_q.add_desc(&[], &[(addr_2, str_2.len() as u32)]);
    let mut chain = q.get_avail(1, &ram).unwrap().unwrap();
    assert_eq!(chain.id, 2);
    assert_eq!(chain.readable.len(), 0);
    let buffer = chain.writable[0].as_mut();
    buffer.copy_from_slice(str_2.as_bytes());
    assert!(guest_q.get_used().is_none());
    q.set_used(1, chain.id, str_2.len() as u32);
    let mut b = vec![0u8; str_2.len()];
    ram.read(addr_2, b.as_mut()).unwrap();
    assert_eq!(&b, str_2.as_bytes());
    let used = guest_q.get_used().unwrap();
    assert_eq!(used.id, id);
    assert_eq!(used.delta, 1);
    assert_eq!(used.len, str_2.len() as u32);
    assert!(guest_q.get_used().is_none());
}

#[test]
fn event_idx_enabled() {
    let ram_bus = fixture_ram_bus();
    let queues = fixture_queues(1);
    let ram = ram_bus.load();
    let reg = &queues[0];
    let q = SplitQueue::new(reg, &ram, true).unwrap().unwrap();
    unsafe { &*q.used_event.unwrap() }.store(1, Ordering::Release);
    assert_eq!(q.used_event(), Some(1));

    assert!(q.set_avail_event(|event| event.store(12, Ordering::Relaxed)));
    assert_eq!(
        unsafe { &*q.avail_event.unwrap() }.load(Ordering::Acquire),
        12
    );
}

const TABLE_ADDR: u64 = DATA_ADDR + 0x1000;

fn desc(addr: u64, len: u32, flag: DescFlag, next: u16) -> Desc {
    Desc {
        addr,
        len,
        flag: flag.bits(),
        next,
    }
}

/// Places `descs` at the start of the descriptor table and makes the chain
/// starting at descriptor 0 available.
fn add_chain(q: &SplitQueue, descs: &[Desc]) {
    for (id, desc) in descs.iter().enumerate() {
        *unsafe { &mut *q.desc.add(id) } = *desc;
    }
    *unsafe { &mut *q.avail_ring } = 0;
    unsafe { &*q.avail_hdr }.idx.store(1, Ordering::Release);
}

#[rstest]
#[case::with_next(DescFlag::INDIRECT | DescFlag::NEXT, DescFlag::empty())]
#[case::in_indirect_table(DescFlag::INDIRECT, DescFlag::INDIRECT)]
fn unexpected_indirect_desc(#[case] flag: DescFlag, #[case] table_flag: DescFlag) {
    let ram_bus = fixture_ram_bus();
    let queues = fixture_queues(1);
    let ram = ram_bus.load();
    let q = SplitQueue::new(&queues[0], &ram, false).unwrap().unwrap();

    let table = [desc(DATA_ADDR, 1, table_flag, 0)];
    ram.write_t(TABLE_ADDR, &table).unwrap();
    add_chain(
        &q,
        &[
            desc(TABLE_ADDR, size_of_val(&table) as u32, flag, 1),
            desc(DATA_ADDR, 1, DescFlag::empty(), 0),
        ],
    );
    assert_matches!(
        q.get_avail(0, &ram),
        Err(Error::UnexpectedIndirectDesc { .. })
    );
}

/// Returns `n` readable descriptors linked in order.
fn linked_descs(n: u16) -> Vec<Desc> {
    (0..n)
        .map(|id| {
            let flag = if id + 1 < n {
                DescFlag::NEXT
            } else {
                DescFlag::empty()
            };
            desc(DATA_ADDR, 1, flag, id + 1)
        })
        .collect()
}

#[test]
fn indirect_chain() {
    let ram_bus = fixture_ram_bus();
    let queues = fixture_queues(1);
    let ram = ram_bus.load();
    let q = SplitQueue::new(&queues[0], &ram, false).unwrap().unwrap();

    ram.write(DATA_ADDR, b"abcdefg").unwrap();
    // A readable descriptor in the descriptor table, followed by an
    // indirect table of a readable and a writable descriptor.
    let table = [
        desc(DATA_ADDR + 1, 2, DescFlag::NEXT, 1),
        desc(DATA_ADDR + 3, 4, DescFlag::WRITE, 0),
    ];
    ram.write_t(TABLE_ADDR, &table).unwrap();
    add_chain(
        &q,
        &[
            desc(DATA_ADDR, 1, DescFlag::NEXT, 1),
            desc(
                TABLE_ADDR,
                size_of_val(&table) as u32,
                DescFlag::INDIRECT,
                0,
            ),
        ],
    );
    let chain = q.get_avail(0, &ram).unwrap().unwrap();
    assert_eq!(chain.id, 0);
    assert_eq!(chain.readable.len(), 2);
    assert_eq!(&*chain.readable[0], b"a");
    assert_eq!(&*chain.readable[1], b"bc");
    assert_eq!(chain.writable.len(), 1);
    assert_eq!(&*chain.writable[0], b"defg");
}

#[rstest]
#[case(4, 0, true)]
#[case(2, 2, true)]
#[case(0, 4, true)]
#[case(2, 3, false)]
#[case(0, 5, false)]
fn chain_len(#[case] direct: u16, #[case] indirect: u16, #[case] valid: bool) {
    let ram_bus = fixture_ram_bus();
    let queues = fixture_queues(1);
    let ram = ram_bus.load();
    let reg = &queues[0];
    reg.size.store(4, Ordering::Relaxed);
    let q = SplitQueue::new(reg, &ram, false).unwrap().unwrap();

    // `direct` descriptors in the descriptor table, followed by an indirect
    // descriptor referring to a table of `indirect` descriptors.
    let mut descs = linked_descs(direct + (indirect > 0) as u16);
    if indirect > 0 {
        let table = linked_descs(indirect);
        ram.write(TABLE_ADDR, table.as_bytes()).unwrap();
        let len = (table.len() * size_of::<Desc>()) as u32;
        *descs.last_mut().unwrap() = desc(TABLE_ADDR, len, DescFlag::INDIRECT, 0);
    }
    add_chain(&q, &descs);

    let chain = q.get_avail(0, &ram);
    if valid {
        let len = (direct + indirect) as usize;
        assert_matches!(chain, Ok(Some(c)) if c.readable.len() == len);
    } else {
        assert_matches!(chain, Err(Error::DescChainTooLong { size: 4, .. }));
    }
}

#[rstest]
#[case::in_desc_table(false)]
#[case::in_indirect_table(true)]
fn chain_with_loop(#[case] indirect: bool) {
    let ram_bus = fixture_ram_bus();
    let queues = fixture_queues(1);
    let ram = ram_bus.load();
    let q = SplitQueue::new(&queues[0], &ram, false).unwrap().unwrap();

    // Descriptors 0 and 1 link to each other, so the chain never ends.
    let descs = [
        desc(DATA_ADDR, 1, DescFlag::NEXT, 1),
        desc(DATA_ADDR, 1, DescFlag::NEXT, 0),
    ];
    if indirect {
        ram.write_t(TABLE_ADDR, &descs).unwrap();
        let len = size_of_val(&descs) as u32;
        add_chain(&q, &[desc(TABLE_ADDR, len, DescFlag::INDIRECT, 0)]);
    } else {
        add_chain(&q, &descs);
    }
    assert_matches!(
        q.get_avail(0, &ram),
        Err(Error::DescChainTooLong {
            size: QUEUE_SIZE,
            ..
        })
    );
}

#[test]
fn desc_out_of_indirect_table() {
    let ram_bus = fixture_ram_bus();
    let queues = fixture_queues(1);
    let ram = ram_bus.load();
    let q = SplitQueue::new(&queues[0], &ram, false).unwrap().unwrap();

    // The indirect table has only descriptor 0, which links to descriptor 1.
    let table = linked_descs(2);
    ram.write(TABLE_ADDR, table.as_bytes()).unwrap();
    let len = size_of::<Desc>() as u32;
    add_chain(&q, &[desc(TABLE_ADDR, len, DescFlag::INDIRECT, 0)]);
    assert_matches!(
        q.get_avail(0, &ram),
        Err(Error::InvalidDescriptor { id: 1, .. })
    );
}

#[rstest]
#[case::empty(0, 0, false)]
#[case::empty_at_max(u16::MAX, u16::MAX, false)]
#[case::one_entry(0, 1, true)]
#[case::full_ring(0, 4, true)]
#[case::wrap_one(u16::MAX, 0, true)]
#[case::wrap_full(u16::MAX - 1, 2, true)]
#[case::overflow_no_wrap(0, 5, false)]
#[case::overflow_max(0, u16::MAX, false)]
#[case::overflow_wrap(u16::MAX - 1, 3, false)]
#[case::behind(10, 9, false)]
fn avail_index_window(#[case] index: u16, #[case] avail: u16, #[case] expected: bool) {
    let ram_bus = fixture_ram_bus();
    let queues = fixture_queues(1);
    let ram = ram_bus.load();
    let reg = &queues[0];
    reg.size.store(4, Ordering::Relaxed);
    let q = SplitQueue::new(reg, &ram, false).unwrap().unwrap();

    *unsafe { &mut *q.desc } = desc(DATA_ADDR, 1, DescFlag::empty(), 0);
    for slot in 0..4 {
        *unsafe { &mut *q.avail_ring.add(slot) } = 0;
    }
    unsafe { &*q.avail_hdr }.idx.store(avail, Ordering::Release);

    assert_eq!(q.desc_avail(index), expected);
    if expected {
        assert_matches!(q.get_avail(index, &ram), Ok(Some(c)) if c.id == 0);
    } else {
        assert_matches!(q.get_avail(index, &ram), Ok(None));
    }
}
