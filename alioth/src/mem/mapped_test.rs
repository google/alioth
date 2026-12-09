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

use std::io::{Read, Seek, SeekFrom, Write};
use std::mem::size_of;
use std::sync::Arc;

use assert_matches::assert_matches;
use libc::{MADV_DONTNEED, PROT_READ, PROT_WRITE};
use tempfile::tempfile;
use zerocopy::{FromBytes, Immutable, IntoBytes};

use super::{ArcMemPages, RamBus};
use crate::mem::Error;
use crate::sys;

#[derive(Debug, IntoBytes, FromBytes, Immutable, PartialEq, Eq)]
#[repr(C)]
struct MyStruct {
    data: [u32; 8],
}

const PAGE_SIZE: u64 = 1 << 12;

#[test]
fn test_ram_bus_read() {
    let bus = RamBus::new();
    let prot = PROT_READ | PROT_WRITE;
    let mem1 = ArcMemPages::from_anonymous(PAGE_SIZE as usize, Some(prot), None).unwrap();
    let mem2 = ArcMemPages::from_anonymous(PAGE_SIZE as usize, Some(prot), None).unwrap();

    if mem1.addr > mem2.addr {
        bus.update(|ram| ram.add(0x0, mem1)).unwrap();
        bus.update(|ram| ram.add(PAGE_SIZE, mem2)).unwrap();
    } else {
        bus.update(|ram| ram.add(0x0, mem2)).unwrap();
        bus.update(|ram| ram.add(PAGE_SIZE, mem1)).unwrap();
    }

    let data = MyStruct {
        data: [1, 2, 3, 4, 5, 6, 7, 8],
    };
    let data_size = size_of::<MyStruct>() as u64;
    for gpa in (PAGE_SIZE - data_size)..=PAGE_SIZE {
        bus.write_t(gpa, &data).unwrap();
        let r: MyStruct = bus.read_t(gpa).unwrap();
        assert_eq!(r, data)
    }
    let memory_end = PAGE_SIZE * 2;
    for gpa in (memory_end - data_size - 10)..=(memory_end - data_size) {
        bus.write_t(gpa, &data).unwrap();
        let r: MyStruct = bus.read_t(gpa).unwrap();
        assert_eq!(r, data)
    }
    for gpa in (memory_end - data_size + 1)..memory_end {
        assert_matches!(bus.write_t(gpa, &data), Err(_));
        assert_matches!(bus.read_t::<MyStruct>(gpa), Err(_));
    }

    let data: Vec<u8> = (0..64).collect();
    for gpa in (PAGE_SIZE - 64)..=PAGE_SIZE {
        bus.write_range(gpa, 64, &*data).unwrap();
        let mut buf = Vec::new();
        bus.read_range(gpa, 64, &mut buf).unwrap();
        assert_eq!(data, buf)
    }

    let guest_iov = [(0, 16), (PAGE_SIZE - 16, 32), (2 * PAGE_SIZE - 16, 16)];

    let ram = bus.load();
    let mut iov = ram.translate_iov_mut(&guest_iov).unwrap();
    assert_eq!(iov.len(), 4);
    assert_matches!((&*data).read_vectored(&mut iov), Ok(64));
    drop(iov);
    let iov = ram.translate_iov(&guest_iov).unwrap();
    assert_eq!(iov.len(), 4);
    let mut buf_read = Vec::new();
    assert_matches!(buf_read.write_vectored(&iov), Ok(64));
    assert_eq!(buf_read, data);
    drop(iov);
    drop(ram);
    bus.update(|ram| ram.remove(0x0)).unwrap();
}

#[test]
fn test_ram_bus_snapshot() {
    let bus = RamBus::new();
    let empty = bus.load();
    assert_eq!((bus.generation(), empty.generation()), (0, 0));

    // Holding a snapshot does not block updates.
    let mem = ArcMemPages::from_anonymous(PAGE_SIZE as usize, None, None).unwrap();
    bus.update(|ram| ram.add(0x0, mem.clone())).unwrap();
    assert_matches!(empty.read_t::<u32>(0x0), Err(_));
    let snapshot = bus.load();
    assert_eq!((bus.generation(), snapshot.generation()), (1, 1));
    snapshot.write_t(0x0, &0xdeadbeef_u32).unwrap();

    // A failed update publishes nothing.
    let ret = bus.update(|ram| {
        ram.add(PAGE_SIZE, mem.clone())?;
        ram.add(0x0, mem.clone())
    });
    assert_matches!(ret, Err(_));
    assert_matches!(bus.read_t::<u32>(PAGE_SIZE), Err(_));
    assert_eq!(bus.generation(), 1);

    // A removed slot stays accessible through older snapshots.
    bus.update(|ram| ram.remove(0x0)).unwrap();
    assert_eq!((bus.generation(), bus.load().generation()), (2, 2));
    assert_matches!(bus.read_t::<u32>(0x0), Err(_));
    assert_matches!(snapshot.read_t::<u32>(0x0), Ok(0xdeadbeef));
}

#[test]
fn test_ram_get_array_ptr() {
    let bus = RamBus::new();
    let prot = PROT_READ | PROT_WRITE;
    // Two adjacent guest pages, backed by separate host mappings.
    for gpa in [0, PAGE_SIZE] {
        let pages = ArcMemPages::from_anonymous(PAGE_SIZE as usize, Some(prot), None).unwrap();
        bus.update(|ram| ram.add(gpa, pages)).unwrap();
    }
    let ram = bus.load();

    let ptr = ram.get_array_ptr::<u64>(PAGE_SIZE - 16, 2).unwrap();
    assert_eq!(ptr, ram.get_ptr::<u64>(PAGE_SIZE - 16).unwrap());

    // The last element is in the other host mapping.
    assert_matches!(
        ram.get_array_ptr::<u64>(PAGE_SIZE - 8, 2),
        Err(Error::NotContinuous { addr, size: 16, .. }) if addr == PAGE_SIZE - 8
    );
    // The last element is beyond the end of guest memory.
    assert_matches!(
        ram.get_array_ptr::<u64>(2 * PAGE_SIZE - 8, 2),
        Err(Error::NotContinuous { .. })
    );
    assert_matches!(
        ram.get_array_ptr::<u64>(2 * PAGE_SIZE, 1),
        Err(Error::NotMapped { .. })
    );
    assert_matches!(
        ram.get_array_ptr::<u64>(0, u64::MAX),
        Err(Error::NotContinuous { .. })
    );

    // Pointers must be aligned for the type.
    assert_matches!(
        ram.get_array_ptr::<u64>(4, 2),
        Err(Error::NotAligned { align: 8, .. })
    );
    assert_matches!(
        ram.get_ptr::<u64>(4),
        Err(Error::NotAligned { align: 8, .. })
    );
}

#[test]
fn test_ram_get_slice_iter_and_overflow() {
    let bus = RamBus::new();
    let prot = PROT_READ | PROT_WRITE;
    for gpa in [0, PAGE_SIZE] {
        let pages = ArcMemPages::from_anonymous(PAGE_SIZE as usize, Some(prot), None).unwrap();
        bus.update(|ram| ram.add(gpa, pages)).unwrap();
    }
    let ram = bus.load();

    // Mutate via UnsafeCell slice and observe via read_t.
    let slice = ram.get_slice::<u64>(0x100, 2).unwrap();
    unsafe {
        *slice[0].get() = 0x1122_3344_5566_7788;
        *slice[1].get() = 0x8877_6655_4433_2211;
    }
    assert_eq!(ram.read_t::<u64>(0x100).unwrap(), 0x1122_3344_5566_7788);
    assert_eq!(ram.read_t::<u64>(0x108).unwrap(), 0x8877_6655_4433_2211);

    // Spanning adjacent host mappings, misaligned, unmapped, and length wrap overflow.
    assert_matches!(
        ram.get_slice::<u64>(PAGE_SIZE - 8, 2),
        Err(Error::NotContinuous { .. })
    );
    assert_matches!(
        ram.get_slice::<u64>(4, 2),
        Err(Error::NotAligned { align: 8, .. })
    );
    assert_matches!(
        ram.get_slice::<u64>(2 * PAGE_SIZE, 1),
        Err(Error::NotMapped { .. })
    );
    assert_matches!(
        ram.get_slice::<u8>(16, u64::MAX - 8),
        Err(Error::ExceedsLimit { addr: 16, .. })
    );

    // Double-ended iteration over Ram slots.
    let mut iter = ram.iter();
    assert_eq!(iter.next().map(|(g, _)| g), Some(0));
    assert_eq!(iter.next_back().map(|(g, _)| g), Some(PAGE_SIZE));
    assert!(iter.next().is_none());
}

#[test]
fn test_arc_mem_pages_file_memfd_and_madvise() {
    let page_size = sys::host_page_size();

    // File-backed mapping + sync persistence + error paths.
    let file = tempfile().unwrap();
    file.set_len(2 * page_size).unwrap();
    let file = Arc::new(file);
    let mut mapped = ArcMemPages::from_file(
        file.clone(),
        page_size as i64,
        page_size as usize,
        PROT_READ | PROT_WRITE,
    )
    .unwrap();
    assert_eq!(mapped.fd().map(|(_, off)| off), Some(page_size));
    mapped.as_slice_mut()[..4].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    mapped.sync().unwrap();

    let mut verify = [0u8; 4];
    let mut f_ref = file.as_ref();
    f_ref.seek(SeekFrom::Start(page_size)).unwrap();
    f_ref.read_exact(&mut verify).unwrap();
    assert_eq!(verify, [0xde, 0xad, 0xbe, 0xef]);

    assert_matches!(
        ArcMemPages::from_file(file.clone(), 0, 0, PROT_READ),
        Err(Error::System { .. })
    );
    assert_matches!(
        ArcMemPages::from_file(file, 1, page_size as usize, PROT_READ),
        Err(Error::System { .. })
    );
    assert_matches!(
        ArcMemPages::from_anonymous(0, None, None),
        Err(Error::System { .. })
    );

    #[cfg(target_os = "linux")]
    {
        let memfd = ArcMemPages::from_memfd(c"alioth-test", page_size as usize, None).unwrap();
        assert_eq!(memfd.fd().map(|(_, off)| off), Some(0));
        assert_matches!(
            ArcMemPages::from_memfd(c"alioth-zero", 0, None),
            Err(Error::System { .. })
        );
        let anon = ArcMemPages::from_anonymous(page_size as usize, None, None).unwrap();
        anon.madvise_hugepage().unwrap();
    }

    // Ram::madvise across two adjacent anonymous slots.
    let bus = RamBus::new();
    for gpa in [0, page_size] {
        let mut pages = ArcMemPages::from_anonymous(page_size as usize, None, None).unwrap();
        pages.as_slice_mut().fill(0xaa);
        bus.update(|ram| ram.add(gpa, pages)).unwrap();
    }
    let ram = bus.load();
    ram.madvise(0, 2 * page_size, MADV_DONTNEED).unwrap();
    #[cfg(target_os = "linux")]
    {
        assert_eq!(ram.read_t::<u64>(0).unwrap(), 0);
        assert_eq!(ram.read_t::<u64>(page_size).unwrap(), 0);
    }
    assert_matches!(
        ram.madvise(2 * page_size, page_size, MADV_DONTNEED),
        Err(Error::NotMapped { .. })
    );
    assert_matches!(ram.madvise(0, page_size, -1), Err(Error::System { .. }));
}
