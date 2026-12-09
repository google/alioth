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

use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use assert_matches::assert_matches;
use flume::Receiver;
use libc::{_SC_PAGESIZE, PROT_NONE, sysconf};
use rstest::rstest;
use tempfile::TempDir;
use zerocopy::{FromBytes, IntoBytes};

use crate::fuse::bindings::{
    FUSE_KERNEL_MINOR_VERSION, FUSE_KERNEL_VERSION, FUSE_ROOT_ID, FuseAttrOut, FuseCreateIn,
    FuseCreateOut, FuseEntryOut, FuseFlushIn, FuseForgetIn, FuseGetattrIn, FuseInHeader,
    FuseInitIn, FuseInitOut, FuseIoctlIn, FuseOpcode, FuseOpenIn, FuseOpenOut, FuseOutHeader,
    FusePollIn, FuseReadIn, FuseReleaseIn, FuseRemovemappingIn, FuseRemovemappingOne,
    FuseRename2In, FuseRenameIn, FuseSetupmappingFlag, FuseSetupmappingIn, FuseSyncfsIn,
    FuseWriteIn, FuseWriteOut,
};
use crate::fuse::passthrough::Passthrough;
use crate::fuse::{DaxRegion, Error, Fuse};
use crate::mem::mapped::{ArcMemPages, Ram, RamBus};
use crate::virtio::dev::fs::shared_dir::SharedDirSpec;
use crate::virtio::dev::fs::{Fs, FsConfig};
use crate::virtio::dev::{DevSpec, StartParam, Virtio, WakeEvent, WorkerCtl, WorkerParam};
use crate::virtio::queue::QueueReg;
use crate::virtio::queue::split::SplitQueue;
use crate::virtio::queue::tests::GuestQueue;
use crate::virtio::tests::{self, DATA_ADDR, FakeIrqSender};
use crate::virtio::{DeviceId, VirtioFeature};

fn page_size() -> u64 {
    unsafe { sysconf(_SC_PAGESIZE) as u64 }
}

#[rstest]
#[case::first_page(0, 1, true)]
#[case::last_page(1, 1, true)]
#[case::whole_window(0, 2, true)]
#[case::after_window(2, 1, false)]
#[case::across_end(1, 2, false)]
fn dax_range(#[case] offset: u64, #[case] len: u64, #[case] valid: bool) {
    // A DAX window of 2 pages, with `len` pages at page `offset` to map.
    let page = page_size();
    let window = ArcMemPages::from_anonymous(2 * page as usize, Some(PROT_NONE), None).unwrap();
    let (offset, len) = (offset * page, len * page);

    let mut file = tempfile::tempfile().unwrap();
    file.write_all(b"alioth").unwrap();
    file.set_len(2 * page).unwrap();

    let ret = window.map(offset, &file, 0, len, FuseSetupmappingFlag::READ);
    if valid {
        assert_matches!(ret, Ok(()));
        let ptr = (window.addr() + offset as usize) as *const [u8; 6];
        assert_eq!(unsafe { ptr.read() }, *b"alioth");
        assert_matches!(window.unmap(offset, len), Ok(()));
    } else {
        assert_matches!(ret, Err(Error::InvalidDaxRange { .. }));
        assert_matches!(
            window.unmap(offset, len),
            Err(Error::InvalidDaxRange { .. })
        );
    }
}

#[test]
fn dax_range_overflow() {
    let page = page_size();
    let window = ArcMemPages::from_anonymous(page as usize, Some(PROT_NONE), None).unwrap();
    assert_matches!(
        window.unmap(u64::MAX, page),
        Err(Error::InvalidDaxRange { .. })
    );
}

#[derive(Debug)]
struct DummyFuse;

impl Fuse for DummyFuse {
    fn set_dax_region(&mut self, _dax_region: Box<dyn DaxRegion>) {}
}

#[rstest]
#[case(1, 0, 2)]
#[case(4, 0, 5)]
#[case(1, 64, 3)]
#[case(4, 64, 6)]
fn num_queues(
    #[case] num_request_queues: u32,
    #[case] notify_buf_size: u32,
    #[case] expected: u16,
) {
    let config = FsConfig {
        tag: [0; 36],
        num_request_queues,
        notify_buf_size,
    };
    let fs = Fs::new("test", DummyFuse, config, 0).unwrap();
    assert_eq!(fs.num_queues(), expected);
}

#[test]
fn dax_write_and_unaligned_error() {
    let page = page_size();
    let window = ArcMemPages::from_anonymous(page as usize, Some(PROT_NONE), None).unwrap();
    let mut file = tempfile::tempfile().unwrap();
    file.set_len(page).unwrap();

    // READ | WRITE maps writable and writes back to the underlying file.
    window
        .map(
            0,
            &file,
            0,
            page,
            FuseSetupmappingFlag::READ | FuseSetupmappingFlag::WRITE,
        )
        .unwrap();
    let ptr = window.addr() as *mut [u8; 6];
    unsafe { ptr.write(*b"alioth") };
    let mut readback = [0u8; 6];
    file.seek(SeekFrom::Start(0)).unwrap();
    file.read_exact(&mut readback).unwrap();
    assert_eq!(&readback, b"alioth");
    window.unmap(0, page).unwrap();

    // Unaligned m_offset fails mmap with EINVAL.
    assert_matches!(
        window.map(1, &file, 0, page - 1, FuseSetupmappingFlag::READ),
        Err(Error::System { .. })
    );
}

struct FsWorker {
    ram_bus: Arc<RamBus>,
    regs: Arc<[QueueReg]>,
    ctl: WorkerCtl<FakeIrqSender>,
    irq_rx: Receiver<u16>,
    handle: JoinHandle<()>,
}

impl FsWorker {
    fn spawn(dev: Fs<Passthrough>) -> Self {
        let ram_bus = Arc::new(tests::fixture_ram_bus());
        let regs: Arc<[QueueReg]> = Arc::from(tests::fixture_queues(dev.num_queues()));
        let (event_tx, event_rx) = flume::unbounded();
        let (report_tx, report_rx) = flume::unbounded();
        let (handle, notifier) = dev
            .spawn_worker(WorkerParam {
                event_rx,
                report_tx,
                memory: ram_bus.clone(),
                queue_regs: regs.clone(),
            })
            .unwrap();
        let (irq_tx, irq_rx) = flume::unbounded();
        let ctl = WorkerCtl::new("fs".into(), event_tx, notifier, report_rx);
        let param = StartParam {
            feature: VirtioFeature::VERSION_1.bits(),
            irq_sender: Arc::new(FakeIrqSender { q_tx: irq_tx }),
            notifiers: None,
        };
        assert!(ctl.wake(WakeEvent::Start { param }));
        Self {
            ram_bus,
            regs,
            ctl,
            irq_rx,
            handle,
        }
    }

    fn run<F>(&self, f: F)
    where
        F: FnOnce(&mut FsSession<'_>),
    {
        let ram = self.ram_bus.load();
        let guest_qs = self
            .regs
            .iter()
            .map(|reg| GuestQueue::new(SplitQueue::new(reg, &ram, false).unwrap().unwrap(), reg))
            .collect();
        let mut session = FsSession {
            worker: self,
            ram: &ram,
            guest_qs,
        };
        f(&mut session);
    }

    fn shutdown(self) {
        self.ctl.wake(WakeEvent::Shutdown);
        self.handle.join().unwrap();
    }
}

struct FsSession<'a> {
    worker: &'a FsWorker,
    ram: &'a Ram,
    guest_qs: Vec<GuestQueue<SplitQueue>>,
}

impl FsSession<'_> {
    fn submit(
        &mut self,
        q_idx: u16,
        readable: &[&[u8]],
        writable_lens: &[u32],
    ) -> (u32, Vec<Vec<u8>>) {
        let mut addr = DATA_ADDR;
        let mut r_descs = Vec::new();
        for buf in readable {
            self.ram.write(addr, buf).unwrap();
            r_descs.push((addr, buf.len() as u32));
            addr = (addr + buf.len() as u64 + 64) & !63;
        }
        let mut w_descs = Vec::new();
        for &len in writable_lens {
            self.ram.write(addr, &vec![0u8; len as usize]).unwrap();
            w_descs.push((addr, len));
            addr = (addr + len as u64 + 64) & !63;
        }
        let guest_q = &mut self.guest_qs[q_idx as usize];
        let id = guest_q.add_desc(&r_descs, &w_descs);
        assert!(self.worker.ctl.wake(WakeEvent::Notify { q_index: q_idx }));
        assert_eq!(
            self.worker
                .irq_rx
                .recv_timeout(Duration::from_secs(5))
                .unwrap(),
            q_idx
        );
        let used = guest_q.get_used().unwrap();
        assert_eq!(used.id, id);
        let mut outs = Vec::new();
        for (w_addr, len) in w_descs {
            let mut buf = vec![0u8; len as usize];
            self.ram.read(w_addr, &mut buf).unwrap();
            outs.push(buf);
        }
        (used.len, outs)
    }
}

fn fuse_hdr(opcode: FuseOpcode, unique: u64, nodeid: u64) -> FuseInHeader {
    FuseInHeader {
        len: 0,
        opcode,
        unique,
        nodeid,
        uid: 0,
        gid: 0,
        pid: 0,
        total_extlen: 0,
        padding: 0,
    }
}

#[test]
fn test_virtio_fs_worker_end_to_end() {
    let dir = TempDir::new().unwrap();
    fs::create_dir(dir.path().join("sub")).unwrap();
    let page = page_size() as usize;

    // Build via SharedDirSpec with tag longer than 36 bytes (truncation) and DAX window.
    let long_tag = "a_very_long_virtiofs_mount_tag_exceeding_36_bytes";
    let dev = SharedDirSpec {
        tag: long_tag.to_owned(),
        path: dir.path().into(),
        dax_window: 2 * page,
    }
    .build("fs-test")
    .unwrap();
    assert_eq!(dev.id(), DeviceId::FILE_SYSTEM);
    assert_eq!(dev.name(), "fs-test");
    assert_eq!(&dev.config().tag, &long_tag.as_bytes()[..36]);
    assert_ne!(dev.feature(), 0);
    let shmem = dev.shared_mem_regions().unwrap();
    assert_eq!(shmem.size(), (2 * page) as u64);

    let worker = FsWorker::spawn(dev);
    worker.run(|session| {
        // 1) INIT packed inline in a single readable descriptor (exercises `tail` path).
        let mut inline_init = Vec::new();
        inline_init.extend_from_slice(fuse_hdr(FuseOpcode::INIT, 1, FUSE_ROOT_ID).as_bytes());
        inline_init.extend_from_slice(
            FuseInitIn {
                major: FUSE_KERNEL_VERSION,
                minor: FUSE_KERNEL_MINOR_VERSION,
                max_readahead: 65536,
                flags: 0,
                flags2: 0,
                unused: [0; 11],
            }
            .as_bytes(),
        );
        let (used_len, outs) = session.submit(
            1,
            &[&inline_init],
            &[
                size_of::<FuseOutHeader>() as u32,
                size_of::<FuseInitOut>() as u32,
            ],
        );
        let out_hdr = FuseOutHeader::read_from_bytes(&outs[0]).unwrap();
        assert_eq!(out_hdr.unique, 1);
        assert_eq!(out_hdr.error, 0);
        assert_eq!(used_len, out_hdr.len);
        let init_out = FuseInitOut::read_from_bytes(&outs[1]).unwrap();
        assert_eq!(init_out.max_readahead, 65536);

        // 2) CREATE "hello.txt" using split descriptors [hdr], [FuseCreateIn + name].
        let mut create_body = Vec::new();
        create_body.extend_from_slice(
            FuseCreateIn {
                flags: (libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC) as u32,
                mode: 0o644,
                umask: 0,
                open_flags: 0,
            }
            .as_bytes(),
        );
        create_body.extend_from_slice(b"hello.txt\0");
        let (_, outs) = session.submit(
            1,
            &[
                fuse_hdr(FuseOpcode::CREATE, 2, FUSE_ROOT_ID).as_bytes(),
                &create_body,
            ],
            &[
                size_of::<FuseOutHeader>() as u32,
                size_of::<FuseCreateOut>() as u32,
            ],
        );
        assert_eq!(FuseOutHeader::read_from_bytes(&outs[0]).unwrap().error, 0);
        let created = FuseCreateOut::read_from_bytes(&outs[1]).unwrap();
        let nodeid = created.entry.nodeid;
        let fh = created.open.fh;

        // 3) WRITE with multi-descriptor payload [hdr], [FuseWriteIn], [chunk1], [chunk2].
        let write_in = FuseWriteIn {
            fh,
            offset: 0,
            size: 11,
            ..Default::default()
        };
        let (_, outs) = session.submit(
            1,
            &[
                fuse_hdr(FuseOpcode::WRITE, 3, nodeid).as_bytes(),
                write_in.as_bytes(),
                b"hello ",
                b"world",
            ],
            &[
                size_of::<FuseOutHeader>() as u32,
                size_of::<FuseWriteOut>() as u32,
            ],
        );
        assert_eq!(FuseOutHeader::read_from_bytes(&outs[0]).unwrap().error, 0);
        assert_eq!(FuseWriteOut::read_from_bytes(&outs[1]).unwrap().size, 11);

        // 4) FLUSH, SYNCFS, GETATTR, READ (2 writable buffers), SETUPMAPPING, REMOVEMAPPING, RELEASE.
        let (_, outs) = session.submit(
            1,
            &[
                fuse_hdr(FuseOpcode::FLUSH, 4, nodeid).as_bytes(),
                FuseFlushIn::default().as_bytes(),
            ],
            &[size_of::<FuseOutHeader>() as u32],
        );
        assert_eq!(FuseOutHeader::read_from_bytes(&outs[0]).unwrap().error, 0);

        let (_, outs) = session.submit(
            1,
            &[
                fuse_hdr(FuseOpcode::SYNCFS, 5, nodeid).as_bytes(),
                FuseSyncfsIn::default().as_bytes(),
            ],
            &[size_of::<FuseOutHeader>() as u32],
        );
        assert_eq!(FuseOutHeader::read_from_bytes(&outs[0]).unwrap().error, 0);

        let (_, outs) = session.submit(
            1,
            &[
                fuse_hdr(FuseOpcode::GETATTR, 6, nodeid).as_bytes(),
                FuseGetattrIn::default().as_bytes(),
            ],
            &[
                size_of::<FuseOutHeader>() as u32,
                size_of::<FuseAttrOut>() as u32,
            ],
        );
        assert_eq!(FuseOutHeader::read_from_bytes(&outs[0]).unwrap().error, 0);
        assert_eq!(
            FuseAttrOut::read_from_bytes(&outs[1]).unwrap().attr.size,
            11
        );

        let (_, outs) = session.submit(
            1,
            &[
                fuse_hdr(FuseOpcode::READ, 7, nodeid).as_bytes(),
                FuseReadIn {
                    fh,
                    offset: 0,
                    size: 11,
                    ..Default::default()
                }
                .as_bytes(),
            ],
            &[size_of::<FuseOutHeader>() as u32, 6, 5],
        );
        assert_eq!(FuseOutHeader::read_from_bytes(&outs[0]).unwrap().error, 0);
        assert_eq!(&outs[1], b"hello ");
        assert_eq!(&outs[2], b"world");

        let (_, outs) = session.submit(
            1,
            &[
                fuse_hdr(FuseOpcode::SETUPMAPPING, 8, nodeid).as_bytes(),
                FuseSetupmappingIn {
                    fh,
                    foffset: 0,
                    len: page as u64,
                    flags: FuseSetupmappingFlag::READ.bits(),
                    moffset: 0,
                }
                .as_bytes(),
            ],
            &[size_of::<FuseOutHeader>() as u32],
        );
        assert_eq!(FuseOutHeader::read_from_bytes(&outs[0]).unwrap().error, 0);

        let mut rm = Vec::new();
        rm.extend_from_slice(FuseRemovemappingIn { count: 1 }.as_bytes());
        rm.extend_from_slice(
            FuseRemovemappingOne {
                moffset: 0,
                len: page as u64,
            }
            .as_bytes(),
        );
        let (_, outs) = session.submit(
            1,
            &[
                fuse_hdr(FuseOpcode::REMOVEMAPPING, 9, nodeid).as_bytes(),
                &rm,
            ],
            &[size_of::<FuseOutHeader>() as u32],
        );
        assert_eq!(FuseOutHeader::read_from_bytes(&outs[0]).unwrap().error, 0);

        let (_, outs) = session.submit(
            1,
            &[
                fuse_hdr(FuseOpcode::RELEASE, 10, nodeid).as_bytes(),
                FuseReleaseIn {
                    fh,
                    ..Default::default()
                }
                .as_bytes(),
            ],
            &[size_of::<FuseOutHeader>() as u32],
        );
        assert_eq!(FuseOutHeader::read_from_bytes(&outs[0]).unwrap().error, 0);

        // 5) OPENDIR / READDIR / RELEASEDIR, LOOKUP / OPEN / RENAME / RENAME2 / UNLINK / RMDIR.
        let (_, outs) = session.submit(
            1,
            &[
                fuse_hdr(FuseOpcode::OPENDIR, 11, FUSE_ROOT_ID).as_bytes(),
                FuseOpenIn::default().as_bytes(),
            ],
            &[
                size_of::<FuseOutHeader>() as u32,
                size_of::<FuseOpenOut>() as u32,
            ],
        );
        let dir_fh = FuseOpenOut::read_from_bytes(&outs[1]).unwrap().fh;
        let (_, outs) = session.submit(
            1,
            &[
                fuse_hdr(FuseOpcode::READDIR, 12, FUSE_ROOT_ID).as_bytes(),
                FuseReadIn {
                    fh: dir_fh,
                    ..Default::default()
                }
                .as_bytes(),
            ],
            &[size_of::<FuseOutHeader>() as u32, 512],
        );
        assert_eq!(FuseOutHeader::read_from_bytes(&outs[0]).unwrap().error, 0);
        let (_, outs) = session.submit(
            1,
            &[
                fuse_hdr(FuseOpcode::RELEASEDIR, 13, FUSE_ROOT_ID).as_bytes(),
                FuseReleaseIn {
                    fh: dir_fh,
                    ..Default::default()
                }
                .as_bytes(),
            ],
            &[size_of::<FuseOutHeader>() as u32],
        );
        assert_eq!(FuseOutHeader::read_from_bytes(&outs[0]).unwrap().error, 0);

        let (_, outs) = session.submit(
            1,
            &[
                fuse_hdr(FuseOpcode::LOOKUP, 14, FUSE_ROOT_ID).as_bytes(),
                b"hello.txt\0",
            ],
            &[
                size_of::<FuseOutHeader>() as u32,
                size_of::<FuseEntryOut>() as u32,
            ],
        );
        let looked = FuseEntryOut::read_from_bytes(&outs[1]).unwrap();
        assert_eq!(looked.nodeid, nodeid);

        let (_, outs) = session.submit(
            1,
            &[
                fuse_hdr(FuseOpcode::OPEN, 15, nodeid).as_bytes(),
                FuseOpenIn {
                    flags: libc::O_RDONLY as u32,
                    open_flags: 0,
                }
                .as_bytes(),
            ],
            &[
                size_of::<FuseOutHeader>() as u32,
                size_of::<FuseOpenOut>() as u32,
            ],
        );
        assert_eq!(FuseOutHeader::read_from_bytes(&outs[0]).unwrap().error, 0);

        let mut ren = Vec::new();
        ren.extend_from_slice(
            FuseRenameIn {
                newdir: FUSE_ROOT_ID,
            }
            .as_bytes(),
        );
        ren.extend_from_slice(b"hello.txt\0renamed.txt\0");
        let (_, outs) = session.submit(
            1,
            &[
                fuse_hdr(FuseOpcode::RENAME, 16, FUSE_ROOT_ID).as_bytes(),
                &ren,
            ],
            &[size_of::<FuseOutHeader>() as u32],
        );
        assert_eq!(FuseOutHeader::read_from_bytes(&outs[0]).unwrap().error, 0);

        let mut ren2 = Vec::new();
        ren2.extend_from_slice(
            FuseRename2In {
                newdir: FUSE_ROOT_ID,
                flags: 0,
                padding: 0,
            }
            .as_bytes(),
        );
        ren2.extend_from_slice(b"renamed.txt\0final.txt\0");
        let (_, outs) = session.submit(
            1,
            &[
                fuse_hdr(FuseOpcode::RENAME2, 17, FUSE_ROOT_ID).as_bytes(),
                &ren2,
            ],
            &[size_of::<FuseOutHeader>() as u32],
        );
        assert_eq!(FuseOutHeader::read_from_bytes(&outs[0]).unwrap().error, 0);

        let (_, outs) = session.submit(
            1,
            &[
                fuse_hdr(FuseOpcode::UNLINK, 18, FUSE_ROOT_ID).as_bytes(),
                b"final.txt\0",
            ],
            &[size_of::<FuseOutHeader>() as u32],
        );
        assert_eq!(FuseOutHeader::read_from_bytes(&outs[0]).unwrap().error, 0);

        let (_, outs) = session.submit(
            1,
            &[
                fuse_hdr(FuseOpcode::RMDIR, 19, FUSE_ROOT_ID).as_bytes(),
                b"sub\0",
            ],
            &[size_of::<FuseOutHeader>() as u32],
        );
        assert_eq!(FuseOutHeader::read_from_bytes(&outs[0]).unwrap().error, 0);

        // 6) FORGET on high-priority queue 0 with 0 writable descriptors.
        let (used_len, _) = session.submit(
            0,
            &[
                fuse_hdr(FuseOpcode::FORGET, 20, nodeid).as_bytes(),
                FuseForgetIn { nlookup: 2 }.as_bytes(),
            ],
            &[],
        );
        assert_eq!(used_len, 0);

        // 7) Unimplemented opcodes (POLL, IOCTL, GETXATTR, SETXATTR, STATFS) return -ENOSYS.
        for (unique, reqs, w_lens) in [
            (
                21u64,
                vec![
                    fuse_hdr(FuseOpcode::POLL, 21, FUSE_ROOT_ID)
                        .as_bytes()
                        .to_vec(),
                    FusePollIn::default().as_bytes().to_vec(),
                ],
                vec![size_of::<FuseOutHeader>() as u32, 16],
            ),
            (
                22,
                vec![
                    fuse_hdr(FuseOpcode::IOCTL, 22, FUSE_ROOT_ID)
                        .as_bytes()
                        .to_vec(),
                    FuseIoctlIn::default().as_bytes().to_vec(),
                ],
                vec![size_of::<FuseOutHeader>() as u32, 32],
            ),
            (
                23,
                vec![
                    fuse_hdr(FuseOpcode::GETXATTR, 23, FUSE_ROOT_ID)
                        .as_bytes()
                        .to_vec(),
                    b"user.k\0".to_vec(),
                ],
                vec![size_of::<FuseOutHeader>() as u32, 16],
            ),
            (
                24,
                vec![
                    fuse_hdr(FuseOpcode::SETXATTR, 24, FUSE_ROOT_ID)
                        .as_bytes()
                        .to_vec(),
                    b"user.k\0v".to_vec(),
                ],
                vec![size_of::<FuseOutHeader>() as u32],
            ),
            (
                25,
                vec![
                    fuse_hdr(FuseOpcode::STATFS, 25, FUSE_ROOT_ID)
                        .as_bytes()
                        .to_vec(),
                ],
                vec![size_of::<FuseOutHeader>() as u32],
            ),
        ] {
            let refs: Vec<&[u8]> = reqs.iter().map(Vec::as_slice).collect();
            let (_, outs) = session.submit(1, &refs, &w_lens);
            let out_hdr = FuseOutHeader::read_from_bytes(&outs[0]).unwrap();
            assert_eq!(out_hdr.unique, unique);
            assert_eq!(out_hdr.error, -libc::ENOSYS);
        }

        // 8) Malformed descriptor chains and out-of-range queue notification do not crash worker.
        // Empty readable.
        let (used_len, _) = session.submit(1, &[], &[size_of::<FuseOutHeader>() as u32]);
        assert_eq!(used_len, 0);
        // Short FuseInHeader.
        let (used_len, _) = session.submit(1, &[&[0u8; 4]], &[size_of::<FuseOutHeader>() as u32]);
        assert_eq!(used_len, 0);
        // Short FuseOutHeader.
        let (used_len, _) = session.submit(
            1,
            &[fuse_hdr(FuseOpcode::STATFS, 30, FUSE_ROOT_ID).as_bytes()],
            &[4],
        );
        assert_eq!(used_len, 0);
        // Inline tail + extra readable descriptor.
        let (used_len, _) = session.submit(
            1,
            &[&inline_init, b"extra"],
            &[size_of::<FuseOutHeader>() as u32],
        );
        assert_eq!(used_len, 0);
        // Wrong slice counts / truncated bodies in parse_in, parse_in_iov, and &[u8] branches -> -EINVAL.
        let (_, outs) = session.submit(
            1,
            &[fuse_hdr(FuseOpcode::LOOKUP, 31, FUSE_ROOT_ID).as_bytes()],
            &[size_of::<FuseOutHeader>() as u32],
        );
        assert_eq!(
            FuseOutHeader::read_from_bytes(&outs[0]).unwrap().error,
            -libc::EINVAL
        );
        let (_, outs) = session.submit(
            1,
            &[fuse_hdr(FuseOpcode::GETXATTR, 32, FUSE_ROOT_ID).as_bytes()],
            &[size_of::<FuseOutHeader>() as u32],
        );
        assert_eq!(
            FuseOutHeader::read_from_bytes(&outs[0]).unwrap().error,
            -libc::EINVAL
        );
        let (_, outs) = session.submit(
            1,
            &[fuse_hdr(FuseOpcode::GETATTR, 33, FUSE_ROOT_ID).as_bytes()],
            &[size_of::<FuseOutHeader>() as u32],
        );
        assert_eq!(
            FuseOutHeader::read_from_bytes(&outs[0]).unwrap().error,
            -libc::EINVAL
        );
        let (_, outs) = session.submit(
            1,
            &[
                fuse_hdr(FuseOpcode::GETATTR, 34, FUSE_ROOT_ID).as_bytes(),
                &[0u8; 2],
            ],
            &[size_of::<FuseOutHeader>() as u32],
        );
        assert_eq!(
            FuseOutHeader::read_from_bytes(&outs[0]).unwrap().error,
            -libc::EINVAL
        );
        let (_, outs) = session.submit(
            1,
            &[fuse_hdr(FuseOpcode::WRITE, 35, FUSE_ROOT_ID).as_bytes()],
            &[size_of::<FuseOutHeader>() as u32],
        );
        assert_eq!(
            FuseOutHeader::read_from_bytes(&outs[0]).unwrap().error,
            -libc::EINVAL
        );
        let (_, outs) = session.submit(
            1,
            &[
                fuse_hdr(FuseOpcode::WRITE, 36, FUSE_ROOT_ID).as_bytes(),
                &[0u8; 4],
            ],
            &[size_of::<FuseOutHeader>() as u32],
        );
        assert_eq!(
            FuseOutHeader::read_from_bytes(&outs[0]).unwrap().error,
            -libc::EINVAL
        );
    });

    // Out-of-range queue notification logs error and leaves worker healthy for reset/shutdown.
    assert!(worker.ctl.wake(WakeEvent::Notify { q_index: 99 }));
    assert!(worker.ctl.wake(WakeEvent::Reset { seq: 1 }));
    worker.shutdown();
}
