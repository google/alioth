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

use std::fs::{self, File};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use std::{slice, thread};

use assert_matches::assert_matches;
use libc::PROT_NONE;
use mio::unix::SourceFd;
use mio::{Events, Interest, Poll, Token};
use rstest::rstest;
use tempfile::TempDir;
use zerocopy::{FromBytes, IntoBytes};

use crate::fuse::bindings::{
    FUSE_KERNEL_MINOR_VERSION, FUSE_KERNEL_VERSION, FUSE_ROOT_ID, FuseCreateIn, FuseCreateOut,
    FuseInitIn, FuseInitOut, FuseOpcode, FuseOutHeader, FuseReadIn, FuseRemovemappingIn,
    FuseRemovemappingOne, FuseSetupmappingFlag, FuseSetupmappingIn, FuseWriteIn, FuseWriteOut,
    LinuxOpenFlag,
};
use crate::fuse::passthrough::Passthrough;
use crate::fuse::{self, DaxRegion};
use crate::mem::mapped::{ArcMemPages, RamBus};
use crate::mem::{MemRegion, MemRegionType, Memory};
use crate::sync::notifier::Notifier;
use crate::virtio::dev::fs::vu::{VuDaxRegion, VuFs, VuFsSpec, handle_backend_req};
use crate::virtio::dev::fs::{Fs, FsConfig, FsFeature, tests as fs_tests};
use crate::virtio::dev::{DevSpec, StartParam, Virtio, VirtioDevice, WakeEvent};
use crate::virtio::queue::Queue;
use crate::virtio::queue::split::SplitQueue;
use crate::virtio::queue::tests::GuestQueue;
use crate::virtio::tests::{DATA_ADDR, MEM_SIZE, TestIrqSender, fixture_queues};
use crate::virtio::vu::Error as VuError;
use crate::virtio::vu::backend::VuBackend;
use crate::virtio::vu::bindings::{Message, MessageFlag, VhostUserMmap, VuBackMsg};
use crate::virtio::vu::conn::VuChannel;
use crate::virtio::worker::mio::{ActiveMio, VirtioMio};
use crate::virtio::{DeviceId, Error, Result, VirtioFeature};

const WINDOW_SIZE: u64 = 0x1000;

fn fixture_window() -> ArcMemPages {
    ArcMemPages::from_anonymous(WINDOW_SIZE as usize, Some(PROT_NONE), None).unwrap()
}

/// Returns the channel of the frontend and that of the backend.
fn fixture_channels() -> (VuChannel, VuChannel) {
    let (front, back) = UnixStream::pair().unwrap();
    (VuChannel { conn: front }, VuChannel { conn: back })
}

/// Receives a request from the backend and handles it.
fn handle_req(front: &VuChannel, window: &ArcMemPages) -> Result<()> {
    let mut fd = None;
    let msg = front.recv_msg(slice::from_mut(&mut fd)).unwrap();
    handle_backend_req("test", front, window, &msg, fd)
}

#[rstest]
#[case(0, true)]
#[case(WINDOW_SIZE, false)]
fn shmem_map(#[case] offset: u64, #[case] valid: bool) {
    let window = fixture_window();
    let (front, back) = fixture_channels();
    let file = tempfile::tempfile().unwrap();
    file.set_len(WINDOW_SIZE).unwrap();

    let payload = VhostUserMmap {
        shm_offset: offset,
        len: WINDOW_SIZE,
        ..Default::default()
    };
    let backend = thread::spawn(move || back.shmem_map(&payload, file.as_fd()));
    // A failed request does not stop the frontend.
    assert_matches!(handle_req(&front, &window), Ok(()));
    let ret = backend.join().unwrap();
    if valid {
        assert_matches!(ret, Ok(()));
    } else {
        assert_matches!(ret, Err(VuError::RequestErr { ret: u64::MAX, .. }));
    }
}

#[test]
fn unsupported_req() {
    let window = fixture_window();
    let (front, back) = fixture_channels();

    let msg = Message {
        request: VuBackMsg::CONFIG_CHANGE_MSG.raw(),
        flag: MessageFlag::sender(),
        size: 0,
    };
    (&back.conn).write_all(msg.as_bytes()).unwrap();
    assert_matches!(
        handle_req(&front, &window),
        Err(Error::Vu { source, .. }) if matches!(*source, VuError::UnsupportedReq { req: 2, .. })
    );
}

#[test]
fn no_reply() {
    let window = fixture_window();
    let (front, back) = fixture_channels();

    // The backend does not ask for a reply.
    let msg = Message {
        request: VuBackMsg::SHMEM_UNMAP.raw(),
        flag: MessageFlag::from_fields(1, false, false),
        size: size_of::<VhostUserMmap>() as u32,
    };
    let payload = VhostUserMmap {
        len: WINDOW_SIZE,
        ..Default::default()
    };
    (&back.conn).write_all(msg.as_bytes()).unwrap();
    (&back.conn).write_all(payload.as_bytes()).unwrap();
    assert_matches!(handle_req(&front, &window), Ok(()));

    back.conn.set_nonblocking(true).unwrap();
    let mut buf = [0u8; 1];
    assert_matches!(
        (&back.conn).read(&mut buf),
        Err(e) if e.kind() == ErrorKind::WouldBlock
    );
}

#[test]
fn handle_backend_req_errors_and_rw_mapping() {
    let window = fixture_window();
    let (front, back) = fixture_channels();

    // Wrong payload size -> PayloadSize error.
    let bad_size_msg = Message {
        request: VuBackMsg::SHMEM_MAP.raw(),
        flag: MessageFlag::sender(),
        size: 4,
    };
    (&back.conn).write_all(bad_size_msg.as_bytes()).unwrap();
    assert_matches!(
        handle_req(&front, &window),
        Err(Error::Vu { source, .. }) if matches!(*source, VuError::PayloadSize { got: 4, .. })
    );

    // SHMEM_MAP without an attached fd -> MissingFd error.
    let no_fd_msg = Message {
        request: VuBackMsg::SHMEM_MAP.raw(),
        flag: MessageFlag::sender(),
        size: size_of::<VhostUserMmap>() as u32,
    };
    let payload = VhostUserMmap {
        shm_offset: 0,
        len: WINDOW_SIZE,
        ..Default::default()
    };
    (&back.conn).write_all(no_fd_msg.as_bytes()).unwrap();
    (&back.conn).write_all(payload.as_bytes()).unwrap();
    assert_matches!(
        handle_req(&front, &window),
        Err(Error::Vu { source, .. }) if matches!(*source, VuError::MissingFd { .. })
    );

    // VuDaxRegion map(READ | WRITE) -> guest writes propagate back to file -> unmap.
    let mut file = tempfile::tempfile().unwrap();
    file.set_len(WINDOW_SIZE).unwrap();
    let back_dax = VuDaxRegion {
        channel: Arc::new(back),
    };
    let map_file = file.try_clone().unwrap();
    let back_thread = thread::spawn(move || {
        back_dax
            .map(
                0,
                &map_file,
                0,
                WINDOW_SIZE,
                FuseSetupmappingFlag::READ | FuseSetupmappingFlag::WRITE,
            )
            .unwrap();
        back_dax
    });
    handle_req(&front, &window).unwrap();
    let back_dax = back_thread.join().unwrap();

    unsafe { (window.addr() as *mut [u8; 6]).write(*b"vu-dax") };
    let mut readback = [0u8; 6];
    file.seek(SeekFrom::Start(0)).unwrap();
    file.read_exact(&mut readback).unwrap();
    assert_eq!(&readback, b"vu-dax");

    let back_thread = thread::spawn(move || {
        back_dax.unmap(0, WINDOW_SIZE).unwrap();
        back_dax
    });
    handle_req(&front, &window).unwrap();
    let back_dax = back_thread.join().unwrap();

    // Disconnected peer returns fuse::Error::DaxMapping.
    drop(front);
    assert_matches!(
        back_dax.map(0, &file, 0, WINDOW_SIZE, FuseSetupmappingFlag::READ),
        Err(fuse::Error::DaxMapping { .. })
    );
    assert_matches!(
        back_dax.unmap(0, WINDOW_SIZE),
        Err(fuse::Error::DaxMapping { .. })
    );
}

#[test]
fn test_vu_fs_end_to_end_with_dax_and_config_variants() {
    let dir = TempDir::new().unwrap();
    let share_dir = dir.path().join("share");
    fs::create_dir(&share_dir).unwrap();
    let sock_path = dir.path().join("vufs.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();

    // 1) Variant with tag: None and dax_window: 0 (reads FsConfig over GET_CONFIG,
    //    and also tests NOTIFICATION feature queue count when tag: Some is used).
    let share_a = share_dir.clone();
    let server_a = thread::spawn(move || {
        let (conn, _) = listener.accept().unwrap();
        let mem = Arc::new(RamBus::new());
        let mut tag = [0u8; 36];
        tag[..4].copy_from_slice(b"root");
        let fs = Fs::new(
            "backend-fs",
            Passthrough::new(share_a.into_boxed_path()).unwrap(),
            FsConfig {
                tag,
                num_request_queues: 1,
                notify_buf_size: 64,
            },
            0,
        )
        .unwrap();
        let dev = VirtioDevice::new("backend-fs", fs, mem.clone(), false).unwrap();
        let mut backend = VuBackend::new(conn, dev, mem).unwrap();
        backend.run().unwrap();
    });

    let spec_no_tag = VuFsSpec {
        socket: sock_path.clone().into_boxed_path(),
        tag: None,
        dax_window: 0,
    };
    assert!(spec_no_tag.needs_mem_shared_fd());
    let vufs_no_tag = spec_no_tag.build("vufs-notag").unwrap();
    assert_eq!(vufs_no_tag.id(), DeviceId::FILE_SYSTEM);
    assert_eq!(vufs_no_tag.name(), "vufs-notag");
    assert_eq!(&vufs_no_tag.config().tag[..4], b"root");
    assert_eq!(vufs_no_tag.config().num_request_queues, 1);
    assert_eq!(vufs_no_tag.config().notify_buf_size, 64);
    assert_eq!(vufs_no_tag.num_queues(), 3);
    assert!(vufs_no_tag.shared_mem_regions().is_none());
    assert_matches!(vufs_no_tag.notifier_offloaded(0), Ok(true));
    assert_ne!(vufs_no_tag.feature() & FsFeature::NOTIFICATION.bits(), 0);
    drop(vufs_no_tag);
    server_a.join().unwrap();

    // 2) End-to-end VuFs (tag: Some, dax_window: 4096) <-> VuBackend(Fs<Passthrough>).
    let listener = UnixListener::bind(dir.path().join("vufs2.sock")).unwrap();
    let sock2 = dir.path().join("vufs2.sock");
    let share_b = share_dir.clone();
    let server_b = thread::spawn(move || {
        let (conn, _) = listener.accept().unwrap();
        let mem = Arc::new(RamBus::new());
        let mut tag = [0u8; 36];
        tag[..4].copy_from_slice(b"orig");
        let fs = Fs::new(
            "backend-dax",
            Passthrough::new(share_b.into_boxed_path()).unwrap(),
            FsConfig {
                tag,
                num_request_queues: 1,
                notify_buf_size: 64,
            },
            0,
        )
        .unwrap();
        let dev = VirtioDevice::new("backend-dax", fs, mem.clone(), false).unwrap();
        let mut backend = VuBackend::new(conn, dev, mem).unwrap();
        backend.run().unwrap();
    });

    let vufs = VuFs::new(
        VuFsSpec {
            socket: sock2.into_boxed_path(),
            tag: Some("custom".into()),
            dax_window: WINDOW_SIZE as usize,
        },
        "vufs-dax",
    )
    .unwrap();
    assert_eq!(&vufs.config().tag[..6], b"custom");
    // 3 total queues minus hiprio (1) minus notification (1) = 1 request queue.
    assert_eq!(vufs.config().num_request_queues, 1);
    let dax_mem = vufs.shared_mem_regions().unwrap();
    assert_eq!(dax_mem.size(), WINDOW_SIZE);
    let dax_hva = vufs.dax_region.as_ref().unwrap().addr();

    // Register shared memfd-backed guest RAM via VuFs::mem_change_callback().
    let memory = Memory::new();
    memory
        .register_change_callback(vufs.mem_change_callback().unwrap())
        .unwrap();
    let ram_pages = ArcMemPages::from_memfd(c"vufs-ram", MEM_SIZE, None).unwrap();
    memory
        .add_region(
            0,
            Arc::new(MemRegion::with_ram(ram_pages, MemRegionType::Ram)),
        )
        .unwrap();
    let ram_bus = memory.ram_bus();

    let vdev = VirtioDevice::new("vufs-dax", vufs, ram_bus.clone(), false).unwrap();
    // Initialize queue registers: enable hiprio (0) and request queue (2); leave
    // notification queue (1) disabled since notification queue handling is unimplemented.
    let regs_template = fixture_queues(vdev.queue_regs.len() as u16);
    for (idx, (dst, src)) in vdev.queue_regs.iter().zip(regs_template.iter()).enumerate() {
        dst.size
            .store(src.size.load(Ordering::Relaxed), Ordering::Relaxed);
        dst.desc
            .store(src.desc.load(Ordering::Relaxed), Ordering::Relaxed);
        dst.driver
            .store(src.driver.load(Ordering::Relaxed), Ordering::Relaxed);
        dst.device
            .store(src.device.load(Ordering::Relaxed), Ordering::Relaxed);
        dst.enabled.store(idx != 1, Ordering::Relaxed);
    }

    let irqs: Arc<[Notifier]> = (0..vdev.queue_regs.len())
        .map(|_| Notifier::new().unwrap())
        .collect();
    let notifiers: Arc<[Notifier]> = (0..vdev.queue_regs.len())
        .map(|_| Notifier::new().unwrap())
        .collect();
    let irq_sender = Arc::new(TestIrqSender::from_notifiers(irqs.clone()));

    let mut poll = Poll::new().unwrap();
    let mut irq_file = File::from(irqs[2].as_fd().try_clone_to_owned().unwrap());
    poll.registry()
        .register(
            &mut SourceFd(&irq_file.as_raw_fd()),
            Token(2),
            Interest::READABLE,
        )
        .unwrap();

    // Request queue index is 2 (queue 0 = hiprio, queue 1 = notification, queue 2 = request).
    let req_q = 2u16;
    assert!(vdev.ctl.wake(WakeEvent::Start {
        param: StartParam {
            feature: VirtioFeature::VERSION_1.bits() | FsFeature::NOTIFICATION.bits(),
            irq_sender,
            notifiers: Some(notifiers.clone()),
        },
    }));

    let ram = ram_bus.load();
    let reg = &vdev.queue_regs[req_q as usize];
    let mut guest_q = GuestQueue::split(reg, &ram);
    let mut submit = |readable: &[&[u8]], writable_lens: &[u32]| -> Vec<Vec<u8>> {
        let mut addr = DATA_ADDR;
        let mut r_descs = Vec::new();
        for buf in readable {
            ram.write(addr, buf).unwrap();
            r_descs.push((addr, buf.len() as u32));
            addr = (addr + buf.len() as u64 + 64) & !63;
        }
        let mut w_descs = Vec::new();
        for &len in writable_lens {
            ram.write(addr, &vec![0u8; len as usize]).unwrap();
            w_descs.push((addr, len));
            addr = (addr + len as u64 + 64) & !63;
        }
        let id = guest_q.add_desc(&r_descs, &w_descs);
        // Kick the backend directly (simulating KVM ioeventfd).
        notifiers[req_q as usize].notify().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut events = Events::with_capacity(4);
        loop {
            if let Some(used) = guest_q.get_used() {
                assert_eq!(used.id, id);
                let mut cnt = [0u8; 8];
                let _ = irq_file.read(&mut cnt);
                break;
            }
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .expect("timed out waiting for VuFs backend completion");
            poll.poll(&mut events, Some(remaining)).unwrap();
            let mut cnt = [0u8; 8];
            let _ = irq_file.read(&mut cnt);
        }
        let mut outs = Vec::new();
        for (w_addr, len) in w_descs {
            let mut buf = vec![0u8; len as usize];
            ram.read(w_addr, &mut buf).unwrap();
            outs.push(buf);
        }
        outs
    };

    // FUSE INIT (also exercise VuFs::handle_queue forwarding via WakeEvent::Notify).
    assert!(vdev.ctl.wake(WakeEvent::Notify { q_index: req_q }));
    let outs = submit(
        &[
            fs_tests::fuse_hdr(FuseOpcode::INIT, 1, FUSE_ROOT_ID).as_bytes(),
            FuseInitIn {
                major: FUSE_KERNEL_VERSION,
                minor: FUSE_KERNEL_MINOR_VERSION,
                max_readahead: 4096,
                flags: 0,
                flags2: 0,
                unused: [0; 11],
            }
            .as_bytes(),
        ],
        &[
            size_of::<FuseOutHeader>() as u32,
            size_of::<FuseInitOut>() as u32,
        ],
    );
    assert_eq!(FuseOutHeader::read_from_bytes(&outs[0]).unwrap().error, 0);

    // CREATE + WRITE + READ + SETUPMAPPING (backend -> VuFs DAX SHMEM_MAP) + REMOVEMAPPING.
    let mut create_body = Vec::new();
    create_body.extend_from_slice(
        FuseCreateIn {
            flags: (libc::O_RDWR | (LinuxOpenFlag::CREAT | LinuxOpenFlag::TRUNC).bits()) as u32,
            mode: 0o644,
            umask: 0,
            open_flags: 0,
        }
        .as_bytes(),
    );
    create_body.extend_from_slice(b"dax.txt\0");
    let outs = submit(
        &[
            fs_tests::fuse_hdr(FuseOpcode::CREATE, 2, FUSE_ROOT_ID).as_bytes(),
            &create_body,
        ],
        &[
            size_of::<FuseOutHeader>() as u32,
            size_of::<FuseCreateOut>() as u32,
        ],
    );
    assert_eq!(FuseOutHeader::read_from_bytes(&outs[0]).unwrap().error, 0);
    let created = FuseCreateOut::read_from_bytes(&outs[1]).unwrap();
    let (nodeid, fh) = (created.entry.nodeid, created.open.fh);

    let outs = submit(
        &[
            fs_tests::fuse_hdr(FuseOpcode::WRITE, 3, nodeid).as_bytes(),
            FuseWriteIn {
                fh,
                offset: 0,
                size: 9,
                ..Default::default()
            }
            .as_bytes(),
            b"hello-dax",
        ],
        &[
            size_of::<FuseOutHeader>() as u32,
            size_of::<FuseWriteOut>() as u32,
        ],
    );
    assert_eq!(FuseWriteOut::read_from_bytes(&outs[1]).unwrap().size, 9);

    let outs = submit(
        &[
            fs_tests::fuse_hdr(FuseOpcode::READ, 4, nodeid).as_bytes(),
            FuseReadIn {
                fh,
                offset: 0,
                size: 9,
                ..Default::default()
            }
            .as_bytes(),
        ],
        &[size_of::<FuseOutHeader>() as u32, 9],
    );
    assert_eq!(&outs[1], b"hello-dax");

    let outs = submit(
        &[
            fs_tests::fuse_hdr(FuseOpcode::SETUPMAPPING, 5, nodeid).as_bytes(),
            FuseSetupmappingIn {
                fh,
                foffset: 0,
                len: WINDOW_SIZE,
                flags: FuseSetupmappingFlag::READ.bits(),
                moffset: 0,
            }
            .as_bytes(),
        ],
        &[size_of::<FuseOutHeader>() as u32],
    );
    assert_eq!(FuseOutHeader::read_from_bytes(&outs[0]).unwrap().error, 0);
    assert_eq!(unsafe { (dax_hva as *const [u8; 9]).read() }, *b"hello-dax");

    let mut rm = Vec::new();
    rm.extend_from_slice(FuseRemovemappingIn { count: 1 }.as_bytes());
    rm.extend_from_slice(
        FuseRemovemappingOne {
            moffset: 0,
            len: WINDOW_SIZE,
        }
        .as_bytes(),
    );
    let outs = submit(
        &[
            fs_tests::fuse_hdr(FuseOpcode::REMOVEMAPPING, 6, nodeid).as_bytes(),
            &rm,
        ],
        &[size_of::<FuseOutHeader>() as u32],
    );
    assert_eq!(FuseOutHeader::read_from_bytes(&outs[0]).unwrap().error, 0);

    let seq = vdev.ctl.request_reset();
    vdev.ctl.wait_reset(seq, Duration::from_secs(5)).unwrap();
    drop(guest_q);
    drop(ram);
    drop(vdev);
    // Drop `memory` so its `UpdateVuMem` callback releases its `Arc<VuSession>`
    // and closes the vhost-user socket before joining the backend thread.
    drop(memory);
    server_b.join().unwrap();
}

#[test]
fn test_vu_fs_handle_event_queue_error() {
    let dir = TempDir::new().unwrap();
    let sock = dir.path().join("qerr.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let share = dir.path().to_path_buf();
    let server = thread::spawn(move || {
        let (conn, _) = listener.accept().unwrap();
        let mem = Arc::new(RamBus::new());
        let fs = Fs::new(
            "backend",
            Passthrough::new(share.into_boxed_path()).unwrap(),
            FsConfig {
                tag: [0; 36],
                num_request_queues: 1,
                notify_buf_size: 0,
            },
            0,
        )
        .unwrap();
        let dev = VirtioDevice::new("backend", fs, mem.clone(), false).unwrap();
        let mut backend = VuBackend::new(conn, dev, mem).unwrap();
        backend.run().unwrap();
    });

    let mut vufs = VuFs::new(
        VuFsSpec {
            socket: sock.into_boxed_path(),
            tag: Some("tag".into()),
            dax_window: 0,
        },
        "vufs-qerr",
    )
    .unwrap();
    let mut poll = Poll::new().unwrap();
    let mut err_fd = Notifier::new().unwrap();
    poll.registry()
        .register(&mut err_fd, Token(0), Interest::READABLE)
        .unwrap();
    err_fd.notify().unwrap();
    let mut events = Events::with_capacity(4);
    poll.poll(&mut events, Some(Duration::from_secs(1)))
        .unwrap();
    let event = events.iter().next().unwrap();

    let mut queues: [Option<Queue<SplitQueue>>; 2] = [None, None];
    let irq_sender = TestIrqSender::with_notifiers(2);
    let notifiers = [Notifier::new().unwrap(), Notifier::new().unwrap()];
    let mut active_mio = ActiveMio {
        queues: &mut queues,
        irq_sender: &irq_sender,
        notifiers: &notifiers,
        poll: &mut poll,
    };
    assert_matches!(
        vufs.handle_event(event, &mut active_mio),
        Err(Error::Vu { source, .. }) if matches!(*source, VuError::QueueErr { index: 0, .. })
    );

    // Token >= queues.len() when dax_window == 0 returns ProtocolFeature error.
    let mut chan_fd = Notifier::new().unwrap();
    active_mio
        .poll
        .registry()
        .register(&mut chan_fd, Token(2), Interest::READABLE)
        .unwrap();
    chan_fd.notify().unwrap();
    let mut events2 = Events::with_capacity(4);
    active_mio
        .poll
        .poll(&mut events2, Some(Duration::from_secs(1)))
        .unwrap();
    let chan_event = events2.iter().find(|e| e.token() == Token(2)).unwrap();
    assert_matches!(
        vufs.handle_event(chan_event, &mut active_mio),
        Err(Error::Vu { source, .. }) if matches!(*source, VuError::ProtocolFeature { .. })
    );

    drop(vufs);
    server.join().unwrap();
}
