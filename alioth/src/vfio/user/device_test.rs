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

use std::io::{IoSlice, IoSliceMut, Read};
use std::mem::size_of;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::thread;

use assert_matches::assert_matches;
use zerocopy::{FromBytes, IntoBytes};

use crate::mem::LayoutChanged;
use crate::mem::mapped::ArcMemPages;
use crate::sync::notifier::Notifier;
use crate::sys::vfio::{
    VfioDeviceInfoFlag, VfioInfoCapHeader, VfioIrqInfo, VfioIrqInfoFlag, VfioRegionInfo,
    VfioRegionInfoCap, VfioRegionInfoCapSparseMmap, VfioRegionInfoFlag, VfioRegionSparseMmapArea,
};
use crate::utils::uds::{recv_msg_with_fds, send_msg_with_fds};
use crate::vfio::Error;
use crate::vfio::device::{self, Device};
use crate::vfio::user::bindings::{
    VfioRegionInfoCapSparseMmapFds, VfioRegionSparseMmapFdArea, VfioUserCmd, VfioUserDeviceInfo,
    VfioUserDmaUnmap, VfioUserHeader, VfioUserHeaderFlag, VfioUserIoFdType, VfioUserIoeventFdFlag,
    VfioUserMessageType, VfioUserRegionAccess, VfioUserRegionInfoCap, VfioUserRegionIoFds,
    VfioUserSubRegionIoeventFd, VfioUserVersion,
};
use crate::vfio::user::conn::VfioUserSession;
use crate::vfio::user::device::{UpdateVfioUserMapping, VfioUserDevice};

fn handle_vfio_user_server(mut stream: &UnixStream) {
    let dummy_file = tempfile::tempfile().unwrap();
    dummy_file.set_len(0x1000).unwrap();
    let mmap_fd: OwnedFd = dummy_file.into();

    let mut req_header = VfioUserHeader::default();
    let mut payload_buf = [0u8; 4096];
    let mut recv_fds = [const { None }; 32];

    loop {
        for fd in &mut recv_fds {
            *fd = None;
        }
        let mut header_slice = [IoSliceMut::new(req_header.as_mut_bytes())];
        let bytes = match recv_msg_with_fds(stream, &mut header_slice, &mut recv_fds) {
            Ok(0) => break, // EOF
            Ok(b) => b,
            Err(e) => {
                log::error!("server recv_msg error: {e:?}");
                break;
            }
        };
        if bytes != size_of::<VfioUserHeader>() {
            log::error!("vfio-user server: failed to read a complete header");
            break;
        }
        let payload_size = req_header.msg_size as usize - size_of::<VfioUserHeader>();
        if payload_size > 0
            && let Err(e) = stream.read_exact(&mut payload_buf[..payload_size])
        {
            log::error!("server read_exact payload error: {e:?}");
            break;
        }

        match req_header.cmd {
            VfioUserCmd::VERSION => {
                let reply_version = VfioUserVersion { major: 0, minor: 2 };
                let cap_str = b"{\"capabilities\":{\"max_msg_fds\":32}}\0";
                let reply_size =
                    size_of::<VfioUserHeader>() + size_of::<VfioUserVersion>() + cap_str.len();
                let reply_hdr = VfioUserHeader {
                    msg_id: req_header.msg_id,
                    cmd: VfioUserCmd::VERSION,
                    msg_size: reply_size as u32,
                    flags: VfioUserHeaderFlag::new(VfioUserMessageType::REPLY, false, false),
                    error_no: 0,
                };
                let slices = [
                    IoSlice::new(reply_hdr.as_bytes()),
                    IoSlice::new(reply_version.as_bytes()),
                    IoSlice::new(cap_str),
                ];
                send_msg_with_fds(stream, &slices, &[]).unwrap();
            }
            VfioUserCmd::DEVICE_GET_INFO => {
                let dev_info = VfioUserDeviceInfo {
                    argsz: size_of::<VfioUserDeviceInfo>() as u32,
                    flags: VfioDeviceInfoFlag::PCI | VfioDeviceInfoFlag::RESET,
                    num_regions: 2,
                    num_irqs: 2,
                };
                let reply_hdr = VfioUserHeader {
                    msg_id: req_header.msg_id,
                    cmd: VfioUserCmd::DEVICE_GET_INFO,
                    msg_size: (size_of::<VfioUserHeader>() + size_of::<VfioUserDeviceInfo>())
                        as u32,
                    flags: VfioUserHeaderFlag::new(VfioUserMessageType::REPLY, false, false),
                    error_no: 0,
                };
                let slices = [
                    IoSlice::new(reply_hdr.as_bytes()),
                    IoSlice::new(dev_info.as_bytes()),
                ];
                send_msg_with_fds(stream, &slices, &[]).unwrap();
            }
            VfioUserCmd::DEVICE_GET_REGION_INFO => {
                let (reg_req, _) = VfioRegionInfo::read_from_prefix(&payload_buf).unwrap();
                let (reg_info, fd_to_send) = if reg_req.index == 0 {
                    (
                        VfioRegionInfo {
                            argsz: size_of::<VfioRegionInfo>() as u32,
                            flags: VfioRegionInfoFlag::READ
                                | VfioRegionInfoFlag::WRITE
                                | VfioRegionInfoFlag::MMAP,
                            index: 0,
                            cap_offset: 0,
                            size: 0x1000,
                            offset: 0,
                        },
                        Some(mmap_fd.as_fd()),
                    )
                } else {
                    (
                        VfioRegionInfo {
                            argsz: size_of::<VfioRegionInfo>() as u32,
                            flags: VfioRegionInfoFlag::READ | VfioRegionInfoFlag::WRITE,
                            index: 1,
                            cap_offset: 0,
                            size: 0x1000,
                            offset: 0,
                        },
                        None,
                    )
                };
                let reply_hdr = VfioUserHeader {
                    msg_id: req_header.msg_id,
                    cmd: VfioUserCmd::DEVICE_GET_REGION_INFO,
                    msg_size: (size_of::<VfioUserHeader>() + size_of::<VfioRegionInfo>()) as u32,
                    flags: VfioUserHeaderFlag::new(VfioUserMessageType::REPLY, false, false),
                    error_no: 0,
                };
                let slices = [
                    IoSlice::new(reply_hdr.as_bytes()),
                    IoSlice::new(reg_info.as_bytes()),
                ];
                if let Some(fd) = fd_to_send {
                    send_msg_with_fds(stream, &slices, &[fd]).unwrap();
                } else {
                    send_msg_with_fds(stream, &slices, &[]).unwrap();
                }
            }
            VfioUserCmd::DEVICE_GET_IRQ_INFO => {
                let (irq_req, _) = VfioIrqInfo::read_from_prefix(&payload_buf).unwrap();
                let irq_info = VfioIrqInfo {
                    argsz: size_of::<VfioIrqInfo>() as u32,
                    flags: VfioIrqInfoFlag::EVENTFD,
                    index: irq_req.index,
                    count: 4,
                };
                let reply_hdr = VfioUserHeader {
                    msg_id: req_header.msg_id,
                    cmd: VfioUserCmd::DEVICE_GET_IRQ_INFO,
                    msg_size: (size_of::<VfioUserHeader>() + size_of::<VfioIrqInfo>()) as u32,
                    flags: VfioUserHeaderFlag::new(VfioUserMessageType::REPLY, false, false),
                    error_no: 0,
                };
                let slices = [
                    IoSlice::new(reply_hdr.as_bytes()),
                    IoSlice::new(irq_info.as_bytes()),
                ];
                send_msg_with_fds(stream, &slices, &[]).unwrap();
            }
            VfioUserCmd::DEVICE_RESET => {
                let reply_hdr = VfioUserHeader {
                    msg_id: req_header.msg_id,
                    cmd: VfioUserCmd::DEVICE_RESET,
                    msg_size: size_of::<VfioUserHeader>() as u32,
                    flags: VfioUserHeaderFlag::new(VfioUserMessageType::REPLY, false, false),
                    error_no: 0,
                };
                let slices = [IoSlice::new(reply_hdr.as_bytes())];
                send_msg_with_fds(stream, &slices, &[]).unwrap();
            }
            VfioUserCmd::DEVICE_SET_IRQS => {
                let reply_hdr = VfioUserHeader {
                    msg_id: req_header.msg_id,
                    cmd: VfioUserCmd::DEVICE_SET_IRQS,
                    msg_size: size_of::<VfioUserHeader>() as u32,
                    flags: VfioUserHeaderFlag::new(VfioUserMessageType::REPLY, false, false),
                    error_no: 0,
                };
                let slices = [IoSlice::new(reply_hdr.as_bytes())];
                send_msg_with_fds(stream, &slices, &[]).unwrap();
            }
            VfioUserCmd::REGION_READ => {
                let (access_req, _) = VfioUserRegionAccess::read_from_prefix(&payload_buf).unwrap();
                let access_resp = VfioUserRegionAccess {
                    offset: access_req.offset,
                    region: access_req.region,
                    count: access_req.count,
                };
                let data = vec![0xaa; access_req.count as usize];
                let reply_hdr = VfioUserHeader {
                    msg_id: req_header.msg_id,
                    cmd: VfioUserCmd::REGION_READ,
                    msg_size: (size_of::<VfioUserHeader>()
                        + size_of::<VfioUserRegionAccess>()
                        + data.len()) as u32,
                    flags: VfioUserHeaderFlag::new(VfioUserMessageType::REPLY, false, false),
                    error_no: 0,
                };
                let slices = [
                    IoSlice::new(reply_hdr.as_bytes()),
                    IoSlice::new(access_resp.as_bytes()),
                    IoSlice::new(&data),
                ];
                send_msg_with_fds(stream, &slices, &[]).unwrap();
            }
            VfioUserCmd::REGION_WRITE => {
                let (access_req, _) = VfioUserRegionAccess::read_from_prefix(&payload_buf).unwrap();
                let access_resp = VfioUserRegionAccess {
                    offset: access_req.offset,
                    region: access_req.region,
                    count: access_req.count,
                };
                let reply_hdr = VfioUserHeader {
                    msg_id: req_header.msg_id,
                    cmd: VfioUserCmd::REGION_WRITE,
                    msg_size: (size_of::<VfioUserHeader>() + size_of::<VfioUserRegionAccess>())
                        as u32,
                    flags: VfioUserHeaderFlag::new(VfioUserMessageType::REPLY, false, false),
                    error_no: 0,
                };
                let slices = [
                    IoSlice::new(reply_hdr.as_bytes()),
                    IoSlice::new(access_resp.as_bytes()),
                ];
                send_msg_with_fds(stream, &slices, &[]).unwrap();
            }
            VfioUserCmd::DMA_MAP => {
                let reply_hdr = VfioUserHeader {
                    msg_id: req_header.msg_id,
                    cmd: VfioUserCmd::DMA_MAP,
                    msg_size: size_of::<VfioUserHeader>() as u32,
                    flags: VfioUserHeaderFlag::new(VfioUserMessageType::REPLY, false, false),
                    error_no: 0,
                };
                let slices = [IoSlice::new(reply_hdr.as_bytes())];
                send_msg_with_fds(stream, &slices, &[]).unwrap();
            }
            VfioUserCmd::DMA_UNMAP => {
                let (unmap_req, _) = VfioUserDmaUnmap::read_from_prefix(&payload_buf).unwrap();
                let reply_hdr = VfioUserHeader {
                    msg_id: req_header.msg_id,
                    cmd: VfioUserCmd::DMA_UNMAP,
                    msg_size: (size_of::<VfioUserHeader>() + size_of::<VfioUserDmaUnmap>()) as u32,
                    flags: VfioUserHeaderFlag::new(VfioUserMessageType::REPLY, false, false),
                    error_no: 0,
                };
                let slices = [
                    IoSlice::new(reply_hdr.as_bytes()),
                    IoSlice::new(unmap_req.as_bytes()),
                ];
                send_msg_with_fds(stream, &slices, &[]).unwrap();
            }
            _ => {
                let reply_hdr = VfioUserHeader {
                    msg_id: req_header.msg_id,
                    cmd: req_header.cmd,
                    msg_size: size_of::<VfioUserHeader>() as u32,
                    flags: VfioUserHeaderFlag::new(VfioUserMessageType::REPLY, false, true),
                    error_no: libc::ENOSYS as u32,
                };
                let slices = [IoSlice::new(reply_hdr.as_bytes())];
                send_msg_with_fds(stream, &slices, &[]).unwrap();
            }
        }
    }
}

#[test]
fn test_vfio_user_device_full_lifecycle() {
    let (client, server) = UnixStream::pair().unwrap();
    let server_handle = thread::spawn(move || {
        handle_vfio_user_server(&server);
    });

    let session = Arc::new(VfioUserSession::new(client));
    let dev = VfioUserDevice::new(session.clone()).unwrap();

    // 1. Test get_info
    let info = dev.get_info().unwrap();
    assert_eq!(info.num_regions, 2);
    assert_eq!(info.num_irqs, 2);

    // 2. Test get_region_info (including mmaps)
    let reg0 = dev.get_region_info(0).unwrap();
    assert_eq!(reg0.info.size, 0x1000);
    assert!(reg0.info.flags.contains(VfioRegionInfoFlag::MMAP));
    assert_eq!(reg0.mmaps.len(), 1);
    assert_eq!(reg0.mmaps[0].offset, 0);
    assert_eq!(reg0.mmaps[0].size, 0x1000);
    assert_eq!(reg0.mmaps[0].fd_offset, 0);

    let reg1 = dev.get_region_info(1).unwrap();
    assert_eq!(reg1.info.size, 0x1000);
    assert!(!reg1.info.flags.contains(VfioRegionInfoFlag::MMAP));
    assert!(reg1.mmaps.is_empty());

    // 3. Test get_irq_info
    let irq_info = dev.get_irq_info(0).unwrap();
    assert_eq!(irq_info.count, 4);

    // 4. Test read_region and write_region
    let mut read_buf = [0u8; 16];
    dev.read_region(&reg0.info, 0, &mut read_buf).unwrap();
    assert_eq!(read_buf, [0xaa; 16]);

    let write_buf = [0x55; 16];
    dev.write_region(&reg0.info, 0, &write_buf).unwrap();

    // 6. Test set_irq_eventfd and disable_irq
    let eventfd_file = tempfile::tempfile().unwrap();
    let eventfd_borrowed = eventfd_file.as_fd();
    dev.set_irq_eventfd(0, 0, &[Some(eventfd_borrowed)])
        .unwrap();
    dev.disable_irq(0).unwrap();

    // 7. Test reset
    dev.reset().unwrap();

    // 8. Test get_dma_buf_fd (unsupported)
    assert_matches!(dev.get_dma_buf_fd(0, 0, 0x1000), Err(_));

    // 9. Test DMA mapping and UpdateVfioUserMapping
    let arc_anon = ArcMemPages::from_memfd(c"test_mem", 0x2000, None).unwrap();

    let updater = UpdateVfioUserMapping::new(session.clone());
    // RAM add / remove
    assert_matches!(updater.ram_added(0x1000_0000, &arc_anon), Ok(()));
    assert_matches!(updater.ram_removed(0x1000_0000, &arc_anon), Ok(()));

    // Dev mem add / remove
    assert_matches!(updater.dev_mem_added(0x2000_0000, &arc_anon, None), Ok(()));
    assert_matches!(
        updater.dev_mem_removed(0x2000_0000, &arc_anon, None),
        Ok(())
    );

    drop(updater);
    drop(dev);
    drop(session);
    server_handle.join().unwrap();
}

#[test]
fn test_vfio_user_device_region_notifiers() {
    let (client, server) = UnixStream::pair().unwrap();
    let eventfd_a = Notifier::new().unwrap();
    let eventfd_b = Notifier::new().unwrap();

    let server_handle = thread::spawn(move || {
        let mut req_header = VfioUserHeader::default();
        let mut req = VfioUserRegionIoFds::default();
        let mut req_slice = [
            IoSliceMut::new(req_header.as_mut_bytes()),
            IoSliceMut::new(req.as_mut_bytes()),
        ];
        recv_msg_with_fds(&server, &mut req_slice, &mut []).unwrap();

        let plain = VfioUserSubRegionIoeventFd {
            size: 4,
            type_: VfioUserIoFdType::IOEVENTFD,
            ..Default::default()
        };
        let entries = [
            // Two sub-regions sharing one eventfd, the first with a datamatch.
            VfioUserSubRegionIoeventFd {
                offset: 0x100,
                size: 2,
                flags: VfioUserIoeventFdFlag::DATA_MATCH,
                datamatch: 0x2,
                ..plain
            },
            VfioUserSubRegionIoeventFd {
                offset: 0x104,
                ..plain
            },
            // Everything below is dropped.
            VfioUserSubRegionIoeventFd {
                offset: 0x200,
                fd_index: 1,
                type_: VfioUserIoFdType::IOREGIONFD,
                ..plain
            },
            VfioUserSubRegionIoeventFd {
                offset: 0x204,
                fd_index: 1,
                type_: VfioUserIoFdType::IOEVENTFD_SHADOW,
                shadow_mem_fd_index: 1,
                ..plain
            },
            VfioUserSubRegionIoeventFd {
                offset: 0x208,
                fd_index: 1,
                flags: VfioUserIoeventFdFlag::PIO,
                ..plain
            },
            VfioUserSubRegionIoeventFd {
                offset: 0x20c,
                fd_index: 7,
                ..plain
            },
            // A second eventfd.
            VfioUserSubRegionIoeventFd {
                offset: 0x300,
                fd_index: 1,
                ..plain
            },
        ];
        let reply = VfioUserRegionIoFds {
            argsz: (size_of::<VfioUserRegionIoFds>() + size_of_val(&entries)) as u32,
            flags: 0,
            index: req.index,
            count: entries.len() as u32,
        };
        let reply_hdr = VfioUserHeader {
            msg_id: req_header.msg_id,
            cmd: req_header.cmd,
            msg_size: (size_of::<VfioUserHeader>() + reply.argsz as usize) as u32,
            flags: VfioUserHeaderFlag::new(VfioUserMessageType::REPLY, false, false),
            error_no: 0,
        };
        let slices = [
            IoSlice::new(reply_hdr.as_bytes()),
            IoSlice::new(reply.as_bytes()),
            IoSlice::new(entries.as_bytes()),
        ];
        let fds = [eventfd_a.as_fd(), eventfd_b.as_fd()];
        send_msg_with_fds(&server, &slices, &fds).unwrap();
    });

    let session = Arc::new(VfioUserSession::new(client));
    let dev = VfioUserDevice::new(session).unwrap();
    let notifiers = dev.get_region_notifiers(1).unwrap();
    server_handle.join().unwrap();

    assert_eq!(notifiers.len(), 3);
    assert_eq!(notifiers[0].offset, 0x100);
    assert_eq!(notifiers[0].size, 2);
    assert_eq!(notifiers[0].datamatch, Some(0x2));
    assert_eq!(notifiers[1].offset, 0x104);
    assert_eq!(notifiers[1].size, 4);
    assert_eq!(notifiers[1].datamatch, None);
    assert_eq!(notifiers[2].offset, 0x300);
    // Sub-regions sharing a file descriptor share one notifier.
    assert!(Arc::ptr_eq(&notifiers[0].notifier, &notifiers[1].notifier));
    assert!(!Arc::ptr_eq(&notifiers[0].notifier, &notifiers[2].notifier));
}

fn serve_one_region_info(
    server: &UnixStream,
    mut info: VfioRegionInfo,
    cap_payload: &[u8],
    fds: &[BorrowedFd<'_>],
) {
    let mut req_header = VfioUserHeader::default();
    let mut req = VfioRegionInfo::default();
    let mut req_slice = [
        IoSliceMut::new(req_header.as_mut_bytes()),
        IoSliceMut::new(req.as_mut_bytes()),
    ];
    recv_msg_with_fds(server, &mut req_slice, &mut []).unwrap();
    assert_eq!(req_header.cmd, VfioUserCmd::DEVICE_GET_REGION_INFO);

    info.index = req.index;
    info.argsz = (size_of::<VfioRegionInfo>() + cap_payload.len()) as u32;
    let reply_hdr = VfioUserHeader {
        msg_id: req_header.msg_id,
        cmd: req_header.cmd,
        msg_size: (size_of::<VfioUserHeader>() + info.argsz as usize) as u32,
        flags: VfioUserHeaderFlag::new(VfioUserMessageType::REPLY, false, false),
        error_no: 0,
    };
    let slices = [
        IoSlice::new(reply_hdr.as_bytes()),
        IoSlice::new(info.as_bytes()),
        IoSlice::new(cap_payload),
    ];
    send_msg_with_fds(server, &slices, fds).unwrap();
}

#[test]
fn test_vfio_user_device_sparse_mmap_fds() {
    let page = device::host_page_size();
    let (client, server) = UnixStream::pair().unwrap();
    let fd0 = tempfile::tempfile().unwrap();
    let fd1 = tempfile::tempfile().unwrap();

    let server_handle = thread::spawn(move || {
        let mut cap_payload = Vec::new();
        let cap_offset = size_of::<VfioRegionInfo>() as u32;
        let msix_hdr = VfioInfoCapHeader {
            id: VfioRegionInfoCap::MSIX_MAPPABLE.raw(),
            version: 1,
            next: cap_offset + size_of::<VfioInfoCapHeader>() as u32,
        };
        cap_payload.extend_from_slice(msix_hdr.as_bytes());
        let cap = VfioRegionInfoCapSparseMmapFds {
            header: VfioInfoCapHeader {
                id: VfioUserRegionInfoCap::SPARSE_MMAP_FDS.raw(),
                version: 1,
                next: 0,
            },
            nr_areas: 3,
            reserved: 0,
        };
        // Intentionally unsorted; two areas share fd_index 0, third uses fd_index 1.
        let areas = [
            VfioRegionSparseMmapFdArea {
                offset: page * 6,
                fd_offset: page * 2,
                size: page * 2,
                fd_index: 1,
                pad: 0,
            },
            VfioRegionSparseMmapFdArea {
                offset: page,
                fd_offset: 0,
                size: page,
                fd_index: 0,
                pad: 0,
            },
            VfioRegionSparseMmapFdArea {
                offset: page * 3,
                fd_offset: page * 5,
                size: page,
                fd_index: 0,
                pad: 0,
            },
        ];
        cap_payload.extend_from_slice(cap.as_bytes());
        cap_payload.extend_from_slice(areas.as_bytes());

        let info = VfioRegionInfo {
            flags: VfioRegionInfoFlag::READ
                | VfioRegionInfoFlag::WRITE
                | VfioRegionInfoFlag::MMAP
                | VfioRegionInfoFlag::CAPS,
            cap_offset,
            size: page * 8,
            offset: page * 100, // Must NOT be added to area.fd_offset.
            ..Default::default()
        };
        serve_one_region_info(&server, info, &cap_payload, &[fd0.as_fd(), fd1.as_fd()]);
    });

    let session = Arc::new(VfioUserSession::new(client));
    let dev = VfioUserDevice::new(session).unwrap();
    let region = dev.get_region_info(0).unwrap();
    server_handle.join().unwrap();

    assert_eq!(region.mmaps.len(), 3);
    assert_eq!(region.mmaps[0].offset, page);
    assert_eq!(region.mmaps[0].size, page);
    assert_eq!(region.mmaps[0].fd_offset, 0);
    assert_eq!(region.mmaps[1].offset, page * 3);
    assert_eq!(region.mmaps[1].size, page);
    assert_eq!(region.mmaps[1].fd_offset, page * 5);
    assert_eq!(region.mmaps[2].offset, page * 6);
    assert_eq!(region.mmaps[2].size, page * 2);
    assert_eq!(region.mmaps[2].fd_offset, page * 2);
    assert!(Arc::ptr_eq(&region.mmaps[0].fd, &region.mmaps[1].fd));
    assert!(!Arc::ptr_eq(&region.mmaps[0].fd, &region.mmaps[2].fd));
}

#[test]
fn test_vfio_user_device_sparse_mmap_single_fd() {
    let page = device::host_page_size();
    let (client, server) = UnixStream::pair().unwrap();
    let fd = tempfile::tempfile().unwrap();

    let server_handle = thread::spawn(move || {
        let cap_offset = size_of::<VfioRegionInfo>() as u32;
        let cap = VfioRegionInfoCapSparseMmap {
            header: VfioInfoCapHeader {
                id: VfioRegionInfoCap::SPARSE_MMAP.raw(),
                version: 1,
                next: 0,
            },
            nr_areas: 2,
            reserved: 0,
        };
        let areas = [
            VfioRegionSparseMmapArea {
                offset: page * 4,
                size: page,
            },
            VfioRegionSparseMmapArea {
                offset: page,
                size: page * 2,
            },
        ];
        let mut cap_payload = Vec::new();
        cap_payload.extend_from_slice(cap.as_bytes());
        cap_payload.extend_from_slice(areas.as_bytes());
        let info = VfioRegionInfo {
            flags: VfioRegionInfoFlag::READ
                | VfioRegionInfoFlag::WRITE
                | VfioRegionInfoFlag::MMAP
                | VfioRegionInfoFlag::CAPS,
            cap_offset,
            size: page * 8,
            offset: page * 10,
            ..Default::default()
        };
        serve_one_region_info(&server, info, &cap_payload, &[fd.as_fd()]);
    });

    let session = Arc::new(VfioUserSession::new(client));
    let dev = VfioUserDevice::new(session).unwrap();
    let region = dev.get_region_info(0).unwrap();
    server_handle.join().unwrap();

    assert_eq!(region.mmaps.len(), 2);
    assert_eq!(region.mmaps[0].offset, page);
    assert_eq!(region.mmaps[0].size, page * 2);
    assert_eq!(region.mmaps[0].fd_offset, page * 11);
    assert_eq!(region.mmaps[1].offset, page * 4);
    assert_eq!(region.mmaps[1].size, page);
    assert_eq!(region.mmaps[1].fd_offset, page * 14);
    assert!(Arc::ptr_eq(&region.mmaps[0].fd, &region.mmaps[1].fd));
}

#[test]
fn test_vfio_user_device_sparse_mmap_fds_errors() {
    let page = device::host_page_size();
    let cap_offset = size_of::<VfioRegionInfo>() as u32;
    let base_info = VfioRegionInfo {
        flags: VfioRegionInfoFlag::READ
            | VfioRegionInfoFlag::WRITE
            | VfioRegionInfoFlag::MMAP
            | VfioRegionInfoFlag::CAPS,
        cap_offset,
        size: page * 4,
        offset: 0,
        ..Default::default()
    };

    // 1. Conflicting SPARSE_MMAP + SPARSE_MMAP_FDS
    {
        let (client, server) = UnixStream::pair().unwrap();
        let fd = tempfile::tempfile().unwrap();
        let info = base_info.clone();
        let server_handle = thread::spawn(move || {
            let cap2_off = cap_offset + size_of::<VfioRegionInfoCapSparseMmap>() as u32;
            let cap1 = VfioRegionInfoCapSparseMmap {
                header: VfioInfoCapHeader {
                    id: VfioRegionInfoCap::SPARSE_MMAP.raw(),
                    version: 1,
                    next: cap2_off,
                },
                nr_areas: 0,
                reserved: 0,
            };
            let cap2 = VfioRegionInfoCapSparseMmapFds {
                header: VfioInfoCapHeader {
                    id: VfioUserRegionInfoCap::SPARSE_MMAP_FDS.raw(),
                    version: 1,
                    next: 0,
                },
                nr_areas: 0,
                reserved: 0,
            };
            let mut payload = Vec::new();
            payload.extend_from_slice(cap1.as_bytes());
            payload.extend_from_slice(cap2.as_bytes());
            serve_one_region_info(&server, info, &payload, &[fd.as_fd()]);
        });
        let dev = VfioUserDevice::new(Arc::new(VfioUserSession::new(client))).unwrap();
        assert_matches!(
            dev.get_region_info(0),
            Err(Error::RegionCap {
                detail: "conflicting sparse mmap capabilities",
                ..
            })
        );
        server_handle.join().unwrap();
    }

    // 2. Zero-sized area is forbidden in SPARSE_MMAP_FDS
    {
        let (client, server) = UnixStream::pair().unwrap();
        let fd = tempfile::tempfile().unwrap();
        let info = base_info.clone();
        let server_handle = thread::spawn(move || {
            let cap = VfioRegionInfoCapSparseMmapFds {
                header: VfioInfoCapHeader {
                    id: VfioUserRegionInfoCap::SPARSE_MMAP_FDS.raw(),
                    version: 1,
                    next: 0,
                },
                nr_areas: 1,
                reserved: 0,
            };
            let area = VfioRegionSparseMmapFdArea {
                offset: 0,
                fd_offset: 0,
                size: 0,
                fd_index: 0,
                pad: 0,
            };
            let mut payload = Vec::new();
            payload.extend_from_slice(cap.as_bytes());
            payload.extend_from_slice(area.as_bytes());
            serve_one_region_info(&server, info, &payload, &[fd.as_fd()]);
        });
        let dev = VfioUserDevice::new(Arc::new(VfioUserSession::new(client))).unwrap();
        assert_matches!(
            dev.get_region_info(0),
            Err(Error::SparseMmapArea {
                detail: "zero-sized area",
                ..
            })
        );
        server_handle.join().unwrap();
    }

    // 3. fd_index out of range
    {
        let (client, server) = UnixStream::pair().unwrap();
        let fd = tempfile::tempfile().unwrap();
        let info = base_info.clone();
        let server_handle = thread::spawn(move || {
            let cap = VfioRegionInfoCapSparseMmapFds {
                header: VfioInfoCapHeader {
                    id: VfioUserRegionInfoCap::SPARSE_MMAP_FDS.raw(),
                    version: 1,
                    next: 0,
                },
                nr_areas: 1,
                reserved: 0,
            };
            let area = VfioRegionSparseMmapFdArea {
                offset: 0,
                fd_offset: 0,
                size: page,
                fd_index: 1,
                pad: 0,
            };
            let mut payload = Vec::new();
            payload.extend_from_slice(cap.as_bytes());
            payload.extend_from_slice(area.as_bytes());
            serve_one_region_info(&server, info, &payload, &[fd.as_fd()]);
        });
        let dev = VfioUserDevice::new(Arc::new(VfioUserSession::new(client))).unwrap();
        assert_matches!(
            dev.get_region_info(0),
            Err(Error::SparseMmapArea {
                detail: "fd_index out of range",
                ..
            })
        );
        server_handle.join().unwrap();
    }

    // 4. Too many FDs (more than nr_areas)
    {
        let (client, server) = UnixStream::pair().unwrap();
        let f1 = tempfile::tempfile().unwrap();
        let f2 = tempfile::tempfile().unwrap();
        let info = base_info.clone();
        let server_handle = thread::spawn(move || {
            let cap = VfioRegionInfoCapSparseMmapFds {
                header: VfioInfoCapHeader {
                    id: VfioUserRegionInfoCap::SPARSE_MMAP_FDS.raw(),
                    version: 1,
                    next: 0,
                },
                nr_areas: 1,
                reserved: 0,
            };
            let area = VfioRegionSparseMmapFdArea {
                offset: 0,
                fd_offset: 0,
                size: page,
                fd_index: 0,
                pad: 0,
            };
            let mut payload = Vec::new();
            payload.extend_from_slice(cap.as_bytes());
            payload.extend_from_slice(area.as_bytes());
            serve_one_region_info(&server, info, &payload, &[f1.as_fd(), f2.as_fd()]);
        });
        let dev = VfioUserDevice::new(Arc::new(VfioUserSession::new(client))).unwrap();
        assert_matches!(
            dev.get_region_info(0),
            Err(Error::RegionCap {
                detail: "invalid fd count for sparse mmap fds",
                ..
            })
        );
        server_handle.join().unwrap();
    }

    // 5. Unaligned fd_offset -> hard error
    {
        let (client, server) = UnixStream::pair().unwrap();
        let fd = tempfile::tempfile().unwrap();
        let info = base_info;
        let server_handle = thread::spawn(move || {
            let cap = VfioRegionInfoCapSparseMmapFds {
                header: VfioInfoCapHeader {
                    id: VfioUserRegionInfoCap::SPARSE_MMAP_FDS.raw(),
                    version: 1,
                    next: 0,
                },
                nr_areas: 1,
                reserved: 0,
            };
            let area = VfioRegionSparseMmapFdArea {
                offset: 0,
                fd_offset: 0x200,
                size: page,
                fd_index: 0,
                pad: 0,
            };
            let mut payload = Vec::new();
            payload.extend_from_slice(cap.as_bytes());
            payload.extend_from_slice(area.as_bytes());
            serve_one_region_info(&server, info, &payload, &[fd.as_fd()]);
        });
        let dev = VfioUserDevice::new(Arc::new(VfioUserSession::new(client))).unwrap();
        assert_matches!(
            dev.get_region_info(0),
            Err(Error::SparseMmapArea {
                detail: "not page-aligned",
                ..
            })
        );
        server_handle.join().unwrap();
    }
}
