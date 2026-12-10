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

use std::io::{self, Read};
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::Path;

use libc::{
    CMSG_DATA, CMSG_FIRSTHDR, CMSG_LEN, CMSG_SPACE, EFD_CLOEXEC, EFD_NONBLOCK, MSG_NOSIGNAL,
    SCM_RIGHTS, SOL_SOCKET, c_void, eventfd, iovec, msghdr, read, sendmsg, write,
};
use mio::unix::SourceFd;
use vmm_core::host::abi::{MAX_RAM_SLOTS, ShmGuestRamSlot};
use vmm_io::host::VirtioQueueConfig;
use zerocopy::{AsBytes, FromBytes, FromZeroes};

const VHOST_USER_VERSION: u32 = 0x1;
const VHOST_USER_REPLY_MASK: u32 = 1 << 2;
const VHOST_USER_NEED_REPLY: u32 = 1 << 3;

const VHOST_USER_GET_FEATURES: u32 = 1;
const VHOST_USER_SET_FEATURES: u32 = 2;
const VHOST_USER_SET_OWNER: u32 = 3;
const VHOST_USER_RESET_OWNER: u32 = 4;
const VHOST_USER_SET_MEM_TABLE: u32 = 5;
const VHOST_USER_SET_VRING_NUM: u32 = 8;
const VHOST_USER_SET_VRING_ADDR: u32 = 9;
const VHOST_USER_SET_VRING_BASE: u32 = 10;
const VHOST_USER_SET_VRING_KICK: u32 = 12;
const VHOST_USER_SET_VRING_CALL: u32 = 13;
const VHOST_USER_GET_PROTOCOL_FEATURES: u32 = 15;
const VHOST_USER_SET_PROTOCOL_FEATURES: u32 = 16;
const VHOST_USER_SET_VRING_ENABLE: u32 = 18;
const VHOST_USER_RESET_DEVICE: u32 = 34;

pub const VHOST_USER_F_PROTOCOL_FEATURES: u64 = 1 << 30;
const VHOST_USER_PROTOCOL_F_MQ: u64 = 1 << 0;
const VHOST_USER_PROTOCOL_F_REPLY_ACK: u64 = 1 << 3;
const VHOST_USER_PROTOCOL_F_RESET_DEVICE: u64 = 1 << 13;

const MAX_MEM_TABLE_REGIONS: usize = 8;

#[repr(C)]
#[derive(Clone, Copy, Default, AsBytes, FromBytes, FromZeroes)]
struct VhostUserHeader {
    request: u32,
    flags: u32,
    size: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, AsBytes)]
struct VhostUserMemHeader {
    nregions: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, AsBytes)]
struct VhostUserMemoryRegion {
    guest_phys_addr: u64,
    memory_size: u64,
    userspace_addr: u64,
    mmap_offset: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default, AsBytes)]
struct VhostUserVringState {
    index: u32,
    num: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, AsBytes)]
struct VhostUserVringAddr {
    index: u32,
    flags: u32,
    desc_user_addr: u64,
    used_user_addr: u64,
    avail_user_addr: u64,
    log_guest_addr: u64,
}

pub struct VhostUserQueue {
    kick_fd: OwnedFd,
    call_fd: OwnedFd,
    pub call_token: mio::Token,
}

pub struct VhostUserFrontend {
    dev: u64,
    device_id: u16,
    stream: UnixStream,
    backend_features: u64,
    has_protocol_features: bool,
    negotiated_proto: u64,
    active_queues: Vec<Option<VhostUserQueue>>,
}

impl VhostUserFrontend {
    pub fn connect(dev: u64, device_id: u16, socket_path: &Path) -> io::Result<Self> {
        let mut stream = UnixStream::connect(socket_path).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!(
                    "vhost-user dev {dev}: connect '{}' failed: {e}",
                    socket_path.display()
                ),
            )
        })?;

        send_msg(&stream, VHOST_USER_SET_OWNER, &[], &[], false)?;
        let backend_features = recv_u64_reply(&mut stream, VHOST_USER_GET_FEATURES, &[])?;

        let has_protocol_features = (backend_features & VHOST_USER_F_PROTOCOL_FEATURES) != 0;
        let mut negotiated_proto = 0u64;
        if has_protocol_features {
            let backend_proto =
                recv_u64_reply(&mut stream, VHOST_USER_GET_PROTOCOL_FEATURES, &[])?;
            negotiated_proto = backend_proto
                & (VHOST_USER_PROTOCOL_F_MQ
                    | VHOST_USER_PROTOCOL_F_REPLY_ACK
                    | VHOST_USER_PROTOCOL_F_RESET_DEVICE);
            send_msg(
                &stream,
                VHOST_USER_SET_PROTOCOL_FEATURES,
                &negotiated_proto.to_le_bytes(),
                &[],
                false,
            )?;
        }

        Ok(Self {
            dev,
            device_id,
            stream,
            backend_features,
            has_protocol_features,
            negotiated_proto,
            active_queues: Vec::new(),
        })
    }

    pub fn backend_features(&self) -> u64 {
        self.backend_features
    }

    fn reply_ack(&self) -> bool {
        (self.negotiated_proto & VHOST_USER_PROTOCOL_F_REPLY_ACK) != 0
    }

    fn send_cmd(&mut self, request: u32, payload: &[u8], fds: &[RawFd]) -> io::Result<()> {
        let ack = self.reply_ack();
        send_msg(&self.stream, request, payload, fds, ack)?;
        if ack {
            let status = read_u64_ack(&mut self.stream, request)?;
            if status != 0 {
                return Err(io::Error::other(format!(
                    "vhost-user dev {} request {request} returned status {status}",
                    self.dev
                )));
            }
        }
        Ok(())
    }

    pub fn start(
        &mut self,
        driver_features: u64,
        queues: &[VirtioQueueConfig],
        ram_slots: &[ShmGuestRamSlot; MAX_RAM_SLOTS],
        ram_base: u64,
        ram_len: u64,
        ram_fd: RawFd,
        registry: &mio::Registry,
        token_base: usize,
    ) -> io::Result<()> {
        self.deregister_queues(registry);

        let mut regions = Vec::new();
        let mut region_fds = Vec::new();
        for slot in ram_slots {
            if slot.active == 0 || slot.size == 0 {
                continue;
            }
            if regions.len() >= MAX_MEM_TABLE_REGIONS {
                return Err(io::Error::other(
                    "vhost-user SET_MEM_TABLE supports at most 8 RAM regions",
                ));
            }
            let shm_end = slot
                .shm_offset
                .checked_add(slot.size)
                .ok_or_else(|| io::Error::other("vhost-user RAM slot offset overflow"))?;
            if shm_end > ram_len || ram_base == 0 {
                return Err(io::Error::other(format!(
                    "vhost-user dev {}: RAM slot gpa={:#x} size={:#x} out of arena bounds",
                    self.dev, slot.gpa, slot.size
                )));
            }
            regions.push(VhostUserMemoryRegion {
                guest_phys_addr: slot.gpa,
                memory_size: slot.size,
                userspace_addr: ram_base + slot.shm_offset,
                mmap_offset: slot.shm_offset,
            });
            region_fds.push(ram_fd);
        }

        let mut mem_payload = Vec::with_capacity(
            size_of::<VhostUserMemHeader>() + regions.len() * size_of::<VhostUserMemoryRegion>(),
        );
        mem_payload.extend_from_slice(
            VhostUserMemHeader {
                nregions: regions.len() as u32,
                padding: 0,
            }
            .as_bytes(),
        );
        for r in &regions {
            mem_payload.extend_from_slice(r.as_bytes());
        }
        self.send_cmd(VHOST_USER_SET_MEM_TABLE, &mem_payload, &region_fds)?;

        let mut feats = driver_features & self.backend_features;
        if self.has_protocol_features {
            feats |= VHOST_USER_F_PROTOCOL_FEATURES;
        }
        self.send_cmd(VHOST_USER_SET_FEATURES, &feats.to_le_bytes(), &[])?;

        self.active_queues = (0..queues.len()).map(|_| None).collect();
        for (q_idx, q) in queues.iter().enumerate() {
            if !q.enabled || q.size == 0 {
                continue;
            }
            let desc_hva = gpa_to_hva(ram_slots, ram_base, ram_len, q.desc_gpa)?;
            let used_hva = gpa_to_hva(ram_slots, ram_base, ram_len, q.used_gpa)?;
            let avail_hva = gpa_to_hva(ram_slots, ram_base, ram_len, q.avail_gpa)?;

            let kick_fd = new_eventfd()?;
            let call_fd = new_eventfd()?;

            let state_num = VhostUserVringState {
                index: q_idx as u32,
                num: q.size as u32,
            };
            self.send_cmd(VHOST_USER_SET_VRING_NUM, state_num.as_bytes(), &[])?;

            let state_base = VhostUserVringState {
                index: q_idx as u32,
                num: 0,
            };
            self.send_cmd(VHOST_USER_SET_VRING_BASE, state_base.as_bytes(), &[])?;

            let addr = VhostUserVringAddr {
                index: q_idx as u32,
                flags: 0,
                desc_user_addr: desc_hva,
                used_user_addr: used_hva,
                avail_user_addr: avail_hva,
                log_guest_addr: 0,
            };
            self.send_cmd(VHOST_USER_SET_VRING_ADDR, addr.as_bytes(), &[])?;

            let q_u64 = (q_idx as u64).to_le_bytes();
            self.send_cmd(VHOST_USER_SET_VRING_CALL, &q_u64, &[call_fd.as_raw_fd()])?;

            let token = mio::Token(token_base + q_idx);
            let mut call_raw = call_fd.as_raw_fd();
            registry.register(&mut SourceFd(&mut call_raw), token, mio::Interest::READABLE)?;

            if let Err(e) =
                self.send_cmd(VHOST_USER_SET_VRING_KICK, &q_u64, &[kick_fd.as_raw_fd()])
            {
                let _ = registry.deregister(&mut SourceFd(&mut call_raw));
                return Err(e);
            }

            if self.has_protocol_features {
                let enable = VhostUserVringState {
                    index: q_idx as u32,
                    num: 1,
                };
                if let Err(e) =
                    self.send_cmd(VHOST_USER_SET_VRING_ENABLE, enable.as_bytes(), &[])
                {
                    let _ = registry.deregister(&mut SourceFd(&mut call_raw));
                    return Err(e);
                }
            }

            self.active_queues[q_idx] = Some(VhostUserQueue {
                kick_fd,
                call_fd,
                call_token: token,
            });
        }

        let _ = self.device_id;
        Ok(())
    }

    pub fn notify_queue(&self, queue_index: u16) -> io::Result<()> {
        if let Some(Some(q)) = self.active_queues.get(queue_index as usize) {
            let val = 1u64;
            let rc = unsafe {
                write(
                    q.kick_fd.as_raw_fd(),
                    &val as *const u64 as *const c_void,
                    8,
                )
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::WouldBlock {
                    return Err(err);
                }
            }
        }
        Ok(())
    }

    pub fn drain_call_fd(&self, queue_index: u16) -> bool {
        let Some(Some(q)) = self.active_queues.get(queue_index as usize) else {
            return false;
        };
        let mut val = 0u64;
        let rc = unsafe {
            read(
                q.call_fd.as_raw_fd(),
                &mut val as *mut u64 as *mut c_void,
                8,
            )
        };
        rc > 0 || (rc < 0 && io::Error::last_os_error().kind() != io::ErrorKind::WouldBlock)
    }

    pub fn deregister_queues(&mut self, registry: &mio::Registry) {
        for q_opt in self.active_queues.drain(..) {
            if let Some(q) = q_opt {
                let mut fd = q.call_fd.as_raw_fd();
                let _ = registry.deregister(&mut SourceFd(&mut fd));
            }
        }
    }

    pub fn reset(&mut self, registry: &mio::Registry) -> io::Result<()> {
        let nq = self.active_queues.len();
        self.deregister_queues(registry);
        if self.has_protocol_features {
            for q_idx in 0..nq {
                let disable = VhostUserVringState {
                    index: q_idx as u32,
                    num: 0,
                };
                let _ = self.send_cmd(VHOST_USER_SET_VRING_ENABLE, disable.as_bytes(), &[]);
            }
            if (self.negotiated_proto & VHOST_USER_PROTOCOL_F_RESET_DEVICE) != 0 {
                let _ = self.send_cmd(VHOST_USER_RESET_DEVICE, &[], &[]);
                return Ok(());
            }
        }
        if nq > 0 {
            let _ = self.send_cmd(VHOST_USER_RESET_OWNER, &[], &[]);
        }
        Ok(())
    }
}

fn new_eventfd() -> io::Result<OwnedFd> {
    let fd = unsafe { eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn gpa_to_hva(
    ram_slots: &[ShmGuestRamSlot; MAX_RAM_SLOTS],
    ram_base: u64,
    ram_len: u64,
    gpa: u64,
) -> io::Result<u64> {
    if ram_base == 0 {
        return Err(io::Error::other("guest RAM not yet mapped"));
    }
    for slot in ram_slots {
        if slot.active != 0 && gpa >= slot.gpa && gpa < slot.gpa + slot.size {
            let shm_off = slot.shm_offset + (gpa - slot.gpa);
            if shm_off >= ram_len {
                break;
            }
            return Ok(ram_base + shm_off);
        }
    }
    Err(io::Error::other(format!(
        "vhost-user: unmapped queue GPA {gpa:#x}"
    )))
}

fn send_msg(
    stream: &UnixStream,
    request: u32,
    payload: &[u8],
    fds: &[RawFd],
    need_reply: bool,
) -> io::Result<()> {
    let mut flags = VHOST_USER_VERSION;
    if need_reply {
        flags |= VHOST_USER_NEED_REPLY;
    }
    let hdr = VhostUserHeader {
        request,
        flags,
        size: payload.len() as u32,
    };

    let mut iov = [
        iovec {
            iov_base: hdr.as_bytes().as_ptr() as *mut c_void,
            iov_len: size_of::<VhostUserHeader>(),
        },
        iovec {
            iov_base: payload.as_ptr() as *mut c_void,
            iov_len: payload.len(),
        },
    ];
    let iovlen = if payload.is_empty() { 1 } else { 2 };

    let mut cmsg_buf = Vec::<u64>::new();
    let (ctrl_ptr, ctrl_len) = if !fds.is_empty() {
        let fd_bytes = fds.len() * size_of::<RawFd>();
        let space = unsafe { CMSG_SPACE(fd_bytes as u32) } as usize;
        cmsg_buf.resize(space.div_ceil(size_of::<u64>()), 0u64);
        let ptr = cmsg_buf.as_mut_ptr() as *mut c_void;
        let mut msg_tmp: msghdr = unsafe { std::mem::zeroed() };
        msg_tmp.msg_iov = iov.as_mut_ptr();
        msg_tmp.msg_iovlen = iovlen;
        msg_tmp.msg_control = ptr;
        msg_tmp.msg_controllen = space as _;
        unsafe {
            let cmsg = CMSG_FIRSTHDR(&msg_tmp);
            (*cmsg).cmsg_level = SOL_SOCKET;
            (*cmsg).cmsg_type = SCM_RIGHTS;
            (*cmsg).cmsg_len = CMSG_LEN(fd_bytes as u32) as _;
            std::ptr::copy_nonoverlapping(fds.as_ptr(), CMSG_DATA(cmsg) as *mut RawFd, fds.len());
        }
        (ptr, space)
    } else {
        (std::ptr::null_mut(), 0usize)
    };

    let mut msg: msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = iov.as_mut_ptr();
    msg.msg_iovlen = iovlen;
    msg.msg_control = ctrl_ptr;
    msg.msg_controllen = ctrl_len as _;

    loop {
        let rc = unsafe { sendmsg(stream.as_raw_fd(), &msg, MSG_NOSIGNAL) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        let expected = size_of::<VhostUserHeader>() + payload.len();
        if rc as usize != expected {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                format!("short vhost-user sendmsg: {rc} != {expected}"),
            ));
        }
        return Ok(());
    }
}

fn recv_hdr_and_u64(stream: &mut UnixStream, expected_req: u32) -> io::Result<u64> {
    let mut hdr_buf = [0u8; size_of::<VhostUserHeader>()];
    stream.read_exact(&mut hdr_buf)?;
    let hdr = VhostUserHeader::read_from(&hdr_buf)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad vhost-user header"))?;
    if hdr.request != expected_req || (hdr.flags & VHOST_USER_REPLY_MASK) == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "unexpected vhost-user reply: req={} flags={:#x} (expected req={expected_req})",
                hdr.request, hdr.flags
            ),
        ));
    }
    if hdr.size as usize != size_of::<u64>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "unexpected vhost-user u64 reply size {} for req {expected_req}",
                hdr.size
            ),
        ));
    }
    let mut val_buf = [0u8; 8];
    stream.read_exact(&mut val_buf)?;
    Ok(u64::from_le_bytes(val_buf))
}

fn recv_u64_reply(stream: &mut UnixStream, request: u32, payload: &[u8]) -> io::Result<u64> {
    send_msg(stream, request, payload, &[], false)?;
    recv_hdr_and_u64(stream, request)
}

fn read_u64_ack(stream: &mut UnixStream, request: u32) -> io::Result<u64> {
    recv_hdr_and_u64(stream, request)
}
