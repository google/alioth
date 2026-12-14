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

mod conn;
mod muxer;

use std::collections::{HashMap, VecDeque};
use std::fmt::Debug;
use std::io::{self, BufRead, BufReader, ErrorKind, IoSlice, IoSliceMut, Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::{fs, iter, mem};

use libc::{SO_SNDBUF, SOL_SOCKET, socklen_t};
use mio::event::Event;
use mio::unix::SourceFd;
use mio::{Interest, Registry, Token};
use serde::Deserialize;
use serde_aco::Help;
use zerocopy::{FromBytes, IntoBytes};

use crate::ffi;
use crate::sync::notifier::Notifier;
use crate::virtio::dev::vsock::uds_vsock::conn::{
    GuestResponseDecision, HostReadableDecision, PeerCredit, TxRwDecision,
};
use crate::virtio::dev::vsock::uds_vsock::muxer::{ConnKey, ConnToken, MuxerSm, RxWork};
use crate::virtio::dev::vsock::{
    ShutdownFlag, VSOCK_CID_HOST, VsockConfig, VsockFeature, VsockHeader, VsockOp, VsockVirtq,
};
use crate::virtio::dev::{DevSpec, Virtio, WorkerParam};
use crate::virtio::queue::{DescChain, Queue, Status, VirtQueue};
use crate::virtio::worker::mio::{ActiveMio, Mio, VirtioMio};
use crate::virtio::{DeviceId, FEATURE_BUILT_IN, IrqSender, Result, error};

const HEADER_SIZE: usize = mem::size_of::<VsockHeader>();
const MAX_CONNECT_LINE: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Help)]
pub struct UdsVsockSpec {
    /// Vsock context id.
    pub cid: u32,
    /// Host-side Unix domain socket path.
    pub path: Box<Path>,
}

impl DevSpec for UdsVsockSpec {
    type Device = UdsVsock;

    fn build(self, name: impl Into<Arc<str>>) -> Result<UdsVsock> {
        UdsVsock::new(self, name)
    }
}

/// Host-side socket resources for a single connection tracked in [`MuxerSm`].
///
/// The socket is explicitly shut down on drop, so that the host peer sees the
/// end of the stream at once. Closing the descriptors does not guarantee that:
/// a process forked in the meantime holds copies of them until it calls `exec`.
#[derive(Debug)]
struct ConnIo {
    reader: BufReader<UnixStream>,
    writer: UnixStream,
    tx_pending: VecDeque<u8>,
}

impl ConnIo {
    fn new(reader: BufReader<UnixStream>, writer: UnixStream) -> Self {
        Self {
            reader,
            writer,
            tx_pending: VecDeque::new(),
        }
    }

    fn as_fd(&self) -> BorrowedFd<'_> {
        self.reader.get_ref().as_fd()
    }

    /// Probe whether the host socket has reached EOF without losing unread bytes
    /// (unread bytes remain buffered inside `BufReader`).
    fn probe_eof(&mut self) -> bool {
        match self.reader.fill_buf() {
            Ok([]) => true,
            Ok(_) => false,
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted => {
                false
            }
            Err(_) => true,
        }
    }

    /// Flush queued guest->host bytes, returning `(accepted_bytes, remaining_pending, host_lost)`.
    fn flush_tx_pending(&mut self) -> (u32, u32, bool) {
        let mut accepted: u32 = 0;
        while !self.tx_pending.is_empty() {
            let (front, _) = self.tx_pending.as_slices();
            match self.writer.write(front) {
                Ok(0) => {
                    self.tx_pending.clear();
                    return (accepted, 0, true);
                }
                Ok(n) => {
                    self.tx_pending.drain(..n);
                    accepted = accepted.saturating_add(n as u32);
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(_) => {
                    self.tx_pending.clear();
                    return (accepted, 0, true);
                }
            }
        }
        (accepted, self.tx_pending.len() as u32, false)
    }

    /// Write `len` bytes from `body` + `buffers` to the host socket.
    ///
    /// Fast path when `tx_pending` is empty: writes directly without copying.
    /// Returns `(accepted_bytes, remaining_pending, host_lost)`.
    fn write_tx_data(&mut self, body: &[u8], buffers: &[IoSlice], len: usize) -> (u32, u32, bool) {
        let mut remain = len;
        let slices = iter::once(body).chain(buffers.iter().map(|b| b.as_ref()));

        if !self.tx_pending.is_empty() {
            for slice in slices {
                if remain == 0 {
                    break;
                }
                let n = remain.min(slice.len());
                self.tx_pending.extend(&slice[..n]);
                remain -= n;
            }
            return self.flush_tx_pending();
        }

        let mut accepted: u32 = 0;
        let mut blocked = false;
        for slice in slices {
            if remain == 0 {
                break;
            }
            let n = remain.min(slice.len());
            let mut chunk = &slice[..n];
            remain -= n;
            if blocked {
                self.tx_pending.extend(chunk);
                continue;
            }
            while !chunk.is_empty() {
                match self.writer.write(chunk) {
                    Ok(0) => {
                        self.tx_pending.clear();
                        return (accepted, 0, true);
                    }
                    Ok(written) => {
                        accepted = accepted.saturating_add(written as u32);
                        chunk = &chunk[written..];
                    }
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        self.tx_pending.extend(chunk);
                        blocked = true;
                        break;
                    }
                    Err(_) => {
                        self.tx_pending.clear();
                        return (accepted, 0, true);
                    }
                }
            }
        }
        (accepted, self.tx_pending.len() as u32, false)
    }

    /// Read up to `max_len` bytes from `self.reader` directly into `buffers`
    /// (after skipping `HEADER_SIZE` bytes). Returns `(nread, would_block, eof)`.
    fn read_into_rx(&mut self, buffers: &mut [IoSliceMut], max_len: usize) -> (usize, bool, bool) {
        let mut nskip = 0usize;
        let mut nread = 0usize;
        let mut would_block = false;
        let mut eof = false;

        'outer: for buf in buffers.iter_mut() {
            let data = if HEADER_SIZE > nskip {
                let Some((_, data)) = buf.split_at_mut_checked(HEADER_SIZE - nskip) else {
                    nskip += buf.len();
                    continue;
                };
                nskip = HEADER_SIZE;
                data
            } else {
                &mut buf[..]
            };
            let limit = (max_len - nread).min(data.len());
            let mut target = &mut data[..limit];
            while !target.is_empty() {
                match self.reader.read(target) {
                    Ok(0) => {
                        eof = true;
                        break 'outer;
                    }
                    Ok(n) => {
                        nread += n;
                        target = &mut target[n..];
                    }
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        would_block = true;
                        break 'outer;
                    }
                    Err(_) => {
                        eof = true;
                        break 'outer;
                    }
                }
            }
            if nread == max_len && nskip == HEADER_SIZE {
                break;
            }
        }

        (nread, would_block, eof)
    }
}

impl Drop for ConnIo {
    fn drop(&mut self) {
        let _ = self.writer.shutdown(Shutdown::Both);
    }
}

/// An accepted host socket whose `CONNECT <port>\n` line has not yet completed.
#[derive(Debug)]
struct PendingAccept {
    reader: BufReader<UnixStream>,
    msg: Vec<u8>,
}

enum ReadLineOutcome {
    Incomplete,
    Complete,
    Closed,
    TooLong,
}

impl PendingAccept {
    /// Non-blocking bounded read up to `\n` or `MAX_CONNECT_LINE`.
    fn read_line_bounded(&mut self) -> ReadLineOutcome {
        loop {
            let avail = match self.reader.fill_buf() {
                Ok([]) => return ReadLineOutcome::Closed,
                Ok(buf) => buf,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::WouldBlock => return ReadLineOutcome::Incomplete,
                Err(_) => return ReadLineOutcome::Closed,
            };
            if let Some(nl) = avail.iter().position(|&b| b == b'\n') {
                let take = nl + 1;
                if self.msg.len() + take > MAX_CONNECT_LINE {
                    return ReadLineOutcome::TooLong;
                }
                self.msg.extend_from_slice(&avail[..take]);
                self.reader.consume(take);
                return ReadLineOutcome::Complete;
            }
            let take = avail.len();
            if self.msg.len() + take > MAX_CONNECT_LINE {
                return ReadLineOutcome::TooLong;
            }
            self.msg.extend_from_slice(avail);
            self.reader.consume(take);
        }
    }
}

/// Thin `mio` + VirtIO queue I/O shell driving [`MuxerSm`].
#[derive(Debug)]
pub struct UdsVsock {
    name: Arc<str>,
    config: Arc<VsockConfig>,
    path: Box<Path>,
    listener: UnixListener,
    muxer: MuxerSm,
    io: HashMap<ConnKey, ConnIo>,
    pending_accepts: HashMap<Token, PendingAccept>,
}

fn is_conn_lost(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        ErrorKind::BrokenPipe | ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
    )
}

fn get_buf_size(stream: &UnixStream) -> io::Result<u32> {
    let mut buf_size = 0i32;
    let mut arg_size = mem::size_of_val(&buf_size) as socklen_t;
    ffi!(unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            SOL_SOCKET,
            SO_SNDBUF,
            &mut buf_size as *mut _ as _,
            &mut arg_size,
        )
    })?;
    Ok(buf_size.max(0) as u32)
}

fn deregister_fd(name: &str, fd: BorrowedFd<'_>, registry: &Registry) {
    let raw = fd.as_raw_fd();
    if let Err(e) = registry.deregister(&mut SourceFd(&raw)) {
        log::debug!("{name}: failed to deregister fd {raw}: {e:?}");
    }
}

/// Write `hdr` into `buffers`, spanning multiple `IoSliceMut` entries if the
/// guest fragmented the RX descriptor chain across `HEADER_SIZE`.
fn write_header(hdr: &VsockHeader, buffers: &mut [IoSliceMut]) {
    let mut src = hdr.as_bytes();
    for buf in buffers.iter_mut() {
        if src.is_empty() {
            break;
        }
        let n = src.len().min(buf.len());
        buf[..n].copy_from_slice(&src[..n]);
        src = &src[n..];
    }
}

fn peer_credit(hdr: &VsockHeader) -> PeerCredit {
    PeerCredit {
        buf_alloc: hdr.buf_alloc,
        fwd_cnt: hdr.fwd_cnt,
    }
}

impl UdsVsock {
    fn new(spec: UdsVsockSpec, name: impl Into<Arc<str>>) -> Result<Self> {
        let name = name.into();
        let listener = UnixListener::bind(&spec.path)?;
        listener.set_nonblocking(true)?;
        Ok(UdsVsock {
            name,
            path: spec.path,
            config: Arc::new(VsockConfig {
                guest_cid: spec.cid,
                ..Default::default()
            }),
            listener,
            muxer: MuxerSm::new(spec.cid),
            io: HashMap::new(),
            pending_accepts: HashMap::new(),
        })
    }

    fn close_conn_io(&mut self, key: ConnKey, registry: &Registry) {
        if let Some(conn_io) = self.io.remove(&key) {
            deregister_fd(&self.name, conn_io.as_fd(), registry);
        }
    }

    /// Reconcile the host socket's `Interest::WRITABLE` registration with
    /// `ConnSm::want_writable()`.
    fn sync_writable_interest(&mut self, key: ConnKey, registry: &Registry) {
        let Some(conn) = self.muxer.conn_mut(key) else {
            return;
        };
        let want = conn.want_writable();
        if want == conn.writable_registered {
            return;
        }
        let Some(conn_io) = self.io.get(&key) else {
            conn.writable_registered = false;
            return;
        };
        let fd = conn_io.as_fd().as_raw_fd();
        let interest = if want {
            Interest::READABLE | Interest::WRITABLE
        } else {
            Interest::READABLE
        };
        match registry.reregister(&mut SourceFd(&fd), Token(fd as usize), interest) {
            Ok(()) => conn.writable_registered = want,
            Err(e) => {
                log::debug!(
                    "{}: failed to update poll interest for {key:?}: {e:?}",
                    self.name
                );
                if self.muxer.on_host_eof(key).is_some() {
                    self.close_conn_io(key, registry);
                }
            }
        }
    }

    fn handle_rx_desc(&mut self, desc: &mut DescChain, registry: &Registry) -> Result<Status> {
        let total_writable: usize = desc.writable.iter().map(|s| s.len()).sum();
        let Some(payload_cap) = total_writable.checked_sub(HEADER_SIZE) else {
            log::warn!(
                "{}: skipping undersized RX descriptor ({total_writable} < {HEADER_SIZE})",
                self.name
            );
            return Ok(Status::Done { len: 0 });
        };
        let max_payload = payload_cap.min(u32::MAX as usize) as u32;

        loop {
            let Some(work) = self.muxer.poll_rx(max_payload) else {
                return Ok(Status::Break);
            };
            match work {
                RxWork::Header(hdr) => {
                    write_header(&hdr, &mut desc.writable);
                    return Ok(Status::Done {
                        len: HEADER_SIZE as u32,
                    });
                }
                RxWork::RstAndClose { key, hdr, .. } => {
                    write_header(&hdr, &mut desc.writable);
                    self.close_conn_io(key, registry);
                    return Ok(Status::Done {
                        len: HEADER_SIZE as u32,
                    });
                }
                RxWork::Data {
                    key,
                    max_len,
                    mut hdr,
                } => {
                    let Some(conn_io) = self.io.get_mut(&key) else {
                        let _ = self.muxer.on_host_eof(key);
                        continue;
                    };
                    let (nread, would_block, eof) =
                        conn_io.read_into_rx(&mut desc.writable, max_len as usize);
                    if eof {
                        conn_io.tx_pending.clear();
                    }
                    self.muxer
                        .on_rx_rw_complete(key, nread as u32, would_block, eof);
                    if eof {
                        self.sync_writable_interest(key, registry);
                    }
                    if nread > 0 {
                        hdr.len = nread as u32;
                        write_header(&hdr, &mut desc.writable);
                        log::trace!(
                            "{}: host:{} -> vm:{}: transferred {nread} bytes",
                            self.name,
                            hdr.src_port,
                            hdr.dst_port
                        );
                        return Ok(Status::Done {
                            len: (HEADER_SIZE + nread) as u32,
                        });
                    }
                    // Zero bytes read (WouldBlock or immediate EOF): reuse this
                    // descriptor for the next available RX work item (e.g. RST).
                }
            }
        }
    }

    /// Pull-based RX virtqueue drain — the sole place in the device that writes
    /// packets to `rx_q`. Empty RX queues or undersized guest RX descriptors
    /// never return a fatal error.
    fn drain_rx<Q, S>(
        &mut self,
        registry: &Registry,
        rx_q: &mut Queue<Q>,
        irq_sender: &S,
    ) -> Result<()>
    where
        Q: VirtQueue,
        S: IrqSender,
    {
        rx_q.handle_desc(VsockVirtq::RX.raw(), irq_sender, |desc| {
            self.handle_rx_desc(desc, registry)
        })
    }

    fn accept_pending_sockets(&mut self, registry: &Registry) {
        loop {
            let stream = match self.listener.accept() {
                Ok((stream, _)) => stream,
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if is_conn_lost(&e) => {
                    log::debug!("{}: aborted connection: {e:?}", self.name);
                    continue;
                }
                Err(e) => {
                    log::error!("{}: failed to accept host connection: {e:?}", self.name);
                    break;
                }
            };
            if let Err(e) = stream.set_nonblocking(true) {
                log::warn!(
                    "{}: failed to set accepted socket nonblocking: {e:?}",
                    self.name
                );
                continue;
            }
            let fd = stream.as_raw_fd();
            let token = Token(fd as usize);
            if let Err(e) = registry.register(&mut SourceFd(&fd), token, Interest::READABLE) {
                log::warn!("{}: failed to register accepted socket: {e:?}", self.name);
                continue;
            }
            self.pending_accepts.insert(
                token,
                PendingAccept {
                    reader: BufReader::new(stream),
                    msg: Vec::new(),
                },
            );
        }
    }

    fn handle_pending_accept<Q, S>(
        &mut self,
        token: Token,
        mut pending: PendingAccept,
        registry: &Registry,
        rx_q: &mut Queue<Q>,
        irq_sender: &S,
    ) -> Result<()>
    where
        Q: VirtQueue,
        S: IrqSender,
    {
        match pending.read_line_bounded() {
            ReadLineOutcome::Incomplete => {
                self.pending_accepts.insert(token, pending);
                return Ok(());
            }
            ReadLineOutcome::Closed => {
                if pending.msg.is_empty() {
                    log::debug!("{}: socket closed before any request", self.name);
                } else {
                    log::warn!(
                        "{}: socket closed mid-request: {:?}",
                        self.name,
                        String::from_utf8_lossy(&pending.msg)
                    );
                }
                deregister_fd(&self.name, pending.reader.get_ref().as_fd(), registry);
                return Ok(());
            }
            ReadLineOutcome::TooLong => {
                log::warn!(
                    "{}: CONNECT request exceeded {MAX_CONNECT_LINE} bytes",
                    self.name
                );
                deregister_fd(&self.name, pending.reader.get_ref().as_fd(), registry);
                return Ok(());
            }
            ReadLineOutcome::Complete => {}
        }

        let msg = String::from_utf8_lossy(&pending.msg);
        let Some(port_str) = msg.strip_prefix("CONNECT ").map(str::trim_end) else {
            log::error!("{}: invalid CONNECT request: {msg:?}", self.name);
            deregister_fd(&self.name, pending.reader.get_ref().as_fd(), registry);
            return Ok(());
        };
        let Ok(guest_port) = port_str.parse::<u32>() else {
            log::error!("{}: failed to parse port {port_str:?}", self.name);
            deregister_fd(&self.name, pending.reader.get_ref().as_fd(), registry);
            return Ok(());
        };
        let Ok(writer) = pending.reader.get_ref().try_clone() else {
            deregister_fd(&self.name, pending.reader.get_ref().as_fd(), registry);
            return Ok(());
        };
        let Ok(buf_alloc) = get_buf_size(&writer) else {
            deregister_fd(&self.name, pending.reader.get_ref().as_fd(), registry);
            return Ok(());
        };
        let Some(key @ (host_port, _)) =
            self.muxer
                .on_host_connect(ConnToken(token.0), guest_port, buf_alloc)
        else {
            log::error!(
                "{}: failed to allocate host connection for vm:{guest_port}",
                self.name
            );
            deregister_fd(&self.name, pending.reader.get_ref().as_fd(), registry);
            return Ok(());
        };
        self.io.insert(key, ConnIo::new(pending.reader, writer));
        log::trace!(
            "{}: host:{host_port} -> vm:{guest_port}: pending request",
            self.name
        );
        // Under edge-triggered epoll, if the host already closed immediately after
        // writing `CONNECT <port>\n` while no RX descriptor is available, no
        // second READABLE event will fire — probe EOF now so abandoned sockets
        // are reaped before a future RX descriptor arrives.
        if !rx_q.desc_avail()
            && self.io.get_mut(&key).is_some_and(ConnIo::probe_eof)
            && self.muxer.on_host_eof(key).is_some()
        {
            self.close_conn_io(key, registry);
            return Ok(());
        }
        self.drain_rx(registry, rx_q, irq_sender)
    }

    fn handle_conn_socket_event<Q, S>(
        &mut self,
        key: ConnKey,
        event: &Event,
        registry: &Registry,
        rx_q: &mut Queue<Q>,
        irq_sender: &S,
    ) -> Result<()>
    where
        Q: VirtQueue,
        S: IrqSender,
    {
        if event.is_writable()
            && let Some(conn_io) = self.io.get_mut(&key)
        {
            let (accepted, remaining, host_lost) = conn_io.flush_tx_pending();
            self.muxer
                .on_host_tx_progress(key, accepted, remaining, host_lost);
            self.sync_writable_interest(key, registry);
        }

        if event.is_readable() {
            match self.muxer.on_host_readable(key, rx_q.desc_avail()) {
                HostReadableDecision::CheckEofOnly => {
                    if self.io.get_mut(&key).is_some_and(ConnIo::probe_eof)
                        && self.muxer.on_host_eof(key).is_some()
                    {
                        self.close_conn_io(key, registry);
                    }
                    self.sync_writable_interest(key, registry);
                }
                HostReadableDecision::TryDrainRx | HostReadableDecision::Ignore => {}
            }
        }

        self.drain_rx(registry, rx_q, irq_sender)
    }

    fn handle_tx_request(&mut self, hdr: &VsockHeader, registry: &Registry) {
        let key = (hdr.dst_port, hdr.src_port);
        if !self.muxer.can_accept_guest_request(key) {
            return;
        }
        let port_socket = format!("{}_{}", self.path.to_string_lossy(), hdr.dst_port);
        let reader = match UnixStream::connect(&port_socket) {
            Ok(s) => s,
            Err(e) => {
                log::error!("{}: failed to connect to {port_socket}: {e:?}", self.name);
                self.muxer.on_guest_request_failed(key);
                return;
            }
        };
        let setup = (|| -> io::Result<(UnixStream, u32)> {
            reader.set_nonblocking(true)?;
            let writer = reader.try_clone()?;
            let buf_alloc = get_buf_size(&writer)?;
            let fd = reader.as_raw_fd();
            registry.register(&mut SourceFd(&fd), Token(fd as usize), Interest::READABLE)?;
            Ok((writer, buf_alloc))
        })();
        let (writer, buf_alloc) = match setup {
            Ok(v) => v,
            Err(e) => {
                log::error!(
                    "{}: failed to initialize socket {port_socket}: {e:?}",
                    self.name
                );
                self.muxer.on_guest_request_failed(key);
                return;
            }
        };
        let token = ConnToken(reader.as_raw_fd() as usize);
        self.muxer
            .on_guest_request_connected(token, key, buf_alloc, peer_credit(hdr));
        self.io
            .insert(key, ConnIo::new(BufReader::new(reader), writer));
        log::trace!(
            "{}: vm:{} -> host:{}: pending response",
            self.name,
            hdr.src_port,
            hdr.dst_port
        );
    }

    fn handle_tx_response(&mut self, hdr: &VsockHeader, registry: &Registry) {
        let key = (hdr.dst_port, hdr.src_port);
        match self.muxer.on_guest_response(key, peer_credit(hdr)) {
            GuestResponseDecision::Ignore => {
                log::warn!(
                    "{}: vm:{} -> host:{}: unexpected RESPONSE",
                    self.name,
                    hdr.src_port,
                    hdr.dst_port
                );
            }
            GuestResponseDecision::SendHostAck => {
                let host_port = hdr.dst_port;
                if let Some(conn_io) = self.io.get_mut(&key)
                    && let Err(e) = writeln!(conn_io.writer, "OK {host_port}")
                {
                    log::debug!(
                        "{}: host:{host_port} -> vm:{}: failed to write OK ack: {e:?}",
                        self.name,
                        hdr.src_port
                    );
                    if self.muxer.on_host_eof(key).is_some() {
                        self.close_conn_io(key, registry);
                    }
                    self.sync_writable_interest(key, registry);
                }
            }
        }
    }

    fn handle_tx_rw(
        &mut self,
        hdr: &VsockHeader,
        body: &[u8],
        buffers: &[IoSlice],
        registry: &Registry,
    ) {
        let key = (hdr.dst_port, hdr.src_port);
        let len = hdr.len as usize;
        let total_avail = body.len() + buffers.iter().map(|b| b.len()).sum::<usize>();
        if total_avail < len {
            log::error!(
                "{}: vm:{} -> host:{}: truncated RW payload ({total_avail} < {len})",
                self.name,
                hdr.src_port,
                hdr.dst_port
            );
            self.muxer.on_guest_tx_malformed(key);
            if let Some(conn_io) = self.io.get_mut(&key) {
                conn_io.tx_pending.clear();
            }
            self.sync_writable_interest(key, registry);
            return;
        }

        match self.muxer.on_guest_tx_rw(key, peer_credit(hdr), hdr.len) {
            TxRwDecision::Ignore => {
                log::warn!(
                    "{}: vm:{} -> host:{}: RW ignored in current state",
                    self.name,
                    hdr.src_port,
                    hdr.dst_port
                );
            }
            TxRwDecision::Reset => {
                log::warn!(
                    "{}: vm:{} -> host:{}: guest exceeded TX buffer cap, resetting",
                    self.name,
                    hdr.src_port,
                    hdr.dst_port
                );
                if let Some(conn_io) = self.io.get_mut(&key) {
                    conn_io.tx_pending.clear();
                }
                self.sync_writable_interest(key, registry);
            }
            TxRwDecision::Accept => {
                let Some(conn_io) = self.io.get_mut(&key) else {
                    return;
                };
                let (accepted, remaining, host_lost) = conn_io.write_tx_data(body, buffers, len);
                self.muxer
                    .on_host_tx_progress(key, accepted, remaining, host_lost);
                self.sync_writable_interest(key, registry);
                log::trace!(
                    "{}: vm:{} -> host:{}: transferred {len} bytes (accepted={accepted}, pending={remaining})",
                    self.name,
                    hdr.src_port,
                    hdr.dst_port
                );
            }
        }
    }

    fn handle_tx_desc(&mut self, desc: &mut DescChain, registry: &Registry) {
        let name = &*self.name;
        let [buf, readable @ ..] = desc.readable.as_slice() else {
            log::warn!("{name}: empty TX descriptor chain");
            return;
        };
        let Some((header, body)) = buf.split_first_chunk::<HEADER_SIZE>() else {
            log::warn!(
                "{name}: undersized TX header ({} < {HEADER_SIZE})",
                buf.len()
            );
            return;
        };
        let Ok(hdr) = VsockHeader::ref_from_bytes(header) else {
            log::warn!("{name}: invalid TX header bytes");
            return;
        };
        if hdr.src_cid != self.config.guest_cid || hdr.dst_cid != VSOCK_CID_HOST {
            log::warn!(
                "{name}: invalid CID pair: {} -> {}",
                hdr.src_cid,
                hdr.dst_cid
            );
        }
        let key = (hdr.dst_port, hdr.src_port);
        log::trace!(
            "{name}: vm:{} -> host:{}: {:?}",
            hdr.src_port,
            hdr.dst_port,
            hdr.op
        );

        match hdr.op {
            VsockOp::REQUEST => self.handle_tx_request(hdr, registry),
            VsockOp::RESPONSE => self.handle_tx_response(hdr, registry),
            VsockOp::RST => {
                if self.muxer.on_guest_rst(key).is_some() {
                    self.close_conn_io(key, registry);
                }
            }
            VsockOp::SHUTDOWN => {
                let flags = ShutdownFlag::from_bits_truncate(hdr.flags);
                if self
                    .muxer
                    .on_guest_shutdown(key, peer_credit(hdr), flags)
                    .is_some()
                {
                    self.close_conn_io(key, registry);
                } else {
                    self.sync_writable_interest(key, registry);
                }
            }
            VsockOp::RW => self.handle_tx_rw(hdr, body, readable, registry),
            VsockOp::CREDIT_UPDATE => self.muxer.on_guest_credit_update(key, peer_credit(hdr)),
            VsockOp::CREDIT_REQUEST => self.muxer.on_guest_credit_request(key, peer_credit(hdr)),
            _ => log::error!("{name}: unsupported operation: {:?}", hdr.op),
        }
    }

    fn handle_tx<Q, S>(&mut self, active_mio: &mut ActiveMio<'_, Q, S>) -> Result<()>
    where
        Q: VirtQueue,
        S: IrqSender,
    {
        let [Some(rx_q), Some(tx_q), ..] = active_mio.queues else {
            let tx_index = VsockVirtq::TX.raw();
            return error::InvalidQueueIndex { index: tx_index }.fail();
        };
        let irq_sender = active_mio.irq_sender;
        let registry = active_mio.poll.registry();
        tx_q.handle_desc(VsockVirtq::TX.raw(), irq_sender, |desc| {
            self.handle_tx_desc(desc, registry);
            self.drain_rx(registry, rx_q, irq_sender)?;
            Ok(Status::Done { len: 0 })
        })
    }

    fn handle_rx<Q, S>(&mut self, active_mio: &mut ActiveMio<'_, Q, S>) -> Result<()>
    where
        Q: VirtQueue,
        S: IrqSender,
    {
        let registry = active_mio.poll.registry();
        let irq_sender = active_mio.irq_sender;
        let Some(Some(rx_q)) = active_mio.queues.get_mut(VsockVirtq::RX.raw() as usize) else {
            return error::InvalidQueueIndex {
                index: VsockVirtq::RX.raw(),
            }
            .fail();
        };
        self.drain_rx(registry, rx_q, irq_sender)
    }
}

impl Drop for UdsVsock {
    fn drop(&mut self) {
        let Ok(addr) = self.listener.local_addr() else {
            return;
        };
        let Some(path) = addr.as_pathname() else {
            return;
        };
        if let Err(e) = fs::remove_file(path) {
            log::error!("{}: error removing {path:?}: {e:?}", self.name);
        }
    }
}

impl Virtio for UdsVsock {
    type Config = VsockConfig;
    type Feature = VsockFeature;

    fn id(&self) -> DeviceId {
        DeviceId::SOCKET
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn num_queues(&self) -> u16 {
        3
    }

    fn config(&self) -> Arc<VsockConfig> {
        self.config.clone()
    }

    fn feature(&self) -> u128 {
        VsockFeature::STREAM.bits() | FEATURE_BUILT_IN
    }

    fn spawn_worker<S>(self, param: WorkerParam<S>) -> Result<(JoinHandle<()>, Arc<Notifier>)>
    where
        S: IrqSender,
    {
        Mio::spawn_worker(self, param)
    }
}

impl VirtioMio for UdsVsock {
    fn activate<Q, S>(&mut self, _feature: u128, active_mio: &mut ActiveMio<'_, Q, S>) -> Result<()>
    where
        Q: VirtQueue,
        S: IrqSender,
    {
        active_mio.poll.registry().register(
            &mut SourceFd(&self.listener.as_raw_fd()),
            Token(self.listener.as_raw_fd() as usize),
            Interest::READABLE,
        )?;
        Ok(())
    }

    fn handle_event<Q, S>(
        &mut self,
        event: &Event,
        active_mio: &mut ActiveMio<'_, Q, S>,
    ) -> Result<()>
    where
        Q: VirtQueue,
        S: IrqSender,
    {
        let token = event.token();
        let registry = active_mio.poll.registry();
        let irq_sender = active_mio.irq_sender;
        let rx_index = VsockVirtq::RX.raw();
        let Some(Some(rx_q)) = active_mio.queues.get_mut(rx_index as usize) else {
            return error::InvalidQueueIndex { index: rx_index }.fail();
        };
        if token.0 == self.listener.as_raw_fd() as usize {
            self.accept_pending_sockets(registry);
            Ok(())
        } else if let Some(pending) = self.pending_accepts.remove(&token) {
            self.handle_pending_accept(token, pending, registry, rx_q, irq_sender)
        } else if let Some(key) = self.muxer.lookup_token(ConnToken(token.0)) {
            self.handle_conn_socket_event(key, event, registry, rx_q, irq_sender)
        } else {
            log::debug!("{}: stale event for token {token:#x?}", self.name);
            Ok(())
        }
    }

    fn handle_queue<Q, S>(&mut self, index: u16, active_mio: &mut ActiveMio<'_, Q, S>) -> Result<()>
    where
        Q: VirtQueue,
        S: IrqSender,
    {
        let index = VsockVirtq::from(index);
        let name = &self.name;
        match index {
            VsockVirtq::TX => self.handle_tx(active_mio)?,
            VsockVirtq::RX => self.handle_rx(active_mio)?,
            VsockVirtq::EVENT => log::debug!("{name}: queue EVENT buffer available"),
            _ => log::error!("{name}: unknown queue index {index:?}"),
        }
        Ok(())
    }

    fn reset(&mut self, registry: &Registry) {
        let _ = self.muxer.reset();
        for (_, conn_io) in self.io.drain() {
            deregister_fd(&self.name, conn_io.as_fd(), registry);
        }
        for (_, pending) in self.pending_accepts.drain() {
            deregister_fd(&self.name, pending.reader.get_ref().as_fd(), registry);
        }
        deregister_fd(&self.name, self.listener.as_fd(), registry);
    }
}

#[cfg(test)]
#[path = "uds_vsock_test.rs"]
mod tests;
