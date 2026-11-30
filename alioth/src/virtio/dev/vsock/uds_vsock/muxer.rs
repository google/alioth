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

//! Pure multi-connection VirtIO-vsock muxer state machine (Layer 2).
//!
//! Coordinates connection lifecycles, port allocation, bounded orphan-RST
//! queueing, and pull-based RX scheduling without touching OS sockets, `mio`,
//! or virtqueues. Every transition is total (no `Result::Err`, no panics).

#![allow(dead_code)]

use std::collections::{HashMap, VecDeque};
use std::num::Wrapping;

use crate::virtio::dev::vsock::uds_vsock::conn::{
    ConnRxOp, ConnSm, ConnState, GuestResponseDecision, GuestShutdownDecision,
    HostReadableDecision, PeerCredit, TxRwDecision,
};
use crate::virtio::dev::vsock::{ShutdownFlag, VSOCK_CID_HOST, VsockHeader, VsockOp, VsockType};

const SOCKET_TYPE: VsockType = VsockType::STREAM;
const FIRST_EPHEMERAL_PORT: u32 = 1024;

/// Maximum concurrent active connections tracked by the muxer.
pub const MAX_CONNS: usize = 1024;

/// Maximum queued stateless `RST` headers for unknown/already-closed tuples.
pub const MAX_ORPHAN_RSTS: usize = 256;

/// `(host_port, guest_port)` connection identifier.
pub type ConnKey = (u32, u32);

/// Opaque socket token (mirrors `mio::Token(usize)` without depending on `mio`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConnToken(pub usize);

/// Work item returned by [`MuxerSm::poll_rx`] when an RX descriptor is available.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RxWork {
    /// Emit a header-only control packet (`REQUEST`, `RESPONSE`, `CREDIT_UPDATE`,
    /// or stateless `RST`).
    Header(VsockHeader),
    /// Emit `RST` for `key` and reap its host socket (`token`).
    RstAndClose {
        key: ConnKey,
        token: ConnToken,
        hdr: VsockHeader,
    },
    /// Transfer up to `max_len` payload bytes from `key`'s host socket into the
    /// RX descriptor using `hdr` as the header template.
    Data {
        key: ConnKey,
        max_len: u32,
        hdr: VsockHeader,
    },
}

/// Pure, total multi-connection VirtIO-vsock muxer state machine.
#[derive(Debug)]
pub struct MuxerSm {
    guest_cid: u32,
    connections: HashMap<ConnKey, ConnSm>,
    tokens: HashMap<ConnToken, ConnKey>,
    key_to_token: HashMap<ConnKey, ConnToken>,
    host_ports: HashMap<u32, u32>,
    orphan_rsts: VecDeque<ConnKey>,
    rx_rr: VecDeque<ConnKey>,
    next_port: u32,
}

impl MuxerSm {
    pub fn new(guest_cid: u32) -> Self {
        Self {
            guest_cid,
            connections: HashMap::new(),
            tokens: HashMap::new(),
            key_to_token: HashMap::new(),
            host_ports: HashMap::new(),
            orphan_rsts: VecDeque::new(),
            rx_rr: VecDeque::new(),
            next_port: FIRST_EPHEMERAL_PORT,
        }
    }

    pub fn lookup_token(&self, token: ConnToken) -> Option<ConnKey> {
        self.tokens.get(&token).copied()
    }

    pub fn conn_mut(&mut self, key: ConnKey) -> Option<&mut ConnSm> {
        self.connections.get_mut(&key)
    }

    pub fn len(&self) -> usize {
        self.connections.len()
    }

    pub fn orphan_rst_len(&self) -> usize {
        self.orphan_rsts.len()
    }

    fn make_hdr(
        &self,
        host_port: u32,
        guest_port: u32,
        op: VsockOp,
        buf_alloc: u32,
        fwd_cnt: Wrapping<u32>,
    ) -> VsockHeader {
        VsockHeader {
            src_cid: VSOCK_CID_HOST,
            dst_cid: self.guest_cid,
            src_port: host_port,
            dst_port: guest_port,
            type_: SOCKET_TYPE,
            op,
            buf_alloc,
            fwd_cnt,
            ..Default::default()
        }
    }

    fn enqueue_orphan_rst(&mut self, key: ConnKey) {
        if self.orphan_rst_len() < MAX_ORPHAN_RSTS {
            self.orphan_rsts.push_back(key);
        }
    }

    fn allocate_port(&mut self) -> Option<u32> {
        let mut count: u64 = 0;
        while self.host_ports.contains_key(&self.next_port) && count < u32::MAX as u64 {
            self.next_port = self.next_port.wrapping_add(1);
            count += 1;
        }
        if count == u32::MAX as u64 {
            None
        } else {
            let port = self.next_port;
            self.next_port = self.next_port.wrapping_add(1);
            Some(port)
        }
    }

    fn insert_conn(&mut self, token: ConnToken, key: ConnKey, conn: ConnSm) {
        let (host_port, _) = key;
        self.connections.insert(key, conn);
        self.tokens.insert(token, key);
        self.key_to_token.insert(key, token);
        *self.host_ports.entry(host_port).or_default() += 1;
        self.rx_rr.push_back(key);
    }

    fn remove_conn(&mut self, key: ConnKey) -> Option<ConnToken> {
        self.connections.remove(&key)?;
        let token = self.key_to_token.remove(&key);
        if let Some(t) = token {
            self.tokens.remove(&t);
        }
        let (host_port, _) = key;
        if let Some(count) = self.host_ports.get_mut(&host_port) {
            if *count <= 1 {
                self.host_ports.remove(&host_port);
            } else {
                *count -= 1;
            }
        }
        self.rx_rr.retain(|k| *k != key);
        token
    }

    /// Register a newly accepted host-initiated connection after parsing `CONNECT <port>\n`.
    ///
    /// Returns `None` if the muxer is at capacity or has no free ephemeral port
    /// (the caller should cleanly drop the host socket).
    pub fn on_host_connect(
        &mut self,
        token: ConnToken,
        guest_port: u32,
        buf_alloc: u32,
    ) -> Option<ConnKey> {
        if self.len() >= MAX_CONNS {
            return None;
        }
        let host_port = self.allocate_port()?;
        let key = (host_port, guest_port);
        if self.connections.contains_key(&key) {
            return None;
        }
        self.insert_conn(token, key, ConnSm::new_host_initiated(buf_alloc));
        Some(key)
    }

    /// Check whether a guest-initiated `REQUEST` for `key` can be accepted.
    ///
    /// If rejected (at capacity or duplicate tuple), enqueues an orphan `RST`
    /// and returns `false`.
    pub fn can_accept_guest_request(&mut self, key: ConnKey) -> bool {
        if self.len() >= MAX_CONNS || self.connections.contains_key(&key) {
            self.enqueue_orphan_rst(key);
            return false;
        }
        true
    }

    /// Complete a guest-initiated `REQUEST` once the host UDS socket connected.
    pub fn on_guest_request_connected(
        &mut self,
        token: ConnToken,
        key: ConnKey,
        buf_alloc: u32,
        credit: PeerCredit,
    ) {
        if self.len() >= MAX_CONNS || self.connections.contains_key(&key) {
            return;
        }
        self.insert_conn(token, key, ConnSm::new_guest_initiated(buf_alloc, credit));
    }

    /// Record that connecting the host UDS socket for a guest `REQUEST` failed.
    pub fn on_guest_request_failed(&mut self, key: ConnKey) {
        self.enqueue_orphan_rst(key);
    }

    /// Guest replied with `RESPONSE`.
    pub fn on_guest_response(&mut self, key: ConnKey, credit: PeerCredit) -> GuestResponseDecision {
        let Some(conn) = self.connections.get_mut(&key) else {
            return GuestResponseDecision::Ignore;
        };
        conn.on_guest_response(credit)
    }

    /// Guest sent `RST`: immediately reap the connection and return its token.
    pub fn on_guest_rst(&mut self, key: ConnKey) -> Option<ConnToken> {
        self.remove_conn(key)
    }

    /// Guest sent `SHUTDOWN`.
    ///
    /// When both `RECEIVE` and `SEND` flags have been received, immediately
    /// reaps the connection (so the host socket closes promptly) and enqueues
    /// an orphan `RST` to be emitted as soon as an RX descriptor is available.
    pub fn on_guest_shutdown(
        &mut self,
        key: ConnKey,
        credit: PeerCredit,
        flags: ShutdownFlag,
    ) -> Option<ConnToken> {
        let decision = self
            .connections
            .get_mut(&key)?
            .on_guest_shutdown(credit, flags);
        match decision {
            GuestShutdownDecision::KeepOpen => None,
            GuestShutdownDecision::CloseAndRst => {
                let token = self.remove_conn(key);
                self.enqueue_orphan_rst(key);
                token
            }
        }
    }

    /// Guest sent `CREDIT_UPDATE`.
    pub fn on_guest_credit_update(&mut self, key: ConnKey, credit: PeerCredit) {
        if let Some(conn) = self.connections.get_mut(&key) {
            conn.on_guest_credit_update(credit);
        }
    }

    /// Guest sent `CREDIT_REQUEST`. Unknown connections receive an orphan `RST`.
    pub fn on_guest_credit_request(&mut self, key: ConnKey, credit: PeerCredit) {
        if let Some(conn) = self.connections.get_mut(&key) {
            conn.on_guest_credit_request(credit);
        } else {
            self.enqueue_orphan_rst(key);
        }
    }

    /// Guest sent `RW` with payload length `len`.
    pub fn on_guest_tx_rw(&mut self, key: ConnKey, credit: PeerCredit, len: u32) -> TxRwDecision {
        let Some(conn) = self.connections.get_mut(&key) else {
            return TxRwDecision::Ignore;
        };
        conn.on_guest_tx_rw(credit, len)
    }

    /// Record a malformed/truncated guest `RW` packet by resetting just that connection.
    pub fn on_guest_tx_malformed(&mut self, key: ConnKey) {
        if let Some(conn) = self.connections.get_mut(&key) {
            conn.force_reset();
        }
    }

    /// Shell reports host-socket TX write/flush progress.
    pub fn on_host_tx_progress(
        &mut self,
        key: ConnKey,
        accepted_bytes: u32,
        remaining_pending: u32,
        host_lost: bool,
    ) {
        if let Some(conn) = self.connections.get_mut(&key) {
            conn.on_host_tx_progress(accepted_bytes, remaining_pending, host_lost);
        }
    }

    /// Shell observed `READABLE` on a registered connection socket.
    pub fn on_host_readable(&mut self, key: ConnKey, rx_desc_avail: bool) -> HostReadableDecision {
        let Some(conn) = self.connections.get_mut(&key) else {
            return HostReadableDecision::Ignore;
        };
        conn.on_host_readable(rx_desc_avail)
    }

    /// Shell observed host EOF / connection-lost on `key`.
    ///
    /// Returns `Some(token)` if the connection was reaped immediately (host
    /// closed before `REQUEST` was ever sent to the guest).
    pub fn on_host_eof(&mut self, key: ConnKey) -> Option<ConnToken> {
        let reap_now = self.connections.get_mut(&key)?.on_host_eof();
        if reap_now {
            self.remove_conn(key)
        } else {
            None
        }
    }

    /// Pull the next highest-priority RX work item to fill an available RX descriptor.
    ///
    /// `max_payload` is the writable payload capacity (in bytes) of the RX
    /// descriptor after reserving `VsockHeader`. Control packets require 0
    /// payload bytes; `RxWork::Data` is only emitted when `max_payload > 0`.
    ///
    /// Priority order:
    /// 1. Stateless `orphan_rsts`
    /// 2. `PendingRst` connections (reaped immediately as `RxWork::RstAndClose`)
    /// 3. Pending `REQUEST` / `RESPONSE` handshakes
    /// 4. Pending `CREDIT_UPDATE` packets
    /// 5. Round-robin `Established` connections with `host_readable && min(peer_free, max_payload) > 0`
    pub fn poll_rx(&mut self, max_payload: u32) -> Option<RxWork> {
        // 1. Orphan RSTs.
        if let Some((host_port, guest_port)) = self.orphan_rsts.pop_front() {
            let hdr = self.make_hdr(host_port, guest_port, VsockOp::RST, 0, Wrapping(0));
            return Some(RxWork::Header(hdr));
        }

        // 2. PendingRst connections.
        if let Some(&key) = self.rx_rr.iter().find(|k| {
            self.connections
                .get(k)
                .is_some_and(|c| c.state == ConnState::PendingRst)
        }) {
            let (host_port, guest_port) = key;
            let hdr = self.make_hdr(host_port, guest_port, VsockOp::RST, 0, Wrapping(0));
            if let Some(token) = self.remove_conn(key) {
                return Some(RxWork::RstAndClose { key, token, hdr });
            }
            return Some(RxWork::Header(hdr));
        }

        // 3. Pending REQUEST / RESPONSE control packets.
        if let Some(&key) = self.rx_rr.iter().find(|k| {
            self.connections.get(k).is_some_and(|c| {
                matches!(
                    c.state,
                    ConnState::HostPendingRequest | ConnState::GuestPendingResponse
                )
            })
        }) {
            let (host_port, guest_port) = key;
            if let Some(conn) = self.connections.get_mut(&key) {
                match conn.next_rx_op(max_payload) {
                    Some(ConnRxOp::Request { buf_alloc }) => {
                        conn.on_rx_request_sent();
                        let hdr = self.make_hdr(
                            host_port,
                            guest_port,
                            VsockOp::REQUEST,
                            buf_alloc,
                            Wrapping(0),
                        );
                        return Some(RxWork::Header(hdr));
                    }
                    Some(ConnRxOp::Response { buf_alloc, fwd_cnt }) => {
                        conn.on_rx_response_sent();
                        let hdr = self.make_hdr(
                            host_port,
                            guest_port,
                            VsockOp::RESPONSE,
                            buf_alloc,
                            fwd_cnt,
                        );
                        return Some(RxWork::Header(hdr));
                    }
                    _ => {}
                }
            }
        }

        // 4. Pending CREDIT_UPDATE packets.
        if let Some(&key) = self.rx_rr.iter().find(|k| {
            self.connections.get(k).is_some_and(|c| {
                matches!(
                    c.next_rx_op(max_payload),
                    Some(ConnRxOp::CreditUpdate { .. })
                )
            })
        }) {
            let (host_port, guest_port) = key;
            if let Some(conn) = self.connections.get_mut(&key)
                && let Some(ConnRxOp::CreditUpdate { buf_alloc, fwd_cnt }) =
                    conn.next_rx_op(max_payload)
            {
                conn.on_rx_credit_update_sent();
                let hdr = self.make_hdr(
                    host_port,
                    guest_port,
                    VsockOp::CREDIT_UPDATE,
                    buf_alloc,
                    fwd_cnt,
                );
                return Some(RxWork::Header(hdr));
            }
        }

        // 5. Round-robin data transfer.
        if max_payload == 0 {
            return None;
        }
        let n = self.rx_rr.len();
        for _ in 0..n {
            let Some(key) = self.rx_rr.pop_front() else {
                break;
            };
            self.rx_rr.push_back(key);
            if let Some(conn) = self.connections.get(&key)
                && let Some(ConnRxOp::Rw {
                    max_len,
                    buf_alloc,
                    fwd_cnt,
                }) = conn.next_rx_op(max_payload)
            {
                let (host_port, guest_port) = key;
                let hdr = self.make_hdr(host_port, guest_port, VsockOp::RW, buf_alloc, fwd_cnt);
                return Some(RxWork::Data { key, max_len, hdr });
            }
        }

        None
    }

    /// Report completion of an `RxWork::Data` read from the host socket.
    pub fn on_rx_rw_complete(&mut self, key: ConnKey, nread: u32, would_block: bool, eof: bool) {
        if let Some(conn) = self.connections.get_mut(&key) {
            conn.on_rx_rw_complete(nread, would_block, eof);
        }
    }

    /// Reset all muxer state on VirtIO device reset, returning all active tokens.
    pub fn reset(&mut self) -> Vec<ConnToken> {
        let tokens: Vec<ConnToken> = self.tokens.keys().copied().collect();
        self.connections.clear();
        self.tokens.clear();
        self.key_to_token.clear();
        self.host_ports.clear();
        self.orphan_rsts.clear();
        self.rx_rr.clear();
        self.next_port = FIRST_EPHEMERAL_PORT;
        tokens
    }
}

#[cfg(test)]
#[path = "muxer_test.rs"]
mod tests;
