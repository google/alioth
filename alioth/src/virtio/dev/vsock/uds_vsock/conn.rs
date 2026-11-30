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

//! Pure per-connection VirtIO-vsock stream state machine (Layer 1).
//!
//! This module contains zero OS/I/O dependencies, zero collections, and zero
//! fallible (`Result::Err`) or panicking paths, making it suitable for
//! standalone unit testing and formal verification (e.g., Lean 4 / Aeneas).

#![allow(dead_code)]

use std::num::Wrapping;

use crate::virtio::dev::vsock::ShutdownFlag;

/// Minimum upper bound (bytes) on host-side queued guest->host bytes before a
/// misbehaving guest that ignores `buf_alloc` is reset.
pub const MIN_TX_PENDING_CAP: u32 = 64 * 1024;

/// Peer credit snapshot extracted from an incoming guest `VsockHeader`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PeerCredit {
    pub buf_alloc: u32,
    pub fwd_cnt: Wrapping<u32>,
}

/// Lifecycle state of a single stream vsock connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnState {
    /// Host sent `CONNECT <port>\n`; waiting for an RX descriptor to emit `REQUEST`.
    HostPendingRequest,
    /// `REQUEST` emitted to guest; waiting for guest `RESPONSE`.
    HostRequested,
    /// Guest sent `REQUEST` and host socket connected; waiting for an RX descriptor
    /// to emit `RESPONSE`.
    GuestPendingResponse,
    /// Active bidirectional stream connection.
    Established,
    /// Guest sent partial `SHUTDOWN` (`RECEIVE` or `SEND`, not both).
    Shutdown { flags: ShutdownFlag },
    /// Connection is terminating; waiting for an RX descriptor to emit `RST`.
    PendingRst,
}

/// Next RX virtqueue packet this connection wants to emit, in priority order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnRxOp {
    Rst,
    Request {
        buf_alloc: u32,
    },
    Response {
        buf_alloc: u32,
        fwd_cnt: Wrapping<u32>,
    },
    CreditUpdate {
        buf_alloc: u32,
        fwd_cnt: Wrapping<u32>,
    },
    Rw {
        max_len: u32,
        buf_alloc: u32,
        fwd_cnt: Wrapping<u32>,
    },
}

/// Result of presenting a guest `RESPONSE` to `ConnSm`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestResponseDecision {
    Ignore,
    SendHostAck,
}

/// Result of presenting a guest `SHUTDOWN` to `ConnSm`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestShutdownDecision {
    KeepOpen,
    CloseAndRst,
}

/// Result of presenting a guest `RW` payload length to `ConnSm`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxRwDecision {
    /// Connection is not accepting data; drop the payload.
    Ignore,
    /// Connection may accept the payload and attempt to write/buffer it.
    Accept,
    /// Guest exceeded `max_tx_pending`; connection moved to `PendingRst`.
    Reset,
}

/// What the I/O shell should do when the host socket reports `READABLE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostReadableDecision {
    Ignore,
    /// Only probe for EOF (e.g., `peer_free == 0` or `HostPendingRequest` without RX buffers).
    CheckEofOnly,
    /// Drain RX virtqueue to transfer host->guest data.
    TryDrainRx,
}

/// Pure, total per-connection VirtIO-vsock stream state machine.
///
/// Key invariants:
/// - `tx_pending_len <= max_tx_pending()`
/// - `want_writable() == (state == Established && tx_pending_len > 0 && !host_eof)`
/// - `peer_free() <= peer_buf_alloc`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnSm {
    pub state: ConnState,
    pub buf_alloc: u32,
    pub fwd_cnt: Wrapping<u32>,
    pub last_fwd_cnt: Wrapping<u32>,
    pub tx_cnt: Wrapping<u32>,
    pub peer_buf_alloc: u32,
    pub peer_fwd_cnt: Wrapping<u32>,
    pub credit_update_pending: bool,
    pub tx_pending_len: u32,
    pub writable_registered: bool,
    pub host_readable: bool,
    pub host_eof: bool,
}

impl ConnSm {
    /// Create a host-initiated connection waiting to emit `VsockOp::REQUEST`.
    pub fn new_host_initiated(buf_alloc: u32) -> Self {
        Self {
            state: ConnState::HostPendingRequest,
            buf_alloc,
            fwd_cnt: Wrapping(0),
            last_fwd_cnt: Wrapping(0),
            tx_cnt: Wrapping(0),
            peer_buf_alloc: 0,
            peer_fwd_cnt: Wrapping(0),
            credit_update_pending: false,
            tx_pending_len: 0,
            writable_registered: false,
            host_readable: false,
            host_eof: false,
        }
    }

    /// Create a guest-initiated connection waiting to emit `VsockOp::RESPONSE`.
    pub fn new_guest_initiated(buf_alloc: u32, credit: PeerCredit) -> Self {
        Self {
            state: ConnState::GuestPendingResponse,
            buf_alloc,
            fwd_cnt: Wrapping(0),
            last_fwd_cnt: Wrapping(0),
            tx_cnt: Wrapping(0),
            peer_buf_alloc: credit.buf_alloc,
            peer_fwd_cnt: credit.fwd_cnt,
            credit_update_pending: false,
            tx_pending_len: 0,
            writable_registered: false,
            host_readable: false,
            host_eof: false,
        }
    }

    /// Create an already-established connection (convenience for unit tests).
    #[cfg(test)]
    pub fn new_established(buf_alloc: u32, credit: PeerCredit) -> Self {
        Self {
            state: ConnState::Established,
            ..Self::new_guest_initiated(buf_alloc, credit)
        }
    }

    /// Maximum bytes allowed in `tx_pending` before resetting a misbehaving guest.
    pub fn max_tx_pending(&self) -> u32 {
        self.buf_alloc.saturating_mul(2).max(MIN_TX_PENDING_CAP)
    }

    /// Remaining peer receive buffer space per Virtio v1.4 Sec 5.10.6.3.
    pub fn peer_free(&self) -> u32 {
        let inflight = (self.tx_cnt - self.peer_fwd_cnt).0;
        self.peer_buf_alloc.saturating_sub(inflight)
    }

    /// Whether the host socket should currently be registered with `Interest::WRITABLE`.
    pub fn want_writable(&self) -> bool {
        self.state == ConnState::Established && self.tx_pending_len > 0 && !self.host_eof
    }

    /// Whether enough guest->host bytes have been consumed since the last advertised
    /// `fwd_cnt` to warrant an unsolicited `CREDIT_UPDATE`.
    pub fn needs_credit_update(&self) -> bool {
        let unacked = (self.fwd_cnt - self.last_fwd_cnt).0;
        unacked > 0 && self.buf_alloc.saturating_sub(unacked) <= self.buf_alloc / 2
    }

    pub fn update_peer_credit(&mut self, credit: PeerCredit) {
        self.peer_buf_alloc = credit.buf_alloc;
        self.peer_fwd_cnt = credit.fwd_cnt;
    }

    /// Guest replied with `VsockOp::RESPONSE`.
    pub fn on_guest_response(&mut self, credit: PeerCredit) -> GuestResponseDecision {
        if self.state != ConnState::HostRequested {
            return GuestResponseDecision::Ignore;
        }
        self.update_peer_credit(credit);
        self.state = ConnState::Established;
        // Host may have already written bytes before the guest accepted.
        if !self.host_eof {
            self.host_readable = true;
        }
        GuestResponseDecision::SendHostAck
    }

    /// Guest sent `VsockOp::SHUTDOWN`.
    pub fn on_guest_shutdown(
        &mut self,
        credit: PeerCredit,
        incoming_flags: ShutdownFlag,
    ) -> GuestShutdownDecision {
        self.update_peer_credit(credit);
        let mut flags = match self.state {
            ConnState::Shutdown { flags } => flags,
            _ => ShutdownFlag::empty(),
        };
        flags |= incoming_flags;
        if flags == ShutdownFlag::all() {
            self.tx_pending_len = 0;
            self.credit_update_pending = false;
            self.host_readable = false;
            self.state = ConnState::PendingRst;
            GuestShutdownDecision::CloseAndRst
        } else {
            self.state = ConnState::Shutdown { flags };
            GuestShutdownDecision::KeepOpen
        }
    }

    /// Guest sent `VsockOp::CREDIT_UPDATE`.
    pub fn on_guest_credit_update(&mut self, credit: PeerCredit) {
        self.update_peer_credit(credit);
    }

    /// Guest sent `VsockOp::CREDIT_REQUEST`.
    pub fn on_guest_credit_request(&mut self, credit: PeerCredit) {
        self.update_peer_credit(credit);
        if !self.host_eof && !matches!(self.state, ConnState::PendingRst) {
            self.credit_update_pending = true;
        }
    }

    /// Guest sent `VsockOp::RW` with payload length `len`.
    pub fn on_guest_tx_rw(&mut self, credit: PeerCredit, len: u32) -> TxRwDecision {
        if self.state != ConnState::Established {
            return TxRwDecision::Ignore;
        }
        self.update_peer_credit(credit);
        if self.tx_pending_len.saturating_add(len) > self.max_tx_pending() {
            self.tx_pending_len = 0;
            self.credit_update_pending = false;
            self.host_readable = false;
            self.state = ConnState::PendingRst;
            return TxRwDecision::Reset;
        }
        TxRwDecision::Accept
    }

    /// Shell reports the outcome of writing/flushing guest->host bytes to the host socket.
    pub fn on_host_tx_progress(
        &mut self,
        accepted_bytes: u32,
        remaining_pending: u32,
        host_lost: bool,
    ) {
        self.fwd_cnt += accepted_bytes;
        if host_lost {
            self.host_eof = true;
            self.host_readable = false;
            self.tx_pending_len = 0;
            self.credit_update_pending = false;
            self.state = ConnState::PendingRst;
            return;
        }
        self.tx_pending_len = remaining_pending;
        if self.state == ConnState::Established && self.needs_credit_update() {
            self.credit_update_pending = true;
        }
    }

    /// Shell observed `READABLE` on the host socket.
    pub fn on_host_readable(&mut self, rx_desc_avail: bool) -> HostReadableDecision {
        if self.host_eof {
            return HostReadableDecision::Ignore;
        }
        match self.state {
            ConnState::HostPendingRequest => {
                if rx_desc_avail {
                    HostReadableDecision::TryDrainRx
                } else {
                    HostReadableDecision::CheckEofOnly
                }
            }
            ConnState::Established => {
                self.host_readable = true;
                if self.peer_free() == 0 {
                    HostReadableDecision::CheckEofOnly
                } else {
                    HostReadableDecision::TryDrainRx
                }
            }
            ConnState::HostRequested
            | ConnState::GuestPendingResponse
            | ConnState::Shutdown { .. }
            | ConnState::PendingRst => {
                // Keep unread data buffered in the kernel socket until Established.
                self.host_readable = true;
                HostReadableDecision::Ignore
            }
        }
    }

    /// Host socket reached EOF or connection-lost error.
    ///
    /// Returns `true` if the connection can be reaped immediately without sending
    /// `RST` to the guest (because `REQUEST` was never emitted yet).
    pub fn on_host_eof(&mut self) -> bool {
        self.host_eof = true;
        self.host_readable = false;
        self.tx_pending_len = 0;
        self.credit_update_pending = false;
        if self.state == ConnState::HostPendingRequest {
            true
        } else {
            self.state = ConnState::PendingRst;
            false
        }
    }

    /// Force this connection into `PendingRst` (e.g., malformed guest packet).
    pub fn force_reset(&mut self) {
        self.host_readable = false;
        self.tx_pending_len = 0;
        self.credit_update_pending = false;
        self.state = ConnState::PendingRst;
    }

    /// Next RX packet this connection wants to send, in strict priority order.
    ///
    /// `max_payload` is the writable payload capacity (in bytes) of the target
    /// RX descriptor after reserving space for `VsockHeader`. Control packets
    /// require 0 payload bytes; `ConnRxOp::Rw` requires `max_payload > 0` and
    /// clamps `max_len` to `min(peer_free(), max_payload)`.
    pub fn next_rx_op(&self, max_payload: u32) -> Option<ConnRxOp> {
        match self.state {
            ConnState::PendingRst => Some(ConnRxOp::Rst),
            ConnState::HostPendingRequest => Some(ConnRxOp::Request {
                buf_alloc: self.buf_alloc,
            }),
            ConnState::GuestPendingResponse => Some(ConnRxOp::Response {
                buf_alloc: self.buf_alloc,
                fwd_cnt: self.fwd_cnt,
            }),
            ConnState::Established => {
                if self.credit_update_pending {
                    Some(ConnRxOp::CreditUpdate {
                        buf_alloc: self.buf_alloc,
                        fwd_cnt: self.fwd_cnt,
                    })
                } else if self.host_readable {
                    let max_len = self.peer_free().min(max_payload);
                    if max_len > 0 {
                        Some(ConnRxOp::Rw {
                            max_len,
                            buf_alloc: self.buf_alloc,
                            fwd_cnt: self.fwd_cnt,
                        })
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            ConnState::HostRequested | ConnState::Shutdown { .. } => {
                if self.credit_update_pending && !self.host_eof {
                    Some(ConnRxOp::CreditUpdate {
                        buf_alloc: self.buf_alloc,
                        fwd_cnt: self.fwd_cnt,
                    })
                } else {
                    None
                }
            }
        }
    }

    /// Called once `ConnRxOp::Request` has been written into an RX descriptor.
    pub fn on_rx_request_sent(&mut self) {
        if self.state == ConnState::HostPendingRequest {
            self.state = ConnState::HostRequested;
        }
    }

    /// Called once `ConnRxOp::Response` has been written into an RX descriptor.
    pub fn on_rx_response_sent(&mut self) {
        if self.state == ConnState::GuestPendingResponse {
            self.state = ConnState::Established;
            self.last_fwd_cnt = self.fwd_cnt;
        }
    }

    /// Called once `ConnRxOp::CreditUpdate` has been written into an RX descriptor.
    pub fn on_rx_credit_update_sent(&mut self) {
        self.last_fwd_cnt = self.fwd_cnt;
        self.credit_update_pending = false;
    }

    /// Called after attempting to fill an RX `RW` descriptor from the host socket.
    pub fn on_rx_rw_complete(&mut self, nread: u32, would_block: bool, eof: bool) {
        if nread > 0 {
            self.tx_cnt += nread;
            self.last_fwd_cnt = self.fwd_cnt;
            self.credit_update_pending = false;
        }
        if would_block {
            self.host_readable = false;
        }
        if eof {
            let _ = self.on_host_eof();
        }
    }
}

#[cfg(test)]
#[path = "conn_test.rs"]
mod tests;
