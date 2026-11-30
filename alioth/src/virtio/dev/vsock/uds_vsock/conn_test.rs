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

use std::num::Wrapping;

use super::{
    ConnRxOp, ConnSm, ConnState, HostReadableDecision, MIN_TX_PENDING_CAP, PeerCredit, TxRwDecision,
};

#[test]
fn credit_wrapping_and_saturation() {
    let mut conn = ConnSm::new_established(
        1024,
        PeerCredit {
            buf_alloc: 64,
            fwd_cnt: Wrapping(u32::MAX - 9),
        },
    );
    conn.tx_cnt = Wrapping(10); // 20 bytes in flight across wrap boundary
    assert_eq!(conn.peer_free(), 44);

    // Forged peer_fwd_cnt ahead of tx_cnt clamps cleanly to 0.
    conn.peer_fwd_cnt = Wrapping(20);
    assert_eq!(conn.peer_free(), 0);

    // Wrap fwd_cnt across u32::MAX for needs_credit_update.
    conn.last_fwd_cnt = Wrapping(u32::MAX - 99);
    conn.fwd_cnt = Wrapping(400); // 500 unacked < 512
    assert!(!conn.needs_credit_update());
    conn.fwd_cnt = Wrapping(412); // 512 unacked == 1024 / 2
    assert!(conn.needs_credit_update());
}

#[test]
fn tx_pending_cap_resets_misbehaving_guest() {
    let mut conn = ConnSm::new_established(4096, PeerCredit::default());
    let cap = conn.max_tx_pending();
    assert_eq!(cap, MIN_TX_PENDING_CAP);
    assert_eq!(
        conn.on_guest_tx_rw(PeerCredit::default(), cap),
        TxRwDecision::Accept
    );
    conn.on_host_tx_progress(0, cap, false);
    assert!(conn.want_writable());

    // One more byte exceeds cap -> clean PendingRst, writable cleared.
    assert_eq!(
        conn.on_guest_tx_rw(PeerCredit::default(), 1),
        TxRwDecision::Reset
    );
    assert_eq!(conn.state, ConnState::PendingRst);
    assert_eq!(conn.tx_pending_len, 0);
    assert!(!conn.want_writable());
    assert_eq!(conn.next_rx_op(4096), Some(ConnRxOp::Rst));
}

#[test]
fn host_eof_before_request_reaps_immediately() {
    let mut conn = ConnSm::new_host_initiated(8192);
    assert!(conn.on_host_eof());
    assert!(!conn.want_writable());
}

#[test]
fn host_eof_after_request_emits_rst() {
    let mut conn = ConnSm::new_host_initiated(8192);
    assert_eq!(
        conn.next_rx_op(4096),
        Some(ConnRxOp::Request { buf_alloc: 8192 })
    );
    conn.on_rx_request_sent();
    assert_eq!(conn.state, ConnState::HostRequested);
    assert!(!conn.on_host_eof());
    assert_eq!(conn.state, ConnState::PendingRst);
    assert_eq!(conn.next_rx_op(0), Some(ConnRxOp::Rst));
}

#[test]
fn zero_payload_rx_desc_skips_rw_but_allows_control() {
    let mut conn = ConnSm::new_established(
        4096,
        PeerCredit {
            buf_alloc: 4096,
            fwd_cnt: Wrapping(0),
        },
    );
    assert_eq!(
        conn.on_host_readable(true),
        HostReadableDecision::TryDrainRx
    );
    assert_eq!(conn.next_rx_op(0), None);
    assert_eq!(
        conn.next_rx_op(128),
        Some(ConnRxOp::Rw {
            max_len: 128,
            buf_alloc: 4096,
            fwd_cnt: Wrapping(0),
        })
    );
    conn.on_guest_credit_request(PeerCredit {
        buf_alloc: 4096,
        fwd_cnt: Wrapping(0),
    });
    assert_eq!(
        conn.next_rx_op(0),
        Some(ConnRxOp::CreditUpdate {
            buf_alloc: 4096,
            fwd_cnt: Wrapping(0),
        })
    );
}
