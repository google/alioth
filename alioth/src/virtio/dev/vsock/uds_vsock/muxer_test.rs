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

use super::{ConnToken, MAX_ORPHAN_RSTS, MuxerSm, RxWork};
use crate::virtio::dev::vsock::uds_vsock::conn::{GuestResponseDecision, PeerCredit};
use crate::virtio::dev::vsock::{ShutdownFlag, VsockOp};

#[test]
fn orphan_rsts_are_bounded() {
    let mut m = MuxerSm::new(3);
    for port in 0..(MAX_ORPHAN_RSTS as u32 + 50) {
        m.on_guest_request_failed((port, 1000));
    }
    assert_eq!(m.orphan_rst_len(), MAX_ORPHAN_RSTS);
}

#[test]
fn maps_stay_consistent_across_lifecycle_and_reset() {
    let mut m = MuxerSm::new(3);
    let key1 = m.on_host_connect(ConnToken(10), 1024, 8192).unwrap();
    assert_eq!(key1.0, 1024);
    assert_eq!(m.len(), 1);
    assert_eq!(m.lookup_token(ConnToken(10)), Some(key1));

    // Emit REQUEST via poll_rx.
    let Some(RxWork::Header(hdr)) = m.poll_rx(4096) else {
        panic!("expected REQUEST");
    };
    assert_eq!(hdr.op, VsockOp::REQUEST);
    assert_eq!(hdr.src_port, key1.0);
    assert_eq!(hdr.dst_port, 1024);

    // Guest accepts, then host EOFs -> PendingRst -> poll_rx reaps cleanly.
    assert_eq!(
        m.on_guest_response(
            key1,
            PeerCredit {
                buf_alloc: 4096,
                fwd_cnt: Wrapping(0),
            },
        ),
        GuestResponseDecision::SendHostAck
    );
    assert_eq!(m.on_host_eof(key1), None);
    let Some(RxWork::RstAndClose { token, hdr, .. }) = m.poll_rx(4096) else {
        panic!("expected RstAndClose");
    };
    assert_eq!(token, ConnToken(10));
    assert_eq!(hdr.op, VsockOp::RST);
    assert_eq!(m.len(), 0);
    assert_eq!(m.lookup_token(ConnToken(10)), None);

    // Next host connect advances ephemeral port.
    let key2 = m.on_host_connect(ConnToken(11), 1024, 8192).unwrap();
    assert_ne!(key2.0, key1.0);

    // Reset reaps everything cleanly.
    let tokens = m.reset();
    assert_eq!(tokens, vec![ConnToken(11)]);
    assert_eq!(m.len(), 0);
    assert_eq!(m.lookup_token(ConnToken(11)), None);
}

#[test]
fn full_shutdown_closes_immediately_and_queues_orphan_rst() {
    let mut m = MuxerSm::new(3);
    let key = (5000, 6000);
    assert!(m.can_accept_guest_request(key));
    m.on_guest_request_connected(ConnToken(20), key, 8192, PeerCredit::default());
    let Some(RxWork::Header(resp)) = m.poll_rx(4096) else {
        panic!("expected RESPONSE");
    };
    assert_eq!(resp.op, VsockOp::RESPONSE);

    assert_eq!(
        m.on_guest_shutdown(key, PeerCredit::default(), ShutdownFlag::RECEIVE),
        None
    );
    assert_eq!(
        m.on_guest_shutdown(key, PeerCredit::default(), ShutdownFlag::SEND),
        Some(ConnToken(20))
    );
    assert_eq!(m.len(), 0);
    let Some(RxWork::Header(rst)) = m.poll_rx(4096) else {
        panic!("expected orphan RST");
    };
    assert_eq!(rst.op, VsockOp::RST);
    assert_eq!(rst.src_port, 5000);
    assert_eq!(rst.dst_port, 6000);
}
