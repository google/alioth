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

use std::time::Duration;

use assert_matches::assert_matches;
use mio::{Events, Interest, Poll, Token};

use super::Notifier;

#[test]
fn test_notifier() {
    let mut n1 = Notifier::new().unwrap();
    let mut n2 = Notifier::new().unwrap();

    let mut poll = Poll::new().unwrap();
    poll.registry()
        .register(&mut n1, Token(1), Interest::READABLE)
        .unwrap();
    poll.registry()
        .register(&mut n2, Token(2), Interest::READABLE)
        .unwrap();

    n1.notify().unwrap();
    n2.notify().unwrap();

    let mut events = Events::with_capacity(8);
    poll.poll(&mut events, None).unwrap();

    let tokens: Vec<_> = events.iter().map(|e| e.token()).collect();
    assert_matches!(&tokens[..], [Token(1), Token(2)]);

    poll.registry().deregister(&mut n1).unwrap();
    poll.registry().deregister(&mut n2).unwrap();
}

#[test]
fn test_notifier_before_register() {
    let mut n = Notifier::new().unwrap();
    let mut idle = Notifier::new().unwrap();

    n.notify().unwrap();

    let mut poll = Poll::new().unwrap();
    poll.registry()
        .register(&mut n, Token(1), Interest::READABLE)
        .unwrap();
    poll.registry()
        .register(&mut idle, Token(2), Interest::READABLE)
        .unwrap();

    let mut events = Events::with_capacity(8);
    poll.poll(&mut events, Some(Duration::from_secs(1)))
        .unwrap();

    let tokens: Vec<_> = events.iter().map(|e| e.token()).collect();
    assert_eq!(tokens, [Token(1)]);

    poll.registry().deregister(&mut n).unwrap();
    n.notify().unwrap();
    poll.registry()
        .register(&mut n, Token(3), Interest::READABLE)
        .unwrap();

    poll.poll(&mut events, Some(Duration::from_secs(1)))
        .unwrap();
    let tokens: Vec<_> = events.iter().map(|e| e.token()).collect();
    assert_eq!(tokens, [Token(3)]);

    poll.registry().deregister(&mut n).unwrap();
    poll.registry().deregister(&mut idle).unwrap();
}
