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

use rstest::rstest;

use crate::hv::hvf::vm;

#[rstest]
#[case(31, 32)]
#[case(32, 32)]
#[case(36, 36)]
#[case(39, 36)]
#[case(40, 40)]
#[case(42, 42)]
#[case(44, 44)]
#[case(46, 44)]
#[case(48, 48)]
#[case(52, 48)]
fn test_clamp_parange_bits(#[case] max_ipa_bits: u32, #[case] expected: u8) {
    assert_eq!(vm::clamp_parange_bits(max_ipa_bits), expected);
}
