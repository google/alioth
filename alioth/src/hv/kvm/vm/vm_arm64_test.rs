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

use crate::hv::kvm::vm::aarch64;
use crate::sys::kvm::KvmVmType;

#[rstest]
#[case(None, KvmVmType(0), 40)]
#[case(Some(0), KvmVmType(0), 40)]
#[case(Some(31), KvmVmType(0), 40)]
#[case(Some(36), KvmVmType(36), 36)]
#[case(Some(40), KvmVmType(40), 40)]
#[case(Some(44), KvmVmType(44), 44)]
#[case(Some(48), KvmVmType(48), 48)]
#[case(Some(52), KvmVmType(48), 48)]
fn test_ipa_vm_type(
    #[case] cap: Option<i32>,
    #[case] expected_type: KvmVmType,
    #[case] expected_bits: u8,
) {
    assert_eq!(aarch64::ipa_vm_type(cap), (expected_type, expected_bits));
}
