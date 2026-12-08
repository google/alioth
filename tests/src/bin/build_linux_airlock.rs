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

fn main() {
    let artifacts = vmm_tests::build_linux_airlock();
    println!(
        "Built L1 Linux + airlock.ko artifacts in {}:",
        artifacts.dir.display()
    );
    println!("  bzImage:    {}", artifacts.bzimage.display());
    println!("  airlock.ko: {}", artifacts.airlock_ko.display());
    println!("  kvm.ko:       {}", artifacts.kvm_ko.display());
    println!("  kvm-amd.ko:   {}", artifacts.kvm_amd_ko.display());
    println!("  kvm-intel.ko: {}", artifacts.kvm_intel_ko.display());
}
