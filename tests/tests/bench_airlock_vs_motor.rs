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

//! Runnable via `cargo test`:
//!   cargo test --release -p vmm-tests --test bench_airlock_vs_motor -- --nocapture
//!
//! Optional env overrides:
//!   BENCH_L1=both|airlock|motor  (default: both)
//!   BENCH_NUM_VMS=8              (default: 8)
//!   BENCH_L2_CPUS=2              (default: 2)
//!   BENCH_L2_MEM_MIB=256         (default: 256)
//!   BENCH_SAMPLE_SECS=5          (default: 5)
//!   PVH_IMAGE=<path>             (optional PVH unikernel image; skipped if unset)

use vmm_tests::bench_compare::{BenchConfig, run_airlock_vs_motor_benchmark};

#[test]
fn bench_airlock_vs_motor_os() {
    let cfg = BenchConfig::from_env();
    let _ = run_airlock_vs_motor_benchmark(&cfg);
}
