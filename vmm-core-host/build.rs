// Copyright 2024 Google LLC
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

use std::env;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::PathBuf;
use std::process::Command;

use wasmtime::{Config, Engine};

#[path = "src/verify_no_fp.rs"]
mod verify_no_fp;

fn main() {
    let target = env::var("TARGET").unwrap();
    println!("cargo:rustc-env=VMM_HOST_TARGET={target}");
    if env::var_os("VMM_CORE_HOST_INNER_BUILD").is_some() {
        return;
    }

    println!("cargo:rerun-if-changed=../vmm-core/src");
    println!("cargo:rerun-if-changed=../vmm-core/Cargo.toml");
    println!("cargo:rerun-if-changed=src");
    println!("cargo:rerun-if-changed=Cargo.toml");

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let profile = env::var("PROFILE").unwrap();
    let profile_dir = out_dir
        .ancestors()
        .nth(3)
        .expect("Failed to locate target profile directory from OUT_DIR")
        .to_path_buf();

    let wasm_target_dir = out_dir.join("wasm-target");
    let core_manifest = manifest_dir.join("../vmm-core/Cargo.toml");
    let host_manifest = manifest_dir.join("Cargo.toml");

    let cargo = env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let wasm_rustflags = "-C target-feature=+atomics,+bulk-memory,+mutable-globals,-simd128 -C link-arg=--no-entry -C link-arg=--import-memory -C link-arg=--shared-memory -C link-arg=--max-memory=1073741824 -C link-arg=-z -C link-arg=stack-size=65536 -C link-arg=--export=__stack_pointer";
    let build_wasm = |offline: bool| {
        let mut cmd = Command::new(&cargo);
        cmd.arg("build")
            .arg("-Z")
            .arg("build-std=core,alloc")
            .arg("--manifest-path")
            .arg(&core_manifest)
            .arg("--bin")
            .arg("vmm-core")
            .arg("--target")
            .arg("wasm32-unknown-unknown")
            .arg("--target-dir")
            .arg(&wasm_target_dir)
            .arg("--release");
        if offline {
            cmd.arg("--offline");
        }
        cmd.env("RUSTC_BOOTSTRAP", "1")
            .env("RUSTFLAGS", wasm_rustflags)
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .status()
            .expect("Failed to invoke cargo to build vmm-core for wasm32-unknown-unknown")
    };

    if !build_wasm(true).success() && !build_wasm(false).success() {
        panic!("Building vmm-core for wasm32-unknown-unknown failed");
    }

    let built_wasm = wasm_target_dir.join("wasm32-unknown-unknown/release/vmm-core.wasm");
    let mut wasm_bytes = fs::read(&built_wasm).expect("Failed to read built vmm-core.wasm");
    verify_no_fp::rewrite_wasm_bulk_memory(&mut wasm_bytes)
        .expect("Failed to rewrite bulk-memory ops in vmm-core.wasm");
    verify_no_fp::validate_wasm_no_fp(&wasm_bytes)
        .expect("vmm-core.wasm failed zero-FP/SIMD/WASI validation");

    let mut config = Config::new();
    config.wasm_threads(true);
    config.shared_memory(true);
    config.wasm_simd(false);
    config.wasm_relaxed_simd(false);
    config.signals_based_traps(false);
    config.memory_init_cow(false);
    config.memory_guard_size(0);
    config
        .target(&target)
        .expect("Failed to configure Wasmtime target");
    let engine = Engine::new(&config).expect("Failed to create Wasmtime engine");
    let cwasm_bytes = engine
        .precompile_module(&wasm_bytes)
        .expect("Failed to precompile vmm-core.wasm to cwasm");
    verify_no_fp::validate_cwasm_no_fp(&cwasm_bytes)
        .expect("vmm-core.cwasm failed zero-FP/SIMD machine-code validation");

    // Also precompile the exact byte-identical `vmm-core.wasm` for the `#![no_std]` Motor OS
    // Ring-0 Wasmtime target (`x86_64-unknown-none`, `memory_reservation = 0`).
    let mut motor_config = Config::new();
    motor_config.wasm_threads(true);
    motor_config.shared_memory(true);
    motor_config.wasm_simd(false);
    motor_config.wasm_relaxed_simd(false);
    motor_config.signals_based_traps(false);
    motor_config.memory_init_cow(false);
    motor_config.memory_guard_size(0);
    motor_config.memory_reservation(0);
    // Allow the same precompiled `vmm-core-motor.cwasm` to deserialize inside both normal and
    // KASAN (`-Zsanitizer=kernel-address`) Ring-0 `airlock.ko` builds (no Wasm stack-switching).
    motor_config.asan_compatible_code(true);
    // Emit Intel CET-IBT (`endbr64`) landing pads so Ring-0 `airlock.ko` can execute
    // `vmm-core-motor.cwasm` natively with kernel CET-IBT enabled.
    unsafe {
        motor_config.cranelift_flag_enable("use_ibt");
    }
    motor_config
        .target("x86_64-unknown-none")
        .expect("Failed to configure Wasmtime x86_64-unknown-none target");
    let motor_engine =
        Engine::new(&motor_config).expect("Failed to create Motor OS Wasmtime engine");
    let motor_cwasm_bytes = motor_engine
        .precompile_module(&wasm_bytes)
        .expect("Failed to precompile vmm-core.wasm to vmm-core-motor.cwasm");
    let motor_ibt_safe = verify_no_fp::validate_cwasm_ibt(&motor_cwasm_bytes)
        .expect("vmm-core-motor.cwasm failed zero-FP/SIMD/IBT machine-code validation");
    assert!(
        motor_ibt_safe,
        "vmm-core-motor.cwasm must pass static CET-IBT (endbr64) verification"
    );

    fs::write(out_dir.join("vmm-core.wasm"), &wasm_bytes)
        .expect("Failed to write vmm-core.wasm to OUT_DIR");
    fs::write(out_dir.join("vmm-core.cwasm"), &cwasm_bytes)
        .expect("Failed to write vmm-core.cwasm to OUT_DIR");
    fs::write(out_dir.join("vmm-core-motor.cwasm"), &motor_cwasm_bytes)
        .expect("Failed to write vmm-core-motor.cwasm to OUT_DIR");

    let _ = fs::write(profile_dir.join("vmm-core.wasm"), &wasm_bytes);
    let _ = fs::write(profile_dir.join("vmm-core.cwasm"), &cwasm_bytes);
    let _ = fs::write(profile_dir.join("vmm-core-motor.cwasm"), &motor_cwasm_bytes);

    let repo_wasm_release_dir = manifest_dir.join("../target/wasm32-unknown-unknown/release");
    let _ = fs::DirBuilder::new()
        .recursive(true)
        .mode(0o750)
        .create(&repo_wasm_release_dir);
    let _ = fs::write(repo_wasm_release_dir.join("vmm-core.wasm"), &wasm_bytes);
    let _ = fs::write(repo_wasm_release_dir.join("vmm-core.cwasm"), &cwasm_bytes);
    let _ = fs::write(
        repo_wasm_release_dir.join("vmm-core-motor.cwasm"),
        &motor_cwasm_bytes,
    );

    if env::var_os("CARGO_FEATURE_COMPILER").is_none() {
        let compiler_target_dir = out_dir.join("compiler-host-target");
        let mut cmd = Command::new(&cargo);
        cmd.arg("build")
            .arg("--manifest-path")
            .arg(&host_manifest)
            .arg("--bin")
            .arg("vmm-core-host-cwasm")
            .arg("--features")
            .arg("compiler")
            .arg("--target")
            .arg(&target)
            .arg("--target-dir")
            .arg(&compiler_target_dir)
            .arg("--offline")
            .env("VMM_CORE_HOST_INNER_BUILD", "1");
        if profile == "release" {
            cmd.arg("--release");
        }
        let status = cmd
            .status()
            .expect("Failed to invoke cargo to build vmm-core-host-wasm");
        if !status.success() {
            panic!("Building vmm-core-host-wasm (with compiler feature) failed");
        }

        let built_host_wasm = compiler_target_dir
            .join(&target)
            .join(&profile)
            .join("vmm-core-host-cwasm");
        let dst_host_wasm = profile_dir.join("vmm-core-host-wasm");
        fs::copy(&built_host_wasm, &dst_host_wasm)
            .expect("Failed to copy built vmm-core-host-wasm to target profile directory");
        let _ = fs::set_permissions(&dst_host_wasm, fs::Permissions::from_mode(0o750));
    }
}
