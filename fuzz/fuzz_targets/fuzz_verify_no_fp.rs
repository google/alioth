#![no_main]

extern crate alloc;

#[path = "../../vmm-core-kmod/rust/src/verify_no_fp.rs"]
mod verify_no_fp;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = verify_no_fp::validate_cwasm_no_fp(data);
});
