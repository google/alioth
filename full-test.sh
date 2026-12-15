#!/usr/bin/env bash
# Run the full WASM VMM / Airlock test suite (release mode by default).
# Invokes ./internal/full-test.sh first when the optional internal/ overlay is
# checked out; otherwise logs a warning and skips it.
#
# Usage: ./full-test.sh [--debug] [-h|--help]
set -euo pipefail

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
VMM_PROFILE="release"

usage() {
    cat >&2 <<'EOF'
Usage: ./full-test.sh [--debug] [-h|--help]

Runs the full WASM VMM / Airlock verification suite (excluding Motor OS tests
unrelated to wasm-vmm, such as tests/moto-sys and debug-only tests/kernel boot
self-tests).

Phases:
  1. internal/full-test.sh (when internal/ is present; warns & skips if absent)
  2. Workspace musl/xtask build + L1 Linux 7.4 kernel & airlock.ko build
  3. sparse static check (C=2 CF=-D__CHECK_ENDIAN__) on vmm-core-kmod/
  4. Rust unit & host-side tests (vmm-core, vmm-io, vmm-core-host, vmm-io-host,
     vmm-tests --lib, kmod_unit)
  5. End-to-end VM integration tests (boot_vms, bench_airlock_vs_motor)
  6. Miri with -Zmiri-strict-provenance (vmm-core, kmod_unit)
  7. cargo-fuzz targets (fuzz_verify_no_fp, fuzz_bridge_shm, fuzz_insn_decode)
  8. QEMU stress, sanitizers & fault injection (kasan, kcsan, kmemleak, kmsan,
     kcfi, syzkaller + fail-nth sweep)
  9. Multi-VM nested tests (run-many-nested-vms.sh: mixed, --airlock, --kvm)

Options:
  --debug     Compile and run workspace binaries, tests, Linux musl hosts, and
              motor-io-host in debug mode, with AIRLOCK_RUST_DEBUG_CHECKS=1 for
              airlock.ko. Special cases (Miri, cargo-fuzz, embedded .wasm,
              airlock.ko opt level, tests/{kernel,kloader}) keep their required
              build modes.
  -h, --help  Show this help message.

Environment overrides:
  MIRI_TOOLCHAIN       Rust toolchain for Miri (default: nightly-2025-12-28)
  FUZZ_TOOLCHAIN       Rust toolchain for cargo-fuzz (default: nightly-2025-12-28)
  FUZZ_TIME_SECS       Seconds per cargo-fuzz target (default: 30)
  STRESS_DURATION      Active seconds for full kasan stress (default: 60)
  SANITIZER_DURATION   Active seconds for kcsan/kmemleak/kmsan/kcfi (default: 30)
  SYZ_DURATION         Active seconds for syzkaller profile (default: 20)
  FAULT_INJECT_SWEEP   fail-nth sweep count on syzkaller profile (default: 100)
  AIRLOCK_FI_FAILSLAB  Set to 1 to include failslab (default: 0)
  NESTED_NUM_VMS       L2 VM count for run-many-nested-vms.sh (default: 128 release, 16 debug)
  NESTED_SAMPLE_SECS   Idle sample seconds for run-many-nested-vms.sh (default: 5)
  OUTER_VCPUS          Outer L1 vCPUs for run-many-nested-vms.sh (default: 128)
  OUTER_RAM            Outer L1 RAM for run-many-nested-vms.sh (default: 128G)
  BENCH_SAMPLE_SECS    Idle sample seconds for bench_airlock_vs_motor (default: 5)
  VMM_TEST_NO_NET      Set to 1 to skip host vmm-io-tap networking checks
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --debug)
            VMM_PROFILE="debug"
            shift
            ;;
        --release)
            VMM_PROFILE="release"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "full-test.sh: unknown option '$1'" >&2
            usage
            exit 2
            ;;
    esac
done

export VMM_PROFILE
CARGO_PROFILE_ARGS=()
INTERNAL_ARGS=()
AIRLOCK_DEBUG_CHECKS=0
DEFAULT_NESTED_VMS=128
if [[ "$VMM_PROFILE" == "release" ]]; then
    CARGO_PROFILE_ARGS=(--release)
else
    INTERNAL_ARGS=(--debug)
    AIRLOCK_DEBUG_CHECKS=1
    DEFAULT_NESTED_VMS=16
fi
export AIRLOCK_RUST_DEBUG_CHECKS="$AIRLOCK_DEBUG_CHECKS"

MIRI_TOOLCHAIN="${MIRI_TOOLCHAIN:-nightly-2025-12-28}"
FUZZ_TOOLCHAIN="${FUZZ_TOOLCHAIN:-nightly-2025-12-28}"
FUZZ_TIME_SECS="${FUZZ_TIME_SECS:-30}"
STRESS_DURATION="${STRESS_DURATION:-60}"
SANITIZER_DURATION="${SANITIZER_DURATION:-30}"
SYZ_DURATION="${SYZ_DURATION:-20}"
FAULT_INJECT_SWEEP="${FAULT_INJECT_SWEEP:-100}"
AIRLOCK_FI_FAILSLAB="${AIRLOCK_FI_FAILSLAB:-0}"
NESTED_NUM_VMS="${NESTED_NUM_VMS:-$DEFAULT_NESTED_VMS}"
NESTED_SAMPLE_SECS="${NESTED_SAMPLE_SECS:-5}"
OUTER_VCPUS="${OUTER_VCPUS:-128}"
OUTER_RAM="${OUTER_RAM:-128G}"
BENCH_SAMPLE_SECS="${BENCH_SAMPLE_SECS:-5}"

cd "$REPO_ROOT"

STEP_NAMES=()
STEP_STATUS=()
STEP_SECS=()
TOTAL_T0="$(date +%s)"

banner() {
    printf '\n########################################################################\n'
    printf '[full-test] %s\n' "$1"
    printf '########################################################################\n'
}

record_and_run() {
    local name="$1"
    shift
    banner "START: $name (profile=$VMM_PROFILE)"
    local t0 t1 dt rc=0
    t0="$(date +%s)"
    set +e
    ( set -euo pipefail; "$@" )
    rc=$?
    set -e
    t1="$(date +%s)"
    dt="$((t1 - t0))"
    STEP_NAMES+=("$name")
    STEP_SECS+=("$dt")
    if [[ "$rc" -eq 0 ]]; then
        STEP_STATUS+=("PASS")
        echo "[full-test] PASS: $name (${dt}s)"
    else
        STEP_STATUS+=("FAIL(rc=$rc)")
        echo "[full-test] FAIL: $name (rc=$rc, ${dt}s)" >&2
        return "$rc"
    fi
}

record_skip() {
    local name="$1"
    local reason="$2"
    echo "[full-test] WARNING: skipping $name ($reason)" >&2
    STEP_NAMES+=("$name")
    STEP_STATUS+=("SKIP")
    STEP_SECS+=("0")
}

print_summary() {
    local exit_rc=$?
    local total_dt="$(($(date +%s) - TOTAL_T0))"
    printf '\n========================================================================\n'
    printf 'full-test.sh summary (profile=%s, total=%ss, exit=%s)\n' "$VMM_PROFILE" "$total_dt" "$exit_rc"
    printf '========================================================================\n'
    local i
    for i in "${!STEP_NAMES[@]}"; do
        printf '  %-52s %-12s %4ss\n' "${STEP_NAMES[$i]}" "${STEP_STATUS[$i]}" "${STEP_SECS[$i]}"
    done
    exit "$exit_rc"
}
trap print_summary EXIT

# 1. Optional internal overlay test suite.
if [[ -d "$REPO_ROOT/internal" ]]; then
    if [[ -x "$REPO_ROOT/internal/full-test.sh" ]]; then
        record_and_run "internal/full-test.sh" "$REPO_ROOT/internal/full-test.sh" "${INTERNAL_ARGS[@]}"
    else
        record_skip "internal/full-test.sh" "internal/ exists but internal/full-test.sh is missing or not executable"
    fi
else
    record_skip "internal/full-test.sh" "internal/ is not checked out"
fi

# 2. Build workspace binaries and L1 Linux 7.4 kernel + airlock.ko.
run_builds() {
    cargo build "${CARGO_PROFILE_ARGS[@]}" \
        --target=x86_64-unknown-linux-musl \
        -p vmm-core-host -p vmm-io-host
    cargo build "${CARGO_PROFILE_ARGS[@]}" \
        --target=x86_64-unknown-linux-musl \
        -p vmm-tests --bin stage_airlock_guest --bin vm_bench_driver
    cargo build "${CARGO_PROFILE_ARGS[@]}" -p xtask
    AIRLOCK_RUST_DEBUG_CHECKS="$AIRLOCK_DEBUG_CHECKS" "$REPO_ROOT/vmm-core-kmod/build.sh"
}
record_and_run "build workspace + airlock.ko" run_builds

# 3. sparse static check on vmm-core-kmod C sources (0 warnings required).
run_sparse() {
    if ! command -v sparse >/dev/null 2>&1; then
        echo "full-test.sh: sparse not found on PATH" >&2
        return 1
    fi
    local log
    log="$(mktemp /tmp/airlock-sparse.XXXXXX.log)"
    trap 'rm -f "$log"' RETURN
    make -C "$REPO_ROOT/target/linux-kbuild" M="$REPO_ROOT/vmm-core-kmod" \
        C=2 CF=-D__CHECK_ENDIAN__ -j"$(nproc)" \
        c/airlock_shim.o c/airlock_abi_bridge.o 2>&1 | tee "$log"
    if grep -Eq '(^|/)vmm-core-kmod/.*: (warning|error):' "$log"; then
        echo "full-test.sh: sparse reported warnings/errors in vmm-core-kmod" >&2
        return 1
    fi
}
record_and_run "sparse C=2 (vmm-core-kmod)" run_sparse

# 4. Workspace unit & host-side tests.
run_unit_tests() {
    cargo test "${CARGO_PROFILE_ARGS[@]}" \
        -p vmm-core -p vmm-io -p vmm-core-host -p vmm-io-host
    cargo test "${CARGO_PROFILE_ARGS[@]}" -p vmm-tests --lib
    cargo test "${CARGO_PROFILE_ARGS[@]}" -p vmm-tests --test kmod_unit
}
record_and_run "cargo test (unit + kmod_unit)" run_unit_tests

# 5. End-to-end VM integration tests (excludes unrelated Motor OS tests).
run_boot_vms() {
    VMM_PROFILE="$VMM_PROFILE" \
        cargo test "${CARGO_PROFILE_ARGS[@]}" -p vmm-tests --test boot_vms -- --test-threads=1
}
record_and_run "cargo test (boot_vms)" run_boot_vms

run_bench_compare() {
    VMM_PROFILE="$VMM_PROFILE" BENCH_SAMPLE_SECS="$BENCH_SAMPLE_SECS" \
        cargo test "${CARGO_PROFILE_ARGS[@]}" -p vmm-tests --test bench_airlock_vs_motor -- --nocapture
}
record_and_run "cargo test (bench_airlock_vs_motor)" run_bench_compare

# 6. Miri (strict provenance; toolchain-fixed special case).
run_miri() {
    MIRIFLAGS="-Zmiri-strict-provenance" \
        cargo +"$MIRI_TOOLCHAIN" miri test -p vmm-core
    MIRIFLAGS="-Zmiri-strict-provenance" \
        cargo +"$MIRI_TOOLCHAIN" miri test -p vmm-tests --test kmod_unit
}
record_and_run "miri strict-provenance (vmm-core + kmod_unit)" run_miri

# 7. cargo-fuzz targets (libFuzzer + ASan; special case).
run_fuzz_target() {
    local target="$1"
    if ! command -v cargo-fuzz >/dev/null 2>&1; then
        echo "full-test.sh: cargo-fuzz not found on PATH" >&2
        return 1
    fi
    cargo +"$FUZZ_TOOLCHAIN" fuzz run --fuzz-dir "$REPO_ROOT/fuzz" "$target" -- \
        -max_total_time="$FUZZ_TIME_SECS"
}
for ftarget in fuzz_verify_no_fp fuzz_bridge_shm fuzz_insn_decode; do
    record_and_run "cargo-fuzz ($ftarget, ${FUZZ_TIME_SECS}s)" run_fuzz_target "$ftarget"
done

# 8. QEMU sanitizers, fault injection, and stress tests.
run_stress_kasan() {
    local rdir="$REPO_ROOT/target/vm-runtime/qemu-airlock-stress/kasan"
    # KASAN shadow takes ~400 MiB, so 2048M leaves <1536 MiB for 8 pinned 192M L2s;
    # 3072M keeps all 6 net VMs alive while still triggering ballooning and bg OOMs.
    RUNTIME_DIR="$rdir" VMM_PROFILE="$VMM_PROFILE" \
        "$REPO_ROOT/vm_scripts/run-qemu-airlock-stress.sh" \
        --sanitizer-profile kasan \
        --l1-ram 3072M \
        --duration "$STRESS_DURATION" \
        --flap-interval 4 \
        --mid-boot-kill \
        --oom-protect-net \
        --reload-cycles 2
}
record_and_run "stress + kasan/lockdep/ubsan/dma-api" run_stress_kasan

run_stress_sanitizer() {
    local profile="$1"
    local l1_ram="$2"
    local rdir="$REPO_ROOT/target/vm-runtime/qemu-airlock-stress/$profile"
    RUNTIME_DIR="$rdir" VMM_PROFILE="$VMM_PROFILE" \
        "$REPO_ROOT/vm_scripts/run-qemu-airlock-stress.sh" \
        --sanitizer-profile "$profile" \
        --net-vms 2 --churn-vms 1 --bg-vms 2 \
        --l1-vcpus 4 --l1-ram "$l1_ram" --l2-vcpus 4 \
        --duration "$SANITIZER_DURATION" \
        --churn-cycles 3 \
        --reload-cycles 2
}
record_and_run "sanitizer: kcsan" run_stress_sanitizer kcsan 2048M
record_and_run "sanitizer: kmemleak" run_stress_sanitizer kmemleak 2048M
record_and_run "sanitizer: kmsan" run_stress_sanitizer kmsan 8192M
record_and_run "sanitizer: kcfi + kfence" run_stress_sanitizer kcfi 2048M

run_stress_syzkaller_fi() {
    local rdir="$REPO_ROOT/target/vm-runtime/qemu-airlock-stress/syzkaller"
    if ! command -v syz-manager >/dev/null 2>&1; then
        echo "[full-test] WARNING: syz-manager not installed; running KCOV+KASAN+fault-inject QEMU sweep only" >&2
    fi
    RUNTIME_DIR="$rdir" VMM_PROFILE="$VMM_PROFILE" AIRLOCK_FI_FAILSLAB="$AIRLOCK_FI_FAILSLAB" \
        "$REPO_ROOT/vm_scripts/run-qemu-airlock-stress.sh" \
        --sanitizer-profile syzkaller \
        --fault-inject-sweep "$FAULT_INJECT_SWEEP" \
        --net-vms 2 --churn-vms 1 --bg-vms 2 \
        --l1-vcpus 4 --l1-ram 2048M --l2-vcpus 4 \
        --duration "$SYZ_DURATION" \
        --churn-cycles 2 \
        --reload-cycles 2
}
record_and_run "sanitizer: syzkaller + fault-inject (1..${FAULT_INJECT_SWEEP})" run_stress_syzkaller_fi

# 9. Multi-VM nested tests (mixed, pure airlock, pure kvm).
run_many_nested() {
    local label="$1"
    shift
    VMM_PROFILE="$VMM_PROFILE" \
    OUTER_VCPUS="$OUTER_VCPUS" \
    OUTER_RAM="$OUTER_RAM" \
    USE_RUST_RUNNER=1 \
        "$REPO_ROOT/vm_scripts/run-many-nested-vms.sh" \
        "$@" \
        --num-vms "$NESTED_NUM_VMS" \
        --sample-secs "$NESTED_SAMPLE_SECS"
}
record_and_run "many-nested-vms (mixed, ${NESTED_NUM_VMS} VMs)" run_many_nested mixed
record_and_run "many-nested-vms (airlock, ${NESTED_NUM_VMS} VMs)" run_many_nested airlock --airlock
record_and_run "many-nested-vms (kvm, ${NESTED_NUM_VMS} VMs)" run_many_nested kvm --kvm
