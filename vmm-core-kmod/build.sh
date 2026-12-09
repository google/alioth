#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
set -euo pipefail

KMOD_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$KMOD_DIR/.." && pwd)"
LINUX_SRC="${LINUX_SRC:-$REPO_ROOT/../linux-stable}"
DEFAULT_KBUILD_DIR="$REPO_ROOT/target/linux-kbuild"
OUT_DIR="${OUT_DIR:-$REPO_ROOT/target/airlock}"

KMOD_ONLY=0
KDIR=""
EXPLICIT_KDIR=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --kmod-only)
            KMOD_ONLY=1
            shift
            ;;
        --kdir|--KDIR)
            KDIR="$2"
            EXPLICIT_KDIR=1
            shift 2
            ;;
        --kdir=*|--KDIR=*)
            KDIR="${1#*=}"
            EXPLICIT_KDIR=1
            shift
            ;;
        *)
            echo "Usage: $0 [--kmod-only] [--kdir /path/to/kernel]" >&2
            exit 2
            ;;
    esac
done

# Passing an explicit `--kdir` / `--KDIR` builds `airlock.ko` against that
# specified kernel tree without reconfiguring it or building the L1 test kernel.
if [[ "$EXPLICIT_KDIR" -eq 1 ]]; then
    KMOD_ONLY=1
fi

JOBS="$(nproc)"
mkdir -p "$OUT_DIR"

if [[ "$KMOD_ONLY" -eq 0 ]]; then
    if [[ ! -f "$LINUX_SRC/Makefile" ]]; then
        echo "build.sh: Linux source tree not found at '$LINUX_SRC'" >&2
        exit 1
    fi
    KDIR="${KDIR:-$DEFAULT_KBUILD_DIR}"
    mkdir -p "$KDIR"

    STAMP_HASH="$(sha256sum \
        "$KMOD_DIR/l1-guest.config" \
        "$LINUX_SRC/arch/x86/configs/x86_64_defconfig" \
        "$LINUX_SRC/kernel/configs/kvm_guest.config" | sha256sum | awk '{print $1}')"
    STAMP_FILE="$KDIR/.airlock_config_stamp"

    if [[ ! -f "$KDIR/.config" ]] || [[ "$(cat "$STAMP_FILE" 2>/dev/null || true)" != "$STAMP_HASH" ]]; then
        echo "[airlock-build] Configuring out-of-tree L1 Linux kernel in $KDIR ..."
        (
            cd "$LINUX_SRC"
            KCONFIG_CONFIG="$KDIR/.config" \
                ./scripts/kconfig/merge_config.sh -m -O "$KDIR" \
                "$LINUX_SRC/arch/x86/configs/x86_64_defconfig" \
                "$LINUX_SRC/kernel/configs/kvm_guest.config" \
                "$KMOD_DIR/l1-guest.config" >/dev/null
        )
        make -C "$LINUX_SRC" O="$KDIR" olddefconfig >/dev/null
        echo "$STAMP_HASH" > "$STAMP_FILE"
    fi

    echo "[airlock-build] Building L1 bzImage & optional kvm modules (-j$JOBS) ..."
    make -C "$LINUX_SRC" O="$KDIR" -j"$JOBS" bzImage modules >/dev/null

    rm -f "$OUT_DIR/irqbypass.ko" "$OUT_DIR/kvm.ko" "$OUT_DIR/kvm-amd.ko" "$OUT_DIR/kvm-intel.ko"
    cp -f "$KDIR/arch/x86/boot/bzImage" "$OUT_DIR/bzImage"
    for mod_spec in \
        "CONFIG_IRQ_BYPASS_MANAGER:virt/lib/irqbypass.ko:irqbypass.ko" \
        "CONFIG_KVM:arch/x86/kvm/kvm.ko:kvm.ko" \
        "CONFIG_KVM_AMD:arch/x86/kvm/kvm-amd.ko:kvm-amd.ko" \
        "CONFIG_KVM_INTEL:arch/x86/kvm/kvm-intel.ko:kvm-intel.ko"; do
        IFS=':' read -r ksym relpath dstname <<< "$mod_spec"
        if grep -Eq "^${ksym}=m$" "$KDIR/include/config/auto.conf" && [[ -f "$KDIR/$relpath" ]]; then
            cp -f "$KDIR/$relpath" "$OUT_DIR/$dstname"
        fi
    done
else
    KDIR="${KDIR:-/lib/modules/$(uname -r)/build}"
fi

if [[ ! -d "$KDIR" ]]; then
    echo "build.sh: kernel directory '$KDIR' does not exist" >&2
    exit 1
fi
KDIR="$(cd "$KDIR" && pwd)"

# If the caller pointed `--kdir` at the top of a Linux source tree whose build
# artifacts live in a standard out-of-tree subdir (or our sibling kbuild dir),
# resolve it automatically so `--kdir /path/to/linux` works without pointing deeper.
if [[ ! -f "$KDIR/include/config/auto.conf" && -f "$KDIR/Makefile" ]]; then
    for sub in "$KDIR/build" "$KDIR/out" "$KDIR/kbuild"; do
        if [[ -f "$sub/include/config/auto.conf" ]]; then
            echo "[airlock-build] Using kernel build output at '$sub' for source tree '$KDIR'"
            KDIR="$(cd "$sub" && pwd)"
            break
        fi
    done
    if [[ ! -f "$KDIR/include/config/auto.conf" && -d "$LINUX_SRC" ]] \
        && [[ "$KDIR" == "$(cd "$LINUX_SRC" && pwd)" ]] \
        && [[ -f "$DEFAULT_KBUILD_DIR/include/config/auto.conf" ]]; then
        echo "[airlock-build] Using out-of-tree build '$DEFAULT_KBUILD_DIR' for '$KDIR'"
        KDIR="$(cd "$DEFAULT_KBUILD_DIR" && pwd)"
    fi
fi

AUTOCONF="$KDIR/include/config/auto.conf"
if [[ ! -f "$AUTOCONF" ]]; then
    echo "build.sh: '$AUTOCONF' not found; build or prepare kernel in '$KDIR' first" >&2
    exit 1
fi

has_kcfg() {
    grep -Eq "^$1=(y|m)$" "$AUTOCONF"
}

get_kcfg_val() {
    sed -n "s/^$1=//p" "$AUTOCONF" | head -n 1
}

KDIR_KEY="$(printf '%s' "$KDIR" | sha256sum | cut -c1-12)"
RUST_WORK_DIR="$REPO_ROOT/target/airlock-rust-$KDIR_KEY"
mkdir -p "$RUST_WORK_DIR"

TARGET_FEATURES="-mmx,-sse,-sse2,-sse3,-ssse3,-sse4.1,-sse4.2,-avx,-avx2,+soft-float"
if has_kcfg CONFIG_MITIGATION_RETPOLINE; then
    TARGET_FEATURES="${TARGET_FEATURES},+retpoline-external-thunk,+retpoline-indirect-branches,+retpoline-indirect-calls"
fi
if has_kcfg CONFIG_MITIGATION_SLS; then
    TARGET_FEATURES="${TARGET_FEATURES},+harden-sls-ijmp,+harden-sls-ret"
fi

# Named `x86_64-unknown-none.json` so Wasmtime's `build.rs` selects bare-metal x86_64.
TARGET_JSON="$RUST_WORK_DIR/x86_64-unknown-none.json"
cat > "$TARGET_JSON" <<EOF
{
  "arch": "x86_64",
  "code-model": "kernel",
  "cpu": "x86-64",
  "data-layout": "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128",
  "disable-redzone": true,
  "features": "$TARGET_FEATURES",
  "llvm-target": "x86_64-linux-gnu",
  "max-atomic-width": 64,
  "panic-strategy": "abort",
  "relocation-model": "static",
  "rustc-abi": "softfloat",
  "supported-sanitizers": ["kcfi", "kernel-address"],
  "target-pointer-width": 64
}
EOF

KMOD_RUSTFLAGS="-Cforce-frame-pointers=y -Csymbol-mangling-version=v0 -Cforce-unwind-tables=n -Cembed-bitcode=n -Zfunction-sections=n"
if has_kcfg CONFIG_MITIGATION_RETHUNK; then
    KMOD_RUSTFLAGS="$KMOD_RUSTFLAGS -Zfunction-return=thunk-extern"
fi
if has_kcfg CONFIG_X86_KERNEL_IBT; then
    KMOD_RUSTFLAGS="$KMOD_RUSTFLAGS -Zcf-protection=branch -Cjump-tables=n"
fi
if has_kcfg CONFIG_CALL_PADDING; then
    PAD_BYTES="$(get_kcfg_val CONFIG_FUNCTION_PADDING_BYTES)"
    PAD_BYTES="${PAD_BYTES:-16}"
    KMOD_RUSTFLAGS="$KMOD_RUSTFLAGS -Zpatchable-function-entry=${PAD_BYTES},${PAD_BYTES}"
fi

add_rustc_llvm_arg() {
    if RUSTC_BOOTSTRAP=1 rustc - --crate-name ___ --print=file-names --sysroot=/dev/null \
        -Zunstable-options --target "$TARGET_JSON" -Cllvm-args="-$1" </dev/null >/dev/null 2>&1; then
        KMOD_RUSTFLAGS="$KMOD_RUSTFLAGS -Cllvm-args=-$1"
    fi
}

# Match Linux Kbuild Rust sanitizer & coverage instrumentation (`scripts/Makefile.kasan`,
# `scripts/Makefile.kcov`, and `Makefile`).
if has_kcfg CONFIG_KASAN && has_kcfg CONFIG_KASAN_GENERIC; then
    KASAN_SHADOW_OFFSET="$(get_kcfg_val CONFIG_KASAN_SHADOW_OFFSET)"
    KASAN_SHADOW_OFFSET="${KASAN_SHADOW_OFFSET:-0xdffffc0000000000}"
    if has_kcfg CONFIG_KASAN_INLINE; then
        KASAN_CALL_THRESHOLD=10000
    else
        KASAN_CALL_THRESHOLD=0
    fi
    if has_kcfg CONFIG_KASAN_STACK; then
        KASAN_STACK=1
    else
        KASAN_STACK=0
    fi
    KMOD_RUSTFLAGS="$KMOD_RUSTFLAGS -Zsanitizer=kernel-address -Zsanitizer-recover=kernel-address"
    add_rustc_llvm_arg "asan-mapping-offset=${KASAN_SHADOW_OFFSET}"
    add_rustc_llvm_arg "asan-instrumentation-with-call-threshold=${KASAN_CALL_THRESHOLD}"
    add_rustc_llvm_arg "asan-stack=${KASAN_STACK}"
    add_rustc_llvm_arg "asan-instrument-allocas=1"
    add_rustc_llvm_arg "asan-instrument-dynamic-allocas=1"
    add_rustc_llvm_arg "asan-globals=1"
    add_rustc_llvm_arg "asan-kernel-mem-intrinsic-prefix=1"
fi

if has_kcfg CONFIG_KCOV; then
    KMOD_RUSTFLAGS="$KMOD_RUSTFLAGS -Cpasses=sancov-module"
    add_rustc_llvm_arg "sanitizer-coverage-level=3"
    add_rustc_llvm_arg "sanitizer-coverage-trace-pc"
    if has_kcfg CONFIG_KCOV_ENABLE_COMPARISONS; then
        add_rustc_llvm_arg "sanitizer-coverage-trace-compares"
    fi
fi

if has_kcfg CONFIG_CFI || has_kcfg CONFIG_CFI_CLANG; then
    KMOD_RUSTFLAGS="$KMOD_RUSTFLAGS -Zsanitizer=kcfi -Zsanitizer-cfi-normalize-integers -Zmerge-functions=disabled"
fi

if has_kcfg CONFIG_KASAN \
    || has_kcfg CONFIG_PROVE_LOCKING \
    || has_kcfg CONFIG_RUST_DEBUG_ASSERTIONS \
    || has_kcfg CONFIG_UBSAN_SHIFT \
    || has_kcfg CONFIG_UBSAN_DIV_ZERO \
    || has_kcfg CONFIG_UBSAN_ALIGNMENT \
    || has_kcfg CONFIG_UBSAN_BOOL \
    || has_kcfg CONFIG_UBSAN_ENUM \
    || has_kcfg CONFIG_UBSAN_SIGNED_WRAP \
    || has_kcfg CONFIG_UBSAN_INTEGER_WRAP \
    || [[ "${AIRLOCK_RUST_DEBUG_CHECKS:-0}" == "1" ]]; then
    KMOD_RUSTFLAGS="$KMOD_RUSTFLAGS -Zub-checks=y -Coverflow-checks=y -Cdebug-assertions=y"
else
    KMOD_RUSTFLAGS="$KMOD_RUSTFLAGS -Cdebug-assertions=n"
    if has_kcfg CONFIG_RUST_OVERFLOW_CHECKS; then
        KMOD_RUSTFLAGS="$KMOD_RUSTFLAGS -Coverflow-checks=y"
    else
        KMOD_RUSTFLAGS="$KMOD_RUSTFLAGS -Coverflow-checks=n"
    fi
fi

echo "[airlock-build] Compiling airlock-rust staticlib for KDIR=$KDIR ..."
(
    unset CARGO RUSTC RUSTDOC RUSTUP_TOOLCHAIN CARGO_ENCODED_RUSTFLAGS
    export RUSTC_BOOTSTRAP=1
    export CARGO_NET_OFFLINE=true
    export RUSTFLAGS="$KMOD_RUSTFLAGS"
    cargo build --release \
        --manifest-path "$KMOD_DIR/rust/Cargo.toml" \
        --target "$TARGET_JSON" \
        --target-dir "$RUST_WORK_DIR/cargo-target" \
        -Zjson-target-spec \
        -Zbuild-std=core,alloc \
        -Zbuild-std-features=compiler-builtins-mem
)

STATICLIB="$RUST_WORK_DIR/cargo-target/x86_64-unknown-none/release/libairlock_rust.a"
RAW_OBJ="$RUST_WORK_DIR/airlock_rust.raw.o"
KEEP_SYMS="$RUST_WORK_DIR/keep_syms.txt"

cat > "$KEEP_SYMS" <<'EOF'
airlock_rust_init
airlock_rust_exit
airlock_rust_get_caps
airlock_rust_vm_create
airlock_rust_vm_destroy
airlock_rust_on_msix_irq
EOF

ld -r -m elf_x86_64 \
    -u airlock_rust_init \
    -u airlock_rust_exit \
    -u airlock_rust_get_caps \
    -u airlock_rust_vm_create \
    -u airlock_rust_vm_destroy \
    -u airlock_rust_on_msix_irq \
    "$STATICLIB" -o "$RAW_OBJ"

# Mark Wasmtime's inline-asm trap unwinder (`throw`/`raise` SP+FP restore gadget)
# with `STACK_FRAME_NON_STANDARD` (`.discard.func_stack_frame_non_standard`) for objtool.
ANNOT_ASM="$RUST_WORK_DIR/objtool_annot.s"
ANNOT_OBJ="$RUST_WORK_DIR/objtool_annot.o"
MERGED_OBJ="$RUST_WORK_DIR/airlock_rust.merged.o"
: > "$ANNOT_ASM"
while IFS= read -r sym; do
    [[ -n "$sym" ]] || continue
    cat >> "$ANNOT_ASM" <<EOF
.pushsection .discard.func_stack_frame_non_standard, "aw"
.quad $sym
.popsection
EOF
done < <(nm "$RAW_OBJ" | awk '/wasmtime.*(libcalls.*raw.*raise|unwinder.*throw)/ {print $3}')

if [[ -s "$ANNOT_ASM" ]]; then
    # Temporarily globalize referenced local symbols if needed, link annotation, then localize.
    ANNOT_SYMS="$RUST_WORK_DIR/annot_syms.txt"
    nm "$RAW_OBJ" | awk '/wasmtime.*(libcalls.*raw.*raise|unwinder.*throw)/ {print $3}' > "$ANNOT_SYMS"
    objcopy --globalize-symbols="$ANNOT_SYMS" "$RAW_OBJ" "$RAW_OBJ.glob"
    as --64 "$ANNOT_ASM" -o "$ANNOT_OBJ"
    ld -r -m elf_x86_64 "$RAW_OBJ.glob" "$ANNOT_OBJ" -o "$MERGED_OBJ"
else
    cp -f "$RAW_OBJ" "$MERGED_OBJ"
fi

objcopy \
    --keep-global-symbols="$KEEP_SYMS" \
    --remove-section=.eh_frame \
    --remove-section=.eh_frame_hdr \
    "$MERGED_OBJ" "$KMOD_DIR/airlock_rust.blob.o"

# Verify zero FP/SIMD registers in the compiled Rust object.
if objdump -d "$KMOD_DIR/airlock_rust.blob.o" | grep -Eq '%(xmm|ymm|zmm|mm)[0-9]'; then
    echo "ERROR: Floating-point or SIMD register found in airlock_rust.blob.o!" >&2
    objdump -d "$KMOD_DIR/airlock_rust.blob.o" | grep -En -C 3 '%(xmm|ymm|zmm|mm)[0-9]' | head -n 40 >&2
    exit 1
fi

KBUILD_ARGS=()
if has_kcfg CONFIG_CC_IS_CLANG && [[ -z "${LLVM:-}" && -z "${CC:-}" ]]; then
    if command -v ld.lld >/dev/null 2>&1 && command -v llvm-ar >/dev/null 2>&1; then
        KBUILD_ARGS+=("LLVM=1")
    else
        CLANG_BIN="$(command -v clang || true)"
        LLVM_BIN=""
        for d in /usr/lib/llvm-21/bin /usr/lib/llvm-20/bin /usr/lib/llvm-19/bin; do
            if [[ -x "$d/llvm-ar" && -x "$d/llvm-nm" ]]; then
                LLVM_BIN="$d"
                break
            fi
        done
        if [[ -n "$CLANG_BIN" ]]; then
            KBUILD_ARGS+=("CC=$CLANG_BIN" "HOSTCC=$CLANG_BIN" "LD=ld")
        fi
        if [[ -n "$LLVM_BIN" ]]; then
            KBUILD_ARGS+=(
                "AR=$LLVM_BIN/llvm-ar"
                "NM=$LLVM_BIN/llvm-nm"
                "OBJCOPY=$LLVM_BIN/llvm-objcopy"
                "OBJDUMP=$LLVM_BIN/llvm-objdump"
                "READELF=$LLVM_BIN/llvm-readelf"
                "STRIP=$LLVM_BIN/llvm-strip"
            )
        fi
    fi
fi

echo "[airlock-build] Linking out-of-tree airlock.ko via Kbuild ..."
make -C "$KDIR" M="$KMOD_DIR" -j"$JOBS" "${KBUILD_ARGS[@]}" modules

if objdump -d "$KMOD_DIR/airlock.ko" | grep -Eq '%(xmm|ymm|zmm|mm)[0-9]'; then
    echo "ERROR: Floating-point or SIMD register found in airlock.ko!" >&2
    exit 1
fi

cp -f "$KMOD_DIR/airlock.ko" "$OUT_DIR/airlock.ko"
gcc -static -Os -Wall -Werror "$KMOD_DIR/c/airlock_ioctl_check.c" -o "$OUT_DIR/airlock-ioctl-check"
strip "$OUT_DIR/airlock-ioctl-check"
if [[ "$KMOD_ONLY" -eq 0 ]]; then
    gcc -static -Os -Wall -Werror -pthread "$KMOD_DIR/c/airlock_hardening_test.c" -o "$OUT_DIR/airlock-hardening-test"
    strip "$OUT_DIR/airlock-hardening-test"
    if [[ ! -f "$OUT_DIR/id_ed25519" ]]; then
        ssh-keygen -q -t ed25519 -N "" -C "airlock-linux" -f "$OUT_DIR/id_ed25519"
        chmod 600 "$OUT_DIR/id_ed25519"
    fi
fi
echo "[airlock-build] Ready: $OUT_DIR/airlock.ko"
