#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
LINUX_SRC="${LINUX_SRC:-$REPO_ROOT/.deps/linux-7.4}"
LINUX_BLOBS_DIR="${LINUX_BLOBS_DIR:-$REPO_ROOT/.deps/guest-images}"
QEMU_BIN="${QEMU_BIN:-$(command -v qemu-system-x86_64 2>/dev/null || echo /usr/bin/qemu-system-x86_64)}"
VMM_PROFILE="${VMM_PROFILE:-release}"
HOST_TARGET_DIR="${HOST_TARGET_DIR:-$REPO_ROOT/target/x86_64-unknown-linux-musl/$VMM_PROFILE}"
RUNTIME_DIR="${RUNTIME_DIR:-$REPO_ROOT/target/vm-runtime/qemu-airlock-stress}"

NET_VMS=6
CHURN_VMS=2
BG_VMS=6
L1_VCPUS=4
L1_RAM="2048M"
L1_SWAP="1024M"
L2_VCPUS=4
L2_NET_RAM="192M"
L2_BG_RAM="256M"
IOMMU_MODE="virtio"
BALLOON=1
DEBUG_KERNEL=1
SANITIZER_PROFILE="kasan"
FAULT_INJECT_SWEEP=0
AIRLOCK_FI_FAILSLAB="${AIRLOCK_FI_FAILSLAB:-1}"
DURATION=60
CHURN_CYCLES=6
FLAP_INTERVAL=12
MID_BOOT_KILL=0
OOM_PROTECT_NET=0
RELOAD_CYCLES=1
PCP_HIGH_FRACTION="${PCP_HIGH_FRACTION:-4096}"
REPORT_JSON=""

usage() {
    cat >&2 <<EOF
Usage: $0 [options]

QEMU L1-in-QEMU multi-VM Airlock passthrough + oversubscription stress test.
Passes multiple QEMU SLIRP virtio-net-pci NICs through L1 IOMMU into multiple
Airlock L2 VMs while running background demand-paged L2 VMs, balloon oscillation,
host-to-guest TCP SHA-256 verification, link flapping, and SIGKILL VM churn.

Options:
  --net-vms N           Persistent passthrough L2 VMs (default: 6)
  --churn-vms N         SIGKILL+relaunch passthrough churn L2 VMs (default: 2)
  --bg-vms N            Non-passthrough demand-paged memory/CPU L2 VMs (default: 6)
  --l1-vcpus N          L1 QEMU vCPU count (default: 4)
  --l1-ram SIZE         L1 QEMU RAM with M or G suffix (default: 2048M)
  --l1-swap SIZE        L1 virtio-blk swap disk size (0 disables, default: 1024M)
  --l2-vcpus N          L2 vCPU count per VM (default: 4)
  --l2-net-ram SIZE     L2 RAM per passthrough VM (default: 192M)
  --l2-bg-ram SIZE      L2 RAM per background VM (default: 256M)
  --iommu TYPE          L1 vIOMMU model: virtio | intel | amd (default: virtio)
  --balloon             Enable virtio-balloon-pci + free-page-reporting (default)
  --no-balloon          Disable virtio-balloon-pci
  --debug-kernel        Use sanitizer debug L1 kernel + airlock.ko (default)
  --normal-kernel       Use normal target/linux-kbuild L1 kernel + target/airlock/airlock.ko
  --sanitizer-profile P Debug sanitizer profile: kasan | kcsan | kmemleak | kmsan | kcfi | syzkaller (default: kasan)
  --fault-inject-sweep N
                        Run deterministic FAILSLAB/FAIL_PAGE_ALLOC fail-nth=1..N sweep before stress
  --duration SECS       Active stress duration after boot validation (default: 60)
  --churn-cycles N      SIGKILL+relaunch cycles per churn VM (default: 6)
  --flap-interval SECS  Link flap interval in seconds (<=4 staggers all net VMs, default: 12)
  --mid-boot-kill       Kill churn VMs at random 50..1500ms + duplicate-BDF race
  --oom-protect-net     Protect wrapper/net VMs from OOM and auto-respawn bg VMs
  --reload-cycles N     airlock.ko insmod/rmmod cycles (>=2 runs post-reload smoke VM, default: 1)
  --pcp-high-fraction N L1 vm.percpu_pagelist_high_fraction (0=default, default: 4096)
  --report-json PATH    Output JSON report path (default: \$RUNTIME_DIR/report.json)
  -h, --help            Show this help message
EOF
}

require_nonneg_int() {
    case "$2" in
        ''|*[!0-9]*)
            echo "run-qemu-airlock-stress: $1 must be a non-negative integer (got '$2')" >&2
            exit 2
            ;;
    esac
}

require_pos_int() {
    require_nonneg_int "$1" "$2"
    if [ "$2" -lt 1 ]; then
        echo "run-qemu-airlock-stress: $1 must be >= 1 (got '$2')" >&2
        exit 2
    fi
}

parse_size_mib() {
    local val="$1"
    case "$val" in
        0) echo 0 ;;
        *[Mm])
            local n="${val%[Mm]}"
            require_pos_int "size" "$n"
            echo "$n"
            ;;
        *[Gg])
            local n="${val%[Gg]}"
            require_pos_int "size" "$n"
            echo $((n * 1024))
            ;;
        *)
            echo "run-qemu-airlock-stress: invalid size '$val' (expected <N>M or <N>G)" >&2
            exit 2
            ;;
    esac
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --net-vms) [ "$#" -ge 2 ] || { usage; exit 2; }; NET_VMS="$2"; shift 2 ;;
        --net-vms=*) NET_VMS="${1#*=}"; shift ;;
        --churn-vms) [ "$#" -ge 2 ] || { usage; exit 2; }; CHURN_VMS="$2"; shift 2 ;;
        --churn-vms=*) CHURN_VMS="${1#*=}"; shift ;;
        --bg-vms) [ "$#" -ge 2 ] || { usage; exit 2; }; BG_VMS="$2"; shift 2 ;;
        --bg-vms=*) BG_VMS="${1#*=}"; shift ;;
        --l1-vcpus) [ "$#" -ge 2 ] || { usage; exit 2; }; L1_VCPUS="$2"; shift 2 ;;
        --l1-vcpus=*) L1_VCPUS="${1#*=}"; shift ;;
        --l1-ram) [ "$#" -ge 2 ] || { usage; exit 2; }; L1_RAM="$2"; shift 2 ;;
        --l1-ram=*) L1_RAM="${1#*=}"; shift ;;
        --l1-swap) [ "$#" -ge 2 ] || { usage; exit 2; }; L1_SWAP="$2"; shift 2 ;;
        --l1-swap=*) L1_SWAP="${1#*=}"; shift ;;
        --l2-vcpus) [ "$#" -ge 2 ] || { usage; exit 2; }; L2_VCPUS="$2"; shift 2 ;;
        --l2-vcpus=*) L2_VCPUS="${1#*=}"; shift ;;
        --l2-net-ram) [ "$#" -ge 2 ] || { usage; exit 2; }; L2_NET_RAM="$2"; shift 2 ;;
        --l2-net-ram=*) L2_NET_RAM="${1#*=}"; shift ;;
        --l2-bg-ram) [ "$#" -ge 2 ] || { usage; exit 2; }; L2_BG_RAM="$2"; shift 2 ;;
        --l2-bg-ram=*) L2_BG_RAM="${1#*=}"; shift ;;
        --iommu) [ "$#" -ge 2 ] || { usage; exit 2; }; IOMMU_MODE="$2"; shift 2 ;;
        --iommu=*) IOMMU_MODE="${1#*=}"; shift ;;
        --balloon) BALLOON=1; shift ;;
        --no-balloon) BALLOON=0; shift ;;
        --debug-kernel) DEBUG_KERNEL=1; shift ;;
        --normal-kernel) DEBUG_KERNEL=0; shift ;;
        --sanitizer-profile) [ "$#" -ge 2 ] || { usage; exit 2; }; DEBUG_KERNEL=1; SANITIZER_PROFILE="$2"; shift 2 ;;
        --sanitizer-profile=*) DEBUG_KERNEL=1; SANITIZER_PROFILE="${1#*=}"; shift ;;
        --fault-inject-sweep) [ "$#" -ge 2 ] || { usage; exit 2; }; FAULT_INJECT_SWEEP="$2"; shift 2 ;;
        --fault-inject-sweep=*) FAULT_INJECT_SWEEP="${1#*=}"; shift ;;
        --duration) [ "$#" -ge 2 ] || { usage; exit 2; }; DURATION="$2"; shift 2 ;;
        --duration=*) DURATION="${1#*=}"; shift ;;
        --churn-cycles) [ "$#" -ge 2 ] || { usage; exit 2; }; CHURN_CYCLES="$2"; shift 2 ;;
        --churn-cycles=*) CHURN_CYCLES="${1#*=}"; shift ;;
        --flap-interval) [ "$#" -ge 2 ] || { usage; exit 2; }; FLAP_INTERVAL="$2"; shift 2 ;;
        --flap-interval=*) FLAP_INTERVAL="${1#*=}"; shift ;;
        --mid-boot-kill) MID_BOOT_KILL=1; shift ;;
        --oom-protect-net) OOM_PROTECT_NET=1; shift ;;
        --reload-cycles) [ "$#" -ge 2 ] || { usage; exit 2; }; RELOAD_CYCLES="$2"; shift 2 ;;
        --reload-cycles=*) RELOAD_CYCLES="${1#*=}"; shift ;;
        --pcp-high-fraction) [ "$#" -ge 2 ] || { usage; exit 2; }; PCP_HIGH_FRACTION="$2"; shift 2 ;;
        --pcp-high-fraction=*) PCP_HIGH_FRACTION="${1#*=}"; shift ;;
        --report-json) [ "$#" -ge 2 ] || { usage; exit 2; }; REPORT_JSON="$2"; shift 2 ;;
        --report-json=*) REPORT_JSON="${1#*=}"; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "run-qemu-airlock-stress: unknown option '$1'" >&2; usage; exit 2 ;;
    esac
done

require_nonneg_int "--net-vms" "$NET_VMS"
require_nonneg_int "--churn-vms" "$CHURN_VMS"
require_nonneg_int "--bg-vms" "$BG_VMS"
require_pos_int "--l1-vcpus" "$L1_VCPUS"
require_pos_int "--l2-vcpus" "$L2_VCPUS"
require_pos_int "--duration" "$DURATION"
require_nonneg_int "--churn-cycles" "$CHURN_CYCLES"
require_pos_int "--flap-interval" "$FLAP_INTERVAL"
require_pos_int "--reload-cycles" "$RELOAD_CYCLES"
require_nonneg_int "--pcp-high-fraction" "$PCP_HIGH_FRACTION"
require_nonneg_int "--fault-inject-sweep" "$FAULT_INJECT_SWEEP"
case "$SANITIZER_PROFILE" in
    kasan|kcsan|kmemleak|kmsan|kcfi|syzkaller) ;;
    *)
        echo "run-qemu-airlock-stress: invalid --sanitizer-profile '$SANITIZER_PROFILE' (expected kasan|kcsan|kmemleak|kmsan|kcfi|syzkaller)" >&2
        exit 2
        ;;
esac
if [ "$PCP_HIGH_FRACTION" -ne 0 ] && [ "$PCP_HIGH_FRACTION" -lt 8 ]; then
    echo "run-qemu-airlock-stress: --pcp-high-fraction must be 0 or >= 8" >&2
    exit 2
fi

TOTAL_PT_VMS=$((NET_VMS + CHURN_VMS))
TOTAL_VMS=$((TOTAL_PT_VMS + BG_VMS))
if [ "$TOTAL_VMS" -lt 1 ]; then
    echo "run-qemu-airlock-stress: total VM count must be >= 1" >&2
    exit 2
fi
if [ "$TOTAL_PT_VMS" -gt 24 ]; then
    echo "run-qemu-airlock-stress: net-vms + churn-vms ($TOTAL_PT_VMS) exceeds 24 PCIe root-port slots" >&2
    exit 2
fi

case "$IOMMU_MODE" in
    virtio) ;;
    intel|amd)
        echo "WARNING: QEMU 11.1.3 on this AMD KVM host timed out early with -device ${IOMMU_MODE}-iommu during Phase A checks; use --iommu virtio if boot hangs." >&2
        ;;
    *)
        echo "run-qemu-airlock-stress: invalid --iommu '$IOMMU_MODE' (expected virtio|intel|amd)" >&2
        exit 2
        ;;
esac

L1_RAM_MIB="$(parse_size_mib "$L1_RAM")"
L1_SWAP_MIB="$(parse_size_mib "$L1_SWAP")"
L2_NET_RAM_MIB="$(parse_size_mib "$L2_NET_RAM")"
L2_BG_RAM_MIB="$(parse_size_mib "$L2_BG_RAM")"
[ "$L1_RAM_MIB" -ge 256 ] || { echo "run-qemu-airlock-stress: --l1-ram must be >= 256M" >&2; exit 2; }

if [ ! -x "$QEMU_BIN" ]; then
    echo "run-qemu-airlock-stress: qemu-system-x86_64 not found at '$QEMU_BIN'" >&2
    exit 1
fi
if [ ! -d "$LINUX_BLOBS_DIR" ] || [ ! -f "$LINUX_BLOBS_DIR/bzImage" ] || [ ! -f "$LINUX_BLOBS_DIR/initramfs.cpio.gz" ]; then
    echo "run-qemu-airlock-stress: missing bzImage or initramfs.cpio.gz in '$LINUX_BLOBS_DIR'" >&2
    exit 1
fi

REPORT_JSON="${REPORT_JSON:-$RUNTIME_DIR/report.json}"
mkdir -p "$RUNTIME_DIR"

echo "[1/4] Checking host VMM binaries (x86_64-unknown-linux-musl $VMM_PROFILE)..."
if [ ! -x "$HOST_TARGET_DIR/vmm-io-host-cwasm" ] \
    || [ ! -f "$HOST_TARGET_DIR/vmm-io.cwasm" ] \
    || [ ! -f "$HOST_TARGET_DIR/vmm-core-motor.cwasm" ]; then
    CARGO_PROFILE_ARGS=()
    if [ "$VMM_PROFILE" = "release" ]; then
        CARGO_PROFILE_ARGS=(--release)
    fi
    cargo build "${CARGO_PROFILE_ARGS[@]}" --target=x86_64-unknown-linux-musl \
        --manifest-path "$REPO_ROOT/Cargo.toml" -p vmm-core-host -p vmm-io-host
fi

for f in \
    "$HOST_TARGET_DIR/vmm-io-host-cwasm" \
    "$HOST_TARGET_DIR/vmm-io.cwasm" \
    "$HOST_TARGET_DIR/vmm-core-motor.cwasm"; do
    if [ ! -f "$f" ]; then
        echo "run-qemu-airlock-stress: missing VMM artifact '$f'" >&2
        exit 1
    fi
done

if [ "$DEBUG_KERNEL" -eq 1 ]; then
    USE_CLANG=0
    case "$SANITIZER_PROFILE" in
        kasan)
            KDIR="$REPO_ROOT/target/linux-kbuild-stress"
            KMOD_OUT="$REPO_ROOT/target/vmm-core-kmod-stress"
            STRESS_CONFIGS=("$REPO_ROOT/vmm-core-kmod/l1-stress-debug.config")
            PROFILE_DESC="KASAN/Lockdep"
            ;;
        kcsan)
            KDIR="$REPO_ROOT/target/linux-kbuild-kcsan"
            KMOD_OUT="$REPO_ROOT/target/vmm-core-kmod-kcsan"
            STRESS_CONFIGS=("$REPO_ROOT/vmm-core-kmod/l1-stress-kcsan.config")
            PROFILE_DESC="KCSAN/Lockdep"
            ;;
        kmemleak)
            KDIR="$REPO_ROOT/target/linux-kbuild-kmemleak"
            KMOD_OUT="$REPO_ROOT/target/vmm-core-kmod-kmemleak"
            STRESS_CONFIGS=("$REPO_ROOT/vmm-core-kmod/l1-stress-kmemleak.config")
            PROFILE_DESC="KMEMLEAK/SLUB_DEBUG"
            ;;
        kmsan)
            KDIR="$REPO_ROOT/target/linux-kbuild-kmsan"
            KMOD_OUT="$REPO_ROOT/target/vmm-core-kmod-kmsan"
            STRESS_CONFIGS=("$REPO_ROOT/vmm-core-kmod/l1-stress-kmsan.config")
            PROFILE_DESC="KMSAN/UBSAN"
            USE_CLANG=1
            ;;
        kcfi)
            KDIR="$REPO_ROOT/target/linux-kbuild-kcfi"
            KMOD_OUT="$REPO_ROOT/target/vmm-core-kmod-kcfi"
            STRESS_CONFIGS=("$REPO_ROOT/vmm-core-kmod/l1-stress-kcfi.config")
            PROFILE_DESC="KCFI+KFENCE+Hardening"
            USE_CLANG=1
            ;;
        syzkaller)
            KDIR="$REPO_ROOT/target/linux-kbuild-syz"
            KMOD_OUT="$REPO_ROOT/target/vmm-core-kmod-syz"
            STRESS_CONFIGS=(
                "$REPO_ROOT/vmm-core-kmod/l1-stress-debug.config"
                "$REPO_ROOT/vmm-core-kmod/l1-syzkaller.config"
            )
            PROFILE_DESC="Syzkaller KCOV+KASAN+FaultInject"
            ;;
    esac
    KBUILD_MAKE_ARGS=()
    if [ "$USE_CLANG" -eq 1 ]; then
        if [ -n "${LLVM:-}" ]; then
            KBUILD_MAKE_ARGS+=("LLVM=$LLVM")
        elif [ -n "${CC:-}" ]; then
            KBUILD_MAKE_ARGS+=("CC=$CC")
        elif command -v ld.lld >/dev/null 2>&1 && command -v llvm-ar >/dev/null 2>&1; then
            KBUILD_MAKE_ARGS+=("LLVM=1")
        else
            CLANG_BIN="$(command -v clang || true)"
            if [ -z "$CLANG_BIN" ]; then
                echo "run-qemu-airlock-stress: clang not found for profile '$SANITIZER_PROFILE'" >&2
                exit 1
            fi
            KBUILD_MAKE_ARGS+=("CC=$CLANG_BIN" "HOSTCC=$CLANG_BIN" "LD=ld")
            for d in /usr/lib/llvm-21/bin /usr/lib/llvm-20/bin /usr/lib/llvm-19/bin; do
                if [ -x "$d/llvm-ar" ] && [ -x "$d/llvm-nm" ]; then
                    KBUILD_MAKE_ARGS+=(
                        "AR=$d/llvm-ar"
                        "NM=$d/llvm-nm"
                        "OBJCOPY=$d/llvm-objcopy"
                        "OBJDUMP=$d/llvm-objdump"
                        "READELF=$d/llvm-readelf"
                        "STRIP=$d/llvm-strip"
                    )
                    break
                fi
            done
        fi
    fi
    L1_KERNEL="$KMOD_OUT/bzImage"
    AIRLOCK_KO="$KMOD_OUT/airlock.ko"
    mkdir -p "$KDIR" "$KMOD_OUT"

    KCFG_STAMP="$(sha256sum \
        "$LINUX_SRC/arch/x86/configs/x86_64_defconfig" \
        "$LINUX_SRC/kernel/configs/kvm_guest.config" \
        "$REPO_ROOT/vmm-core-kmod/l1-guest.config" \
        "${STRESS_CONFIGS[@]}" | sha256sum | awk '{print $1}')"
    KCFG_STAMP_FILE="$KDIR/.stress_config_stamp"

    if [ ! -f "$KDIR/.config" ] || [ ! -f "$L1_KERNEL" ] || [ "$(cat "$KCFG_STAMP_FILE" 2>/dev/null || true)" != "$KCFG_STAMP" ]; then
        echo "[2/4] Configuring & building $PROFILE_DESC stress L1 kernel in $KDIR ..."
        [ -f "$LINUX_SRC/Makefile" ] || { echo "Missing linux-stable at $LINUX_SRC" >&2; exit 1; }
        (
            cd "$LINUX_SRC"
            KCONFIG_CONFIG="$KDIR/.config" \
                ./scripts/kconfig/merge_config.sh -m -O "$KDIR" \
                "$LINUX_SRC/arch/x86/configs/x86_64_defconfig" \
                "$LINUX_SRC/kernel/configs/kvm_guest.config" \
                "$REPO_ROOT/vmm-core-kmod/l1-guest.config" \
                "${STRESS_CONFIGS[@]}" >/dev/null
        )
        make -C "$LINUX_SRC" O="$KDIR" "${KBUILD_MAKE_ARGS[@]}" olddefconfig >/dev/null
        make -C "$LINUX_SRC" O="$KDIR" "${KBUILD_MAKE_ARGS[@]}" -j"$(nproc)" bzImage modules >/dev/null
        cp -f "$KDIR/arch/x86/boot/bzImage" "$L1_KERNEL"
        echo "$KCFG_STAMP" > "$KCFG_STAMP_FILE"
    else
        echo "[2/4] Reusing up-to-date $PROFILE_DESC L1 kernel ($L1_KERNEL)"
    fi

    KMOD_STAMP="$( (cat "$KCFG_STAMP_FILE"; find "$REPO_ROOT/vmm-core-kmod/c" "$REPO_ROOT/vmm-core-kmod/rust/src" -type f | sort | xargs sha256sum; sha256sum "$REPO_ROOT/vmm-core-kmod/build.sh" "$REPO_ROOT/vmm-core-kmod/Kbuild") | sha256sum | awk '{print $1}')"
    KMOD_STAMP_FILE="$KMOD_OUT/.stress_kmod_stamp"
    if [ ! -f "$AIRLOCK_KO" ] || [ "$(cat "$KMOD_STAMP_FILE" 2>/dev/null || true)" != "$KMOD_STAMP" ]; then
        echo "[2/4] Building airlock.ko against $PROFILE_DESC kernel -> $AIRLOCK_KO ..."
        OUT_DIR="$KMOD_OUT" "$REPO_ROOT/vmm-core-kmod/build.sh" --kmod-only --kdir "$KDIR"
        echo "$KMOD_STAMP" > "$KMOD_STAMP_FILE"
    else
        echo "[2/4] Reusing up-to-date $PROFILE_DESC airlock.ko ($AIRLOCK_KO)"
    fi
else
    SANITIZER_PROFILE="none"
    L1_KERNEL="$REPO_ROOT/target/airlock/bzImage"
    AIRLOCK_KO="$REPO_ROOT/target/airlock/airlock.ko"
    if [ ! -f "$L1_KERNEL" ] || [ ! -f "$AIRLOCK_KO" ]; then
        echo "[2/4] Building normal L1 kernel & airlock.ko via vmm-core-kmod/build.sh ..."
        "$REPO_ROOT/vmm-core-kmod/build.sh"
    else
        echo "[2/4] Reusing normal L1 kernel ($L1_KERNEL) & airlock.ko ($AIRLOCK_KO)"
    fi
fi

SWAP_IMG=""
if [ "$L1_SWAP_MIB" -gt 0 ]; then
    SWAP_IMG="$RUNTIME_DIR/l1-swap.raw"
    rm -f "$SWAP_IMG"
    truncate -s "${L1_SWAP_MIB}M" "$SWAP_IMG"
fi

echo "[3/4] Staging initramfs overlays and launching QEMU L1 stress orchestrator..."

export REPO_ROOT LINUX_BLOBS_DIR QEMU_BIN HOST_TARGET_DIR RUNTIME_DIR
export L1_KERNEL AIRLOCK_KO SWAP_IMG REPORT_JSON
export NET_VMS CHURN_VMS BG_VMS TOTAL_PT_VMS TOTAL_VMS
export L1_VCPUS L1_RAM_MIB L1_SWAP_MIB L2_VCPUS L2_NET_RAM_MIB L2_BG_RAM_MIB
export IOMMU_MODE BALLOON DEBUG_KERNEL SANITIZER_PROFILE FAULT_INJECT_SWEEP AIRLOCK_FI_FAILSLAB
export DURATION CHURN_CYCLES PCP_HIGH_FRACTION
export FLAP_INTERVAL MID_BOOT_KILL OOM_PROTECT_NET RELOAD_CYCLES

python3 - <<'PY'
import gzip
import hashlib
import json
import os
import random
import re
import signal
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

REPO_ROOT = os.environ["REPO_ROOT"]
BLOBS_DIR = os.environ["LINUX_BLOBS_DIR"]
QEMU_BIN = os.environ["QEMU_BIN"]
HOST_TARGET_DIR = os.environ["HOST_TARGET_DIR"]
RUNTIME_DIR = os.environ["RUNTIME_DIR"]
L1_KERNEL = os.environ["L1_KERNEL"]
AIRLOCK_KO = os.environ["AIRLOCK_KO"]
SWAP_IMG = os.environ["SWAP_IMG"]
REPORT_JSON = os.environ["REPORT_JSON"]

NET_VMS = int(os.environ["NET_VMS"])
CHURN_VMS = int(os.environ["CHURN_VMS"])
BG_VMS = int(os.environ["BG_VMS"])
TOTAL_PT_VMS = int(os.environ["TOTAL_PT_VMS"])
L1_VCPUS = int(os.environ["L1_VCPUS"])
L1_RAM_MIB = int(os.environ["L1_RAM_MIB"])
L1_SWAP_MIB = int(os.environ["L1_SWAP_MIB"])
L2_VCPUS = int(os.environ["L2_VCPUS"])
L2_NET_RAM_MIB = int(os.environ["L2_NET_RAM_MIB"])
L2_BG_RAM_MIB = int(os.environ["L2_BG_RAM_MIB"])
IOMMU_MODE = os.environ["IOMMU_MODE"]
BALLOON = int(os.environ["BALLOON"])
DEBUG_KERNEL = int(os.environ["DEBUG_KERNEL"])
SANITIZER_PROFILE = os.environ["SANITIZER_PROFILE"]
FAULT_INJECT_SWEEP = int(os.environ["FAULT_INJECT_SWEEP"])
AIRLOCK_FI_FAILSLAB = int(os.environ.get("AIRLOCK_FI_FAILSLAB", "1"))
DURATION = int(os.environ["DURATION"])
CHURN_CYCLES = int(os.environ["CHURN_CYCLES"])
FLAP_INTERVAL = int(os.environ["FLAP_INTERVAL"])
MID_BOOT_KILL = int(os.environ["MID_BOOT_KILL"])
OOM_PROTECT_NET = int(os.environ["OOM_PROTECT_NET"])
RELOAD_CYCLES = int(os.environ["RELOAD_CYCLES"])
PCP_HIGH_FRACTION = int(os.environ["PCP_HIGH_FRACTION"])

# ---------------------------------------------------------------------------
# Minimal SVR4 newc cpio packer (matching tests/src/lib.rs:append_cpio_overlay)
# ---------------------------------------------------------------------------
def newc_entry(name: str, mode: int, nlink: int, data: bytes, ino: int) -> bytes:
    nb = name.encode() + b"\0"
    hdr = (
        f"070701{ino:08x}{mode:08x}"
        f"{0:08x}{0:08x}{nlink:08x}{0:08x}"
        f"{len(data):08x}{0:08x}{0:08x}{0:08x}{0:08x}"
        f"{len(nb):08x}{0:08x}"
    ).encode()
    assert len(hdr) == 110, f"bad newc header len {len(hdr)}"
    out = bytearray(hdr)
    out += nb
    out += b"\0" * ((-len(out)) % 4)
    out += data
    out += b"\0" * ((-len(out)) % 4)
    return bytes(out)


def pack_cpio_overlay(base_gz: str, entries: list[tuple[str, str, bytes, int]], dst_path: str) -> None:
    base_bytes = read_bytes(base_gz)
    out = bytearray(base_bytes)
    out += b"\0" * ((-len(out)) % 4)
    ino = 900100
    for kind, path, data, mode in entries:
        ino += 1
        clean = path.strip("/")
        if kind == "dir":
            out += newc_entry(clean, 0o040000 | (mode & 0o7777), 2, b"", ino)
        else:
            out += newc_entry(clean, 0o100000 | (mode & 0o7777), 1, data, ino)
    out += newc_entry("TRAILER!!!", 0, 1, b"", 0)
    with open(dst_path, "wb") as f:
        f.write(out)


def read_bytes(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


# ---------------------------------------------------------------------------
# L2 init scripts (POSIX ash, BusyBox applets only)
# ---------------------------------------------------------------------------
L2_NET_INIT = rb"""#!/bin/sh
mount -t proc none /proc
mount -t sysfs none /sys
mount -t devtmpfs none /dev 2>/dev/null || true
mkdir -p /tmp
mount -t tmpfs tmpfs /tmp

VM_ID="0"
VM_KIND="net"
FALLBACK_IP="10.0.10.15"
FALLBACK_GW="10.0.10.2"
MEM_CHURN_MB=24
for arg in $(cat /proc/cmdline); do
    case "$arg" in
        stress_id=*) VM_ID="${arg#stress_id=}" ;;
        stress_kind=*) VM_KIND="${arg#stress_kind=}" ;;
        stress_ip=*) FALLBACK_IP="${arg#stress_ip=}" ;;
        stress_gw=*) FALLBACK_GW="${arg#stress_gw=}" ;;
        stress_mem_mb=*) MEM_CHURN_MB="${arg#stress_mem_mb=}" ;;
    esac
done

cat > /tmp/udhcpc.sh <<'EOF'
#!/bin/sh
case "$1" in
  deconfig) ip addr flush dev "$interface" 2>/dev/null || true ;;
  bound|renew)
    ip addr replace "$ip/${mask:-24}" dev "$interface"
    [ -n "$router" ] && ip route replace default via "$router" dev "$interface"
    ;;
esac
EOF
chmod +x /tmp/udhcpc.sh

ip link set lo up
ip link set eth0 up

DHCP_OK=0
if udhcpc -i eth0 -n -q -t 8 -s /tmp/udhcpc.sh >/tmp/udhcpc.log 2>&1; then
    DHCP_OK=1
else
    ip addr replace "${FALLBACK_IP}/24" dev eth0
    ip route replace default via "$FALLBACK_GW" dev eth0
fi
CUR_IP=$(ip -4 addr show eth0 | awk '/inet /{print $2; exit}')

# Deterministic high-entropy TX payload for bidirectional port 9090 checks
dd if=/dev/urandom of=/tmp/tx_blob bs=65536 count=4 2>/dev/null
TX_SZ=$(wc -c < /tmp/tx_blob)
TX_HASH=$(sha256sum /tmp/tx_blob | awk '{print $1}')
printf '%s %s %s %s\n' "$VM_ID" "$CUR_IP" "$DHCP_OK" "$TX_HASH" > /tmp/net_meta

cat > /tmp/srv8080.sh <<'EOF'
#!/bin/sh
IFS= read -r reqline || reqline=""
read -r VM_ID CUR_IP DHCP_OK _ < /tmp/net_meta
UP=$(awk '{print $1}' /proc/uptime)
case "$reqline" in
    *"/flap"*)
        (
            usleep 100000
            ip link set eth0 down
            usleep 250000
            ip link set eth0 up
            if ! udhcpc -i eth0 -n -q -t 6 -s /tmp/udhcpc.sh >/dev/null 2>&1; then
                ip addr replace "${CUR_IP}" dev eth0 2>/dev/null || true
            fi
        ) >/dev/null 2>&1 &
        printf "HTTP/1.0 200 OK\r\nConnection: close\r\n\r\nFLAP_SCHEDULED vm=%s\n" "$VM_ID"
        ;;
    *)
        printf "HTTP/1.0 200 OK\r\nConnection: close\r\n\r\nAIRLOCK_NET_OK vm=%s ip=%s dhcp=%s uptime=%s\n" "$VM_ID" "$CUR_IP" "$DHCP_OK" "$UP"
        ;;
esac
EOF
chmod +x /tmp/srv8080.sh

cat > /tmp/srv9090.sh <<'EOF'
#!/bin/sh
TMP="/tmp/rx_$$"
trap 'rm -f "$TMP"' EXIT
cat > "$TMP"
RX_SZ=$(wc -c < "$TMP")
RX_HASH=$(sha256sum "$TMP" | awk '{print $1}')
rm -f "$TMP"
read -r _ _ _ TX_HASH < /tmp/net_meta
TX_SZ=$(wc -c < /tmp/tx_blob)
printf "%s %s %s %s\n" "$RX_SZ" "$RX_HASH" "$TX_SZ" "$TX_HASH"
cat /tmp/tx_blob
EOF
chmod +x /tmp/srv9090.sh

tcpsvd 0.0.0.0 8080 /tmp/srv8080.sh &
tcpsvd 0.0.0.0 9090 /tmp/srv9090.sh &

# Concurrent CPU, pipe/IPI, and tmpfs memory fault/free workers
NCPU=$(nproc)
c=0
while [ "$c" -lt "$NCPU" ]; do
    (
        while [ ! -f /tmp/l2_stop ]; do
            dd if=/dev/zero bs=4096 count=512 2>/dev/null | sha256sum >/dev/null
            usleep 20000
        done
    ) &
    c=$((c + 1))
done

(
    step=0
    while [ ! -f /tmp/l2_stop ]; do
        mb=$(( (step % MEM_CHURN_MB) + 8 ))
        dd if=/dev/urandom of=/tmp/mem_churn bs=1048576 count="$mb" 2>/dev/null || true
        rm -f /tmp/mem_churn
        # Short fork/pipe storm to exercise SMP IPIs & timers
        for _ in 1 2 3 4; do
            (echo "ipi" | cat >/dev/null) &
        done
        wait
        step=$((step + 1))
        usleep 50000
    done
) &

echo "L2_NET_READY vm=$VM_ID kind=$VM_KIND ip=$CUR_IP dhcp=$DHCP_OK"
while [ ! -f /tmp/l2_stop ]; do
    if IFS= read -r -t 1 line; then
        case "$line" in
            *POWEROFF*) touch /tmp/l2_stop; break ;;
        esac
    fi
done
killall tcpsvd 2>/dev/null || true
poweroff -f
"""

L2_BG_INIT = rb"""#!/bin/sh
mount -t proc none /proc
mount -t sysfs none /sys
mount -t devtmpfs none /dev 2>/dev/null || true
mkdir -p /tmp
mount -t tmpfs tmpfs /tmp

VM_ID="0"
MEM_MB=128
for arg in $(cat /proc/cmdline); do
    case "$arg" in
        stress_id=*) VM_ID="${arg#stress_id=}" ;;
        stress_mem_mb=*) MEM_MB="${arg#stress_mem_mb=}" ;;
    esac
done

echo "L2_BG_READY vm=$VM_ID mem_mb=$MEM_MB"

# Stagger initial aggressive memory fault ramp slightly so L1 reaches STRESS_VMS_READY cleanly
(
    sleep 3
    round=0
    while [ ! -f /tmp/l2_stop ]; do
        half=$((MEM_MB / 2))
        [ "$half" -lt 16 ] && half=16
        target=$((half + (round % (half > 16 ? half : 16))))
        dd if=/dev/urandom of=/tmp/bg_arena bs=1048576 count="$target" 2>/dev/null || true
        sha256sum /tmp/bg_arena >/dev/null 2>&1 || true
        rm -f /tmp/bg_arena
        round=$((round + 1))
        usleep 50000
    done
) &

NCPU=$(nproc)
c=0
while [ "$c" -lt "$NCPU" ]; do
    (
        while [ ! -f /tmp/l2_stop ]; do
            dd if=/dev/zero bs=4096 count=1024 2>/dev/null | sha256sum >/dev/null
            usleep 10000
        done
    ) &
    c=$((c + 1))
done

while [ ! -f /tmp/l2_stop ]; do
    if IFS= read -r -t 1 line; then
        case "$line" in
            *POWEROFF*) touch /tmp/l2_stop; break ;;
        esac
    fi
done
poweroff -f
"""

base_gz = os.path.join(BLOBS_DIR, "initramfs.cpio.gz")
l2_net_cpio = os.path.join(RUNTIME_DIR, "l2-net.cpio")
l2_bg_cpio = os.path.join(RUNTIME_DIR, "l2-bg.cpio")
pack_cpio_overlay(base_gz, [("file", "init", L2_NET_INIT, 0o100755)], l2_net_cpio)
pack_cpio_overlay(base_gz, [("file", "init", L2_BG_INIT, 0o100755)], l2_bg_cpio)

# ---------------------------------------------------------------------------
# Allocate hostfwd TCP port pairs for passthrough VMs (net + churn)
# ---------------------------------------------------------------------------
def alloc_tcp_ports(start_port: int, count: int) -> list[int]:
    ports = []
    p = start_port
    while len(ports) < count and p < 65000:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind(("127.0.0.1", p))
            ports.append(p)
        except OSError:
            pass
        finally:
            s.close()
        p += 1
    if len(ports) < count:
        raise RuntimeError(f"Could not find {count} free localhost TCP ports")
    return ports

http_ports = alloc_tcp_ports(28100, TOTAL_PT_VMS)
echo_ports = alloc_tcp_ports(29100, TOTAL_PT_VMS)

# Deterministic PCI BDFs: balloon at 00:04.0, swap blk at 00:05.0, root ports at 00:(06+i).0 -> buses (i+1):00.0
pt_specs = []
for i in range(TOTAL_PT_VMS):
    bus = i + 1
    bdf = f"{bus:02x}:00.0"
    subnet = 10 + i
    ip = f"10.0.{subnet}.15"
    gw = f"10.0.{subnet}.2"
    kind = "net" if i < NET_VMS else "churn"
    pt_specs.append({
        "id": i,
        "kind": kind,
        "bdf": bdf,
        "rp_addr": f"0x{0x06 + i:x}",
        "slot": i + 1,
        "mac": f"52:54:00:56:{(i >> 8) & 0xff:02x}:{i & 0xff:02x}",
        "subnet": f"10.0.{subnet}.0/24",
        "ip": ip,
        "gw": gw,
        "http_port": http_ports[i],
        "echo_port": echo_ports[i],
    })

# ---------------------------------------------------------------------------
# Generate L1 /init script
# ---------------------------------------------------------------------------
pt_bdfs_space = " ".join(s["bdf"] for s in pt_specs)
net_specs = [s for s in pt_specs if s["kind"] == "net"]
churn_specs = [s for s in pt_specs if s["kind"] == "churn"]

net_vm_lines = []
for s in net_specs:
    idx = s["id"]
    mem_churn_mb = max(8, min(32, L2_NET_RAM_MIB // 6))
    net_vm_lines.append(
        f'launch_steady net {idx} "{s["bdf"]}" "{L2_NET_RAM_MIB}M" '
        f'"console=ttyS0 rdinit=/init quiet stress_id={idx} stress_kind=net '
        f'stress_ip={s["ip"]} stress_gw={s["gw"]} stress_mem_mb={mem_churn_mb}" '
        f'/opt/airlock/l2-net.cpio'
    )

bg_vm_lines = []
bg_mem_mb = max(32, L2_BG_RAM_MIB - 48)
for j in range(BG_VMS):
    gid = TOTAL_PT_VMS + j
    bg_vm_lines.append(
        f'launch_steady bg {gid} "" "{L2_BG_RAM_MIB}M" '
        f'"console=ttyS0 rdinit=/init quiet stress_id={gid} stress_mem_mb={bg_mem_mb}" '
        f'/opt/airlock/l2-bg.cpio'
    )

churn_worker_blocks = []
for s in churn_specs:
    idx = s["id"]
    mem_churn_mb = max(8, min(32, L2_NET_RAM_MIB // 6))
    if MID_BOOT_KILL:
        churn_worker_blocks.append(f"""
run_churn_worker_{idx}() {{
    cyc=0
    while [ "$cyc" -lt "{CHURN_CYCLES}" ] && [ ! -f /tmp/l1_stop ]; do
        cyc=$((cyc + 1))
        out1="/tmp/churn-{idx}-a.out"
        log1="/tmp/vmm-churn-{idx}-a.log"
        toml1="/tmp/vm-churn-{idx}-a.toml"
        out2="/tmp/churn-{idx}-b.out"
        log2="/tmp/vmm-churn-{idx}-b.log"
        toml2="/tmp/vm-churn-{idx}-b.toml"
        rm -f "$out1" "$log1" "$out2" "$log2"
        cat > "$toml1" <<EOF
log_file = "$log1"
log_level = "warn"
kernel = "/opt/airlock/bzImage"
initramfs = "/opt/airlock/l2-net.cpio"
cmd_line = "console=ttyS0 rdinit=/init quiet stress_id={idx} stress_kind=churn stress_ip={s['ip']} stress_gw={s['gw']} stress_mem_mb={mem_churn_mb}"
num_cpus = {L2_VCPUS}
mem_size = "{L2_NET_RAM_MIB}M"
pci = ["{s['bdf']}"]
blk = []
EOF
        cat > "$toml2" <<EOF
log_file = "$log2"
log_level = "warn"
kernel = "/opt/airlock/bzImage"
initramfs = "/opt/airlock/l2-net.cpio"
cmd_line = "console=ttyS0 rdinit=/init quiet stress_id={idx} stress_kind=churn stress_ip={s['ip']} stress_gw={s['gw']} stress_mem_mb={mem_churn_mb}"
num_cpus = {L2_VCPUS}
mem_size = "{L2_NET_RAM_MIB}M"
pci = ["{s['bdf']}"]
blk = []
EOF
        r16=$(od -An -N2 -tu2 /dev/urandom | tr -d ' ')
        if [ $((cyc % 3)) -eq 1 ]; then
            delay_ms=$(( 50 + (r16 % 251) ))
        else
            delay_ms=$(( 50 + (r16 % 1451) ))
        fi
        is_dup=$(( cyc % 2 == 0 ? 1 : 0 ))
        cpid2=""
        /opt/airlock/vmm-io-host-cwasm --airlock -c "$toml1" < /dev/null > "$out1" 2>&1 &
        cpid1=$!
        if [ "$is_dup" -eq 1 ]; then
            /opt/airlock/vmm-io-host-cwasm --airlock -c "$toml2" < /dev/null > "$out2" 2>&1 &
            cpid2=$!
            echo "DUP_BDF_RACE id={idx} cycle=$cyc bdf={s['bdf']} delay_ms=$delay_ms"
        fi
        sec=$(( delay_ms / 1000 ))
        rem_us=$(( (delay_ms % 1000) * 1000 ))
        if [ "$sec" -gt 0 ] && [ ! -f /tmp/l1_stop ]; then
            sleep "$sec"
        fi
        if [ "$rem_us" -gt 0 ] && [ ! -f /tmp/l1_stop ]; then
            usleep "$rem_us"
        fi
        if grep -q "L2_NET_READY" "$out1" 2>/dev/null || grep -q "L2_NET_READY" "$out2" 2>/dev/null; then
            echo "CHURN_VM_UP id={idx} cycle=$cyc bdf={s['bdf']}"
        fi
        kill -9 "$cpid1" 2>/dev/null || true
        if [ -n "$cpid2" ]; then
            kill -9 "$cpid2" 2>/dev/null || true
        fi
        wait "$cpid1" 2>/dev/null || true
        if [ -n "$cpid2" ]; then
            wait "$cpid2" 2>/dev/null || true
        fi
        echo "CHURN_VM_KILLED id={idx} cycle=$cyc bdf={s['bdf']} delay_ms=$delay_ms dup=$is_dup"
        usleep 50000
    done
}}
run_churn_worker_{idx} &
CHURN_PIDS="$CHURN_PIDS $!"
""")
    else:
        churn_worker_blocks.append(f"""
run_churn_worker_{idx}() {{
    cyc=0
    while [ "$cyc" -lt "{CHURN_CYCLES}" ] && [ ! -f /tmp/l1_stop ]; do
        cyc=$((cyc + 1))
        out="/tmp/churn-{idx}.out"
        log="/tmp/vmm-churn-{idx}.log"
        toml="/tmp/vm-churn-{idx}.toml"
        rm -f "$out" "$log"
        cat > "$toml" <<EOF
log_file = "$log"
log_level = "warn"
kernel = "/opt/airlock/bzImage"
initramfs = "/opt/airlock/l2-net.cpio"
cmd_line = "console=ttyS0 rdinit=/init quiet stress_id={idx} stress_kind=churn stress_ip={s['ip']} stress_gw={s['gw']} stress_mem_mb={mem_churn_mb}"
num_cpus = {L2_VCPUS}
mem_size = "{L2_NET_RAM_MIB}M"
pci = ["{s['bdf']}"]
blk = []
EOF
        /opt/airlock/vmm-io-host-cwasm --airlock -c "$toml" < /dev/null > "$out" 2>&1 &
        cpid=$!
        ready=0
        t=0
        while [ "$t" -lt 150 ] && [ ! -f /tmp/l1_stop ]; do
            if grep -q "L2_NET_READY" "$out" 2>/dev/null; then
                ready=1
                break
            fi
            kill -0 "$cpid" 2>/dev/null || break
            usleep 200000
            t=$((t + 1))
        done
        if [ "$ready" -eq 1 ]; then
            echo "CHURN_VM_UP id={idx} cycle=$cyc bdf={s['bdf']}"
            # Randomized 1..4s hold during active TCP/DMA before abrupt SIGKILL
            rbyte=$(od -An -N1 -tu1 /dev/urandom | tr -d ' ')
            hold_s=$(( (rbyte % 4) + 1 ))
            sleep "$hold_s"
        else
            echo "CHURN_VM_EARLY_FAIL id={idx} cycle=$cyc bdf={s['bdf']}"
            cat "$out" "$log" 2>/dev/null | tail -n 15 || true
        fi
        kill -9 "$cpid" 2>/dev/null || true
        wait "$cpid" 2>/dev/null || true
        echo "CHURN_VM_KILLED id={idx} cycle=$cyc bdf={s['bdf']}"
        usleep 200000
    done
}}
run_churn_worker_{idx} &
CHURN_PIDS="$CHURN_PIDS $!"
""")

swap_cmds = ""
if L1_SWAP_MIB > 0:
    swap_cmds = """
if [ -b /dev/vda ]; then
    mkswap /dev/vda >/dev/null 2>&1 || true
    swapon /dev/vda 2>/dev/null || true
    echo "L1_SWAP_ACTIVE: $(awk 'NR>1{print $1,$3}' /proc/swaps | tr '\\n' ';')"
fi
"""

pcp_cmds = ""
if PCP_HIGH_FRACTION > 0:
    pcp_cmds = f"[ -w /proc/sys/vm/percpu_pagelist_high_fraction ] && echo {PCP_HIGH_FRACTION} > /proc/sys/vm/percpu_pagelist_high_fraction || true"

def airlock_text_size_bytes(ko_path: str) -> int:
    try:
        out = subprocess.check_output(
            ["readelf", "-WS", ko_path],
            text=True,
            stderr=subprocess.DEVNULL,
        )
        for line in out.splitlines():
            m = re.search(
                r"\[\s*\d+\]\s+\.text\s+PROGBITS\s+[0-9a-f]+\s+[0-9a-f]+\s+([0-9a-f]+)\b",
                line,
            )
            if m:
                return max(0x1000, int(m.group(1), 16))
    except Exception:
        pass
    return 0x500000


fi_fdirs = (
    "/sys/kernel/debug/failslab /sys/kernel/debug/fail_page_alloc /sys/kernel/debug/fail_usercopy"
    if AIRLOCK_FI_FAILSLAB
    else "/sys/kernel/debug/fail_page_alloc /sys/kernel/debug/fail_usercopy"
)
fi_kthread_fdirs = (
    "/sys/kernel/debug/failslab /sys/kernel/debug/fail_page_alloc"
    if AIRLOCK_FI_FAILSLAB
    else "/sys/kernel/debug/fail_page_alloc"
)
fi_bdf = pt_specs[0]["bdf"] if pt_specs else ""
fi_text_size = airlock_text_size_bytes(AIRLOCK_KO)
fault_inject_block = ""
if FAULT_INJECT_SWEEP > 0:
    fi_pci_line = f'pci = ["{fi_bdf}"]' if fi_bdf else ""
    disable_failslab = """
if [ -d /sys/kernel/debug/failslab ]; then
    [ -w /sys/kernel/debug/failslab/probability ] && echo 0 > /sys/kernel/debug/failslab/probability 2>/dev/null || true
    [ -w /sys/kernel/debug/failslab/times ] && echo 0 > /sys/kernel/debug/failslab/times 2>/dev/null || true
    [ -w /sys/kernel/debug/failslab/stacktrace-depth ] && echo 0 > /sys/kernel/debug/failslab/stacktrace-depth 2>/dev/null || true
    [ -w /sys/kernel/debug/failslab/require-start ] && echo 1 > /sys/kernel/debug/failslab/require-start 2>/dev/null || true
    [ -w /sys/kernel/debug/failslab/require-end ] && echo 2 > /sys/kernel/debug/failslab/require-end 2>/dev/null || true
fi""" if not AIRLOCK_FI_FAILSLAB else ""
    fault_inject_block = f"""
mod_text="$(cat /sys/module/airlock/sections/.text 2>/dev/null || echo 0)"
mod_text_end="0xffffffffffffffff"
if [ "$mod_text" != "0" ]; then
    mod_text_end="$(printf '0x%x' $(($mod_text + {fi_text_size})))"
fi
echo "FAULT_INJECT_SWEEP_START count={FAULT_INJECT_SWEEP} failslab={AIRLOCK_FI_FAILSLAB} bdf={fi_bdf or 'none'} text=$mod_text..$mod_text_end"
{disable_failslab}
for fdir in {fi_fdirs}; do
    [ -d "$fdir" ] || continue
    [ -w "$fdir/probability" ] && echo 0 > "$fdir/probability" 2>/dev/null || true
    [ -w "$fdir/times" ] && echo 0 > "$fdir/times" 2>/dev/null || true
    [ -w "$fdir/task-filter" ] && echo 1 > "$fdir/task-filter" 2>/dev/null || true
    [ -w "$fdir/verbose" ] && echo 0 > "$fdir/verbose" 2>/dev/null || true
    [ -w "$fdir/ignore-gfp-wait" ] && echo N > "$fdir/ignore-gfp-wait" 2>/dev/null || true
    [ -w "$fdir/ignore-gfp-highmem" ] && echo N > "$fdir/ignore-gfp-highmem" 2>/dev/null || true
    [ -w "$fdir/min-order" ] && echo 0 > "$fdir/min-order" 2>/dev/null || true
    [ -w "$fdir/cache-filter" ] && echo N > "$fdir/cache-filter" 2>/dev/null || true
    if [ "$mod_text" != "0" ]; then
        [ -w "$fdir/stacktrace-depth" ] && echo 32 > "$fdir/stacktrace-depth" 2>/dev/null || true
        [ -w "$fdir/require-start" ] && echo "$mod_text" > "$fdir/require-start" 2>/dev/null || true
        [ -w "$fdir/require-end" ] && echo "$mod_text_end" > "$fdir/require-end" 2>/dev/null || true
    fi
done
cat > /tmp/vm-fi.toml <<EOF
log_file = "/tmp/vmm-fi.log"
log_level = "warn"
kernel = "/opt/airlock/bzImage"
initramfs = "/opt/airlock/l2-net.cpio"
cmd_line = "console=ttyS0 rdinit=/init quiet stress_id=0 stress_kind=net stress_ip=10.0.10.15 stress_gw=10.0.10.2 stress_mem_mb=8"
num_cpus = 1
mem_size = "128M"
{fi_pci_line}
blk = []
EOF
fi_ok=0
fi_fail=0
fi_airlock_err=0
fi_samples=0
fi_n=1
while [ "$fi_n" -le "{FAULT_INJECT_SWEEP}" ]; do
    rm -f /tmp/vm-fi.out /tmp/vmm-fi.log /tmp/vm-fi.in
    mkfifo /tmp/vm-fi.in
    (
        exec 3<>"/tmp/vm-fi.in"
        exec > /tmp/vm-fi.out 2>&1
        echo "$fi_n" > /proc/self/fail-nth 2>/dev/null || true
        exec /opt/airlock/vmm-io-host-cwasm --airlock -c /tmp/vm-fi.toml <&3
    ) &
    fpid=$!
    fw=0
    fi_ready=0
    while kill -0 "$fpid" 2>/dev/null && [ "$fw" -lt 80 ]; do
        if grep -q "L2_NET_READY" /tmp/vm-fi.out 2>/dev/null; then
            fi_ready=1
            break
        fi
        usleep 50000
        fw=$((fw + 1))
    done
    if [ "$fi_ready" -eq 1 ]; then
        fi_ok=$((fi_ok + 1))
        (
            exec 4<>"/tmp/vm-fi.in"
            printf '\\002q' >&4
            exec 4>&-
        ) 2>/dev/null || true
        kw=0
        while kill -0 "$fpid" 2>/dev/null && [ "$kw" -lt 40 ]; do
            usleep 50000
            kw=$((kw + 1))
        done
    else
        fi_fail=$((fi_fail + 1))
        if grep -q "AIRLOCK_IOC_CREATE_VM failed" /tmp/vm-fi.out 2>/dev/null; then
            fi_airlock_err=$((fi_airlock_err + 1))
        fi
        if [ "$fi_samples" -lt 12 ]; then
            fi_samples=$((fi_samples + 1))
            err_line="$(grep -m1 "AIRLOCK_IOC_CREATE_VM failed" /tmp/vm-fi.out 2>/dev/null || tr '\n' ' ' < /tmp/vm-fi.out 2>/dev/null | cut -c1-140 || echo no-output)"
            echo "FAULT_INJECT_SAMPLE n=$fi_n msg=$err_line"
        fi
    fi
    if kill -0 "$fpid" 2>/dev/null; then
        kill -9 "$fpid" 2>/dev/null || true
    fi
    wait "$fpid" 2>/dev/null || true
    if [ $((fi_n % 20)) -eq 0 ] || [ "$fi_n" -eq "{FAULT_INJECT_SWEEP}" ]; then
        echo "FAULT_INJECT_PROGRESS n=$fi_n ok=$fi_ok fail=$fi_fail airlock_ioc_err=$fi_airlock_err"
    fi
    fi_n=$((fi_n + 1))
done
if [ "$mod_text" != "0" ]; then
    for fdir in {fi_kthread_fdirs}; do
        [ -d "$fdir" ] || continue
        [ -w "$fdir/task-filter" ] && echo 0 > "$fdir/task-filter" 2>/dev/null || true
        [ -w "$fdir/times" ] && echo -1 > "$fdir/times" 2>/dev/null || true
        [ -w "$fdir/probability" ] && echo 15 > "$fdir/probability" 2>/dev/null || true
    done
    kt_i=1
    kt_ok=0
    kt_fail=0
    while [ "$kt_i" -le 10 ]; do
        rm -f /tmp/vm-fi.out /tmp/vmm-fi.log /tmp/vm-fi.in
        mkfifo /tmp/vm-fi.in
        (
            exec 3<>"/tmp/vm-fi.in"
            exec /opt/airlock/vmm-io-host-cwasm --airlock -c /tmp/vm-fi.toml <&3 > /tmp/vm-fi.out 2>&1
        ) &
        fpid=$!
        fw=0
        fi_ready=0
        while kill -0 "$fpid" 2>/dev/null && [ "$fw" -lt 80 ]; do
            if grep -q "L2_NET_READY" /tmp/vm-fi.out 2>/dev/null; then
                fi_ready=1
                break
            fi
            usleep 50000
            fw=$((fw + 1))
        done
        if [ "$fi_ready" -eq 1 ]; then
            kt_ok=$((kt_ok + 1))
            (
                exec 4<>"/tmp/vm-fi.in"
                printf '\\002q' >&4
                exec 4>&-
            ) 2>/dev/null || true
            kw=0
            while kill -0 "$fpid" 2>/dev/null && [ "$kw" -lt 40 ]; do
                usleep 50000
                kw=$((kw + 1))
            done
        else
            kt_fail=$((kt_fail + 1))
        fi
        if kill -0 "$fpid" 2>/dev/null; then
            kill -9 "$fpid" 2>/dev/null || true
        fi
        wait "$fpid" 2>/dev/null || true
        kt_i=$((kt_i + 1))
    done
    echo "FAULT_INJECT_KTHREAD_PHASE ok=$kt_ok fail=$kt_fail"
fi
for fdir in /sys/kernel/debug/failslab /sys/kernel/debug/fail_page_alloc /sys/kernel/debug/fail_usercopy; do
    [ -d "$fdir" ] || continue
    [ -w "$fdir/probability" ] && echo 0 > "$fdir/probability" 2>/dev/null || true
    [ -w "$fdir/times" ] && echo 0 > "$fdir/times" 2>/dev/null || true
    [ -w "$fdir/task-filter" ] && echo 0 > "$fdir/task-filter" 2>/dev/null || true
    [ -w "$fdir/verbose" ] && echo 2 > "$fdir/verbose" 2>/dev/null || true
    [ -w "$fdir/ignore-gfp-wait" ] && echo Y > "$fdir/ignore-gfp-wait" 2>/dev/null || true
    [ -w "$fdir/ignore-gfp-highmem" ] && echo Y > "$fdir/ignore-gfp-highmem" 2>/dev/null || true
    [ -w "$fdir/min-order" ] && echo 1 > "$fdir/min-order" 2>/dev/null || true
    [ -w "$fdir/require-start" ] && echo 0 > "$fdir/require-start" 2>/dev/null || true
    [ -w "$fdir/require-end" ] && echo 0xffffffffffffffff > "$fdir/require-end" 2>/dev/null || true
    [ -w "$fdir/stacktrace-depth" ] && echo 32 > "$fdir/stacktrace-depth" 2>/dev/null || true
done
for param in /sys/module/airlock/parameters/*; do
    [ -r "$param" ] && echo "fi_post_$(basename "$param")=$(cat "$param")" || true
done
echo "FAULT_INJECT_SWEEP_DONE count={FAULT_INJECT_SWEEP} ok=$fi_ok fail=$fi_fail airlock_ioc_err=$fi_airlock_err"
"""

l1_init_text = f"""#!/bin/sh
mount -t proc none /proc
mount -t sysfs none /sys
mount -t devtmpfs none /dev 2>/dev/null || true
mkdir -p /tmp /sys/kernel/debug /sys/fs/cgroup
mount -t tmpfs tmpfs /tmp
mount -t debugfs debugfs /sys/kernel/debug 2>/dev/null || true
mount -t cgroup2 none /sys/fs/cgroup 2>/dev/null || true

[ -c /dev/ttyS0 ] && exec < /dev/ttyS0 > /dev/ttyS0 2>&1
dmesg -n 7 2>/dev/null || true

[ -w /sys/kernel/mm/transparent_hugepage/shmem_enabled ] && echo within_size > /sys/kernel/mm/transparent_hugepage/shmem_enabled || true
{pcp_cmds}
{swap_cmds}

echo "L1_UNAME: $(uname -srm)"
free -m

for bdf in {pt_bdfs_space}; do
    dev="/sys/bus/pci/devices/0000:${{bdf}}"
    if [ ! -d "$dev" ]; then
        echo "L1_ERR: missing PCI device 0000:${{bdf}}"
        poweroff -f
    fi
    if [ -e "$dev/driver/unbind" ]; then
        echo "0000:${{bdf}}" > "$dev/driver/unbind"
    fi
    echo "pci-stub" > "$dev/driver_override" 2>/dev/null || true
done

if [ -w /sys/kernel/debug/kmemleak ]; then
    echo clear > /sys/kernel/debug/kmemleak 2>/dev/null || true
fi

insmod /opt/airlock/airlock.ko
echo "L1_INSMOD_OK taint=$(cat /proc/sys/kernel/tainted)"
{fault_inject_block}

STEADY_PIDS=""
STEADY_FIFOS=""
STEADY_OUTS=""
CHURN_PIDS=""

launch_steady() {{
    kind="$1"
    vid="$2"
    bdf="$3"
    mem="$4"
    cmdline="$5"
    initrd="$6"
    toml="/tmp/vm-${{kind}}-${{vid}}.toml"
    out="/tmp/vm-${{kind}}-${{vid}}.out"
    log="/tmp/vmm-${{kind}}-${{vid}}.log"
    fifo="/tmp/vm-${{kind}}-${{vid}}.in"
    rm -f "$out" "$log" "$fifo"
    mkfifo "$fifo"
    if [ -n "$bdf" ]; then
        pci_line="pci = [\\"$bdf\\"]"
    else
        pci_line=""
    fi
    cat > "$toml" <<EOF
log_file = "$log"
log_level = "warn"
kernel = "/opt/airlock/bzImage"
initramfs = "$initrd"
cmd_line = "$cmdline"
num_cpus = {L2_VCPUS}
mem_size = "$mem"
$pci_line
blk = []
EOF
    if [ "{OOM_PROTECT_NET}" -eq 1 ] && [ "$kind" = "net" ]; then
        (
            echo -1000 > /proc/self/oom_score_adj 2>/dev/null || true
            exec 3<>"$fifo"
            (
                echo -500 > /proc/self/oom_score_adj 2>/dev/null || true
                exec /opt/airlock/vmm-io-host-cwasm --airlock -c "$toml"
            ) <&3 > "$out" 2>&1 &
            cpid=$!
            echo "$cpid" > "/tmp/vm-${{kind}}-${{vid}}.pid"
            wait "$cpid"
        ) &
    elif [ "{OOM_PROTECT_NET}" -eq 1 ] && [ "$kind" = "bg" ]; then
        (
            echo -1000 > /proc/self/oom_score_adj 2>/dev/null || true
            exec 3<>"$fifo"
            gen=0
            while [ ! -f /tmp/l1_stop ]; do
                gen=$((gen + 1))
                cur_out="$out"
                if [ "$gen" -gt 1 ]; then
                    cur_out="/tmp/vm-bg-${{vid}}-g${{gen}}.out"
                fi
                (
                    echo 800 > /proc/self/oom_score_adj 2>/dev/null || true
                    exec /opt/airlock/vmm-io-host-cwasm --airlock -c "$toml"
                ) <&3 > "$cur_out" 2>&1 &
                cpid=$!
                echo "$cpid" > "/tmp/vm-${{kind}}-${{vid}}.pid"
                wait "$cpid"
                rc=$?
                rm -f "/tmp/vm-${{kind}}-${{vid}}.pid"
                if [ -f /tmp/l1_stop ]; then
                    break
                fi
                echo "BG_VM_RESPAWN id=${{vid}} gen=$gen exit_rc=$rc"
                usleep 200000
            done
        ) &
    else
        (
            echo -1000 > /proc/self/oom_score_adj 2>/dev/null || true
            exec 3<>"$fifo"
            /opt/airlock/vmm-io-host-cwasm --airlock -c "$toml" <&3 > "$out" 2>&1 &
            cpid=$!
            echo "$cpid" > "/tmp/vm-${{kind}}-${{vid}}.pid"
            wait "$cpid"
        ) &
    fi
    STEADY_PIDS="$STEADY_PIDS $!"
    STEADY_FIFOS="$STEADY_FIFOS $fifo"
    STEADY_OUTS="$STEADY_OUTS $out"
}}

{chr(10).join(net_vm_lines)}
{chr(10).join(bg_vm_lines)}

# Wait for all steady net + bg VMs to reach READY
boot_wait=0
while [ "$boot_wait" -lt 450 ]; do
    all_ready=1
    for f in $STEADY_OUTS; do
        if ! grep -qE "L2_(NET|BG)_READY" "$f" 2>/dev/null; then
            all_ready=0
            break
        fi
    done
    if [ "$all_ready" -eq 1 ]; then
        break
    fi
    usleep 200000
    boot_wait=$((boot_wait + 1))
done

for f in $STEADY_OUTS; do
    if ! grep -qE "L2_(NET|BG)_READY" "$f" 2>/dev/null; then
        echo "L1_BOOT_FAIL: $f did not reach READY"
        cat "$f" 2>/dev/null || true
    fi
    grep -E "L2_(NET|BG)_READY" "$f" 2>/dev/null | head -n 1 || true
done

echo "STRESS_VMS_READY"
free -m

{chr(10).join(churn_worker_blocks)}

# Wait for STOP_STRESS command on ttyS0 (or safety watchdog timeout)
watchdog=0
max_watch=$(( {DURATION} + 180 ))
while [ "$watchdog" -lt "$max_watch" ]; do
    if IFS= read -r -t 1 cmdline; then
        case "$cmdline" in
            *STOP_STRESS*) break ;;
        esac
    fi
    watchdog=$((watchdog + 1))
done

if [ "{OOM_PROTECT_NET}" -eq 1 ]; then
    for pfile in /tmp/vm-net-*.pid; do
        [ -f "$pfile" ] || continue
        vpid=$(cat "$pfile" 2>/dev/null || true)
        if [ -n "$vpid" ] && kill -0 "$vpid" 2>/dev/null; then
            echo "NET_VM_ALIVE file=$pfile pid=$vpid"
        else
            echo "NET_VM_DEAD file=$pfile pid=$vpid"
        fi
    done
fi
touch /tmp/l1_stop
echo "L1_TEARDOWN_START"

for cpid in $CHURN_PIDS; do
    wait "$cpid" 2>/dev/null || true
done

# Non-blocking FIFO write (O_RDWR via exec <>) guarded on live pid so dead children never hang PID 1
for pfile in /tmp/vm-*.pid; do
    [ -f "$pfile" ] || continue
    vpid=$(cat "$pfile" 2>/dev/null || true)
    fifo="${{pfile%.pid}}.in"
    if [ -n "$vpid" ] && kill -0 "$vpid" 2>/dev/null && [ -p "$fifo" ]; then
        (
            exec 4<>"$fifo"
            printf '\\002q' >&4
            exec 4>&-
        ) 2>/dev/null || true
    fi
done

for pfile in /tmp/vm-*.pid; do
    [ -f "$pfile" ] || continue
    vpid=$(cat "$pfile" 2>/dev/null || true)
    [ -n "$vpid" ] || continue
    w=0
    while kill -0 "$vpid" 2>/dev/null && [ "$w" -lt 40 ]; do
        usleep 100000
        w=$((w + 1))
    done
    if kill -0 "$vpid" 2>/dev/null; then
        kill -TERM "$vpid" 2>/dev/null || true
        sleep 1
    fi
    if kill -0 "$vpid" 2>/dev/null; then
        kill -9 "$vpid" 2>/dev/null || true
    fi
done

for spid in $STEADY_PIDS; do
    wait "$spid" 2>/dev/null || true
done

echo "=== AIRLOCK MODULE PARAMS BEFORE RMMOD ==="
for param in /sys/module/airlock/parameters/*; do
    [ -r "$param" ] && echo "$(basename "$param")=$(cat "$param")" || true
done

if [ -r /sys/kernel/debug/kmemleak ]; then
    echo "=== KMEMLEAK SCAN BEFORE RMMOD ==="
    echo scan > /sys/kernel/debug/kmemleak 2>/dev/null || true
    sleep 1
    echo scan > /sys/kernel/debug/kmemleak 2>/dev/null || true
    cat /sys/kernel/debug/kmemleak 2>/dev/null || true
fi

reload_all_ok=1
if rmmod airlock; then
    echo "L1_RMMOD_STEP cycle=1 ok=1"
else
    echo "L1_RMMOD_STEP cycle=1 ok=0"
    reload_all_ok=0
fi

rcyc=2
while [ "$rcyc" -le "{RELOAD_CYCLES}" ]; do
    if insmod /opt/airlock/airlock.ko; then
        echo "L1_RELOAD_INSMOD cycle=$rcyc ok=1 taint=$(cat /proc/sys/kernel/tainted)"
    else
        echo "L1_RELOAD_INSMOD cycle=$rcyc ok=0"
        reload_all_ok=0
        break
    fi
    cat > /tmp/vm-reload-smoke.toml <<EOF
log_file = "/tmp/vmm-reload-smoke.log"
log_level = "warn"
kernel = "/opt/airlock/bzImage"
initramfs = "/opt/airlock/l2-bg.cpio"
cmd_line = "console=ttyS0 rdinit=/init quiet stress_id=99 stress_mem_mb=32"
num_cpus = 1
mem_size = "128M"
blk = []
EOF
    rm -f /tmp/vm-reload-smoke.out /tmp/vm-reload-smoke.in /tmp/vm-reload-smoke.pid
    mkfifo /tmp/vm-reload-smoke.in
    (
        exec 3<>"/tmp/vm-reload-smoke.in"
        /opt/airlock/vmm-io-host-cwasm --airlock -c /tmp/vm-reload-smoke.toml <&3 > /tmp/vm-reload-smoke.out 2>&1 &
        spid=$!
        echo "$spid" > /tmp/vm-reload-smoke.pid
        wait "$spid"
    ) &
    sm_shell=$!
    sm_wait=0
    sm_ok=0
    while [ "$sm_wait" -lt 100 ]; do
        if grep -q "L2_BG_READY" /tmp/vm-reload-smoke.out 2>/dev/null; then
            sm_ok=1
            break
        fi
        usleep 100000
        sm_wait=$((sm_wait + 1))
    done
    echo "RELOAD_SMOKE cycle=$rcyc ok=$sm_ok"
    [ "$sm_ok" -eq 1 ] || reload_all_ok=0
    if [ -p /tmp/vm-reload-smoke.in ]; then
        (
            exec 4<>"/tmp/vm-reload-smoke.in"
            printf '\\002q' >&4
            exec 4>&-
        ) 2>/dev/null || true
    fi
    sm_pid=$(cat /tmp/vm-reload-smoke.pid 2>/dev/null || true)
    w=0
    while [ -n "$sm_pid" ] && kill -0 "$sm_pid" 2>/dev/null && [ "$w" -lt 40 ]; do
        usleep 100000
        w=$((w + 1))
    done
    [ -n "$sm_pid" ] && kill -0 "$sm_pid" 2>/dev/null && kill -9 "$sm_pid" 2>/dev/null || true
    wait "$sm_shell" 2>/dev/null || true
    for param in /sys/module/airlock/parameters/*; do
        [ -r "$param" ] && echo "$(basename "$param")=$(cat "$param")" || true
    done
    if rmmod airlock; then
        echo "L1_RMMOD_STEP cycle=$rcyc ok=1"
    else
        echo "L1_RMMOD_STEP cycle=$rcyc ok=0"
        reload_all_ok=0
        break
    fi
    rcyc=$((rcyc + 1))
done
[ "$reload_all_ok" -eq 1 ] && echo "L1_RMMOD_OK" || echo "L1_RMMOD_FAIL"
echo "L1_TAINT_FINAL=$(cat /proc/sys/kernel/tainted)"
if [ -r /sys/kernel/debug/kmemleak ]; then
    echo "=== KMEMLEAK SCAN AFTER RMMOD ==="
    echo scan > /sys/kernel/debug/kmemleak 2>/dev/null || true
    sleep 1
    echo scan > /sys/kernel/debug/kmemleak 2>/dev/null || true
    cat /sys/kernel/debug/kmemleak 2>/dev/null || true
fi
free -m
echo "=== L1 DMESG SUMMARY ==="
dmesg | grep -E "airlock:|BUG:|WARNING:|KASAN:|KCSAN:|KMSAN:|KFENCE:|CFI failure|UBSAN:|DMA-API:|ODEBUG:|unreferenced object|possible circular locking|inconsistent lock state|INFO:|Call Trace|Oops|panic|soft lockup|hung_task|atomic|DMAR|virtio_iommu" | tail -n 120 || true
echo "STRESS_TEARDOWN_DONE"
poweroff -f
"""

l1_initrd = os.path.join(RUNTIME_DIR, "l1-stress.cpio")
pack_cpio_overlay(
    base_gz,
    [
        ("dir", "opt", b"", 0o040755),
        ("dir", "opt/airlock", b"", 0o040755),
        ("file", "opt/airlock/airlock.ko", read_bytes(AIRLOCK_KO), 0o100644),
        ("file", "opt/airlock/vmm-io-host-cwasm", read_bytes(os.path.join(HOST_TARGET_DIR, "vmm-io-host-cwasm")), 0o100755),
        ("file", "opt/airlock/vmm-io.cwasm", read_bytes(os.path.join(HOST_TARGET_DIR, "vmm-io.cwasm")), 0o100644),
        ("file", "opt/airlock/vmm-core-motor.cwasm", read_bytes(os.path.join(HOST_TARGET_DIR, "vmm-core-motor.cwasm")), 0o100644),
        ("file", "opt/airlock/bzImage", read_bytes(os.path.join(BLOBS_DIR, "bzImage")), 0o100644),
        ("file", "opt/airlock/l2-net.cpio", read_bytes(l2_net_cpio), 0o100644),
        ("file", "opt/airlock/l2-bg.cpio", read_bytes(l2_bg_cpio), 0o100644),
        ("file", "init", l1_init_text.encode(), 0o100755),
    ],
    l1_initrd,
)

# ---------------------------------------------------------------------------
# Build QEMU command line
# ---------------------------------------------------------------------------
qmp_sock = f"/tmp/aq-stress-{os.getpid()}.qmp"
if os.path.exists(qmp_sock):
    os.unlink(qmp_sock)

qemu_cmd = [
    QEMU_BIN,
    "-accel", "kvm",
    "-cpu", "host",
    "-machine", "q35,kernel-irqchip=split",
    "-smp", str(L1_VCPUS),
    "-m", f"{L1_RAM_MIB}M",
    "-nographic",
    "-no-reboot",
    "-qmp", f"unix:{qmp_sock},server,nowait",
    "-kernel", L1_KERNEL,
    "-initrd", l1_initrd,
    "-append", "console=ttyS0 rdinit=/init quiet",
]

if IOMMU_MODE == "virtio":
    qemu_cmd += ["-device", "virtio-iommu-pci"]
elif IOMMU_MODE == "intel":
    qemu_cmd += ["-device", "intel-iommu,intremap=on,caching-mode=on"]
elif IOMMU_MODE == "amd":
    qemu_cmd += ["-device", "amd-iommu,intremap=on"]

if BALLOON:
    qemu_cmd += ["-device", "virtio-balloon-pci,id=balloon0,addr=0x4,free-page-reporting=on,deflate-on-oom=on,disable-legacy=on"]

if SWAP_IMG:
    qemu_cmd += [
        "-drive", f"file={SWAP_IMG},format=raw,if=none,id=swapdrv",
        "-device", "virtio-blk-pci,drive=swapdrv,addr=0x5,iommu_platform=on,disable-legacy=on",
    ]

for s in pt_specs:
    i = s["id"]
    qemu_cmd += [
        "-device", f"pcie-root-port,id=rp{i},slot={s['slot']},chassis={s['slot']},addr={s['rp_addr']}",
        "-netdev", (
            f"user,id=net{i},net={s['subnet']},dhcpstart={s['ip']},"
            f"hostfwd=tcp:127.0.0.1:{s['http_port']}-{s['ip']}:8080,"
            f"hostfwd=tcp:127.0.0.1:{s['echo_port']}-{s['ip']}:9090"
        ),
        "-device", (
            f"virtio-net-pci,netdev=net{i},bus=rp{i},mac={s['mac']},"
            f"iommu_platform=on,disable-legacy=on,mq=on,vectors=6,romfile="
        ),
    ]

serial_log_path = os.path.join(RUNTIME_DIR, "serial.log")

CRASH_PATTERNS = [
    ("KERNEL_PANIC", re.compile(r"Kernel panic\b")),
    ("KERNEL_BUG", re.compile(r"\bBUG:\s")),
    ("KASAN", re.compile(r"BUG:\s*KASAN:|KASAN:")),
    ("KCSAN", re.compile(r"BUG:\s*KCSAN:")),
    ("KMSAN", re.compile(r"BUG:\s*KMSAN:")),
    ("KFENCE", re.compile(r"BUG:\s*KFENCE:")),
    ("CFI", re.compile(r"\bCFI failure\b")),
    ("UBSAN", re.compile(r"\bUBSAN:")),
    ("DMA_API_DEBUG", re.compile(r"\bDMA-API:(?! preallocated \d+ debug entries| debugging enabled by kernel config| dma_debug_entry pool grown to )")),
    ("DEBUG_OBJECTS", re.compile(r"\bODEBUG:")),
    ("KMEMLEAK", re.compile(r"unreferenced object 0x")),
    ("OOPS", re.compile(r"\bOops:\s")),
    ("LOCKDEP_SPLAT", re.compile(r"possible circular locking|possible irq lock inversion|inconsistent lock state|INFO: suspicious RCU|DEBUG_LOCKS_WARN_ON")),
    ("ATOMIC_SLEEP", re.compile(r"sleeping function called from invalid context|scheduling while atomic")),
    ("SOFT_LOCKUP", re.compile(r"watchdog: BUG: soft lockup|soft lockup - CPU#")),
    ("RCU_STALL", re.compile(r"rcu_.*detected stalls?|rcu_.*kthread starved")),
    ("HUNG_TASK", re.compile(r"INFO: task .* blocked (?:in I/O wait )?for more than")),
    ("RUST_PANIC", re.compile(r"RUST PANIC in airlock\.ko")),
    ("KERNEL_WARNING", re.compile(r"\bWARNING:\s+CPU:\s|\bWARNING:\s+at\s")),
    ("IOMMU_FAULT", re.compile(r"virtio_iommu.*fault|DMAR:.*FAULT|AMD-Vi:.*Event logged")),
]

# ---------------------------------------------------------------------------
# TCP / QMP helpers (direct sockets, immune to HTTP_PROXY)
# ---------------------------------------------------------------------------
def http_get_local(port: int, path: str = "/", timeout: float = 2.5) -> str:
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
        s.sendall(f"GET {path} HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n".encode())
        chunks = []
        while True:
            b = s.recv(4096)
            if not b:
                break
            chunks.append(b)
    return b"".join(chunks).decode(errors="replace")


def tcp_stream_verify(port: int, payload_bytes: int, timeout: float = 15.0) -> tuple[int, int]:
    payload = os.urandom(payload_bytes)
    exp_rx_hash = hashlib.sha256(payload).hexdigest()
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
        s.sendall(payload)
        s.shutdown(socket.SHUT_WR)
        resp = bytearray()
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            resp += chunk
    nl = resp.find(b"\n")
    if nl == -1:
        raise ValueError(f"Malformed stream header from port {port}: {bytes(resp[:128])!r}")
    hdr = resp[:nl].decode().strip().split()
    if len(hdr) != 4:
        raise ValueError(f"Expected 4 fields in header, got {hdr!r}")
    rx_sz, rx_hash, tx_sz_s, tx_hash = hdr
    tx_sz = int(tx_sz_s)
    tx_body = bytes(resp[nl + 1:])
    if int(rx_sz) != payload_bytes or rx_hash != exp_rx_hash:
        raise AssertionError(
            f"RX_SHA256_MISMATCH port={port}: got ({rx_sz}, {rx_hash}), expected ({payload_bytes}, {exp_rx_hash})"
        )
    if len(tx_body) != tx_sz or hashlib.sha256(tx_body).hexdigest() != tx_hash:
        raise AssertionError(
            f"TX_SHA256_MISMATCH port={port}: got len={len(tx_body)}, expected ({tx_sz}, {tx_hash})"
        )
    return payload_bytes, tx_sz


def qmp_cmd(sock_file, cmd_obj: dict) -> dict:
    sock, fp = sock_file
    sock.sendall((json.dumps(cmd_obj) + "\n").encode())
    while True:
        line = fp.readline()
        if not line:
            raise EOFError("QMP EOF")
        msg = json.loads(line)
        if "event" in msg:
            continue
        return msg


def read_proc_rss_mib(pid: int) -> float | None:
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    kib = int(line.split()[1])
                    return round(kib / 1024.0, 2)
    except Exception:
        return None
    return None


# ---------------------------------------------------------------------------
# Main QEMU lifecycle + concurrent orchestrator
# ---------------------------------------------------------------------------
print(f"[4/4] Launching QEMU (profile={SANITIZER_PROFILE} L1: "
      f"{L1_VCPUS} vCPUs, {L1_RAM_MIB}M RAM, {L1_SWAP_MIB}M swap, IOMMU={IOMMU_MODE}; "
      f"L2: {NET_VMS} net + {CHURN_VMS} churn + {BG_VMS} bg x {L2_VCPUS} vCPUs)")

proc = subprocess.Popen(
    qemu_cmd,
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
    bufsize=0,
)

state_lock = threading.Lock()
ready_ev = threading.Event()
teardown_ev = threading.Event()
qemu_eof_ev = threading.Event()
stop_threads = threading.Event()
first_fatal_alert_t = [None]

FATAL_TAGS = {"KERNEL_PANIC", "SOFT_LOCKUP", "RCU_STALL", "OOPS", "RUST_PANIC"}

def build_and_write_report(boot_secs_val: float | None, init_ok_val: bool, rc: int | None) -> tuple[bool, dict]:
    total_vcpus_l2 = (NET_VMS + CHURN_VMS + BG_VMS) * L2_VCPUS
    total_ram_l2_mib = (NET_VMS + CHURN_VMS) * L2_NET_RAM_MIB + BG_VMS * L2_BG_RAM_MIB
    pinned_ram_l2_mib = (NET_VMS + CHURN_VMS) * L2_NET_RAM_MIB
    passed = (
        init_ok_val
        and rc == 0
        and stats["l1_insmod_ok"]
        and stats["l1_rmmod_ok"]
        and stats["reload_smoke_fails"] == 0
        and (not OOM_PROTECT_NET or stats["net_vms_dead"] == 0)
        and (stats["linmem_committed_kib"] in (None, "0"))
        and (stats["fi_post_linmem_committed_kib"] in (None, "0"))
        and len(stats["crash_hits"]) == 0
        and len(stats["net_sha_mismatches"]) == 0
    )
    report = {
        "status": "PASS" if passed else "FAIL",
        "config": {
            "iommu": IOMMU_MODE,
            "debug_kernel": bool(DEBUG_KERNEL),
            "sanitizer_profile": SANITIZER_PROFILE,
            "fault_inject_sweep": FAULT_INJECT_SWEEP,
            "balloon": bool(BALLOON),
            "l1_vcpus": L1_VCPUS,
            "l1_ram_mib": L1_RAM_MIB,
            "l1_swap_mib": L1_SWAP_MIB,
            "net_vms": NET_VMS,
            "churn_vms": CHURN_VMS,
            "bg_vms": BG_VMS,
            "l2_vcpus_per_vm": L2_VCPUS,
            "l2_total_vcpus": total_vcpus_l2,
            "cpu_oversub_ratio": round(total_vcpus_l2 / L1_VCPUS, 2),
            "l2_total_ram_mib": total_ram_l2_mib,
            "l2_pinned_ram_mib": pinned_ram_l2_mib,
            "mem_oversub_ratio": round(total_ram_l2_mib / L1_RAM_MIB, 2),
            "duration_secs": DURATION,
            "churn_cycles": CHURN_CYCLES,
            "flap_interval_secs": FLAP_INTERVAL,
            "mid_boot_kill": bool(MID_BOOT_KILL),
            "oom_protect_net": bool(OOM_PROTECT_NET),
            "reload_cycles": RELOAD_CYCLES,
        },
        "boot_ready_secs": boot_secs_val,
        "qemu_returncode": rc,
        "serial_log": serial_log_path,
        "results": stats,
    }
    with open(REPORT_JSON, "w") as f:
        json.dump(report, f, indent=2)
    print("\n=== QEMU AIRLOCK STRESS REPORT ===")
    print(f"Status:            {report['status']}")
    print(f"Topology:          {NET_VMS} net + {CHURN_VMS} churn + {BG_VMS} bg ({total_vcpus_l2} L2 vCPUs on {L1_VCPUS} L1 vCPUs = {report['config']['cpu_oversub_ratio']}x CPU; {total_ram_l2_mib} MiB / {L1_RAM_MIB} MiB = {report['config']['mem_oversub_ratio']}x RAM)")
    print(f"L1 Kernel/Module:  profile={SANITIZER_PROFILE} insmod={stats['l1_insmod_ok']} rmmod={stats['l1_rmmod_ok']} reload_cycles={stats['reload_cycles_ok']}/{RELOAD_CYCLES} smoke_fails={stats['reload_smoke_fails']} taint={stats['l1_taint_final']} linmem_kib={stats['linmem_committed_kib']}")
    if FAULT_INJECT_SWEEP > 0:
        print(f"Fault Injection:   sweep={FAULT_INJECT_SWEEP} ok={stats['fault_inject_ok']} fail={stats['fault_inject_fail']} airlock_ioc_err={stats['fault_inject_airlock_err']} post_linmem_kib={stats['fi_post_linmem_committed_kib']}")
    print(f"Networking:        streams_ok={stats['net_stream_ok']} tx_mib={stats['net_bytes_tx_to_guest'] / (1024*1024):.2f} rx_mib={stats['net_bytes_rx_from_guest'] / (1024*1024):.2f} sha_mismatches={len(stats['net_sha_mismatches'])} flaps={stats['flaps_triggered']}")
    print(f"Churn VMs:         up={stats['churn_up_events']} killed={stats['churn_killed_events']} dup_bdf_races={stats['dup_bdf_races']} early_fails={stats['churn_early_fails']}")
    if OOM_PROTECT_NET:
        print(f"OOM Protection:    net_alive={stats['net_vms_alive']} net_dead={stats['net_vms_dead']} bg_respawns={stats['bg_respawns']}")
    print(f"QEMU VmRSS (MiB):  min={stats['qemu_rss_mib_min']} max={stats['qemu_rss_mib_max']} (balloon samples={len(stats['balloon_samples'])})")
    print(f"Kernel Alerts:     {len(stats['crash_hits'])}")
    print(f"JSON report:       {REPORT_JSON}")
    print(f"Serial log:        {serial_log_path}")
    return passed, report

stats = {
    "crash_hits": [],
    "l1_insmod_ok": False,
    "l1_rmmod_ok": False,
    "reload_cycles_ok": 0,
    "reload_smoke_fails": 0,
    "l1_taint_final": None,
    "linmem_committed_kib": None,
    "fi_post_linmem_committed_kib": None,
    "fault_inject_ok": 0,
    "fault_inject_fail": 0,
    "fault_inject_airlock_err": 0,
    "churn_up_events": 0,
    "churn_killed_events": 0,
    "churn_early_fails": 0,
    "dup_bdf_races": 0,
    "net_vms_alive": 0,
    "net_vms_dead": 0,
    "bg_respawns": 0,
    "net_initial_validation": {},
    "net_http_ok": 0,
    "net_http_err": 0,
    "net_stream_ok": 0,
    "net_stream_err_persistent": 0,
    "net_stream_err_flap_or_churn": 0,
    "net_sha_mismatches": [],
    "net_bytes_tx_to_guest": 0,
    "net_bytes_rx_from_guest": 0,
    "flaps_triggered": 0,
    "balloon_samples": [],
    "qemu_rss_mib_min": None,
    "qemu_rss_mib_max": None,
}
active_flapping = {}
active_churn_ports = set()

def serial_reader():
    try:
        with open(serial_log_path, "wb") as logf:
            buf = b""
            while True:
                chunk = proc.stdout.read(4096)
                if not chunk:
                    break
                logf.write(chunk)
                logf.flush()
                buf += chunk
                while b"\n" in buf:
                    raw_line, buf = buf.split(b"\n", 1)
                    line = raw_line.decode(errors="replace").rstrip("\r")
                    with state_lock:
                        for tag, pat in CRASH_PATTERNS:
                            if pat.search(line):
                                if len(stats["crash_hits"]) < 50:
                                    stats["crash_hits"].append({"tag": tag, "line": line})
                                if tag in FATAL_TAGS and first_fatal_alert_t[0] is None:
                                    first_fatal_alert_t[0] = time.monotonic()
                                print(f"[SERIAL ALERT:{tag}] {line}", flush=True)
                        if "L1_INSMOD_OK" in line:
                            stats["l1_insmod_ok"] = True
                        elif line.strip() == "STRESS_VMS_READY":
                            ready_ev.set()
                        elif line.startswith("CHURN_VM_UP"):
                            stats["churn_up_events"] += 1
                            m = re.search(r"id=(\d+)", line)
                            if m:
                                cid = int(m.group(1))
                                active_churn_ports.add(cid)
                        elif line.startswith("CHURN_VM_KILLED"):
                            stats["churn_killed_events"] += 1
                            m = re.search(r"id=(\d+)", line)
                            if m:
                                active_churn_ports.discard(int(m.group(1)))
                        elif line.startswith("CHURN_VM_EARLY_FAIL"):
                            stats["churn_early_fails"] += 1
                        elif line.startswith("DUP_BDF_RACE"):
                            stats["dup_bdf_races"] += 1
                        elif line.startswith("NET_VM_ALIVE "):
                            stats["net_vms_alive"] += 1
                        elif line.startswith("NET_VM_DEAD "):
                            stats["net_vms_dead"] += 1
                        elif line.startswith("BG_VM_RESPAWN "):
                            stats["bg_respawns"] += 1
                        elif line.startswith("RELOAD_SMOKE ") and "ok=0" in line:
                            stats["reload_smoke_fails"] += 1
                        elif line.startswith("L1_RMMOD_STEP ") and "ok=1" in line:
                            stats["reload_cycles_ok"] += 1
                        elif "L1_RMMOD_OK" in line:
                            stats["l1_rmmod_ok"] = True
                        elif line.startswith("L1_TAINT_FINAL="):
                            stats["l1_taint_final"] = line.split("=", 1)[1].strip()
                        elif line.startswith("linmem_committed_kib="):
                            stats["linmem_committed_kib"] = line.split("=", 1)[1].strip()
                        elif line.startswith("fi_post_linmem_committed_kib="):
                            stats["fi_post_linmem_committed_kib"] = line.split("=", 1)[1].strip()
                        elif line.startswith("FAULT_INJECT_SWEEP_DONE "):
                            m = re.search(r"ok=(\d+)\s+fail=(\d+)\s+airlock_ioc_err=(\d+)", line)
                            if m:
                                stats["fault_inject_ok"] = int(m.group(1))
                                stats["fault_inject_fail"] = int(m.group(2))
                                stats["fault_inject_airlock_err"] = int(m.group(3))
                        elif line.strip() == "STRESS_TEARDOWN_DONE":
                            teardown_ev.set()
    finally:
        qemu_eof_ev.set()


reader_t = threading.Thread(target=serial_reader, daemon=True)
reader_t.start()

def handle_sig(signum, frame):
    stop_threads.set()
    try:
        proc.kill()
    except Exception:
        pass
    sys.exit(128 + signum)

signal.signal(signal.SIGINT, handle_sig)
signal.signal(signal.SIGTERM, handle_sig)

t_start = time.monotonic()
boot_timeout = max(180.0, 180.0 + FAULT_INJECT_SWEEP * 3.0) if DEBUG_KERNEL else 120.0
boot_deadline = t_start + boot_timeout
while not ready_ev.is_set():
    with state_lock:
        fatal_t = first_fatal_alert_t[0]
    fatal_expired = fatal_t is not None and (time.monotonic() - fatal_t) >= 5.0
    if qemu_eof_ev.is_set() or proc.poll() is not None or fatal_expired or time.monotonic() >= boot_deadline:
        reason = (
            "fatal kernel alert during boot" if fatal_expired
            else (f"QEMU exited early (rc={proc.poll()})" if (qemu_eof_ev.is_set() or proc.poll() is not None)
                  else "timeout waiting for STRESS_VMS_READY")
        )
        print(f"ERROR: Aborting boot ({reason})!", file=sys.stderr)
        stop_threads.set()
        if proc.poll() is None:
            proc.kill()
        proc.wait()
        reader_t.join(timeout=2.0)
        if os.path.exists(qmp_sock):
            os.unlink(qmp_sock)
        build_and_write_report(None, False, proc.returncode)
        sys.exit(1)
    ready_ev.wait(timeout=0.25)

boot_secs = round(time.monotonic() - t_start, 2)
print(f"L1 + all steady L2 VMs ready in {boot_secs}s; running initial host->guest SLIRP validation...")

# Step A: Initial host->guest networking validation across every persistent net VM
init_ok = True
for s in net_specs:
    vid = s["id"]
    ok_http = False
    ok_stream = False
    last_err = None
    deadline = time.monotonic() + 25.0
    http_body = ""
    while time.monotonic() < deadline:
        try:
            resp = http_get_local(s["http_port"])
            if f"AIRLOCK_NET_OK vm={vid}" in resp:
                http_body = resp.split("\r\n\r\n", 1)[-1].strip()
                ok_http = True
                break
        except Exception as e:
            last_err = repr(e)
            time.sleep(0.3)
    if ok_http:
        try:
            rx_b, tx_b = tcp_stream_verify(s["echo_port"], 1024 * 1024, timeout=20.0)
            ok_stream = True
            with state_lock:
                stats["net_bytes_tx_to_guest"] += rx_b
                stats["net_bytes_rx_from_guest"] += tx_b
        except Exception as e:
            last_err = repr(e)
    stats["net_initial_validation"][str(vid)] = {
        "bdf": s["bdf"],
        "http_ok": ok_http,
        "stream_1m_ok": ok_stream,
        "info": http_body,
        "error": last_err if not (ok_http and ok_stream) else None,
    }
    print(f"  [net vm={vid} bdf={s['bdf']}] http={ok_http} stream_1MiB={ok_stream} ({http_body or last_err})")
    if not (ok_http and ok_stream):
        init_ok = False

if not init_ok:
    print("ERROR: Initial host-to-guest networking validation failed!", file=sys.stderr)

# Step B: Concurrent stress loops (TCP streams + link flaps + balloon oscillation)
def balloon_loop():
    if not BALLOON:
        return
    # Wait for QMP socket
    for _ in range(30):
        if os.path.exists(qmp_sock) or stop_threads.is_set():
            break
        time.sleep(0.1)
    if not os.path.exists(qmp_sock):
        return
    qs = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    qs.settimeout(5.0)
    try:
        qs.connect(qmp_sock)
        fp = qs.makefile("r")
        fp.readline()
        qmp_cmd((qs, fp), {"execute": "qmp_capabilities"})
        full_bytes = L1_RAM_MIB * 1024 * 1024
        # Oscillate between 75%, 85%, and 100% of L1 RAM every ~5s
        targets = [
            int(full_bytes * 0.78),
            int(full_bytes * 0.88),
            full_bytes,
            int(full_bytes * 0.75),
            full_bytes,
        ]
        idx = 0
        while not stop_threads.is_set():
            tgt = targets[idx % len(targets)]
            idx += 1
            try:
                qmp_cmd((qs, fp), {"execute": "balloon", "arguments": {"value": tgt}})
            except Exception:
                pass
            for _ in range(5):
                if stop_threads.is_set():
                    break
                time.sleep(1.0)
                rss = read_proc_rss_mib(proc.pid)
                actual = None
                try:
                    qb = qmp_cmd((qs, fp), {"execute": "query-balloon"})
                    actual = qb.get("return", {}).get("actual")
                except Exception:
                    pass
                with state_lock:
                    if rss is not None:
                        if stats["qemu_rss_mib_min"] is None or rss < stats["qemu_rss_mib_min"]:
                            stats["qemu_rss_mib_min"] = rss
                        if stats["qemu_rss_mib_max"] is None or rss > stats["qemu_rss_mib_max"]:
                            stats["qemu_rss_mib_max"] = rss
                    stats["balloon_samples"].append({
                        "t": round(time.monotonic() - t_start, 1),
                        "target_mib": round(tgt / (1024 * 1024), 1),
                        "actual_mib": round(actual / (1024 * 1024), 1) if actual else None,
                        "qemu_rss_mib": rss,
                    })
        # Restore 100% before teardown so L1 has headroom for clean exit
        try:
            qmp_cmd((qs, fp), {"execute": "balloon", "arguments": {"value": full_bytes}})
        except Exception:
            pass
    finally:
        qs.close()


def net_hammer_vm(spec: dict):
    vid = spec["id"]
    is_churn = spec["kind"] == "churn"
    while not stop_threads.is_set():
        if is_churn:
            with state_lock:
                up = vid in active_churn_ports
            if not up:
                time.sleep(0.15)
                continue
        try:
            resp = http_get_local(spec["http_port"], timeout=2.0)
            if "AIRLOCK_NET_OK" in resp:
                with state_lock:
                    stats["net_http_ok"] += 1
            else:
                with state_lock:
                    stats["net_http_err"] += 1
        except Exception:
            with state_lock:
                stats["net_http_err"] += 1
            if is_churn:
                time.sleep(0.15)
                continue

        sz = 256 * 1024 if is_churn else 512 * 1024
        try:
            rx_b, tx_b = tcp_stream_verify(spec["echo_port"], sz, timeout=10.0)
            with state_lock:
                stats["net_stream_ok"] += 1
                stats["net_bytes_tx_to_guest"] += rx_b
                stats["net_bytes_rx_from_guest"] += tx_b
        except AssertionError as e:
            with state_lock:
                stats["net_sha_mismatches"].append(str(e))
            print(f"[SHA256 ERROR] {e}", flush=True)
        except Exception:
            with state_lock:
                if is_churn or (active_flapping.get(vid, 0.0) > time.monotonic()):
                    stats["net_stream_err_flap_or_churn"] += 1
                else:
                    stats["net_stream_err_persistent"] += 1
        time.sleep(0.05)


def flap_loop():
    if not net_specs:
        return
    idx = 0
    if FLAP_INTERVAL <= 4:
        targets = list(net_specs)
        step_sleep = max(0.25, FLAP_INTERVAL / len(targets))
        grace = max(2.0, FLAP_INTERVAL / 2.0 + 1.0)
        while not stop_threads.is_set():
            s = targets[idx % len(targets)]
            idx += 1
            vid = s["id"]
            with state_lock:
                active_flapping[vid] = time.monotonic() + grace
            try:
                resp = http_get_local(s["http_port"], path="/flap", timeout=2.5)
                if "FLAP_SCHEDULED" in resp:
                    with state_lock:
                        stats["flaps_triggered"] += 1
            except Exception:
                pass
            stop_threads.wait(timeout=step_sleep)
    else:
        targets = [s for s in net_specs if s["id"] % 2 == 1] or [net_specs[0]]
        while not stop_threads.is_set():
            if stop_threads.wait(timeout=float(FLAP_INTERVAL)):
                return
            s = targets[idx % len(targets)]
            idx += 1
            vid = s["id"]
            with state_lock:
                active_flapping[vid] = time.monotonic() + 4.5
            try:
                resp = http_get_local(s["http_port"], path="/flap", timeout=2.5)
                if "FLAP_SCHEDULED" in resp:
                    with state_lock:
                        stats["flaps_triggered"] += 1
            except Exception:
                pass
            stop_threads.wait(timeout=4.0)


workers = []
if BALLOON:
    bt = threading.Thread(target=balloon_loop, daemon=True)
    bt.start()
    workers.append(bt)
if net_specs:
    ft = threading.Thread(target=flap_loop, daemon=True)
    ft.start()
    workers.append(ft)
for s in pt_specs:
    # 2 concurrent workers per persistent net VM, 1 per churn VM
    n_w = 2 if s["kind"] == "net" else 1
    for _ in range(n_w):
        wt = threading.Thread(target=net_hammer_vm, args=(s,), daemon=True)
        wt.start()
        workers.append(wt)

print(f"Stress phase active for {DURATION}s...")
stress_end = time.monotonic() + DURATION
while time.monotonic() < stress_end:
    if proc.poll() is not None:
        print(f"ERROR: QEMU exited unexpectedly during stress (rc={proc.returncode})!", file=sys.stderr)
        break
    with state_lock:
        fatal_t = first_fatal_alert_t[0]
    if fatal_t is not None and (time.monotonic() - fatal_t) >= 10.0:
        print("ERROR: Fatal kernel alert detected during stress; aborting stress phase early.", file=sys.stderr)
        break
    rss = read_proc_rss_mib(proc.pid)
    with state_lock:
        if rss is not None:
            if stats["qemu_rss_mib_min"] is None or rss < stats["qemu_rss_mib_min"]:
                stats["qemu_rss_mib_min"] = rss
            if stats["qemu_rss_mib_max"] is None or rss > stats["qemu_rss_mib_max"]:
                stats["qemu_rss_mib_max"] = rss
    time.sleep(1.0)

stop_threads.set()
for w in workers:
    w.join(timeout=3.0)

print("Signaling L1 STOP_STRESS and waiting for teardown...")
try:
    if proc.poll() is None and proc.stdin:
        proc.stdin.write(b"\nSTOP_STRESS\n")
        proc.stdin.flush()
except Exception:
    pass

teardown_ev.wait(timeout=25.0 if stats["crash_hits"] else 90.0)
try:
    proc.wait(timeout=20.0)
except subprocess.TimeoutExpired:
    print("WARNING: QEMU did not power off cleanly after teardown; killing.", file=sys.stderr)
    proc.kill()
    proc.wait()

reader_t.join(timeout=3.0)
if os.path.exists(qmp_sock):
    os.unlink(qmp_sock)

passed, _ = build_and_write_report(boot_secs, init_ok, proc.returncode)
sys.exit(0 if passed else 1)
PY
