#!/bin/sh
set -e

# Outer L1 Cloud Hypervisor VM configuration
OUTER_VCPUS="${OUTER_VCPUS:-128}"
OUTER_RAM="${OUTER_RAM:-128G}"
PCP_HIGH_FRACTION="${PCP_HIGH_FRACTION:-4096}"

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
RUNTIME_DIR="$REPO_ROOT/target/vm-runtime/many-nested-vms"
VMM_PROFILE="${VMM_PROFILE:-release}"
HOST_TARGET_DIR="${HOST_TARGET_DIR:-$REPO_ROOT/target/x86_64-unknown-linux-musl/$VMM_PROFILE}"

LINUX_SRC="${LINUX_SRC:-$REPO_ROOT/.deps/linux-7.4}"
LINUX_BLOBS_DIR="${LINUX_BLOBS_DIR:-$REPO_ROOT/.deps/guest-images}"
CHV_BIN="${CHV_BIN:-$(command -v cloud-hypervisor-static 2>/dev/null || echo $HOME/bin/cloud-hypervisor-static)}"

MODE=""
NUM_VMS=128
L2_VCPUS=2
L2_RAM="256M"
BATCH_SIZE=16
SAMPLE_SECS=5
SKIP_BUILD="${SKIP_BUILD:-0}"
USE_RUST_RUNNER="${USE_RUST_RUNNER:-0}"

usage() {
    cat >&2 <<EOF
Usage: $0 [--airlock | --kvm] [options]

Mode (default: 50% KVM + 50% Airlock mixed mode when neither flag is passed):
  (default)             Run 50% Airlock (odd IDs) + 50% KVM (even IDs) concurrently
  --airlock             Run L2 VMs via Ring-0 airlock.ko + vmm-io-host-cwasm --airlock
  --kvm                 Run L2 VMs via L1 KVM + cloud-hypervisor-static

Options:
  --num-vms N           Number of concurrent nested L2 VMs (default: 128)
  --vcpus N             vCPUs per nested L2 VM (default: 2)
  --ram SIZE            RAM per nested L2 VM, e.g. 256M (default: 256M)
  --batch-size N        Wave launch concurrency inside L1 (default: 16)
  --sample-secs N       Steady-state host CPU/memory sampling window in s (default: 5)
  --pcp-high-fraction N Kernel vm.percpu_pagelist_high_fraction for Airlock L1 (default: 4096; 0=kernel default)
  --skip-build          Skip kernel make, cargo build, and airlock.ko build (require prebuilt artifacts)
  -h, --help            Show this help message

Environment overrides:
  OUTER_VCPUS           Outer L1 CHV vCPU count (default: 128)
  OUTER_RAM             Outer L1 CHV RAM size (default: 128G)
  PCP_HIGH_FRACTION     Airlock L1 vm.percpu_pagelist_high_fraction (default: 4096)
  SKIP_BUILD            Set to 1 to skip kernel/cargo/kmod builds (same as --skip-build)
  USE_RUST_RUNNER       Set to 1 to use stage_airlock_guest run-many-nested instead of python3
  CHV_BIN               Path to cloud-hypervisor-static binary
  LINUX_SRC             Path to linux-stable source tree
  LINUX_BLOBS_DIR       Path to linux-blobs directory
EOF
}

require_pos_int() {
    case "$2" in
        ''|*[!0-9]*)
            echo "run-many-nested-vms: $1 must be a positive integer (got '$2')" >&2
            exit 2
            ;;
    esac
    if [ "$2" -lt 1 ]; then
        echo "run-many-nested-vms: $1 must be >= 1 (got '$2')" >&2
        exit 2
    fi
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --airlock)
            if [ -n "$MODE" ] && [ "$MODE" != "airlock" ]; then
                echo "run-many-nested-vms: cannot pass both --airlock and --kvm" >&2
                usage
                exit 2
            fi
            MODE="airlock"
            shift
            ;;
        --kvm)
            if [ -n "$MODE" ] && [ "$MODE" != "kvm" ]; then
                echo "run-many-nested-vms: cannot pass both --airlock and --kvm" >&2
                usage
                exit 2
            fi
            MODE="kvm"
            shift
            ;;
        --num-vms)
            [ "$#" -ge 2 ] || { usage; exit 2; }
            NUM_VMS="$2"
            shift 2
            ;;
        --num-vms=*)
            NUM_VMS="${1#--num-vms=}"
            shift
            ;;
        --vcpus)
            [ "$#" -ge 2 ] || { usage; exit 2; }
            L2_VCPUS="$2"
            shift 2
            ;;
        --vcpus=*)
            L2_VCPUS="${1#--vcpus=}"
            shift
            ;;
        --ram)
            [ "$#" -ge 2 ] || { usage; exit 2; }
            L2_RAM="$2"
            shift 2
            ;;
        --ram=*)
            L2_RAM="${1#--ram=}"
            shift
            ;;
        --batch-size)
            [ "$#" -ge 2 ] || { usage; exit 2; }
            BATCH_SIZE="$2"
            shift 2
            ;;
        --batch-size=*)
            BATCH_SIZE="${1#--batch-size=}"
            shift
            ;;
        --sample-secs)
            [ "$#" -ge 2 ] || { usage; exit 2; }
            SAMPLE_SECS="$2"
            shift 2
            ;;
        --sample-secs=*)
            SAMPLE_SECS="${1#--sample-secs=}"
            shift
            ;;
        --pcp-high-fraction)
            [ "$#" -ge 2 ] || { usage; exit 2; }
            PCP_HIGH_FRACTION="$2"
            shift 2
            ;;
        --pcp-high-fraction=*)
            PCP_HIGH_FRACTION="${1#--pcp-high-fraction=}"
            shift
            ;;
        --skip-build)
            SKIP_BUILD=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "run-many-nested-vms: unknown argument '$1'" >&2
            usage
            exit 2
            ;;
    esac
done

if [ -z "$MODE" ]; then
    MODE="mixed"
fi

case "$SKIP_BUILD" in
    1|true|TRUE|yes|YES) SKIP_BUILD=1 ;;
    *) SKIP_BUILD=0 ;;
esac

require_pos_int "--num-vms" "$NUM_VMS"
require_pos_int "--vcpus" "$L2_VCPUS"
require_pos_int "--batch-size" "$BATCH_SIZE"
require_pos_int "--sample-secs" "$SAMPLE_SECS"
require_pos_int "OUTER_VCPUS" "$OUTER_VCPUS"
case "$PCP_HIGH_FRACTION" in
    ''|*[!0-9]*)
        echo "run-many-nested-vms: --pcp-high-fraction must be 0 or an integer >= 8 (got '$PCP_HIGH_FRACTION')" >&2
        exit 2
        ;;
esac
if [ "$PCP_HIGH_FRACTION" -ne 0 ] && [ "$PCP_HIGH_FRACTION" -lt 8 ]; then
    echo "run-many-nested-vms: --pcp-high-fraction must be 0 or >= 8 (got '$PCP_HIGH_FRACTION')" >&2
    exit 2
fi

case "$L2_RAM" in
    ''|*[!0-9A-Za-z]*)
        echo "run-many-nested-vms: invalid --ram value '$L2_RAM'" >&2
        exit 2
        ;;
esac

if [ "$SKIP_BUILD" -eq 0 ] && [ ! -f "$LINUX_SRC/Makefile" ]; then
    echo "run-many-nested-vms: Linux source tree not found at '$LINUX_SRC'" >&2
    exit 1
fi
if [ -d "$LINUX_SRC" ]; then
    LINUX_SRC=$(CDPATH= cd -- "$LINUX_SRC" && pwd)
fi

if [ ! -d "$LINUX_BLOBS_DIR" ]; then
    echo "run-many-nested-vms: Linux blobs directory '$LINUX_BLOBS_DIR' not found" >&2
    exit 1
fi
LINUX_BLOBS_DIR=$(CDPATH= cd -- "$LINUX_BLOBS_DIR" && pwd)

if [ ! -x "$CHV_BIN" ]; then
    echo "run-many-nested-vms: cloud-hypervisor-static not executable at '$CHV_BIN'" >&2
    exit 1
fi

banner() {
    printf '\n================================================================================\n'
    printf '%s\n' "$1"
    printf '================================================================================\n'
}

mkdir -p "$RUNTIME_DIR"

L1_NR_CPUS="$OUTER_VCPUS"
if [ "$L1_NR_CPUS" -lt 128 ]; then
    L1_NR_CPUS=128
fi
if [ "$L1_NR_CPUS" -gt 512 ]; then
    L1_NR_CPUS=512
fi

KBUILD_DIR="$RUNTIME_DIR/kbuild-$MODE"
FRAG_CFG="$RUNTIME_DIR/fragment-$MODE.config"
mkdir -p "$KBUILD_DIR"

L1_KERNEL="$KBUILD_DIR/arch/x86/boot/bzImage"
AIRLOCK_OUT_DIR="$RUNTIME_DIR/airlock-out-$MODE"
AIRLOCK_KO="$AIRLOCK_OUT_DIR/airlock.ko"
if [ "$SKIP_BUILD" -eq 1 ]; then
    banner "[Step 1/4] Verifying prebuilt L1 kernel ($MODE, NR_CPUS=$L1_NR_CPUS) & host/guest binaries"
    if [ ! -f "$L1_KERNEL" ]; then
        echo "run-many-nested-vms: missing prebuilt L1 kernel '$L1_KERNEL'" >&2
        exit 1
    fi
    if [ "$MODE" = "airlock" ] || [ "$MODE" = "mixed" ]; then
        if [ ! -f "$AIRLOCK_KO" ] && [ -f "$RUNTIME_DIR/airlock-out/airlock.ko" ]; then
            AIRLOCK_KO="$RUNTIME_DIR/airlock-out/airlock.ko"
        fi
        for prebuilt_req in \
            "$HOST_TARGET_DIR/vmm-io-host-cwasm" \
            "$HOST_TARGET_DIR/vmm-io.cwasm" \
            "$HOST_TARGET_DIR/vmm-core-motor.cwasm" \
            "$AIRLOCK_KO"; do
            if [ ! -f "$prebuilt_req" ]; then
                echo "run-many-nested-vms: missing prebuilt Airlock artifact '$prebuilt_req'" >&2
                exit 1
            fi
        done
    fi
    if [ -x "$REPO_ROOT/target/x86_64-unknown-linux-musl/$VMM_PROFILE/stage_airlock_guest" ]; then
        STAGE_BIN="$REPO_ROOT/target/x86_64-unknown-linux-musl/$VMM_PROFILE/stage_airlock_guest"
    elif [ -x "$REPO_ROOT/target/$VMM_PROFILE/stage_airlock_guest" ]; then
        STAGE_BIN="$REPO_ROOT/target/$VMM_PROFILE/stage_airlock_guest"
    else
        echo "run-many-nested-vms: missing prebuilt stage_airlock_guest binary in '$REPO_ROOT/target/{x86_64-unknown-linux-musl/$VMM_PROFILE,$VMM_PROFILE}/stage_airlock_guest'" >&2
        exit 1
    fi
else
    if [ "$MODE" = "kvm" ] || [ "$MODE" = "mixed" ]; then
        cat > "$FRAG_CFG" <<EOF
CONFIG_NR_CPUS=$L1_NR_CPUS
CONFIG_KVM=y
CONFIG_KVM_AMD=y
CONFIG_KVM_INTEL=y
EOF
    else
        cat > "$FRAG_CFG" <<EOF
CONFIG_NR_CPUS=$L1_NR_CPUS
EOF
    fi

    STAMP_HASH=$(sha256sum \
        "$LINUX_SRC/arch/x86/configs/x86_64_defconfig" \
        "$LINUX_SRC/kernel/configs/kvm_guest.config" \
        "$REPO_ROOT/vmm-core-kmod/l1-guest.config" \
        "$FRAG_CFG" | sha256sum | awk '{print $1}')
    STAMP_FILE="$KBUILD_DIR/.config_stamp"

    banner "[Step 1/4] Preparing L1 kernel ($MODE, NR_CPUS=$L1_NR_CPUS) & host/guest binaries"
    if [ ! -f "$KBUILD_DIR/.config" ] || [ ! -f "$KBUILD_DIR/arch/x86/boot/bzImage" ] || [ "$(cat "$STAMP_FILE" 2>/dev/null || true)" != "$STAMP_HASH" ]; then
        echo "[many-nested-vms] Configuring L1 Linux kernel in $KBUILD_DIR ..."
        (
            cd "$LINUX_SRC"
            KCONFIG_CONFIG="$KBUILD_DIR/.config" \
                ./scripts/kconfig/merge_config.sh -m -O "$KBUILD_DIR" \
                "$LINUX_SRC/arch/x86/configs/x86_64_defconfig" \
                "$LINUX_SRC/kernel/configs/kvm_guest.config" \
                "$REPO_ROOT/vmm-core-kmod/l1-guest.config" \
                "$FRAG_CFG" >/dev/null
        )
        make -C "$LINUX_SRC" O="$KBUILD_DIR" olddefconfig >/dev/null
        echo "$STAMP_HASH" > "$STAMP_FILE"
    fi

    echo "[many-nested-vms] Building L1 bzImage in $KBUILD_DIR ..."
    make -C "$LINUX_SRC" O="$KBUILD_DIR" -j"$(nproc)" bzImage modules >/dev/null

    CARGO_PROFILE_FLAG=""
    AIRLOCK_DBG=0
    if [ "$VMM_PROFILE" = "release" ]; then
        CARGO_PROFILE_FLAG="--release"
    else
        AIRLOCK_DBG=1
    fi
    if [ "$MODE" = "airlock" ] || [ "$MODE" = "mixed" ]; then
        echo "[many-nested-vms] Building vmm-core-host + vmm-io-host (musl $VMM_PROFILE) ..."
        # shellcheck disable=SC2086
        cargo build $CARGO_PROFILE_FLAG --target=x86_64-unknown-linux-musl \
            --manifest-path "$REPO_ROOT/Cargo.toml" -p vmm-core-host -p vmm-io-host
        echo "[many-nested-vms] Building airlock.ko against $KBUILD_DIR ..."
        OUT_DIR="$AIRLOCK_OUT_DIR" AIRLOCK_RUST_DEBUG_CHECKS="${AIRLOCK_RUST_DEBUG_CHECKS:-$AIRLOCK_DBG}" \
            "$REPO_ROOT/vmm-core-kmod/build.sh" --kmod-only --kdir "$KBUILD_DIR"
    fi

    if [ -x "$REPO_ROOT/target/x86_64-unknown-linux-musl/$VMM_PROFILE/stage_airlock_guest" ]; then
        STAGE_BIN="$REPO_ROOT/target/x86_64-unknown-linux-musl/$VMM_PROFILE/stage_airlock_guest"
    else
        # shellcheck disable=SC2086
        cargo build $CARGO_PROFILE_FLAG --manifest-path "$REPO_ROOT/Cargo.toml" -p vmm-tests --bin stage_airlock_guest
        STAGE_BIN="$REPO_ROOT/target/$VMM_PROFILE/stage_airlock_guest"
    fi
fi

banner "[Step 2/4] Packing L1 initramfs overlay ($MODE, num_vms=$NUM_VMS, vcpus=$L2_VCPUS, ram=$L2_RAM)"
STAGE_DIR="$RUNTIME_DIR/stage-$MODE"
rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR"

cat > "$STAGE_DIR/init" <<EOF
#!/bin/sh
set -e
NUM_VMS=$NUM_VMS
BATCH_SIZE=$BATCH_SIZE
L2_VCPUS=$L2_VCPUS
L2_RAM="$L2_RAM"
MODE="$MODE"
PCP_HIGH_FRACTION=$PCP_HIGH_FRACTION
EOF

cat >> "$STAGE_DIR/init" <<'INITEOF'
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mkdir -p /dev/pts /tmp
mount -t devpts devpts /dev/pts 2>/dev/null || true
mount -t tmpfs tmpfs /tmp
dmesg -n 4 2>/dev/null || true
ulimit -n 65536 2>/dev/null || ulimit -n 16384 2>/dev/null || true
if [ -c /dev/ttyS0 ]; then
    exec < /dev/ttyS0 > /dev/ttyS0 2>&1
fi

abort_with_diag() {
    echo "L1_ABORT reason=$1"
    dmesg | tail -n 30 || true
    poweroff -f
}

read_up_ms() {
    read _up _ < /proc/uptime
    _s=${_up%.*}
    _c=${_up#*.}
    case "$_c" in
        0?) _c=${_c#0} ;;
    esac
    [ -n "$_c" ] || _c=0
    eval "$1=\$(( (_s * 1000) + (_c * 10) ))"
}

vm_kind_for_idx() {
    if [ "$MODE" = "airlock" ]; then
        printf 'airlock'
    elif [ "$MODE" = "kvm" ]; then
        printf 'kvm'
    elif [ $(($1 % 2)) -eq 1 ]; then
        printf 'airlock'
    else
        printf 'kvm'
    fi
}

l1_split_snapshot() {
    prefix="$1"
    want_mem="$2"
    {
        printf 'UPTIME '
        cat /proc/uptime
        printf 'CPU '
        grep '^cpu ' /proc/stat
        if [ "$want_mem" = "1" ]; then
            awk '/^(MemTotal|MemAvailable|AnonPages|Shmem|Slab|SUnreclaim|PageTables):/ {print "MEM", $1, $2}' /proc/meminfo
            tmp_kb=$(du -sk /tmp 2>/dev/null | awk '{print $1}')
            printf 'TMPKB %s\n' "${tmp_kb:-0}"
            if [ -r /sys/module/airlock/parameters/linmem_committed_kib ]; then
                printf 'LMEM %s\n' "$(cat /sys/module/airlock/parameters/linmem_committed_kib 2>/dev/null || echo 0)"
            else
                printf 'LMEM 0\n'
            fi
        fi
        ls -1 /proc
    } | awk -v pfx="$prefix" -v want_mem="$want_mem" -v vmlist="/tmp/vm_list.txt" '
        function parse_stat_ticks_comm(line,   pos, k, tmp, rest, op, f, n) {
            op = index(line, "(")
            pos = 0
            tmp = line
            while ((k = index(tmp, ")")) > 0) {
                pos += k
                tmp = substr(tmp, k + 1)
            }
            if (op == 0 || pos <= op) return 0
            st_comm = substr(line, op + 1, pos - op - 1)
            rest = substr(line, pos + 2)
            n = split(rest, f)
            if (n < 18) return 0
            st_ppid = f[2] + 0
            st_ticks = f[12] + f[13]
            st_threads = f[18] + 0
            return 1
        }
        $1 == "UPTIME" {
            split($2, u, ".")
            cs = (length(u) >= 2) ? u[2] : "0"
            sub(/^0/, "", cs)
            if (cs == "") cs = 0
            up_ms = (u[1] + 0) * 1000 + (cs + 0) * 10
            next
        }
        $1 == "CPU" {
            # Input line is: "CPU cpu <user> <nice> <system> <idle> <iowait> <irq> <softirq> <steal> ..."
            tot = 0
            for (j = 3; j <= 10 && j <= NF; j++) tot += $j
            idle = ((6 <= NF) ? $6 : 0) + ((7 <= NF) ? $7 : 0)
            l1_total = tot
            l1_busy = tot - idle
            next
        }
        $1 == "MEM" {
            k = $2; sub(":", "", k)
            mem[k] = $3 + 0
            next
        }
        $1 == "TMPKB" { tmp_kb = $2 + 0; next }
        $1 == "LMEM" { lmem_kb = $2 + 0; next }
        /^[0-9]+$/ {
            pids[$1] = 1
            next
        }
        END {
            air_u_ticks = 0; air_u_threads = 0; air_cnt = 0
            kvm_ticks = 0; kvm_threads = 0; kvm_cnt = 0
            air_u_pss = 0; air_u_rss = 0; air_u_ahp = 0
            kvm_pss = 0; kvm_rss = 0; kvm_ahp = 0
            while ((getline vl < vmlist) > 0) {
                if (split(vl, vp) < 3) continue
                kind = vp[2]; pid = vp[3]
                if (kind == "airlock") air_cnt++
                else if (kind == "kvm") kvm_cnt++
                sp = "/proc/" pid "/stat"
                if ((getline sline < sp) > 0) {
                    if (parse_stat_ticks_comm(sline)) {
                        if (kind == "airlock") {
                            air_u_ticks += st_ticks
                            air_u_threads += st_threads
                        } else if (kind == "kvm") {
                            kvm_ticks += st_ticks
                            kvm_threads += st_threads
                        }
                    }
                }
                close(sp)
                if (want_mem == 1) {
                    rp = "/proc/" pid "/smaps_rollup"
                    pss = 0; rss = 0; ahp = 0
                    while ((getline rline < rp) > 0) {
                        split(rline, rf)
                        if (rf[1] == "Pss:") pss = rf[2] + 0
                        else if (rf[1] == "Rss:") rss = rf[2] + 0
                        else if (rf[1] == "AnonHugePages:") ahp = rf[2] + 0
                    }
                    close(rp)
                    if (kind == "airlock") {
                        air_u_pss += pss; air_u_rss += rss; air_u_ahp += ahp
                    } else if (kind == "kvm") {
                        kvm_pss += pss; kvm_rss += rss; kvm_ahp += ahp
                    }
                }
            }
            close(vmlist)

            air_k_ticks = 0; air_k_threads = 0
            for (p in pids) {
                sp = "/proc/" p "/stat"
                if ((getline sline < sp) > 0) {
                    if (parse_stat_ticks_comm(sline)) {
                        if (st_ppid == 2 && st_comm ~ /^airlock-/) {
                            air_k_ticks += st_ticks
                            air_k_threads++
                        }
                    }
                }
                close(sp)
            }

            printf "%s_UP_MS=%.0f\n", pfx, up_ms
            printf "%s_L1_BUSY=%.0f\n", pfx, l1_busy
            printf "%s_L1_TOTAL=%.0f\n", pfx, l1_total
            printf "%s_AIR_CNT=%.0f\n", pfx, air_cnt
            printf "%s_AIR_U_TICKS=%.0f\n", pfx, air_u_ticks
            printf "%s_AIR_K_TICKS=%.0f\n", pfx, air_k_ticks
            printf "%s_AIR_TICKS=%.0f\n", pfx, (air_u_ticks + air_k_ticks)
            printf "%s_AIR_U_THR=%.0f\n", pfx, air_u_threads
            printf "%s_AIR_K_THR=%.0f\n", pfx, air_k_threads
            printf "%s_KVM_CNT=%.0f\n", pfx, kvm_cnt
            printf "%s_KVM_TICKS=%.0f\n", pfx, kvm_ticks
            printf "%s_KVM_THR=%.0f\n", pfx, kvm_threads
            if (want_mem == 1) {
                printf "%s_MEM_TOTAL=%.0f\n", pfx, mem["MemTotal"] + 0
                printf "%s_MEM_AVAIL=%.0f\n", pfx, mem["MemAvailable"] + 0
                printf "%s_ANON=%.0f\n", pfx, mem["AnonPages"] + 0
                printf "%s_SHMEM=%.0f\n", pfx, mem["Shmem"] + 0
                printf "%s_TMP=%.0f\n", pfx, tmp_kb + 0
                printf "%s_LMEM=%.0f\n", pfx, lmem_kb + 0
                printf "%s_AIR_U_PSS=%.0f\n", pfx, air_u_pss
                printf "%s_AIR_U_RSS=%.0f\n", pfx, air_u_rss
                printf "%s_AIR_U_AHP=%.0f\n", pfx, air_u_ahp
                printf "%s_KVM_PSS=%.0f\n", pfx, kvm_pss
                printf "%s_KVM_RSS=%.0f\n", pfx, kvm_rss
                printf "%s_KVM_AHP=%.0f\n", pfx, kvm_ahp
            }
        }
    ' > "/tmp/snap_${prefix}.env"
    . "/tmp/snap_${prefix}.env"
}

emit_timing_split() {
    phase="$1"
    awk -v phase="$phase" -v num_vms="$NUM_VMS" '
        function read1(path,   v, r) {
            r = getline v < path
            close(path)
            return (r > 0) ? v : ""
        }
        function sort_arr(arr, n,   i, j, key) {
            for (i = 2; i <= n; i++) {
                key = arr[i]
                j = i - 1
                while (j >= 1 && arr[j] > key) {
                    arr[j + 1] = arr[j]
                    j--
                }
                arr[j + 1] = key
            }
        }
        function median(arr, n,   m) {
            if (n <= 0) return 0
            if (n % 2 == 1) return arr[(n + 1) / 2]
            m = n / 2
            return (arr[m] + arr[m + 1]) / 2.0
        }
        function p95(arr, n,   idx) {
            if (n <= 0) return 0
            idx = int(0.95 * n + 0.999999)
            if (idx < 1) idx = 1
            if (idx > n) idx = n
            return arr[idx]
        }
        function emit_boot(kind,   i, n, ok, sum_b, sum_a, min_s, max_e, b_arr, a_arr, k, bm, bp, bx, bmean, am, ax, wall) {
            n = 0; ok = 0; sum_b = 0; sum_a = 0
            min_s = -1; max_e = 0
            for (i = 1; i <= num_vms; i++) {
                if (kind != "all" && v_kind[i] != kind) continue
                n++
                if (v_tl[i] != "" && v_tb[i] != "") {
                    ok++
                    dt = v_tb[i] - v_tl[i]
                    if (dt < 0) dt = 0
                    b_arr[ok] = dt
                    sum_b += dt
                    if (min_s < 0 || v_tl[i] < min_s) min_s = v_tl[i]
                    if (v_tb[i] > max_e) max_e = v_tb[i]
                }
                if (v_tl[i] != "" && v_ta[i] != "") {
                    k++
                    da = v_ta[i] - v_tl[i]
                    if (da < 0) da = 0
                    a_arr[k] = da
                    sum_a += da
                    if (v_ta[i] > max_e) max_e = v_ta[i]
                }
            }
            sort_arr(b_arr, ok)
            sort_arr(a_arr, k)
            bm = median(b_arr, ok)
            bp = p95(b_arr, ok)
            bx = (ok > 0) ? b_arr[ok] : 0
            bmean = (ok > 0) ? (sum_b / ok) : 0
            am = median(a_arr, k)
            ax = (k > 0) ? a_arr[k] : 0
            wall = (min_s >= 0 && max_e >= min_s) ? (max_e - min_s) : 0
            printf "L1_SPLIT_BOOT kind=%s count=%.0f ok=%.0f boot_med_ms=%.1f boot_p95_ms=%.1f boot_max_ms=%.0f boot_mean_ms=%.1f alive_med_ms=%.1f alive_max_ms=%.0f wall_ms=%.0f\n",
                   kind, n, ok, bm, bp, bx, bmean, am, ax, wall
        }
        function emit_shut(kind,   i, n, ok, k, sum_s, min_s, max_e, s_arr, ds, sm, sp, sx, smean, wall) {
            n = 0; ok = 0; k = 0; sum_s = 0
            min_s = -1; max_e = 0
            for (i = 1; i <= num_vms; i++) {
                if (kind != "all" && v_kind[i] != kind) continue
                n++
                if (v_rc[i] == "0") ok++
                if (v_sr[i] != "" && v_sd[i] != "") {
                    k++
                    ds = v_sd[i] - v_sr[i]
                    if (ds < 0) ds = 0
                    s_arr[k] = ds
                    sum_s += ds
                    if (min_s < 0 || v_sr[i] < min_s) min_s = v_sr[i]
                    if (v_sd[i] > max_e) max_e = v_sd[i]
                }
            }
            sort_arr(s_arr, k)
            sm = median(s_arr, k)
            sp = p95(s_arr, k)
            sx = (k > 0) ? s_arr[k] : 0
            smean = (k > 0) ? (sum_s / k) : 0
            wall = (min_s >= 0 && max_e >= min_s) ? (max_e - min_s) : 0
            printf "L1_SPLIT_SHUTDOWN kind=%s ok=%.0f total=%.0f shut_med_ms=%.1f shut_p95_ms=%.1f shut_max_ms=%.0f shut_mean_ms=%.1f wall_ms=%.0f\n",
                   kind, ok, n, sm, sp, sx, smean, wall
        }
        BEGIN {
            for (i = 1; i <= num_vms; i++) {
                v_kind[i] = read1("/tmp/vm" i ".kind")
                if (phase == "boot") {
                    tl = read1("/tmp/vm" i ".t_launch")
                    tb = read1("/tmp/vm" i ".t_boot")
                    ta = read1("/tmp/vm" i ".t_alive")
                    v_tl[i] = (tl != "") ? (tl + 0) : ""
                    v_tb[i] = (tb != "") ? (tb + 0) : ""
                    v_ta[i] = (ta != "") ? (ta + 0) : ""
                } else {
                    sr = read1("/tmp/vm" i ".t_shut_req")
                    sd = read1("/tmp/vm" i ".t_shut_done")
                    rc = read1("/tmp/vm" i ".rc")
                    v_sr[i] = (sr != "") ? (sr + 0) : ""
                    v_sd[i] = (sd != "") ? (sd + 0) : ""
                    v_rc[i] = rc
                }
            }
            if (phase == "boot") {
                emit_boot("airlock")
                emit_boot("kvm")
                emit_boot("all")
            } else {
                emit_shut("airlock")
                emit_shut("kvm")
                emit_shut("all")
            }
            exit 0
        }
    '
}

emit_l1_steady_and_mem() {
    wall_ms=$((S1_UP_MS - S0_UP_MS))
    [ "$wall_ms" -gt 0 ] || wall_ms=1
    air_u_ticks=$((S1_AIR_U_TICKS - S0_AIR_U_TICKS))
    air_k_ticks=$((S1_AIR_K_TICKS - S0_AIR_K_TICKS))
    air_ticks=$((air_u_ticks + air_k_ticks))
    kvm_ticks=$((S1_KVM_TICKS - S0_KVM_TICKS))
    l1_busy=$((S1_L1_BUSY - S0_L1_BUSY))
    l1_total=$((S1_L1_TOTAL - S0_L1_TOTAL))
    [ "$air_u_ticks" -ge 0 ] || air_u_ticks=0
    [ "$air_k_ticks" -ge 0 ] || air_k_ticks=0
    [ "$air_ticks" -ge 0 ] || air_ticks=0
    [ "$kvm_ticks" -ge 0 ] || kvm_ticks=0
    [ "$l1_busy" -ge 0 ] || l1_busy=0
    [ "$l1_total" -ge 0 ] || l1_total=0

    awk -v wall_ms="$wall_ms" \
        -v ac="$S1_AIR_CNT" -v at="$air_ticks" -v aut="$air_u_ticks" -v akt="$air_k_ticks" \
        -v kc="$S1_KVM_CNT" -v kt="$kvm_ticks" \
        -v bt="$l1_busy" -v tt="$l1_total" '
        BEGIN {
            ap = (at * 1000.0) / wall_ms
            avp = (ac > 0) ? (ap / ac) : 0
            kp = (kt * 1000.0) / wall_ms
            kvp = (kc > 0) ? (kp / kc) : 0
            lp = (bt * 1000.0) / wall_ms
            printf "L1_SPLIT_STEADY wall_ms=%.0f airlock_count=%.0f airlock_ticks=%.0f airlock_user_ticks=%.0f airlock_kthread_ticks=%.0f airlock_pct_1core=%.2f airlock_per_vm_pct=%.3f kvm_count=%.0f kvm_ticks=%.0f kvm_pct_1core=%.2f kvm_per_vm_pct=%.3f l1_busy_ticks=%.0f l1_total_ticks=%.0f l1_busy_pct_1core=%.2f\n",
                   wall_ms, ac, at, aut, akt, ap, avp, kc, kt, kp, kvp, bt, tt, lp
            exit 0
        }'

    tmp_delta=$((S1_TMP - TMP_BASE_KB))
    [ "$tmp_delta" -ge 0 ] || tmp_delta=0
    if [ "$S1_AIR_CNT" -gt 0 ] || [ "$S1_LMEM" -gt 0 ]; then
        air_shmem=$((S1_SHMEM - SHMEM_BASE_KB - tmp_delta))
        [ "$air_shmem" -ge 0 ] || air_shmem=0
    else
        air_shmem=0
    fi
    air_est=$((S1_AIR_U_PSS + air_shmem + S1_LMEM))
    mem_used_now=$((S1_MEM_TOTAL - S1_MEM_AVAIL))

    printf 'L1_SPLIT_MEM shmem_base_kb=%s shmem_now_kb=%s tmp_base_kb=%s tmp_now_kb=%s mem_used_base_kb=%s mem_used_now_kb=%s linmem_kb=%s anon_pages_kb=%s airlock_count=%s airlock_user_pss_kb=%s airlock_user_rss_kb=%s airlock_user_anon_huge_kb=%s airlock_user_threads=%s airlock_kthreads=%s airlock_shmem_kb=%s airlock_est_mem_kb=%s kvm_count=%s kvm_pss_kb=%s kvm_rss_kb=%s kvm_anon_huge_kb=%s kvm_threads=%s\n' \
        "$SHMEM_BASE_KB" "$S1_SHMEM" "$TMP_BASE_KB" "$S1_TMP" \
        "$MEM_USED_BASE_KB" "$mem_used_now" "$S1_LMEM" "$S1_ANON" \
        "$S1_AIR_CNT" "$S1_AIR_U_PSS" "$S1_AIR_U_RSS" "$S1_AIR_U_AHP" \
        "$S1_AIR_U_THR" "$S1_AIR_K_THR" "$air_shmem" "$air_est" \
        "$S1_KVM_CNT" "$S1_KVM_PSS" "$S1_KVM_RSS" "$S1_KVM_AHP" "$S1_KVM_THR"
}

if [ "$MODE" = "airlock" ] || [ "$MODE" = "mixed" ]; then
    [ -w /sys/kernel/mm/transparent_hugepage/shmem_enabled ] && echo within_size > /sys/kernel/mm/transparent_hugepage/shmem_enabled || true
    if [ "$PCP_HIGH_FRACTION" -gt 0 ]; then
        [ -w /proc/sys/vm/percpu_pagelist_high_fraction ] && echo "$PCP_HIGH_FRACTION" > /proc/sys/vm/percpu_pagelist_high_fraction || true
    fi
    insmod /opt/many/airlock.ko
    arb_line=$(dmesg | grep -E 'airlock: loaded .*' | tail -n 1 || true)
    arb_active=0
    case "$arb_line" in
        *"x86/virt arbiter active"*) arb_active=1 ;;
    esac
    echo "L1_ARBITER active=$arb_active line=\"$arb_line\""
    if [ "$MODE" = "mixed" ] && [ "$arb_active" != "1" ]; then
        abort_with_diag "missing_x86_virt_arbiter"
    fi
fi
if [ "$MODE" = "kvm" ] || [ "$MODE" = "mixed" ]; then
    if [ ! -e /dev/kvm ]; then
        echo "L1_ERROR missing /dev/kvm in $MODE mode"
        poweroff -f
    fi
fi

MEM_TOTAL_KB=$(awk '/^MemTotal:/ {print $2; exit}' /proc/meminfo)
MEM_AVAIL_BASE_KB=$(awk '/^MemAvailable:/ {print $2; exit}' /proc/meminfo)
MEM_USED_BASE_KB=$((MEM_TOTAL_KB - MEM_AVAIL_BASE_KB))
SHMEM_BASE_KB=$(awk '/^Shmem:/ {print $2; exit}' /proc/meminfo)
TMP_BASE_KB=$(du -sk /tmp 2>/dev/null | awk '{print $1}')
[ -n "$SHMEM_BASE_KB" ] || SHMEM_BASE_KB=0
[ -n "$TMP_BASE_KB" ] || TMP_BASE_KB=0
echo "L1_READY cpus=$(nproc) mem_total_kb=$MEM_TOTAL_KB shmem_base_kb=$SHMEM_BASE_KB tmp_base_kb=$TMP_BASE_KB mem_used_base_kb=$MEM_USED_BASE_KB"

launch_vm() {
    i="$1"
    kind="$2"
    fifo="/tmp/vm${i}.in"
    out="/tmp/vm${i}.out"
    rcfile="/tmp/vm${i}.rc"
    pidfile="/tmp/vm${i}.pid"
    rm -f "$fifo" "$rcfile" "$pidfile" "${pidfile}.sh" "/tmp/vm${i}.t_boot" "/tmp/vm${i}.t_alive" "/tmp/vm${i}.t_shut_req" "/tmp/vm${i}.t_shut_done"
    mkfifo "$fifo"
    : > "$out"
    printf '%s\n' "$kind" > "/tmp/vm${i}.kind"
    read_up_ms _tl
    printf '%s\n' "$_tl" > "/tmp/vm${i}.t_launch"
    if [ "$kind" = "airlock" ]; then
        cat > "/tmp/vm${i}.toml" <<TOML
log_file = "/tmp/vmm-l2-${i}.log"
log_level = "warn"
kernel = "/opt/many/bzImage"
initramfs = "/opt/many/initramfs.cpio.gz"
cmd_line = "console=ttyS0 rdinit=/init quiet"
num_cpus = ${L2_VCPUS}
mem_size = "${L2_RAM}"
blk = []
TOML
        (
            exec 3<>"$fifo"
            exec < "$fifo" > "$out" 2>&1
            set +e
            script -q -c "printf '%s\n' \$\$ > '${pidfile}.sh.tmp'; mv '${pidfile}.sh.tmp' '${pidfile}.sh'; /opt/many/vmm-io-host-cwasm --airlock -c '/tmp/vm${i}.toml'; rc=\$?; printf '%s\n' \"\$rc\" > '${rcfile}.tmp'; mv '${rcfile}.tmp' '$rcfile'" /dev/null
            s_rc=$?
            if [ ! -f "$rcfile" ]; then
                printf '%s\n' "$s_rc" > "${rcfile}.tmp"
                mv "${rcfile}.tmp" "$rcfile"
            fi
        ) &
    else
        (
            exec 3<>"$fifo"
            exec < "$fifo" > "$out" 2>&1
            set +e
            script -q -c "printf '%s\n' \$\$ > '${pidfile}.sh.tmp'; mv '${pidfile}.sh.tmp' '${pidfile}.sh'; /opt/many/cloud-hypervisor-static --cpus boot=${L2_VCPUS} --memory size=${L2_RAM},thp=on --console off --serial tty --kernel /opt/many/bzImage --initramfs /opt/many/initramfs.cpio.gz --cmdline 'console=ttyS0 rdinit=/init quiet'; rc=\$?; printf '%s\n' \"\$rc\" > '${rcfile}.tmp'; mv '${rcfile}.tmp' '$rcfile'" /dev/null
            s_rc=$?
            if [ ! -f "$rcfile" ]; then
                printf '%s\n' "$s_rc" > "${rcfile}.tmp"
                mv "${rcfile}.tmp" "$rcfile"
            fi
        ) &
    fi
}

: > /tmp/vm_list.txt
l1_split_snapshot B0 0

wave_start=1
while [ "$wave_start" -le "$NUM_VMS" ]; do
    wave_end=$((wave_start + BATCH_SIZE - 1))
    if [ "$wave_end" -gt "$NUM_VMS" ]; then
        wave_end="$NUM_VMS"
    fi

    i="$wave_start"
    while [ "$i" -le "$wave_end" ]; do
        k=$(vm_kind_for_idx "$i")
        launch_vm "$i" "$k"
        i=$((i + 1))
    done

    ticks=0
    while true; do
        pending=0
        i="$wave_start"
        while [ "$i" -le "$wave_end" ]; do
            if [ ! -f "/tmp/vm${i}.t_boot" ]; then
                out="/tmp/vm${i}.out"
                rcfile="/tmp/vm${i}.rc"
                if grep -Fq "BusyBox initramfs booted successfully" "$out" 2>/dev/null; then
                    read_up_ms _tb
                    printf '%s\n' "$_tb" > "/tmp/vm${i}.t_boot"
                elif [ -f "$rcfile" ]; then
                    rc_val=$(cat "$rcfile" 2>/dev/null || echo "?")
                    k_val=$(cat "/tmp/vm${i}.kind" 2>/dev/null || echo "?")
                    echo "L2_EARLY_EXIT vm=$i kind=$k_val rc=$rc_val"
                    tail -n 30 "$out" 2>/dev/null || true
                    tail -n 30 "/tmp/vmm-l2-${i}.log" 2>/dev/null || true
                    abort_with_diag "early_exit_vm_$i"
                else
                    pending=1
                fi
            fi
            i=$((i + 1))
        done
        if [ "$pending" = "0" ]; then
            break
        fi
        ticks=$((ticks + 1))
        if [ "$ticks" -ge 2400 ]; then
            echo "L2_BOOT_TIMEOUT wave=$wave_start-$wave_end"
            i="$wave_start"
            while [ "$i" -le "$wave_end" ]; do
                if [ ! -f "/tmp/vm${i}.t_boot" ]; then
                    echo "--- stuck vm $i ($(cat /tmp/vm${i}.kind 2>/dev/null || echo '?')) ---"
                    tail -n 20 "/tmp/vm${i}.out" 2>/dev/null || true
                    tail -n 20 "/tmp/vmm-l2-${i}.log" 2>/dev/null || true
                fi
                i=$((i + 1))
            done
            abort_with_diag "wave_boot_timeout"
        fi
        usleep 50000
    done

    echo "WAVE_READY done=$wave_end/$NUM_VMS"
    wave_start=$((wave_end + 1))
done

resolve_vm_pids() {
    ls -1 /proc | awk -v num_vms="$NUM_VMS" '
        function get_ppid_comm(line,   pos, k, tmp, rest, op, f, n) {
            op = index(line, "(")
            pos = 0; tmp = line
            while ((k = index(tmp, ")")) > 0) {
                pos += k; tmp = substr(tmp, k + 1)
            }
            if (op == 0 || pos <= op) return 0
            g_comm = substr(line, op + 1, pos - op - 1)
            rest = substr(line, pos + 2)
            n = split(rest, f)
            if (n < 2) return 0
            g_ppid = f[2] + 0
            return 1
        }
        /^[0-9]+$/ {
            sp = "/proc/" $1 "/stat"
            if ((getline sline < sp) > 0) {
                if (get_ppid_comm(sline)) {
                    child_of[g_ppid] = $1
                    if (g_comm ~ /^cloud-hyperviso/) chv_of[g_ppid] = $1
                    if (g_comm ~ /^vmm-io-host-cwa/) air_of[g_ppid] = $1
                }
            }
            close(sp)
        }
        END {
            for (i = 1; i <= num_vms; i++) {
                kf = "/tmp/vm" i ".kind"
                r = getline knd < kf
                close(kf)
                if (r <= 0) continue
                pf = "/tmp/vm" i ".pid"
                if ((getline cur < pf) > 0) { close(pf); continue }
                close(pf)
                sf = "/tmp/vm" i ".pid.sh"
                if ((getline spid < sf) > 0) {
                    close(sf)
                    if (knd == "kvm")
                        cpid = (spid in chv_of) ? chv_of[spid] : child_of[spid]
                    else
                        cpid = (spid in air_of) ? air_of[spid] : child_of[spid]
                    if (cpid != "") {
                        printf "%s\n", cpid > pf
                        close(pf)
                    }
                } else {
                    close(sf)
                }
            }
        }
    '
}
resolve_vm_pids

i=1
while [ "$i" -le "$NUM_VMS" ]; do
    pid=$(cat "/tmp/vm${i}.pid" 2>/dev/null || true)
    if [ -z "$pid" ] || ! kill -0 "$pid" 2>/dev/null || [ -f "/tmp/vm${i}.rc" ]; then
        echo "L2_LIVENESS_FAILED vm=$i reason=not_running"
        tail -n 30 "/tmp/vm${i}.out" 2>/dev/null || true
        tail -n 30 "/tmp/vmm-l2-${i}.log" 2>/dev/null || true
        abort_with_diag "pre_ping_dead_vm_$i"
    fi
    printf 'echo "ALIVE_VM_%d_CPUS=$(nproc)"\n' "$i" > "/tmp/vm${i}.in"
    i=$((i + 1))
done

ticks=0
while true; do
    missing=0
    i=1
    while [ "$i" -le "$NUM_VMS" ]; do
        if [ ! -f "/tmp/vm${i}.t_alive" ]; then
            if grep -Fq "ALIVE_VM_${i}_CPUS=${L2_VCPUS}" "/tmp/vm${i}.out" 2>/dev/null; then
                read_up_ms _ta
                printf '%s\n' "$_ta" > "/tmp/vm${i}.t_alive"
            elif [ -f "/tmp/vm${i}.rc" ]; then
                echo "L2_LIVENESS_FAILED vm=$i reason=exited_during_ping"
                tail -n 30 "/tmp/vm${i}.out" 2>/dev/null || true
                abort_with_diag "ping_exited_vm_$i"
            else
                missing=1
            fi
        fi
        i=$((i + 1))
    done
    if [ "$missing" = "0" ]; then
        break
    fi
    ticks=$((ticks + 1))
    if [ "$ticks" -ge 1200 ]; then
        echo "L2_LIVENESS_FAILED reason=ping_timeout"
        i=1
        while [ "$i" -le "$NUM_VMS" ]; do
            if [ ! -f "/tmp/vm${i}.t_alive" ]; then
                echo "--- unresponsive vm $i ---"
                tail -n 20 "/tmp/vm${i}.out" 2>/dev/null || true
            fi
            i=$((i + 1))
        done
        abort_with_diag "ping_timeout"
    fi
    usleep 50000
done

: > /tmp/vm_list.txt
i=1
while [ "$i" -le "$NUM_VMS" ]; do
    pid=$(cat "/tmp/vm${i}.pid" 2>/dev/null || true)
    if [ -z "$pid" ] || ! kill -0 "$pid" 2>/dev/null; then
        echo "L2_LIVENESS_FAILED vm=$i reason=died_after_ping"
        abort_with_diag "post_ping_dead_vm_$i"
    fi
    kind=$(cat "/tmp/vm${i}.kind")
    printf '%s %s %s\n' "$i" "$kind" "$pid" >> /tmp/vm_list.txt
    i=$((i + 1))
done

l1_split_snapshot B1 0
boot_wall_ms=$((B1_UP_MS - B0_UP_MS))
[ "$boot_wall_ms" -gt 0 ] || boot_wall_ms=1
echo "L1_BOOT_CPU wall_ms=$boot_wall_ms airlock_ticks=$((B1_AIR_TICKS - B0_AIR_TICKS)) airlock_user_ticks=$((B1_AIR_U_TICKS - B0_AIR_U_TICKS)) airlock_kthread_ticks=$((B1_AIR_K_TICKS - B0_AIR_K_TICKS)) kvm_ticks=$((B1_KVM_TICKS - B0_KVM_TICKS)) l1_busy_ticks=$((B1_L1_BUSY - B0_L1_BUSY)) l1_total_ticks=$((B1_L1_TOTAL - B0_L1_TOTAL))"
emit_timing_split boot

awk '/^(MemTotal|MemAvailable|AnonPages|Shmem|Slab|SUnreclaim|PageTables):/ {
    k = $1; sub(":", "", k); out = out " " k "=" $2 "kB"
} END { print "L1_MEMINFO" out }' /proc/meminfo

if [ -r /sys/module/airlock/parameters/stage2_faults_2m ]; then
    f2m=$(cat /sys/module/airlock/parameters/stage2_faults_2m 2>/dev/null || echo '?')
    f4k=$(cat /sys/module/airlock/parameters/stage2_faults_4k 2>/dev/null || echo '?')
    chits=""
    cmiss=""
    lmem=""
    if [ -r /sys/module/airlock/parameters/cwasm_cache_hits ]; then
        chits=" cwasm_cache_hits=$(cat /sys/module/airlock/parameters/cwasm_cache_hits 2>/dev/null || echo '?')"
        cmiss=" cwasm_cache_misses=$(cat /sys/module/airlock/parameters/cwasm_cache_misses 2>/dev/null || echo '?')"
    fi
    if [ -r /sys/module/airlock/parameters/linmem_committed_kib ]; then
        lmem=" linmem_committed_kib=$(cat /sys/module/airlock/parameters/linmem_committed_kib 2>/dev/null || echo '?')"
    fi
    shm_en=$(cat /sys/kernel/mm/transparent_hugepage/shmem_enabled 2>/dev/null | tr -d '\n' || echo '?')
    pcp_hf=$(cat /proc/sys/vm/percpu_pagelist_high_fraction 2>/dev/null | tr -d '\n' || echo '?')
    echo "L1_AIRLOCK_STATS stage2_faults_2m=$f2m stage2_faults_4k=$f4k${chits}${cmiss}${lmem} shmem_enabled=$shm_en pcp_high_fraction=$pcp_hf"
fi

echo "MANY_VMS_ALL_ALIVE mode=$MODE count=$NUM_VMS vcpus=$L2_VCPUS ram=$L2_RAM"

while IFS= read -r line; do
    line=$(printf '%s' "$line" | tr -d '\r')
    case "$line" in
        SAMPLE_START)
            l1_split_snapshot S0 0
            echo "L1_SAMPLE_STARTED"
            ;;
        SAMPLE_END)
            l1_split_snapshot S1 1
            emit_l1_steady_and_mem
            ;;
        SHUTDOWN_ALL)
            break
            ;;
    esac
done

i=1
while [ "$i" -le "$NUM_VMS" ]; do
    if [ ! -f "/tmp/vm${i}.rc" ]; then
        pid=$(cat "/tmp/vm${i}.pid" 2>/dev/null || true)
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            read_up_ms _tsr
            printf '%s\n' "$_tsr" > "/tmp/vm${i}.t_shut_req"
            printf 'poweroff -f\n' > "/tmp/vm${i}.in"
        fi
    fi
    i=$((i + 1))
done

ticks=0
while true; do
    alive=0
    i=1
    while [ "$i" -le "$NUM_VMS" ]; do
        if [ ! -f "/tmp/vm${i}.t_shut_done" ]; then
            if [ -f "/tmp/vm${i}.rc" ]; then
                read_up_ms _tsd
                printf '%s\n' "$_tsd" > "/tmp/vm${i}.t_shut_done"
            else
                alive=1
            fi
        fi
        i=$((i + 1))
    done
    if [ "$alive" = "0" ]; then
        break
    fi
    ticks=$((ticks + 1))
    if [ "$ticks" -ge 1800 ]; then
        echo "L2_SHUTDOWN_TIMEOUT forcing remaining processes"
        i=1
        while [ "$i" -le "$NUM_VMS" ]; do
            if [ ! -f "/tmp/vm${i}.rc" ]; then
                pid=$(cat "/tmp/vm${i}.pid" 2>/dev/null || true)
                echo "L2_STILL_ALIVE vm=$i pid=$pid"
                if [ -n "$pid" ]; then
                    pkill -9 -P "$pid" 2>/dev/null || true
                    kill -9 "$pid" 2>/dev/null || true
                fi
            fi
            i=$((i + 1))
        done
        usleep 200000
        i=1
        while [ "$i" -le "$NUM_VMS" ]; do
            if [ ! -f "/tmp/vm${i}.t_shut_done" ] && [ -f "/tmp/vm${i}.rc" ]; then
                read_up_ms _tsd
                printf '%s\n' "$_tsd" > "/tmp/vm${i}.t_shut_done"
            fi
            i=$((i + 1))
        done
        break
    fi
    usleep 50000
done

OK_COUNT=0
i=1
while [ "$i" -le "$NUM_VMS" ]; do
    rc=$(cat "/tmp/vm${i}.rc" 2>/dev/null || echo "missing")
    if [ "$rc" = "0" ]; then
        OK_COUNT=$((OK_COUNT + 1))
    else
        k_val=$(cat "/tmp/vm${i}.kind" 2>/dev/null || echo "?")
        echo "L2_BAD_EXIT vm=$i kind=$k_val rc=$rc"
    fi
    i=$((i + 1))
done

emit_timing_split shutdown

if [ "$MODE" = "airlock" ] || [ "$MODE" = "mixed" ]; then
    if [ -r /sys/module/airlock/parameters/linmem_committed_kib ]; then
        lmem_end=$(cat /sys/module/airlock/parameters/linmem_committed_kib 2>/dev/null || echo "?")
        echo "L1_AIRLOCK_CLEANUP linmem_committed_kib=$lmem_end"
        if [ "$lmem_end" != "0" ]; then
            echo "L1_ERROR shutdown_linmem_committed_kib=$lmem_end"
        fi
    fi
    rmmod airlock
fi
echo "MANY_VMS_CLEAN_SHUTDOWN ok=$OK_COUNT total=$NUM_VMS"
usleep 100000
poweroff -f
INITEOF

L1_INITRD="$RUNTIME_DIR/initramfs-many-$MODE.cpio"
if [ "$MODE" = "airlock" ]; then
    "$STAGE_BIN" pack-cpio-overlay \
        --base "$LINUX_BLOBS_DIR/initramfs.cpio.gz" \
        --dst "$L1_INITRD" \
        --mkdir opt \
        --mkdir opt/many \
        --put "$LINUX_BLOBS_DIR/bzImage:opt/many/bzImage:0644" \
        --put "$LINUX_BLOBS_DIR/initramfs.cpio.gz:opt/many/initramfs.cpio.gz:0644" \
        --put "$AIRLOCK_KO:opt/many/airlock.ko:0644" \
        --put "$HOST_TARGET_DIR/vmm-io-host-cwasm:opt/many/vmm-io-host-cwasm:0755" \
        --put "$HOST_TARGET_DIR/vmm-io.cwasm:opt/many/vmm-io.cwasm:0644" \
        --put "$HOST_TARGET_DIR/vmm-core-motor.cwasm:opt/many/vmm-core-motor.cwasm:0644" \
        --put "$STAGE_DIR/init:init:0755"
elif [ "$MODE" = "mixed" ]; then
    "$STAGE_BIN" pack-cpio-overlay \
        --base "$LINUX_BLOBS_DIR/initramfs.cpio.gz" \
        --dst "$L1_INITRD" \
        --mkdir opt \
        --mkdir opt/many \
        --put "$LINUX_BLOBS_DIR/bzImage:opt/many/bzImage:0644" \
        --put "$LINUX_BLOBS_DIR/initramfs.cpio.gz:opt/many/initramfs.cpio.gz:0644" \
        --put "$CHV_BIN:opt/many/cloud-hypervisor-static:0755" \
        --put "$AIRLOCK_KO:opt/many/airlock.ko:0644" \
        --put "$HOST_TARGET_DIR/vmm-io-host-cwasm:opt/many/vmm-io-host-cwasm:0755" \
        --put "$HOST_TARGET_DIR/vmm-io.cwasm:opt/many/vmm-io.cwasm:0644" \
        --put "$HOST_TARGET_DIR/vmm-core-motor.cwasm:opt/many/vmm-core-motor.cwasm:0644" \
        --put "$STAGE_DIR/init:init:0755"
else
    "$STAGE_BIN" pack-cpio-overlay \
        --base "$LINUX_BLOBS_DIR/initramfs.cpio.gz" \
        --dst "$L1_INITRD" \
        --mkdir opt \
        --mkdir opt/many \
        --put "$LINUX_BLOBS_DIR/bzImage:opt/many/bzImage:0644" \
        --put "$LINUX_BLOBS_DIR/initramfs.cpio.gz:opt/many/initramfs.cpio.gz:0644" \
        --put "$CHV_BIN:opt/many/cloud-hypervisor-static:0755" \
        --put "$STAGE_DIR/init:init:0755"
fi
rm -rf "$STAGE_DIR"

SERIAL_LOG="$RUNTIME_DIR/serial-${MODE}-${NUM_VMS}vms.log"
RESULTS_JSON="$RUNTIME_DIR/results-${MODE}-${NUM_VMS}vms.json"

banner "[Step 3/4] Running outer CHV (${OUTER_VCPUS} vCPUs, ${OUTER_RAM}) -> ${NUM_VMS}x (${L2_VCPUS} vCPU, ${L2_RAM}) $MODE VMs"

if [ "$USE_RUST_RUNNER" = "1" ] || [ "$USE_RUST_RUNNER" = "true" ] || ! command -v python3 >/dev/null 2>&1; then
    "$STAGE_BIN" run-many-nested "$CHV_BIN" "$OUTER_VCPUS" "$OUTER_RAM" "$L1_KERNEL" "$L1_INITRD" \
        "$MODE" "$NUM_VMS" "$L2_VCPUS" "$L2_RAM" "$BATCH_SIZE" "$SAMPLE_SECS" \
        "$SERIAL_LOG" "$RESULTS_JSON"
else
    python3 - "$CHV_BIN" "$OUTER_VCPUS" "$OUTER_RAM" "$L1_KERNEL" "$L1_INITRD" \
        "$MODE" "$NUM_VMS" "$L2_VCPUS" "$L2_RAM" "$BATCH_SIZE" "$SAMPLE_SECS" \
        "$SERIAL_LOG" "$RESULTS_JSON" <<'PYEOF'
import json
import os
import pty
import re
import select
import statistics
import subprocess
import sys
import termios
import time

(
    chv_bin,
    outer_vcpus,
    outer_ram,
    l1_kernel,
    l1_initrd,
    mode,
    num_vms_s,
    l2_vcpus_s,
    l2_ram,
    batch_size_s,
    sample_secs_s,
    serial_log_path,
    results_json_path,
) = sys.argv[1:]

num_vms = int(num_vms_s)
l2_vcpus = int(l2_vcpus_s)
batch_size = int(batch_size_s)
sample_secs = int(sample_secs_s)
clk_tck = os.sysconf("SC_CLK_TCK")


def count_online_cpus():
    try:
        raw = open("/sys/devices/system/cpu/online", "r").read().strip()
        total = 0
        for part in raw.split(","):
            if "-" in part:
                a, b = part.split("-", 1)
                total += int(b) - int(a) + 1
            elif part:
                total += 1
        return total or (os.cpu_count() or 1)
    except Exception:
        return os.cpu_count() or 1


host_online_cpus = count_online_cpus()


def read_proc_cpu_seconds(pid):
    with open(f"/proc/{pid}/stat", "r") as f:
        data = f.read()
    rparen = data.rfind(")")
    fields = data[rparen + 2 :].split()
    utime = int(fields[11])
    stime = int(fields[12])
    return (utime + stime) / clk_tck


def parse_kb_fields(path, wanted):
    out = {}
    with open(path, "r") as f:
        for line in f:
            if ":" not in line:
                continue
            key, val = line.split(":", 1)
            if key not in wanted:
                continue
            parts = val.strip().split()
            out[key] = int(parts[0]) if parts else 0
    return out


def take_proc_sample(pid):
    st = parse_kb_fields(
        f"/proc/{pid}/status",
        {"VmRSS", "VmHWM", "RssAnon", "RssFile", "RssShmem", "Threads"},
    )
    sm = parse_kb_fields(
        f"/proc/{pid}/smaps_rollup",
        {"Pss", "AnonHugePages", "Private_Dirty"},
    )
    sample = {}
    for k in ("VmRSS", "VmHWM", "RssAnon", "RssFile", "RssShmem", "Pss", "AnonHugePages", "Private_Dirty"):
        kb = st.get(k, sm.get(k, 0))
        sample[f"{k}_kib"] = kb
    sample["Threads"] = st.get("Threads", 0)
    return sample


master_fd, slave_fd = pty.openpty()
attrs = termios.tcgetattr(slave_fd)
attrs[3] &= ~(termios.ECHO | termios.ICANON)
termios.tcsetattr(slave_fd, termios.TCSANOW, attrs)

cmd = [
    chv_bin,
    "--cpus",
    f"boot={outer_vcpus},nested=on",
    "--memory",
    f"size={outer_ram},thp=on",
    "--console",
    "off",
    "--serial",
    "tty",
    "--kernel",
    l1_kernel,
    "--initramfs",
    l1_initrd,
    "--cmdline",
    "console=ttyS0 rdinit=/init",
]

t_launch = time.monotonic()
proc = subprocess.Popen(
    cmd,
    stdin=slave_fd,
    stdout=slave_fd,
    stderr=slave_fd,
    close_fds=True,
)
os.close(slave_fd)

log_file = open(serial_log_path, "wb")
line_buf = b""
markers = {
    "l1_arbiter": None,
    "l1_ready": None,
    "l1_boot_cpu": None,
    "l1_split_boot": {},
    "l1_meminfo": None,
    "l1_airlock_stats": None,
    "all_alive": None,
    "l1_split_steady": None,
    "l1_split_mem": None,
    "l1_split_shutdown": {},
    "clean_shutdown": None,
}
sample_started = False
t_l1_ready = None
t_all_alive = None
l1_boot_s = None
all_vms_boot_and_verify_s = None
cpu_cum_until_alive_s = None
pty_eof = False

PROGRESS_PREFIXES = (
    "L1_ARBITER ",
    "L1_READY ",
    "WAVE_READY ",
    "L1_BOOT_CPU ",
    "L1_SPLIT_BOOT ",
    "L1_MEMINFO ",
    "L1_AIRLOCK_STATS ",
    "L1_SPLIT_STEADY ",
    "L1_SPLIT_MEM ",
    "L1_SPLIT_SHUTDOWN ",
    "L1_AIRLOCK_CLEANUP ",
    "MANY_VMS_ALL_ALIVE ",
    "MANY_VMS_CLEAN_SHUTDOWN ",
    "L1_ABORT ",
    "L1_ERROR ",
    "L2_EARLY_EXIT ",
    "L2_BOOT_TIMEOUT ",
    "L2_LIVENESS_FAILED ",
    "L2_SHUTDOWN_TIMEOUT ",
    "L2_BAD_EXIT ",
    "Kernel panic",
)


def parse_kv(text):
    out = {}
    for m in re.finditer(r'([A-Za-z0-9_]+)=(?:"([^"]*)"|(\S+))', text):
        k = m.group(1)
        v = m.group(2) if m.group(2) is not None else m.group(3)
        out[k] = v
    return out


def handle_line(raw_line):
    global t_l1_ready, t_all_alive, l1_boot_s, all_vms_boot_and_verify_s, cpu_cum_until_alive_s, sample_started
    text = raw_line.decode("utf-8", "replace").rstrip("\r\n")
    if not text:
        return
    if text.startswith(PROGRESS_PREFIXES):
        print(f"[L1] {text}", flush=True)
    if text.startswith("L1_ARBITER "):
        markers["l1_arbiter"] = text
    elif text.startswith("L1_READY ") and t_l1_ready is None:
        t_l1_ready = time.monotonic()
        l1_boot_s = t_l1_ready - t_launch
        markers["l1_ready"] = text
    elif text.startswith("L1_BOOT_CPU "):
        markers["l1_boot_cpu"] = text
    elif text.startswith("L1_SPLIT_BOOT "):
        kv = parse_kv(text)
        if "kind" in kv:
            markers["l1_split_boot"][kv["kind"]] = kv
    elif text.startswith("L1_MEMINFO "):
        markers["l1_meminfo"] = text
    elif text.startswith("L1_AIRLOCK_STATS "):
        markers["l1_airlock_stats"] = text
    elif text.startswith("MANY_VMS_ALL_ALIVE ") and t_all_alive is None:
        t_all_alive = time.monotonic()
        cpu_cum_until_alive_s = read_proc_cpu_seconds(proc.pid)
        if t_l1_ready is not None:
            all_vms_boot_and_verify_s = t_all_alive - t_l1_ready
        markers["all_alive"] = text
    elif text == "L1_SAMPLE_STARTED":
        sample_started = True
    elif text.startswith("L1_SPLIT_STEADY "):
        markers["l1_split_steady"] = text
    elif text.startswith("L1_SPLIT_MEM "):
        markers["l1_split_mem"] = text
    elif text.startswith("L1_SPLIT_SHUTDOWN "):
        kv = parse_kv(text)
        if "kind" in kv:
            markers["l1_split_shutdown"][kv["kind"]] = kv
    elif text.startswith("MANY_VMS_CLEAN_SHUTDOWN "):
        markers["clean_shutdown"] = text


def pump_once(timeout):
    global line_buf, pty_eof
    if pty_eof:
        time.sleep(min(timeout, 0.05))
        return
    rlist, _, _ = select.select([master_fd], [], [], timeout)
    if not rlist:
        return
    try:
        chunk = os.read(master_fd, 65536)
    except OSError:
        pty_eof = True
        return
    if not chunk:
        pty_eof = True
        return
    log_file.write(chunk)
    log_file.flush()
    line_buf += chunk
    while b"\n" in line_buf:
        line, line_buf = line_buf.split(b"\n", 1)
        handle_line(line)


def drain_for(duration_s):
    deadline = time.monotonic() + duration_s
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0:
            break
        pump_once(min(rem, 0.1))


def wait_until(pred, timeout_s, desc):
    deadline = time.monotonic() + timeout_s
    while not pred():
        if proc.poll() is not None:
            drain_for(0.3)
            if line_buf:
                handle_line(line_buf)
                raise RuntimeError(
                    f"outer cloud-hypervisor exited unexpectedly (rc={proc.returncode}) before {desc}; see {serial_log_path}"
                )
            raise RuntimeError(
                f"outer cloud-hypervisor exited unexpectedly (rc={proc.returncode}) before {desc}; see {serial_log_path}"
            )
        if time.monotonic() > deadline:
            raise TimeoutError(f"timed out waiting for {desc}; see {serial_log_path}")
        pump_once(0.1)


try:
    wait_until(lambda: markers["all_alive"] is not None, 660.0, "MANY_VMS_ALL_ALIVE")

    # Settle for 2s, take L1 steady-state baseline S0, measure L0 steady-state window silently,
    # then capture L1 steady-state delta S1 + per-hypervisor memory snapshot.
    drain_for(2.0)
    os.write(master_fd, b"SAMPLE_START\n")
    wait_until(lambda: sample_started, 30.0, "L1_SAMPLE_STARTED")

    c0 = read_proc_cpu_seconds(proc.pid)
    t0 = time.monotonic()
    samples = []
    for idx in range(sample_secs):
        target = t0 + (idx + 1)
        rem = target - time.monotonic()
        if rem > 0:
            drain_for(rem)
        samples.append(take_proc_sample(proc.pid))
    c1 = read_proc_cpu_seconds(proc.pid)
    t1 = time.monotonic()

    os.write(master_fd, b"SAMPLE_END\n")
    wait_until(
        lambda: markers["l1_split_steady"] is not None and markers["l1_split_mem"] is not None,
        60.0,
        "L1_SPLIT_STEADY/L1_SPLIT_MEM",
    )

    steady_wall_s = max(t1 - t0, 1e-6)
    steady_cpu_delta_s = c1 - c0
    steady_equiv_cores = steady_cpu_delta_s / steady_wall_s
    steady_cpu_pct_1core = steady_equiv_cores * 100.0
    steady_cpu_pct_host = (steady_equiv_cores / host_online_cpus) * 100.0

    t_shut_req = time.monotonic()
    os.write(master_fd, b"SHUTDOWN_ALL\n")

    shut_deadline = t_shut_req + 180.0
    while proc.poll() is None:
        if time.monotonic() > shut_deadline:
            raise TimeoutError(f"timed out waiting for outer cloud-hypervisor shutdown; see {serial_log_path}")
        pump_once(0.1)

    drain_for(0.2)
    if line_buf:
        handle_line(line_buf)
        line_buf = b""

    rc = proc.wait()
    t_exit = time.monotonic()
    shutdown_s = t_exit - t_shut_req

    if rc != 0:
        raise RuntimeError(f"outer cloud-hypervisor exited with rc={rc}; see {serial_log_path}")
    if not markers["clean_shutdown"]:
        raise RuntimeError(f"missing MANY_VMS_CLEAN_SHUTDOWN marker; see {serial_log_path}")
    m = re.search(r"ok=(\d+)\s+total=(\d+)", markers["clean_shutdown"])
    if not m or int(m.group(1)) != num_vms or int(m.group(2)) != num_vms:
        raise RuntimeError(f"incomplete shutdown ({markers['clean_shutdown']}); see {serial_log_path}")

    arb_kv = parse_kv(markers["l1_arbiter"]) if markers["l1_arbiter"] else {}
    arbiter_info = {
        "active": arb_kv.get("active") == "1",
        "line": arb_kv.get("line"),
    }
    if mode == "mixed" and not arbiter_info["active"]:
        raise RuntimeError(f"x86/virt arbiter was not active in mixed mode ({markers['l1_arbiter']}); see {serial_log_path}")

    boot_cpu_kv = parse_kv(markers["l1_boot_cpu"]) if markers["l1_boot_cpu"] else {}
    steady_kv = parse_kv(markers["l1_split_steady"]) if markers["l1_split_steady"] else {}
    mem_kv = parse_kv(markers["l1_split_mem"]) if markers["l1_split_mem"] else {}

    def kv_int(d, key, default=0):
        try:
            return int(float(d.get(key, default)))
        except (TypeError, ValueError):
            return default

    def kv_float(d, key, default=0.0):
        try:
            return round(float(d.get(key, default)), 3)
        except (TypeError, ValueError):
            return default

    def build_cpu_block(wall_ms, ticks, count, user_ticks=None, kthread_ticks=None):
        wall_s = max(wall_ms / 1000.0, 1e-6)
        cpu_s = ticks / 100.0
        equiv = cpu_s / wall_s
        pct_1core = equiv * 100.0
        block = {
            "wall_ms": wall_ms,
            "ticks": ticks,
            "cpu_s": round(cpu_s, 3),
            "equiv_cores": round(equiv, 4),
            "pct_1core": round(pct_1core, 2),
            "per_vm_cpu_ms": round((cpu_s * 1000.0) / count, 2) if count > 0 else 0.0,
            "per_vm_pct_1core": round(pct_1core / count, 3) if count > 0 else 0.0,
        }
        if user_ticks is not None:
            block["user_ticks"] = user_ticks
            block["user_cpu_s"] = round(user_ticks / 100.0, 3)
        if kthread_ticks is not None:
            block["kthread_ticks"] = kthread_ticks
            block["kthread_cpu_s"] = round(kthread_ticks / 100.0, 3)
        return block

    def build_timing_boot(kind):
        bk = markers["l1_split_boot"].get(kind, {})
        return {
            "count": kv_int(bk, "count"),
            "alive_ok": kv_int(bk, "ok"),
            "median": kv_float(bk, "boot_med_ms"),
            "p95": kv_float(bk, "boot_p95_ms"),
            "max": kv_float(bk, "boot_max_ms"),
            "mean": kv_float(bk, "boot_mean_ms"),
            "alive_median": kv_float(bk, "alive_med_ms"),
            "alive_max": kv_float(bk, "alive_max_ms"),
            "wall": kv_float(bk, "wall_ms"),
        }

    def build_timing_shut(kind):
        sk = markers["l1_split_shutdown"].get(kind, {})
        return {
            "total": kv_int(sk, "total"),
            "shutdown_ok": kv_int(sk, "ok"),
            "median": kv_float(sk, "shut_med_ms"),
            "p95": kv_float(sk, "shut_p95_ms"),
            "max": kv_float(sk, "shut_max_ms"),
            "mean": kv_float(sk, "shut_mean_ms"),
            "wall": kv_float(sk, "wall_ms"),
        }

    air_b = build_timing_boot("airlock")
    air_s = build_timing_shut("airlock")
    air_cnt = air_b["count"]
    air_boot_wall_ms = kv_int(boot_cpu_kv, "wall_ms", 1)
    air_steady_wall_ms = kv_int(steady_kv, "wall_ms", 1)
    air_u_pss_kb = kv_int(mem_kv, "airlock_user_pss_kb")
    air_u_rss_kb = kv_int(mem_kv, "airlock_user_rss_kb")
    air_u_ahp_kb = kv_int(mem_kv, "airlock_user_anon_huge_kb")
    air_shm_kb = kv_int(mem_kv, "airlock_shmem_kb")
    air_lmem_kb = kv_int(mem_kv, "linmem_kb")
    air_est_kb = kv_int(mem_kv, "airlock_est_mem_kb")

    airlock_split = {
        "count": air_cnt,
        "alive_ok": air_b["alive_ok"],
        "shutdown_ok": air_s["shutdown_ok"],
        "boot_ms": air_b,
        "shutdown_ms": air_s,
        "boot_cpu": build_cpu_block(
            air_boot_wall_ms,
            kv_int(boot_cpu_kv, "airlock_ticks"),
            air_cnt,
            user_ticks=kv_int(boot_cpu_kv, "airlock_user_ticks"),
            kthread_ticks=kv_int(boot_cpu_kv, "airlock_kthread_ticks"),
        ),
        "steady_cpu": build_cpu_block(
            air_steady_wall_ms,
            kv_int(steady_kv, "airlock_ticks"),
            air_cnt,
            user_ticks=kv_int(steady_kv, "airlock_user_ticks"),
            kthread_ticks=kv_int(steady_kv, "airlock_kthread_ticks"),
        ),
        "memory": {
            "user_pss_mib": round(air_u_pss_kb / 1024.0, 2),
            "user_rss_mib": round(air_u_rss_kb / 1024.0, 2),
            "user_anon_huge_mib": round(air_u_ahp_kb / 1024.0, 2),
            "shmem_mib": round(air_shm_kb / 1024.0, 2),
            "linmem_mib": round(air_lmem_kb / 1024.0, 2),
            "est_total_mib": round(air_est_kb / 1024.0, 2),
            "per_vm_est_mib": round((air_est_kb / 1024.0) / air_cnt, 2) if air_cnt > 0 else 0.0,
            "user_threads": kv_int(mem_kv, "airlock_user_threads"),
            "kthreads": kv_int(mem_kv, "airlock_kthreads"),
            "user_pss_kb": air_u_pss_kb,
            "user_rss_kb": air_u_rss_kb,
            "user_anon_huge_kb": air_u_ahp_kb,
            "shmem_kb": air_shm_kb,
            "linmem_kb": air_lmem_kb,
            "est_mem_kb": air_est_kb,
        },
    }

    kvm_b = build_timing_boot("kvm")
    kvm_s = build_timing_shut("kvm")
    kvm_cnt = kvm_b["count"]
    kvm_pss_kb = kv_int(mem_kv, "kvm_pss_kb")
    kvm_rss_kb = kv_int(mem_kv, "kvm_rss_kb")
    kvm_ahp_kb = kv_int(mem_kv, "kvm_anon_huge_kb")

    kvm_split = {
        "count": kvm_cnt,
        "alive_ok": kvm_b["alive_ok"],
        "shutdown_ok": kvm_s["shutdown_ok"],
        "boot_ms": kvm_b,
        "shutdown_ms": kvm_s,
        "boot_cpu": build_cpu_block(air_boot_wall_ms, kv_int(boot_cpu_kv, "kvm_ticks"), kvm_cnt),
        "steady_cpu": build_cpu_block(air_steady_wall_ms, kv_int(steady_kv, "kvm_ticks"), kvm_cnt),
        "memory": {
            "pss_mib": round(kvm_pss_kb / 1024.0, 2),
            "rss_mib": round(kvm_rss_kb / 1024.0, 2),
            "anon_huge_mib": round(kvm_ahp_kb / 1024.0, 2),
            "per_vm_pss_mib": round((kvm_pss_kb / 1024.0) / kvm_cnt, 2) if kvm_cnt > 0 else 0.0,
            "threads": kv_int(mem_kv, "kvm_threads"),
            "pss_kb": kvm_pss_kb,
            "rss_kb": kvm_rss_kb,
            "anon_huge_kb": kvm_ahp_kb,
        },
    }

    all_b = build_timing_boot("all")
    all_s = build_timing_shut("all")
    mem_used_base_kb = kv_int(mem_kv, "mem_used_base_kb")
    mem_used_now_kb = kv_int(mem_kv, "mem_used_now_kb")
    shmem_base_kb = kv_int(mem_kv, "shmem_base_kb")
    shmem_now_kb = kv_int(mem_kv, "shmem_now_kb")
    tmp_base_kb = kv_int(mem_kv, "tmp_base_kb")
    tmp_now_kb = kv_int(mem_kv, "tmp_now_kb")
    anon_pages_kb = kv_int(mem_kv, "anon_pages_kb")

    all_split = {
        "count": all_b["count"],
        "alive_ok": all_b["alive_ok"],
        "shutdown_ok": all_s["shutdown_ok"],
        "boot_ms": all_b,
        "shutdown_ms": all_s,
        "l1_boot_cpu": build_cpu_block(air_boot_wall_ms, kv_int(boot_cpu_kv, "l1_busy_ticks"), max(num_vms, 1)),
        "l1_steady_cpu": build_cpu_block(air_steady_wall_ms, kv_int(steady_kv, "l1_busy_ticks"), max(num_vms, 1)),
        "l1_memory": {
            "shmem_base_kb": shmem_base_kb,
            "shmem_now_kb": shmem_now_kb,
            "tmp_base_kb": tmp_base_kb,
            "tmp_now_kb": tmp_now_kb,
            "mem_used_base_kb": mem_used_base_kb,
            "mem_used_now_kb": mem_used_now_kb,
            "mem_used_delta_mib": round(max(mem_used_now_kb - mem_used_base_kb, 0) / 1024.0, 2),
            "anon_pages_mib": round(anon_pages_kb / 1024.0, 2),
            "shmem_delta_mib": round(max(shmem_now_kb - shmem_base_kb, 0) / 1024.0, 2),
            "linmem_mib": round(air_lmem_kb / 1024.0, 2),
        },
    }

    if mode == "mixed":
        exp_air = (num_vms + 1) // 2
        exp_kvm = num_vms // 2
        if air_cnt != exp_air or air_b["alive_ok"] != exp_air or air_s["shutdown_ok"] != exp_air:
            raise RuntimeError(f"mixed airlock count/status mismatch: expected {exp_air}, got boot={air_b} shut={air_s}")
        if kvm_cnt != exp_kvm or kvm_b["alive_ok"] != exp_kvm or kvm_s["shutdown_ok"] != exp_kvm:
            raise RuntimeError(f"mixed kvm count/status mismatch: expected {exp_kvm}, got boot={kvm_b} shut={kvm_s}")

    mem_stats = {}
    for k in ("VmRSS", "VmHWM", "RssAnon", "RssFile", "RssShmem", "Pss", "AnonHugePages", "Private_Dirty"):
        kib_vals = [s[f"{k}_kib"] for s in samples]
        med_kib = statistics.median(kib_vals)
        max_kib = max(kib_vals)
        mem_stats[k] = {
            "median_mib": round(med_kib / 1024.0, 2),
            "median_gib": round(med_kib / (1024.0 * 1024.0), 4),
            "max_mib": round(max_kib / 1024.0, 2),
            "max_gib": round(max_kib / (1024.0 * 1024.0), 4),
            "median_per_l2_vm_mib": round((med_kib / 1024.0) / num_vms, 2),
        }
    thread_vals = [s["Threads"] for s in samples]
    mem_stats["Threads"] = {
        "median": int(statistics.median(thread_vals)),
        "max": int(max(thread_vals)),
    }

    results = {
        "mode": mode,
        "outer_vcpus": int(outer_vcpus),
        "outer_ram": outer_ram,
        "num_vms": num_vms,
        "l2_vcpus": l2_vcpus,
        "l2_ram": l2_ram,
        "batch_size": batch_size,
        "sample_secs": sample_secs,
        "host_online_cpus": host_online_cpus,
        "timings_s": {
            "l1_boot_s": round(l1_boot_s, 3) if l1_boot_s is not None else None,
            "all_vms_boot_and_verify_s": round(all_vms_boot_and_verify_s, 3) if all_vms_boot_and_verify_s is not None else None,
            "shutdown_s": round(shutdown_s, 3),
        },
        "cpu": {
            "cumulative_until_all_alive_s": round(cpu_cum_until_alive_s, 3),
            "steady_state_wall_s": round(steady_wall_s, 3),
            "steady_state_cpu_delta_s": round(steady_cpu_delta_s, 3),
            "steady_state_equiv_cores": round(steady_equiv_cores, 4),
            "steady_state_pct_1core": round(steady_cpu_pct_1core, 2),
            "steady_state_pct_host": round(steady_cpu_pct_host, 3),
        },
        "memory": mem_stats,
        "split": {
            "arbiter": arbiter_info,
            "airlock": airlock_split,
            "kvm": kvm_split,
            "all": all_split,
        },
        "markers": markers,
        "samples": samples,
    }
    with open(results_json_path, "w") as jf:
        json.dump(results, jf, indent=2)

    print("\n================================================================================")
    print(f"SUMMARY: mode={mode} num_vms={num_vms} ({l2_vcpus} vCPU, {l2_ram}) outer=({outer_vcpus} vCPUs, {outer_ram})")
    print("================================================================================")
    print(f"Timings (s)      : L1_boot={results['timings_s']['l1_boot_s']}s  All_L2_boot+verify={results['timings_s']['all_vms_boot_and_verify_s']}s  Shutdown={results['timings_s']['shutdown_s']}s")
    print(f"Host CHV CPU     : cumulative_to_alive={results['cpu']['cumulative_until_all_alive_s']}s  steady_idle={steady_cpu_pct_1core:.2f}% (1 core) / {steady_equiv_cores:.4f} cores / {steady_cpu_pct_host:.3f}% of {host_online_cpus} host cores")
    for k in ("VmRSS", "VmHWM", "RssAnon", "RssFile", "RssShmem", "Pss", "AnonHugePages", "Private_Dirty"):
        mstat = mem_stats[k]
        print(f"Host {k:<13}: med={mstat['median_mib']:.2f} MiB ({mstat['median_gib']:.3f} GiB)  max={mstat['max_mib']:.2f} MiB  per_L2_VM={mstat['median_per_l2_vm_mib']:.2f} MiB")
    print(f"Host CHV Threads : med={mem_stats['Threads']['median']}  max={mem_stats['Threads']['max']}")
    if markers["l1_meminfo"]:
        print(f"{markers['l1_meminfo']}")
    if markers["l1_airlock_stats"]:
        print(f"{markers['l1_airlock_stats']}")
    if markers["l1_arbiter"]:
        print(f"L1 Arbiter       : active={arbiter_info['active']} ({arbiter_info['line']})")
    print("--- L1 Per-Hypervisor Split Metrics ---")
    if air_cnt > 0:
        am = airlock_split["memory"]
        abc = airlock_split["boot_cpu"]
        asc = airlock_split["steady_cpu"]
        print(f"Airlock ({air_cnt:>3} VMs): boot_ok={air_b['alive_ok']}/{air_cnt} boot_ms(med={air_b['median']}, p95={air_b['p95']}, max={air_b['max']}, wall={air_b['wall']})  shut_ok={air_s['shutdown_ok']}/{air_cnt} shut_ms(med={air_s['median']}, max={air_s['max']}, wall={air_s['wall']})")
        print(f"  Airlock L1 CPU : boot={abc['cpu_s']:.2f}s (user={abc['user_cpu_s']:.2f}s, kthread={abc['kthread_cpu_s']:.2f}s, {abc['per_vm_cpu_ms']:.1f}ms/VM)  steady_idle={asc['pct_1core']:.2f}% 1-core ({asc['per_vm_pct_1core']:.3f}%/VM; user_ticks={asc['user_ticks']}, kthread_ticks={asc['kthread_ticks']})")
        print(f"  Airlock L1 Mem : est_total={am['est_total_mib']:.2f} MiB ({am['per_vm_est_mib']:.2f} MiB/VM) = user_pss({am['user_pss_mib']:.2f}) + shmem({am['shmem_mib']:.2f}) + linmem({am['linmem_mib']:.2f}) MiB  threads(user={am['user_threads']}, kthreads={am['kthreads']})")
    if kvm_cnt > 0:
        km = kvm_split["memory"]
        kbc = kvm_split["boot_cpu"]
        ksc = kvm_split["steady_cpu"]
        print(f"KVM     ({kvm_cnt:>3} VMs): boot_ok={kvm_b['alive_ok']}/{kvm_cnt} boot_ms(med={kvm_b['median']}, p95={kvm_b['p95']}, max={kvm_b['max']}, wall={kvm_b['wall']})  shut_ok={kvm_s['shutdown_ok']}/{kvm_cnt} shut_ms(med={kvm_s['median']}, max={kvm_s['max']}, wall={kvm_s['wall']})")
        print(f"  KVM L1 CPU     : boot={kbc['cpu_s']:.2f}s ({kbc['per_vm_cpu_ms']:.1f}ms/VM)  steady_idle={ksc['pct_1core']:.2f}% 1-core ({ksc['per_vm_pct_1core']:.3f}%/VM; ticks={ksc['ticks']})")
        print(f"  KVM L1 Mem     : pss={km['pss_mib']:.2f} MiB ({km['per_vm_pss_mib']:.2f} MiB/VM, rss={km['rss_mib']:.2f} MiB, anon_huge={km['anon_huge_mib']:.2f} MiB)  threads={km['threads']}")
    alm = all_split["l1_memory"]
    print(f"L1 Totals        : used_delta={alm['mem_used_delta_mib']:.2f} MiB  anon_pages={alm['anon_pages_mib']:.2f} MiB  shmem_delta={alm['shmem_delta_mib']:.2f} MiB  boot_busy={all_split['l1_boot_cpu']['cpu_s']:.2f}s  steady_busy={all_split['l1_steady_cpu']['pct_1core']:.2f}% 1-core")
    print(f"Serial log       : {serial_log_path}")
    print(f"Results JSON     : {results_json_path}")
except Exception:
    if proc.poll() is None:
        proc.kill()
        proc.wait()
    raise
finally:
    log_file.close()
    try:
        os.close(master_fd)
    except OSError:
        pass
PYEOF
fi
