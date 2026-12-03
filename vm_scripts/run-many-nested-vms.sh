#!/bin/sh
set -e

# Outer L1 Cloud Hypervisor VM configuration
OUTER_VCPUS="${OUTER_VCPUS:-128}"
OUTER_RAM="${OUTER_RAM:-128G}"
PCP_HIGH_FRACTION="${PCP_HIGH_FRACTION:-4096}"

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
RUNTIME_DIR="$REPO_ROOT/target/vm-runtime/many-nested-vms"
HOST_TARGET_DIR="$REPO_ROOT/target/x86_64-unknown-linux-musl/release"

LINUX_SRC="${LINUX_SRC:-$REPO_ROOT/../linux-stable}"
LINUX_BLOBS_DIR="${LINUX_BLOBS_DIR:-$REPO_ROOT/../linux-blobs}"
CHV_BIN="${CHV_BIN:-$(command -v cloud-hypervisor-static 2>/dev/null || echo $HOME/bin/cloud-hypervisor-static)}"

MODE=""
NUM_VMS=128
L2_VCPUS=2
L2_RAM="256M"
BATCH_SIZE=16
SAMPLE_SECS=5

usage() {
    cat >&2 <<EOF
Usage: $0 (--airlock | --kvm) [options]

Required mode (pick one):
  --airlock             Run L2 VMs via Ring-0 airlock.ko + vmm-io-host-cwasm --airlock
  --kvm                 Run L2 VMs via L1 KVM + cloud-hypervisor-static

Options:
  --num-vms N           Number of concurrent nested L2 VMs (default: 128)
  --vcpus N             vCPUs per nested L2 VM (default: 2)
  --ram SIZE            RAM per nested L2 VM, e.g. 256M (default: 256M)
  --batch-size N        Wave launch concurrency inside L1 (default: 16)
  --sample-secs N       Steady-state host CPU/memory sampling window in s (default: 5)
  --pcp-high-fraction N Kernel vm.percpu_pagelist_high_fraction for Airlock L1 (default: 4096; 0=kernel default)
  -h, --help            Show this help message

Environment overrides:
  OUTER_VCPUS           Outer L1 CHV vCPU count (default: 128)
  OUTER_RAM             Outer L1 CHV RAM size (default: 128G)
  PCP_HIGH_FRACTION     Airlock L1 vm.percpu_pagelist_high_fraction (default: 4096)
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
    echo "run-many-nested-vms: missing required mode (--airlock or --kvm)" >&2
    usage
    exit 2
fi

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

if [ ! -f "$LINUX_SRC/Makefile" ]; then
    echo "run-many-nested-vms: Linux source tree not found at '$LINUX_SRC'" >&2
    exit 1
fi
LINUX_SRC=$(CDPATH= cd -- "$LINUX_SRC" && pwd)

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

if [ "$MODE" = "kvm" ]; then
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
L1_KERNEL="$KBUILD_DIR/arch/x86/boot/bzImage"

if [ "$MODE" = "airlock" ]; then
    echo "[many-nested-vms] Building vmm-core-host + vmm-io-host (musl release) ..."
    cargo build --release --target=x86_64-unknown-linux-musl \
        --manifest-path "$REPO_ROOT/Cargo.toml" -p vmm-core-host -p vmm-io-host
    echo "[many-nested-vms] Building airlock.ko against $KBUILD_DIR ..."
    OUT_DIR="$RUNTIME_DIR/airlock-out" \
        "$REPO_ROOT/vmm-core-kmod/build.sh" --kmod-only --kdir "$KBUILD_DIR"
fi

cargo build --release --manifest-path "$REPO_ROOT/Cargo.toml" -p vmm-tests --bin stage_airlock_guest
STAGE_BIN="$REPO_ROOT/target/release/stage_airlock_guest"

banner "[Step 2/4] Packing L1 initramfs overlay ($MODE, num_vms=$NUM_VMS, vcpus=$L2_VCPUS, ram=$L2_RAM)"
STAGE_DIR="$RUNTIME_DIR/stage-$MODE"
rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR"

if [ "$MODE" = "airlock" ]; then
    MODE_INIT_PREP='[ -w /sys/kernel/mm/transparent_hugepage/shmem_enabled ] && echo within_size > /sys/kernel/mm/transparent_hugepage/shmem_enabled || true'
    if [ "$PCP_HIGH_FRACTION" -gt 0 ]; then
        MODE_INIT_PREP="$MODE_INIT_PREP
[ -w /proc/sys/vm/percpu_pagelist_high_fraction ] && echo $PCP_HIGH_FRACTION > /proc/sys/vm/percpu_pagelist_high_fraction || true"
    fi
    MODE_INIT_PREP="$MODE_INIT_PREP
insmod /opt/many/airlock.ko"
    MODE_LAUNCH_ONE='cat > "/tmp/vm${i}.toml" <<TOML
log_file = "/tmp/vmm-l2-${i}.log"
log_level = "warn"
kernel = "/opt/many/bzImage"
initramfs = "/opt/many/initramfs.cpio.gz"
cmd_line = "console=ttyS0 rdinit=/init quiet"
num_cpus = '"$L2_VCPUS"'
mem_size = "'"$L2_RAM"'"
blk = []
TOML
        (
            exec 3<>"$fifo"
            exec < "$fifo" > "$out" 2>&1
            set +e
            /opt/many/vmm-io-host-cwasm --airlock -c "/tmp/vm${i}.toml" <&3 &
            cpid=$!
            echo "$cpid" > "$pidfile"
            wait "$cpid"
            rc=$?
            printf "%s\n" "$rc" > "${rcfile}.tmp"
            mv "${rcfile}.tmp" "$rcfile"
        ) &'
    MODE_CLEANUP='if [ -r /sys/module/airlock/parameters/linmem_committed_kib ]; then
    lmem_end=$(cat /sys/module/airlock/parameters/linmem_committed_kib 2>/dev/null || echo "?")
    echo "L1_AIRLOCK_CLEANUP linmem_committed_kib=$lmem_end"
    if [ "$lmem_end" != "0" ]; then
        echo "L1_ERROR shutdown_linmem_committed_kib=$lmem_end"
    fi
fi
rmmod airlock'
else
    MODE_INIT_PREP='if [ ! -e /dev/kvm ]; then
    echo "L1_ERROR missing /dev/kvm in kvm mode"
    poweroff -f
fi'
    MODE_LAUNCH_ONE='(
            exec 3<>"$fifo"
            exec < "$fifo" > "$out" 2>&1
            set +e
            script -q -c "echo \$\$ > '\''$pidfile'\''; /opt/many/cloud-hypervisor-static --cpus boot='"$L2_VCPUS"' --memory size='"$L2_RAM"',thp=on --console off --serial tty --kernel /opt/many/bzImage --initramfs /opt/many/initramfs.cpio.gz --cmdline '\''console=ttyS0 rdinit=/init quiet'\''; rc=\$?; printf '\''%s\n'\'' \"\$rc\" > '\''${rcfile}.tmp'\''; mv '\''${rcfile}.tmp'\'' '\''$rcfile'\''" /dev/null
            s_rc=$?
            if [ ! -f "$rcfile" ]; then
                printf "%s\n" "$s_rc" > "${rcfile}.tmp"
                mv "${rcfile}.tmp" "$rcfile"
            fi
        ) &'
    MODE_CLEANUP='true'
fi

cat > "$STAGE_DIR/init" <<EOF
#!/bin/sh
set -e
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

NUM_VMS=$NUM_VMS
BATCH_SIZE=$BATCH_SIZE
L2_VCPUS=$L2_VCPUS
L2_RAM="$L2_RAM"
MODE="$MODE"

MEM_TOTAL_KB=\$(awk '/^MemTotal:/ {print \$2}' /proc/meminfo)
echo "L1_READY cpus=\$(nproc) mem_total_kb=\$MEM_TOTAL_KB"

$MODE_INIT_PREP

launch_vm() {
    i="\$1"
    fifo="/tmp/vm\${i}.in"
    out="/tmp/vm\${i}.out"
    rcfile="/tmp/vm\${i}.rc"
    pidfile="/tmp/vm\${i}.pid"
    rm -f "\$fifo" "\$rcfile" "\$pidfile"
    mkfifo "\$fifo"
    : > "\$out"
    $MODE_LAUNCH_ONE
}

abort_with_diag() {
    echo "L1_ABORT reason=\$1"
    dmesg | tail -n 30 || true
    poweroff -f
}

wave_start=1
while [ "\$wave_start" -le "\$NUM_VMS" ]; do
    wave_end=\$((wave_start + BATCH_SIZE - 1))
    if [ "\$wave_end" -gt "\$NUM_VMS" ]; then
        wave_end="\$NUM_VMS"
    fi

    i="\$wave_start"
    while [ "\$i" -le "\$wave_end" ]; do
        launch_vm "\$i"
        i=\$((i + 1))
    done

    ticks=0
    while true; do
        pending=0
        i="\$wave_start"
        while [ "\$i" -le "\$wave_end" ]; do
            out="/tmp/vm\${i}.out"
            rcfile="/tmp/vm\${i}.rc"
            if ! grep -Fq "BusyBox initramfs booted successfully" "\$out" 2>/dev/null; then
                if [ -f "\$rcfile" ]; then
                    rc_val=\$(cat "\$rcfile" 2>/dev/null || echo "?")
                    echo "L2_EARLY_EXIT vm=\$i rc=\$rc_val"
                    tail -n 30 "\$out" 2>/dev/null || true
                    tail -n 30 "/tmp/vmm-l2-\${i}.log" 2>/dev/null || true
                    abort_with_diag "early_exit_vm_\$i"
                fi
                pending=1
            fi
            i=\$((i + 1))
        done
        if [ "\$pending" = "0" ]; then
            break
        fi
        ticks=\$((ticks + 1))
        if [ "\$ticks" -ge 2400 ]; then
            echo "L2_BOOT_TIMEOUT wave=\$wave_start-\$wave_end"
            i="\$wave_start"
            while [ "\$i" -le "\$wave_end" ]; do
                if ! grep -Fq "BusyBox initramfs booted successfully" "/tmp/vm\${i}.out" 2>/dev/null; then
                    echo "--- stuck vm \$i ---"
                    tail -n 20 "/tmp/vm\${i}.out" 2>/dev/null || true
                    tail -n 20 "/tmp/vmm-l2-\${i}.log" 2>/dev/null || true
                fi
                i=\$((i + 1))
            done
            abort_with_diag "wave_boot_timeout"
        fi
        usleep 50000
    done

    echo "WAVE_READY done=\$wave_end/\$NUM_VMS"
    wave_start=\$((wave_end + 1))
done

i=1
while [ "\$i" -le "\$NUM_VMS" ]; do
    pid=\$(cat "/tmp/vm\${i}.pid" 2>/dev/null || true)
    if [ -z "\$pid" ] || ! kill -0 "\$pid" 2>/dev/null || [ -f "/tmp/vm\${i}.rc" ]; then
        echo "L2_LIVENESS_FAILED vm=\$i reason=not_running"
        tail -n 30 "/tmp/vm\${i}.out" 2>/dev/null || true
        tail -n 30 "/tmp/vmm-l2-\${i}.log" 2>/dev/null || true
        abort_with_diag "pre_ping_dead_vm_\$i"
    fi
    printf 'echo "ALIVE_VM_%d_CPUS=\$(nproc)"\n' "\$i" > "/tmp/vm\${i}.in"
    i=\$((i + 1))
done

ticks=0
while true; do
    missing=0
    i=1
    while [ "\$i" -le "\$NUM_VMS" ]; do
        if ! grep -Fq "ALIVE_VM_\${i}_CPUS=\${L2_VCPUS}" "/tmp/vm\${i}.out" 2>/dev/null; then
            if [ -f "/tmp/vm\${i}.rc" ]; then
                echo "L2_LIVENESS_FAILED vm=\$i reason=exited_during_ping"
                tail -n 30 "/tmp/vm\${i}.out" 2>/dev/null || true
                abort_with_diag "ping_exited_vm_\$i"
            fi
            missing=1
        fi
        i=\$((i + 1))
    done
    if [ "\$missing" = "0" ]; then
        break
    fi
    ticks=\$((ticks + 1))
    if [ "\$ticks" -ge 1200 ]; then
        echo "L2_LIVENESS_FAILED reason=ping_timeout"
        i=1
        while [ "\$i" -le "\$NUM_VMS" ]; do
            if ! grep -Fq "ALIVE_VM_\${i}_CPUS=\${L2_VCPUS}" "/tmp/vm\${i}.out" 2>/dev/null; then
                echo "--- unresponsive vm \$i ---"
                tail -n 20 "/tmp/vm\${i}.out" 2>/dev/null || true
            fi
            i=\$((i + 1))
        done
        abort_with_diag "ping_timeout"
    fi
    usleep 50000
done

i=1
while [ "\$i" -le "\$NUM_VMS" ]; do
    pid=\$(cat "/tmp/vm\${i}.pid" 2>/dev/null || true)
    if [ -z "\$pid" ] || ! kill -0 "\$pid" 2>/dev/null; then
        echo "L2_LIVENESS_FAILED vm=\$i reason=died_after_ping"
        abort_with_diag "post_ping_dead_vm_\$i"
    fi
    i=\$((i + 1))
done

awk '/^(MemTotal|MemAvailable|AnonPages|Shmem|Slab|SUnreclaim|PageTables):/ {
    k = \$1; sub(":", "", k); out = out " " k "=" \$2 "kB"
} END { print "L1_MEMINFO" out }' /proc/meminfo

if [ -r /sys/module/airlock/parameters/stage2_faults_2m ]; then
    f2m=\$(cat /sys/module/airlock/parameters/stage2_faults_2m 2>/dev/null || echo '?')
    f4k=\$(cat /sys/module/airlock/parameters/stage2_faults_4k 2>/dev/null || echo '?')
    chits=""
    cmiss=""
    lmem=""
    if [ -r /sys/module/airlock/parameters/cwasm_cache_hits ]; then
        chits=" cwasm_cache_hits=\$(cat /sys/module/airlock/parameters/cwasm_cache_hits 2>/dev/null || echo '?')"
        cmiss=" cwasm_cache_misses=\$(cat /sys/module/airlock/parameters/cwasm_cache_misses 2>/dev/null || echo '?')"
    fi
    if [ -r /sys/module/airlock/parameters/linmem_committed_kib ]; then
        lmem=" linmem_committed_kib=\$(cat /sys/module/airlock/parameters/linmem_committed_kib 2>/dev/null || echo '?')"
    fi
    shm_en=\$(cat /sys/kernel/mm/transparent_hugepage/shmem_enabled 2>/dev/null | tr -d '\n' || echo '?')
    pcp_hf=\$(cat /proc/sys/vm/percpu_pagelist_high_fraction 2>/dev/null | tr -d '\n' || echo '?')
    echo "L1_AIRLOCK_STATS stage2_faults_2m=\$f2m stage2_faults_4k=\$f4k\${chits}\${cmiss}\${lmem} shmem_enabled=\$shm_en pcp_high_fraction=\$pcp_hf"
fi

echo "MANY_VMS_ALL_ALIVE mode=\$MODE count=\$NUM_VMS vcpus=\$L2_VCPUS ram=\$L2_RAM"

while IFS= read -r line; do
    line=\$(printf '%s' "\$line" | tr -d '\r')
    if [ "\$line" = "SHUTDOWN_ALL" ]; then
        break
    fi
done

i=1
while [ "\$i" -le "\$NUM_VMS" ]; do
    if [ ! -f "/tmp/vm\${i}.rc" ]; then
        pid=\$(cat "/tmp/vm\${i}.pid" 2>/dev/null || true)
        if [ -n "\$pid" ] && kill -0 "\$pid" 2>/dev/null; then
            printf 'poweroff -f\n' > "/tmp/vm\${i}.in"
        fi
    fi
    i=\$((i + 1))
done

ticks=0
while true; do
    alive=0
    i=1
    while [ "\$i" -le "\$NUM_VMS" ]; do
        if [ ! -f "/tmp/vm\${i}.rc" ]; then
            alive=1
            break
        fi
        i=\$((i + 1))
    done
    if [ "\$alive" = "0" ]; then
        break
    fi
    ticks=\$((ticks + 1))
    if [ "\$ticks" -ge 1800 ]; then
        echo "L2_SHUTDOWN_TIMEOUT forcing remaining processes"
        i=1
        while [ "\$i" -le "\$NUM_VMS" ]; do
            if [ ! -f "/tmp/vm\${i}.rc" ]; then
                pid=\$(cat "/tmp/vm\${i}.pid" 2>/dev/null || true)
                echo "L2_STILL_ALIVE vm=\$i pid=\$pid"
                if [ -n "\$pid" ]; then
                    pkill -9 -P "\$pid" 2>/dev/null || true
                    kill -9 "\$pid" 2>/dev/null || true
                fi
            fi
            i=\$((i + 1))
        done
        usleep 200000
        break
    fi
    usleep 50000
done

OK_COUNT=0
i=1
while [ "\$i" -le "\$NUM_VMS" ]; do
    rc=\$(cat "/tmp/vm\${i}.rc" 2>/dev/null || echo "missing")
    if [ "\$rc" = "0" ]; then
        OK_COUNT=\$((OK_COUNT + 1))
    else
        echo "L2_BAD_EXIT vm=\$i rc=\$rc"
    fi
    i=\$((i + 1))
done

$MODE_CLEANUP
echo "MANY_VMS_CLEAN_SHUTDOWN ok=\$OK_COUNT total=\$NUM_VMS"
usleep 100000
poweroff -f
EOF

L1_INITRD="$RUNTIME_DIR/initramfs-many-$MODE.cpio"
if [ "$MODE" = "airlock" ]; then
    "$STAGE_BIN" pack-cpio-overlay \
        --base "$LINUX_BLOBS_DIR/initramfs.cpio.gz" \
        --dst "$L1_INITRD" \
        --mkdir opt \
        --mkdir opt/many \
        --put "$LINUX_BLOBS_DIR/bzImage:opt/many/bzImage:0644" \
        --put "$LINUX_BLOBS_DIR/initramfs.cpio.gz:opt/many/initramfs.cpio.gz:0644" \
        --put "$RUNTIME_DIR/airlock-out/airlock.ko:opt/many/airlock.ko:0644" \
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
    "l1_ready": None,
    "l1_meminfo": None,
    "l1_airlock_stats": None,
    "all_alive": None,
    "clean_shutdown": None,
}
t_l1_ready = None
t_all_alive = None
l1_boot_s = None
all_vms_boot_and_verify_s = None
cpu_cum_until_alive_s = None
pty_eof = False

PROGRESS_PREFIXES = (
    "L1_READY ",
    "WAVE_READY ",
    "L1_MEMINFO ",
    "L1_AIRLOCK_STATS ",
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


def handle_line(raw_line):
    global t_l1_ready, t_all_alive, l1_boot_s, all_vms_boot_and_verify_s, cpu_cum_until_alive_s
    text = raw_line.decode("utf-8", "replace").rstrip("\r\n")
    if not text:
        return
    if text.startswith(PROGRESS_PREFIXES):
        print(f"[L1] {text}", flush=True)
    if text.startswith("L1_READY ") and t_l1_ready is None:
        t_l1_ready = time.monotonic()
        l1_boot_s = t_l1_ready - t_launch
        markers["l1_ready"] = text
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


try:
    boot_deadline = t_launch + 660.0
    while markers["all_alive"] is None:
        if proc.poll() is not None:
            drain_for(0.3)
            if line_buf:
                handle_line(line_buf)
                line_buf = b""
            raise RuntimeError(
                f"outer cloud-hypervisor exited unexpectedly (rc={proc.returncode}) before MANY_VMS_ALL_ALIVE; see {serial_log_path}"
            )
        if time.monotonic() > boot_deadline:
            raise TimeoutError(f"timed out waiting for MANY_VMS_ALL_ALIVE; see {serial_log_path}")
        pump_once(0.1)

    # Settle for 2s, then measure steady-state CPU ticks and sample memory every 1s.
    drain_for(2.0)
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
