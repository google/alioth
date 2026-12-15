#!/bin/sh
# Connects to the Motor OS guest (`motor@192.168.4.2:2222` on `vmm-io-tap`) started by
# `run-motor-os.sh`, `run-nested-motor-os.sh`, `run-nested-linux.sh`, or
# `run-airlock-linux-motor-os.sh --passthrough-{net,all}`.
set -e

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
MOTO_ROOT="${MOTO_ROOT:-$REPO_ROOT/.deps/motor-os}"
MOTO_DIR="${MOTO_DIR:-$MOTO_ROOT/vm_images/release}"
KEY="${MOTO_SSH_KEY:-$MOTO_DIR/test.key}"

if [ ! -f "$KEY" ]; then
    echo "ssh-into-motor-os: SSH key '$KEY' not found (override with MOTO_SSH_KEY)" >&2
    exit 1
fi

TARGET_HOST="${MOTO_SSH_HOST:-192.168.4.2}"

exec ssh \
    -F /dev/null \
    -o ProxyCommand=none \
    -o IdentitiesOnly=yes \
    -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null \
    -i "$KEY" \
    -p 2222 \
    "motor@$TARGET_HOST" \
    "$@"
