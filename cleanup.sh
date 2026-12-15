#!/usr/bin/env bash
# Clear all generated build, kernel-module, test, and fuzzer artifacts from the repository.
# Preserves `.deps/` (synced upstream trees and guest image blobs) and any local overlays.
set -euo pipefail

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
if [[ -z "$REPO_ROOT" || "$REPO_ROOT" == "/" ]]; then
    echo "cleanup.sh: refusing to operate on invalid REPO_ROOT='$REPO_ROOT'" >&2
    exit 1
fi

DRY_RUN=0

usage() {
    cat <<'EOF'
Usage: ./cleanup.sh [-n | --dry-run] [-h | --help]

Remove all generated code and build artifacts from the repository:
  - Workspace Cargo & build output directory (`target/`, including `airlock/`,
    `linux-kbuild*`, `motor/`, `test-guest/`, `vm-runtime/`, Wasm/cwasm, etc.)
  - Standalone Cargo `target/` directories for excluded crates (`tests/kernel`,
    `tests/kloader`, `tests/moto-sys`, `tests/motor-io-host`, `tests/test-init`,
    `vmm-core-kmod/rust`, `fuzz`) and untracked `tests/moto-sys/Cargo.lock`
  - Out-of-tree Kbuild artifacts in `vmm-core-kmod/` and `vmm-core-kmod/c/`
    (`*.ko`, `*.o`, `*.mod*`, `*.symvers`, `*.order`, `.*cmd`, `.tmp_versions/`)
  - Fuzzer runtime outputs (`fuzz/corpus/`, `fuzz/artifacts/`)
  - Ad-hoc local test directory (`local_test/`)

Preserves `.deps/` (synced upstream checkouts and guest image blobs) and any
optional overlay repositories.

Options:
  -n, --dry-run   Show what would be removed without deleting anything
  -h, --help      Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -n|--dry-run)
            DRY_RUN=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "cleanup.sh: unknown option '$1'" >&2
            usage >&2
            exit 2
            ;;
    esac
done

TARGETS=()

add_if_exists() {
    local rel="$1"
    local full="$REPO_ROOT/$rel"
    if [[ -e "$full" || -L "$full" ]]; then
        TARGETS+=("$rel")
    fi
}

# 1. Top-level Cargo target/ (includes Wasm/cwasm, airlock, linux-kbuild*,
#    motor, test-guest, vm-runtime, and packaged archives) and local_test/.
add_if_exists "target"
add_if_exists "local_test"

# 2. Standalone Cargo target/ directories for workspace-excluded crates,
#    untracked library lockfile, and fuzz runtime outputs.
for rel in \
    "tests/kernel/target" \
    "tests/kloader/target" \
    "tests/moto-sys/target" \
    "tests/moto-sys/Cargo.lock" \
    "tests/motor-io-host/target" \
    "tests/test-init/target" \
    "vmm-core-kmod/rust/target" \
    "fuzz/target" \
    "fuzz/corpus" \
    "fuzz/artifacts"
do
    add_if_exists "$rel"
done

# 3. In-tree Kbuild artifacts under vmm-core-kmod/ and vmm-core-kmod/c/.
add_if_exists "vmm-core-kmod/.tmp_versions"
for kmod_sub in "vmm-core-kmod" "vmm-core-kmod/c"; do
    kmod_dir="$REPO_ROOT/$kmod_sub"
    if [[ -d "$kmod_dir" ]]; then
        while IFS= read -r -d '' f; do
            TARGETS+=("${f#"$REPO_ROOT/"}")
        done < <(
            find "$kmod_dir" -maxdepth 1 -type f \( \
                -name '*.o' \
                -o -name '*.o_shipped' \
                -o -name '*.ko' \
                -o -name '*.ko.unsigned' \
                -o -name '*.mod' \
                -o -name '*.mod.c' \
                -o -name '*.symvers' \
                -o -name '*.order' \
                -o -name '.*cmd' \
                -o -name '*.o.d' \
                -o -name '*.o.symversions' \
                -o -name '*.o.ur-safe' \
                -o -name 'modules.builtin*' \
            \) -print0 | LC_ALL=C sort -z
        )
    fi
done

if [[ ${#TARGETS[@]} -eq 0 ]]; then
    echo "Nothing to clean."
    exit 0
fi

for rel in "${TARGETS[@]}"; do
    full="$REPO_ROOT/$rel"
    if [[ "$DRY_RUN" -eq 1 ]]; then
        size="$(du -sh "$full" 2>/dev/null | awk '{print $1}' || true)"
        printf '[dry-run] would remove %-46s (%s)\n' "$rel" "${size:-?}"
    else
        echo "Removing $rel"
        rm -rf -- "$full"
    fi
done

if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "Dry run complete (${#TARGETS[@]} item(s) matched; nothing removed)."
else
    echo "Cleanup complete (${#TARGETS[@]} item(s) removed)."
fi
