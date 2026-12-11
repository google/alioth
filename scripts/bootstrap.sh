#!/usr/bin/env bash
# Bootstrap `.deps/wasmtime` and generated `.cargo/config.toml` on a fresh clone so
# `cargo xtask` and workspace Cargo commands resolve patched Wasmtime immediately.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEPS_DIR="$REPO_ROOT/.deps"
WASMTIME_DIR="$DEPS_DIR/wasmtime"
WASMTIME_REPO="https://github.com/bytecodealliance/wasmtime.git"
WASMTIME_REV="964afb413a7ff0c1c6641cc68bb3f7416268bf44"
PATCH_DIR="$REPO_ROOT/patches/wasmtime"

mkdir -p "$DEPS_DIR"

if [[ ! -d "$WASMTIME_DIR/.git" ]]; then
    SRC="${WASMTIME_MIRROR:-$WASMTIME_REPO}"
    echo "[bootstrap] Fetching wasmtime @ $WASMTIME_REV from $SRC ..."
    mkdir -p "$WASMTIME_DIR"
    git -C "$WASMTIME_DIR" init -q
    git -C "$WASMTIME_DIR" remote add origin "$WASMTIME_REPO"
    git -C "$WASMTIME_DIR" fetch --depth 1 "$SRC" "$WASMTIME_REV"
    git -C "$WASMTIME_DIR" checkout -q -B airlock-patched FETCH_HEAD
    shopt -s nullglob
    patches=("$PATCH_DIR"/*.patch)
    if [[ ${#patches[@]} -gt 0 ]]; then
        GIT_COMMITTER_NAME="airlock-xtask" \
        GIT_COMMITTER_EMAIL="noreply@local" \
            git -C "$WASMTIME_DIR" am --3way --keep-cr "${patches[@]}"
    fi
fi

echo "[bootstrap] Ready. Run 'cargo xtask deps status' or 'cargo xtask deps sync --profile airlock'."
