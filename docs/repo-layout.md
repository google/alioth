# Single-Repo Layout Proposal (`alioth-vmm`)

External deltas are tiny (`wasmtime`: 2 commits, `+325/-49`; `linux-7.4`: 1 commit, `+566/-69`;
`motor-os`: 0 patches). Consolidate into **`alioth-vmm`** with `deps.toml`, `patches/`, a
gitignored `.deps/` cache, and a Rust `xtask` CLI.

## Options

| Option               | Mechanism                    | Pros / Cons                                |
|----------------------|------------------------------|--------------------------------------------|
| **A (Recommended)**  | Single repo (`alioth-vmm`) + | One checkout, selective profiles, mirror   |
|                      | `deps.toml` + `patches/` +   | reuse, clean `sync`/`export`; strip        |
|                      | `xtask` + `internal/` subdir | `internal/` before pushing publicly.       |
| **B (Submodules)**   | Git submodules + apply hook  | Dirty-submodule friction, 4+ GiB kernels,  |
|                      |                              | cannot hold private overlays or blobs.     |
| **C (Dual Overlay)** | Option A (public repo) +     | Clean public/private split; two repos      |
|                      | separate overlay repo        | (`AIRLOCK_OVERLAY`) instead of one.        |

## Proposed Structure (Option C)

```text
alioth-vmm/
|-- deps.toml                  # Pinned upstream URL, rev, patch dir, and profiles
|-- xtask/                     # `cargo xtask deps {sync,export,status}` + build/test
|-- patches/                   # Public `git format-patch` series (wasmtime/, linux-7.4/)
|-- guest-images/              # Reproducible `alpine.raw` + `initramfs` builder -> `.deps/`
|-- internal/                  # Optional gitignored private overlay repository
|   |-- deps.toml              # Extra overlay dependency and bundle manifest
|   `-- patches/               # Overlay-only patches, scripts, tests, and docs
|-- docs/                      # Design docs, validation, and benchmark reports
|-- .cargo/config.toml         # `[alias] xtask` (workspace `[patch]` -> `.deps/wasmtime`)
`-- .deps/                     # Gitignored patched checkouts, toolchains, and guest blobs
```

## Key Mechanics

- **Safe `sync` / `export`:** `xtask deps sync --profile airlock|motor|all` clones via optional
  local mirrors (`*_MIRROR`), runs `git am --3way`, and writes `.patch-stamp` (no-op when clean;
  refuses to overwrite dirty edits). `xtask deps export <dep>` regenerates `patches/<dep>/*.patch`
  via `git format-patch --zero-commit --no-signature`.
- **Cargo path deps:** Drop hardcoded `../wasmtime` `[patch]` lines; point `[patch]` entries to
  `.deps/wasmtime` (bootstrapped once by `./scripts/bootstrap.sh`). Point excluded
  `tests/{kernel,kloader,moto-sys,motor-io-host}` to `../../.deps/motor-os`.
- **Guest artifacts:** Build `bzImage` from `.deps/linux-7.4`; cache `alpine.raw` and
  `initramfs.cpio.gz` under `.deps/guest-images/` (and any optional overlay bundles under
  `.deps/`).

## Open Decisions

1. **Option A** (single repo) vs. **Option C** (strict public/private overlay split)?
2. Keep `posk-io/wasmtime` as a fallback git URL in `Cargo.toml`, or require `bootstrap.sh`?
3. Skip or fail optional overlay tests when those profiles are not synced?
