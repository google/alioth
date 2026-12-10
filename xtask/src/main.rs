//! Repository dependency, patch, build, and test orchestrator (`cargo xtask ...`).
//!
//! Reads `deps.toml` at the repository root and automatically merges an optional nested overlay
//! from `internal/deps.toml` (or `$AIRLOCK_OVERLAY/deps.toml`).

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

#[derive(Debug, Clone)]
struct DepSpec {
    name: String,
    origin: String,
    profiles: Vec<String>,
    repo: String,
    rev: String,
    patches: PathBuf,
    mirror_env: Option<String>,
    shallow: bool,
    submodules: bool,
}

#[derive(Debug, Clone)]
struct BundleSpec {
    name: String,
    origin: String,
    base_dir: PathBuf,
    profiles: Vec<String>,
    stage_script: PathBuf,
    out_dir: PathBuf,
}

#[derive(Debug, Default)]
struct Manifest {
    deps: BTreeMap<String, DepSpec>,
    bundles: BTreeMap<String, BundleSpec>,
    overlay_dir: Option<PathBuf>,
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("xtask error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<(), String> {
    let repo_root = find_repo_root()?;
    let manifest = load_manifest(&repo_root)?;

    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return Ok(());
    };

    match cmd {
        "-h" | "--help" | "help" => {
            print_usage();
            Ok(())
        }
        "deps" => run_deps(&repo_root, &manifest, &args[1..]),
        "build" => run_build(&repo_root, &args[1..]),
        "test" => run_test(&repo_root, &manifest, &args[1..]),
        other => Err(format!("unknown subcommand '{other}' (run `cargo xtask help`)")),
    }
}

fn print_usage() {
    println!(
        "\
Usage: cargo xtask <command> [args]

Commands:
  deps status                          Show status of all deps, patches, and overlay
  deps sync [--profile P] [--reset] [NAME...]
                                       Materialize & patch deps into `.deps/` and update
                                       `.cargo/config.toml` (P: core,airlock,motor,all)
  deps export <NAME>                   Export `.deps/<NAME>` commits back to `patches/<NAME>/`
  deps cargo-config                    Regenerate `.cargo/config.toml`
  build vmm                            Build release musl VMM hosts + Wasm modules
  build airlock [--kdir DIR]           Build L1 kernel + airlock.ko via vmm-core-kmod/build.sh
  test unit                            Run vmm-core + vmm-tests library unit tests
  test boot                            Run VMM end-to-end boot_vms integration suite"
    );
}

fn find_repo_root() -> Result<PathBuf, String> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| "cannot resolve repo root from xtask/Cargo.toml".to_string())
}

fn detect_overlay(repo_root: &Path) -> Option<PathBuf> {
    if let Ok(env_val) = env::var("AIRLOCK_OVERLAY") {
        let p = PathBuf::from(env_val);
        if p.join("deps.toml").is_file() {
            return Some(p);
        }
    }
    for rel in ["internal", ".overlay"] {
        let p = repo_root.join(rel);
        if p.join("deps.toml").is_file() {
            return Some(p);
        }
    }
    None
}

fn load_manifest(repo_root: &Path) -> Result<Manifest, String> {
    let mut m = Manifest::default();
    let root_toml = repo_root.join("deps.toml");
    parse_deps_toml(&root_toml, repo_root, "public", &mut m)?;
    if let Some(overlay) = detect_overlay(repo_root) {
        let ov_toml = overlay.join("deps.toml");
        parse_deps_toml(&ov_toml, &overlay, "internal", &mut m)?;
        m.overlay_dir = Some(overlay);
    }
    Ok(m)
}

fn parse_deps_toml(
    path: &Path,
    base_dir: &Path,
    origin: &str,
    out: &mut Manifest,
) -> Result<(), String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;

    let mut sections: BTreeMap<(String, String), BTreeMap<String, String>> = BTreeMap::new();
    let mut current: Option<(String, String)> = None;

    for (lineno, raw) in text.lines().enumerate() {
        let line = strip_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let hdr = &line[1..line.len() - 1].trim();
            let Some((kind, name)) = hdr.split_once('.') else {
                return Err(format!(
                    "{}:{}: invalid section header '[{hdr}]'",
                    path.display(),
                    lineno + 1
                ));
            };
            let key = (kind.trim().to_string(), name.trim().to_string());
            sections.entry(key.clone()).or_default();
            current = Some(key);
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(format!(
                "{}:{}: expected key = value",
                path.display(),
                lineno + 1
            ));
        };
        let Some(ref sec) = current else {
            return Err(format!(
                "{}:{}: key outside any [dep.*]/[bundle.*] section",
                path.display(),
                lineno + 1
            ));
        };
        sections
            .entry(sec.clone())
            .or_default()
            .insert(k.trim().to_string(), v.trim().to_string());
    }

    for ((kind, name), kv) in sections {
        match kind.as_str() {
            "dep" => {
                let profiles = parse_string_list(kv.get("profiles").map(String::as_str).unwrap_or("[]"))?;
                let repo = parse_string(
                    kv.get("repo")
                        .ok_or_else(|| format!("[dep.{name}] missing 'repo'"))?,
                )?;
                let rev = parse_string(
                    kv.get("rev")
                        .ok_or_else(|| format!("[dep.{name}] missing 'rev'"))?,
                )?;
                let patches_rel = parse_string(
                    kv.get("patches")
                        .ok_or_else(|| format!("[dep.{name}] missing 'patches'"))?,
                )?;
                let mirror_env = kv
                    .get("mirror_env")
                    .map(|s| parse_string(s))
                    .transpose()?;
                let shallow = kv
                    .get("shallow")
                    .map(|s| s == "true")
                    .unwrap_or(true);
                let submodules = kv
                    .get("submodules")
                    .map(|s| s == "true")
                    .unwrap_or(false);
                out.deps.insert(
                    name.clone(),
                    DepSpec {
                        name,
                        origin: origin.to_string(),
                        profiles,
                        repo,
                        rev,
                        patches: base_dir.join(patches_rel),
                        mirror_env,
                        shallow,
                        submodules,
                    },
                );
            }
            "bundle" => {
                let profiles = parse_string_list(kv.get("profiles").map(String::as_str).unwrap_or("[]"))?;
                let script_rel = parse_string(
                    kv.get("stage_script")
                        .ok_or_else(|| format!("[bundle.{name}] missing 'stage_script'"))?,
                )?;
                let out_rel = parse_string(
                    kv.get("out_dir")
                        .ok_or_else(|| format!("[bundle.{name}] missing 'out_dir'"))?,
                )?;
                out.bundles.insert(
                    name.clone(),
                    BundleSpec {
                        name,
                        origin: origin.to_string(),
                        base_dir: base_dir.to_path_buf(),
                        profiles,
                        stage_script: base_dir.join(script_rel),
                        out_dir: PathBuf::from(out_rel),
                    },
                );
            }
            other => {
                return Err(format!("{}: unknown section kind '{other}'", path.display()));
            }
        }
    }
    Ok(())
}

fn strip_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut prev_esc = false;
    for (idx, ch) in line.char_indices() {
        if ch == '"' && !prev_esc {
            in_quotes = !in_quotes;
        } else if ch == '#' && !in_quotes {
            return &line[..idx];
        }
        prev_esc = ch == '\\' && !prev_esc;
    }
    line
}

fn parse_string(val: &str) -> Result<String, String> {
    let s = val.trim();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        Ok(s[1..s.len() - 1].to_string())
    } else {
        Err(format!("expected quoted string, got '{s}'"))
    }
}

fn parse_string_list(val: &str) -> Result<Vec<String>, String> {
    let s = val.trim();
    if !(s.starts_with('[') && s.ends_with(']')) {
        return Err(format!("expected [...] list, got '{s}'"));
    }
    let inner = s[1..s.len() - 1].trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    inner.split(',').map(parse_string).collect()
}

fn sorted_patch_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut files = Vec::new();
    let rd = fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
    for entry in rd {
        let entry = entry.map_err(|e| format!("read_dir entry: {e}"))?;
        let p = entry.path();
        if p.extension().and_then(|s| s.to_str()) == Some("patch") && p.is_file() {
            files.push(p);
        }
    }
    files.sort();
    Ok(files)
}

fn compute_patch_stamp(dep: &DepSpec) -> Result<String, String> {
    let patches = sorted_patch_files(&dep.patches)?;
    let mut payload = format!("rev={}\n", dep.rev);
    for p in &patches {
        let out = Command::new("sha256sum")
            .arg(p)
            .output()
            .map_err(|e| format!("failed to run sha256sum: {e}"))?;
        if !out.status.success() {
            return Err(format!("sha256sum failed on {}", p.display()));
        }
        let hash = String::from_utf8_lossy(&out.stdout)
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_string();
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        payload.push_str(&format!("{name}:{hash}\n"));
    }
    // Hash the combined payload deterministically with sha256sum.
    let mut child = Command::new("sha256sum")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn sha256sum: {e}"))?;
    {
        use std::io::Write;
        let stdin = child.stdin.as_mut().ok_or("failed to open sha256sum stdin")?;
        stdin
            .write_all(payload.as_bytes())
            .map_err(|e| format!("failed to write sha256sum stdin: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("sha256sum wait failed: {e}"))?;
    Ok(String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_string())
}

fn git_output(dir: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .map_err(|e| format!("git {:?} in {}: {e}", args, dir.display()))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "git {:?} in {} failed: {}",
            args,
            dir.display(),
            stderr.trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn git_run(dir: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Result<(), String> {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(dir).args(args);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let status = cmd
        .status()
        .map_err(|e| format!("git {:?} in {}: {e}", args, dir.display()))?;
    if !status.success() {
        return Err(format!("git {:?} in {} exited with {status}", args, dir.display()));
    }
    Ok(())
}

fn is_git_dirty(dir: &Path) -> Result<bool, String> {
    let out = git_output(dir, &["status", "--porcelain", "--untracked-files=no"])?;
    Ok(!out.is_empty())
}

fn read_stamp(dir: &Path) -> Option<(String, String)> {
    let text = fs::read_to_string(dir.join(".patch-stamp")).ok()?;
    let mut patch_hash = None;
    let mut head_sha = None;
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("patch_hash=") {
            patch_hash = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("head_sha=") {
            head_sha = Some(v.trim().to_string());
        }
    }
    Some((patch_hash?, head_sha?))
}

fn write_stamp(dir: &Path, patch_hash: &str, head_sha: &str) -> Result<(), String> {
    let content = format!("patch_hash={patch_hash}\nhead_sha={head_sha}\n");
    fs::write(dir.join(".patch-stamp"), content)
        .map_err(|e| format!("failed to write .patch-stamp: {e}"))
}

fn write_cargo_config(repo_root: &Path) -> Result<(), String> {
    let cargo_dir = repo_root.join(".cargo");
    fs::create_dir_all(&cargo_dir)
        .map_err(|e| format!("failed to create {}: {e}", cargo_dir.display()))?;
    let wasmtime_dir = repo_root.join(".deps/wasmtime/crates/wasmtime");
    let mut cfg = String::from(
        "# Generated by `cargo xtask deps sync` — do not commit.\n\
         [alias]\n\
         xtask = \"run --package xtask --\"\n",
    );
    if wasmtime_dir.is_dir() {
        cfg.push_str(
            "\n[patch.\"https://github.com/posk-io/wasmtime.git\"]\n\
             wasmtime = { path = \".deps/wasmtime/crates/wasmtime\" }\n\
             wasmtime-wasi = { path = \".deps/wasmtime/crates/wasi\" }\n",
        );
    }
    fs::write(cargo_dir.join("config.toml"), cfg)
        .map_err(|e| format!("failed to write .cargo/config.toml: {e}"))
}

fn run_deps(repo_root: &Path, manifest: &Manifest, args: &[String]) -> Result<(), String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err("expected `deps status|sync|export|cargo-config`".to_string());
    };
    match sub {
        "status" => deps_status(repo_root, manifest),
        "sync" => deps_sync(repo_root, manifest, &args[1..]),
        "export" => deps_export(repo_root, manifest, &args[1..]),
        "cargo-config" => {
            write_cargo_config(repo_root)?;
            println!("Updated {}", repo_root.join(".cargo/config.toml").display());
            Ok(())
        }
        other => Err(format!("unknown `deps` subcommand '{other}'")),
    }
}

fn deps_status(repo_root: &Path, manifest: &Manifest) -> Result<(), String> {
    match &manifest.overlay_dir {
        Some(ov) => println!("Overlay: {}", ov.display()),
        None => println!("Overlay: none (public-only mode)"),
    }
    println!(
        "Cargo config: {}",
        if repo_root.join(".cargo/config.toml").is_file() {
            "present"
        } else {
            "MISSING (run scripts/bootstrap.sh or `cargo xtask deps cargo-config`)"
        }
    );
    println!();
    println!(
        "{:<18} {:<10} {:<10} {:<8} {}",
        "DEPENDENCY", "ORIGIN", "REV", "PATCHES", "STATE"
    );
    println!("{}", "-".repeat(78));

    let deps_dir = repo_root.join(".deps");
    for dep in manifest.deps.values() {
        let dir = deps_dir.join(&dep.name);
        let patches = sorted_patch_files(&dep.patches)?;
        let expected_hash = compute_patch_stamp(dep)?;
        let state = if !dir.join(".git").exists() {
            "MISSING".to_string()
        } else {
            let dirty = is_git_dirty(&dir).unwrap_or(true);
            let head = git_output(&dir, &["rev-parse", "HEAD"]).unwrap_or_default();
            match read_stamp(&dir) {
                Some((sh, shead)) if !dirty && sh == expected_hash && shead == head => {
                    "OK (stamped)".to_string()
                }
                Some((_, shead)) if dirty || shead != head => {
                    "DIRTY / LOCAL EDITS (run `deps export` or `sync --reset`)".to_string()
                }
                Some(_) => "STALE (patches changed; run `deps sync`)".to_string(),
                None if dirty => "DIRTY (no stamp)".to_string(),
                None => "UNSTAMPED".to_string(),
            }
        };
        let short_rev = &dep.rev[..dep.rev.len().min(10)];
        println!(
            "{:<18} {:<10} {:<10} {:<8} {}",
            dep.name,
            dep.origin,
            short_rev,
            patches.len(),
            state
        );
    }

    for b in manifest.bundles.values() {
        let dir = repo_root.join(&b.out_dir);
        let state = if dir.is_dir() { "PRESENT" } else { "MISSING" };
        println!(
            "{:<18} {:<10} {:<10} {:<8} {}",
            b.name, b.origin, "bundle", "-", state
        );
    }
    let guest_imgs = deps_dir.join("guest-images");
    println!(
        "{:<18} {:<10} {:<10} {:<8} {}",
        "guest-images",
        "public",
        "blobs",
        "-",
        if guest_imgs.join("alpine.raw").is_file() {
            "PRESENT"
        } else {
            "MISSING"
        }
    );
    Ok(())
}

fn deps_sync(repo_root: &Path, manifest: &Manifest, args: &[String]) -> Result<(), String> {
    let mut profiles: BTreeSet<String> = BTreeSet::new();
    let mut explicit_names: Vec<String> = Vec::new();
    let mut reset = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--reset" => reset = true,
            "--profile" => {
                i += 1;
                let val = args.get(i).ok_or("--profile requires a value")?;
                for p in val.split(',') {
                    if !p.is_empty() {
                        profiles.insert(p.to_string());
                    }
                }
            }
            s if s.starts_with("--profile=") => {
                for p in s["--profile=".len()..].split(',') {
                    if !p.is_empty() {
                        profiles.insert(p.to_string());
                    }
                }
            }
            s if s.starts_with('-') => return Err(format!("unknown flag '{s}'")),
            name => explicit_names.push(name.to_string()),
        }
        i += 1;
    }

    if profiles.is_empty() && explicit_names.is_empty() {
        profiles.insert("airlock".to_string());
    }

    let select_all = profiles.contains("all");
    let deps_dir = repo_root.join(".deps");
    fs::create_dir_all(&deps_dir)
        .map_err(|e| format!("failed to create {}: {e}", deps_dir.display()))?;

    let mut matched_any = false;
    for dep in manifest.deps.values() {
        let selected = select_all
            || explicit_names.iter().any(|n| n == &dep.name)
            || dep.profiles.iter().any(|p| profiles.contains(p));
        if !selected {
            continue;
        }
        matched_any = true;
        sync_one_dep(&deps_dir, dep, reset)?;
    }

    for bundle in manifest.bundles.values() {
        let selected = select_all
            || explicit_names.iter().any(|n| n == &bundle.name)
            || bundle.profiles.iter().any(|p| profiles.contains(p));
        if !selected {
            continue;
        }
        matched_any = true;
        let out_dir = repo_root.join(&bundle.out_dir);
        println!(
            "[xtask] Staging bundle '{}' via {} -> {} ...",
            bundle.name,
            bundle.stage_script.display(),
            out_dir.display()
        );
        let status = Command::new(&bundle.stage_script)
            .arg(&out_dir)
            .current_dir(&bundle.base_dir)
            .status()
            .map_err(|e| format!("failed to run {}: {e}", bundle.stage_script.display()))?;
        if !status.success() {
            return Err(format!("bundle '{}' stage script exited with {status}", bundle.name));
        }
    }

    if !matched_any {
        return Err("no matching dependencies or bundles selected".to_string());
    }

    write_cargo_config(repo_root)?;
    Ok(())
}

fn resolve_fetch_source(dep: &DepSpec) -> String {
    if let Some(ref env_name) = dep.mirror_env {
        if let Ok(val) = env::var(env_name) {
            if !val.is_empty() {
                return val;
            }
        }
    }
    if let Ok(cache_root) = env::var("AIRLOCK_MIRROR_DIR") {
        let candidate = PathBuf::from(cache_root).join(&dep.name);
        if candidate.exists() {
            return candidate.to_string_lossy().into_owned();
        }
    }
    dep.repo.clone()
}

fn sync_one_dep(deps_dir: &Path, dep: &DepSpec, reset: bool) -> Result<(), String> {
    let dir = deps_dir.join(&dep.name);
    let expected_hash = compute_patch_stamp(dep)?;
    let patches = sorted_patch_files(&dep.patches)?;

    if dir.join(".git").exists() {
        let dirty = is_git_dirty(&dir)?;
        let head = git_output(&dir, &["rev-parse", "HEAD"])?;
        if let Some((sh, shead)) = read_stamp(&dir) {
            if !dirty && sh == expected_hash && shead == head {
                println!("[xtask] {}: up-to-date ({} patch(es))", dep.name, patches.len());
                return Ok(());
            }
            if (dirty || shead != head) && !reset {
                return Err(format!(
                    "{} has local edits or commits in {}; run `cargo xtask deps export {}` \
                     to save them or `cargo xtask deps sync {} --reset` to discard",
                    dep.name,
                    dir.display(),
                    dep.name,
                    dep.name
                ));
            }
        } else if dirty && !reset {
            return Err(format!(
                "{} is dirty without a stamp in {}; re-run with `--reset` to overwrite",
                dep.name,
                dir.display()
            ));
        }
        // Reset cleanly to pinned base rev (fetching if needed).
        let _ = Command::new("git")
            .arg("-C")
            .arg(&dir)
            .args(["am", "--abort"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let has_rev = Command::new("git")
            .arg("-C")
            .arg(&dir)
            .args(["cat-file", "-e", &format!("{}^{{commit}}", dep.rev)])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !has_rev {
            let src = resolve_fetch_source(dep);
            let mut fetch_args = vec!["fetch"];
            if dep.shallow {
                fetch_args.push("--depth");
                fetch_args.push("1");
            }
            fetch_args.push(&src);
            fetch_args.push(&dep.rev);
            git_run(&dir, &fetch_args, &[])?;
        }
        git_run(&dir, &["checkout", "-f", "-B", "airlock-patched", &dep.rev], &[])?;
        git_run(&dir, &["clean", "-fd"], &[])?;
    } else {
        let src = resolve_fetch_source(dep);
        println!("[xtask] {}: fetching {} from {} ...", dep.name, &dep.rev[..10], src);
        fs::create_dir_all(&dir)
            .map_err(|e| format!("failed to create {}: {e}", dir.display()))?;
        git_run(&dir, &["init", "-q"], &[])?;
        git_run(&dir, &["remote", "add", "origin", &dep.repo], &[])?;
        let mut fetch_args = vec!["fetch"];
        if dep.shallow {
            fetch_args.push("--depth");
            fetch_args.push("1");
        }
        fetch_args.push(&src);
        fetch_args.push(&dep.rev);
        git_run(&dir, &fetch_args, &[])?;
        git_run(&dir, &["checkout", "-q", "-B", "airlock-patched", "FETCH_HEAD"], &[])?;
        if dep.submodules {
            git_run(&dir, &["submodule", "update", "--init", "--recursive", "--depth", "1"], &[])?;
        }
    }

    if !patches.is_empty() {
        println!(
            "[xtask] {}: applying {} patch(es) from {} ...",
            dep.name,
            patches.len(),
            dep.patches.display()
        );
        let mut am_args: Vec<String> = vec![
            "am".to_string(),
            "--3way".to_string(),
            "--keep-cr".to_string(),
        ];
        for p in &patches {
            am_args.push(p.to_string_lossy().into_owned());
        }
        let refs: Vec<&str> = am_args.iter().map(String::as_str).collect();
        git_run(
            &dir,
            &refs,
            &[
                ("GIT_COMMITTER_NAME", "airlock-xtask"),
                ("GIT_COMMITTER_EMAIL", "noreply@local"),
            ],
        )?;
    }

    let head = git_output(&dir, &["rev-parse", "HEAD"])?;
    write_stamp(&dir, &expected_hash, &head)?;
    println!("[xtask] {}: ready at {}", dep.name, &head[..10]);
    Ok(())
}

fn deps_export(repo_root: &Path, manifest: &Manifest, args: &[String]) -> Result<(), String> {
    let name = args
        .first()
        .ok_or("usage: `cargo xtask deps export <dep_name>`")?;
    let dep = manifest
        .deps
        .get(name)
        .ok_or_else(|| format!("unknown dependency '{name}'"))?;
    let dir = repo_root.join(".deps").join(&dep.name);
    if !dir.join(".git").exists() {
        return Err(format!("{} is not materialized in {}", dep.name, dir.display()));
    }
    if is_git_dirty(&dir)? {
        return Err(format!(
            "{} has uncommitted tracked changes in {}; commit them in {} first",
            dep.name,
            dir.display(),
            dir.display()
        ));
    }
    fs::create_dir_all(&dep.patches)
        .map_err(|e| format!("failed to create {}: {e}", dep.patches.display()))?;
    for old in sorted_patch_files(&dep.patches)? {
        fs::remove_file(&old)
            .map_err(|e| format!("failed to remove {}: {e}", old.display()))?;
    }
    let range = format!("{}..HEAD", dep.rev);
    let out_dir = dep.patches.to_string_lossy().into_owned();
    git_run(
        &dir,
        &[
            "format-patch",
            "--zero-commit",
            "--no-signature",
            "--no-stat",
            "-N",
            &range,
            "-o",
            &out_dir,
        ],
        &[],
    )?;
    let new_hash = compute_patch_stamp(dep)?;
    let head = git_output(&dir, &["rev-parse", "HEAD"])?;
    write_stamp(&dir, &new_hash, &head)?;
    let exported = sorted_patch_files(&dep.patches)?;
    println!(
        "[xtask] Exported {} patch(es) for '{}' into {}",
        exported.len(),
        dep.name,
        dep.patches.display()
    );
    Ok(())
}

fn run_build(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let target = args.first().map(String::as_str).unwrap_or("vmm");
    match target {
        "vmm" => {
            let status = Command::new("cargo")
                .current_dir(repo_root)
                .args(["build", "--release", "--target=x86_64-unknown-linux-musl"])
                .status()
                .map_err(|e| format!("cargo build failed: {e}"))?;
            if !status.success() {
                return Err(format!("cargo build exited with {status}"));
            }
            Ok(())
        }
        "airlock" => {
            let status = Command::new(repo_root.join("vmm-core-kmod/build.sh"))
                .current_dir(repo_root)
                .args(&args[1..])
                .status()
                .map_err(|e| format!("vmm-core-kmod/build.sh failed: {e}"))?;
            if !status.success() {
                return Err(format!("vmm-core-kmod/build.sh exited with {status}"));
            }
            Ok(())
        }
        other => Err(format!("unknown build target '{other}' (expected vmm|airlock)")),
    }
}

fn run_test(repo_root: &Path, _manifest: &Manifest, args: &[String]) -> Result<(), String> {
    let suite = args.first().map(String::as_str).unwrap_or("unit");
    match suite {
        "unit" => {
            for crate_args in [
                &["test", "-p", "vmm-core"][..],
                &["test", "-p", "vmm-tests", "--lib"][..],
            ] {
                let status = Command::new("cargo")
                    .current_dir(repo_root)
                    .args(crate_args)
                    .status()
                    .map_err(|e| format!("cargo test failed: {e}"))?;
                if !status.success() {
                    return Err(format!("cargo {:?} exited with {status}", crate_args));
                }
            }
            Ok(())
        }
        "boot" => {
            let status = Command::new("cargo")
                .current_dir(repo_root)
                .args([
                    "test",
                    "--release",
                    "-p",
                    "vmm-tests",
                    "--test",
                    "boot_vms",
                    "--",
                    "--test-threads=1",
                ])
                .status()
                .map_err(|e| format!("cargo test boot_vms failed: {e}"))?;
            if !status.success() {
                return Err(format!("boot_vms exited with {status}"));
            }
            Ok(())
        }
        other => Err(format!("unknown test suite '{other}' (expected unit|boot)")),
    }
}
