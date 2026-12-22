// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Christopher Maniut (Void-Compute)

//! Populate the embedded ghost-deps fallback from the official
//! Void-Compute/ghost-deps repository at compile time.
//!
//! Resolution order:
//!   1. `GHOST_DEPS_DIR` (a checkout containing `manifest/stable.toml` and
//!      `lock/stable.lock.json`)
//!   2. `ghost-deps/` or `../ghost-deps/` relative to the Cargo package
//!   3. The official raw repository (override with `GHOST_DEPS_URL`)
//!
//! Ghost still queries the live repository at runtime. The files generated here
//! are only the offline fallback baked into the binary.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const DEFAULT_REPO_BASE: &str = "https://raw.githubusercontent.com/Void-Compute/ghost-deps/main";
const MANIFEST_REL: &str = "manifest/stable.toml";
const LOCK_REL: &str = "lock/stable.lock.json";

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    for key in [
        "GHOST_DEPS_DIR",
        "GHOST_DEPS_MANIFEST",
        "GHOST_DEPS_LOCK",
        "GHOST_DEPS_URL",
    ] {
        println!("cargo:rerun-if-env-changed={key}");
    }

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR not set"));
    let manifest_dir =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR not set"));

    let (manifest, lock) = load_stable(&manifest_dir);
    fs::write(out_dir.join("ghost_deps_stable.toml"), &manifest)
        .expect("write embedded ghost-deps manifest");
    fs::write(out_dir.join("ghost_deps_stable.lock.json"), &lock)
        .expect("write embedded ghost-deps lockfile");
}

fn load_stable(manifest_dir: &Path) -> (Vec<u8>, Vec<u8>) {
    if let (Ok(manifest_path), Ok(lock_path)) = (
        env::var("GHOST_DEPS_MANIFEST"),
        env::var("GHOST_DEPS_LOCK"),
    ) {
        let manifest_path = PathBuf::from(manifest_path);
        let lock_path = PathBuf::from(lock_path);
        println!("cargo:rerun-if-changed={}", manifest_path.display());
        println!("cargo:rerun-if-changed={}", lock_path.display());
        return (
            read_nonempty(&manifest_path),
            read_nonempty(&lock_path),
        );
    }

    let candidates = local_candidates(manifest_dir);
    for dir in &candidates {
        let manifest_path = dir.join(MANIFEST_REL);
        let lock_path = dir.join(LOCK_REL);
        if manifest_path.is_file() && lock_path.is_file() {
            println!("cargo:rerun-if-changed={}", manifest_path.display());
            println!("cargo:rerun-if-changed={}", lock_path.display());
            return (
                read_nonempty(&manifest_path),
                read_nonempty(&lock_path),
            );
        }
    }

    let base = env::var("GHOST_DEPS_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_REPO_BASE.to_string());
    let base = base.trim_end_matches('/');
    let manifest_url = format!("{base}/{MANIFEST_REL}");
    let lock_url = format!("{base}/{LOCK_REL}");
    let manifest = download(&manifest_url);
    let lock = download(&lock_url);
    (manifest, lock)
}

fn local_candidates(manifest_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(dir) = env::var("GHOST_DEPS_DIR") {
        if !dir.trim().is_empty() {
            out.push(PathBuf::from(dir));
        }
    }
    out.push(manifest_dir.join("ghost-deps"));
    if let Some(parent) = manifest_dir.parent() {
        out.push(parent.join("ghost-deps"));
    }
    out
}

fn read_nonempty(path: &Path) -> Vec<u8> {
    let bytes = fs::read(path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    assert!(!bytes.is_empty(), "empty ghost-deps file: {}", path.display());
    bytes
}

fn download(url: &str) -> Vec<u8> {
    let output = Command::new("curl")
        .args([
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--retry",
            "3",
            "--connect-timeout",
            "20",
            "--max-time",
            "60",
            url,
        ])
        .output()
        .unwrap_or_else(|e| {
            panic!(
                "failed to fetch {url}: could not run curl ({e}). \
                 Clone Void-Compute/ghost-deps and set GHOST_DEPS_DIR to its path."
            )
        });
    if !output.status.success() || output.stdout.is_empty() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        panic!(
            "failed to fetch {url}: {}\n\
             Clone Void-Compute/ghost-deps and set GHOST_DEPS_DIR to its path, \
             or place the checkout at ghost-deps/ or ../ghost-deps/.",
            stderr.trim()
        );
    }
    output.stdout
}
