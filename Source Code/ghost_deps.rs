// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Christopher Maniut (Void-Compute)

//! Ghost dependency resolution and provenance (ghost-deps runtime).
//!
//! The manifest + lockfile live in the separate `ghost-deps` repository. Ghost
//! fetches `manifest/stable.toml` (and `lock/stable.lock.json`) at runtime,
//! falling back to a cached copy and finally to the manifest embedded at build
//! time. Artifacts are fetched from upstream, SHA-256 verified, installed into
//! the portable `.ghost` tree and recorded in `deps/state.json`.
//!
//! See `ghost-deps/docs/manifest-format.md` for the schema and selection rules.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;
use zip::ZipArchive;

// Generated at build time by build.rs from the official Void-Compute/ghost-deps
// repository (or a local ghost-deps checkout when one is available). This is
// the offline fallback only; runtime resolution queries the live repository
// first, then the local cache, then these embedded copies.
pub const EMBEDDED_STABLE_TOML: &str =
    include_str!(concat!(env!("OUT_DIR"), "/ghost_deps_stable.toml"));
pub const EMBEDDED_STABLE_LOCK: &str =
    include_str!(concat!(env!("OUT_DIR"), "/ghost_deps_stable.lock.json"));
/// Published Void Compute ghost-deps repository base URL. Override with
/// `GHOST_DEPS_URL` or the config `deps.repo` key (local directories accepted).
pub const DEFAULT_DEPS_REPO: &str = "https://raw.githubusercontent.com/Void-Compute/ghost-deps/main";

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct ArtifactSpec {
    #[serde(default)]
    pub file: Option<String>,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub format: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct DependencySpec {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub commit: Option<String>,
    #[serde(default)]
    pub license: String,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub abi: Option<String>,
    #[serde(default)]
    pub usage: Option<String>,
    #[serde(default)]
    pub install: Option<String>,
    #[serde(default)]
    pub post_install: Option<String>,
    #[serde(default)]
    pub optional: bool,
    #[serde(default)]
    pub check: Vec<String>,
    #[serde(default)]
    pub members: Vec<String>,
    #[serde(default)]
    pub flatten_members: bool,
    #[serde(default)]
    pub dest_filename: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub proven_on: Vec<String>,
    #[serde(default)]
    pub patches: Vec<String>,
    #[serde(default)]
    pub prune_variants: bool,
    #[serde(default)]
    pub prune_paths: BTreeMap<String, Vec<String>>,
    /// Optional runtime condition that makes the artifact unnecessary
    /// (currently "system-hip": a system HIP runtime >= minimum was detected).
    #[serde(default)]
    pub skip_if: Option<String>,
    /// Minimum ROCm/HIP version this dependency needs (e.g. "10.2.0" or "none").
    #[serde(default)]
    pub min_rocm: Option<String>,
    /// Minimum Windows build (e.g. 22000 = Windows 11) for Windows artifacts.
    #[serde(default)]
    pub min_windows_build: Option<u32>,
    #[serde(default)]
    pub artifacts: BTreeMap<String, BTreeMap<String, ArtifactSpec>>,
    /// Legacy/simple single-artifact form (equivalent to artifacts.<platform>.default).
    #[serde(default)]
    pub artifact: Option<String>,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct Manifest {
    #[serde(default)]
    pub schema: u32,
    #[serde(default)]
    pub set: String,
    #[serde(default)]
    pub generated: Option<String>,
    #[serde(default)]
    pub dependency: Vec<DependencySpec>,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct LockArtifact {
    pub file: Option<String>,
    pub sha256: Option<String>,
    pub url: Option<String>,
    pub format: Option<String>,
    pub pinned: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct LockDependency {
    pub name: String,
    pub version: String,
    pub source: Option<String>,
    pub commit: Option<String>,
    pub license: Option<String>,
    pub target: Option<String>,
    pub abi: Option<String>,
    pub usage: Option<String>,
    pub optional: bool,
    pub install: Option<String>,
    pub post_install: Option<String>,
    #[serde(default)]
    pub skip_if: Option<String>,
    #[serde(default)]
    pub min_rocm: Option<String>,
    #[serde(default)]
    pub min_windows_build: Option<u32>,
    pub env: BTreeMap<String, String>,
    pub proven_on: Vec<String>,
    pub artifacts: BTreeMap<String, BTreeMap<String, LockArtifact>>,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct LockFile {
    pub lock_version: u32,
    pub set: String,
    pub manifest: Option<String>,
    pub generated: Option<String>,
    pub ghost_version: Option<String>,
    pub dependencies: Vec<LockDependency>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestOrigin {
    Repo,
    Cache,
    Embedded,
}

impl ManifestOrigin {
    pub fn as_str(self) -> &'static str {
        match self {
            ManifestOrigin::Repo => "repository",
            ManifestOrigin::Cache => "cache",
            ManifestOrigin::Embedded => "embedded",
        }
    }
}

#[derive(Clone)]
pub struct ManifestBundle {
    pub manifest: Manifest,
    pub lock: Option<LockFile>,
    pub origin: ManifestOrigin,
    pub repo: String,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DepsMode {
    Selected,
    All,
}

impl DepsMode {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "all" | "download-all" | "every" => DepsMode::All,
            _ => DepsMode::Selected,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            DepsMode::Selected => "selected",
            DepsMode::All => "all",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DepState {
    pub name: String,
    pub version: String,
    pub license: String,
    pub source: String,
    pub target: String,
    pub optional: bool,
    pub status: String,
    pub selected_variant: Option<String>,
    pub selected_file: Option<String>,
    pub sha256: Option<String>,
    pub provenance: String,
    pub detail: Option<String>,
    /// Minimum ROCm/HIP version this dependency needs ("none" = independent).
    #[serde(default)]
    pub min_rocm: Option<String>,
    #[serde(default)]
    pub min_windows_build: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DepsState {
    pub updated: String,
    pub set: String,
    pub manifest_origin: String,
    pub repo: String,
    pub platform: String,
    pub gfx_target: Option<String>,
    pub mode: String,
    #[serde(default)]
    pub detail: Option<String>,
    pub deps: Vec<DepState>,
}

pub fn sha256_bytes(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex_encode(&h.finalize())
}

pub fn sha256_file(path: &Path) -> io::Result<String> {
    let mut f = File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex_encode(&h.finalize()))
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

pub fn is_pinned_sha(value: Option<&str>) -> bool {
    match value {
        Some(s) => s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()),
        None => false,
    }
}

pub fn artifact_is_pinned(a: &ArtifactSpec) -> bool {
    is_pinned_sha(a.sha256.as_deref())
        && matches!(a.url.as_deref(), Some(u) if !u.is_empty() && u != "TBD")
}

pub fn parse_manifest(toml_text: &str) -> Result<Manifest, String> {
    let m: Manifest = toml::from_str(toml_text).map_err(|e| format!("manifest parse: {e}"))?;
    if m.schema != 1 {
        return Err(format!("unsupported manifest schema {} (expected 1)", m.schema));
    }
    Ok(m)
}

/// GFX family key used by per-GFX artifacts (`gfx1101` -> `gfx110X`).
pub fn gfx_family(gfx: &str) -> Option<String> {
    let g = gfx.trim().to_ascii_lowercase();
    let rest = g.strip_prefix("gfx")?;
    if rest.is_empty() {
        return None;
    }
    if rest.len() == 4 && rest.as_bytes()[3].is_ascii_digit() {
        return Some(format!("gfx{}X", &rest[..3]));
    }
    if rest.len() == 3 && rest.as_bytes()[2].is_ascii_alphabetic() {
        return Some(format!("gfx{}X", &rest[..2]));
    }
    Some(g)
}

/// Short family alias used by kernel-pack manifests (`gfx1101` -> `gfx11`,
/// `gfx1201` -> `gfx12`, `gfx1030` -> `gfx10`).
pub fn gfx_short_family(gfx: &str) -> Option<String> {
    let g = gfx.trim().to_ascii_lowercase();
    let rest = g.strip_prefix("gfx")?;
    if rest.len() >= 3 {
        Some(format!("gfx{}", &rest[..2]))
    } else {
        None
    }
}

/// Ordered variant keys tried for a given platform artifact table.
pub fn variant_candidates(gfx_target: Option<&str>, platform_keys: &[String]) -> Vec<String> {
    let mut keys: Vec<String> = Vec::new();
    if let Some(gfx) = gfx_target {
        let add = |keys: &mut Vec<String>, k: String| {
            if !keys.iter().any(|x| x.eq_ignore_ascii_case(&k)) {
                keys.push(k);
            }
        };
        add(&mut keys, gfx.trim().to_string());
        if let Some(f) = gfx_family(gfx) {
            add(&mut keys, f);
        }
        if let Some(s) = gfx_short_family(gfx) {
            add(&mut keys, s.clone());
            add(&mut keys, format!("{}X", s));
        }
    }
    for generic in ["multiarch", "x64", "x86", "all", "universal", "any", "default"] {
        if platform_keys.iter().any(|k| k.eq_ignore_ascii_case(generic)) {
            keys.push(generic.to_string());
        }
    }
    keys.retain(|k| platform_keys.iter().any(|p| p.eq_ignore_ascii_case(k)));
    // A single-variant artifact is only a generic fallback when the GFX target
    // is unknown. If the host has a known GFX family, a pack for another family
    // (e.g. only a gfx11 kernel pack on a gfx12 card) must NOT be selected.
    if keys.is_empty() && platform_keys.len() == 1 && gfx_target.is_none() {
        keys.push(platform_keys[0].clone());
    }
    keys
}

pub fn select_artifact<'a>(
    dep: &'a DependencySpec,
    platform: &str,
    gfx_target: Option<&str>,
) -> Option<(String, ArtifactSpec)> {
    let variants = dep.artifacts.get(platform)?;
    let platform_keys: Vec<String> = variants.keys().cloned().collect();
    for want in variant_candidates(gfx_target, &platform_keys) {
        if let Some((k, v)) = variants.iter().find(|(k, _)| k.eq_ignore_ascii_case(&want)) {
            return Some((k.clone(), v.clone()));
        }
    }
    // Legacy/simple single-artifact form.
    if let (Some(file), Some(sha)) = (dep.artifact.as_ref(), dep.sha256.as_ref()) {
        return Some((
            "default".to_string(),
            ArtifactSpec {
                file: Some(file.clone()),
                sha256: Some(sha.clone()),
                url: dep.url.clone(),
                format: None,
            },
        ));
    }
    None
}

fn cache_file_name(art: &ArtifactSpec) -> Option<String> {
    art.file
        .as_deref()
        .filter(|s| !s.is_empty() && *s != "TBD")
        .map(|s| s.replace('\\', "/").rsplit('/').next().unwrap_or(s).to_string())
}

fn sanitize_join(base: &Path, rel: &str) -> Option<PathBuf> {
    let mut p = base.to_path_buf();
    for comp in Path::new(&rel.replace('\\', "/")).components() {
        match comp {
            Component::Normal(s) => p.push(s),
            Component::CurDir => {}
            _ => return None,
        }
    }
    Some(p)
}

/// Resolve a manifest target (".ghost/rocm") relative to Ghost's `.ghost` base.
pub fn resolve_target(base: &Path, target: &str) -> Option<PathBuf> {
    let t = target.replace('\\', "/");
    let rel = match t.strip_prefix(".ghost/") {
        Some(r) => r,
        None if t == ".ghost" => "",
        None => return None,
    };
    sanitize_join(base, rel)
}

fn locks_mismatch(manifest: &Manifest, lock: &LockFile) -> Vec<String> {
    let mut warnings = Vec::new();
    for d in &manifest.dependency {
        let Some(ld) = lock.dependencies.iter().find(|l| l.name == d.name) else {
            warnings.push(format!("lock file has no entry for {}", d.name));
            continue;
        };
        if ld.version != d.version {
            warnings.push(format!("{}: manifest version {} != lock version {}", d.name, d.version, ld.version));
        }
        for (platform, variants) in &d.artifacts {
            for (variant, art) in variants {
                let la = ld.artifacts.get(platform).and_then(|v| v.get(variant));
                match la {
                    Some(la) => {
                        if la.sha256 != art.sha256 {
                            warnings.push(format!("{} [{}.{}]: manifest sha256 != lock sha256", d.name, platform, variant));
                        }
                    }
                    None => warnings.push(format!("{}: lock missing artifact {}.{}", d.name, platform, variant)),
                }
            }
        }
    }
    warnings
}

fn atomic_write_if_changed(path: &Path, bytes: &[u8]) -> io::Result<bool> {
    if let Ok(old) = fs::read(path) {
        if old == bytes {
            return Ok(false);
        }
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    fs::write(&tmp, bytes)?;
    if fs::rename(&tmp, path).is_err() {
        let _ = fs::remove_file(path);
        fs::rename(&tmp, path)?;
    }
    Ok(true)
}

fn http_get_bytes(url: &str, timeout_secs: u64) -> Result<Vec<u8>, String> {
    let client = reqwest::blocking::Client::builder()
        .user_agent("GhostEnv-deps/1")
        .timeout(Duration::from_secs(timeout_secs))
        .build()
        .map_err(|e| format!("http client: {e}"))?;
    let resp = client.get(url).send().map_err(|e| format!("GET {url}: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("GET {url}: HTTP {}", resp.status()));
    }
    resp.bytes().map(|b| b.to_vec()).map_err(|e| format!("GET {url}: {e}"))
}

fn repo_base_is_local(base: &str) -> Option<PathBuf> {
    let b = base.trim();
    if let Some(p) = b.strip_prefix("file://") {
        return Some(PathBuf::from(p));
    }
    if b.starts_with("http://") || b.starts_with("https://") {
        return None;
    }
    let p = PathBuf::from(b);
    if p.exists() {
        Some(p)
    } else {
        None
    }
}

fn read_local_or_http(base: &str, rel: &str, offline: bool) -> Result<(Vec<u8>, ManifestOrigin), String> {
    if let Some(dir) = repo_base_is_local(base) {
        let p = sanitize_join(&dir, rel).ok_or_else(|| format!("bad repo path {rel}"))?;
        let bytes = fs::read(&p).map_err(|e| format!("read {}: {e}", p.display()))?;
        return Ok((bytes, ManifestOrigin::Repo));
    }
    if offline {
        return Err("offline mode".to_string());
    }
    let url = format!("{}/{}", base.trim_end_matches('/'), rel);
    let bytes = http_get_bytes(&url, 20)?;
    Ok((bytes, ManifestOrigin::Repo))
}

/// Fetch manifest + lock from the ghost-deps repository, using cache then the
/// embedded copies on failure. Never panics; errors become warnings.
pub fn load_manifest_bundle(repo_base: &str, cache_dir: &Path, offline: bool) -> ManifestBundle {
    let mut warnings = Vec::new();
    let mut origin = ManifestOrigin::Embedded;
    let mut manifest_text: Option<String> = None;
    let mut lock_text: Option<String> = None;

    match read_local_or_http(repo_base, "manifest/stable.toml", offline) {
        Ok((bytes, o)) => {
            match String::from_utf8(bytes.clone()) {
                Ok(text) => {
                    if let Err(e) = parse_manifest(&text) {
                        warnings.push(format!("repository manifest invalid: {e}"));
                    } else {
                        manifest_text = Some(text);
                        origin = o;
                        if let Err(e) = atomic_write_if_changed(&cache_dir.join("manifest-stable.toml"), &bytes) {
                            warnings.push(format!("manifest cache write failed: {e}"));
                        }
                    }
                }
                Err(_) => warnings.push("repository manifest is not UTF-8".to_string()),
            }
        }
        Err(e) => warnings.push(format!("repository manifest unavailable ({e})")),
    }

    if manifest_text.is_some() {
        match read_local_or_http(repo_base, "lock/stable.lock.json", offline) {
            Ok((bytes, _)) => {
                match String::from_utf8(bytes.clone()) {
                    Ok(text) => {
                        lock_text = Some(text);
                        let _ = atomic_write_if_changed(&cache_dir.join("lock-stable.json"), &bytes);
                    }
                    Err(_) => warnings.push("repository lock is not UTF-8".to_string()),
                }
            }
            Err(e) => warnings.push(format!("repository lock unavailable ({e})")),
        }
    }

    if manifest_text.is_none() {
        if let Ok(bytes) = fs::read(cache_dir.join("manifest-stable.toml")) {
            if let Ok(text) = String::from_utf8(bytes) {
                if parse_manifest(&text).is_ok() {
                    manifest_text = Some(text);
                    origin = ManifestOrigin::Cache;
                    if lock_text.is_none() {
                        lock_text = fs::read_to_string(cache_dir.join("lock-stable.json")).ok();
                    }
                }
            }
        }
    }
    if manifest_text.is_none() {
        origin = ManifestOrigin::Embedded;
        manifest_text = Some(EMBEDDED_STABLE_TOML.to_string());
        if lock_text.is_none() {
            lock_text = Some(EMBEDDED_STABLE_LOCK.to_string());
        }
    }

    let manifest = match manifest_text.as_deref() {
        Some(t) => parse_manifest(t).unwrap_or_else(|_| Manifest { schema: 1, set: "stable".into(), generated: None, dependency: Vec::new() }),
        None => Manifest { schema: 1, set: "stable".into(), generated: None, dependency: Vec::new() },
    };
    let lock: Option<LockFile> = lock_text.as_deref().and_then(|t| serde_json::from_str::<LockFile>(t).ok());
    if let Some(l) = &lock {
        warnings.extend(locks_mismatch(&manifest, l));
    }
    ManifestBundle { manifest, lock, origin, repo: repo_base.to_string(), warnings }
}

fn platform_key() -> &'static str {
    if cfg!(windows) { "windows" } else { "linux" }
}

fn download_file(url: &str, dest: &Path) -> Result<(), String> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    let part = dest.with_extension(format!("part{}", std::process::id()));
    let client = reqwest::blocking::Client::builder()
        .user_agent("GhostEnv-deps/1")
        .timeout(Duration::from_secs(1800))
        .build()
        .map_err(|e| format!("http client: {e}"))?;
    let mut resp = client.get(url).send().map_err(|e| format!("GET {url}: {e}"))?;
    if !resp.status().is_success() {
        let _ = fs::remove_file(&part);
        return Err(format!("GET {url}: HTTP {}", resp.status()));
    }
    let mut out = File::create(&part).map_err(|e| format!("create {}: {e}", part.display()))?;
    let total = resp.content_length();
    let mut got: u64 = 0;
    let mut last_report = std::time::Instant::now();
    // Heap buffer: the main thread has a small Windows default stack and TLS
    // handshakes inside reqwest already consume a lot of it.
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = resp.read(&mut buf).map_err(|e| format!("download {url}: {e}"))?;
        if n == 0 {
            break;
        }
        out.write_all(&buf[..n]).map_err(|e| format!("write {}: {e}", part.display()))?;
        got += n as u64;
        if last_report.elapsed() >= Duration::from_secs(2) {
            last_report = std::time::Instant::now();
            if let Some(t) = total {
                print!("\r  -> {} / {} MB", got / 1_048_576, (t / 1_048_576).max(1));
            } else {
                print!("\r  -> {} MB", got / 1_048_576);
            }
            let _ = io::stdout().flush();
        }
    }
    if total.is_some() {
        println!();
    }
    drop(out);
    if fs::rename(&part, dest).is_err() {
        let _ = fs::remove_file(dest);
        fs::rename(&part, dest).map_err(|e| format!("rename {}: {e}", dest.display()))?;
    }
    Ok(())
}

fn ensure_verified_download(url: &str, sha: &str, cache_path: &Path, label: &str) -> Result<(), String> {
    let want = sha.to_ascii_lowercase();
    if cache_path.exists() {
        match sha256_file(cache_path) {
            Ok(h) if h.eq_ignore_ascii_case(&want) => return Ok(()),
            Ok(_) => {
                println!("[GHOST] deps: cached {label} hash mismatch; redownloading");
                let _ = fs::remove_file(cache_path);
            }
            Err(_) => {
                let _ = fs::remove_file(cache_path);
            }
        }
    }
    for attempt in 1..=2 {
        download_file(url, cache_path)?;
        let got = sha256_file(cache_path).map_err(|e| format!("hash {}: {e}", cache_path.display()))?;
        if got.eq_ignore_ascii_case(&want) {
            return Ok(());
        }
        let _ = fs::remove_file(cache_path);
        println!("[GHOST] deps: {label} sha256 mismatch (attempt {attempt}/2): expected {want}, got {got}");
        if attempt == 2 {
            return Err(format!("{label}: sha256 mismatch after retry"));
        }
    }
    Err(format!("{label}: download failed"))
}

fn infer_format(art: &ArtifactSpec) -> &'static str {
    if let Some(f) = art.format.as_deref() {
        return match f {
            "zip" => "zip",
            "tar.gz" | "tgz" => "tar.gz",
            "tar.xz" | "txz" => "tar.xz",
            "7z" => "7z",
            "file" => "file",
            _ => "file",
        };
    }
    let f = art.file.as_deref().unwrap_or("").to_ascii_lowercase();
    if f.ends_with(".zip") {
        "zip"
    } else if f.ends_with(".tar.gz") || f.ends_with(".tgz") {
        "tar.gz"
    } else if f.ends_with(".tar.xz") || f.ends_with(".txz") {
        "tar.xz"
    } else if f.ends_with(".7z") {
        "7z"
    } else {
        "file"
    }
}

fn zip_member_safe(name: &str) -> Option<PathBuf> {
    let n = name.replace('\\', "/");
    let mut out = PathBuf::new();
    for comp in Path::new(&n).components() {
        match comp {
            Component::Normal(s) => out.push(s),
            Component::CurDir => {}
            _ => return None,
        }
    }
    if out.as_os_str().is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Flatten a zip into `dest`, keeping the best copy of each basename.
///
/// Archives such as ZLUDA ship the real driver at `zluda/nvcuda.dll` (75 MB)
/// alongside a tracing proxy at `zluda/trace/nvcuda.dll` (~7 MB) and a 32-bit
/// build under `zluda/32/...`. Writing every entry by basename in archive
/// order lets the nested trace proxy overwrite the real driver. Resolve each
/// collision by preferring the entry closest to the archive root; at equal
/// depth prefer the larger file.
fn extract_zip_flatten(archive_path: &Path, dest: &Path) -> Result<(), String> {
    let f = File::open(archive_path).map_err(|e| format!("open {}: {e}", archive_path.display()))?;
    let mut zip = ZipArchive::new(f).map_err(|e| format!("zip {}: {e}", archive_path.display()))?;
    fs::create_dir_all(dest).map_err(|e| format!("mkdir {}: {e}", dest.display()))?;
    // lowercase basename -> (depth, size, zip index, original basename)
    let mut winners: HashMap<String, (usize, u64, usize, String)> = HashMap::new();
    for i in 0..zip.len() {
        let ent = zip.by_index(i).map_err(|e| format!("zip entry {i}: {e}"))?;
        if ent.is_dir() {
            continue;
        }
        let ename = ent.name().map_err(|e| format!("zip entry name: {e}"))?.to_string();
        let Some(rel) = zip_member_safe(&ename) else {
            println!("[GHOST] deps: skipping unsafe zip path {}", ename);
            continue;
        };
        let Some(fname) = rel.file_name().and_then(|n| n.to_str()) else { continue };
        let depth = rel.components().count();
        let size = ent.size();
        let key = fname.to_ascii_lowercase();
        let take = match winners.get(&key) {
            None => true,
            Some((best_depth, best_size, _, _)) => {
                depth < *best_depth || (depth == *best_depth && size > *best_size)
            }
        };
        if take {
            winners.insert(key, (depth, size, i, fname.to_string()));
        }
    }
    let mut chosen: Vec<(usize, String)> = winners
        .into_values()
        .map(|(_, _, idx, fname)| (idx, fname))
        .collect();
    chosen.sort_by_key(|(idx, _)| *idx);
    for (i, fname) in chosen {
        let mut ent = zip.by_index(i).map_err(|e| format!("zip entry {i}: {e}"))?;
        let out = dest.join(&fname);
        let mut out_f = File::create(&out).map_err(|e| format!("create {}: {e}", out.display()))?;
        io::copy(&mut ent, &mut out_f).map_err(|e| format!("extract {}: {e}", out.display()))?;
    }
    Ok(())
}

fn extract_zip_preserve(archive_path: &Path, dest: &Path) -> Result<(), String> {
    let f = File::open(archive_path).map_err(|e| format!("open {}: {e}", archive_path.display()))?;
    let mut zip = ZipArchive::new(f).map_err(|e| format!("zip {}: {e}", archive_path.display()))?;
    fs::create_dir_all(dest).map_err(|e| format!("mkdir {}: {e}", dest.display()))?;
    for i in 0..zip.len() {
        let mut ent = zip.by_index(i).map_err(|e| format!("zip entry {i}: {e}"))?;
        let ename = ent.name().map_err(|e| format!("zip entry name: {e}"))?.to_string();
        let Some(rel) = zip_member_safe(&ename) else {
            println!("[GHOST] deps: skipping unsafe zip path {}", ename);
            continue;
        };
        let out = dest.join(&rel);
        if ent.is_dir() {
            fs::create_dir_all(&out).map_err(|e| format!("mkdir {}: {e}", out.display()))?;
            continue;
        }
        if let Some(parent) = out.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
        let mut out_f = File::create(&out).map_err(|e| format!("create {}: {e}", out.display()))?;
        io::copy(&mut ent, &mut out_f).map_err(|e| format!("extract {}: {e}", out.display()))?;
    }
    Ok(())
}

fn extract_members_zip(archive_path: &Path, dest: &Path, members: &[String], flatten: bool) -> Result<usize, String> {
    let f = File::open(archive_path).map_err(|e| format!("open {}: {e}", archive_path.display()))?;
    let mut zip = ZipArchive::new(f).map_err(|e| format!("zip {}: {e}", archive_path.display()))?;
    fs::create_dir_all(dest).map_err(|e| format!("mkdir {}: {e}", dest.display()))?;
    let norm = |s: &str| s.replace('\\', "/").trim_start_matches("./").to_string();
    let wanted: Vec<String> = members.iter().map(|m| norm(m)).collect();
    let mut wrote = 0usize;
    for i in 0..zip.len() {
        let mut ent = zip.by_index(i).map_err(|e| format!("zip entry {i}: {e}"))?;
        if ent.is_dir() {
            continue;
        }
        let ename = ent.name().map_err(|e| format!("zip entry name: {e}"))?.to_string();
        let name = norm(&ename);
        let Some(m) = wanted.iter().find(|w| name == **w || name.ends_with(&format!("/{}", w))) else {
            continue;
        };
        let out_rel = if flatten {
            PathBuf::from(m.rsplit('/').next().unwrap_or(m.as_str()))
        } else {
            zip_member_safe(&name).ok_or_else(|| format!("unsafe member {name}"))?
        };
        let out = dest.join(&out_rel);
        if let Some(parent) = out.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
        let mut out_f = File::create(&out).map_err(|e| format!("create {}: {e}", out.display()))?;
        io::copy(&mut ent, &mut out_f).map_err(|e| format!("extract {}: {e}", out.display()))?;
        wrote += 1;
    }
    if wrote == 0 {
        return Err(format!("none of the manifest members found in {}", archive_path.display()));
    }
    Ok(wrote)
}

fn find_executable(candidates: &[&str], path_names: &[&str]) -> Option<PathBuf> {
    for c in candidates {
        let p = PathBuf::from(c);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(path) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path) {
            for n in path_names {
                let p = dir.join(n);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }
    None
}

/// Standard system 7-Zip locations (Program Files, Program Files (x86), PATH).
/// Excludes Ghost's portable `.ghost/7zip` tree so `skip_if = "system-7zip"`
/// only skips the portable download when a real system install exists.
pub fn system_7zip_available() -> Option<PathBuf> {
    let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_string());
    let pf86 = std::env::var("ProgramFiles(x86)").unwrap_or_else(|_| r"C:\Program Files (x86)".to_string());
    let mut cands: Vec<PathBuf> = Vec::new();
    for base in [pf, pf86] {
        for exe in ["7z.exe", "7za.exe"] {
            cands.push(PathBuf::from(&base).join("7-Zip").join(exe));
        }
    }
    for c in &cands {
        if c.is_file() {
            return Some(c.clone());
        }
    }
    if let Ok(path) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path) {
            for n in ["7z.exe", "7za.exe"] {
                let p = dir.join(n);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }
    None
}

fn sevenzip_candidates(dest: &Path, allow_7zr: bool) -> Vec<PathBuf> {
    let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_string());
    let pf86 = std::env::var("ProgramFiles(x86)").unwrap_or_else(|_| r"C:\Program Files (x86)".to_string());
    let mut names: Vec<&str> = vec!["7z.exe", "7za.exe"];
    if allow_7zr {
        names.push("7zr.exe");
    }
    let mut out: Vec<PathBuf> = Vec::new();
    // 1. System 7-Zip in Program Files / Program Files (x86).
    for base in [&pf, &pf86] {
        for n in &names {
            out.push(PathBuf::from(base).join("7-Zip").join(n));
        }
    }
    // 2. Ghost portable 7-Zip in .ghost/7zip (target dir itself, sibling, or
    //    exe-adjacent portable tree).
    for d in [
        dest.to_path_buf(),
        dest.join("x64"),
        dest.parent().map(|p| p.join("7zip")).unwrap_or_default(),
        dest.parent().and_then(|p| p.parent()).map(|p| p.join("7zip")).unwrap_or_default(),
    ] {
        if d.as_os_str().is_empty() { continue; }
        if allow_7zr { out.push(d.join("7zr.exe")); }
        out.push(d.join("7za.exe"));
        out.push(d.join("x64").join("7za.exe"));
        out.push(d.join("7z.exe"));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let base = dir.join(".ghost").join("7zip");
            if allow_7zr { out.push(base.join("7zr.exe")); }
            out.push(base.join("x64").join("7za.exe"));
            out.push(base.join("7za.exe"));
        }
    }
    // 3. PATH lookup.
    if let Ok(path) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path) {
            for n in &names {
                out.push(dir.join(n));
            }
        }
    }
    out.retain(|p| p.is_file());
    out
}

fn run_7z_tool(tool: &Path, args: &[String]) -> Result<(), String> {
    let out = Command::new(tool)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("run {}: {e}", tool.display()))?;
    if !out.status.success() {
        return Err(format!("{} failed: {}", tool.display(), String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(())
}

fn extract_tar(archive_path: &Path, dest: &Path) -> Result<(), String> {
    fs::create_dir_all(dest).map_err(|e| format!("mkdir {}: {e}", dest.display()))?;
    let mut tar_err: Option<String> = None;
    if let Some(tar) = find_executable(
        &[r"C:\Windows\System32\tar.exe", r"C:\Windows\Sysnative\tar.exe", "/usr/bin/tar", "/bin/tar"],
        &["tar.exe", "tar"],
    ) {
        let out = Command::new(&tar)
            .arg("-xf")
            .arg(archive_path)
            .arg("-C")
            .arg(dest)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output();
        match out {
            Ok(o) if o.status.success() => return Ok(()),
            Ok(o) => tar_err = Some(format!("tar failed: {}", String::from_utf8_lossy(&o.stderr).trim())),
            Err(e) => tar_err = Some(format!("run tar: {e}")),
        }
    } else {
        tar_err = Some("tar.exe not found".to_string());
    }

    // Fallback: portable 7-Zip (7za.exe from ghost-deps `7zip-extra`) or a
    // system 7-Zip. Handles .tar, .tar.gz/.tgz, .tar.xz/.txz, .tar.bz2.
    let tool = sevenzip_candidates(dest, false)
        .into_iter()
        .next()
        .ok_or_else(|| format!("{}; no 7-Zip fallback (7za.exe/7z.exe) found", tar_err.clone().unwrap_or_default()))?;
    let name_lower = archive_path.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    if name_lower.ends_with(".tar") {
        let args = vec!["x".to_string(), "-y".to_string(), format!("-o{}", dest.display()), archive_path.to_string_lossy().to_string()];
        return run_7z_tool(&tool, &args);
    }
    // Compressed tar: unpack outer layer into a temp dir, then unpack the .tar.
    let tmp = std::env::temp_dir().join(format!("ghost_7z_tar_{}_{}", std::process::id(), chrono::Local::now().timestamp_nanos_opt().unwrap_or(0)));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).map_err(|e| format!("mkdir {}: {e}", tmp.display()))?;
    let outer = vec!["x".to_string(), "-y".to_string(), format!("-o{}", tmp.display()), archive_path.to_string_lossy().to_string()];
    if let Err(e) = run_7z_tool(&tool, &outer) {
        let _ = fs::remove_dir_all(&tmp);
        return Err(format!("{}; 7-Zip outer extract failed: {}", tar_err.unwrap_or_default(), e));
    }
    let mut tar_file: Option<PathBuf> = None;
    if let Ok(rd) = fs::read_dir(&tmp) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_file() && p.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase().ends_with(".tar")).unwrap_or(false) {
                tar_file = Some(p);
                break;
            }
        }
    }
    let Some(tar_file) = tar_file else {
        let _ = fs::remove_dir_all(&tmp);
        return Err(format!("{}; 7-Zip produced no .tar member from {}", tar_err.unwrap_or_default(), archive_path.display()));
    };
    let inner = vec!["x".to_string(), "-y".to_string(), format!("-o{}", dest.display()), tar_file.to_string_lossy().to_string()];
    let res = run_7z_tool(&tool, &inner);
    let _ = fs::remove_dir_all(&tmp);
    res
}

fn extract_7z(archive_path: &Path, dest: &Path) -> Result<(), String> {
    let seven = sevenzip_candidates(dest, true)
        .into_iter()
        .next()
        .ok_or_else(|| "7-Zip (7z.exe/7za.exe/7zr.exe) not found for .7z artifact".to_string())?;
    fs::create_dir_all(dest).map_err(|e| format!("mkdir {}: {e}", dest.display()))?;
    let args = vec!["x".to_string(), "-y".to_string(), format!("-o{}", dest.display()), archive_path.to_string_lossy().to_string()];
    run_7z_tool(&seven, &args)
}

fn collect_dirs(dir: &Path, out: &mut Vec<PathBuf>, depth: usize) {
    if depth > 24 {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            out.push(p.clone());
            collect_dirs(&p, out, depth + 1);
        }
    }
}

fn walk_files(dir: &Path, out: &mut Vec<PathBuf>, depth: usize) {
    if depth > 24 {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            walk_files(&p, out, depth + 1);
        } else if p.is_file() {
            out.push(p);
        }
    }
}

fn copy_flat_tree(src_dir: &Path, dest: &Path) -> Result<usize, String> {
    let mut files = Vec::new();
    walk_files(src_dir, &mut files, 0);
    // Same collision rule as extract_zip_flatten: deeper/smaller copies are
    // written first so the shallowest (then largest) copy wins regardless of
    // directory walk order.
    files.sort_by_key(|p| {
        let rel = p.strip_prefix(src_dir).unwrap_or(p);
        let depth = rel.components().count();
        let size = fs::metadata(p).map(|m| m.len()).unwrap_or(0);
        (std::cmp::Reverse(depth), size)
    });
    fs::create_dir_all(dest).map_err(|e| format!("mkdir {}: {e}", dest.display()))?;
    let mut n = 0usize;
    for f in files {
        let Some(name) = f.file_name() else { continue };
        let out = dest.join(name);
        if fs::copy(&f, &out).is_ok() {
            n += 1;
        }
    }
    Ok(n)
}

fn largest_file_named(dir: &Path, filename: &str) -> Option<PathBuf> {
    let mut files = Vec::new();
    walk_files(dir, &mut files, 0);
    files
        .into_iter()
        .filter(|p| p.file_name().and_then(|n| n.to_str()).map(|n| n.eq_ignore_ascii_case(filename)).unwrap_or(false))
        .max_by_key(|p| fs::metadata(p).map(|m| m.len()).unwrap_or(0))
}

fn apply_post_install(kind: &str, target: &Path) -> Result<(), String> {
    match kind {
        "zluda" => {
            if let Some(p) = largest_file_named(target, "zluda.exe") {
                if p != target.join("zluda.exe") {
                    fs::copy(&p, target.join("zluda.exe")).map_err(|e| format!("promote zluda.exe: {e}"))?;
                }
            }
            if let Some(p) = largest_file_named(target, "nvcuda.dll") {
                if p != target.join("nvcuda.dll") {
                    fs::copy(&p, target.join("nvcuda.dll")).map_err(|e| format!("promote nvcuda.dll: {e}"))?;
                }
            }
            Ok(())
        }
        "oidn" => {
            let src = largest_file_named(target, "OpenImageDenoise.dll")
                .ok_or_else(|| "OIDN archive has no OpenImageDenoise.dll".to_string())?;
            let bin = src.parent().map(|p| p.to_path_buf()).unwrap_or_else(|| target.to_path_buf());
            if let Ok(rd) = fs::read_dir(&bin) {
                for e in rd.flatten() {
                    let p = e.path();
                    let is_dll = p.extension().map(|x| x.eq_ignore_ascii_case("dll")).unwrap_or(false);
                    if is_dll {
                        if let Some(name) = p.file_name() {
                            if p != target.join(name) {
                                let _ = fs::copy(&p, target.join(name));
                            }
                        }
                    }
                }
            }
            if src != target.join("LibOpenImageDenoise.dll") {
                fs::copy(&src, target.join("LibOpenImageDenoise.dll")).map_err(|e| format!("install LibOpenImageDenoise.dll: {e}"))?;
            }
            Ok(())
        }
        "opennr" => {
            // OpenNR payload folders use dot-separated paths: opennr-rr.shaders
            // -> opennr-rr/shaders, opennr-rr.shaders-gfx11 ->
            // opennr-rr/shaders-gfx11, opennr-rr.aco.gfx1200.openrr-d3d12-v1 ->
            // opennr-rr/aco/gfx1200/openrr-d3d12-v1 (matches Work.OpenRr.cs).
            let root = target.join("opennr-rr");
            fs::create_dir_all(&root).map_err(|e| format!("mkdir {}: {e}", root.display()))?;
            let mut pending: Vec<(PathBuf, PathBuf)> = Vec::new();
            if let Ok(rd) = fs::read_dir(target) {
                for e in rd.flatten() {
                    let name = e.file_name().to_string_lossy().to_string();
                    let path = e.path();
                    if path.is_dir() {
                        if let Some(rest) = name.strip_prefix("opennr-rr.") {
                            let mut dest = root.clone();
                            for seg in rest.split('.').filter(|s| !s.is_empty()) {
                                dest.push(seg);
                            }
                            pending.push((path, dest));
                        }
                    }
                }
            }
            for (src, dest) in pending {
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
                }
                if dest.exists() {
                    let _ = fs::remove_dir_all(&dest);
                }
                if fs::rename(&src, &dest).is_err() {
                    let mut files = Vec::new();
                    let mut dirs = Vec::new();
                    collect_dirs(&src, &mut dirs, 0);
                    walk_files(&src, &mut files, 0);
                    for d in dirs {
                        let rel = d.strip_prefix(&src).unwrap_or(&d);
                        let _ = fs::create_dir_all(dest.join(rel));
                    }
                    for f in files {
                        let rel = f.strip_prefix(&src).unwrap_or(&f);
                        let out = dest.join(rel);
                        if let Some(parent) = out.parent() {
                            let _ = fs::create_dir_all(parent);
                        }
                        fs::copy(&f, &out).map_err(|e| format!("move opennr file {}: {e}", out.display()))?;
                    }
                    let _ = fs::remove_dir_all(&src);
                }
            }
            Ok(())
        }
        "nvrtc" => {
            // Upstream NVIDIA wheels ship nvrtc64_120_0.dll. Ghost's tee shim
            // and Backend H look for the .real.dll preserved name next to the
            // shim; rename the fetched compiler once without touching a
            // previously preserved (possibly app-supplied) real compiler.
            let dst = target.join("nvrtc64_112_0.real.dll");
            let dst_len = fs::metadata(&dst).map(|m| m.len()).unwrap_or(0);
            if dst_len < 1_000_000 {
                let mut candidates: Vec<PathBuf> = Vec::new();
                for n in ["nvrtc64_120_0.dll", "nvrtc64_112_0.dll"] {
                    let p = target.join(n);
                    if p.is_file() {
                        candidates.push(p);
                    }
                }
                if candidates.is_empty() {
                    if let Ok(rd) = fs::read_dir(target) {
                        for e in rd.flatten() {
                            let p = e.path();
                            let name = e.file_name().to_string_lossy().to_ascii_lowercase();
                            if name.starts_with("nvrtc64_") && name.ends_with(".dll")
                                && !name.ends_with(".real.dll")
                                && fs::metadata(&p).map(|m| m.len() > 1_000_000).unwrap_or(false)
                            {
                                candidates.push(p);
                            }
                        }
                    }
                }
                if let Some(src) = candidates.into_iter().max_by_key(|p| fs::metadata(p).map(|m| m.len()).unwrap_or(0)) {
                    if dst.exists() {
                        let _ = fs::remove_file(&dst);
                    }
                    if fs::rename(&src, &dst).is_err() {
                        fs::copy(&src, &dst).map_err(|e| format!("install nvrtc64_112_0.real.dll: {e}"))?;
                        let _ = fs::remove_file(&src);
                    }
                }
            }
            Ok(())
        }
        other => Err(format!("unknown post_install hook '{other}'")),
    }
}

/// ZLUDA v7-preview.25 ships three `nvcuda.dll` copies: the real 75 MB driver
/// at the archive root, a ~7 MB tracing proxy under `trace/`, and a 32-bit
/// build under `32/`. A flattened install whose `nvcuda.dll` is smaller than
/// this threshold picked a proxy and must be re-extracted.
const ZLUDA_MIN_DRIVER_BYTES: u64 = 20 * 1024 * 1024;

fn check_paths_present(dep: &DependencySpec, target: &Path) -> bool {
    if dep.check.is_empty() {
        return false;
    }
    if !dep.check.iter().all(|rel| sanitize_join(target, rel).map(|p| p.exists()).unwrap_or(false)) {
        return false;
    }
    if dep.post_install.as_deref() == Some("zluda") {
        let nvcuda = target.join("nvcuda.dll");
        let len = fs::metadata(&nvcuda).map(|m| m.len()).unwrap_or(0);
        if len < ZLUDA_MIN_DRIVER_BYTES {
            println!(
                "[GHOST] deps: {} has a trace-proxy nvcuda.dll ({} bytes, expected >={} bytes); re-extracting real driver",
                dep.name, len, ZLUDA_MIN_DRIVER_BYTES
            );
            return false;
        }
    }
    // `check = ["bin"]` alone would accept an empty/partial extraction of
    // rocm-core and then override HIP_PATH to a broken .ghost/rocm. Require an
    // actual HIP runtime DLL/so under bin/ or lib/.
    if dep.name == "rocm-core" {
        let mut has_hip = false;
        for sub in ["bin", "lib"] {
            if let Ok(rd) = fs::read_dir(target.join(sub)) {
                for e in rd.flatten() {
                    let n = e.file_name().to_string_lossy().to_ascii_lowercase();
                    if (n.starts_with("amdhip64") && n.ends_with(".dll")) || n.starts_with("libamdhip64.so") {
                        has_hip = true;
                        break;
                    }
                }
            }
            if has_hip { break; }
        }
        if !has_hip {
            println!("[GHOST] deps: rocm-core target {} has no amdhip64 runtime under bin/ or lib/; re-installing", target.display());
            return false;
        }
    }
    true
}

fn install_artifact(
    dep: &DependencySpec,
    art: &ArtifactSpec,
    archive: &Path,
    target: &Path,
    cache_dir: &Path,
) -> Result<(), String> {
    let format = infer_format(art);
    let install = dep.install.as_deref().unwrap_or("extract");
    fs::create_dir_all(target).map_err(|e| format!("mkdir {}: {e}", target.display()))?;

    match install {
        "file" => {
            let dest_name = dep.dest_filename.clone().or_else(|| cache_file_name(art));
            let dest_name = dest_name.ok_or_else(|| "file install has no destination filename".to_string())?;
            let out = target.join(dest_name);
            fs::copy(archive, &out).map_err(|e| format!("copy artifact to {}: {e}", out.display()))?;
        }
        "flatten" => match format {
            "zip" => extract_zip_flatten(archive, target)?,
            "tar.gz" | "tar.xz" => {
                let tmp = cache_dir.join(format!("_flatten_{}_{}", dep.name, std::process::id()));
                let _ = fs::remove_dir_all(&tmp);
                extract_tar(archive, &tmp)?;
                let n = copy_flat_tree(&tmp, target)?;
                let _ = fs::remove_dir_all(&tmp);
                if n == 0 {
                    return Err(format!("{}: archive contained no files", dep.name));
                }
            }
            "7z" => {
                let tmp = cache_dir.join(format!("_flatten_{}_{}", dep.name, std::process::id()));
                let _ = fs::remove_dir_all(&tmp);
                extract_7z(archive, &tmp)?;
                let n = copy_flat_tree(&tmp, target)?;
                let _ = fs::remove_dir_all(&tmp);
                if n == 0 {
                    return Err(format!("{}: archive contained no files", dep.name));
                }
            }
            _ => {
                let dest_name = dep.dest_filename.clone().or_else(|| cache_file_name(art));
                let dest_name = dest_name.ok_or_else(|| "flatten file install has no destination filename".to_string())?;
                fs::copy(archive, target.join(dest_name)).map_err(|e| format!("copy artifact: {e}"))?;
            }
        },
        "extract" => match format {
            "zip" => extract_zip_preserve(archive, target)?,
            "tar.gz" | "tar.xz" => extract_tar(archive, target)?,
            "7z" => extract_7z(archive, target)?,
            _ => return Err(format!("{}: extract install needs an archive (got {format})", dep.name)),
        },
        "members" => match format {
            "zip" => {
                extract_members_zip(archive, target, &dep.members, dep.flatten_members)?;
            }
            "tar.gz" | "tar.xz" => {
                let tmp = cache_dir.join(format!("_members_{}_{}", dep.name, std::process::id()));
                let _ = fs::remove_dir_all(&tmp);
                extract_tar(archive, &tmp)?;
                let mut wrote = 0usize;
                for m in &dep.members {
                    let rel = m.replace('\\', "/");
                    let src = sanitize_join(&tmp, &rel).ok_or_else(|| format!("unsafe member {rel}"))?;
                    if !src.exists() {
                        continue;
                    }
                    let out_rel = if dep.flatten_members {
                        PathBuf::from(rel.rsplit('/').next().unwrap_or(&rel))
                    } else {
                        PathBuf::from(&rel)
                    };
                    let out = target.join(out_rel);
                    if let Some(parent) = out.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    if src.is_file() {
                        fs::copy(&src, &out).map_err(|e| format!("copy member {}: {e}", out.display()))?;
                        wrote += 1;
                    }
                }
                let _ = fs::remove_dir_all(&tmp);
                if wrote == 0 {
                    return Err(format!("none of the manifest members found in {}", archive.display()));
                }
            }
            _ => return Err(format!("members install does not support format {format}")),
        },
        other => return Err(format!("unsupported install mode '{other}'")),
    }

    if let Some(hook) = dep.post_install.as_deref() {
        if !hook.is_empty() {
            apply_post_install(hook, target)?;
        }
    }
    Ok(())
}

pub struct DepsPolicy {
    pub repo: String,
    pub mode: DepsMode,
    pub offline: bool,
    pub cache_dir: PathBuf,
    /// True when the runtime capability probe found a system HIP runtime.
    pub system_hip_found: bool,
    /// Highest system-installed ROCm/HIP version (marketing version, e.g. "10.2.0").
    pub system_hip_version: Option<String>,
    /// True only when system HIP exists AND meets Ghost's minimum ROCm 10.2.0.
    /// `skip_if = "system-hip"` (rocm-core) is honored only in that case, so a
    /// host with older ROCm (6.x / 7.x) still fetches ROCm 10.2 into .ghost.
    pub system_hip_sufficient: bool,
    /// Windows build number (0 on non-Windows/unknown). Used with manifest
    /// `min_windows_build` to select only artifacts supported by this OS.
    pub windows_build: u32,
    /// True when a system 7-Zip (Program Files / Program Files (x86) / PATH)
    /// was found; `skip_if = "system-7zip"` portable downloads are then skipped.
    pub system_7zip_found: bool,
}

/// Resolve, download (when needed) and install every dependency in the
/// manifest. Returns the full state. Never panics on missing components.
pub fn resolve_dependencies(
    base_dir: &Path,
    bundle: &ManifestBundle,
    platform: &str,
    gfx_target: Option<&str>,
    policy: &DepsPolicy,
) -> DepsState {
    let cache_dir = policy.cache_dir.clone();
    let _ = fs::create_dir_all(&cache_dir);
    let mut deps_state: Vec<DepState> = Vec::new();
    let mut selected_cache_files: Vec<String> = Vec::new();

    for dep in &bundle.manifest.dependency {
        let mut st = DepState {
            name: dep.name.clone(),
            version: dep.version.clone(),
            license: dep.license.clone(),
            source: dep.source.clone(),
            target: dep.target.clone(),
            optional: dep.optional,
            status: "missing".to_string(),
            selected_variant: None,
            selected_file: None,
            sha256: None,
            provenance: "none".to_string(),
            detail: None,
            min_rocm: dep.min_rocm.clone(),
            min_windows_build: dep.min_windows_build,
        };
        let Some(target) = resolve_target(base_dir, &dep.target) else {
            st.status = "error".into();
            st.detail = Some(format!("unsafe target path '{}'", dep.target));
            deps_state.push(st);
            continue;
        };

        if dep.skip_if.as_deref() == Some("system-hip") && policy.system_hip_sufficient {
            st.status = "present-system".into();
            st.provenance = "system-hip".into();
            st.detail = Some(format!(
                "system ROCm/HIP {} meets minimum {}; artifact not needed",
                policy.system_hip_version.as_deref().unwrap_or("10.2.0+"),
                crate::ghost_caps::MIN_ROCM_VERSION
            ));
            deps_state.push(st);
            continue;
        }
        if dep.skip_if.as_deref() == Some("system-7zip") && policy.system_7zip_found {
            st.status = "present-system".into();
            st.provenance = "system-7zip".into();
            st.detail = Some("system 7-Zip found (Program Files / PATH); portable download not needed".into());
            deps_state.push(st);
            continue;
        }

        // OS compatibility gate: e.g. TheRock ROCm 10.2.0 Windows tarballs
        // require Windows 11 (build 22000+). On Windows 10 the maximum
        // available is legacy HIP SDK 6.4.2 (system-provided), so rocm-core
        // is marked unavailable instead of downloading an unsupported pack.
        if let Some(min_build) = dep.min_windows_build {
            if platform == "windows" && policy.windows_build != 0 && policy.windows_build < min_build {
                st.status = if dep.optional { "unavailable".into() } else { "unsupported".into() };
                let win_hint = if dep.name == "rocm-core" {
                    format!("; {} max available is HIP SDK {} (legacy, system-provided)", crate::ghost_caps::classify_windows_build(policy.windows_build).0, crate::ghost_caps::WIN10_MAX_ROCM_VERSION)
                } else {
                    String::new()
                };
                st.detail = Some(format!(
                    "{} {} requires Windows 11 (build {}+); host build {}{}",
                    dep.name, dep.version, min_build, policy.windows_build, win_hint
                ));
                deps_state.push(st);
                continue;
            }
        }

        let selection = select_artifact(dep, platform, gfx_target);
        if let Some((variant, art)) = &selection {
            st.selected_variant = Some(variant.clone());
            st.selected_file = art.file.clone();
            st.sha256 = art.sha256.clone();
        }

        // Already present (installed by an earlier run, legacy bootstrap, or manual).
        if check_paths_present(dep, &target) {
            st.status = "present".to_string();
            st.provenance = if bundle.origin == ManifestOrigin::Embedded { "legacy/embedded-manifest".into() } else { "present-unverified".into() };
            st.detail = Some("check paths present; no download required".into());
            if let Some((_, art)) = &selection {
                if let Some(f) = cache_file_name(art) {
                    selected_cache_files.push(f);
                }
            }
            deps_state.push(st);
            continue;
        }

        let Some((variant, art)) = selection else {
            st.status = if dep.optional { "unavailable".into() } else { "unsupported".into() };
            st.detail = Some(format!("no artifact for {platform}/{}", gfx_target.unwrap_or("unknown-gfx")));
            deps_state.push(st);
            continue;
        };
        if !artifact_is_pinned(&art) {
            st.status = "unpinned".into();
            st.detail = Some("artifact sha256/url is TBD in manifest (needs promotion); refusing auto-download".into());
            deps_state.push(st);
            continue;
        }
        let file = cache_file_name(&art).unwrap_or_else(|| {
            st.selected_variant.clone().map(|v| format!("{}-{}", dep.name, v)).unwrap_or_else(|| dep.name.clone())
        });
        let url = art.url.clone().unwrap_or_default();
        let sha = art.sha256.clone().unwrap_or_default();
        let cache_path = cache_dir.join(&file);
        selected_cache_files.push(file.clone());

        if policy.offline {
            st.status = "missing".into();
            st.detail = Some("offline mode and artifact not installed".into());
            deps_state.push(st);
            continue;
        }

        println!("[GHOST] deps: {} {} [{}] -> {}", dep.name, dep.version, variant, dep.target);
        if let Err(e) = ensure_verified_download(&url, &sha, &cache_path, &dep.name) {
            st.status = "error".into();
            st.detail = Some(e);
            deps_state.push(st);
            continue;
        }
        match install_artifact(dep, &art, &cache_path, &target, &cache_dir) {
            Ok(()) => {
                if check_paths_present(dep, &target) {
                    st.status = "installed".into();
                    st.provenance = format!("verified-sha256:{}", &sha[..12]);
                } else if !dep.check.is_empty() {
                    st.status = "error".into();
                    st.detail = Some(format!("installed but check paths missing: {}", dep.check.join(", ")));
                } else {
                    st.status = "installed".into();
                    st.provenance = format!("verified-sha256:{}", &sha[..12]);
                }
            }
            Err(e) => {
                st.status = "error".into();
                st.detail = Some(e);
            }
        }
        // Optional per-GFX pruning: remove sibling variant paths declared in the
        // manifest for every variant other than the one selected for this host.
        if dep.prune_variants && matches!(st.status.as_str(), "installed" | "present") {
            if let Some(sel) = st.selected_variant.as_deref() {
                for (variant, rels) in &dep.prune_paths {
                    if variant.eq_ignore_ascii_case(sel) {
                        continue;
                    }
                    for rel in rels {
                        if let Some(p) = sanitize_join(&target, rel) {
                            if p.is_dir() {
                                let _ = fs::remove_dir_all(&p);
                            } else if p.is_file() {
                                let _ = fs::remove_file(&p);
                            }
                        }
                    }
                }
            }
        }
        deps_state.push(st);
    }

    // GHOST_DEPS_MODE=all: download every artifact for this platform into the
    // cache first, install only the selected variants, then delete unneeded
    // archives so the cache does not grow without bound.
    if policy.mode == DepsMode::All && !policy.offline {
        let mut all_files: Vec<String> = Vec::new();
        for dep in &bundle.manifest.dependency {
            let Some(variants) = dep.artifacts.get(platform) else { continue };
            for art in variants.values() {
                let Some(file) = cache_file_name(art) else { continue };
                all_files.push(file.clone());
                if !artifact_is_pinned(art) {
                    continue;
                }
                let cpath = cache_dir.join(&file);
                if let Err(e) = ensure_verified_download(art.url.as_deref().unwrap_or(""), art.sha256.as_deref().unwrap_or(""), &cpath, &dep.name) {
                    println!("[GHOST] deps: all-mode skip {}", e);
                }
            }
        }
        for file in &all_files {
            if !selected_cache_files.iter().any(|s| s.eq_ignore_ascii_case(file)) {
                let _ = fs::remove_file(cache_dir.join(file));
            }
        }
    }

    let state = DepsState {
        updated: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        set: bundle.manifest.set.clone(),
        manifest_origin: bundle.origin.as_str().to_string(),
        repo: bundle.repo.clone(),
        platform: platform.to_string(),
        gfx_target: gfx_target.map(|s| s.to_string()),
        mode: policy.mode.as_str().to_string(),
        detail: None,
        deps: deps_state,
    };
    // Persist state atomically only if it substantively changed; `updated` is
    // a timestamp and must not cause a disk write on every routine startup.
    let state_path = base_dir.join("deps").join("state.json");
    let json = serde_json::to_string_pretty(&state).unwrap_or_default();
    let mut changed = true;
    if let Ok(old) = fs::read_to_string(&state_path) {
        if let (Ok(mut a), Ok(mut b)) = (serde_json::from_str::<serde_json::Value>(&old), serde_json::from_str::<serde_json::Value>(&json)) {
            if let Some(o) = a.as_object_mut() { o.remove("updated"); }
            if let Some(o) = b.as_object_mut() { o.remove("updated"); }
            changed = a != b;
        }
    }
    if changed {
        let _ = atomic_write_if_changed(&state_path, json.as_bytes());
    }
    state
}

/// Resolve and install one generic bootstrap dependency (the tiny `hipinfo`
/// probe) before the capability probe knows the GFX target. Only generic
/// variants are eligible (GFX unknown), so no per-GFX artifact is pulled here.
/// The normal resolver later records the installed probe as `present`.
pub fn resolve_bootstrap_dependency(
    base_dir: &Path,
    bundle: &ManifestBundle,
    name: &str,
    offline: bool,
) -> Option<PathBuf> {
    let dep = bundle.manifest.dependency.iter().find(|d| d.name == name)?;
    let target = resolve_target(base_dir, &dep.target)?;
    let first_check = || dep.check.first().and_then(|rel| sanitize_join(&target, rel));
    if check_paths_present(dep, &target) {
        return first_check();
    }
    if offline {
        return None;
    }
    let platform = if cfg!(windows) { "windows" } else { "linux" };
    let (_variant, art) = select_artifact(dep, platform, None)?;
    if !artifact_is_pinned(&art) {
        return None;
    }
    let file = cache_file_name(&art)?;
    let cache_dir = base_dir.join("deps").join("cache");
    let _ = fs::create_dir_all(&cache_dir);
    let cache_path = cache_dir.join(&file);
    let url = art.url.clone().unwrap_or_default();
    let sha = art.sha256.clone().unwrap_or_default();
    if let Err(e) = ensure_verified_download(&url, &sha, &cache_path, &dep.name) {
        println!("[GHOST] deps: bootstrap {} skipped: {}", dep.name, e);
        return None;
    }
    if let Err(e) = install_artifact(dep, &art, &cache_path, &target, &cache_dir) {
        println!("[GHOST] deps: bootstrap {} install failed: {}", dep.name, e);
        return None;
    }
    if check_paths_present(dep, &target) {
        let ready = first_check();
        if let Some(p) = &ready {
            println!("[GHOST] deps: bootstrap {} ready -> {}", dep.name, p.display());
        }
        ready
    } else {
        None
    }
}

/// Apply manifest env entries for installed/present dependencies.
/// `{target}` expands to the absolute target directory.
pub fn apply_dependency_env(base_dir: &Path, bundle: &ManifestBundle, state: &DepsState) -> Vec<(String, String)> {
    let mut applied = Vec::new();
    for dep in &bundle.manifest.dependency {
        if dep.env.is_empty() {
            continue;
        }
        let st = state.deps.iter().find(|d| d.name == dep.name);
        let usable = st.map(|s| matches!(s.status.as_str(), "installed" | "present")).unwrap_or(false);
        if !usable {
            continue;
        }
        let Some(target) = resolve_target(base_dir, &dep.target) else { continue };
        // rocm-core is special: when Ghost fetched/kept ROCm 10.2 in .ghost/rocm
        // (because the system HIP is below 10.2 or absent), HIP_PATH/ROCM_PATH
        // MUST point at the downloaded runtime for this Ghost run, overriding
        // any older system HIP_PATH inherited from the user's environment.
        let force_rocm_env = dep.name == "rocm-core";
        for (k, v) in &dep.env {
            let val = v.replace("{target}", &target.to_string_lossy());
            let existing = std::env::var(k).ok();
            let owned = k.starts_with("GHOST_") || existing.is_none() || force_rocm_env;
            if owned && existing.as_deref() != Some(val.as_str()) {
                unsafe { std::env::set_var(k, &val); }
                applied.push((k.clone(), val));
            }
        }
        if force_rocm_env {
            let bin = target.join("bin");
            if bin.is_dir() {
                let bin_s = bin.to_string_lossy().to_string();
                let cur = std::env::var("PATH").unwrap_or_default();
                let cur_lower = cur.to_ascii_lowercase();
                let bin_lower = bin_s.to_ascii_lowercase();
                let already_first = cur_lower == bin_lower
                    || cur_lower.starts_with(&format!("{};", bin_lower));
                if !already_first {
                    let newp = format!("{};{}", bin_s, cur);
                    unsafe { std::env::set_var("PATH", &newp); }
                    applied.push(("PATH".to_string(), newp));
                }
            }
        }
    }
    applied
}

/// Dependencies whose declared minimum ROCm version is newer than the active
/// ROCm/HIP runtime. Used to print exactly what the user is missing out on.
pub fn deps_below_rocm(state: &DepsState, active_rocm: Option<&str>) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for d in &state.deps {
        let Some(min) = d.min_rocm.as_deref() else { continue; };
        let min = min.trim();
        if min.is_empty() || min.eq_ignore_ascii_case("none") {
            continue;
        }
        if !crate::ghost_caps::rocm_version_meets_min(Some(min)) {
            continue;
        }
        let active = active_rocm.and_then(crate::ghost_caps::parse_version_tuple);
        let need = crate::ghost_caps::parse_version_tuple(min);
        let ok = match (active, need) {
            (Some(a), Some(n)) => a >= n,
            _ => false,
        };
        if !ok {
            out.push((d.name.clone(), min.to_string()));
        }
    }
    out
}

pub fn summarize_state(state: &DepsState) -> String {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for d in &state.deps {
        *counts.entry(d.status.as_str()).or_insert(0) += 1;
    }
    let parts: Vec<String> = counts.iter().map(|(k, v)| format!("{k}={v}")).collect();
    format!(
        "set={} origin={} platform={} gfx={} mode={} [{}]",
        state.set,
        state.manifest_origin,
        state.platform,
        state.gfx_target.as_deref().unwrap_or("unknown"),
        state.mode,
        parts.join(", ")
    )
}

pub fn format_state_table(state: &DepsState) -> String {
    let mut out = String::new();
    out.push_str(&format!("Dependency set: {} ({})\n", state.set, state.manifest_origin));
    out.push_str(&format!("Platform: {}   GFX: {}   Mode: {}\n", state.platform, state.gfx_target.as_deref().unwrap_or("unknown"), state.mode));
    out.push_str(&format!("Repo: {}\n\n", state.repo));
    out.push_str(&format!("{:<22} {:<14} {:<10} {:<8} {:<12} {:<22} {}\n", "NAME", "VERSION", "MIN_ROCM", "OPTIONAL", "STATUS", "VARIANT", "DETAIL"));
    for d in &state.deps {
        out.push_str(&format!(
            "{:<22} {:<14} {:<10} {:<8} {:<12} {:<22} {}\n",
            d.name,
            d.version,
            d.min_rocm.as_deref().unwrap_or("-"),
            if d.optional { "yes" } else { "no" },
            d.status,
            d.selected_variant.as_deref().unwrap_or("-"),
            d.detail.as_deref().unwrap_or(d.provenance.as_str())
        ));
    }
    out
}

pub fn state_to_json(state: &DepsState) -> String {
    serde_json::to_string_pretty(state).unwrap_or_else(|_| "{}".to_string())
}

/// Remove cached archives in `<.ghost>/deps/cache` that are not selected for
/// the current host/variant (manifest cache files are preserved). Explicit
/// `deps prune` command only; never runs during normal startup.
pub fn prune_cache(base_dir: &Path, state: &DepsState) -> usize {
    let cache = base_dir.join("deps").join("cache");
    let Ok(rd) = fs::read_dir(&cache) else { return 0 };
    let keep: Vec<String> = state
        .deps
        .iter()
        .filter_map(|d| d.selected_file.as_deref().and_then(|f| f.rsplit('/').next()).map(|s| s.to_ascii_lowercase()))
        .collect();
    let mut removed = 0usize;
    for e in rd.flatten() {
        let path = e.path();
        if !path.is_file() {
            continue;
        }
        let name = e.file_name().to_string_lossy().to_string();
        let lower = name.to_ascii_lowercase();
        if lower == "manifest-stable.toml" || lower == "lock-stable.json" {
            continue;
        }
        if lower.ends_with(".part") || lower.contains(".part") {
            if fs::remove_file(&path).is_ok() {
                removed += 1;
            }
            continue;
        }
        if !keep.iter().any(|k| k == &lower) && fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Verify a lockfile against the embedded manifest (used by diagnostics).
pub fn lock_warnings(manifest: &Manifest, lock: &LockFile) -> Vec<String> {
    locks_mismatch(manifest, lock)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_known_vectors() {
        assert_eq!(sha256_bytes(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(sha256_bytes(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn embedded_manifest_parses_and_has_all_dependencies() {
        let m = parse_manifest(EMBEDDED_STABLE_TOML).expect("embedded stable manifest must parse");
        let names: Vec<&str> = m.dependency.iter().map(|d| d.name.as_str()).collect();
        for want in ["zluda", "hipinfo", "7zip", "7zip-extra", "rocm-core", "hipify", "oidn", "slang-glslang", "optiscaler-opennr", "opennr-rr", "opennr-rr-gfx11", "opennr-dlssd", "lmxxf-runtime", "lmxxf-gfx1200", "perl", "nvrtc"] {
            assert!(names.contains(&want), "missing dependency {want}");
        }
        let lock: LockFile = serde_json::from_str(EMBEDDED_STABLE_LOCK).expect("embedded lock must parse");
        assert_eq!(lock_warnings(&m, &lock), Vec::<String>::new(), "embedded manifest and lock must agree");
    }

    #[test]
    fn embedded_manifest_declares_min_rocm_and_os_gate() {
        let m = parse_manifest(EMBEDDED_STABLE_TOML).unwrap();
        for dep in &m.dependency {
            assert!(dep.min_rocm.is_some(), "{} missing min_rocm", dep.name);
        }
        let rocm = m.dependency.iter().find(|d| d.name == "rocm-core").unwrap();
        assert_eq!(rocm.min_rocm.as_deref(), Some("10.2.0"));
        assert_eq!(rocm.min_windows_build, Some(22000));
        let z = m.dependency.iter().find(|d| d.name == "zluda").unwrap();
        assert_eq!(z.min_rocm.as_deref(), Some("10.2.0"));
        let nv = m.dependency.iter().find(|d| d.name == "nvrtc").unwrap();
        assert_eq!(nv.min_rocm.as_deref(), Some("none"));
        let st = DepsState {
            deps: vec![
                DepState { name: "zluda".into(), min_rocm: Some("10.2.0".into()), ..Default::default() },
                DepState { name: "perl".into(), min_rocm: Some("none".into()), ..Default::default() },
            ],
            ..Default::default()
        };
        let miss = deps_below_rocm(&st, Some("6.4.2"));
        assert_eq!(miss, vec![("zluda".to_string(), "10.2.0".to_string())]);
        assert!(deps_below_rocm(&st, Some("10.2.0")).is_empty());
    }

    #[test]
    fn rocm_os_gate_and_system_hip_skip_require_min_version() {
        let full = parse_manifest(EMBEDDED_STABLE_TOML).unwrap();
        let rocm = full.dependency.iter().find(|d| d.name == "rocm-core").unwrap().clone();
        let bundle = ManifestBundle {
            manifest: Manifest { schema: 1, set: "stable".into(), generated: None, dependency: vec![rocm] },
            lock: None,
            origin: ManifestOrigin::Embedded,
            repo: "embedded".into(),
            warnings: Vec::new(),
        };
        let base = std::env::temp_dir().join(format!("ghost_rocm_gate_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let mk_policy = |build: u32, sufficient: bool| DepsPolicy {
            repo: "embedded".into(),
            mode: DepsMode::Selected,
            offline: true,
            cache_dir: base.join("deps").join("cache"),
            system_hip_found: sufficient,
            system_hip_version: if sufficient { Some("10.2.0".into()) } else { Some("6.4.2".into()) },
            system_hip_sufficient: sufficient,
            windows_build: build,
            system_7zip_found: false,
        };
        // Windows 10 (build 19045): ROCm 10.2 artifact is gated off, max is HIP SDK 6.4.2.
        let st = resolve_dependencies(&base, &bundle, "windows", Some("gfx1101"), &mk_policy(19045, false));
        let d = &st.deps[0];
        assert_eq!(d.status, "unavailable");
        let detail = d.detail.as_deref().unwrap_or("");
        assert!(detail.contains("Windows 11") && detail.contains("6.4.2"), "detail={detail}");
        // Windows 11 + old system ROCm: do NOT skip rocm-core (offline => missing, would download online).
        let st = resolve_dependencies(&base, &bundle, "windows", Some("gfx1101"), &mk_policy(22631, false));
        assert_eq!(st.deps[0].status, "missing");
        assert_ne!(st.deps[0].provenance, "system-hip");
        // Windows 11 + system ROCm 10.2+: skip rocm-core as present-system.
        let st = resolve_dependencies(&base, &bundle, "windows", Some("gfx1101"), &mk_policy(22631, true));
        assert_eq!(st.deps[0].status, "present-system");
        assert_eq!(st.deps[0].provenance, "system-hip");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn gfx_family_and_variant_order() {
        assert_eq!(gfx_family("gfx1101").as_deref(), Some("gfx110X"));
        assert_eq!(gfx_family("gfx1030").as_deref(), Some("gfx103X"));
        assert_eq!(gfx_family("gfx1201").as_deref(), Some("gfx120X"));
        assert_eq!(gfx_short_family("gfx1101").as_deref(), Some("gfx11"));
        assert_eq!(gfx_short_family("gfx1200").as_deref(), Some("gfx12"));
        let keys: Vec<String> = ["gfx110X", "gfx103X", "gfx120X", "gfx1151"].iter().map(|s| s.to_string()).collect();
        let cands = variant_candidates(Some("gfx1101"), &keys);
        assert_eq!(cands.first().map(|s| s.as_str()), Some("gfx110X"));
        let keys2: Vec<String> = ["gfx11", "gfx12"].iter().map(|s| s.to_string()).collect();
        assert_eq!(variant_candidates(Some("gfx1101"), &keys2).first().map(|s| s.as_str()), Some("gfx11"));
        assert_eq!(variant_candidates(Some("gfx1201"), &keys2).first().map(|s| s.as_str()), Some("gfx12"));
    }

    #[test]
    fn rocm_selects_per_gfx_artifact() {
        let m = parse_manifest(EMBEDDED_STABLE_TOML).unwrap();
        let rocm = m.dependency.iter().find(|d| d.name == "rocm-core").unwrap();
        assert_eq!(select_artifact(rocm, "windows", Some("gfx1101")).unwrap().0, "gfx110X");
        assert_eq!(select_artifact(rocm, "windows", Some("gfx1201")).unwrap().0, "gfx120X");
        assert_eq!(select_artifact(rocm, "windows", Some("gfx1031")).unwrap().0, "gfx103X");
        assert_eq!(select_artifact(rocm, "windows", Some("gfx1151")).unwrap().0, "gfx1151");
        assert_eq!(select_artifact(rocm, "linux", Some("gfx1101")).unwrap().0, "multiarch");
        assert!(select_artifact(rocm, "windows", Some("gfx942")).is_none());
    }

    #[test]
    fn selection_prefers_exact_gfx_over_short_family() {
        let dep = DependencySpec {
            artifacts: BTreeMap::from([(
                "windows".to_string(),
                BTreeMap::from([
                    ("gfx11".to_string(), ArtifactSpec { file: Some("short".into()), ..Default::default() }),
                    ("gfx1101".to_string(), ArtifactSpec { file: Some("exact".into()), ..Default::default() }),
                    ("gfx110X".to_string(), ArtifactSpec { file: Some("family".into()), ..Default::default() }),
                ]),
            )]),
            ..Default::default()
        };
        assert_eq!(select_artifact(&dep, "windows", Some("gfx1101")).unwrap().0, "gfx1101");
        assert_eq!(select_artifact(&dep, "windows", Some("gfx1100")).unwrap().0, "gfx110X");
        assert_eq!(select_artifact(&dep, "windows", Some("gfx1102")).unwrap().0, "gfx110X");
    }

    #[test]
    fn target_resolution_rejects_escape() {
        let base = Path::new(r"E:\x\.ghost");
        assert_eq!(resolve_target(base, ".ghost/rocm").unwrap(), base.join("rocm"));
        assert_eq!(resolve_target(base, ".ghost").unwrap(), base);
        assert!(resolve_target(base, ".ghost/../evil").is_none());
        assert!(resolve_target(base, r"C:\evil").is_none());
        assert!(resolve_target(base, "rocm").is_none());
    }

    #[test]
    fn manifest_env_expands_target() {
        let m = parse_manifest(EMBEDDED_STABLE_TOML).unwrap();
        let rocm = m.dependency.iter().find(|d| d.name == "rocm-core").unwrap();
        assert_eq!(rocm.env.get("HIP_PATH").map(|s| s.as_str()), Some("{target}"));
    }

    #[test]
    fn all_stable_artifacts_are_pinned_and_mismatched_packs_are_not_selected() {
        let m = parse_manifest(EMBEDDED_STABLE_TOML).unwrap();
        for dep in &m.dependency {
            for (platform, variants) in &dep.artifacts {
                for (variant, art) in variants {
                    assert!(artifact_is_pinned(art), "{} [{}.{}] is not pinned", dep.name, platform, variant);
                }
            }
        }
        let rocm = m.dependency.iter().find(|d| d.name == "rocm-core").unwrap();
        let (variant, art) = select_artifact(rocm, "windows", Some("gfx1101")).unwrap();
        assert_eq!(variant, "gfx110X");
        assert!(artifact_is_pinned(&art));
        // A gfx11-only kernel pack must not be chosen on a gfx12 card, while an
        // unknown GFX target may fall back to the sole variant.
        let gfx11_pack = m.dependency.iter().find(|d| d.name == "opennr-rr-gfx11").unwrap();
        assert_eq!(select_artifact(gfx11_pack, "windows", Some("gfx1101")).unwrap().0, "gfx11");
        assert!(select_artifact(gfx11_pack, "windows", Some("gfx1201")).is_none());
        assert_eq!(select_artifact(gfx11_pack, "windows", None).unwrap().0, "gfx11");
        let gfx12_pack = m.dependency.iter().find(|d| d.name == "lmxxf-gfx1200").unwrap();
        assert_eq!(select_artifact(gfx12_pack, "windows", Some("gfx1201")).unwrap().0, "gfx12");
        assert!(select_artifact(gfx12_pack, "windows", Some("gfx1101")).is_none());
        let openrr = m.dependency.iter().find(|d| d.name == "opennr-rr").unwrap();
        assert_eq!(select_artifact(openrr, "windows", Some("gfx1101")).unwrap().0, "gfx11");
        assert_eq!(select_artifact(openrr, "windows", Some("gfx1150")).unwrap().0, "gfx11");
        assert_eq!(select_artifact(openrr, "windows", Some("gfx1201")).unwrap().0, "gfx12");
        assert!(select_artifact(openrr, "windows", Some("gfx1030")).is_none());
    }

    #[test]
    fn opennr_post_install_remaps_dot_folders() {
        let tmp = std::env::temp_dir().join(format!("ghost_deps_opennr_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("opennr-rr.shaders")).unwrap();
        fs::create_dir_all(tmp.join("opennr-rr.shaders-gfx11")).unwrap();
        fs::create_dir_all(tmp.join("opennr-rr.aco.gfx1200.openrr-d3d12-v1")).unwrap();
        fs::write(tmp.join("opennr-rr.shaders/ae.spv"), b"a").unwrap();
        fs::write(tmp.join("opennr-rr.shaders-gfx11/ae.spv"), b"b").unwrap();
        fs::write(tmp.join("opennr-rr.aco.gfx1200.openrr-d3d12-v1/k.nrp"), b"c").unwrap();
        apply_post_install("opennr", &tmp).unwrap();
        assert!(tmp.join("opennr-rr/shaders/ae.spv").is_file());
        assert!(tmp.join("opennr-rr/shaders-gfx11/ae.spv").is_file());
        assert!(tmp.join("opennr-rr/aco/gfx1200/openrr-d3d12-v1/k.nrp").is_file());
        assert!(!tmp.join("opennr-rr.shaders").exists());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn zip_install_and_checks_work_in_temp() {
        // Build a tiny zip with one nested member and verify members + flatten modes.
        let tmp = std::env::temp_dir().join(format!("ghost_deps_zip_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let zip_path = tmp.join("pkg.zip");
        {
            let f = File::create(&zip_path).unwrap();
            let mut w = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            w.start_file("pkg/bin/tool.dll", opts).unwrap();
            w.write_all(b"payload").unwrap();
            w.finish().unwrap();
        }
        let out_members = tmp.join("out_members");
        fs::create_dir_all(&out_members).unwrap();
        let n = extract_members_zip(&zip_path, &out_members, &["bin/tool.dll".into()], true).unwrap();
        assert_eq!(n, 1);
        assert_eq!(fs::read(out_members.join("tool.dll")).unwrap(), b"payload");
        let out_flat = tmp.join("out_flat");
        extract_zip_flatten(&zip_path, &out_flat).unwrap();
        assert!(out_flat.join("tool.dll").exists());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn flatten_prefers_root_driver_over_nested_trace_proxy() {
        let tmp = std::env::temp_dir().join(format!("ghost_deps_flatten_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        // Mirror ZLUDA's layout: real driver at root, trace proxy nested after
        // it, 32-bit 32/trace copy too. Also test reverse archive order.
        let orders: [&[(&str, &[u8])]; 2] = [
            &[
                ("zluda/nvcuda.dll", b"real-75mb-driver-payload"),
                ("zluda/trace/nvcuda.dll", b"trace"),
                ("zluda/32/trace/nvcuda.dll", b"32trace"),
            ],
            &[
                ("zluda/trace/nvcuda.dll", b"trace"),
                ("zluda/nvcuda.dll", b"real-75mb-driver-payload"),
                ("zluda/32/nvcuda.dll", b"32bit"),
            ],
        ];
        for (n, entries) in orders.iter().enumerate() {
            let zip_path = tmp.join(format!("zluda_order{n}.zip"));
            {
                let f = File::create(&zip_path).unwrap();
                let mut w = zip::ZipWriter::new(f);
                let opts = zip::write::SimpleFileOptions::default();
                for (name, data) in entries.iter() {
                    w.start_file(*name, opts).unwrap();
                    w.write_all(data).unwrap();
                }
                w.finish().unwrap();
            }
            let out = tmp.join(format!("out{n}"));
            extract_zip_flatten(&zip_path, &out).unwrap();
            assert_eq!(fs::read(out.join("nvcuda.dll")).unwrap(), b"real-75mb-driver-payload");
            assert!(!out.join("trace").exists());
            assert!(!out.join("32").exists());
        }
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn zluda_check_rejects_trace_proxy_size() {
        let tmp = std::env::temp_dir().join(format!("ghost_deps_zluda_check_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        fs::write(tmp.join("zluda.exe"), b"exe").unwrap();
        let dep = DependencySpec {
            name: "zluda".into(),
            post_install: Some("zluda".into()),
            check: vec!["nvcuda.dll".into(), "zluda.exe".into()],
            ..Default::default()
        };
        // Trace proxy size (~7 MB) must be rejected even though files exist.
        let f = File::create(tmp.join("nvcuda.dll")).unwrap();
        f.set_len(6_998_528).unwrap();
        drop(f);
        assert!(!check_paths_present(&dep, &tmp));
        // Real driver size passes.
        let f = File::create(tmp.join("nvcuda.dll")).unwrap();
        f.set_len(75_378_688).unwrap();
        drop(f);
        assert!(check_paths_present(&dep, &tmp));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn bootstrap_dependency_returns_existing_probe_path() {
        let tmp = std::env::temp_dir().join(format!("ghost_boot_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let target = tmp.join("hipinfo");
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("hipInfo.exe"), b"x").unwrap();
        let m = parse_manifest(EMBEDDED_STABLE_TOML).unwrap();
        let lock: LockFile = serde_json::from_str(EMBEDDED_STABLE_LOCK).unwrap();
        let bundle = ManifestBundle {
            manifest: m,
            lock: Some(lock),
            origin: ManifestOrigin::Embedded,
            repo: String::new(),
            warnings: Vec::new(),
        };
        let p = resolve_bootstrap_dependency(&tmp, &bundle, "hipinfo", true).unwrap();
        assert_eq!(p, target.join("hipInfo.exe"));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn state_table_and_summary() {
        let st = DepsState {
            set: "stable".into(),
            manifest_origin: "embedded".into(),
            platform: "windows".into(),
            gfx_target: Some("gfx1101".into()),
            mode: "selected".into(),
            deps: vec![DepState {
                name: "oidn".into(), version: "2.5.1".into(), license: "Apache-2.0".into(),
                source: "https://x".into(), target: ".ghost/zluda/oidn".into(), optional: false,
                status: "present".into(), selected_variant: Some("x64".into()), selected_file: None,
                sha256: None, provenance: "legacy".into(), detail: None,
                min_rocm: Some("10.2.0".into()), min_windows_build: None,
            }],
            ..Default::default()
        };
        let t = format_state_table(&st);
        assert!(t.contains("oidn"));
        assert!(t.contains("PRESENT") || t.contains("present"));
        assert!(summarize_state(&st).contains("present=1"));
    }
}
