// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Christopher Maniut (Void-Compute)

//! Ghost configuration, opt-in logging and diagnostics.
//!
//! Routine logging is OFF by default. Messages always go to a small in-memory
//! ring buffer (for `status` / diagnostics), and are appended to
//! `<.ghost>/ghost_system.log` only when persistent logging was explicitly
//! requested (`--log`, `GHOST_LOG=1`, or `log on` in the shell, stored in
//! `<.ghost>/config.toml`). Marker-gated probes (`ptx_probe.on`, `mem_probe.on`,
//! `nvapi_probe.on`) stay explicit files in the proof directory.

use crate::ghost_caps::{CapabilityReport, format_report, report_to_json};
use crate::ghost_deps::{DepsState, format_state_table, state_to_json};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LoggingConfig {
    /// Persistent log file (`ghost_system.log`). Default: false.
    #[serde(default)]
    pub persistent: bool,
    /// `GHOST_TRACE` switch for layer/API tracing. Default: false.
    #[serde(default)]
    pub trace: bool,
}

fn default_memory_mode() -> String {
    "auto".to_string()
}

/// Memory presentation configuration. For UMA APUs (Strix Halo, Strix Point,
/// etc.) CPU and GPU share system RAM; Ghost exposes a configurable VRAM total
/// and a reserved system-RAM amount to applications while free/used are derived
/// from real available memory in the stubs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryConfig {
    /// True once the user answered the first-run memory setup.
    #[serde(default)]
    pub configured: bool,
    /// "auto" | "uma" | "discrete"
    #[serde(default = "default_memory_mode")]
    pub mode: String,
    /// VRAM advertised to apps in GiB; 0 = auto (probe-derived).
    #[serde(default)]
    pub vram_gb: f64,
    /// System RAM kept reserved for Windows/CPU on UMA in GiB; 0 = auto.
    #[serde(default)]
    pub system_reserved_gb: f64,
}

impl Default for MemoryConfig {
    fn default() -> Self {
        Self { configured: false, mode: default_memory_mode(), vram_gb: 0.0, system_reserved_gb: 0.0 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MemoryProfile {
    /// Effective mode: "uma" or "discrete".
    pub mode: String,
    pub uma: bool,
    /// VRAM total exposed to apps in bytes (0 = let stubs query HIP dynamically).
    pub total_bytes: u64,
    /// RAM kept for OS/CPU on UMA in bytes.
    pub reserved_bytes: u64,
    pub system_ram_bytes: u64,
    pub available_ram_bytes: u64,
    pub configured: bool,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DepsConfig {
    /// "selected" (default) or "all".
    #[serde(default)]
    pub mode: String,
    /// Optional ghost-deps repository base URL or local directory.
    #[serde(default)]
    pub repo: String,
    /// Refresh manifest from the repository even if it was checked recently.
    #[serde(default)]
    pub offline: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GhostConfig {
    #[serde(default)]
    pub logging: LoggingConfig,
    #[serde(default)]
    pub deps: DepsConfig,
    #[serde(default)]
    pub memory: MemoryConfig,
}

/// Resolve the effective memory profile from config + capability report.
/// No fixed total is assumed: auto uses probed hardware values; an explicit
/// vram_gb / system_reserved_gb overrides them (user choice for UMA or discrete).
pub fn resolve_memory_profile(cfg: &GhostConfig, report: &CapabilityReport) -> MemoryProfile {
    let gib = 1_073_741_824f64;
    let auto_uma = report.memory.uma;
    let mode_pref = cfg.memory.mode.trim().to_ascii_lowercase();
    let uma = match mode_pref.as_str() {
        "uma" => true,
        "discrete" => false,
        _ => auto_uma,
    };
    let total_bytes = if cfg.memory.vram_gb > 0.0 && cfg.memory.vram_gb.is_finite() {
        (cfg.memory.vram_gb * gib).round() as u64
    } else if uma {
        // Auto UMA budget: half of probed RAM (rounded to GiB) or probed heap.
        if report.memory.auto_vram_bytes > 0 { report.memory.auto_vram_bytes } else { report.memory.vulkan_device_local_heap_bytes.unwrap_or(0) }
    } else {
        report.memory.auto_vram_bytes
    };
    let total_bytes = if uma && report.memory.total_ram_bytes > 0 {
        total_bytes.min(report.memory.total_ram_bytes)
    } else {
        total_bytes
    };
    let reserved_bytes = if uma {
        let wanted = if cfg.memory.system_reserved_gb > 0.0 && cfg.memory.system_reserved_gb.is_finite() {
            (cfg.memory.system_reserved_gb * gib).round() as u64
        } else {
            report.memory.auto_reserved_ram_bytes
        };
        if report.memory.total_ram_bytes > 0 {
            wanted.min(report.memory.total_ram_bytes.saturating_sub(total_bytes))
        } else {
            wanted
        }
    } else {
        0
    };
    let source = if cfg.memory.vram_gb > 0.0 {
        format!("configured VRAM {:.2} GiB{}", cfg.memory.vram_gb, if uma { " (UMA mode)" } else { " (discrete)" })
    } else if uma {
        format!("{} [auto]", report.memory.auto_source)
    } else {
        report.memory.auto_source.clone()
    };
    MemoryProfile {
        mode: if uma { "uma".into() } else { "discrete".into() },
        uma,
        total_bytes,
        reserved_bytes,
        system_ram_bytes: report.memory.total_ram_bytes,
        available_ram_bytes: report.memory.available_ram_bytes,
        configured: cfg.memory.configured,
        source,
    }
}

pub fn format_memory_profile(p: &MemoryProfile) -> String {
    let g = 1_073_741_824f64;
    let mut s = String::new();
    s.push_str(&format!(
        "memory mode: {} ({})   configured: {}\n",
        p.mode,
        if p.uma { "UMA / shared system RAM" } else { "discrete VRAM" },
        p.configured
    ));
    s.push_str(&format!(
        "advertised VRAM total: {}{}\n",
        if p.total_bytes > 0 { format!("{:.2} GiB", p.total_bytes as f64 / g) } else { "dynamic (queried from HIP at runtime)".into() },
        if p.uma { format!("   reserved system RAM: {:.2} GiB", p.reserved_bytes as f64 / g) } else { String::new() }
    ));
    if p.system_ram_bytes > 0 {
        s.push_str(&format!(
            "system RAM: {:.1} GiB total, {:.1} GiB currently available (free/used reported to apps track real availability)\n",
            p.system_ram_bytes as f64 / g, p.available_ram_bytes as f64 / g
        ));
    }
    s.push_str(&format!("source: {}\n", p.source));
    s
}

/// Apply memory env vars consumed by the embedded CUDA/NVML/NVAPI/Vulkan stubs.
pub fn apply_memory_env(profile: &MemoryProfile) {
    unsafe {
        std::env::set_var("GHOST_MEMORY_MODE", &profile.mode);
        std::env::set_var("GHOST_UMA_RESERVED_BYTES", profile.reserved_bytes.to_string());
        if profile.total_bytes > 0 {
            std::env::set_var("GHOST_VRAM_TOTAL", profile.total_bytes.to_string());
        } else {
            std::env::remove_var("GHOST_VRAM_TOTAL");
        }
        if profile.uma {
            std::env::set_var("GHOST_VULKAN_HEAP_CLAMP_BYTES", profile.total_bytes.to_string());
        } else {
            std::env::remove_var("GHOST_VULKAN_HEAP_CLAMP_BYTES");
        }
    }
}

static PERSISTENT_LOG: AtomicBool = AtomicBool::new(false);
static TRACE_ON: AtomicBool = AtomicBool::new(false);
static LOG_RING: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());
const RING_CAP: usize = 300;

pub fn config_path(base: &Path) -> PathBuf {
    base.join("config.toml")
}

pub fn load_config(base: &Path) -> GhostConfig {
    let path = config_path(base);
    match fs::read_to_string(&path) {
        Ok(text) => toml::from_str::<GhostConfig>(&text).unwrap_or_else(|e| {
            eprintln!("[GHOST] WARNING: {} is not valid TOML ({}); using defaults", path.display(), e);
            GhostConfig::default()
        }),
        Err(_) => GhostConfig::default(),
    }
}

pub fn save_config(base: &Path, cfg: &GhostConfig) -> Result<(), String> {
    let path = config_path(base);
    let text = toml::to_string_pretty(cfg).map_err(|e| format!("serialize config: {e}"))?;
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    fs::write(&tmp, text.as_bytes()).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    if fs::rename(&tmp, &path).is_err() {
        let _ = fs::remove_file(&path);
        fs::rename(&tmp, &path).map_err(|e| format!("rename config: {e}"))?;
    }
    Ok(())
}

/// Resolve effective logging switches from env > config. CLI flags are handled
/// by the caller updating the config/session before calling `init_logging`.
pub fn env_flag(name: &str) -> Option<bool> {
    std::env::var(name).ok().map(|v| {
        let v = v.trim().to_ascii_lowercase();
        matches!(v.as_str(), "1" | "true" | "on" | "yes")
    })
}

pub fn effective_persistent_log(cfg: &GhostConfig) -> bool {
    env_flag("GHOST_LOG").unwrap_or(cfg.logging.persistent)
}

pub fn effective_trace(cfg: &GhostConfig) -> bool {
    env_flag("GHOST_TRACE").unwrap_or(cfg.logging.trace)
}

pub fn effective_deps_mode(cfg: &GhostConfig) -> String {
    std::env::var("GHOST_DEPS_MODE").ok().filter(|s| !s.trim().is_empty()).unwrap_or_else(|| {
        if cfg.deps.mode.trim().is_empty() { "selected".to_string() } else { cfg.deps.mode.clone() }
    })
}

pub fn effective_deps_repo(cfg: &GhostConfig, default_repo: &str) -> String {
    if let Ok(v) = std::env::var("GHOST_DEPS_URL") {
        if !v.trim().is_empty() {
            return v;
        }
    }
    if !cfg.deps.repo.trim().is_empty() {
        return cfg.deps.repo.clone();
    }
    default_repo.to_string()
}

pub fn effective_offline(cfg: &GhostConfig) -> bool {
    env_flag("GHOST_DEPS_OFFLINE").unwrap_or(cfg.deps.offline)
}

pub fn init_logging(persistent: bool, trace: bool) {
    PERSISTENT_LOG.store(persistent, Ordering::SeqCst);
    TRACE_ON.store(trace, Ordering::SeqCst);
}

pub fn persistent_log_enabled() -> bool {
    PERSISTENT_LOG.load(Ordering::SeqCst)
}

pub fn trace_enabled() -> bool {
    TRACE_ON.load(Ordering::SeqCst)
}

/// Route a routine message: always into the ring buffer, into the log file
/// only when persistent logging is enabled.
pub fn log_line(base: &Path, message: &str) {
    let stamp = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let line = format!("[{stamp}] {message}");
    if let Ok(mut ring) = LOG_RING.lock() {
        if ring.len() >= RING_CAP {
            ring.pop_front();
        }
        ring.push_back(line.clone());
    }
    if PERSISTENT_LOG.load(Ordering::SeqCst) {
        let path = base.join("ghost_system.log");
        if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(f, "{line}");
        }
    }
}

pub fn recent_log() -> Vec<String> {
    LOG_RING.lock().map(|r| r.iter().cloned().collect()).unwrap_or_default()
}

pub fn format_config(base: &Path, cfg: &GhostConfig) -> String {
    let mut s = String::new();
    s.push_str(&format!("config file: {} ({})\n", config_path(base).display(), if config_path(base).exists() { "present" } else { "defaults; not written yet" }));
    s.push_str(&format!("logging.persistent = {} (effective {})   env GHOST_LOG\n", cfg.logging.persistent, effective_persistent_log(cfg)));
    s.push_str(&format!("logging.trace      = {} (effective {})   env GHOST_TRACE\n", cfg.logging.trace, effective_trace(cfg)));
    s.push_str(&format!("deps.mode          = {:?} (effective {})\n", if cfg.deps.mode.is_empty() { "selected" } else { &cfg.deps.mode }, effective_deps_mode(cfg)));
    s.push_str(&format!("deps.repo          = {:?} (effective {})\n", cfg.deps.repo, effective_deps_repo(cfg, crate::ghost_deps::DEFAULT_DEPS_REPO)));
    s.push_str(&format!("deps.offline       = {} (effective {})\n", cfg.deps.offline, effective_offline(cfg)));
    s.push_str(&format!(
        "memory.configured  = {}   mode = {:?}   vram_gb = {} (0=auto)   system_reserved_gb = {} (0=auto)\n",
        cfg.memory.configured, cfg.memory.mode, cfg.memory.vram_gb, cfg.memory.system_reserved_gb
    ));
    s.push_str("env overrides: GHOST_DEPS_URL, GHOST_DEPS_MODE (selected|all), GHOST_DEPS_OFFLINE, GHOST_LOG, GHOST_TRACE, GHOST_PROOF_DIR, GHOST_HOME\n");
    s
}

pub fn apply_config_env(cfg: &GhostConfig) {
    unsafe {
        std::env::set_var("GHOST_TRACE", if effective_trace(cfg) { "1" } else { "0" });
    }
}

pub struct DiagContext<'a> {
    pub base: &'a Path,
    pub proof_dir: Option<&'a Path>,
    pub exe: Option<&'a Path>,
    pub config: &'a GhostConfig,
    pub report: &'a CapabilityReport,
    pub deps_state: Option<&'a DepsState>,
    pub warnings: &'a [String],
}

fn marker_names() -> [&'static str; 4] {
    ["ptx_probe.on", "mem_probe.on", "nvapi_probe.on", "spv_dump.on"]
}

fn probe_log_names() -> [&'static str; 5] {
    ["ptx_probe.log", "mem_probe.log", "nvapi_probe.log", "ghost_trace.log", "ghost_system.log"]
}

fn read_capped(path: &Path, max_bytes: u64) -> Option<(Vec<u8>, u64, bool)> {
    let meta = fs::metadata(path).ok()?;
    let len = meta.len();
    let mut f = File::open(path).ok()?;
    let take = len.min(max_bytes) as usize;
    let mut buf = Vec::with_capacity(take);
    if len <= max_bytes {
        f.read_to_end(&mut buf).ok()?;
        Some((buf, len, false))
    } else {
        // First half from the head, second half from the tail.
        let head = take / 2;
        let tail = take - head;
        let mut hbuf = vec![0u8; head];
        f.read_exact(&mut hbuf).ok()?;
        use std::io::{Seek, SeekFrom};
        f.seek(SeekFrom::End(-(tail as i64))).ok()?;
        let mut tbuf = vec![0u8; tail];
        f.read_exact(&mut tbuf).ok()?;
        buf.extend_from_slice(&hbuf);
        buf.extend_from_slice(b"\n... [truncated] ...\n");
        buf.extend_from_slice(&tbuf);
        Some((buf, len, true))
    }
}

pub fn build_diag_report(ctx: &DiagContext) -> String {
    let mut s = String::new();
    s.push_str("Ghost diagnostics report\n");
    s.push_str("========================\n");
    s.push_str(&format!("generated: {}\n", chrono::Local::now().format("%Y-%m-%d %H:%M:%S")));
    s.push_str(&format!("ghost build: {}\n", env!("CARGO_PKG_VERSION")));
    s.push_str(&format!("exe: {}\n", ctx.exe.map(|p| p.display().to_string()).unwrap_or_else(|| "?".into())));
    s.push_str(&format!("base (.ghost): {}\n", ctx.base.display()));
    s.push_str(&format!("proof dir: {}\n", ctx.proof_dir.map(|p| p.display().to_string()).unwrap_or_else(|| "(none)".into())));
    s.push_str("\n== Config ==\n");
    s.push_str(&format_config(ctx.base, ctx.config));

    s.push_str("\n== Markers (proof dir) ==\n");
    if let Some(pd) = ctx.proof_dir {
        for m in marker_names() {
            let p = pd.join(m);
            let st = if p.exists() { "ON" } else { "off" };
            s.push_str(&format!("  {:<16} {}\n", m, st));
        }
    } else {
        s.push_str("  (proof directory not discovered)\n");
    }

    s.push_str("\n== Relevant environment ==\n");
    for key in [
        "GHOST_TRACE", "GHOST_LOG", "GHOST_DEPS_URL", "GHOST_DEPS_MODE", "GHOST_DEPS_OFFLINE",
        "GHOST_PROOF_DIR", "GHOST_HOME", "GHOST_OPTIX_MODE", "GHOST_NVRTC_REAL", "GHOST_SLANG_GLSLANG",
        "GHOST_ZLUDA_DLL", "HIP_PATH", "ROCM_PATH", "HSA_OVERRIDE_GFX_VERSION", "HIP_VISIBLE_DEVICES",
        "AMD_CONFIG_DIR", "VK_LAYER_PATH", "ONR_GPU_NAME",
    ] {
        if let Ok(v) = std::env::var(key) {
            if !v.is_empty() {
                s.push_str(&format!("  {key}={v}\n"));
            }
        }
    }

    s.push_str("\n== Memory profile ==\n");
    s.push_str(&format_memory_profile(&resolve_memory_profile(ctx.config, ctx.report)));

    s.push_str("\n== Capabilities ==\n");
    s.push_str(&format_report(ctx.report));
    s.push_str("\n== Capabilities (JSON) ==\n");
    s.push_str(&report_to_json(ctx.report));
    s.push('\n');

    if let Some(deps) = ctx.deps_state {
        s.push_str("\n== Dependencies ==\n");
        s.push_str(&format_state_table(deps));
        s.push_str("\n== Dependencies (JSON) ==\n");
        s.push_str(&state_to_json(deps));
        s.push('\n');
    }
    if !ctx.warnings.is_empty() {
        s.push_str("\n== Dependency manifest warnings ==\n");
        for w in ctx.warnings {
            s.push_str(&format!("  - {w}\n"));
        }
    }

    s.push_str("\n== Recent in-memory log ==\n");
    for line in recent_log() {
        s.push_str(&format!("{line}\n"));
    }
    if let Some(pd) = ctx.proof_dir {
        s.push_str("\n== Probe log tails (64 KB cap each) ==\n");
        for name in probe_log_names() {
            let p = pd.join(name);
            match read_capped(&p, 64 * 1024) {
                Some((buf, len, truncated)) => {
                    s.push_str(&format!("\n--- {} ({} bytes{}) ---\n", p.display(), len, if truncated { ", truncated" } else { "" }));
                    s.push_str(&String::from_utf8_lossy(&buf));
                    if !s.ends_with('\n') {
                        s.push('\n');
                    }
                }
                None => s.push_str(&format!("\n--- {} (not present) ---\n", p.display())),
            }
        }
    }
    s
}

/// Write `<base>/diag/latest-diag.txt` (and a zip bundle when requested).
/// Only called for the explicit `diag` command, never during normal operation.
pub fn write_diag_bundle(ctx: &DiagContext, with_zip: bool) -> Result<(PathBuf, Option<PathBuf>), String> {
    let dir = ctx.base.join("diag");
    fs::create_dir_all(&dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    let report = build_diag_report(ctx);
    let txt = dir.join("latest-diag.txt");
    fs::write(&txt, report.as_bytes()).map_err(|e| format!("write {}: {e}", txt.display()))?;
    let mut zip_path = None;
    if with_zip {
        let zpath = dir.join("latest-diag.zip");
        let f = File::create(&zpath).map_err(|e| format!("create {}: {e}", zpath.display()))?;
        let mut zw = zip::ZipWriter::new(f);
        let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        zw.start_file("diag.txt", opts).map_err(|e| format!("zip: {e}"))?;
        zw.write_all(report.as_bytes()).map_err(|e| format!("zip write: {e}"))?;
        if let Some(pd) = ctx.proof_dir {
            for m in marker_names() {
                let p = pd.join(m);
                if p.exists() {
                    zw.start_file(format!("markers/{}", m), opts).map_err(|e| format!("zip: {e}"))?;
                    zw.write_all(b"enabled\n").map_err(|e| format!("zip write: {e}"))?;
                }
            }
            for name in probe_log_names() {
                let p = pd.join(name);
                if let Some((buf, len, truncated)) = read_capped(&p, 4 * 1024 * 1024) {
                    zw.start_file(format!("logs/{}", name), opts).map_err(|e| format!("zip: {e}"))?;
                    if truncated {
                        zw.write_all(format!("[truncated from {} bytes]\n", len).as_bytes()).map_err(|e| format!("zip write: {e}"))?;
                    }
                    zw.write_all(&buf).map_err(|e| format!("zip write: {e}"))?;
                }
            }
        }
        zw.finish().map_err(|e| format!("zip finish: {e}"))?;
        zip_path = Some(zpath);
    }
    Ok((txt, zip_path))
}

/// Optional lightweight log rotation: if a persistent log grows beyond 16 MB,
/// rotate to `ghost_system.log.1` so routine sessions cannot fill the disk.
pub fn rotate_log_if_needed(base: &Path) {
    const MAX_LOG_BYTES: u64 = 16 * 1024 * 1024;
    let path = base.join("ghost_system.log");
    if let Ok(m) = fs::metadata(&path) {
        if m.len() > MAX_LOG_BYTES {
            let old = base.join("ghost_system.log.1");
            let _ = fs::remove_file(&old);
            let _ = fs::rename(&path, &old);
        }
    }
}

/// Tiny sleep helper kept for tests/tools; avoids pulling in extra scheduling.
pub fn short_backoff(attempt: u32) {
    let ms = 200u64.saturating_mul(1u64 << attempt.min(4));
    std::thread::sleep(Duration::from_millis(ms.min(3000)));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ghost_caps::CapabilityReport;

    #[test]
    fn defaults_are_logging_off() {
        let cfg = GhostConfig::default();
        // Do not depend on ambient env in unit tests.
        if std::env::var_os("GHOST_LOG").is_none() {
            assert!(!effective_persistent_log(&cfg));
        }
        if std::env::var_os("GHOST_TRACE").is_none() {
            assert!(!effective_trace(&cfg));
        }
        assert_eq!(effective_deps_mode(&cfg), "selected");
    }

    #[test]
    fn config_roundtrip_only_when_saved() {
        let root = std::env::temp_dir().join(format!("ghost_diag_cfg_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        assert!(!config_path(&root).exists(), "loading defaults must not create config.toml");
        let mut cfg = load_config(&root);
        cfg.logging.persistent = true;
        cfg.deps.mode = "all".into();
        save_config(&root, &cfg).unwrap();
        let back = load_config(&root);
        assert!(back.logging.persistent);
        assert_eq!(back.deps.mode, "all");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn log_ring_is_in_memory_when_disabled() {
        init_logging(false, false);
        let root = std::env::temp_dir().join(format!("ghost_diag_log_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        log_line(&root, "hello-no-file");
        assert!(!root.join("ghost_system.log").exists(), "routine log must not write by default");
        assert!(recent_log().iter().any(|l| l.contains("hello-no-file")));
        init_logging(true, false);
        log_line(&root, "hello-with-file");
        let text = fs::read_to_string(root.join("ghost_system.log")).unwrap();
        assert!(text.contains("hello-with-file"));
        init_logging(false, false);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn memory_profile_discrete_and_uma() {
        use crate::ghost_caps::MemoryCapability;
        let cfg = GhostConfig::default();
        let mut r = CapabilityReport::default();
        r.memory = MemoryCapability { auto_vram_bytes: 16 << 30, ..Default::default() };
        let p = resolve_memory_profile(&cfg, &r);
        assert_eq!(p.mode, "discrete");
        assert!(!p.uma);
        assert_eq!(p.total_bytes, 16 << 30);
        assert_eq!(p.reserved_bytes, 0);

        let mut r2 = CapabilityReport::default();
        r2.memory = MemoryCapability {
            uma: true,
            total_ram_bytes: 128 << 30,
            available_ram_bytes: 100 << 30,
            auto_vram_bytes: 64 << 30,
            auto_reserved_ram_bytes: 32 << 30,
            ..Default::default()
        };
        let p = resolve_memory_profile(&cfg, &r2);
        assert_eq!(p.mode, "uma");
        assert!(p.uma);
        assert_eq!(p.total_bytes, 64 << 30);
        assert_eq!(p.reserved_bytes, 32 << 30);

        let mut c2 = GhostConfig::default();
        c2.memory.vram_gb = 48.0;
        c2.memory.system_reserved_gb = 16.0;
        let p = resolve_memory_profile(&c2, &r2);
        assert_eq!(p.total_bytes, 48 << 30);
        assert_eq!(p.reserved_bytes, 16 << 30);
    }

    #[test]
    fn diag_bundle_written_on_request() {
        let root = std::env::temp_dir().join(format!("ghost_diag_bundle_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let proof = root.join("proof");
        fs::create_dir_all(&proof).unwrap();
        fs::write(proof.join("ptx_probe.on"), b"").unwrap();
        let cfg = load_config(&root);
        let report = CapabilityReport { os: "test".into(), platform: "windows".into(), ..Default::default() };
        let ctx = DiagContext {
            base: &root,
            proof_dir: Some(&proof),
            exe: None,
            config: &cfg,
            report: &report,
            deps_state: None,
            warnings: &[],
        };
        let (txt, zip) = write_diag_bundle(&ctx, true).unwrap();
        assert!(txt.exists());
        let z = zip.unwrap();
        assert!(z.exists());
        let body = fs::read_to_string(&txt).unwrap();
        assert!(body.contains("Ghost diagnostics report"));
        assert!(body.contains("ptx_probe.on"));
        let _ = fs::remove_dir_all(&root);
    }
}
