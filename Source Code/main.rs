/*
   Void Compute Orchestrator v10.9 (Infinite Depth Master)
   SPDX-License-Identifier: AGPL-3.0-or-later
   (c) 2024-2026 Ghost Project - Senior Systems Architect
*/

use crossterm::{
    execute,
    style::{Color, Print, ResetColor, SetForegroundColor},
};
use regex::Regex;
use std::env;
use rayon::prelude::*;
use std::sync::atomic::AtomicUsize;
use std::fs::{self, File};
use std::io::{self, IsTerminal, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, atomic::{AtomicBool, Ordering}};
use std::thread;
use std::time::{Duration, Instant};
use winreg::enums::*;
use winreg::RegKey;
use ctrlc;
use std::sync::atomic::AtomicU32;
mod ghost_caps;
mod ghost_deps;
mod ghost_diag;
static CHILD_PID: AtomicU32 = AtomicU32::new(0);

/// True when the process has an elevated (Administrator) token. Ghost needs
/// this to write System32 stubs and Program Files\nvidia-smi.exe.
fn is_elevated() -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut token = std::mem::zeroed();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation: TOKEN_ELEVATION = std::mem::zeroed();
        let mut size = std::mem::size_of::<TOKEN_ELEVATION>() as u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut _,
            size,
            &mut size,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

#[derive(Clone)]
struct GhostPaths {
    _base: PathBuf,
    zluda: PathBuf,
    spoof: PathBuf,
    hipify: PathBuf,
    perl: PathBuf,
    nvngx: PathBuf,
    /// Bundled Shader-Slang glslang compiler used by Backend C's runtime
    /// GLSL -> SPIR-V step. Ships as `.ghost/slang/slang-glslang.dll`.
    slang: PathBuf,
    /// Real NVIDIA NVRTC compiler fetched on demand by ghost-deps into
    /// `.ghost/nvrtc/nvrtc64_112_0.real.dll` (never bundled in Ghost), or an
    /// app/user-provided compiler. The tee shim is compiled by Ghost and
    /// forwards to this file.
    nvrtc: PathBuf,
    /// Portable AMDVLK settings directory.  AMD_CONFIG_DIR may point here so
    /// amdVulkanSettings.cfg can disable the per-ray CPS global stack.
    amd_config: PathBuf,
    /// Marker-gated diagnostic directory (env GHOST_PROOF_DIR, discovered
    /// `ghostproof` ancestor, or `<.ghost>/proof`). No hardcoded workspace path.
    proof: PathBuf,
}

/// Resolve the diagnostic proof directory without hardcoded paths:
/// 1. `GHOST_PROOF_DIR` override (used by the embedded layer/stub probes too)
/// 2. an existing `ghostproof` directory on the `.ghost` ancestor chain
///    (keeps a developer workspace's marker-gated proof directory working)
/// 3. `<base>/proof` for a portable release tree
fn discover_proof_dir(base: &Path) -> PathBuf {
    if let Ok(p) = env::var("GHOST_PROOF_DIR") {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }
    for anc in base.ancestors().skip(1) {
        let cand = anc.join("ghostproof");
        if cand.is_dir() {
            return cand;
        }
    }
    base.join("proof")
}

/// Find the portable `.ghost` tree dynamically: `GHOST_HOME` override first,
/// then next to the executable, then exe ancestors, then cwd/cwd ancestors.
fn discover_ghost_base() -> PathBuf {
    if let Ok(home) = env::var("GHOST_HOME") {
        let h = PathBuf::from(home.trim());
        if !h.as_os_str().is_empty() {
            if h.file_name().and_then(|n| n.to_str()).map(|n| n == ".ghost").unwrap_or(false) {
                return h;
            }
            let nested = h.join(".ghost");
            return if nested.exists() || !h.exists() { nested } else { h };
        }
    }
    let exe_dir = env::current_exe().ok().and_then(|p| p.parent().map(|p| p.to_path_buf()));
    let cwd = env::current_dir().ok();
    // Portable rule: the `.ghost` tree ALWAYS lives next to the executable.
    // If it was deleted, return the exe-adjacent path so Ghost bootstraps a
    // fresh tree there instead of silently reusing an unrelated ancestor
    // `.ghost` (e.g. an old dev tree in a parent directory).
    if let Some(d) = &exe_dir {
        return d.join(".ghost");
    }
    if let Some(d) = &cwd {
        let direct = d.join(".ghost");
        if direct.is_dir() {
            return direct;
        }
        return d.join(".ghost");
    }
    PathBuf::from(".ghost")
}

impl GhostPaths {
    fn new() -> Self {
        let base = discover_ghost_base();
        let nvngx = base.join("nvngx");
        let amd_config = base.join("amd_config");
        let proof = discover_proof_dir(&base);

        GhostPaths {
            zluda: base.join("zluda"),
            spoof: base.join("nv_spoof"),
            hipify: base.join("hipify"),
            perl: base.join("perl"),
            nvngx,
            slang: base.join("slang"),
            nvrtc: base.join("nvrtc"),
            amd_config,
            proof,
            _base: base,
        }
    }
    fn init(&self) {
        let _ = fs::create_dir_all(&self.zluda);
        let _ = fs::create_dir_all(&self.spoof);
        let _ = fs::create_dir_all(&self.hipify);
        let _ = fs::create_dir_all(&self.perl);
        let _ = fs::create_dir_all(&self.nvngx);
        let _ = fs::create_dir_all(&self.slang);
        let _ = fs::create_dir_all(&self.amd_config);
        // `nvrtc` is not created here: NVRTC is never bundled in Ghost. It is
        // fetched on demand by ghost-deps into `.ghost/nvrtc` (see
        // ghost-deps/docs/nvrtc-policy.md).
    }
    fn probe_paths(&self) -> ghost_caps::ProbePaths {
        let base = self._base.clone();
        ghost_caps::ProbePaths {
            spoof: self.spoof.clone(),
            zluda: self.zluda.clone(),
            nvngx: self.nvngx.clone(),
            slang: self.slang.clone(),
            hipify: self.hipify.clone(),
            perl: self.perl.clone(),
            nvrtc: base.join("nvrtc"),
            nvrtc_build: base.join("nvrtc_build"),
            base,
        }
    }
}

/// Routine log: in-memory ring buffer always; file only when persistent logging
/// was explicitly enabled (see ghost_diag).
fn ghost_log(paths: &GhostPaths, message: &str) {
    ghost_diag::log_line(&paths._base, message);
}

/// FNV-1a 32-bit hashes of AMDVLK settings we manage:
///   CpsFlags          -> keep continuation stack out of CPS global memory
///   LlpcRaytracingMode -> 1 (Legacy) to avoid the huge CPS continuation stack
const AMD_VK_CPS_FLAGS_HASH: u32 = 1376017734;
const AMD_VK_LPPC_RAYTRACING_MODE_HASH: u32 = 2377951393;

fn amd_vk_setting_key(line: &str) -> Option<&str> {
    let trimmed = line.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() || trimmed.starts_with(';') {
        return None;
    }
    let head = trimmed.split(',').next().unwrap_or(trimmed).trim();
    let key = match head.rfind(':') {
        Some(idx) => head[idx + 1..].trim(),
        None => head,
    };
    Some(key)
}

fn amd_vk_is_managed_key(key: &str) -> bool {
    if key.eq_ignore_ascii_case("CpsFlags") || key.eq_ignore_ascii_case("LlpcRaytracingMode") {
        return true;
    }
    let Some(rest) = key.strip_prefix('#') else { return false; };
    let rest = rest.trim();
    let parsed = if let Some(hex) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        rest.parse::<u32>().ok()
    };
    matches!(parsed, Some(AMD_VK_CPS_FLAGS_HASH | AMD_VK_LPPC_RAYTRACING_MODE_HASH))
}

/// Build a portable AMDVLK settings directory under Ghost's `.ghost` tree.
/// AMDVLK reads `amdVulkanSettings.cfg` from `AMD_CONFIG_DIR`; we force
/// CpsFlags=0 and LlpcRaytracingMode=Legacy to avoid the multi-GB CPS
/// continuation-stack scratch ring.  If the user already has an
/// AMD_CONFIG_DIR config, its unrelated settings are preserved.
fn prepare_amd_rt_config(paths: &GhostPaths) -> Option<PathBuf> {
    let cfg_dir = paths.amd_config.clone();
    fs::create_dir_all(&cfg_dir).ok()?;

    let mut merged = String::new();
    if let Some(existing_dir) = env::var_os("AMD_CONFIG_DIR") {
        let existing_file = PathBuf::from(existing_dir).join("amdVulkanSettings.cfg");
        if let Ok(existing) = fs::read_to_string(&existing_file) {
            for line in existing.lines() {
                if let Some(key) = amd_vk_setting_key(line) {
                    if amd_vk_is_managed_key(key) {
                        continue;
                    }
                }
                merged.push_str(line);
                merged.push('\n');
            }
        }
    }
    merged.push_str("#1376017734, 0\n");
    merged.push_str("#2377951393, 1\n");
    fs::write(cfg_dir.join("amdVulkanSettings.cfg"), merged).ok()?;
    Some(cfg_dir)
}

/// Remove compiler intermediates and staged sources from a build output
/// folder. Only finished DLLs/EXEs and runtime config may stay. This is used
/// on nv_spoof, which is Ghost-owned, so every linker artifact can go.
fn purge_build_artifacts(dir: &Path) -> usize {
    let mut removed = 0usize;
    let Ok(rd) = fs::read_dir(dir) else { return 0 };
    for entry in rd.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let linker_artifact = [".obj", ".pdb", ".lib", ".exp", ".ilk"]
            .iter()
            .any(|e| name.to_ascii_lowercase().ends_with(e));
        if (linker_artifact || is_build_residue(&name)) && fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

fn is_ghost_log_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.ends_with(".log") || n == "capture_log.txt"
}

/// Delete Ghost log files under `dir` (bounded depth). Captures are kept.
fn sweep_logs(dir: &Path, depth: usize, removed: &mut usize) {
    if depth > 6 {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else { return };
    for entry in rd.flatten() {
        let path = entry.path();
        let Ok(md) = entry.metadata() else { continue };
        if md.is_dir() {
            sweep_logs(&path, depth + 1, removed);
        } else if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            if is_ghost_log_name(name) && fs::remove_file(&path).is_ok() {
                *removed += 1;
            }
        }
    }
}

/// Delete Ghost build residue (staged sources, .obj/.lib/.exp/.pdb) under `dir`.
fn sweep_residue(dir: &Path, depth: usize, removed: &mut usize) {
    if depth > 4 {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else { return };
    for entry in rd.flatten() {
        let path = entry.path();
        let Ok(md) = entry.metadata() else { continue };
        if md.is_dir() {
            sweep_residue(&path, depth + 1, removed);
        } else if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            if is_build_residue(name) && fs::remove_file(&path).is_ok() {
                *removed += 1;
            }
        }
    }
}

/// Delete last run's logs before the new run writes anything, so `.ghost` and
/// %TEMP% do not accumulate multi-megabyte OptiX/trace logs forever.
///
/// Set `GHOST_KEEP_LOGS=1` to preserve them (useful when a previous run
/// crashed and you need its output). PTX/source captures are never touched.
fn purge_previous_logs(paths: &GhostPaths) -> usize {
    // Build scratch is disposable; wipe it even when logs are kept.
    let _ = fs::remove_dir_all(env::temp_dir().join("ghost_cl_scratch"));

    if env::var("GHOST_KEEP_LOGS").map_or(false, |v| v == "1") {
        return 0;
    }
    let mut removed = 0usize;

    // Old builds dropped staged sources and .obj files inside .ghost. Clean
    // them before anything new is written. (Never sweep an arbitrary cwd: a
    // developer folder may contain real Ghost sources.)
    let mut residue = 0usize;
    // The OptiX build tree is fully disposable (output goes to nv_spoof).
    let _ = fs::remove_dir_all(paths._base.join("optix_build"));
    sweep_residue(&paths._base, 0, &mut residue);
    // nv_spoof is Ghost-owned: strip every linker artifact left by old runs.
    let _ = purge_build_artifacts(&paths.spoof);

    // Walk .ghost (bounded depth: logs only ever live a few levels down).
    sweep_logs(&paths._base, 0, &mut removed);

    // Trace logs and per-run AI logs are written to %TEMP%.
    if let Ok(rd) = fs::read_dir(env::temp_dir()) {
        for entry in rd.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else { continue };
            let n = name.to_ascii_lowercase();
            if n == "ghost_trace.log" || (n.starts_with("ghost_ai_") && n.ends_with(".log")) {
                if fs::remove_file(&path).is_ok() {
                    removed += 1;
                }
            } else if n.starts_with("ghost_") && (n.ends_with(".obj") || n.ends_with(".pdb")) {
                // Leftovers from older builds that compiled with cwd=%TEMP%.
                let _ = fs::remove_file(&path);
            } else if n.starts_with("ghost_") && (n.ends_with(".cpp") || n.ends_with(".h") || n.ends_with(".def") || n.ends_with(".bat")) {
                // Staged sources from earlier runs; every one is embedded and
                // regenerated on demand.
                let _ = fs::remove_file(&path);
            }
        }
    }

    removed
}

struct RegistryGuard { path: String }
impl RegistryGuard {
    fn new() -> Self {
        let path = "SOFTWARE\\NVIDIA Corporation";
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        if hklm.create_subkey(path).is_ok() { return Self { path: path.to_string() }; }
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let _ = hkcu.create_subkey(path);
        Self { path: path.to_string() }
    }
}
impl Drop for RegistryGuard {
    fn drop(&mut self) {
        let _ = RegKey::predef(HKEY_LOCAL_MACHINE).delete_subkey_all(&self.path);
        let _ = RegKey::predef(HKEY_CURRENT_USER).delete_subkey_all(&self.path);
    }
}

fn find_file_recursive(dir: &Path, filename: &str) -> Option<PathBuf> {
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if let Some(found) = find_file_recursive(&path, filename) {
                    return Some(found);
                }
            } else if path.file_name().unwrap_or_default() == filename {
                return Some(path);
            }
        }
    }
    None
}

/// Like find_file_recursive, but returns the LARGEST file matching the name.
/// Critical for ZLUDA: the 64-bit nvcuda.dll is ~59MB, the 32-bit one is ~440KB.
fn find_largest_file_recursive(dir: &Path, filename: &str) -> Option<PathBuf> {
    let mut best: Option<(PathBuf, u64)> = None;
    fn walk(dir: &Path, filename: &str, best: &mut Option<(PathBuf, u64)>) {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(&path, filename, best);
                } else if path.file_name().unwrap_or_default() == filename {
                    let size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                    if best.as_ref().map_or(true, |(_, s)| size > *s) {
                        *best = Some((path, size));
                    }
                }
            }
        }
    }
    walk(dir, filename, &mut best);
    best.map(|(p, _)| p)
}

fn ghost_read_u16(bytes: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(off..off + 2)?.try_into().ok()?))
}

fn ghost_read_u32(bytes: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(off..off + 4)?.try_into().ok()?))
}

/// Read the export-name table from a PE32+ DLL without loading it.
///
/// The master nvcuda stub re-exports every CUDA driver entry point ZLUDA
/// provides. Reading the deployed ZLUDA image directly keeps that list correct
/// even when Ghost bootstraps a newer official ZLUDA release.
fn read_pe_export_names(path: &Path) -> Option<Vec<String>> {
    let data = fs::read(path).ok()?;
    if data.len() < 0x40 || &data[0..2] != b"MZ" { return None; }
    let pe_off = ghost_read_u32(&data, 0x3C)? as usize;
    if data.get(pe_off..pe_off + 4)? != b"PE\0\0" { return None; }

    let coff = pe_off + 4;
    let section_count = ghost_read_u16(&data, coff + 2)? as usize;
    let optional_size = ghost_read_u16(&data, coff + 16)? as usize;
    let optional = coff + 20;
    if ghost_read_u16(&data, optional)? != 0x20B { return None; }
    if (ghost_read_u32(&data, optional + 108)? as usize) == 0 { return None; }
    let export_rva = ghost_read_u32(&data, optional + 112)? as usize;
    if export_rva == 0 { return None; }

    let section_table = optional + optional_size;
    let mut ranges = Vec::with_capacity(section_count);
    for i in 0..section_count {
        let sec = section_table + i * 40;
        let virtual_size = ghost_read_u32(&data, sec + 8)? as usize;
        let virtual_addr = ghost_read_u32(&data, sec + 12)? as usize;
        let raw_size = ghost_read_u32(&data, sec + 16)? as usize;
        let raw_ptr = ghost_read_u32(&data, sec + 20)? as usize;
        ranges.push((virtual_addr, virtual_size.max(raw_size), raw_ptr, raw_size));
    }

    let rva_to_offset = |rva: usize| -> Option<usize> {
        ranges.iter().find_map(|&(va, span, raw, raw_size)| {
            let delta = rva.checked_sub(va)?;
            if delta < span && delta < raw_size { Some(raw + delta) } else { None }
        })
    };

    let export = rva_to_offset(export_rva)?;
    let name_count = ghost_read_u32(&data, export + 24)? as usize;
    let names_rva = ghost_read_u32(&data, export + 32)? as usize;
    if name_count == 0 || names_rva == 0 { return Some(Vec::new()); }
    let names_off = rva_to_offset(names_rva)?;

    let mut names = Vec::with_capacity(name_count);
    for i in 0..name_count {
        let name_rva = ghost_read_u32(&data, names_off + i * 4)? as usize;
        let off = rva_to_offset(name_rva)?;
        let len = data.get(off..)?.iter().position(|&b| b == 0)?;
        let name = std::str::from_utf8(data.get(off..off + len)?).ok()?;
        names.push(name.to_string());
    }
    names.sort();
    names.dedup();
    Some(names)
}

/// Collect the names this stub already defines so a ZLUDA export is never
/// forwarded twice (a duplicate export is both noise and an ABI hazard).
fn master_stub_exported_functions(src: &str) -> std::collections::HashSet<String> {
    let mut names = std::collections::HashSet::new();
    let needle = "__declspec(dllexport)";
    let mut rest = src;
    while let Some(pos) = rest.find(needle) {
        let after = &rest[pos + needle.len()..];
        let Some(end) = after.find(|c| c == '(' || c == ';') else { break };
        if after.as_bytes().get(end) == Some(&b'(') {
            let name: String = after[..end]
                .chars()
                .rev()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            if !name.is_empty() { names.insert(name); }
        }
        rest = &after[end..];
    }
    names
}

/// Append PE export forwarders for every `cu*` entry point ZLUDA exports that
/// the master stub does not implement itself. Forwarding at the PE level keeps
/// the exact Windows x64 calling convention, so no per-function signature is
/// guessed and no argument register is ever touched.
fn append_zluda_export_forwarders(cpp: &mut String, zluda_dll: Option<&Path>) {
    let Some(zluda_dll) = zluda_dll else {
        println!("[GHOST] WARNING: ZLUDA nvcuda.dll not found; no passthrough exports added.");
        return;
    };
    let Some(exports) = read_pe_export_names(zluda_dll) else {
        println!("[GHOST] WARNING: could not parse ZLUDA exports from {}", zluda_dll.display());
        return;
    };
    let local = master_stub_exported_functions(cpp);
    let mut count = 0usize;
    let mut block = String::from(
        "\n/* ================================================================ */\n\
         /* ZLUDA PASSTHROUGH EXPORTS                                        */\n\
         /* Every CUDA driver entry point ZLUDA exports but this stub does   */\n\
         /* not define is re-exported as a PE forwarder. The loader resolves  */\n\
         /* it in nvcuda_zluda.dll with the exact CUDA x64 ABI.               */\n\
         /* ================================================================ */\n",
    );
    for name in exports {
        if !name.starts_with("cu") || local.contains(&name) { continue; }
        block.push_str(&format!(
            "#pragma comment(linker, \"/export:{0}=nvcuda_zluda.{0}\")\n",
            name
        ));
        count += 1;
    }
    cpp.push_str(&block);
    println!(
        "[GHOST] Master stub now forwards {} ZLUDA driver export(s).",
        count
    );
}

/// Point HIP_PATH/ROCM_PATH at a selected ROCm root and prepend its bin/ to
/// PATH for this Ghost run (and every child it launches). Used both for a
/// system ROCm 10.2 install that was never added to PATH and for the fetched
/// `.ghost/rocm` runtime.
fn apply_rocm_root_env(root: &Path) -> Vec<(String, String)> {
    let mut applied = Vec::new();
    let root_s = root.to_string_lossy().to_string();
    for k in ["HIP_PATH", "ROCM_PATH"] {
        if env::var(k).ok().as_deref() != Some(root_s.as_str()) {
            unsafe { env::set_var(k, &root_s); }
            applied.push((k.to_string(), root_s.clone()));
        }
    }
    let bin = root.join("bin");
    if bin.is_dir() {
        let bin_s = bin.to_string_lossy().to_string();
        let cur = env::var("PATH").unwrap_or_default();
        let cur_lower = cur.to_ascii_lowercase();
        let bin_lower = bin_s.to_ascii_lowercase();
        let already_first = cur_lower == bin_lower || cur_lower.starts_with(&format!("{};", bin_lower));
        if !already_first {
            let newp = format!("{};{}", bin_s, cur);
            unsafe { env::set_var("PATH", &newp); }
            applied.push(("PATH".to_string(), newp));
        }
    }
    applied
}

fn active_rocm_version(
    paths: &GhostPaths,
    system_version: Option<&str>,
    state: &ghost_deps::DepsState,
    bundle: &ghost_deps::ManifestBundle,
) -> Option<String> {
    // 1. If Ghost set HIP_PATH/ROCM_PATH to a runtime root, detect its version.
    for key in ["HIP_PATH", "ROCM_PATH"] {
        if let Ok(p) = env::var(key) {
            if let Some(v) = ghost_caps::rocm_version_from_dir(Path::new(p.trim())) {
                return Some(v);
            }
        }
    }
    // 2. If rocm-core is installed/present in .ghost/rocm, use manifest version.
    if let Some(st) = state.deps.iter().find(|d| d.name == "rocm-core") {
        if matches!(st.status.as_str(), "installed" | "present") {
            if let Some(dep) = bundle.manifest.dependency.iter().find(|d| d.name == "rocm-core") {
                return Some(dep.version.clone());
            }
            return Some(ghost_caps::MIN_ROCM_VERSION.to_string());
        }
    }
    // 3. Direct .ghost/rocm metadata if present.
    if let Some(v) = ghost_caps::rocm_version_from_dir(&paths._base.join("rocm")) {
        return Some(v);
    }
    // 4. Highest system-installed ROCm version from the capability probe.
    system_version.map(|s| s.to_string())
}

fn print_rocm_degraded_warning(
    os: &ghost_caps::OsVersionInfo,
    active: Option<&str>,
    state: &ghost_deps::DepsState,
) {
    let active_label = active.unwrap_or("not detected");
    println!(
        "[GHOST] WARNING: active ROCm/HIP {} is below Ghost's required minimum {}.",
        active_label,
        ghost_caps::MIN_ROCM_VERSION
    );
    if os.is_windows && !os.is_win11 {
        println!(
            "[GHOST]   {} (build {}): ROCm {} requires Windows 11 (build {}+); max available for {} is HIP SDK {} ({}).",
            os.name,
            os.build,
            ghost_caps::MIN_ROCM_VERSION,
            ghost_caps::WIN11_MIN_BUILD,
            os.name,
            ghost_caps::WIN10_MAX_ROCM_VERSION,
            "legacy, system-provided"
        );
    }
    println!("[GHOST]   Missing compared to ROCm {} / HIP 7.17:", ghost_caps::MIN_ROCM_VERSION);
    for item in ghost_caps::rocm_missing_features(active) {
        println!("[GHOST]     - {}", item);
    }
    let below = ghost_deps::deps_below_rocm(state, active);
    if !below.is_empty() {
        println!("[GHOST]   ghost-deps blocked by ROCm {}:", active_label);
        for (name, min) in below {
            println!("[GHOST]     - {} requires ROCm >= {}", name, min);
        }
    }
    println!(
        "[GHOST]   Gracefully disabling: hip_mempool_async (capture-safe CUDA graph mempool), ray_reconstruction / OpenRR-RR, openrr_kernels, ngx_optiscaler, hip_cuda legacy path."
    );
    println!(
        "[GHOST]   WARNING: continuing on ROCm {} is unsupported; if your ROCm install doesn't support a path Ghost still uses, things might break.",
        active_label
    );
}

fn ensure_dependencies(
    paths: &GhostPaths,
    gfx_target: Option<&str>,
    hip: &ghost_caps::HipCapability,
    windows_build: u32,
) -> (ghost_deps::ManifestBundle, ghost_deps::DepsState) {
    paths.init();
    let mut stdout = io::stdout();
    let _ = execute!(stdout, SetForegroundColor(Color::Cyan));
    println!("\n╔══════════════════════════════════════════════════════════╗");
    println!("║           GHOST DEPENDENCY RESOLVER (ghost-deps)         ║");
    println!("╚══════════════════════════════════════════════════════════╝\n");
    let _ = execute!(stdout, ResetColor);

    let cfg = ghost_diag::load_config(&paths._base);
    let repo = ghost_diag::effective_deps_repo(&cfg, ghost_deps::DEFAULT_DEPS_REPO);
    let cache_dir = paths._base.join("deps").join("cache");
    let offline = ghost_diag::effective_offline(&cfg);
    let bundle = ghost_deps::load_manifest_bundle(&repo, &cache_dir, offline);
    for w in &bundle.warnings {
        println!("[GHOST] deps: WARNING: {}", w);
        ghost_log(paths, &format!("deps manifest warning: {}", w));
    }
    let platform = if cfg!(windows) { "windows" } else { "linux" };
    let os = ghost_caps::detect_os_version();
    let os_policy = ghost_caps::rocm_os_policy(&os);
    let system_hip_version = hip.system_rocm_version.clone().or_else(|| {
        if hip.rocm_source.as_deref() == Some("system") { hip.rocm_version.clone() } else { None }
    });
    let system_hip_sufficient = hip.found && ghost_caps::rocm_version_meets_min(system_hip_version.as_deref());
    println!(
        "[GHOST] ROCm policy: {} | minimum required: {} | max available for {}: {} ({})",
        os.display, os_policy.min_required, os.name, os_policy.max_available, os_policy.max_source
    );
    if os.is_windows && !os.is_win11 {
        println!("[GHOST] ROCm note: {}", os_policy.note);
    }
    if let Some(p7) = ghost_deps::system_7zip_available() {
        println!("[GHOST] 7-Zip: system {} (portable 7zip dependency skipped)", p7.display());
    } else {
        println!("[GHOST] 7-Zip: no system install found; ghost-deps will fetch portable 7zr.exe + 7zip-extra (7za.exe) into .ghost/7zip");
    }
    println!(
        "[GHOST] System HIP/ROCm: {} | {} | {}",
        hip.system_hip_path.as_deref().or(hip.hip_path.as_deref()).unwrap_or("not found"),
        system_hip_version.as_deref().unwrap_or("version unknown"),
        if system_hip_sufficient {
            "meets minimum"
        } else if hip.found || system_hip_version.is_some() {
            "below minimum"
        } else {
            "absent"
        }
    );
    let policy = ghost_deps::DepsPolicy {
        repo: repo.clone(),
        mode: ghost_deps::DepsMode::parse(&ghost_diag::effective_deps_mode(&cfg)),
        offline,
        cache_dir,
        system_hip_found: hip.found,
        system_hip_version: system_hip_version.clone(),
        system_hip_sufficient,
        windows_build,
        system_7zip_found: ghost_deps::system_7zip_available().is_some(),
    };
    // Subsystem isolation: run dependency resolution (TLS downloads, archive
    // extraction, hashing) on a dedicated 16 MB-stack worker thread so a deep
    // rustls/reqwest handshake or a worker panic cannot take down the main
    // orchestrator on Windows' 1 MB main-thread stack.
    let backup_bundle = bundle.clone();
    let base_for_worker = paths._base.clone();
    let gfx_owned = gfx_target.map(|s| s.to_string());
    let worker_bundle = bundle;
    let worker_policy = policy;
    let worker_res = std::thread::Builder::new()
        .name("ghost-deps-worker".into())
        .stack_size(16 * 1024 * 1024)
        .spawn(move || {
            let state = ghost_deps::resolve_dependencies(&base_for_worker, &worker_bundle, platform, gfx_owned.as_deref(), &worker_policy);
            (worker_bundle, state)
        });
    let (bundle, state) = match worker_res {
        Ok(handle) => match handle.join() {
            Ok(pair) => pair,
            Err(_) => {
                println!("[GHOST] deps: ERROR dependency worker panicked; continuing with existing payloads");
                (backup_bundle, ghost_deps::DepsState {
                    set: "stable".into(),
                    manifest_origin: "embedded".into(),
                    repo: repo.clone(),
                    platform: platform.into(),
                    gfx_target: gfx_target.map(|s| s.to_string()),
                    mode: "selected".into(),
                    detail: Some("dependency worker panicked".into()),
                    ..Default::default()
                })
            }
        },
        Err(e) => {
            println!("[GHOST] deps: ERROR could not start dependency worker: {}", e);
            (backup_bundle, ghost_deps::DepsState::default())
        }
    };
    let applied = ghost_deps::apply_dependency_env(&paths._base, &bundle, &state);
    for (k, v) in &applied {
        if k == "PATH" {
            let first = v.split(';').next().unwrap_or("");
            println!("[GHOST] deps: env PATH prepended {}", first);
        } else {
            println!("[GHOST] deps: env {}={}", k, v);
        }
    }
    let rocm_core_fetched = state
        .deps
        .iter()
        .find(|d| d.name == "rocm-core")
        .map(|s| matches!(s.status.as_str(), "installed" | "present"))
        .unwrap_or(false);
    if rocm_core_fetched {
        println!(
            "[GHOST] ROCm path: using fetched runtime at {} (HIP_PATH/ROCM_PATH set, bin prepended to PATH for this Ghost run)",
            paths._base.join("rocm").display()
        );
    } else if hip.found {
        if let Some(root) = hip.hip_path.as_deref() {
            let rp = Path::new(root);
            if rp.join("bin").is_dir() {
                let extra = apply_rocm_root_env(rp);
                for (k, v) in &extra {
                    if k == "PATH" {
                        println!("[GHOST] deps: env PATH prepended {}", v.split(';').next().unwrap_or(""));
                    } else {
                        println!("[GHOST] deps: env {}={}", k, v);
                    }
                }
                println!(
                    "[GHOST] ROCm path: found system ROCm {} at {}; HIP_PATH/ROCM_PATH set and bin prepended to PATH for this Ghost run",
                    hip.rocm_version.as_deref().unwrap_or("unknown"), root
                );
            }
        }
    }
    for d in &state.deps {
        match d.status.as_str() {
            "error" => println!("[GHOST] deps: ERROR {}: {}", d.name, d.detail.as_deref().unwrap_or("?")),
            "unpinned" | "missing" | "unsupported" | "unavailable" => {
                if !d.optional || d.status == "unavailable" || d.status == "unsupported" {
                    println!("[GHOST] deps: WARNING {} {} ({})", d.name, d.status, d.detail.as_deref().unwrap_or(""));
                }
            }
            _ => {}
        }
    }
    let active_rocm = active_rocm_version(paths, system_hip_version.as_deref(), &state, &bundle);
    let rocm_ok = ghost_caps::rocm_version_meets_min(active_rocm.as_deref());
    unsafe {
        env::set_var("GHOST_ROCM_ACTIVE_VERSION", active_rocm.as_deref().unwrap_or("none"));
        if os.is_windows && !os.is_win11 && rocm_ok {
            env::set_var("GHOST_ROCM_OS_UNSUPPORTED", "1");
        } else {
            env::remove_var("GHOST_ROCM_OS_UNSUPPORTED");
        }
        if rocm_ok {
            env::remove_var("GHOST_ROCM_DEGRADED");
            env::remove_var("GHOST_DISABLE_HIP_MEMPOOL");
            env::remove_var("GHOST_ROCM_DEGRADED_DEPS");
        } else {
            env::set_var("GHOST_ROCM_DEGRADED", "1");
            env::set_var("GHOST_DISABLE_HIP_MEMPOOL", "1");
            let below = ghost_deps::deps_below_rocm(&state, active_rocm.as_deref());
            let list = below.iter().map(|(n, m)| format!("{} (needs ROCm >= {})", n, m)).collect::<Vec<_>>().join(", ");
            env::set_var("GHOST_ROCM_DEGRADED_DEPS", list);
        }
    }
    if let Some(st) = state.deps.iter().find(|d| d.name == "rocm-core") {
        if matches!(st.status.as_str(), "installed" | "present")
            && !ghost_caps::rocm_version_meets_min(system_hip_version.as_deref())
        {
            println!(
                "[GHOST] ROCm override: HIP_PATH/ROCM_PATH -> {} (system ROCm {} is below {}; using fetched runtime for this Ghost run)",
                paths._base.join("rocm").display(),
                system_hip_version.as_deref().unwrap_or("not detected"),
                ghost_caps::MIN_ROCM_VERSION
            );
        }
    }
    println!(
        "[GHOST] ROCm active: {} | {}",
        active_rocm.as_deref().unwrap_or("not detected"),
        if rocm_ok {
            format!("meets minimum {}", ghost_caps::MIN_ROCM_VERSION)
        } else {
            format!("below required minimum {} (features gracefully disabled)", ghost_caps::MIN_ROCM_VERSION)
        }
    );
    if !rocm_ok {
        print_rocm_degraded_warning(&os, active_rocm.as_deref(), &state);
    } else if os.is_windows && !os.is_win11 {
        println!(
            "[GHOST] WARNING: ROCm {} on {} is outside AMD's support matrix (ROCm {} requires Windows 11 build {}+); things might break.",
            active_rocm.as_deref().unwrap_or("?"), os.name, ghost_caps::MIN_ROCM_VERSION, ghost_caps::WIN11_MIN_BUILD
        );
    }
    println!("[GHOST] deps: {}\n", ghost_deps::summarize_state(&state));
    (bundle, state)
}

struct GpuInfo {
    name: String,
    vram_bytes: u64,
    os_index: u64,
}

fn get_amd_gpus() -> Vec<GpuInfo> {
    let mut gpus = Vec::new();
    let ps_script = r#"
    $gpus = Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'AMD|Radeon|Advanced Micro Devices|Instinct' }
    $res = @()
    $rawIndex = 0
    foreach ($g in $gpus) {
        $vram = $g.AdapterRAM
        $pnp = Get-CimInstance Win32_PnPEntity -Filter "DeviceID='$($g.PNPDeviceID -replace '\\', '\\')'" -ErrorAction SilentlyContinue
        if ($pnp) {
            $drv = $pnp.GetCimSession().QueryInstances("root\cimv2", "WQL", "SELECT * FROM Win32_PnPSignedDriver WHERE DeviceID='$($pnp.DeviceID -replace '\\', '\\')'") | Select-Object -ExpandProperty DriverName -ErrorAction SilentlyContinue
            if ($drv) {
                $reg = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Class\$drv" -Name "HardwareInformation.qwMemorySize" -ErrorAction SilentlyContinue
                if ($reg -and $null -ne $reg."HardwareInformation.qwMemorySize") {
                    $vram = $reg."HardwareInformation.qwMemorySize"
                }
            }
        }
        $is_igpu = ($g.Name -match "Graphics" -and $g.Name -notmatch "RX|PRO|Instinct")
        if ([uint64]$vram -ge 2147483648 -and -not $is_igpu) {
            $res += [PSCustomObject]@{ Name = $g.Name; VRAM = [uint64]$vram; OsIndex = $rawIndex }
        }
        $rawIndex++
    }
    $res | ConvertTo-Json -Compress
    "#;

    if let Ok(output) = Command::new("powershell").args(&["-NoProfile", "-Command", ps_script]).output() {
        let json_str = String::from_utf8_lossy(&output.stdout);
        if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&json_str) {
            if let Some(arr) = parsed.as_array() {
                for item in arr {
                    if let (Some(name), Some(vram), Some(idx)) = (item["Name"].as_str(), item["VRAM"].as_u64(), item["OsIndex"].as_u64()) {
                        gpus.push(GpuInfo { name: name.to_string(), vram_bytes: vram, os_index: idx });
                    }
                }
            } else if let (Some(name), Some(vram), Some(idx)) = (parsed["Name"].as_str(), parsed["VRAM"].as_u64(), parsed["OsIndex"].as_u64()) {
                gpus.push(GpuInfo { name: name.to_string(), vram_bytes: vram, os_index: idx });
            }
        }
    }
    gpus.sort_by(|a, b| b.vram_bytes.cmp(&a.vram_bytes));
    gpus.into_iter().take(2).collect()
}

fn get_mapping(gpu_name: &str) -> (&'static str, &'static str, &'static str) {
    let name = gpu_name.to_lowercase();
    let mut series = "DEFAULT";
    if name.contains("rx 9") || name.contains("pro w9") { series = "9000"; }
    else if name.contains("rx 8") || name.contains("pro w8") || name.contains("radeon 8") { series = "8000"; }
    else if name.contains("rx 7") || name.contains("pro w7") || name.contains("radeon 7") { series = "7000"; }
    else if name.contains("rx 6") || name.contains("pro w6") || name.contains("radeon 6") { series = "6000"; }
    else if name.contains("rx 5") || name.contains("pro w5") { series = "5000"; }

    match series {
        "9000" => ("11.0.0", "NVIDIA GeForce RTX 4080", "1"),
        "8000" => ("11.0.0", "NVIDIA GeForce RTX 4080", "1"),
        "7000" => ("11.0.0", "NVIDIA GeForce RTX 2080 Ti", "1"), // V8 Quadro Persona
        "6000" => ("10.3.0", "NVIDIA GeForce RTX 3080", "1"),
        "5000" => ("10.1.0", "NVIDIA GeForce RTX 2080 Ti", "1"),
        _ => ("11.0.0", "NVIDIA GeForce RTX 2080 Ti", "1"),
    }
}

/// Ghost OptiX unified backend: compiles `src/ghost_optix_all.cpp` (with optix_abi.h and
/// the backend_h/backend_v/backend_s modules) into `spoof/nvoptix.dll`, *replacing* the passive
/// stub copy. Modes via GHOST_OPTIX_MODE: stub | capture | denoiser | core-h | core-v | soft.
/* --- GHOST OPTIX BACKEND SOURCES (embedded at build time, like ghost_tracer.h
   for the other stubs). Embedding removes the old cwd-relative `src/` read,
   which silently failed whenever ghost_amd.exe was launched from
   target\release or any other directory. --- */
const OPTIX_ALL_CPP: &str = include_str!("ghost_optix_all.cpp");
const OPTIX_ABI_H: &str = include_str!("optix_abi.h");
const OPTIX_BACKEND_H_H: &str = include_str!("ghost_optix_backend_h.h");
const OPTIX_BACKEND_V_H: &str = include_str!("ghost_optix_backend_v.h");
const OPTIX_BACKEND_S_H: &str = include_str!("ghost_optix_backend_s.h");
const GHOST_SOFT_LAUNCH_H: &str = include_str!("ghost_soft_launch.h");
const NVRTC_TEE_CPP: &str = include_str!("ghost_nvrtc_tee.cpp");
const GHOST_NGX_CPP: &str = include_str!("ghost_ngx.cpp");

/// Stage the embedded OptiX backend sources into `build_dir` (same staging model as
/// every other ghost stub: include_str! payload -> on-disk file -> cl /LD).
/// Any I/O error aborts staging and is reported by the caller.
fn stage_optix_sources(build_dir: &Path) -> std::io::Result<()> {
    let _ = fs::create_dir_all(build_dir);
    let files: [(&str, &str); 7] = [
        ("ghost_optix_all.cpp", OPTIX_ALL_CPP),
        ("optix_abi.h", OPTIX_ABI_H),
        ("ghost_optix_backend_h.h", OPTIX_BACKEND_H_H),
        ("ghost_optix_backend_v.h", OPTIX_BACKEND_V_H),
        ("ghost_optix_backend_s.h", OPTIX_BACKEND_S_H),
        ("ghost_soft_launch.h", GHOST_SOFT_LAUNCH_H),
        ("ghost_nvrtc_tee.cpp", NVRTC_TEE_CPP),
    ];
    for (name, body) in files.iter() {
        fs::write(build_dir.join(name), body)?;
    }
    Ok(())
}

/// Scratch working directory for cl.exe / cmd builds. Anything cl writes
/// through a relative path lands here instead of the user's application
/// folder. The whole directory is wiped at startup.
fn build_scratch_dir() -> PathBuf {
    let d = env::temp_dir().join("ghost_cl_scratch");
    let _ = fs::create_dir_all(&d);
    d
}

/// Emit the classic ghost vcvars->cl batch script (same shape as every other stub build).
fn ghost_cl_dll_bat(vcvars: &Path, src: &Path, out: &Path, include_dir: &Path, flags: &[&str]) -> String {
    let flags_txt = if flags.is_empty() { String::new() } else { format!("{} ", flags.join(" ")) };
    // Run from the build dir and pin /Fo//Fd there, so cl never drops .obj/.pdb
    // into the user's application folder.
    let build_dir = include_dir.display();
    format!(
        "@echo off\r\ncd /d \"{0}\"\r\ncall \"{1}\"\r\ncl.exe /std:c++17 /nologo {2}/LD /MT /Fo\"{0}\\ghost_build.obj\" /Fd\"{0}\\ghost_build.pdb\" /I\"{0}\" \"{3}\" /Fe\"{4}\" 2>&1\r\n",
        build_dir, vcvars.display(), flags_txt, src.display(), out.display()
    )
}

/// Compile one staged .cpp into a DLL using vcvars64+cl, falling back to a bare cl.exe
/// invocation when vswhere/vcvars are unavailable — identical strategy to the master stub.
fn ghost_cl_compile_dll(vcvars_bat_name: &str, src: &Path, out: &Path, include_dir: &Path, flags: &[&str]) -> bool {
    let mut compiled = false;
    // Dynamic toolchain discovery (GHOST_VS_VCVARS, VCINSTALLDIR, vswhere,
    // Program Files fallbacks) - no hardcoded Visual Studio edition path.
    if let Some(vcvars) = ghost_caps::discover_vcvars() {
        let bat_path = std::env::temp_dir().join(vcvars_bat_name);
        let _ = fs::write(&bat_path, ghost_cl_dll_bat(&vcvars, src, out, include_dir, flags));
        if let Ok(o) = std::process::Command::new("cmd")
            .current_dir(include_dir)
            .args(&["/C", bat_path.to_str().unwrap_or("")])
            .output()
        {
            compiled = o.status.success() && out.exists();
            if !compiled {
                println!("[GHOST] cl.exe build failed for {}:", src.display());
                println!("{}", String::from_utf8_lossy(&o.stdout));
                println!("{}", String::from_utf8_lossy(&o.stderr));
            }
        }
        let _ = fs::remove_file(&bat_path);
    }
    if !compiled {
        let mut args: Vec<String> = vec!["/std:c++17".into(), "/nologo".into()];
        for f in flags { args.push((*f).into()); }
        args.push("/LD".into());
        args.push("/MT".into());
        args.push(format!("/Fo\"{}\"", include_dir.join("ghost_build.obj").display()));
        args.push(format!("/Fd\"{}\"", include_dir.join("ghost_build.pdb").display()));
        args.push(format!("/I\"{}\"", include_dir.display()));
        if let Some(s) = src.to_str() { args.push(s.to_string()); }
        args.push(format!("/Fe\"{}\"", out.display()));
        if let Ok(o) = Command::new("cl.exe").current_dir(include_dir).args(&args).output() {
            compiled = o.status.success() && out.exists();
            if !compiled {
                println!("[GHOST] cl.exe (bare) build failed for {}:", src.display());
                println!("{}", String::from_utf8_lossy(&o.stdout));
                println!("{}", String::from_utf8_lossy(&o.stderr));
            }
        }
    }
    compiled
}

/// Delete everything in a build folder except an explicit allow-list. Staged
/// C++ sources are embedded in the exe and must never be left on disk where a
/// user can see them; only finished DLLs are allowed to survive.
fn clean_build_dir(dir: &Path, keep: &[&str]) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for entry in rd.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if keep.iter().any(|k| k.eq_ignore_ascii_case(&name)) {
            continue;
        }
        if path.is_dir() {
            let _ = fs::remove_dir_all(&path);
        } else {
            let _ = fs::remove_file(&path);
        }
    }
}

fn generate_optix_backend(paths: &GhostPaths) {
    println!("[GHOST] Generating unified OptiX backend (embedded ghost_optix_all.cpp)...");
    let out_dll = paths.spoof.join("nvoptix.dll");
    let build_dir = paths._base.join("optix_build");
    if let Err(e) = stage_optix_sources(&build_dir) {
        println!("[GHOST] optix source staging failed: {} — keeping previous nvoptix.dll", e);
        return;
    }
    let src = build_dir.join("ghost_optix_all.cpp");
    let compiled = ghost_cl_compile_dll("ghost_optix_backend_build.bat", &src, &out_dll, &build_dir, &["/EHa", "/O2"]);
    // The DLL lives in nv_spoof; the build tree is disposable. Remove it even
    // on failure so no staged source is left behind.
    let _ = fs::remove_dir_all(&build_dir);
    if compiled {
        println!("[GHOST] OptiX unified backend compiled -> spoof/nvoptix.dll ({} bytes)", fs::metadata(&out_dll).map(|m| m.len()).unwrap_or(0));
    } else {
        println!("[GHOST] WARNING: OptiX backend compile failed; keeping previous nvoptix.dll copy");
    }
}

/// Ghost NGX core proxy. Kit's Vulkan plugin resolves the NGX core by name
/// and requires `NVSDK_NGX_VULKAN_Init_Common` and
/// `NVSDK_NGX_VULKAN_RequiredExtensions`; OptiScaler exports neither. This
/// proxy owns the NGX ABI and lazily forwards the rest to `OptiScaler.dll`,
/// the OpenNR fork core. It is deployed as nvngx.dll/_nvngx.dll; Kit's
/// signature verification is redirected to an app-shipped signed NGX DLL
/// (no bundled signed decoy). The Vulkan layer normally loads OptiScaler
/// earlier, at vkCreateInstance; the proxy reuses it when present.
/// The proxy is rebuilt only when the Ghost exe is newer than it (the
/// C++ source is embedded in the exe).
fn generate_ngx_proxy(paths: &GhostPaths) {
    let out_dll = paths.spoof.join("nvngx.dll");
    let alt_dll = paths.spoof.join("_nvngx.dll");

    // The old deployment copied OptiScaler to dxgi.dll. Drop any stale image
    // so the carpet bomb can never resurrect that layout.
    let stale_dxgi = paths.spoof.join("dxgi.dll");
    if stale_dxgi.exists() {
        let _ = fs::remove_file(&stale_dxgi);
    }

    let exe_mtime = env::current_exe().ok()
        .and_then(|p| fs::metadata(p).ok())
        .and_then(|m| m.modified().ok());
    let out_meta = fs::metadata(&out_dll).ok();
    let out_mtime = out_meta.as_ref().and_then(|m| m.modified().ok());
    let out_len = out_meta.as_ref().map(|m| m.len()).unwrap_or(0);
    // The proxy is a small DLL; a multi-megabyte nvngx.dll is the old
    // OptiScaler image and must never be treated as current.
    let up_to_date = out_len > 0 && out_len < 2_000_000 && alt_dll.exists()
        && matches!((exe_mtime, out_mtime), (Some(a), Some(b)) if b >= a);
    if up_to_date {
        return;
    }

    println!("[GHOST] Generating NGX proxy (embedded ghost_ngx.cpp)...");
    let build_dir = paths._base.join("ngx_build");
    let _ = fs::create_dir_all(&build_dir);
    if let Err(e) = fs::write(build_dir.join("ghost_ngx.cpp"), GHOST_NGX_CPP) {
        println!("[GHOST] NGX proxy staging failed: {} — keeping previous nvngx.dll", e);
        return;
    }
    let src = build_dir.join("ghost_ngx.cpp");
    let compiled = ghost_cl_compile_dll("ghost_ngx_build.bat", &src, &out_dll, &build_dir, &["/O2"]);
    // The DLL lives in nv_spoof; the build tree is disposable.
    let _ = fs::remove_dir_all(&build_dir);
    if compiled {
        let _ = fs::copy(&out_dll, &alt_dll);
        println!("[GHOST] NGX proxy compiled -> spoof/nvngx.dll + _nvngx.dll ({} bytes)",
                 fs::metadata(&out_dll).map(|m| m.len()).unwrap_or(0));
    } else {
        println!("[GHOST] WARNING: NGX proxy compile failed; keeping previous nvngx.dll");
        // If the only thing left is the old OptiScaler image, remove it so the
        // carpet bomb cannot overwrite Kit's NGX core with a non-proxy.
        if out_len > 2_000_000 {
            let _ = fs::remove_file(&out_dll);
            let _ = fs::remove_file(&alt_dll);
            println!("[GHOST] Removed stale OptiScaler nvngx.dll from nv_spoof.");
        }
    }
}

/// Ghost NVRTC tee shim: compiled to `.ghost/nvrtc_build/nvrtc64_112_0.dll`.
/// NVRTC is never bundled in Ghost: ghost-deps fetches it on demand from the
/// upstream NVIDIA PyPI wheel into `.ghost/nvrtc/nvrtc64_112_0.real.dll`, and
/// an app/user-supplied real compiler is also accepted. The tee is deployed
/// next to the real compiler (preserved as `nvrtc64_112_0.real.dll`) by
/// deploy_nvrtc_tee(); without any real compiler it is not deployed.
fn generate_nvrtc_tee(paths: &GhostPaths) {
    /* Tee sources are embedded (include_str!) - build the small shim when the
       MSVC toolchain is available; absence of a bundled real compiler is fine. */
    let build_dir = paths._base.join("nvrtc_build");
    let tee_src = build_dir.join("nvrtc64_112_0.dll");
    // Avoid rebuilding on every start when the shim is already newer than the
    // embedded source stamp (touch-free normal runs).
    if tee_src.is_file() {
        return;
    }
    if let Err(e) = stage_optix_sources(&build_dir) {
        println!("[GHOST] nvrtc tee staging skipped: {}", e);
        return;
    }
    let built = ghost_cl_compile_dll("ghost_nvrtc_tee_build.bat",
        &build_dir.join("ghost_nvrtc_tee.cpp"), &tee_src, &build_dir, &["/O2"]);
    // Keep only the finished tee DLL; the embedded C++ sources must not remain.
    clean_build_dir(&build_dir, &["nvrtc64_112_0.dll"]);
    if built {
        println!("[GHOST] NVRTC tee shim built -> {} (host-provided NVRTC only)", tee_src.display());
    }
    // Missing MSVC / compile failure is non-fatal: the tee is optional.
}

fn ghost_file_len(p: &Path) -> u64 {
    fs::metadata(p).map(|m| m.len()).unwrap_or(0)
}

/// Dynamically resolve a real NVRTC compiler DLL without bundling one in the
/// release: an explicit GHOST_NVRTC_REAL override wins, then the real compiler
/// fetched on demand by ghost-deps into `.ghost/nvrtc/`. Never returns Ghost's
/// tiny forwarding tee shim (real NVRTC DLLs are tens of MB).
fn resolve_nvrtc_real_source(paths: &GhostPaths) -> Option<PathBuf> {
    if let Ok(p) = env::var("GHOST_NVRTC_REAL") {
        let pb = PathBuf::from(p.trim());
        if ghost_file_len(&pb) > 1_000_000 {
            return Some(pb);
        }
    }
    let preferred = paths.nvrtc.join("nvrtc64_112_0.real.dll");
    if ghost_file_len(&preferred) > 1_000_000 {
        return Some(preferred);
    }
    let mut best: Option<(u64, PathBuf)> = None;
    if let Ok(rd) = fs::read_dir(&paths.nvrtc) {
        for e in rd.flatten() {
            let p = e.path();
            let name = e.file_name().to_string_lossy().to_ascii_lowercase();
            if name.starts_with("nvrtc64_") && name.ends_with(".dll") && !name.contains("builtins") {
                let len = ghost_file_len(&p);
                if len > 1_000_000 && best.as_ref().map_or(true, |(b, _)| len > *b) {
                    best = Some((len, p));
                }
            }
        }
    }
    best.map(|(_, p)| p)
}

/// Deploy Ghost's NVRTC tee shim in one application directory, paired with a
/// real compiler renamed to `nvrtc64_112_0.real.dll`:
/// - If the directory already ships a real `nvrtc64_112_0.dll`, preserve it as
///   `.real.dll` and install the tee shim next to it (host-provided case).
/// - Otherwise, if `real_src` is supplied (the dynamically fetched `.ghost/nvrtc`
///   compiler, or GHOST_NVRTC_REAL), copy it as `.real.dll` plus its matching
///   `nvrtc-builtins64_*.dll`, then install the tee shim.
/// Nothing is bundled in Ghost itself. Returns true when the directory changed.
fn deploy_nvrtc_tee(dir: &Path, tee: &Path, real_src: Option<&Path>) -> bool {
    let real = dir.join("nvrtc64_112_0.dll");
    let keep = dir.join("nvrtc64_112_0.real.dll");
    let tee_len = ghost_file_len(tee);
    if tee_len == 0 || !tee.is_file() {
        return false;
    }
    let mut changed = false;

    // Preserve the application's own real compiler. Only an existing tee
    // (same size) is left in place; everything else is the real DLL.
    if real.exists() && !keep.exists() {
        let real_len = ghost_file_len(&real);
        if real_len > 1_000_000 && real_len != tee_len && fs::rename(&real, &keep).is_ok() {
            changed = true;
        }
    }

    // Install the fetched/overridden real compiler when this directory has no
    // preserved real compiler yet. Never overwrite an app-preserved one.
    let mut keep_len = ghost_file_len(&keep);
    let has_valid_real = keep_len > 1_000_000 && keep_len != tee_len;
    if !has_valid_real {
        if let Some(src) = real_src {
            let src_len = ghost_file_len(src);
            if src_len > 1_000_000 && src_len != tee_len && src != keep {
                let _ = fs::remove_file(&keep);
                match fs::copy(src, &keep) {
                    Ok(_) => { keep_len = src_len; changed = true; }
                    Err(e) => println!("[GHOST] WARNING: Failed to deploy NVRTC real -> {}: {}", keep.display(), e),
                }
            }
        }
    }

    // The real NVRTC delay-loads its matching builtins DLL from its own
    // directory; deploy the builtins sibling(s) beside .real.dll.
    if keep_len > 1_000_000 && keep_len != tee_len {
        if let Some(src_dir) = real_src.and_then(|p| p.parent()) {
            if let Ok(rd) = fs::read_dir(src_dir) {
                for e in rd.flatten() {
                    let p = e.path();
                    let name = e.file_name().to_string_lossy().to_string();
                    let lower = name.to_ascii_lowercase();
                    if lower.starts_with("nvrtc-builtins64_") && lower.ends_with(".dll") {
                        let dst = dir.join(&name);
                        let sl = ghost_file_len(&p);
                        if sl > 0 && ghost_file_len(&dst) != sl {
                            if fs::copy(&p, &dst).is_ok() {
                                changed = true;
                            }
                        }
                    }
                }
            }
        }
    }

    // Without a real compiler never leave a dangling tee shim behind.
    if keep_len <= 1_000_000 || keep_len == tee_len {
        return changed;
    }
    let need_tee = !real.exists() || ghost_file_len(&real) != tee_len;
    if need_tee && fs::copy(tee, &real).is_ok() {
        changed = true;
    }
    changed
}

fn generate_nvml_stub(paths: &GhostPaths, spoof_name: &str, vram_bytes: u64, gpu_count: usize) {
    let py_code = r#"
import builtins
import sys
_orig_import = builtins.__import__
def _ghost_import(name, globals=None, locals=None, fromlist=(), level=0):
    mod = _orig_import(name, globals, locals, fromlist, level)
    if name.startswith('torch'):
        if 'torch' in sys.modules:
            t = sys.modules['torch']
            if not getattr(t, '_ghost_patched', False):
                try:
                    t._ghost_patched = True
                    t.version.cuda = "13.0"
                    t.version.hip = "6.0"
                    if hasattr(t.backends, 'cuda'):
                        t.backends.cuda.is_built = lambda: True
                except Exception: pass
    return mod
builtins.__import__ = _ghost_import
"#;
    let _ = fs::write(paths.spoof.join("sitecustomize.py"), py_code);
    
    let meta_path = paths.spoof.join("stub.meta");
    let exe_modified = env::current_exe()
        .ok()
        .and_then(|p| fs::metadata(p).ok())
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // ZLUDA's export table is part of the stub ABI now: the master stub emits a
    // PE forwarder for every driver entry point ZLUDA exports but the stub does
    // not. Include the source DLL's size/mtime so an updated ZLUDA forces a
    // rebuild even when the Ghost exe itself did not change.
    let zluda_source = find_largest_file_recursive(&paths.zluda, "nvcuda.dll");
    let zluda_fingerprint = zluda_source
        .as_ref()
        .and_then(|p| fs::metadata(p).ok())
        .map(|m| {
            let stamp = m.modified().ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            format!("{}_{}", m.len(), stamp)
        })
        .unwrap_or_else(|| "missing".to_string());
    let current_meta = format!(
        "{}|{}|{}|v13_procaddr_v2|z_{}|exe_{}",
        spoof_name, vram_bytes, gpu_count, zluda_fingerprint, exe_modified
    );
    let base_dll = paths.spoof.join("nvml.dll");

    let mut needs_compile = true;
    if base_dll.exists() && meta_path.exists() {
        if let Ok(saved_meta) = fs::read_to_string(&meta_path) {
            if saved_meta.trim() == current_meta { needs_compile = false; }
        }
    }

    if needs_compile {
        println!("[GHOST] Hardware change detected. JIT Compiling V10.9 Master Stub (NVIDIA GeForce RTX 2080 Ti)...");
        
        let mut cpp_code = r#"
#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <dxgi.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>
#include <tlhelp32.h>
#include <dbghelp.h>
#include <stdarg.h>
#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <algorithm>
#include <mutex>
#pragma comment(lib, "dbghelp.lib")

#include "ghost_tracer.h"
/* VERSION-AGNOSTIC HIP LOADER: No static linking to amdhip64.lib.
   Discovers amdhip64_7.dll, amdhip64_6.dll, amdhip64_5.dll, or amdhip64.dll
   at runtime so driver updates never break compilation or loading. */

static HMODULE gHipDll = NULL;

static void ensure_hip_loaded() {
    if (gHipDll) return;
    const wchar_t* candidates[] = {
        L"amdhip64_7.dll", L"amdhip64_6.dll", L"amdhip64_5.dll",
        L"amdhip64_4.dll", L"amdhip64.dll", NULL
    };
    /* 1. Prefer the runtime Ghost selected for this run: HIP_PATH/ROCM_PATH\bin\amdhip64*.dll.
       Loading by full path prevents System32's driver-bundled copy from shadowing ROCm 10.2. */
    const char* roots[] = { "HIP_PATH", "ROCM_PATH" };
    for (int r = 0; r < 2 && !gHipDll; r++) {
        char root[MAX_PATH] = {0};
        DWORD n = GetEnvironmentVariableA(roots[r], root, MAX_PATH);
        if (n == 0 || n >= MAX_PATH) continue;
        wchar_t wroot[MAX_PATH] = {0};
        if (MultiByteToWideChar(CP_UTF8, 0, root, -1, wroot, MAX_PATH) <= 0) continue;
        for (int i = 0; candidates[i] && !gHipDll; i++) {
            wchar_t full[MAX_PATH] = {0};
            if (swprintf_s(full, MAX_PATH, L"%s\\bin\\%s", wroot, candidates[i]) <= 0) continue;
            gHipDll = LoadLibraryExW(full, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
            if (gHipDll) {
                char narrow[MAX_PATH];
                wcstombs(narrow, full, sizeof(narrow));
                _ghost_trace_extra("HIP_LOADED", 0, 0, 0, narrow);
                return;
            }
        }
    }
    /* 2. Try versioned names from newest to oldest, then unversioned */
    for (int i = 0; candidates[i]; i++) {
        gHipDll = LoadLibraryW(candidates[i]);
        if (gHipDll) {
            char narrow[64];
            wcstombs(narrow, candidates[i], sizeof(narrow));
            _ghost_trace_extra("HIP_LOADED", 0, 0, 0, narrow);
            return;
        }
    }
    /* Fallback: search System32 with a glob pattern */
    WIN32_FIND_DATAW fd;
    wchar_t sysDir[MAX_PATH];
    GetSystemDirectoryW(sysDir, MAX_PATH);
    wchar_t pattern[MAX_PATH];
    swprintf_s(pattern, L"%s\\amdhip64*.dll", sysDir);
    HANDLE hFind = FindFirstFileW(pattern, &fd);
    if (hFind != INVALID_HANDLE_VALUE) {
        wchar_t fullPath[MAX_PATH];
        swprintf_s(fullPath, L"%s\\%s", sysDir, fd.cFileName);
        gHipDll = LoadLibraryW(fullPath);
        if (gHipDll) {
            char narrow[MAX_PATH];
            wcstombs(narrow, fd.cFileName, sizeof(narrow));
            _ghost_trace_extra("HIP_LOADED_GLOB", 0, 0, 0, narrow);
        }
        FindClose(hFind);
    }
    if (!gHipDll) {
        _ghost_trace_fast("HIP_NOT_FOUND", 0, 0, 0);
    }
}

/* Macro to resolve HIP functions lazily via GetProcAddress */
#define HIP_FUNC(ret, name, ...) \
    static ret (WINAPI *pfn_##name)(__VA_ARGS__) = NULL; \
    static void resolve_##name() { \
        if (!pfn_##name) { \
            ensure_hip_loaded(); \
            if (gHipDll) pfn_##name = (ret (WINAPI *)(__VA_ARGS__))GetProcAddress(gHipDll, #name); \
        } \
    }

/* Declare all HIP functions we use */
typedef void* hipStream_t;
typedef void* hipEvent_t;
typedef void* hipExternalMemory_t;
typedef void* hipExternalSemaphore_t;
typedef void* hipMipmappedArray_t;
typedef int hipMemcpyKind;
typedef struct {} hipExternalMemoryHandleDesc;
typedef struct {} hipExternalMemoryBufferDesc;

/* CUDA driver API external-memory mipmapped-array descriptor (x64).
   CUDA_ARRAY3D_DESCRIPTOR is embedded by value; this is NOT the same
   layout as HIP's descriptor. */
typedef struct {
    size_t Width;
    size_t Height;
    size_t Depth;
    unsigned int Format;      /* CUarray_format */
    unsigned int NumChannels;
    unsigned int Flags;
} GhostCudaArray3DDesc;

typedef struct {
    unsigned long long offset;
    GhostCudaArray3DDesc arrayDesc;
    unsigned int numLevels;
    unsigned int reserved[16];
} GhostCudaExternalMemoryMipmappedArrayDesc;

/* HIP runtime layout for the same descriptor.  hipChannelFormatDesc is
   four per-channel bit widths plus a kind; hipExtent is three size_t. */
typedef struct {
    int x, y, z, w;
    int f; /* hipChannelFormatKind: 0=signed, 1=unsigned, 2=float */
} GhostHipChannelFormatDesc;

typedef struct {
    size_t width, height, depth;
} GhostHipExtent;

typedef struct {
    unsigned long long offset;
    GhostHipChannelFormatDesc formatDesc;
    GhostHipExtent extent;
    unsigned int flags;
    unsigned int numLevels;
} hipExternalMemoryMipmappedArrayDesc;

/* Translate CUDA's descriptor into HIP's.  The old code cast straight
   through, which fed width/height/depth into the channel bit-width fields
   and made hip::CheckArrayFormat reject the mapping. */
static int ghost_translate_mipmap_desc(const void* src, hipExternalMemoryMipmappedArrayDesc* dst) {
    if (!src || !dst) return 0;
    const GhostCudaExternalMemoryMipmappedArrayDesc* c =
        (const GhostCudaExternalMemoryMipmappedArrayDesc*)src;
    unsigned int fmt = c->arrayDesc.Format;
    int bits = 0, kind = -1;
    switch (fmt) {
        case 0x01: bits = 8;  kind = 1; break; /* UINT8  */
        case 0x02: bits = 16; kind = 1; break; /* UINT16 */
        case 0x03: bits = 32; kind = 1; break; /* UINT32 */
        case 0x08: bits = 8;  kind = 0; break; /* SINT8  */
        case 0x09: bits = 16; kind = 0; break; /* SINT16 */
        case 0x0a: bits = 32; kind = 0; break; /* SINT32 */
        case 0x10: bits = 16; kind = 2; break; /* HALF   */
        case 0x20: bits = 32; kind = 2; break; /* FLOAT  */
        default: return 0;
    }
    unsigned int n = c->arrayDesc.NumChannels;
    if (n < 1 || n > 4) return 0;
    memset(dst, 0, sizeof(*dst));
    dst->offset = c->offset;
    dst->formatDesc.f = kind;
    if (n >= 1) dst->formatDesc.x = bits;
    if (n >= 2) dst->formatDesc.y = bits;
    if (n >= 3) dst->formatDesc.z = bits;
    if (n >= 4) dst->formatDesc.w = bits;
    dst->extent.width = c->arrayDesc.Width;
    dst->extent.height = c->arrayDesc.Height;
    dst->extent.depth = c->arrayDesc.Depth;
    dst->flags = c->arrayDesc.Flags & 0x0F; /* LAYERED/SURFACE/CUBEMAP/GATHER only */
    dst->numLevels = c->numLevels ? c->numLevels : 1;
    return 1;
}

typedef struct {} hipExternalSemaphoreHandleDesc;
typedef struct {} hipExternalSemaphoreWaitParams;
typedef struct {} hipExternalSemaphoreSignalParams;
typedef int hipError_t;

HIP_FUNC(hipError_t, hipMalloc, void**, size_t)
HIP_FUNC(hipError_t, hipFree, void*)
HIP_FUNC(hipError_t, hipMemcpy, void*, const void*, size_t, hipMemcpyKind)
HIP_FUNC(hipError_t, hipMemcpyAsync, void*, const void*, size_t, hipMemcpyKind, hipStream_t)
HIP_FUNC(hipError_t, hipMemset, void*, int, size_t)
HIP_FUNC(hipError_t, hipMemsetAsync, void*, int, size_t, hipStream_t)
HIP_FUNC(hipError_t, hipGetDeviceCount, int*)
HIP_FUNC(hipError_t, hipGetDevice, int*)
HIP_FUNC(hipError_t, hipSetDevice, int)
HIP_FUNC(hipError_t, hipDeviceSynchronize)
HIP_FUNC(hipError_t, hipGetLastError)
HIP_FUNC(hipError_t, hipStreamCreate, hipStream_t*)
HIP_FUNC(hipError_t, hipStreamDestroy, hipStream_t)
HIP_FUNC(hipError_t, hipStreamSynchronize, hipStream_t)
HIP_FUNC(hipError_t, hipStreamGetId, hipStream_t, unsigned long long*)
HIP_FUNC(hipError_t, hipEventCreate, hipEvent_t*)
HIP_FUNC(hipError_t, hipEventRecord, hipEvent_t, hipStream_t)
HIP_FUNC(hipError_t, hipEventSynchronize, hipEvent_t)
HIP_FUNC(hipError_t, hipImportExternalMemory, hipExternalMemory_t*, const hipExternalMemoryHandleDesc*)
HIP_FUNC(hipError_t, hipExternalMemoryGetMappedBuffer, void**, hipExternalMemory_t, const hipExternalMemoryBufferDesc*)
HIP_FUNC(hipError_t, hipExternalMemoryGetMappedMipmappedArray, hipMipmappedArray_t*, hipExternalMemory_t, const hipExternalMemoryMipmappedArrayDesc*)
HIP_FUNC(hipError_t, hipImportExternalSemaphore, hipExternalSemaphore_t*, const hipExternalSemaphoreHandleDesc*)
HIP_FUNC(hipError_t, hipWaitExternalSemaphoresAsync, const hipExternalSemaphore_t*, const hipExternalSemaphoreWaitParams*, unsigned int, hipStream_t)
HIP_FUNC(hipError_t, hipSignalExternalSemaphoresAsync, const hipExternalSemaphore_t*, const hipExternalSemaphoreSignalParams*, unsigned int, hipStream_t)
HIP_FUNC(hipError_t, hipDestroyExternalMemory, hipExternalMemory_t)
HIP_FUNC(hipError_t, hipDestroyExternalSemaphore, hipExternalSemaphore_t)
HIP_FUNC(hipError_t, hipFreeMipmappedArray, hipMipmappedArray_t)
HIP_FUNC(hipError_t, hipInit, unsigned int)
HIP_FUNC(hipError_t, hipMemGetInfo, size_t*, size_t*)

/* Stream-ordered memory allocator.  HIP 7.17 (ROCm 10.2) implements these
   on Windows/gfx1101 and, unlike cudaMalloc(), hipMallocAsync() is legal on
   a stream that is being captured: HIP turns it into a graph memory node. */
typedef void* hipMemPool_t;
HIP_FUNC(hipError_t, hipMallocAsync, void**, size_t, hipStream_t)
HIP_FUNC(hipError_t, hipFreeAsync, void*, hipStream_t)
HIP_FUNC(hipError_t, hipMallocFromPoolAsync, void**, size_t, hipMemPool_t, hipStream_t)
HIP_FUNC(hipError_t, hipDeviceGetDefaultMemPool, hipMemPool_t*, int)
HIP_FUNC(hipError_t, hipDeviceGetMemPool, hipMemPool_t*, int)
HIP_FUNC(hipError_t, hipDeviceSetMemPool, int, hipMemPool_t)
HIP_FUNC(hipError_t, hipMemPoolCreate, hipMemPool_t*, const void*)
HIP_FUNC(hipError_t, hipMemPoolDestroy, hipMemPool_t)
HIP_FUNC(hipError_t, hipMemPoolTrimTo, hipMemPool_t, size_t)
HIP_FUNC(hipError_t, hipMemPoolSetAttribute, hipMemPool_t, int, void*)
HIP_FUNC(hipError_t, hipMemPoolGetAttribute, hipMemPool_t, int, void*)
HIP_FUNC(hipError_t, hipMemPoolSetAccess, hipMemPool_t, const void*, size_t)
HIP_FUNC(hipError_t, hipMemPoolGetAccess, int*, hipMemPool_t, void*)
HIP_FUNC(hipError_t, hipGraphAddMemFreeNode, void**, void*, const void**, size_t, void*)
HIP_FUNC(hipError_t, hipStreamUpdateCaptureDependencies, void*, void**, size_t, unsigned int)

/* Graph topology / user-object queries.  Warp enumerates the captured graph
   to find leaf nodes and to attach a destruction callback to pooled graph
   allocations; ZLUDA leaves every one of these entry points at its single
   NOT_SUPPORTED stub, which aborted Newton's capture with error 801. */
typedef void (*hipHostFn_ghost_t)(void*);
HIP_FUNC(hipError_t, hipGraphGetNodes, void*, void**, size_t*)
HIP_FUNC(hipError_t, hipGraphNodeGetDependencies, void*, void**, size_t*)
HIP_FUNC(hipError_t, hipGraphNodeGetDependentNodes, void*, void**, size_t*)
HIP_FUNC(hipError_t, hipGraphGetEdges, void*, void**, void**, size_t*)
HIP_FUNC(hipError_t, hipGraphUpload, void*, void*)
HIP_FUNC(hipError_t, hipGraphExecUpdate, void*, void*, void**, int*)
HIP_FUNC(hipError_t, hipGraphRetainUserObject, void*, void*, unsigned int, unsigned int)
HIP_FUNC(hipError_t, hipGraphReleaseUserObject, void*, void*, unsigned int)
HIP_FUNC(hipError_t, hipUserObjectCreate, void**, void*, hipHostFn_ghost_t, unsigned int, unsigned int)
HIP_FUNC(hipError_t, hipUserObjectRelease, void*, unsigned int)
HIP_FUNC(hipError_t, hipUserObjectRetain, void*, unsigned int)
HIP_FUNC(hipError_t, hipGraphNodeSetEnabled, void*, void*, unsigned int)
HIP_FUNC(hipError_t, hipGraphNodeGetEnabled, void*, void*, unsigned int*)
HIP_FUNC(hipError_t, hipGraphNodeGetType, void*, int*)
HIP_FUNC(hipError_t, hipGraphMemAllocNodeGetParams, void*, void*)
HIP_FUNC(hipError_t, hipGraphMemFreeNodeGetParams, void*, void*)

/* Safe HIP call macro: resolves function, calls if available, returns error code 999 if missing */
#define HIP_CALL(name, ...) \
    (resolve_##name(), pfn_##name ? pfn_##name(__VA_ARGS__) : (hipError_t)999)

/* ================================================================ */
/* GLOBAL STATE (File Scope)                                        */
/* ================================================================ */
static HMODULE gZluda = NULL;

/* Dynamic NOP Stubs for unhandled functions — 128 slots */
static char g_NopNames[128][128];
static int g_NopCount = 0;

#define NOP_STUB(N) static int WINAPI nop_##N(...) { \
    _ghost_trace_fast(g_NopNames[N], 801, TRACE_TYPE_NOP_EXEC, 0); \
    return 801; \
}
NOP_STUB(0) NOP_STUB(1) NOP_STUB(2) NOP_STUB(3) NOP_STUB(4) NOP_STUB(5) NOP_STUB(6) NOP_STUB(7)
NOP_STUB(8) NOP_STUB(9) NOP_STUB(10) NOP_STUB(11) NOP_STUB(12) NOP_STUB(13) NOP_STUB(14) NOP_STUB(15)
NOP_STUB(16) NOP_STUB(17) NOP_STUB(18) NOP_STUB(19) NOP_STUB(20) NOP_STUB(21) NOP_STUB(22) NOP_STUB(23)
NOP_STUB(24) NOP_STUB(25) NOP_STUB(26) NOP_STUB(27) NOP_STUB(28) NOP_STUB(29) NOP_STUB(30) NOP_STUB(31)
NOP_STUB(32) NOP_STUB(33) NOP_STUB(34) NOP_STUB(35) NOP_STUB(36) NOP_STUB(37) NOP_STUB(38) NOP_STUB(39)
NOP_STUB(40) NOP_STUB(41) NOP_STUB(42) NOP_STUB(43) NOP_STUB(44) NOP_STUB(45) NOP_STUB(46) NOP_STUB(47)
NOP_STUB(48) NOP_STUB(49) NOP_STUB(50) NOP_STUB(51) NOP_STUB(52) NOP_STUB(53) NOP_STUB(54) NOP_STUB(55)
NOP_STUB(56) NOP_STUB(57) NOP_STUB(58) NOP_STUB(59) NOP_STUB(60) NOP_STUB(61) NOP_STUB(62) NOP_STUB(63)
NOP_STUB(64) NOP_STUB(65) NOP_STUB(66) NOP_STUB(67) NOP_STUB(68) NOP_STUB(69) NOP_STUB(70) NOP_STUB(71)
NOP_STUB(72) NOP_STUB(73) NOP_STUB(74) NOP_STUB(75) NOP_STUB(76) NOP_STUB(77) NOP_STUB(78) NOP_STUB(79)
NOP_STUB(80) NOP_STUB(81) NOP_STUB(82) NOP_STUB(83) NOP_STUB(84) NOP_STUB(85) NOP_STUB(86) NOP_STUB(87)
NOP_STUB(88) NOP_STUB(89) NOP_STUB(90) NOP_STUB(91) NOP_STUB(92) NOP_STUB(93) NOP_STUB(94) NOP_STUB(95)
NOP_STUB(96) NOP_STUB(97) NOP_STUB(98) NOP_STUB(99) NOP_STUB(100) NOP_STUB(101) NOP_STUB(102) NOP_STUB(103)
NOP_STUB(104) NOP_STUB(105) NOP_STUB(106) NOP_STUB(107) NOP_STUB(108) NOP_STUB(109) NOP_STUB(110) NOP_STUB(111)
NOP_STUB(112) NOP_STUB(113) NOP_STUB(114) NOP_STUB(115) NOP_STUB(116) NOP_STUB(117) NOP_STUB(118) NOP_STUB(119)
NOP_STUB(120) NOP_STUB(121) NOP_STUB(122) NOP_STUB(123) NOP_STUB(124) NOP_STUB(125) NOP_STUB(126) NOP_STUB(127)

static void* g_NopFuncs[128] = {
    nop_0, nop_1, nop_2, nop_3, nop_4, nop_5, nop_6, nop_7,
    nop_8, nop_9, nop_10, nop_11, nop_12, nop_13, nop_14, nop_15,
    nop_16, nop_17, nop_18, nop_19, nop_20, nop_21, nop_22, nop_23,
    nop_24, nop_25, nop_26, nop_27, nop_28, nop_29, nop_30, nop_31,
    nop_32, nop_33, nop_34, nop_35, nop_36, nop_37, nop_38, nop_39,
    nop_40, nop_41, nop_42, nop_43, nop_44, nop_45, nop_46, nop_47,
    nop_48, nop_49, nop_50, nop_51, nop_52, nop_53, nop_54, nop_55,
    nop_56, nop_57, nop_58, nop_59, nop_60, nop_61, nop_62, nop_63,
    nop_64, nop_65, nop_66, nop_67, nop_68, nop_69, nop_70, nop_71,
    nop_72, nop_73, nop_74, nop_75, nop_76, nop_77, nop_78, nop_79,
    nop_80, nop_81, nop_82, nop_83, nop_84, nop_85, nop_86, nop_87,
    nop_88, nop_89, nop_90, nop_91, nop_92, nop_93, nop_94, nop_95,
    nop_96, nop_97, nop_98, nop_99, nop_100, nop_101, nop_102, nop_103,
    nop_104, nop_105, nop_106, nop_107, nop_108, nop_109, nop_110, nop_111,
    nop_112, nop_113, nop_114, nop_115, nop_116, nop_117, nop_118, nop_119,
    nop_120, nop_121, nop_122, nop_123, nop_124, nop_125, nop_126, nop_127
};

static void* get_nop_stub(const char* sym) {
    if (g_NopCount < 128) {
        char tb[128];
        sprintf_s(tb, sizeof(tb), "MISSING_EXEC:%s", sym);
        strncpy_s(g_NopNames[g_NopCount], sizeof(g_NopNames[g_NopCount]), tb, _TRUNCATE);
        return g_NopFuncs[g_NopCount++];
    }
    return g_NopFuncs[127];
}

/* Cross-instance cuInit flag via process-scoped named shared memory.
   Every injected nvcuda.dll copy shares ONE flag so the coherence
   check works even when Isaac Sim loads us from multiple directories. */
static int*   g_pCuInitCalled = NULL;
static HANDLE g_hCuInitMap    = NULL;

static void init_cuinit_flag() {
    if (g_pCuInitCalled) return;
    char mapName[128];
    sprintf_s(mapName, sizeof(mapName), "Local\\GhostCuInit_%lu", GetCurrentProcessId());
    g_hCuInitMap = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4, mapName);
    if (g_hCuInitMap) {
        g_pCuInitCalled = (int*)MapViewOfFile(g_hCuInitMap, FILE_MAP_ALL_ACCESS, 0, 0, 4);
    }
}

static int get_cuinit_called() {
    init_cuinit_flag();
    return g_pCuInitCalled ? *g_pCuInitCalled : 0;
}

static void set_cuinit_called() {
    init_cuinit_flag();
    if (g_pCuInitCalled) InterlockedExchange((volatile LONG*)g_pCuInitCalled, 1);
}

#define CUDA_ERROR_NOT_SUPPORTED 801
#define CUDA_ERROR_INVALID_VALUE 1

/* CUDA 12/13 `CUipcEventHandle` is a 64-byte opaque blob passed by value. */
typedef struct { char reserved[64]; } GhostIpcEventHandle;
typedef void (WINAPI *GhostHostFn)(void*);

/* Single source of truth for the CUDA version Ghost reports.
   ZLUDA's nvcuda.dll in nv_spoof reports exactly 13000 (CUDA 13.0) from
   cuDriverGetVersion. Every CUDA/driver/runtime/NVRTC version Ghost exposes
   must match that value, otherwise Isaac Sim's statically linked CUDA runtime
   fails with cudaErrorCallRequiresNewerDriver (36) before it reaches nvcuda.
   Keep this in sync with GhostIntegrityCheck's hash input below. */
#define GHOST_CUDA_DRIVER_VERSION 13000
#define GHOST_CUDA_RUNTIME_VERSION 13000

#include "ghost_tracer.h"

extern "C" {
    __declspec(dllexport) DWORD NvOptimusEnablement = 0x00000001;
    __declspec(dllexport) int AmdPowerXpressRequestHighPerformance = 1;
}

/* ================================================================ */
/* ZLUDA LOADER (Thread-Safe via InterlockedCompareExchangePointer) */
/* ================================================================ */
static void ensure_zluda_loaded() {
    if (gZluda) return;

    /* Step 1: Preload the selected HIP runtime from HIP_PATH/ROCM_PATH by full
       path so ZLUDA's delay-loaded amdhip64_7.dll resolves to Ghost's chosen
       ROCm 10.2 (system install or .ghost/rocm), not System32's driver copy. */
    char hip_dll[512];
    const char* hip_roots[] = { "HIP_PATH", "ROCM_PATH" };
    int preloaded_hip = 0;
    for (int hr = 0; hr < 2 && !preloaded_hip; hr++) {
        DWORD hip_len = GetEnvironmentVariableA(hip_roots[hr], hip_dll, sizeof(hip_dll));
        if (hip_len > 0 && hip_len < sizeof(hip_dll)) {
            const char* vnames[] = { "amdhip64_7.dll", "amdhip64_6.dll", "amdhip64_5.dll", "amdhip64.dll" };
            for (int vi = 0; vi < 4 && !preloaded_hip; vi++) {
                char full[512];
                _snprintf_s(full, sizeof(full), _TRUNCATE, "%s\\bin\\%s", hip_dll, vnames[vi]);
                if (LoadLibraryExA(full, NULL, LOAD_WITH_ALTERED_SEARCH_PATH)) preloaded_hip = 1;
            }
        }
    }
    if (!preloaded_hip) {
        /* No hardcoded ROCm versions: Ghost puts the detected/installed HIP bin
           on PATH and sets HIP_PATH/ROCM_PATH; try those dynamically. */
        LoadLibraryA("amdhip64.dll");
    }

    /* Step 2: Prefer the ZLUDA copy deployed beside this stub. The PE
       forwarders emitted into this DLL target nvcuda_zluda.dll, so using the
       same module instance for both paths avoids duplicate HIP/ZLUDA state. */
    HMODULE h = NULL;
    HMODULE self_mod = NULL;
    if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           (LPCSTR)(size_t)&ensure_zluda_loaded, &self_mod) && self_mod) {
        char self_path[MAX_PATH];
        DWORD self_len = GetModuleFileNameA(self_mod, self_path, sizeof(self_path));
        if (self_len > 0 && self_len < sizeof(self_path)) {
            char* slash = strrchr(self_path, '\\');
            if (slash) {
                slash[1] = 0;
                strcat_s(self_path, sizeof(self_path), "nvcuda_zluda.dll");
                h = LoadLibraryA(self_path);
                if (h) {
                    char msg[1200]; sprintf_s(msg, sizeof(msg), "ZLUDA loaded beside stub: %s", self_path);
                    _ghost_trace_fast(msg, 0, TRACE_TYPE_SPOOF, 0);
                }
            }
        }
    }

    /* Step 3: Absolute path from the orchestrator (dist/development runs). */
    char zluda_abs[1024];
    DWORD zlen = GetEnvironmentVariableA("GHOST_ZLUDA_DLL", zluda_abs, sizeof(zluda_abs));
    if (!h && zlen > 0 && zlen < sizeof(zluda_abs)) {
        h = LoadLibraryA(zluda_abs);
        if (h) {
            char msg[1200]; sprintf_s(msg, sizeof(msg), "ZLUDA loaded via absolute path: %s", zluda_abs);
            _ghost_trace_fast(msg, 0, TRACE_TYPE_SPOOF, 0);
        }
    }

    /* Step 4: Fallback — try DLL search path (nv_spoof should be on PATH) */
    if (!h) h = LoadLibraryW(L"nvcuda_zluda.dll");
    /* Step 5: Last resort — try the ZLUDA directory directly */
    if (!h) {
        char zluda_dir[512];
        DWORD dlen = GetEnvironmentVariableA("GHOST_ZLUDA_DIR", zluda_dir, sizeof(zluda_dir));
        if (dlen > 0 && dlen < sizeof(zluda_dir)) {
            strcat_s(zluda_dir, sizeof(zluda_dir), "\\nvcuda.dll");
            h = LoadLibraryA(zluda_dir);
        }
    }

    if (h) {
        HMODULE prev = (HMODULE)InterlockedCompareExchangePointer(
            (volatile PVOID*)&gZluda, h, NULL);
        if (prev != NULL) FreeLibrary(h);
    } else {
        _ghost_trace_fast("ensure_zluda_loaded FAILED — tried GHOST_ZLUDA_DLL, PATH, GHOST_ZLUDA_DIR", -1, TRACE_TYPE_ERROR, 0);
    }
}

/* ================================================================ */
/* FORWARD_TO_ZLUDA MACRO                                           */
/* ================================================================ */
#define FORWARD_TO_ZLUDA(sym, rettype, params_sig, ...) \
    do { \
        t_NestingDepth++; \
        uint64_t start_t = GetTimeMicroseconds(); \
        typedef rettype (WINAPI *PFN_t) params_sig; \
        static PFN_t pfn = NULL; \
        if (!pfn) { \
            ensure_zluda_loaded(); \
            if (gZluda) pfn = (PFN_t)GetProcAddress(gZluda, #sym); \
        } \
        rettype result = (rettype)0; \
        if (!pfn) { \
            _ghost_trace_fast("ZLUDA_MISSING:" #sym, -1, TRACE_TYPE_ERROR, GetTimeMicroseconds() - start_t); \
            t_NestingDepth--; \
            return result; \
        } \
        result = pfn(__VA_ARGS__); \
        _ghost_trace_fast(#sym, (int)result, TRACE_TYPE_FORWARD, GetTimeMicroseconds() - start_t); \
        t_NestingDepth--; \
        return result; \
    } while (0)

/* ================================================================ */
/* ZLUDA PTX COMPATIBILITY LAYER                                    */
/*   Mirrors isaac-radeon-bridge patches 0005/0006 at the stub ABI: */
/*   - parses fatbins locally and picks the highest PTX entry whose  */
/*     sm_version <= the spoofed SM 75 target                        */
/*   - LZ4-block decompresses compressed PTX entries                 */
/*   - lowers red.global.add.f32 to atom.global.add.f32 + sink       */
/*   - devirtualizes .callprototype indirect calls into direct      */
/*     signature-matched dispatch blocks                             */
/*   - masks shfl.sync lane index to low 5 bits, normalizes         */
/*     unpredicated shfl.sync, and zero-initializes shfl operand    */
/*     registers (isaac-radeon-bridge patch 0010 mirror)            */
/*   Diagnostic logging is marker-gated:                            */
/*   ghostproof\ptx_probe.on -> ghostproof\ptx_probe.log            */
/* ================================================================ */
#define GHOST_PTX_MAX_FATBIN_BYTES (512ULL * 1024ULL * 1024ULL)
#define GHOST_PTX_TARGET_SM 75

static int ghost_ptx_proof_path(char* out, size_t cap, const char* leaf) {
    char dir[1024];
    DWORD n = GetEnvironmentVariableA("GHOST_PROOF_DIR", dir, (DWORD)sizeof(dir));
    if (n == 0 || n >= (DWORD)sizeof(dir)) { if (cap) out[0] = 0; return 0; }
    if (_snprintf_s(out, cap, _TRUNCATE, "%s\\%s", dir, leaf) < 0) { if (cap) out[0] = 0; return 0; }
    return 1;
}

static int ghost_ptx_probe_on(void) {
    char onp[1024];
    if (!ghost_ptx_proof_path(onp, sizeof(onp), "ptx_probe.on")) return 0;
    return GetFileAttributesA(onp) != INVALID_FILE_ATTRIBUTES;
}

static void ghost_ptx_probe(const char* fmt, ...) {
    if (!ghost_ptx_probe_on()) return;
    char logp[1024];
    if (!ghost_ptx_proof_path(logp, sizeof(logp), "ptx_probe.log")) return;
    FILE* f = _fsopen(logp, "a", 0x40);
    if (!f) return;
    SYSTEMTIME st;
    GetLocalTime(&st);
    fprintf(f, "[%02d:%02d:%02d.%03d] PID=%lu ", st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, (unsigned long)GetCurrentProcessId());
    va_list ap;
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fputc('\n', f);
    fclose(f);
}

/* Kernel handle -> name map for marker-gated launch diagnostics. */
static std::mutex g_GhostKernelMapMutex;
static std::unordered_map<void*, std::string> g_GhostKernelNames;
static void ghost_kernel_name_add(void* fn, const char* name) {
    if (!fn || !name) return;
    std::lock_guard<std::mutex> lock(g_GhostKernelMapMutex);
    g_GhostKernelNames[fn] = name;
}
static std::string ghost_kernel_name_get(void* fn) {
    std::lock_guard<std::mutex> lock(g_GhostKernelMapMutex);
    std::unordered_map<void*, std::string>::const_iterator it = g_GhostKernelNames.find(fn);
    if (it != g_GhostKernelNames.end()) return it->second;
    return std::string("?");
}
static std::mutex g_GhostLaunchSeenMutex;
static std::unordered_map<void*, unsigned int> g_GhostLaunchSeen;
static bool ghost_kernel_first_launch(void* fn) {
    std::lock_guard<std::mutex> lock(g_GhostLaunchSeenMutex);
    unsigned int& c = g_GhostLaunchSeen[fn];
    c++;
    return c == 1;
}

static unsigned short ghost_ptx_rd16(const unsigned char* p) {
    return (unsigned short)((unsigned short)p[0] | ((unsigned short)p[1] << 8));
}
static unsigned int ghost_ptx_rd32(const unsigned char* p) {
    return (unsigned int)p[0] | ((unsigned int)p[1] << 8) | ((unsigned int)p[2] << 16) | ((unsigned int)p[3] << 24);
}
static unsigned long long ghost_ptx_rd64(const unsigned char* p) {
    return (unsigned long long)ghost_ptx_rd32(p) | ((unsigned long long)ghost_ptx_rd32(p + 4) << 32);
}

static int ghost_ptx_is_space(char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}

static std::string ghost_ptx_trim_range(const std::string& s, size_t a, size_t b) {
    while (a < b && ghost_ptx_is_space(s[a])) a++;
    while (b > a && ghost_ptx_is_space(s[b - 1])) b--;
    return s.substr(a, b - a);
}

static bool ghost_ptx_lz4_block_decompress(const unsigned char* src, size_t src_len,
                                           unsigned char* dst, size_t dst_cap, size_t* out_len) {
    size_t i = 0, out = 0;
    while (i < src_len) {
        unsigned char token = src[i++];
        size_t lit_len = (size_t)(token >> 4);
        if (lit_len == 15) {
            for (;;) {
                if (i >= src_len) return false;
                unsigned char b = src[i++];
                lit_len += (size_t)b;
                if (b != 255) break;
            }
        }
        if (lit_len > src_len - i) return false;
        if (lit_len > dst_cap - out) return false;
        if (lit_len) memcpy(dst + out, src + i, lit_len);
        i += lit_len;
        out += lit_len;
        if (i >= src_len) break;
        if (src_len - i < 2) return false;
        size_t offset = (size_t)src[i] | ((size_t)src[i + 1] << 8);
        i += 2;
        if (offset == 0 || offset > out) return false;
        size_t match_len = (size_t)(token & 0x0F);
        if (match_len == 15) {
            for (;;) {
                if (i >= src_len) return false;
                unsigned char b = src[i++];
                match_len += (size_t)b;
                if (b != 255) break;
            }
        }
        match_len += 4;
        if (match_len > dst_cap - out) return false;
        size_t start = out - offset;
        for (size_t k = 0; k < match_len; k++) dst[out + k] = dst[start + k];
        out += match_len;
    }
    *out_len = out;
    return true;
}

static bool ghost_ptx_rewrite_red_global_add(std::string& src) {
    static const char NEEDLE[] = "red.global.add.f32";
    const size_t nlen = sizeof(NEEDLE) - 1;
    bool changed = false;
    bool copying = false;
    size_t cursor = 0;
    std::string out;
    while (true) {
        size_t start = src.find(NEEDLE, cursor);
        if (start == std::string::npos) break;
        bool prev_ok = (start == 0) ||
            (src[start - 1] == ' ' || src[start - 1] == '\t' || src[start - 1] == '\n' ||
             src[start - 1] == '\r' || src[start - 1] == '{' || src[start - 1] == ';');
        size_t after = start + nlen;
        bool next_ok = after < src.size() && (src[after] == ' ' || src[after] == '\t');
        if (prev_ok && next_ok) {
            size_t semi = src.find(';', after);
            if (semi != std::string::npos) {
                std::string operands = ghost_ptx_trim_range(src, after, semi);
                if (!operands.empty() && operands[0] == '[' && operands.find("],") != std::string::npos) {
                    if (!copying) { out.reserve(src.size() + 256); copying = true; }
                    out.append(src, cursor, start - cursor);
                    out.append("{ .reg .f32 %f_zluda_red_sink; atom.global.add.f32 %f_zluda_red_sink, ");
                    out.append(operands);
                    out.append("; }");
                    cursor = semi + 1;
                    changed = true;
                    continue;
                }
            }
        }
        if (copying) {
            out.append(src, cursor, after - cursor);
            cursor = after;
        }
    }
    if (!changed) return false;
    out.append(src, cursor, src.size() - cursor);
    src.swap(out);
    return true;
}

/* ZLUDA's shfl.sync lowering passes the lane/delta operand unmasked to
   __zluda_ptx_impl_shfl_sync_*.  Per the PTX ISA only the low 5 bits (b[4:0])
   are used; callers such as PhysX radix sort pass values >= 32 and the
   unmasked index causes an out-of-bounds GPU access (CUDA 719).  Mask b with
   &31 before every shfl.sync.  Also normalize unpredicated shfl.sync (no
   dst|pred) to the predicated form with a throwaway predicate. */
static bool ghost_ptx_rewrite_shfl_sync(std::string& src) {
    if (src.find("shfl.sync") == std::string::npos) return false;
    std::string out;
    out.reserve(src.size() + src.size() / 32 + 4096);
    size_t n = src.size();
    size_t cursor = 0;
    size_t line_start = 0;
    unsigned site_id = 0;
    bool changed = false;
    while (line_start < n) {
        size_t nl = src.find('\n', line_start);
        size_t line_end = (nl == std::string::npos) ? n : nl;
        size_t ts = line_start, te = line_end;
        while (ts < te && ghost_ptx_is_space(src[ts])) ts++;
        while (te > ts && ghost_ptx_is_space(src[te - 1])) te--;
        std::string replacement;
        bool rewritten = false;
        if (ts < te) {
            size_t shfl = src.find("shfl.sync", ts);
            if (shfl != std::string::npos && shfl < te) {
                std::string prefix = ghost_ptx_trim_range(src, ts, shfl);
                bool prefix_ok = prefix.empty() || prefix[0] == '@';
                size_t semi = src.find(';', shfl);
                if (prefix_ok && semi != std::string::npos && semi <= te) {
                    std::string stmt = ghost_ptx_trim_range(src, shfl, semi);
                    if (stmt.compare(0, 9, "shfl.sync") == 0) {
                        size_t sp = 9;
                        while (sp < stmt.size() && !ghost_ptx_is_space(stmt[sp])) sp++;
                        std::string opcode = stmt.substr(0, sp);
                        std::string ops = ghost_ptx_trim_range(stmt, sp, stmt.size());
                        std::vector<std::string> parts;
                        size_t pstart = 0;
                        for (int k = 0; k < 5; k++) {
                            if (k < 4) {
                                size_t comma = ops.find(',', pstart);
                                if (comma == std::string::npos) { parts.clear(); break; }
                                parts.push_back(ghost_ptx_trim_range(ops, pstart, comma));
                                pstart = comma + 1;
                            } else {
                                std::string last = ghost_ptx_trim_range(ops, pstart, ops.size());
                                if (last.find(',') != std::string::npos) { parts.clear(); break; }
                                parts.push_back(last);
                            }
                        }
                        if (parts.size() == 5 && !parts[1].empty() && !parts[2].empty()) {
                            std::string dst = parts[0];
                            std::string b = parts[2];
                            bool has_dst_pred = dst.find('|') != std::string::npos;
                            site_id++;
                            char idbuf[32];
                            sprintf_s(idbuf, sizeof(idbuf), "%u", site_id);
                            std::string regb = std::string("%r_ghost_shfl_b_") + idbuf;
                            std::string predd = std::string("%p_ghost_shfl_d_") + idbuf;
                            std::string block;
                            block.reserve(256);
                            block += "{\n\t.reg .b32 ";
                            block += regb;
                            block += ";\n";
                            if (!has_dst_pred) {
                                block += "\t.reg .pred ";
                                block += predd;
                                block += ";\n";
                            }
                            block += "\tmov.b32 ";
                            block += regb;
                            block += ", ";
                            block += b;
                            block += ";\n\tand.b32 ";
                            block += regb;
                            block += ", ";
                            block += regb;
                            block += ", 31;\n\t";
                            if (!prefix.empty()) { block += prefix; block += " "; }
                            block += opcode;
                            block += " ";
                            block += dst;
                            if (!has_dst_pred) { block += "|"; block += predd; }
                            block += ", ";
                            block += parts[1];
                            block += ", ";
                            block += regb;
                            block += ", ";
                            block += parts[3];
                            block += ", ";
                            block += parts[4];
                            block += ";\n}";
                            replacement = block;
                            rewritten = true;
                        }
                    }
                }
            }
        }
        if (rewritten) {
            out.append(src, cursor, line_start - cursor);
            out.append(replacement);
            cursor = line_end;
            changed = true;
        }
        if (nl == std::string::npos) break;
        line_start = nl + 1;
    }
    if (!changed) return false;
    out.append(src, cursor, src.size() - cursor);
    src.swap(out);
    return true;
}

static int ghost_ptx_ident_char(char c) {
    unsigned char u = (unsigned char)c;
    return (u >= 'a' && u <= 'z') || (u >= 'A' && u <= 'Z') || (u >= '0' && u <= '9') || c == '_' || c == '$';
}

/* Mirrors isaac-radeon-bridge patch 0010 at Ghost's PTX text layer.
   ZLUDA lowers scalar/vector .reg/.local variables into uninitialized LLVM
   allocas.  Warp-cooperative PhysX kernels write a register only on active
   lanes and then feed it to shfl.sync; the __zluda_ptx_impl_shfl_sync_*
   helper marks that argument noundef, so LLVM treats the inactive-lane value
   as poison, deletes the lane guard branch, and lets all lanes execute
   out-of-bounds loads (CUDA 719).  Zero-initializing the declared registers
   used by shfl.sync gives inactive lanes a defined 0; mem2reg/SROA drops the
   store wherever all paths already define the register.  Scoped to shfl
   operand registers so the extra PTX stays negligible. */
static void ghost_ptx_add_reg_tokens(const std::string& s, size_t a, size_t b,
                                     std::unordered_set<std::string>& out) {
    size_t i = a;
    while (i < b) {
        if (s[i] == '%') {
            size_t j = i + 1;
            while (j < b && ghost_ptx_ident_char(s[j])) j++;
            if (j > i + 1) out.insert(s.substr(i, j - i));
            i = j;
        } else {
            i++;
        }
    }
}

static bool ghost_ptx_is_ptx_type(const std::string& t) {
    static const char* kTypes[] = {
        ".pred", ".b8", ".b16", ".b32", ".b64",
        ".u8", ".u16", ".u32", ".u64", ".s8", ".s16", ".s32", ".s64",
        ".f16", ".f32", ".f64", NULL
    };
    for (int i = 0; kTypes[i]; i++) if (t == kTypes[i]) return true;
    return false;
}

static bool ghost_ptx_zero_init_decl(const std::string& decl, const std::string& indent,
                                     const std::unordered_set<std::string>& needed,
                                     std::string* insns) {
    size_t end = decl.size();
    while (end > 0 && ghost_ptx_is_space(decl[end - 1])) end--;
    if (end == 0 || decl[end - 1] != ';') return false;
    end--;
    size_t p = 0;
    while (p < end && ghost_ptx_is_space(decl[p])) p++;
    size_t ds = p;
    while (p < end && !ghost_ptx_is_space(decl[p])) p++;
    std::string dir = decl.substr(ds, p - ds);
    bool is_reg = (dir == ".reg");
    bool is_local = (dir == ".local");
    if (!is_reg && !is_local) return false;
    std::string vec;
    std::string type;
    std::string name;
    unsigned long long count = 1;
    bool has_count = false;
    bool is_array = false;
    bool skip_init = false;
    while (p < end) {
        while (p < end && ghost_ptx_is_space(decl[p])) p++;
        if (p >= end) break;
        size_t ts = p;
        while (p < end && !ghost_ptx_is_space(decl[p])) p++;
        std::string tok = decl.substr(ts, p - ts);
        if (tok == ".align") {
            while (p < end && ghost_ptx_is_space(decl[p])) p++;
            while (p < end && !ghost_ptx_is_space(decl[p])) p++;
            continue;
        }
        if (tok == ".volatile") continue;
        if (tok == ".v2" || tok == ".v4") { vec = tok; continue; }
        if (!tok.empty() && tok[0] == '.' && tok != dir) {
            if (!type.empty()) return false;
            type = tok;
            continue;
        }
        if (!name.empty()) { skip_init = true; break; }
        std::string nm = tok;
        size_t eq = nm.find('=');
        if (eq != std::string::npos) { skip_init = true; nm = nm.substr(0, eq); }
        size_t lb = nm.find('[');
        if (lb != std::string::npos) { is_array = true; nm = nm.substr(0, lb); }
        size_t lt = nm.find('<');
        if (lt != std::string::npos) {
            size_t gt = nm.find('>', lt);
            if (gt == std::string::npos) return false;
            std::string digits = nm.substr(lt + 1, gt - lt - 1);
            if (digits.empty()) return false;
            unsigned long long n = 0;
            for (size_t k = 0; k < digits.size(); k++) {
                if (digits[k] < '0' || digits[k] > '9') return false;
                n = n * 10 + (unsigned long long)(digits[k] - '0');
                if (n > 1000000ULL) return false;
            }
            count = n;
            has_count = true;
            nm = nm.substr(0, lt) + nm.substr(gt + 1);
        }
        name = nm;
    }
    if (name.empty() || type.empty() || !ghost_ptx_is_ptx_type(type)) return false;
    if (skip_init) return false;
    if (is_local && is_array) return false; /* arrays excluded, like patch 0010 */
    if (vec == ".v2" || vec == ".v4") {
        if (type == ".pred") return false;
    } else if (!vec.empty()) {
        return false;
    }
    size_t ni = (!name.empty() && name[0] == '%') ? 1 : 0;
    if (ni >= name.size()) return false;
    for (size_t k = ni; k < name.size(); k++) {
        char c = name[k];
        if (!ghost_ptx_ident_char(c)) return false;
    }
    std::string zlit;
    if (type == ".f32") zlit = "0f00000000";
    else if (type == ".f64") zlit = "0d0000000000000000";
    else zlit = "0";
    std::string local_out;
    unsigned long long nvars = (is_reg && has_count) ? count : 1;
    for (unsigned long long k = 0; k < nvars; k++) {
        std::string vn = name;
        if (is_reg && has_count) vn += std::to_string(k);
        if (needed.find(vn) == needed.end()) continue;
        local_out += "\n";
        local_out += indent;
        if (vec.empty()) {
            local_out += "mov";
            local_out += type;
            local_out += " ";
            local_out += vn;
            local_out += ", ";
            local_out += zlit;
            local_out += ";";
        } else {
            unsigned int ncomp = (vec == ".v2") ? 2u : 4u;
            local_out += "mov";
            local_out += vec;
            local_out += type;
            local_out += " ";
            local_out += vn;
            local_out += ", {";
            for (unsigned int c = 0; c < ncomp; c++) {
                if (c) local_out += ", ";
                local_out += zlit;
            }
            local_out += "};";
        }
    }
    if (local_out.empty()) return false;
    *insns = local_out;
    return true;
}

struct GhostPtxFuncRange {
    size_t start;
    size_t end;
    std::unordered_set<std::string> needed;
};

static size_t ghost_ptx_code_end_no_line_comment(const std::string& s, size_t a, size_t b) {
    size_t c = s.find("//", a);
    if (c != std::string::npos && c < b) return c;
    return b;
}

static bool ghost_ptx_has_func_kw(const std::string& s, size_t a, size_t b) {
    static const char* kws[] = { ".entry", ".func" };
    for (int k = 0; k < 2; k++) {
        const char* kw = kws[k];
        size_t len = strlen(kw);
        size_t pos = a;
        while (pos + len <= b) {
            size_t hit = s.find(kw, pos);
            if (hit == std::string::npos || hit + len > b) break;
            bool pre = (hit == a) || ghost_ptx_is_space(s[hit - 1]) || s[hit - 1] == ';';
            bool post = (hit + len == b) || ghost_ptx_is_space(s[hit + len]) || s[hit + len] == '(';
            if (pre && post) return true;
            pos = hit + len;
        }
    }
    return false;
}

static void ghost_ptx_line_collect_shfl_regs(const std::string& s, size_t a, size_t b,
                                             std::unordered_set<std::string>& needed) {
    size_t pos = a;
    while (pos < b) {
        size_t hit = s.find("shfl.sync", pos);
        if (hit == std::string::npos || hit >= b) break;
        bool boundary = (hit == a) || ghost_ptx_is_space(s[hit - 1]) ||
                        s[hit - 1] == '{' || s[hit - 1] == ';' || s[hit - 1] == '}';
        if (boundary && hit + 9 < b && s[hit + 9] == '.') {
            size_t semi = s.find(';', hit);
            if (semi == std::string::npos || semi > b) semi = b;
            size_t comma = s.find(',', hit);
            if (comma != std::string::npos && comma < semi) {
                ghost_ptx_add_reg_tokens(s, comma + 1, semi, needed);
            }
            pos = semi + 1;
        } else {
            pos = hit + 9;
        }
    }
}

static bool ghost_ptx_zero_init_shfl_operands(std::string& src) {
    if (src.find("shfl.sync") == std::string::npos) return false;
    size_t n = src.size();
    std::vector<GhostPtxFuncRange> ranges;
    bool in_func = false;
    bool opened = false;
    int depth = 0;
    size_t cur_start = 0;
    std::unordered_set<std::string> cur_needed;
    for (size_t line_start = 0; line_start < n; ) {
        size_t nl = src.find('\n', line_start);
        size_t line_end = (nl == std::string::npos) ? n : nl;
        size_t code_end = ghost_ptx_code_end_no_line_comment(src, line_start, line_end);
        if (!in_func && ghost_ptx_has_func_kw(src, line_start, code_end)) {
            in_func = true;
            opened = false;
            depth = 0;
            cur_start = line_start;
            cur_needed.clear();
        }
        if (in_func) {
            if (!opened) {
                size_t fb = std::string::npos, fs = std::string::npos;
                for (size_t k = line_start; k < code_end; k++) {
                    if (src[k] == '{' && fb == std::string::npos) fb = k;
                    if (src[k] == ';' && fs == std::string::npos) fs = k;
                }
                if (fs != std::string::npos && (fb == std::string::npos || fs < fb)) {
                    in_func = false;
                    if (nl == std::string::npos) break;
                    line_start = nl + 1;
                    continue;
                }
            }
            ghost_ptx_line_collect_shfl_regs(src, line_start, code_end, cur_needed);
            for (size_t k = line_start; k < code_end; k++) {
                if (src[k] == '{') { opened = true; depth++; }
                else if (src[k] == '}') { if (depth > 0) depth--; }
            }
            if (opened && depth == 0) {
                if (!cur_needed.empty()) {
                    GhostPtxFuncRange r;
                    r.start = cur_start;
                    r.end = line_end;
                    r.needed.swap(cur_needed);
                    ranges.push_back(std::move(r));
                }
                in_func = false;
                opened = false;
            }
        }
        if (nl == std::string::npos) break;
        line_start = nl + 1;
    }
    if (ranges.empty()) return false;

    std::string out;
    out.reserve(src.size() + 4096);
    size_t cursor = 0;
    size_t range_idx = 0;
    bool changed = false;
    size_t i = 0;
    while (i < n) {
        size_t line_start = i;
        size_t ts = i;
        while (ts < n && (src[ts] == ' ' || src[ts] == '\t' || src[ts] == '\r')) ts++;
        while (range_idx < ranges.size() && ranges[range_idx].end <= line_start) range_idx++;
        const std::unordered_set<std::string>* active = NULL;
        if (range_idx < ranges.size() && line_start >= ranges[range_idx].start &&
            line_start < ranges[range_idx].end) {
            active = &ranges[range_idx].needed;
        }
        if (active && ts < n && src[ts] == '.') {
            bool is_decl = false;
            if (ts + 4 <= n && src.compare(ts, 4, ".reg") == 0 &&
                (ts + 4 == n || ghost_ptx_is_space(src[ts + 4]))) is_decl = true;
            if (ts + 6 <= n && src.compare(ts, 6, ".local") == 0 &&
                (ts + 6 == n || ghost_ptx_is_space(src[ts + 6]))) is_decl = true;
            if (is_decl) {
                size_t semi = src.find(';', ts);
                if (semi != std::string::npos) {
                    std::string decl = src.substr(ts, semi + 1 - ts);
                    std::string indent = src.substr(line_start, ts - line_start);
                    std::string insns;
                    if (ghost_ptx_zero_init_decl(decl, indent, *active, &insns)) {
                        out.append(src, cursor, semi + 1 - cursor);
                        out.append(insns);
                        cursor = semi + 1;
                        changed = true;
                    }
                    size_t nl = src.find('\n', semi);
                    if (nl == std::string::npos) { i = n; break; }
                    i = nl + 1;
                    continue;
                }
            }
        }
        size_t nl = src.find('\n', i);
        if (nl == std::string::npos) break;
        i = nl + 1;
    }
    if (!changed) return false;
    out.append(src, cursor, src.size() - cursor);
    src.swap(out);
    return true;
}

static bool ghost_ptx_find_matching_paren(const std::string& s, size_t open_idx, size_t* close_idx) {
    int depth = 0;
    for (size_t i = open_idx; i < s.size(); i++) {
        char c = s[i];
        if (c == '(') depth++;
        else if (c == ')') {
            depth--;
            if (depth == 0) { *close_idx = i; return true; }
        }
    }
    return false;
}

static size_t ghost_ptx_count_params(const std::string& s, size_t a, size_t b) {
    while (a < b && ghost_ptx_is_space(s[a])) a++;
    while (b > a && ghost_ptx_is_space(s[b - 1])) b--;
    if (a >= b) return 0;
    size_t count = 1;
    for (size_t i = a; i < b; i++) if (s[i] == ',') count++;
    return count;
}

struct GhostTaggedFunc {
    std::string name;
    unsigned long long tag;
    size_t ret_count;
    size_t arg_count;
};

static bool ghost_ptx_collect_func_sigs(const std::string& src,
    std::unordered_map<std::string, std::pair<size_t, size_t>>& func_sigs) {
    static const char NEEDLE[] = ".func";
    size_t pos = 0, n = src.size();
    while (true) {
        size_t rel = src.find(NEEDLE, pos);
        if (rel == std::string::npos) break;
        size_t start = rel;
        bool prev_ok = start == 0 || src[start - 1] == ' ' || src[start - 1] == '\t' ||
                       src[start - 1] == '\n' || src[start - 1] == '\r';
        size_t after = start + 5;
        bool next_ok = after < n && (src[after] == ' ' || src[after] == '\t' ||
                       src[after] == '\n' || src[after] == '\r' || src[after] == '(');
        pos = after;
        if (!(prev_ok && next_ok)) continue;
        size_t p = after;
        while (p < n && ghost_ptx_is_space(src[p])) p++;
        size_t ret_count = 0;
        if (p < n && src[p] == '(') {
            size_t close_idx = 0;
            if (!ghost_ptx_find_matching_paren(src, p, &close_idx)) continue;
            ret_count = ghost_ptx_count_params(src, p + 1, close_idx);
            p = close_idx + 1;
            while (p < n && ghost_ptx_is_space(src[p])) p++;
        }
        size_t name_start = p;
        while (p < n && ghost_ptx_ident_char(src[p])) p++;
        if (p == name_start) continue;
        std::string name = src.substr(name_start, p - name_start);
        while (p < n && ghost_ptx_is_space(src[p])) p++;
        if (p >= n || src[p] != '(') continue;
        size_t arg_close = 0;
        if (!ghost_ptx_find_matching_paren(src, p, &arg_close)) continue;
        size_t arg_count = ghost_ptx_count_params(src, p + 1, arg_close);
        if (func_sigs.find(name) == func_sigs.end()) {
            func_sigs.emplace(name, std::make_pair(ret_count, arg_count));
        }
        pos = arg_close + 1;
    }
    return !func_sigs.empty();
}

static bool ghost_ptx_build_call_rewrite(const std::string& pass2, size_t call_start, size_t after_call,
    size_t site_id,
    const std::unordered_map<std::string, std::pair<size_t, size_t>>& proto_sigs,
    const std::vector<GhostTaggedFunc>& tagged_funcs,
    size_t* out_stmt_start, size_t* out_semi, std::string* out_block)
{
    size_t line_start = 0;
    if (call_start > 0) {
        size_t nlpos = pass2.rfind('\n', call_start - 1);
        line_start = (nlpos == std::string::npos) ? 0 : nlpos + 1;
    }
    std::string leading = ghost_ptx_trim_range(pass2, line_start, call_start);
    size_t stmt_start = 0;
    std::string predicate;
    if (!leading.empty() && leading[0] == '@') {
        stmt_start = line_start;
        predicate = leading;
    } else if (leading.empty()) {
        stmt_start = call_start;
    } else {
        return false;
    }

    size_t semi = pass2.find(';', after_call);
    if (semi == std::string::npos) return false;
    std::string body = ghost_ptx_trim_range(pass2, after_call, semi);
    size_t last_comma = body.rfind(',');
    if (last_comma == std::string::npos) return false;
    std::string proto_name = ghost_ptx_trim_range(body, last_comma + 1, body.size());
    std::unordered_map<std::string, std::pair<size_t, size_t>>::const_iterator pit = proto_sigs.find(proto_name);
    if (pit == proto_sigs.end()) return false;
    size_t rc = pit->second.first;
    size_t ac = pit->second.second;

    std::string rest = ghost_ptx_trim_range(body, 0, last_comma);
    if (rest.size() >= 4 && rest.compare(0, 4, ".uni") == 0) {
        rest = ghost_ptx_trim_range(rest, 4, rest.size());
    }
    bool has_ret = false;
    std::string ret_part;
    std::string after_ret;
    if (!rest.empty() && rest[0] == '(') {
        size_t c = 0;
        if (!ghost_ptx_find_matching_paren(rest, 0, &c)) return false;
        ret_part = ghost_ptx_trim_range(rest, 0, c + 1);
        std::string rem = ghost_ptx_trim_range(rest, c + 1, rest.size());
        if (rem.empty() || rem[0] != ',') return false;
        after_ret = ghost_ptx_trim_range(rem, 1, rem.size());
        has_ret = true;
    } else {
        after_ret = rest;
    }

    size_t tc = after_ret.find(',');
    if (tc == std::string::npos) return false;
    std::string target_reg = ghost_ptx_trim_range(after_ret, 0, tc);
    std::string args_str = ghost_ptx_trim_range(after_ret, tc + 1, after_ret.size());
    if (target_reg.empty() || target_reg[0] != '%' || args_str.empty() ||
        args_str[0] != '(' || args_str[args_str.size() - 1] != ')') return false;

    std::vector<const GhostTaggedFunc*> candidates;
    for (size_t i = 0; i < tagged_funcs.size(); i++) {
        if (tagged_funcs[i].ret_count == rc && tagged_funcs[i].arg_count == ac) {
            candidates.push_back(&tagged_funcs[i]);
        }
    }
    if (candidates.empty()) return false;

    char idbuf[32];
    sprintf_s(idbuf, sizeof(idbuf), "%u", (unsigned)site_id);
    std::string sid(idbuf);
    std::string preg = "%p_ic_s" + sid;
    std::string done_lbl = "$L_ic_s" + sid + "_done";
    std::string block;
    block.reserve(256 + candidates.size() * 128);
    block.append("{\n\t.reg .pred ");
    block.append(preg);
    block.append(";\n");
    if (!predicate.empty()) {
        std::string inv;
        if (predicate.size() >= 2 && predicate[0] == '@' && predicate[1] == '!') {
            inv = "@" + predicate.substr(2);
        } else if (predicate[0] == '@') {
            inv = "@!" + predicate.substr(1);
        }
        if (!inv.empty()) {
            block.append("\t");
            block.append(inv);
            block.append(" bra ");
            block.append(done_lbl);
            block.append(";\n");
        }
    }
    for (size_t i = 0; i < candidates.size(); i++) {
        std::string next_lbl;
        if (i + 1 < candidates.size()) {
            char nbuf[32];
            sprintf_s(nbuf, sizeof(nbuf), "%u", (unsigned)(i + 1));
            next_lbl = "$L_ic_s" + sid + "_" + nbuf;
        } else {
            next_lbl = done_lbl;
        }
        char tagbuf[32];
        sprintf_s(tagbuf, sizeof(tagbuf), "%llu", candidates[i]->tag);
        block.append("\tsetp.eq.u64 ");
        block.append(preg);
        block.append(", ");
        block.append(target_reg);
        block.append(", ");
        block.append(tagbuf);
        block.append(";\n\t@!");
        block.append(preg);
        block.append(" bra ");
        block.append(next_lbl);
        block.append(";\n");
        if (has_ret) {
            block.append("\tcall ");
            block.append(ret_part);
            block.append(", ");
            block.append(candidates[i]->name);
            block.append(", ");
            block.append(args_str);
            block.append(";\n");
        } else {
            block.append("\tcall ");
            block.append(candidates[i]->name);
            block.append(", ");
            block.append(args_str);
            block.append(";\n");
        }
        if (i + 1 < candidates.size()) {
            block.append("\tbra ");
            block.append(done_lbl);
            block.append(";\n");
            block.append(next_lbl);
            block.append(":\n");
        }
    }
    block.append(done_lbl);
    block.append(":\n}\n");

    *out_stmt_start = stmt_start;
    *out_semi = semi;
    *out_block = std::move(block);
    return true;
}

static bool ghost_ptx_devirtualize_callprototypes(std::string& text) {
    if (text.find(".callprototype") == std::string::npos) return false;
    const std::string& src = text;
    std::unordered_map<std::string, std::pair<size_t, size_t>> func_sigs;
    if (!ghost_ptx_collect_func_sigs(src, func_sigs)) return false;

    std::unordered_map<std::string, unsigned long long> func_tags;
    std::vector<GhostTaggedFunc> tagged_funcs;
    std::string pass1;
    pass1.reserve(src.size() + 1024);
    size_t line_start = 0, n = src.size();
    while (line_start < n) {
        size_t nl = src.find('\n', line_start);
        size_t line_end = (nl == std::string::npos) ? n : nl + 1;
        size_t ts = line_start, te = line_end;
        while (ts < te && ghost_ptx_is_space(src[ts])) ts++;
        while (te > ts && ghost_ptx_is_space(src[te - 1])) te--;
        bool rewritten = false;
        if (ts < te) {
            size_t mov_rel = src.find("mov.u64", ts);
            if (mov_rel != std::string::npos && mov_rel + 7 <= te) {
                std::string prefix = ghost_ptx_trim_range(src, ts, mov_rel);
                bool prefix_ok = prefix.empty() || prefix[0] == '@';
                bool ends_semi = (src[te - 1] == ';');
                if (prefix_ok && ends_semi) {
                    std::string rest = ghost_ptx_trim_range(src, mov_rel + 7, te - 1);
                    size_t comma = rest.find(',');
                    if (comma != std::string::npos) {
                        std::string dst = ghost_ptx_trim_range(rest, 0, comma);
                        std::string sym = ghost_ptx_trim_range(rest, comma + 1, rest.size());
                        std::unordered_map<std::string, std::pair<size_t, size_t>>::const_iterator fit = func_sigs.find(sym);
                        if (fit != func_sigs.end()) {
                            unsigned long long tag = 0;
                            std::unordered_map<std::string, unsigned long long>::const_iterator tit = func_tags.find(sym);
                            if (tit == func_tags.end()) {
                                size_t id = tagged_funcs.size() + 1;
                                tag = 0x4650000000000000ULL | (unsigned long long)id;
                                func_tags.emplace(sym, tag);
                                GhostTaggedFunc tf;
                                tf.name = sym;
                                tf.tag = tag;
                                tf.ret_count = fit->second.first;
                                tf.arg_count = fit->second.second;
                                tagged_funcs.push_back(tf);
                            } else {
                                tag = tit->second;
                            }
                            if (!prefix.empty()) { pass1.append(prefix); pass1.push_back(' '); }
                            pass1.append("mov.u64 ");
                            pass1.append(dst);
                            pass1.append(", ");
                            char tagbuf[32];
                            sprintf_s(tagbuf, sizeof(tagbuf), "%llu", tag);
                            pass1.append(tagbuf);
                            pass1.append(";\n");
                            rewritten = true;
                        }
                    }
                }
            }
        }
        if (!rewritten) pass1.append(src, line_start, line_end - line_start);
        if (nl == std::string::npos) break;
        line_start = line_end;
    }
    if (tagged_funcs.empty()) return false;

    std::unordered_map<std::string, std::pair<size_t, size_t>> proto_sigs;
    std::string pass2;
    pass2.reserve(pass1.size());
    {
        size_t ls = 0, pn = pass1.size();
        while (ls < pn) {
            size_t nl = pass1.find('\n', ls);
            size_t le = (nl == std::string::npos) ? pn : nl + 1;
            bool stripped = false;
            size_t cp = pass1.find(".callprototype", ls);
            if (cp != std::string::npos && cp < le) {
                std::string before = ghost_ptx_trim_range(pass1, ls, cp);
                if (!before.empty() && before[before.size() - 1] == ':') {
                    std::string pname = ghost_ptx_trim_range(before, 0, before.size() - 1);
                    std::string after = pass1.substr(cp + 14, le - (cp + 14));
                    size_t p1 = after.find('(');
                    if (p1 != std::string::npos) {
                        size_t c1 = 0;
                        if (ghost_ptx_find_matching_paren(after, p1, &c1)) {
                            size_t rc = ghost_ptx_count_params(after, p1 + 1, c1);
                            size_t p2 = after.find('(', c1 + 1);
                            if (p2 != std::string::npos) {
                                size_t c2 = 0;
                                if (ghost_ptx_find_matching_paren(after, p2, &c2)) {
                                    size_t ac = ghost_ptx_count_params(after, p2 + 1, c2);
                                    proto_sigs[pname] = std::make_pair(rc, ac);
                                    pass2.push_back('\n');
                                    stripped = true;
                                }
                            }
                        }
                    }
                }
            }
            if (!stripped) pass2.append(pass1, ls, le - ls);
            if (nl == std::string::npos) break;
            ls = le;
        }
    }
    if (proto_sigs.empty()) {
        if (pass2 != text) { text.swap(pass2); return true; }
        return false;
    }

    std::string out;
    out.reserve(pass2.size() + 8192);
    size_t cursor = 0;
    size_t site_id = 0;
    size_t n2 = pass2.size();
    while (cursor < n2) {
        size_t rel = pass2.find("call", cursor);
        if (rel == std::string::npos) {
            out.append(pass2, cursor, n2 - cursor);
            break;
        }
        size_t call_start = rel;
        bool prev_ok = call_start == 0 ||
            pass2[call_start - 1] == ' ' || pass2[call_start - 1] == '\t' ||
            pass2[call_start - 1] == '\n' || pass2[call_start - 1] == '\r' ||
            pass2[call_start - 1] == ';' || pass2[call_start - 1] == '{';
        size_t after_call = call_start + 4;
        bool next_ok = after_call < n2 &&
            (pass2[after_call] == ' ' || pass2[after_call] == '\t' ||
             pass2[after_call] == '\n' || pass2[after_call] == '\r' ||
             pass2[after_call] == '.');
        if (!(prev_ok && next_ok)) {
            out.append(pass2, cursor, after_call - cursor);
            cursor = after_call;
            continue;
        }
        std::string block;
        size_t stmt_start = 0, semi = 0;
        if (!ghost_ptx_build_call_rewrite(pass2, call_start, after_call, site_id + 1,
                proto_sigs, tagged_funcs, &stmt_start, &semi, &block)) {
            out.append(pass2, cursor, after_call - cursor);
            cursor = after_call;
            continue;
        }
        site_id++;
        if (stmt_start > cursor) out.append(pass2, cursor, stmt_start - cursor);
        out.append(block);
        cursor = semi + 1;
    }
    text.swap(out);
    return true;
}

struct GhostFatEntry {
    unsigned short kind;
    unsigned short version;
    unsigned int header_size;
    unsigned int payload_size;
    unsigned int compressed_size;
    unsigned int sm_version;
    unsigned long long flags;
    unsigned long long uncompressed;
    const unsigned char* payload;
};

struct GhostPrepInfo {
    const char* kind;
    int chosen_sm;
    int entries;
    int ptx_entries;
    int rewrite;
    int fallback_high;
    int parse_fail;
    int from_wrapper;
};

static int ghost_fatbin_next_entry(const unsigned char** pp, const unsigned char* end, GhostFatEntry* e) {
    const unsigned char* p = *pp;
    if (p > end) return -1;
    if ((size_t)(end - p) < 64) return 0;
    unsigned short version = ghost_ptx_rd16(p + 2);
    unsigned int fhsize = ghost_ptx_rd32(p + 4);
    unsigned int payload_size = ghost_ptx_rd32(p + 8);
    unsigned int comp_size = ghost_ptx_rd32(p + 16);
    if (version != 0x101) return -1;
    if (fhsize < 64 || (size_t)fhsize > (size_t)(end - p)) return -1;
    unsigned long long datalen = payload_size > comp_size ? (unsigned long long)payload_size : (unsigned long long)comp_size;
    if (datalen > GHOST_PTX_MAX_FATBIN_BYTES) return -1;
    if ((unsigned long long)fhsize + datalen > (unsigned long long)(end - p)) return -1;
    memset(e, 0, sizeof(*e));
    e->kind = ghost_ptx_rd16(p);
    e->version = version;
    e->header_size = fhsize;
    e->payload_size = payload_size;
    e->compressed_size = comp_size;
    e->sm_version = ghost_ptx_rd32(p + 28);
    e->flags = ghost_ptx_rd64(p + 40);
    e->uncompressed = ghost_ptx_rd64(p + 56);
    e->payload = p + fhsize;
    *pp = p + fhsize + (size_t)datalen;
    return 1;
}

static bool ghost_fatbin_decode_ptx(const GhostFatEntry& e, std::string* out) {
    unsigned long long cm = e.flags & 0xB000ULL;
    if (cm == 0) {
        if (e.payload_size > GHOST_PTX_MAX_FATBIN_BYTES) return false;
        out->assign((const char*)e.payload, (size_t)e.payload_size);
    } else if (cm == 0x2000ULL) {
        if (e.compressed_size == 0 || e.compressed_size > GHOST_PTX_MAX_FATBIN_BYTES) return false;
        if (e.uncompressed == 0 || e.uncompressed > GHOST_PTX_MAX_FATBIN_BYTES) return false;
        out->resize((size_t)e.uncompressed);
        size_t actual = 0;
        if (!ghost_ptx_lz4_block_decompress(e.payload, (size_t)e.compressed_size,
                (unsigned char*)&(*out)[0], (size_t)e.uncompressed, &actual)) return false;
        if (actual == 0 || actual > (size_t)e.uncompressed) return false;
        out->resize(actual);
    } else {
        return false;
    }
    while (!out->empty() && (*out)[out->size() - 1] == '\0') out->resize(out->size() - 1);
    if (out->empty()) return false;
    if (out->find(".version") == std::string::npos) return false;
    return true;
}

static bool ghost_select_fatbin_ptx(const unsigned char* fatbin, int max_sm, std::string* out_selected, GhostPrepInfo* info) {
    unsigned int magic = ghost_ptx_rd32(fatbin);
    if (magic != 0xBA55ED50u) { info->parse_fail = 1; return false; }
    unsigned short version = ghost_ptx_rd16(fatbin + 4);
    unsigned short header_size = ghost_ptx_rd16(fatbin + 6);
    unsigned long long files_size = ghost_ptx_rd64(fatbin + 8);
    if (version != 1 || header_size < 16 || header_size > 4096 || files_size == 0 ||
        files_size > GHOST_PTX_MAX_FATBIN_BYTES) {
        info->parse_fail = 2;
        return false;
    }
    const unsigned char* begin = fatbin + header_size;
    const unsigned char* end = begin + (size_t)files_size;
    std::vector<GhostFatEntry> ptx;
    const unsigned char* p = begin;
    bool malformed = false;
    while (true) {
        GhostFatEntry e;
        int rc = ghost_fatbin_next_entry(&p, end, &e);
        if (rc == 0) break;
        if (rc < 0) { malformed = true; break; }
        info->entries++;
        if (e.kind == 1) {
            info->ptx_entries++;
            ptx.push_back(e);
        }
    }
    if (malformed || ptx.empty()) { info->parse_fail = 3; return false; }
    std::sort(ptx.begin(), ptx.end(), [max_sm](const GhostFatEntry& a, const GhostFatEntry& b) {
        bool a_ok = (int)a.sm_version <= max_sm;
        bool b_ok = (int)b.sm_version <= max_sm;
        if (a_ok != b_ok) return a_ok;
        if (a_ok) return a.sm_version > b.sm_version;
        return a.sm_version < b.sm_version;
    });
    for (size_t i = 0; i < ptx.size(); i++) {
        std::string raw;
        if (!ghost_fatbin_decode_ptx(ptx[i], &raw)) continue;
        info->chosen_sm = (int)ptx[i].sm_version;
        info->fallback_high = ((int)ptx[i].sm_version > max_sm) ? 1 : 0;
        *out_selected = std::move(raw);
        return true;
    }
    info->parse_fail = 4;
    return false;
}

static bool ghost_select_wrapper_ptx(const unsigned char* wrapper, int max_sm, std::string* out_selected, GhostPrepInfo* info) {
    unsigned int version = ghost_ptx_rd32(wrapper + 4);
    info->from_wrapper = 1;
    if (version == 1) {
        const unsigned char* data = NULL;
        memcpy(&data, wrapper + 8, sizeof(data));
        if (!data) { info->parse_fail = 10; return false; }
        return ghost_select_fatbin_ptx(data, max_sm, out_selected, info);
    } else if (version == 2) {
        const unsigned char* const* arr = NULL;
        memcpy(&arr, wrapper + 16, sizeof(arr));
        if (!arr) { info->parse_fail = 11; return false; }
        const unsigned char* last = NULL;
        for (size_t i = 0; i < 64; i++) {
            const unsigned char* h = arr[i];
            if (!h) break;
            last = h;
        }
        if (!last) { info->parse_fail = 12; return false; }
        return ghost_select_fatbin_ptx(last, max_sm, out_selected, info);
    }
    info->parse_fail = 13;
    return false;
}

static int ghost_prepare_module_image(const void* image, std::string* out_selected,
                                      std::string* out_rewritten, GhostPrepInfo* info) {
    memset(info, 0, sizeof(*info));
    info->kind = "binary";
    info->chosen_sm = -1;
    out_selected->clear();
    out_rewritten->clear();
    if (!image) return 0;
    const unsigned char* p = (const unsigned char*)image;
    unsigned int magic4 = ghost_ptx_rd32(p);
    bool selected_ok = false;
    if (magic4 == 0xBA55ED50u) {
        info->kind = "fatbin";
        selected_ok = ghost_select_fatbin_ptx(p, GHOST_PTX_TARGET_SM, out_selected, info);
    } else if (magic4 == 0x466243B1u) {
        info->kind = "wrapper";
        selected_ok = ghost_select_wrapper_ptx(p, GHOST_PTX_TARGET_SM, out_selected, info);
    } else if (magic4 == 0x464C457Fu) {
        info->kind = "elf";
        return 0;
    } else if (memcmp(p, "!<arch>\n", 8) == 0) {
        info->kind = "archive";
        return 0;
    } else {
        info->kind = "ptx-text";
        const char* s = (const char*)image;
        bool has_devirt = (strstr(s, ".callprototype") != NULL);
        bool has_red = (strstr(s, "red.global.add.f32") != NULL);
        bool has_shfl = (strstr(s, "shfl.sync") != NULL);
        if (!has_devirt && !has_red && !has_shfl) return 0;
        std::string txt(s);
        bool red = ghost_ptx_rewrite_red_global_add(txt);
        bool dev = ghost_ptx_devirtualize_callprototypes(txt);
        bool zinit = ghost_ptx_zero_init_shfl_operands(txt);
        bool shfl = ghost_ptx_rewrite_shfl_sync(txt);
        info->rewrite = (dev ? 1 : 0) | (red ? 2 : 0) | (shfl ? 4 : 0) | (zinit ? 8 : 0);
        if (red || dev || zinit || shfl) {
            *out_rewritten = std::move(txt);
            return 2;
        }
        return 0;
    }
    if (!selected_ok) return 0;
    bool has_devirt = (out_selected->find(".callprototype") != std::string::npos);
    bool has_red = (out_selected->find("red.global.add.f32") != std::string::npos);
    bool has_shfl = (out_selected->find("shfl.sync") != std::string::npos);
    if (!has_devirt && !has_red && !has_shfl) return 1;
    std::string txt = *out_selected;
    bool red = ghost_ptx_rewrite_red_global_add(txt);
    bool dev = ghost_ptx_devirtualize_callprototypes(txt);
    bool zinit = ghost_ptx_zero_init_shfl_operands(txt);
    bool shfl = ghost_ptx_rewrite_shfl_sync(txt);
    info->rewrite = (dev ? 1 : 0) | (red ? 2 : 0) | (shfl ? 4 : 0) | (zinit ? 8 : 0);
    if (red || dev || zinit || shfl) {
        *out_rewritten = std::move(txt);
        return 2;
    }
    return 1;
}

struct GhostLoadPlan {
    std::string selected;
    std::string rewritten;
    GhostPrepInfo info;
    int mode;
    const void* image_to_pass;
};

static void ghost_plan_module_load(const void* image, GhostLoadPlan* plan) {
    plan->mode = ghost_prepare_module_image(image, &plan->selected, &plan->rewritten, &plan->info);
    if (plan->mode == 1) plan->image_to_pass = plan->selected.data();
    else if (plan->mode == 2) plan->image_to_pass = plan->rewritten.data();
    else plan->image_to_pass = image;
}

static void ghost_log_load_plan(const char* api, const GhostLoadPlan* plan, int rc, int rc2,
                                int retried, unsigned long long us) {
    ghost_ptx_probe("api=%s kind=%s mode=%d sm=%d entries=%d ptx=%d rewrite=%d rc=%d rc_retry=%d retried=%d fallback_high=%d parse_fail=%d wrapper=%d sel_len=%u rw_len=%u us=%llu",
        api, plan->info.kind ? plan->info.kind : "?", plan->mode, plan->info.chosen_sm,
        plan->info.entries, plan->info.ptx_entries, plan->info.rewrite, rc, rc2, retried,
        plan->info.fallback_high, plan->info.parse_fail, plan->info.from_wrapper,
        (unsigned)plan->selected.size(), (unsigned)plan->rewritten.size(), us);
}

/* ================================================================ */
/* MEMORY DIAGNOSTIC PROBE (marker-gated)                           */
/*   ghostproof\mem_probe.on -> ghostproof\mem_probe.log            */
/* ================================================================ */
static volatile LONG g_GhostMemProbeLock = 0;
static FILE* g_GhostMemProbeFile = NULL;
static std::unordered_map<unsigned long long, size_t> g_GhostCudaLiveMap;
static size_t g_GhostCudaLiveBytes = 0;

static int ghost_mem_proof_path(char* out, size_t cap, const char* leaf) {
    char dir[1024];
    DWORD n = GetEnvironmentVariableA("GHOST_PROOF_DIR", dir, (DWORD)sizeof(dir));
    if (n == 0 || n >= (DWORD)sizeof(dir)) { if (cap) out[0] = 0; return 0; }
    if (_snprintf_s(out, cap, _TRUNCATE, "%s\\%s", dir, leaf) < 0) { if (cap) out[0] = 0; return 0; }
    return 1;
}

static int ghost_mem_probe_on(void) {
    char onp[1024];
    if (!ghost_mem_proof_path(onp, sizeof(onp), "mem_probe.on")) return 0;
    return GetFileAttributesA(onp) != INVALID_FILE_ATTRIBUTES;
}
static void ghost_mem_lock(void) {
    while (InterlockedCompareExchange(&g_GhostMemProbeLock, 1, 0) != 0) Sleep(0);
}
static void ghost_mem_unlock(void) {
    InterlockedExchange(&g_GhostMemProbeLock, 0);
}
static void ghost_mem_probe(const char* fmt, ...) {
    if (!ghost_mem_probe_on()) return;
    char msg[768];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    msg[sizeof(msg) - 1] = 0;
    ghost_mem_lock();
    if (!g_GhostMemProbeFile) {
        char proof_log[1024];
        if (ghost_mem_proof_path(proof_log, sizeof(proof_log), "mem_probe.log"))
            g_GhostMemProbeFile = _fsopen(proof_log, "a", 0x40);
    }
    if (g_GhostMemProbeFile) {
        SYSTEMTIME st;
        GetLocalTime(&st);
        char line[1200];
        int n = _snprintf_s(line, sizeof(line), _TRUNCATE,
            "[%02d:%02d:%02d.%03d] PID=%lu TID=%lu [STUB] %s\n",
            st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
            (unsigned long)GetCurrentProcessId(), (unsigned long)GetCurrentThreadId(), msg);
        if (n > 0) {
            fwrite(line, 1, (size_t)n, g_GhostMemProbeFile);
            fflush(g_GhostMemProbeFile);
        }
    }
    ghost_mem_unlock();
}
static void ghost_cuda_live_note_alloc(unsigned long long ptr, size_t bytes,
                                       size_t* prevOut, size_t* liveOut, size_t* countOut) {
    size_t prev = 0;
    ghost_mem_lock();
    auto it = g_GhostCudaLiveMap.find(ptr);
    if (it != g_GhostCudaLiveMap.end()) {
        prev = it->second;
        g_GhostCudaLiveBytes -= prev;
        it->second = bytes;
    } else {
        g_GhostCudaLiveMap[ptr] = bytes;
    }
    g_GhostCudaLiveBytes += bytes;
    if (prevOut) *prevOut = prev;
    if (liveOut) *liveOut = g_GhostCudaLiveBytes;
    if (countOut) *countOut = g_GhostCudaLiveMap.size();
    ghost_mem_unlock();
}
static void ghost_cuda_live_note_free(unsigned long long ptr, size_t* foundOut,
                                      size_t* liveOut, size_t* countOut) {
    size_t found = 0;
    ghost_mem_lock();
    auto it = g_GhostCudaLiveMap.find(ptr);
    if (it != g_GhostCudaLiveMap.end()) {
        found = it->second;
        g_GhostCudaLiveBytes -= found;
        g_GhostCudaLiveMap.erase(it);
    }
    if (foundOut) *foundOut = found;
    if (liveOut) *liveOut = g_GhostCudaLiveBytes;
    if (countOut) *countOut = g_GhostCudaLiveMap.size();
    ghost_mem_unlock();
}
static void ghost_cuda_live_snapshot(size_t* liveOut, size_t* countOut) {
    ghost_mem_lock();
    if (liveOut) *liveOut = g_GhostCudaLiveBytes;
    if (countOut) *countOut = g_GhostCudaLiveMap.size();
    ghost_mem_unlock();
}
static void ghost_mem_probe_meminfo(const char* api, int rawRc, size_t rawFree, size_t rawTotal,
                                    size_t outFree, size_t outTotal) {
    if (!ghost_mem_probe_on()) return;
    static volatile LONG s_count = 0;
    LONG n = InterlockedIncrement(&s_count);
    if (n > 40 && (n % 240) != 0) return;
    ghost_mem_probe("MEMINFO %s: hipMemGetInfo rc=%d rawFree=%llu rawTotal=%llu -> reportedFree=%llu reportedTotal=%llu (n=%ld)",
        api, rawRc, (unsigned long long)rawFree, (unsigned long long)rawTotal,
        (unsigned long long)outFree, (unsigned long long)outTotal, (long)n);
}

/* Shared probe helpers for memory-pool attributes and external-memory
   descriptor heads (CUDA/HIP share these layouts on x64). */
typedef struct GhostProbeExtMemHandleDesc {
    unsigned int type;
    union {
        int fd;
        struct { void* handle; const void* name; } win32;
    } handle;
    unsigned long long size;
    unsigned int flags;
} GhostProbeExtMemHandleDesc;

typedef struct GhostProbeExtMemBufferDesc {
    unsigned long long offset;
    unsigned long long size;
    unsigned int flags;
} GhostProbeExtMemBufferDesc;

typedef struct GhostProbeMemPoolProps {
    int allocType;
    int handleTypes;
    int locType;
    int locId;
    const void* win32SecurityAttributes;
    size_t maxSize;
    unsigned short usage;
} GhostProbeMemPoolProps;

typedef struct GhostProbeMemAllocProp {
    int type;
    int requestedHandleTypes;
    int locType;
    int locId;
    const void* win32HandleMetaData;
} GhostProbeMemAllocProp;

static int ghost_mem_attr_is_u64(int attr) {
    return attr >= 4 && attr <= 8;
}
static const char* ghost_mem_attr_name(int attr) {
    switch (attr) {
        case 1: return "REUSE_FOLLOW_EVENT_DEPENDENCIES";
        case 2: return "REUSE_ALLOW_OPPORTUNISTIC";
        case 3: return "REUSE_ALLOW_INTERNAL_DEPENDENCIES";
        case 4: return "RELEASE_THRESHOLD";
        case 5: return "RESERVED_MEM_CURRENT";
        case 6: return "RESERVED_MEM_HIGH";
        case 7: return "USED_MEM_CURRENT";
        case 8: return "USED_MEM_HIGH";
        default: return "UNKNOWN";
    }
}
static void ghost_mem_attr_fmt(int attr, const void* value, char* out, size_t n) {
    if (!value) { _snprintf_s(out, n, _TRUNCATE, "(null)"); return; }
    if (ghost_mem_attr_is_u64(attr))
        _snprintf_s(out, n, _TRUNCATE, "%llu", *(const unsigned long long*)value);
    else if (attr >= 1 && attr <= 3)
        _snprintf_s(out, n, _TRUNCATE, "%d", *(const int*)value);
    else
        _snprintf_s(out, n, _TRUNCATE, "?");
}

/* ================================================================ */
/* SHARED MEMORY (Decoupled Inference Pipe)                         */
/* ================================================================ */
struct GhostSHM {
    unsigned int width;
    unsigned int height;
    unsigned int channels;
    unsigned int frame_id;
    unsigned char data[1280 * 720 * 4];
};

static HANDLE g_ShmHandle = NULL;
static GhostSHM* g_ShmPtr = NULL;
static HANDLE g_FrameReady = NULL;
static HANDLE g_ResultReady = NULL;

static void init_shm() {
    if (g_ShmHandle) return;
    DWORD size = sizeof(GhostSHM);
    g_ShmHandle = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, size, "Local\\GhostPerceptionBuffer");
    if (g_ShmHandle) {
        g_ShmPtr = (GhostSHM*)MapViewOfFile(g_ShmHandle, FILE_MAP_ALL_ACCESS, 0, 0, size);
        if (g_ShmPtr) { g_ShmPtr->width = 1280; g_ShmPtr->height = 720; g_ShmPtr->channels = 4; g_ShmPtr->frame_id = 0; }
    }
    g_FrameReady = CreateEventA(NULL, FALSE, FALSE, "Local\\GhostFrameReady");
    g_ResultReady = CreateEventA(NULL, FALSE, FALSE, "Local\\GhostResultReady");
}

/* ================================================================ */
/* LAYER 7: CFGMGR32 (Snitch Bypass)                                */
/* ================================================================ */
static HMODULE load_real_cfgmgr32() {
    static HMODULE hReal = NULL;
    if (hReal) return hReal;
    wchar_t sysDir[MAX_PATH];
    if (GetSystemDirectoryW(sysDir, MAX_PATH) == 0) return NULL;
    wchar_t dllPath[MAX_PATH];
    swprintf_s(dllPath, L"%s\\cfgmgr32.dll", sysDir);
    hReal = LoadLibraryW(dllPath);
    return hReal;
}

extern "C" {

__declspec(dllexport) DWORD WINAPI CM_Get_Device_IDW(DWORD dnDevInst, PWSTR Buffer, ULONG BufferLen, ULONG ulFlags) {
    HMODULE hReal = load_real_cfgmgr32();
    if (!hReal) return 0x00000013; // CR_FAILURE
    typedef DWORD (WINAPI *PFN)(DWORD, PWSTR, ULONG, ULONG);
    static PFN real = (PFN)GetProcAddress(hReal, "CM_Get_Device_IDW");
    if (!real) return 0x00000013;
    DWORD rc = real(dnDevInst, Buffer, BufferLen, ulFlags);
    if (rc == 0 && Buffer) {
        if (!GetEnvironmentVariableA("DISABLE_VK_LAYER_GHOST_SPOOF", NULL, 0)) {
            wchar_t* p = wcsstr(Buffer, L"VEN_1002");
            if (p) wcsncpy_s(p + 4, BufferLen - (p - Buffer) - 4, L"10DE", 4);
            p = wcsstr(Buffer, L"DEV_747E");
            if (p) wcsncpy_s(p + 4, BufferLen - (p - Buffer) - 4, L"1E04", 4);
        }
    }
    return rc;
}

__declspec(dllexport) DWORD WINAPI CM_Get_DevNode_Registry_PropertyW(DWORD dnDevInst, ULONG ulProperty, PULONG pulRegDataType, PVOID Buffer, PULONG pulBufferLen, ULONG ulFlags) {
    HMODULE hReal = load_real_cfgmgr32();
    if (!hReal) return 0x00000013;
    typedef DWORD (WINAPI *PFN)(DWORD, ULONG, PULONG, PVOID, PULONG, ULONG);
    static PFN real = (PFN)GetProcAddress(hReal, "CM_Get_DevNode_Registry_PropertyW");
    if (!real) return 0x00000013;
    
    DWORD rc = real(dnDevInst, ulProperty, pulRegDataType, Buffer, pulBufferLen, ulFlags);
    if (rc == 0 /* CR_SUCCESS */) {
        if (ulProperty == 1 /* CM_DRP_HARDWAREID */) {
            const wchar_t* fake_id = L"PCI\\VEN_10DE&DEV_1E04&SUBSYS_00000000&REV_A1\0\0";
            ULONG len = (wcslen(L"PCI\\VEN_10DE&DEV_1E04&SUBSYS_00000000&REV_A1") + 2) * sizeof(wchar_t);
            if (Buffer && *pulBufferLen >= len) {
                memcpy(Buffer, fake_id, len);
            }
            *pulBufferLen = len;
            if (pulRegDataType) *pulRegDataType = 1; // REG_SZ
        }
    }
    return rc;
}

/* ================================================================ */
/* LAYER 1: NVML (Local Stubs - NVIDIA GeForce RTX 2080 Ti Identity)           */
/* ================================================================ */
/* Defined in the memory-spoofing section below.  NVML must report the same
   real free memory as cuMemGetInfo, otherwise the renderer keeps seeing the
   old constant 14 GiB free and never trims its caches. */
static void ghost_get_mem_info(size_t* freeOut, size_t* totalOut);
static unsigned long long ghost_mem_total_bytes(void);
static int ghost_mem_mode_uma(void);

static bool ghost_hip_runtime_loaded() {
    return GetModuleHandleW(L"amdhip64_7.dll") != NULL ||
           GetModuleHandleW(L"amdhip64_6.dll") != NULL ||
           GetModuleHandleW(L"amdhip64_5.dll") != NULL ||
           GetModuleHandleW(L"amdhip64.dll") != NULL;
}

__declspec(dllexport) int WINAPI nvmlInit_v2() { return 0; }
__declspec(dllexport) int WINAPI nvmlInit() { return 0; }
__declspec(dllexport) int WINAPI nvmlShutdown() { return 0; }
__declspec(dllexport) int WINAPI nvmlDeviceGetCount_v2(unsigned int *count) { if (count) *count = 1; return 0; }
__declspec(dllexport) int WINAPI nvmlDeviceGetHandleByIndex_v2(unsigned int index, void **device) { if (index == 0 && device) { *device = (void*)(size_t)0xDEADBEEF; return 0; } return 1; }

__declspec(dllexport) int WINAPI nvmlDeviceGetName(void *device, char *name, unsigned int length) {
    _ghost_trace_fast("nvmlDeviceGetName", 0, TRACE_TYPE_SPOOF, 0);
    if (name) strncpy_s(name, length, "NVIDIA GeForce RTX 2080 Ti", _TRUNCATE);
    return 0;
}

__declspec(dllexport) int WINAPI nvmlDeviceGetMemoryInfo(void *device, void *info) {
    if (!info) return 1;
    struct { unsigned long long total; unsigned long long free; unsigned long long used; } *m = (decltype(m))info;
    size_t f = 0, t = 0;
    /* Canonical dynamic memory accounting (GHOST_VRAM_TOTAL / UMA reserved RAM
       or live HIP free/total) shared with cuMemGetInfo/cudaMemGetInfo. */
    ghost_get_mem_info(&f, &t);
    if (f > t) f = t;
    m->total = (unsigned long long)t;
    m->free = (unsigned long long)f;
    m->used = m->total - m->free;
    return 0;
}

__declspec(dllexport) int WINAPI nvmlSystemGetDriverVersion(char *version, unsigned int length) { if (version) strncpy_s(version, length, "610.81", _TRUNCATE); return 0; }
__declspec(dllexport) const char* WINAPI nvmlErrorString(int result) { return (result == 0) ? "Success" : "Unknown Error"; }

__declspec(dllexport) int WINAPI nvmlDeviceGetPciInfo_v3(void *device, void *pci) {
    if (!pci) return 1;
    /* nvmlPciInfo_t, not the legacy busId-first layout.  The old stub wrote
       pciDeviceId/pciSubSystemId into domain/bus, leaving busIdLegacy/busId
       empty.  Neuray matches NVML's PCI location against NVAPI/CUDA, so all
       three paths must report the RX 7800 XT's real 0000:2D:00.0. */
    struct {
        char busIdLegacy[16];
        unsigned int domain;
        unsigned int bus;
        unsigned int device;
        unsigned int pciDeviceId;
        unsigned int pciSubSystemId;
        char busId[32];
    } *p = (decltype(p))pci;
    memset(p, 0, sizeof(*p));
    p->domain = 0;
    p->bus = 0x2D;
    p->device = 0;
    p->pciDeviceId = 0x1E0410DE;
    p->pciSubSystemId = 0x12A210DE;
    strcpy_s(p->busIdLegacy, sizeof(p->busIdLegacy), "0000:2D:00.0");
    strcpy_s(p->busId, sizeof(p->busId), "00000000:2D:00.0");
    _ghost_trace_fast("nvmlDeviceGetPciInfo_v3", 0, TRACE_TYPE_SPOOF, 0);
    return 0;
}

__declspec(dllexport) int WINAPI nvmlDeviceGetArchitecture(void *device, int *arch) { if (arch) *arch = 7; return 0; }
__declspec(dllexport) int WINAPI nvmlDeviceGetCudaComputeCapability(void *device, int *major, int *minor) { if (major) *major = 7; if (minor) *minor = 5; return 0; }

/* Isaac Sim 6.0 carb.cudainterop resolves these via GetProcAddress (found in Binary Ninja) */
__declspec(dllexport) int WINAPI nvmlDeviceGetHandleByPciBusId_v2(const char *pciBusId, void **device) {
    if (device) { *device = (void*)(size_t)0xDEADBEEF; return 0; } return 1;
}
__declspec(dllexport) int WINAPI nvmlDeviceGetUtilizationRates(void *device, void *utilization) {
    if (utilization) { memset(utilization, 0, 8); } return 0;
}
__declspec(dllexport) int WINAPI nvmlDeviceGetEccMode(void *device, int *current, int *pending) {
    if (current) *current = 0; if (pending) *pending = 0; return 0;
}
__declspec(dllexport) int WINAPI nvmlDeviceGetBAR1MemoryInfo(void *device, void *bar1Memory) {
    if (bar1Memory) {
        struct { unsigned long long bar1Total; unsigned long long bar1Free; unsigned long long bar1Used; } *b = (decltype(b))bar1Memory;
        b->bar1Total = 268435456ULL; b->bar1Free = 268435456ULL; b->bar1Used = 0;
    }
    return 0;
}
__declspec(dllexport) int WINAPI nvmlDeviceGetDriverModel(void *device, int *current, int *pending) {
    if (current) *current = 0; if (pending) *pending = 0; return 0; /* 0 = WDDM */
}
__declspec(dllexport) int WINAPI nvmlDeviceGetVirtualizationMode(void *device, int *pVirtualMode) {
    if (pVirtualMode) *pVirtualMode = 0; return 0; /* 0 = NVML_GPU_VIRTUALIZATION_MODE_NONE */
}
__declspec(dllexport) int WINAPI nvmlDeviceGetGridLicensableFeatures_v4(void *device, void *pGridLicensableFeatures) {
    if (pGridLicensableFeatures) memset(pGridLicensableFeatures, 0, 256);
    return 0;
}
__declspec(dllexport) int WINAPI nvmlDeviceGetClockInfo(void *device, int type, unsigned int *clock) {
    if (clock) { *clock = (type == 0) ? 1545 : 5001; } return 0; /* graphics=1545MHz, mem=5001MHz for 2080Ti */
}
__declspec(dllexport) int WINAPI nvmlDeviceGetCurrPcieLinkGeneration(void *device, unsigned int *currLinkGen) {
    if (currLinkGen) *currLinkGen = 3; return 0;
}
__declspec(dllexport) int WINAPI nvmlDeviceGetMaxPcieLinkGeneration(void *device, unsigned int *maxLinkGen) {
    if (maxLinkGen) *maxLinkGen = 3; return 0;
}
__declspec(dllexport) int WINAPI nvmlDeviceGetCurrPcieLinkWidth(void *device, unsigned int *currLinkWidth) {
    if (currLinkWidth) *currLinkWidth = 16; return 0;
}
__declspec(dllexport) int WINAPI nvmlDeviceGetMaxPcieLinkWidth(void *device, unsigned int *maxLinkWidth) {
    if (maxLinkWidth) *maxLinkWidth = 16; return 0;
}
__declspec(dllexport) int WINAPI nvmlDeviceGetCount(unsigned int *count) {
    if (count) *count = 1; return 0;
}
__declspec(dllexport) int WINAPI nvmlDeviceGetHandleByIndex(unsigned int index, void **device) {
    if (index == 0 && device) { *device = (void*)(size_t)0xDEADBEEF; return 0; } return 1;
}

/* ================================================================ */
/* LAYER 2: CUDA DRIVER API                                         */
/* ================================================================ */

/* Dummy function for export table fallback slots */
static int WINAPI _ghost_dummy_export_fn() { return 0; }

/* ================================================================ */
/* INTEGRITY_CHECK TRANSLATOR (Error 103)                            */
/*                                                                  */
/* dark_api GUID {D4082055-BDE6-704B-8D34-BA123C66E1F2} slot [1]    */
/* is an integrity hash. ZLUDA computes it from ITS values:          */
/*   driver_version = CUDA_VERSION (13000), real HIP UUID, PCI, etc. */
/* cudart recomputes the same hash from what it sees through Ghost:  */
/*   driver_version = GHOST_CUDA_DRIVER_VERSION (13.x), GHOSTAMD UUID, */
/*   forwarded PCI, and the table/function pointers Ghost gave it.    */
/* Those two never match while Ghost spoofs identity -> Error 103.    */
/*                                                                  */
/* Ghost therefore serves its OWN table here and recomputes the hash  */
/* from the Ghost-visible values. This is the same technique ZLUDA's  */
/* trace layer uses when it inserts override tables.                  */
/* ================================================================ */

__declspec(dllexport) int WINAPI cuDriverGetVersion(int *driverVersion);
__declspec(dllexport) int WINAPI cuDeviceGetCount(int *count);
__declspec(dllexport) int WINAPI cuDeviceGetUuid(char *uuid, int dev);
__declspec(dllexport) int WINAPI cuDeviceGetAttribute(int *pi, int attrib, int dev);

static void* g_GhostCudartTable = NULL;      /* pointer cudart received for CUDART_INTERFACE */
static void* g_GhostIntegrityTable[3];       /* [0]=SIZE_OF(24) [1]=hash fn [2]=NULL          */
static volatile LONG g_GhostIntegrityCalls = 0;

static const uint8_t GHOST_INTEGRITY_MIX[256] = {
    0x29,0x2E,0x43,0xC9,0xA2,0xD8,0x7C,0x01,0x3D,0x36,0x54,0xA1,0xEC,0xF0,0x06,0x13,
    0x62,0xA7,0x05,0xF3,0xC0,0xC7,0x73,0x8C,0x98,0x93,0x2B,0xD9,0xBC,0x4C,0x82,0xCA,
    0x1E,0x9B,0x57,0x3C,0xFD,0xD4,0xE0,0x16,0x67,0x42,0x6F,0x18,0x8A,0x17,0xE5,0x12,
    0xBE,0x4E,0xC4,0xD6,0xDA,0x9E,0xDE,0x49,0xA0,0xFB,0xF5,0x8E,0xBB,0x2F,0xEE,0x7A,
    0xA9,0x68,0x79,0x91,0x15,0xB2,0x07,0x3F,0x94,0xC2,0x10,0x89,0x0B,0x22,0x5F,0x21,
    0x80,0x7F,0x5D,0x9A,0x5A,0x90,0x32,0x27,0x35,0x3E,0xCC,0xE7,0xBF,0xF7,0x97,0x03,
    0xFF,0x19,0x30,0xB3,0x48,0xA5,0xB5,0xD1,0xD7,0x5E,0x92,0x2A,0xAC,0x56,0xAA,0xC6,
    0x4F,0xB8,0x38,0xD2,0x96,0xA4,0x7D,0xB6,0x76,0xFC,0x6B,0xE2,0x9C,0x74,0x04,0xF1,
    0x45,0x9D,0x70,0x59,0x64,0x71,0x87,0x20,0x86,0x5B,0xCF,0x65,0xE6,0x2D,0xA8,0x02,
    0x1B,0x60,0x25,0xAD,0xAE,0xB0,0xB9,0xF6,0x1C,0x46,0x61,0x69,0x34,0x40,0x7E,0x0F,
    0x55,0x47,0xA3,0x23,0xDD,0x51,0xAF,0x3A,0xC3,0x5C,0xF9,0xCE,0xBA,0xC5,0xEA,0x26,
    0x2C,0x53,0x0D,0x6E,0x85,0x28,0x84,0x09,0xD3,0xDF,0xCD,0xF4,0x41,0x81,0x4D,0x52,
    0x6A,0xDC,0x37,0xC8,0x6C,0xC1,0xAB,0xFA,0x24,0xE1,0x7B,0x08,0x0C,0xBD,0xB1,0x4A,
    0x78,0x88,0x95,0x8B,0xE3,0x63,0xE8,0x6D,0xE9,0xCB,0xD5,0xFE,0x3B,0x00,0x1D,0x39,
    0xF2,0xEF,0xB7,0x0E,0x66,0x58,0xD0,0xE4,0xA6,0x77,0x72,0xF8,0xEB,0x75,0x4B,0x0A,
    0x31,0x44,0x50,0xB4,0x8F,0xED,0x1F,0x1A,0xDB,0x99,0x8D,0x33,0x9F,0x11,0x83,0x14
};

static void GhostIntegritySinglePass(uint8_t* a, uint8_t arg2) {
    uint8_t t1 = a[0x40];
    a[(size_t)t1 + 0x10] = arg2;
    size_t t2 = (size_t)t1;
    uint8_t t3 = (uint8_t)((t1 + 1) & 0x0F);
    a[t2 + 0x20] = (uint8_t)(a[t2] ^ arg2);
    uint8_t t4 = GHOST_INTEGRITY_MIX[(uint8_t)(arg2 ^ a[0x41])];
    uint8_t old = a[t2 + 0x30];
    a[t2 + 0x30] = (uint8_t)(t4 ^ old);
    a[0x41] = (uint8_t)(t4 ^ old);
    a[0x40] = t3;
    if (t3 != 0) return;

    /* Full 0x30-byte avalanche every 16th byte. */
    uint8_t temp1 = 0x29;
    uint8_t temp5 = 0x00;
    for (;;) {
        temp1 = (uint8_t)(temp1 ^ a[0]);
        a[0] = temp1;
        uint8_t* p = a + 1;
        for (;;) {
            uint8_t* next = p + 1;
            temp1 = (uint8_t)(*p ^ GHOST_INTEGRITY_MIX[temp1]);
            *p = temp1;
            p = next;
            if (p == a + 0x30) break;
        }
        temp1 = (uint8_t)(temp1 + temp5);
        temp5 = (uint8_t)(temp5 + 1);
        if (temp5 == 0x12) break;
        temp1 = GHOST_INTEGRITY_MIX[temp1];
    }
}

static void GhostIntegrityHashPass(uint8_t* acc, const void* mixin, size_t len, uint8_t xor_mask) {
    const uint8_t* p = (const uint8_t*)mixin;
    for (size_t i = 0; i < len; i++) {
        GhostIntegritySinglePass(acc, (uint8_t)(p[i] ^ xor_mask));
    }
}

static void GhostIntegrityPass5(uint8_t* acc, uint64_t out[2]) {
    uint8_t temp = (uint8_t)(16u - acc[64]);
    for (uint8_t i = 0; i < temp; i++) GhostIntegritySinglePass(acc, temp);
    uint8_t* p = acc + 0x30;
    for (;;) {
        uint8_t t = *p;
        p++;
        GhostIntegritySinglePass(acc, t);
        if (p == acc + 0x40) break;
    }
    memcpy(&out[0], acc, 8);
    memcpy(&out[1], acc + 8, 8);
}

/* Must match dark_api Pass3Input (repr(C), x64):
   u32 driver, u32 version, u32 pid, u32 tid,
   void* cudart_table, void* integrity_table, void* fn_address, u64 unix_seconds */
struct GhostPass3Input {
    uint32_t driver_version;
    uint32_t version;
    uint32_t current_process;
    uint32_t current_thread;
    void* cudart_table;
    void* integrity_check_table;
    void* fn_address;
    uint64_t unix_seconds;
};

/* Must match dark_api DeviceHashinfo (repr(C)): u8[16] + i32 + i32 + i32 */
struct GhostDeviceHashInfo {
    uint8_t guid[16];
    int32_t pci_domain;
    int32_t pci_bus;
    int32_t pci_device;
};

#ifdef _WIN64
static_assert(sizeof(GhostPass3Input) == 48, "Pass3Input layout must match dark_api");
static_assert(sizeof(GhostDeviceHashInfo) == 28, "DeviceHashinfo layout must match dark_api");
#endif

static int WINAPI GhostIntegrityCheck(uint32_t version, uint64_t unix_seconds, uint64_t* result) {
    InterlockedIncrement(&g_GhostIntegrityCalls);
    if (!result) return 1; /* CUDA_ERROR_INVALID_VALUE */

    /* ZLUDA/dark_api short-circuits the same two version classes. */
    if ((version % 10) == 0) {
        result[0] = 0x3341181C03CB675CULL;
        result[1] = 0x8ED383AA1F4CD1E8ULL;
        return 0;
    }
    if ((version % 10) == 1) {
        result[0] = 0x1841181C03CB675CULL;
        result[1] = 0x8ED383AA1F4CD1E8ULL;
        return 0;
    }

    /* Gather exactly what the caller can observe through Ghost. */
    int driver_version = GHOST_CUDA_DRIVER_VERSION;
    cuDriverGetVersion(&driver_version);

    int device_count = 0;
    cuDeviceGetCount(&device_count);
    if (device_count < 0) device_count = 0;
    /* The caller iterates exactly cuDeviceGetCount() devices. Hash the same
       set; 64 is far beyond any real CUDA device count. */
    if (device_count > 64) device_count = 64;

    GhostDeviceHashInfo devices[64];
    memset(devices, 0, sizeof(devices));
    for (int d = 0; d < device_count; d++) {
        int v = 0;
        cuDeviceGetUuid((char*)devices[d].guid, d);
        cuDeviceGetAttribute(&v, 50, d); devices[d].pci_domain = v;
        cuDeviceGetAttribute(&v, 33, d); devices[d].pci_bus = v;
        cuDeviceGetAttribute(&v, 34, d); devices[d].pci_device = v;
    }

    GhostPass3Input p3;
    memset(&p3, 0, sizeof(p3));
    p3.driver_version = (uint32_t)driver_version;
    p3.version = version;
    p3.current_process = (uint32_t)GetCurrentProcessId();
    p3.current_thread = (uint32_t)GetCurrentThreadId();
    p3.cudart_table = g_GhostCudartTable;
    p3.integrity_check_table = (void*)g_GhostIntegrityTable;
    p3.fn_address = (void*)&GhostIntegrityCheck;
    p3.unix_seconds = unix_seconds;

    static const uint8_t pass1[16] = {
        0x14,0x6A,0xDD,0xAE,0x53,0xA9,0xA7,0x52,
        0xAA,0x08,0x41,0x36,0x0B,0xF5,0x5A,0x9F
    };
    uint8_t acc[66];
    memset(acc, 0, sizeof(acc));
    GhostIntegrityHashPass(acc, pass1, sizeof(pass1), 0x36);
    GhostIntegrityHashPass(acc, &p3, sizeof(p3), 0x00);
    for (int d = 0; d < device_count; d++) {
        GhostIntegrityHashPass(acc, &devices[d], sizeof(devices[d]), 0x00);
    }

    uint64_t mid[2];
    GhostIntegrityPass5(acc, mid);
    memset(acc, 0x00, 16);
    memset(acc + 48, 0x00, 18);
    GhostIntegrityHashPass(acc, pass1, sizeof(pass1), 0x5C);
    GhostIntegrityHashPass(acc, mid, sizeof(mid), 0x00);
    GhostIntegrityPass5(acc, result);

    char msg[192];
    _snprintf_s(msg, sizeof(msg), _TRUNCATE,
        "version=%u driver=%d devs=%d -> %016llX %016llX",
        version, driver_version, device_count,
        (unsigned long long)result[0], (unsigned long long)result[1]);
    _ghost_trace_fast_internal("INTEGRITY_CHECK", 0, TRACE_TYPE_RUNTIME,
        0, _ReturnAddress(), 0, 0, 0, msg);
    return 0;
}

static void GhostLogIntegrityInputs(const char* phase) {
    int dv = 0, dc = 0, domain = 0, bus = 0, dev = 0;
    unsigned char u[16];
    memset(u, 0, sizeof(u));
    cuDriverGetVersion(&dv);
    cuDeviceGetCount(&dc);
    if (dc > 0) {
        cuDeviceGetUuid((char*)u, 0);
        cuDeviceGetAttribute(&domain, 50, 0);
        cuDeviceGetAttribute(&bus, 33, 0);
        cuDeviceGetAttribute(&dev, 34, 0);
    }
    char msg[352];
    _snprintf_s(msg, sizeof(msg), _TRUNCATE,
        "HASH INPUTS (%s): driver=%d devs=%d uuid=%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X pci=%d:%d:%d cudartTbl=%p integrityTbl=%p fn=%p",
        phase, dv, dc,
        u[0],u[1],u[2],u[3], u[4],u[5], u[6],u[7], u[8],u[9],
        u[10],u[11],u[12],u[13],u[14],u[15],
        domain, bus, dev,
        g_GhostCudartTable, (void*)g_GhostIntegrityTable, (void*)&GhostIntegrityCheck);
    _ghost_trace_fast_internal("INTEGRITY_CHECK", 0, TRACE_TYPE_RUNTIME,
        0, _ReturnAddress(), 0, 0, 0, msg);
}

static void GhostInitIntegrityTable(void) {
    g_GhostIntegrityTable[0] = (void*)(uintptr_t)24; /* 3 slots * sizeof(void*) */
    g_GhostIntegrityTable[1] = (void*)&GhostIntegrityCheck;
    g_GhostIntegrityTable[2] = NULL;
}

__declspec(dllexport) int WINAPI cuGetExportTable(const void** ppExportTable, const void* pExportTableId) {
    if (!g_GhostIntegrityTable[0]) GhostInitIntegrityTable();
    t_NestingDepth++;
    uint64_t start_t = GetTimeMicroseconds();

    /* Format the GUID for logging */
    char guid_str[80] = {0};
    FormatGuid(pExportTableId, guid_str, sizeof(guid_str));

    /* Try ZLUDA first — it handles known GUIDs with real implementations */
    typedef int (WINAPI *PFN_t)(const void**, const void*);
    static PFN_t pfn = NULL;
    if (!pfn) {
        ensure_zluda_loaded();
        if (gZluda) pfn = (PFN_t)GetProcAddress(gZluda, "cuGetExportTable");
    }

    int result = 1; /* default to error */
    if (pfn) {
        result = pfn(ppExportTable, pExportTableId);
    }

    /* The INTEGRITY_CHECK hash includes the exact CUDART_INTERFACE table
       pointer cudart received. Remember the first one served (ZLUDA's table
       is static; cudart caches whatever it got). */
    if (result == 0 && ppExportTable && !g_GhostCudartTable &&
        _stricmp(guid_str, "{6BD5FB6C-5BF4-E74A-8987-D93912FD9DF9}") == 0) {
        g_GhostCudartTable = (void*)*ppExportTable;
    }

    /* INTEGRITY_CHECK: ZLUDA's hash is built from ZLUDA-internal identity
       (CUDA_VERSION 13000, real HIP UUID). cudart recomputes it from the
       values it sees through Ghost (GHOST_CUDA_DRIVER_VERSION, GHOSTAMD UUID, forwarded PCI).
       Hand cudart a Ghost-owned table whose function hashes the values
       Ghost actually reports. This is the Error 103 fix.
       Served even if ZLUDA rejected the GUID: the table is Ghost-owned. */
    if (_stricmp(guid_str, "{D4082055-BDE6-704B-8D34-BA123C66E1F2}") == 0) {
        if (!g_GhostCudartTable && pfn) {
            const void* t = NULL;
            static const uint8_t cudart_guid[16] = {
                0x6B,0xD5,0xFB,0x6C,0x5B,0xF4,0xE7,0x4A,
                0x89,0x87,0xD9,0x39,0x12,0xFD,0x9D,0xF9
            };
            if (pfn(&t, cudart_guid) == 0) g_GhostCudartTable = (void*)t;
        }
        if (ppExportTable) *ppExportTable = (const void*)g_GhostIntegrityTable;
        GhostLogIntegrityInputs("table-served");
        char msg[256];
        _snprintf_s(msg, sizeof(msg), _TRUNCATE,
            "GUID=%s [GHOST integrity translator] dark_api=INTEGRITY_CHECK[3] fn=%p",
            guid_str, (void*)&GhostIntegrityCheck);
        _ghost_trace_fast_internal("cuGetExportTable", 0, TRACE_TYPE_EXPORT_TBL,
            GetTimeMicroseconds() - start_t, _ReturnAddress(), 0, 0, 0, msg);
        NoteIntegrityCheckServed();
        RecordGuid(pExportTableId, 0, "ghost-integrity");
        t_NestingDepth--;
        return 0;
    }

    if (result == 0) {
        /* ZLUDA handled it successfully */
        char msg[192];
        _snprintf_s(msg, sizeof(msg), _TRUNCATE, "GUID=%s [ZLUDA handled]", guid_str);
        _ghost_trace_fast_internal("cuGetExportTable", 0, TRACE_TYPE_EXPORT_TBL,
            GetTimeMicroseconds() - start_t, _ReturnAddress(), 0, 0, 0, msg);
        RecordGuid(pExportTableId, 0, "zluda");
        t_NestingDepth--;
        return 0;
    }

    /* Check if the caller is CUPTI — if so, return NOT_SUPPORTED to prevent
       Error 103. CUPTI uses the table functions and gets garbage results from
       our dummies, which flags the driver as invalid. For all OTHER callers,
       keep the dummy table so they don't crash on NULL pointers. */
    {
        char caller_mod[MAX_PATH] = {0};
        HMODULE hCaller = NULL;
        void* ret_addr = _ReturnAddress();
        if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                               (LPCSTR)ret_addr, &hCaller)) {
            GetModuleFileNameA(hCaller, caller_mod, MAX_PATH);
        }
        /* Extract just the filename */
        const char* base = strrchr(caller_mod, '\\');
        base = base ? base + 1 : caller_mod;
        
        if (_strnicmp(base, "cupti", 5) == 0) {
            /* CUPTI caller — return NOT_SUPPORTED so it skips profiling gracefully */
            if (ppExportTable) *ppExportTable = NULL;
            char msg[192];
            _snprintf_s(msg, sizeof(msg), _TRUNCATE,
                "GUID=%s [CUPTI caller -> GHOST returning NOT_SUPPORTED]", guid_str);
            _ghost_trace_fast_internal("cuGetExportTable", CUDA_ERROR_NOT_SUPPORTED, TRACE_TYPE_EXPORT_TBL,
                GetTimeMicroseconds() - start_t, _ReturnAddress(), 0, 0, 0, msg);
            InterlockedIncrement(&g_StatExportTableFail);
            RecordGuid(pExportTableId, result, "cupti_blocked");
            t_NestingDepth--;
            return CUDA_ERROR_NOT_SUPPORTED;
        }
    }

    /* Warp's statically linked NVRTC asks for this table while warp.dll
       loads. ZLUDA has no implementation, and handing back the generic dummy
       table makes nvrtcCompileProgram dereference a fake entry and AV. Report
       the real failure so NVRTC uses its built-in path instead. */
    if (_stricmp(guid_str, "{DA9151D3-3AE6-CC41-A5C0-4F26D533E328}") == 0) {
        if (ppExportTable) *ppExportTable = NULL;
        char msg[192];
        _snprintf_s(msg, sizeof(msg), _TRUNCATE,
            "GUID=%s [NVRTC table unavailable -> returning %d]", guid_str, result);
        _ghost_trace_fast_internal("cuGetExportTable", result, TRACE_TYPE_EXPORT_TBL,
            GetTimeMicroseconds() - start_t, _ReturnAddress(), 0, 0, 0, msg);
        RecordGuid(pExportTableId, result, "nvrtc_unavailable");
        t_NestingDepth--;
        return result;
    }

    /* Non-CUPTI caller — provide dummy table so they don't crash on NULL */
    static void* dummy_table[256] = {0};
    static int dummy_init = 0;
    if (!dummy_init) {
        for (int i = 0; i < 256; i++) {
            dummy_table[i] = (void*)_ghost_dummy_export_fn;
        }
        dummy_init = 1;
    }

    if (ppExportTable) {
        *ppExportTable = dummy_table;
        if (!g_GhostCudartTable &&
            _stricmp(guid_str, "{6BD5FB6C-5BF4-E74A-8987-D93912FD9DF9}") == 0) {
            g_GhostCudartTable = (void*)dummy_table;
        }
    }

    char msg[192];
    _snprintf_s(msg, sizeof(msg), _TRUNCATE,
        "GUID=%s [ZLUDA returned %d -> GHOST dummy table injected]", guid_str, result);
    _ghost_trace_fast_internal("cuGetExportTable", 0, TRACE_TYPE_EXPORT_TBL,
        GetTimeMicroseconds() - start_t, _ReturnAddress(), 0, 0, 0, msg);
    InterlockedIncrement(&g_StatExportTableFail);
    RecordGuid(pExportTableId, result, "dummy");
    t_NestingDepth--;
    return 0;
}

static int g_HipInitialized = 0;

__declspec(dllexport) int WINAPI cuInit(unsigned int Flags) {
    set_cuinit_called();
    init_shm();
    if (g_HipInitialized) {
        _ghost_trace_fast("cuInit (cached OK)", 0, TRACE_TYPE_SPOOF, 0);
        return 0;
    }

    /* Try 1: Forward to ZLUDA */
    ensure_zluda_loaded();
    if (gZluda) {
        typedef int (WINAPI *PFN_cuInit)(unsigned int);
        PFN_cuInit pfn = (PFN_cuInit)GetProcAddress(gZluda, "cuInit");
        if (pfn) {
            int r = pfn(Flags);
            char msg[256];
            sprintf_s(msg, sizeof(msg), "[cuInit] ZLUDA returned: %d", r);
            _ghost_trace_fast(msg, r, r == 0 ? TRACE_TYPE_FORWARD : TRACE_TYPE_ERROR, 0);
            if (r == 0) { g_HipInitialized = 1; return 0; }
        } else {
            _ghost_trace_fast("[cuInit] ZLUDA missing cuInit export", -1, TRACE_TYPE_ERROR, 0);
        }
    } else {
        _ghost_trace_fast("[cuInit] ZLUDA DLL not loaded", -1, TRACE_TYPE_ERROR, 0);
    }

    /* Try 2: Direct HIP initialization fallback */
    resolve_hipInit();
    if (pfn_hipInit) {
        int r = (int)pfn_hipInit(Flags);
        char msg[256];
        sprintf_s(msg, sizeof(msg), "[cuInit] HIP fallback hipInit returned: %d", r);
        _ghost_trace_fast(msg, r, r == 0 ? TRACE_TYPE_SPOOF : TRACE_TYPE_ERROR, 0);
        if (r == 0) { g_HipInitialized = 1; return 0; }
        return 304; /* CUDA_ERROR_OPERATING_SYSTEM */
    }

    _ghost_trace_fast("[cuInit] BOTH ZLUDA and HIP failed to init", -1, TRACE_TYPE_ERROR, 0);
    return 304;
}

__declspec(dllexport) int WINAPI cuDriverGetVersion(int *driverVersion) {
    if (driverVersion) *driverVersion = GHOST_CUDA_DRIVER_VERSION;
    /* Identity value: hashed by dark_api INTEGRITY_CHECK. Must stay in sync
       with GhostIntegrityCheck(), which reads it back through this export. */
    char dv_msg[96];
    sprintf_s(dv_msg, sizeof(dv_msg), "cuDriverGetVersion -> %d [identity/hash input]", GHOST_CUDA_DRIVER_VERSION);
    _ghost_trace_fast(dv_msg, 0, TRACE_TYPE_SPOOF, 0);
    return 0;
}
__declspec(dllexport) int WINAPI cuDeviceGetCount(int *count) {
    /* Step 1: Try ZLUDA */
    typedef int (WINAPI *PFN_t)(int*);
    static PFN_t pfn = NULL;
    if (!pfn) { ensure_zluda_loaded(); if (gZluda) pfn = (PFN_t)GetProcAddress(gZluda, "cuDeviceGetCount"); }
    if (pfn) {
        int r = pfn(count);
        char tb[128]; sprintf_s(tb, sizeof(tb), "cuDeviceGetCount -> %d (count=%d)", r, count ? *count : -1);
        _ghost_trace_fast(tb, r, TRACE_TYPE_SPOOF, 0);
        return r;
    }
    /* Step 2: HIP fallback — if HIP initialized OK, we have 1 GPU */
    if (g_HipInitialized) {
        if (count) *count = 1;
        _ghost_trace_fast("cuDeviceGetCount (HIP fallback) -> 1", 0, TRACE_TYPE_SPOOF, 0);
        return 0;
    }
    /* Step 3: Nothing works */
    _ghost_trace_fast("cuDeviceGetCount FAILED (no ZLUDA, no HIP)", -1, TRACE_TYPE_ERROR, 0);
    if (count) *count = 0;
    return 0;
}
__declspec(dllexport) int WINAPI cuDeviceGet(int *device, int ordinal) {
    /* Step 1: Try ZLUDA */
    typedef int (WINAPI *PFN_t)(int*, int);
    static PFN_t pfn = NULL;
    if (!pfn) { ensure_zluda_loaded(); if (gZluda) pfn = (PFN_t)GetProcAddress(gZluda, "cuDeviceGet"); }
    if (pfn) {
        int r = pfn(device, ordinal);
        char tb[128]; sprintf_s(tb, sizeof(tb), "cuDeviceGet(ordinal=%d) -> %d (dev=%d)", ordinal, r, device ? *device : -1);
        _ghost_trace_fast(tb, r, TRACE_TYPE_SPOOF, 0);
        return r;
    }
    /* Step 2: HIP fallback */
    if (g_HipInitialized) {
        if (device) *device = ordinal;
        _ghost_trace_fast("cuDeviceGet (HIP fallback)", 0, TRACE_TYPE_SPOOF, 0);
        return 0;
    }
    _ghost_trace_fast("cuDeviceGet FAILED", -1, TRACE_TYPE_ERROR, 0);
    return 0;
}

__declspec(dllexport) int WINAPI cuDeviceGetName(char *name, int len, int dev) {
    _ghost_trace_fast("cuDeviceGetName", 0, TRACE_TYPE_SPOOF, 0);
    if (name) strncpy_s(name, len, "NVIDIA GeForce RTX 2080 Ti", _TRUNCATE);
    return 0;
}

__declspec(dllexport) int WINAPI cuDeviceTotalMem(unsigned int *bytes, int dev) {
    _ghost_trace_fast("cuDeviceTotalMem", 0, TRACE_TYPE_SPOOF, 0);
    if (bytes) *bytes = 0xFFFFFFFFU;
    ghost_mem_probe("cuDeviceTotalMem dev=%d -> %u (0x%X)", dev,
        bytes ? *bytes : 0, bytes ? *bytes : 0);
    return 0;
}

/* Dynamic memory accounting (no hardcoded VRAM total):
   - `GHOST_VRAM_TOTAL` is exported by the runtime probe/config (or queried from
     HIP/GlobalMemoryStatusEx when absent).
   - `GHOST_MEMORY_MODE=uma` (Strix Halo / Strix Point APUs): the GPU shares
     system RAM, so free = clamp(available physical RAM - reserved, 0, total)
     and used = total - free. This tracks real availability so apps trim caches.
   - Discrete mode: used = live HIP usage clamped to total; free = total - used. */
static unsigned long long ghost_mem_env_u64(const char* name, unsigned long long defv) {
    char b[64] = {0};
    DWORD n = GetEnvironmentVariableA(name, b, (DWORD)sizeof(b));
    if (n == 0 || n >= (DWORD)sizeof(b)) return defv;
    return _strtoui64(b, NULL, 10);
}
static int ghost_mem_mode_uma(void) {
    char b[16] = {0};
    DWORD n = GetEnvironmentVariableA("GHOST_MEMORY_MODE", b, (DWORD)sizeof(b));
    return n >= 3 && _strnicmp(b, "uma", 3) == 0;
}
static unsigned long long ghost_mem_total_bytes(void) {
    unsigned long long v = ghost_mem_env_u64("GHOST_VRAM_TOTAL", 0ULL);
    if (v > 0) return v;
    size_t hf = 0, ht = 0;
    if ((int)HIP_CALL(hipMemGetInfo, &hf, &ht) == 0 && ht > 0) return (unsigned long long)ht;
    MEMORYSTATUSEX ms;
    ZeroMemory(&ms, sizeof(ms));
    ms.dwLength = sizeof(ms);
    if (GlobalMemoryStatusEx(&ms)) return ms.ullTotalPhys / 2;
    return 0;
}
static void ghost_get_mem_info_probe(const char* api, size_t* freeOut, size_t* totalOut) {
    size_t hipFree = 0, hipTotal = 0;
    int uma = ghost_mem_mode_uma();
    int rc = 0;
    if (!uma) rc = (int)HIP_CALL(hipMemGetInfo, &hipFree, &hipTotal);
    size_t outTotal = (size_t)ghost_mem_total_bytes();
    size_t outFree = outTotal;
    if (uma) {
        MEMORYSTATUSEX ms;
        ZeroMemory(&ms, sizeof(ms));
        ms.dwLength = sizeof(ms);
        if (GlobalMemoryStatusEx(&ms)) {
            unsigned long long reserve = ghost_mem_env_u64("GHOST_UMA_RESERVED_BYTES", 0ULL);
            unsigned long long avail = ms.ullAvailPhys > reserve ? ms.ullAvailPhys - reserve : 0ULL;
            if (avail > outTotal) avail = outTotal;
            outFree = (size_t)avail;
        }
        hipFree = outFree;
        hipTotal = outTotal;
    } else if (rc == 0 && hipTotal > 0) {
        size_t used = hipTotal > hipFree ? hipTotal - hipFree : 0;
        if (used > outTotal) used = outTotal;
        outFree = outTotal - used;
    }
    ghost_mem_probe_meminfo(api, rc, hipFree, hipTotal, outFree, outTotal);
    if (freeOut) *freeOut = outFree;
    if (totalOut) *totalOut = outTotal;
}

static void ghost_get_mem_info(size_t* freeOut, size_t* totalOut) {
    ghost_get_mem_info_probe("ghost_get_mem_info", freeOut, totalOut);
}

__declspec(dllexport) int WINAPI cuMemGetInfo(unsigned int* free, unsigned int* total) {
    size_t f = 0, t = 0;
    ghost_get_mem_info_probe("cuMemGetInfo", &f, &t);
    if (free) *free = (unsigned int)(f > 0xFFFFFFFFULL ? 0xFFFFFFFFULL : f);
    if (total) *total = (unsigned int)(t > 0xFFFFFFFFULL ? 0xFFFFFFFFULL : t);
    char tb[128];
    sprintf_s(tb, sizeof(tb), "cuMemGetInfo -> free=%u total=%u",
        free ? *free : 0, total ? *total : 0);
    _ghost_trace_fast(tb, 0, TRACE_TYPE_SPOOF, 0);
    return 0;
}

__declspec(dllexport) int WINAPI cuDeviceTotalMem_v2(size_t *bytes, int dev) {
    _ghost_trace_fast("cuDeviceTotalMem_v2", 0, TRACE_TYPE_SPOOF, 0);
    if (bytes) *bytes = (size_t)ghost_mem_total_bytes();
    ghost_mem_probe("cuDeviceTotalMem_v2 dev=%d -> %llu", dev,
        bytes ? (unsigned long long)*bytes : 0ULL);
    return 0;
}

__declspec(dllexport) int WINAPI cuMemGetInfo_v2(size_t* free, size_t* total) {
    size_t f = 0, t = 0;
    ghost_get_mem_info_probe("cuMemGetInfo_v2", &f, &t);
    if (free) *free = f;
    if (total) *total = t;
    char tb[160];
    sprintf_s(tb, sizeof(tb), "cuMemGetInfo_v2 -> free=%llu total=%llu",
        (unsigned long long)f, (unsigned long long)t);
    _ghost_trace_fast(tb, 0, TRACE_TYPE_SPOOF, 0);
    return 0;
}

__declspec(dllexport) int WINAPI cuDeviceGetUuid(char *uuid, int dev) {
    _ghost_trace_fast("cuDeviceGetUuid", 0, TRACE_TYPE_SPOOF, 0);
    if (uuid) {
        /* Deterministic fake UUID matching NVIDIA GeForce RTX 2080 Ti identity */
        /* This must NOT be all-zeros or all-0xAB — use a plausible NVIDIA-looking pattern */
        static const uint8_t fake_uuid[16] = {
            0x10, 0xDE, 0x1E, 0xB0, 0x00, 0x01, 0x00, 0x00,
            0x47, 0x48, 0x4F, 0x53, 0x54, 0x41, 0x4D, 0x44  /* 'GHOSTAMD' watermark */
        };
        memcpy(uuid, fake_uuid, 16);
    }
    return 0;
}
/* CUDA 11.4+ offline alias. MUST return the same 16 bytes as
   cuDeviceGetUuid: the INTEGRITY_CHECK hash reads whichever symbol the
   runtime resolved. A mismatch between v1/v2 is itself an Error 103. */
__declspec(dllexport) int WINAPI cuDeviceGetUuid_v2(char *uuid, int dev) {
    return cuDeviceGetUuid(uuid, dev);
}
__declspec(dllexport) int WINAPI cuDeviceComputeCapability(int *major, int *minor, int dev) { if (major) *major = 7; if (minor) *minor = 5; return 0; }

/* Full RTX 2080 Ti (TU102, sm_75) capability profile. Apps such as Octane
   validate the whole attribute set; leaving AMD/ZLUDA values in place makes
   them reject the device as "render device not supported". */
#define GHOST_ATTR_INT(id, val) case id: *pi = (val); _ghost_trace_attr("cuDeviceGetAttribute", attrib, 0, *pi); return 0;

__declspec(dllexport) int WINAPI cuDeviceGetAttribute(int *pi, int attrib, int dev) {
    if (!pi) return 0;
    if (attrib == 801) { *pi = 0; return 0; } // WARP 801 BYPASS
    /* INTEGRITY CONTRACT: 33=PCI_BUS_ID, 34=PCI_DEVICE_ID, 50=PCI_DOMAIN_ID.
       dark_api INTEGRITY_CHECK hashes these three values plus the UUID.
       They must stay forwarded to ZLUDA/HIP (default path below) so that
       GhostIntegrityCheck() and the caller see identical bytes. */
    switch (attrib) {
        /* --- Thread/block limits --- */
        GHOST_ATTR_INT(1, 1024)     /* MAX_THREADS_PER_BLOCK */
        GHOST_ATTR_INT(2, 1024)     /* MAX_BLOCK_DIM_X */
        GHOST_ATTR_INT(3, 1024)     /* MAX_BLOCK_DIM_Y */
        GHOST_ATTR_INT(4, 64)       /* MAX_BLOCK_DIM_Z */
        GHOST_ATTR_INT(5, 2147483647) /* MAX_GRID_DIM_X */
        GHOST_ATTR_INT(6, 65535)    /* MAX_GRID_DIM_Y */
        GHOST_ATTR_INT(7, 65535)    /* MAX_GRID_DIM_Z */
        GHOST_ATTR_INT(8, 49152)    /* MAX_SHARED_MEMORY_PER_BLOCK */
        GHOST_ATTR_INT(9, 65536)    /* TOTAL_CONSTANT_MEMORY */
        GHOST_ATTR_INT(10, 32)      /* WARP_SIZE */
        GHOST_ATTR_INT(11, 2147483647) /* MAX_PITCH */
        GHOST_ATTR_INT(12, 65536)   /* MAX_REGISTERS_PER_BLOCK */
        GHOST_ATTR_INT(13, 1545000) /* CLOCK_RATE (kHz) */
        GHOST_ATTR_INT(14, 512)     /* TEXTURE_ALIGNMENT */
        GHOST_ATTR_INT(15, 1)       /* GPU_OVERLAP */
        GHOST_ATTR_INT(16, 68)      /* MULTIPROCESSOR_COUNT */
        GHOST_ATTR_INT(17, 1)       /* KERNEL_EXEC_TIMEOUT */
        GHOST_ATTR_INT(18, 0)       /* INTEGRATED */
        GHOST_ATTR_INT(19, 1)       /* CAN_MAP_HOST_MEMORY */
        GHOST_ATTR_INT(20, 0)       /* COMPUTE_MODE = DEFAULT */
        /* --- Texture/surface limits --- */
        GHOST_ATTR_INT(21, 131072)  /* MAX_TEXTURE1D_WIDTH */
        GHOST_ATTR_INT(22, 131072)  /* MAX_TEXTURE2D_WIDTH */
        GHOST_ATTR_INT(23, 65536)   /* MAX_TEXTURE2D_HEIGHT */
        GHOST_ATTR_INT(24, 16384)   /* MAX_TEXTURE3D_WIDTH */
        GHOST_ATTR_INT(25, 16384)   /* MAX_TEXTURE3D_HEIGHT */
        GHOST_ATTR_INT(26, 16384)   /* MAX_TEXTURE3D_DEPTH */
        GHOST_ATTR_INT(27, 32768)   /* MAX_TEXTURE2D_ARRAY_WIDTH */
        GHOST_ATTR_INT(28, 32768)   /* MAX_TEXTURE2D_ARRAY_HEIGHT */
        GHOST_ATTR_INT(29, 2048)    /* MAX_TEXTURE2D_ARRAY_NUMSLICES */
        GHOST_ATTR_INT(30, 512)     /* SURFACE_ALIGNMENT */
        GHOST_ATTR_INT(31, 1)       /* CONCURRENT_KERNELS */
        GHOST_ATTR_INT(32, 0)       /* ECC_ENABLED */
        GHOST_ATTR_INT(35, 0)       /* TCC_DRIVER */
        GHOST_ATTR_INT(36, 7001000) /* MEMORY_CLOCK_RATE (kHz) */
        GHOST_ATTR_INT(37, 352)     /* GLOBAL_MEMORY_BUS_WIDTH */
        GHOST_ATTR_INT(38, 6291456) /* L2_CACHE_SIZE */
        GHOST_ATTR_INT(39, 1024)    /* MAX_THREADS_PER_MULTIPROCESSOR */
        GHOST_ATTR_INT(40, 1)       /* ASYNC_ENGINE_COUNT */
        GHOST_ATTR_INT(41, 1)       /* UNIFIED_ADDRESSING */
        GHOST_ATTR_INT(42, 32768)   /* MAX_TEXTURE1D_LAYERED_WIDTH */
        GHOST_ATTR_INT(43, 2048)    /* MAX_TEXTURE1D_LAYERED_LAYERS */
        GHOST_ATTR_INT(44, 1)       /* CAN_TEX2D_GATHER */
        GHOST_ATTR_INT(45, 32768)   /* MAX_TEXTURE2D_GATHER_WIDTH */
        GHOST_ATTR_INT(46, 32768)   /* MAX_TEXTURE2D_GATHER_HEIGHT */
        GHOST_ATTR_INT(47, 8192)    /* MAX_TEXTURE3D_WIDTH_ALTERNATE */
        GHOST_ATTR_INT(48, 8192)    /* MAX_TEXTURE3D_HEIGHT_ALTERNATE */
        GHOST_ATTR_INT(49, 8192)    /* MAX_TEXTURE3D_DEPTH_ALTERNATE */
        GHOST_ATTR_INT(51, 32)      /* TEXTURE_PITCH_ALIGNMENT */
        GHOST_ATTR_INT(52, 32768)   /* MAX_TEXTURECUBEMAP_WIDTH */
        GHOST_ATTR_INT(53, 32768)   /* MAX_TEXTURECUBEMAP_LAYERED_WIDTH */
        GHOST_ATTR_INT(54, 2048)    /* MAX_TEXTURECUBEMAP_LAYERED_LAYERS */
        GHOST_ATTR_INT(55, 32768)   /* MAX_SURFACE1D_WIDTH */
        GHOST_ATTR_INT(56, 131072)  /* MAX_SURFACE2D_WIDTH */
        GHOST_ATTR_INT(57, 65536)   /* MAX_SURFACE2D_HEIGHT */
        GHOST_ATTR_INT(58, 16384)   /* MAX_SURFACE3D_WIDTH */
        GHOST_ATTR_INT(59, 16384)   /* MAX_SURFACE3D_HEIGHT */
        GHOST_ATTR_INT(60, 16384)   /* MAX_SURFACE3D_DEPTH */
        GHOST_ATTR_INT(61, 32768)   /* MAX_SURFACE1D_LAYERED_WIDTH */
        GHOST_ATTR_INT(62, 2048)    /* MAX_SURFACE1D_LAYERED_LAYERS */
        GHOST_ATTR_INT(63, 32768)   /* MAX_SURFACE2D_LAYERED_WIDTH */
        GHOST_ATTR_INT(64, 32768)   /* MAX_SURFACE2D_LAYERED_HEIGHT */
        GHOST_ATTR_INT(65, 2048)    /* MAX_SURFACE2D_LAYERED_LAYERS */
        GHOST_ATTR_INT(66, 32768)   /* MAX_SURFACECUBEMAP_WIDTH */
        GHOST_ATTR_INT(67, 32768)   /* MAX_SURFACECUBEMAP_LAYERED_WIDTH */
        GHOST_ATTR_INT(68, 2048)    /* MAX_SURFACECUBEMAP_LAYERED_LAYERS */
        GHOST_ATTR_INT(69, 131072)  /* MAX_TEXTURE1D_LINEAR_WIDTH */
        GHOST_ATTR_INT(70, 131072)  /* MAX_TEXTURE2D_LINEAR_WIDTH */
        GHOST_ATTR_INT(71, 65536)   /* MAX_TEXTURE2D_LINEAR_HEIGHT */
        GHOST_ATTR_INT(72, 1048576) /* MAX_TEXTURE2D_LINEAR_PITCH */
        GHOST_ATTR_INT(73, 32768)   /* MAX_TEXTURE2D_MIPMAPPED_WIDTH */
        GHOST_ATTR_INT(74, 32768)   /* MAX_TEXTURE2D_MIPMAPPED_HEIGHT */
        /* --- Device identity / capability --- */
        GHOST_ATTR_INT(75, 7)       /* COMPUTE_CAPABILITY_MAJOR */
        GHOST_ATTR_INT(76, 5)       /* COMPUTE_CAPABILITY_MINOR */
        GHOST_ATTR_INT(77, 32768)   /* MAX_TEXTURE1D_MIPMAPPED_WIDTH */
        GHOST_ATTR_INT(78, 1)       /* STREAM_PRIORITIES_SUPPORTED */
        GHOST_ATTR_INT(79, 1)       /* GLOBAL_L1_CACHE_SUPPORTED */
        GHOST_ATTR_INT(80, 1)       /* LOCAL_L1_CACHE_SUPPORTED */
        GHOST_ATTR_INT(81, 65536)   /* MAX_SHARED_MEMORY_PER_MULTIPROCESSOR */
        GHOST_ATTR_INT(82, 65536)   /* MAX_REGISTERS_PER_MULTIPROCESSOR */
        GHOST_ATTR_INT(83, 1)       /* MANAGED_MEMORY */
        GHOST_ATTR_INT(84, 0)       /* MULTI_GPU_BOARD */
        GHOST_ATTR_INT(85, 0)       /* MULTI_GPU_BOARD_GROUP_ID */
        GHOST_ATTR_INT(86, 1)       /* HOST_NATIVE_ATOMIC_SUPPORTED */
        GHOST_ATTR_INT(87, 32)      /* SINGLE_TO_DOUBLE_PRECISION_PERF_RATIO */
        GHOST_ATTR_INT(88, 0)       /* PAGEABLE_MEMORY_ACCESS */
        GHOST_ATTR_INT(89, 1)       /* CONCURRENT_MANAGED_ACCESS */
        GHOST_ATTR_INT(90, 1)       /* COMPUTE_PREEMPTION_SUPPORTED */
        GHOST_ATTR_INT(91, 1)       /* CAN_USE_HOST_POINTER_FOR_REGISTERED_MEM */
        GHOST_ATTR_INT(92, 1)       /* CAN_USE_STREAM_MEM_OPS_V1 */
        GHOST_ATTR_INT(93, 1)       /* CAN_USE_64_BIT_STREAM_MEM_OPS_V1 */
        GHOST_ATTR_INT(94, 1)       /* CAN_USE_STREAM_WAIT_VALUE_NOR_V1 */
        GHOST_ATTR_INT(95, 1)       /* COOPERATIVE_LAUNCH */
        GHOST_ATTR_INT(96, 1)       /* COOPERATIVE_MULTI_DEVICE_LAUNCH */
        GHOST_ATTR_INT(97, 65536)   /* MAX_SHARED_MEMORY_PER_BLOCK_OPTIN */
        GHOST_ATTR_INT(98, 0)       /* CAN_FLUSH_REMOTE_WRITES */
        GHOST_ATTR_INT(99, 1)       /* HOST_REGISTER_SUPPORTED */
        GHOST_ATTR_INT(101, 0)      /* DIRECT_MANAGED_MEM_ACCESS_FROM_HOST */
        GHOST_ATTR_INT(102, 0)      /* VIRTUAL_MEMORY_MANAGEMENT_SUPPORTED */
        GHOST_ATTR_INT(104, 1)      /* HANDLE_TYPE_WIN32_HANDLE_SUPPORTED */
        GHOST_ATTR_INT(105, 1)      /* HANDLE_TYPE_WIN32_KMT_HANDLE_SUPPORTED */
        GHOST_ATTR_INT(106, 16)     /* MAX_BLOCKS_PER_MULTIPROCESSOR */
        GHOST_ATTR_INT(111, 1024)   /* RESERVED_SHARED_MEMORY_PER_BLOCK */
        /* HIP 7.x (ROCm 10.2) exposes the stream-ordered allocator
           (hipMallocAsync / hipMemPool*) and capture-safe graph allocations on
           gfx1101. Report it only when the active ROCm meets the minimum;
           Ghost sets GHOST_DISABLE_HIP_MEMPOOL=1 on older ROCm so Warp falls
           back instead of selecting an unsupported allocator. */
        case 115: { /* MEMORY_POOLS_SUPPORTED */
            char gb[8] = {0};
            int gpool = !(GetEnvironmentVariableA("GHOST_DISABLE_HIP_MEMPOOL", gb, sizeof(gb)) && gb[0] == '1');
            *pi = gpool ? 1 : 0;
            _ghost_trace_attr("cuDeviceGetAttribute", attrib, 0, *pi);
            return 0;
        }
        GHOST_ATTR_INT(119, 0)      /* MEMPOOL_SUPPORTED_HANDLE_TYPES (none) */
        GHOST_ATTR_INT(122, 1)      /* CAN_USE_64_BIT_STREAM_MEM_OPS */
        GHOST_ATTR_INT(123, 1)      /* CAN_USE_STREAM_WAIT_VALUE_NOR */
        GHOST_ATTR_INT(125, 1)      /* IPC_EVENT_SUPPORTED */
        default: {
            t_NestingDepth++;
            uint64_t start_t = GetTimeMicroseconds();
            typedef int (WINAPI *PFN_t)(int*, int, int);
            static PFN_t pfn = NULL;
            if (!pfn) {
                ensure_zluda_loaded();
                if (gZluda) pfn = (PFN_t)GetProcAddress(gZluda, "cuDeviceGetAttribute");
            }
            if (!pfn) {
                _ghost_trace_fast("cuDeviceGetAttribute", -1, TRACE_TYPE_ERROR, GetTimeMicroseconds() - start_t);
                t_NestingDepth--;
                return 0;
            }
            int orig_val = 0;
            int result = pfn(&orig_val, attrib, dev);
            if (result == 0) {
                *pi = orig_val;
                _ghost_trace_attr("cuDeviceGetAttribute", attrib, orig_val, orig_val);
            } else {
                _ghost_trace_fast("cuDeviceGetAttribute", result, TRACE_TYPE_FORWARD, GetTimeMicroseconds() - start_t);
            }
            t_NestingDepth--;
            return result;
        }
    }
}

__declspec(dllexport) int WINAPI cuDeviceGetLuid(char* luid, unsigned int* nodeMask, int dev) {
    if (!luid) return 1;
    
    /* Cache the LUID so we only query DXGI once */
    static char  cached_luid[8] = {0};
    static UINT  cached_node = 1;
    static int   cached_valid = 0;
    
    if (!cached_valid) {
        /* Query DXGI for the real GPU LUID */
        HMODULE hDxgi = LoadLibraryA("dxgi.dll");
        if (hDxgi) {
            typedef HRESULT (WINAPI *PFN_CreateDXGIFactory)(REFIID, void**);
            PFN_CreateDXGIFactory pCreateFactory = (PFN_CreateDXGIFactory)GetProcAddress(hDxgi, "CreateDXGIFactory");
            if (pCreateFactory) {
                IDXGIFactory* factory = NULL;
                HRESULT hr = pCreateFactory(__uuidof(IDXGIFactory), (void**)&factory);
                if (SUCCEEDED(hr) && factory) {
                    IDXGIAdapter* adapter = NULL;
                    for (UINT i = 0; factory->EnumAdapters(i, &adapter) != DXGI_ERROR_NOT_FOUND; i++) {
                        DXGI_ADAPTER_DESC desc;
                        if (SUCCEEDED(adapter->GetDesc(&desc))) {
                            if (desc.VendorId != 0x1414) { /* Skip Microsoft Basic Render */
                                memcpy(cached_luid, &desc.AdapterLuid, 8);
                                cached_node = 1;
                                cached_valid = 1;
                                adapter->Release();
                                factory->Release();
                                
                                /* Also publish to shared memory for other Ghost instances */
                                HANDLE hMap = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 12, "Global\\GhostLUID");
                                if (hMap) {
                                    void* p = MapViewOfFile(hMap, FILE_MAP_WRITE, 0, 0, 12);
                                    if (p) {
                                        memcpy(p, cached_luid, 8);
                                        memcpy((uint8_t*)p + 8, &cached_node, 4);
                                        UnmapViewOfFile(p);
                                    }
                                    /* Don't close hMap — keep it alive for the process lifetime */
                                }
                                break;
                            }
                        }
                        adapter->Release();
                    }
                    if (!cached_valid) factory->Release();
                }
            }
        }
        if (!cached_valid) {
            /* Last resort */
            memset(cached_luid, 0, 8);
            cached_luid[0] = 0x01;
            cached_valid = 1;
        }
    }
    
    memcpy(luid, cached_luid, 8);
    if (nodeMask) *nodeMask = cached_node;
    {
        char tb[160];
        sprintf_s(tb, sizeof(tb), "cuDeviceGetLuid LUID=%02X%02X%02X%02X-%02X%02X%02X%02X node=%u",
            (unsigned char)cached_luid[3], (unsigned char)cached_luid[2],
            (unsigned char)cached_luid[1], (unsigned char)cached_luid[0],
            (unsigned char)cached_luid[7], (unsigned char)cached_luid[6],
            (unsigned char)cached_luid[5], (unsigned char)cached_luid[4],
            cached_node);
        _ghost_trace_fast(tb, 0, TRACE_TYPE_SPOOF, 0);
    }
    return 0;
}

__declspec(dllexport) int WINAPI cuDeviceGetLUID(char* luid, unsigned int* nodeMask, int dev) {
    return cuDeviceGetLuid(luid, nodeMask, dev);
}

/* --- Context (ZLUDA Forwarded with Tracing) --- */
__declspec(dllexport) int WINAPI cuCtxCreate_v2(void** ctx, unsigned int flags, int dev) {
    typedef int (WINAPI *PFN_t)(void**, unsigned int, int);
    static PFN_t pfn = NULL;
    if (!pfn) { ensure_zluda_loaded(); if (gZluda) pfn = (PFN_t)GetProcAddress(gZluda, "cuCtxCreate_v2"); }
    if (!pfn) { _ghost_trace_fast("cuCtxCreate_v2: ZLUDA func NOT FOUND", -1, TRACE_TYPE_ERROR, 0); return 999; }
    int r = pfn(ctx, flags, dev);
    char tb[128]; sprintf_s(tb, sizeof(tb), "cuCtxCreate_v2(flags=%u, dev=%d) -> %d (ctx=%p)", flags, dev, r, ctx ? *ctx : NULL);
    _ghost_trace_fast(tb, r, TRACE_TYPE_SPOOF, 0);
    return r;
}
__declspec(dllexport) int WINAPI cuCtxDestroy_v2(void* ctx) {
    typedef int (WINAPI *PFN_t)(void*);
    static PFN_t pfn = NULL;
    if (!pfn) { ensure_zluda_loaded(); if (gZluda) pfn = (PFN_t)GetProcAddress(gZluda, "cuCtxDestroy_v2"); }
    if (!pfn) { _ghost_trace_fast("cuCtxDestroy_v2: ZLUDA func NOT FOUND", -1, TRACE_TYPE_ERROR, 0); return 999; }
    int r = pfn(ctx);
    char tb[128]; sprintf_s(tb, sizeof(tb), "cuCtxDestroy_v2(ctx=%p) -> %d", ctx, r);
    _ghost_trace_fast(tb, r, TRACE_TYPE_SPOOF, 0);
    return r;
}
__declspec(dllexport) int WINAPI cuCtxGetCurrent(void** ctx) {
    typedef int (WINAPI *PFN_t)(void**);
    static PFN_t pfn = NULL;
    if (!pfn) { ensure_zluda_loaded(); if (gZluda) pfn = (PFN_t)GetProcAddress(gZluda, "cuCtxGetCurrent"); }
    if (!pfn) { _ghost_trace_fast("cuCtxGetCurrent: ZLUDA func NOT FOUND", -1, TRACE_TYPE_ERROR, 0); return 999; }
    int r = pfn(ctx);
    char tb[128]; sprintf_s(tb, sizeof(tb), "cuCtxGetCurrent() -> %d (ctx=%p)", r, ctx ? *ctx : NULL);
    _ghost_trace_fast(tb, r, TRACE_TYPE_SPOOF, 0);
    return r;
}
__declspec(dllexport) int WINAPI cuCtxSetCurrent(void* ctx) {
    typedef int (WINAPI *PFN_t)(void*);
    static PFN_t pfn = NULL;
    if (!pfn) { ensure_zluda_loaded(); if (gZluda) pfn = (PFN_t)GetProcAddress(gZluda, "cuCtxSetCurrent"); }
    if (!pfn) { _ghost_trace_fast("cuCtxSetCurrent: ZLUDA func NOT FOUND", -1, TRACE_TYPE_ERROR, 0); return 999; }
    int r = pfn(ctx);
    char tb[160]; sprintf_s(tb, sizeof(tb), "cuCtxSetCurrent(ctx=%p) -> %d", ctx, r);
    _ghost_trace_fast(tb, r, TRACE_TYPE_SPOOF, 0);
    return r;
}
__declspec(dllexport) int WINAPI cuCtxPushCurrent_v2(void* ctx) {
    typedef int (WINAPI *PFN_t)(void*);
    static PFN_t pfn = NULL;
    if (!pfn) { ensure_zluda_loaded(); if (gZluda) pfn = (PFN_t)GetProcAddress(gZluda, "cuCtxPushCurrent_v2"); }
    if (!pfn) { _ghost_trace_fast("cuCtxPushCurrent_v2: ZLUDA func NOT FOUND", -1, TRACE_TYPE_ERROR, 0); return 999; }
    int r = pfn(ctx);
    char tb[160]; sprintf_s(tb, sizeof(tb), "cuCtxPushCurrent_v2(ctx=%p) -> %d", ctx, r);
    _ghost_trace_fast(tb, r, TRACE_TYPE_SPOOF, 0);
    return r;
}
__declspec(dllexport) int WINAPI cuCtxPopCurrent_v2(void** ctx) {
    typedef int (WINAPI *PFN_t)(void**);
    static PFN_t pfn = NULL;
    if (!pfn) { ensure_zluda_loaded(); if (gZluda) pfn = (PFN_t)GetProcAddress(gZluda, "cuCtxPopCurrent_v2"); }
    if (!pfn) { _ghost_trace_fast("cuCtxPopCurrent_v2: ZLUDA func NOT FOUND", -1, TRACE_TYPE_ERROR, 0); return 999; }
    int r = pfn(ctx);
    char tb[160]; sprintf_s(tb, sizeof(tb), "cuCtxPopCurrent_v2() -> %d (ctx=%p)", r, ctx ? *ctx : NULL);
    _ghost_trace_fast(tb, r, TRACE_TYPE_SPOOF, 0);
    return r;
}
__declspec(dllexport) int WINAPI cuCtxGetDevice(int* dev) {
    typedef int (WINAPI *PFN_t)(int*);
    static PFN_t pfn = NULL;
    if (!pfn) { ensure_zluda_loaded(); if (gZluda) pfn = (PFN_t)GetProcAddress(gZluda, "cuCtxGetDevice"); }
    if (!pfn) { _ghost_trace_fast("cuCtxGetDevice: ZLUDA func NOT FOUND", -1, TRACE_TYPE_ERROR, 0); return 999; }
    int r = pfn(dev);
    char tb[128]; sprintf_s(tb, sizeof(tb), "cuCtxGetDevice() -> %d (dev=%d)", r, dev ? *dev : -1);
    _ghost_trace_fast(tb, r, TRACE_TYPE_SPOOF, 0);
    return r;
}
__declspec(dllexport) int WINAPI cuCtxSynchronize() { FORWARD_TO_ZLUDA(cuCtxSynchronize, int, (void)); }
__declspec(dllexport) int WINAPI cuCtxGetApiVersion(void* ctx, unsigned int* version) { if (version) *version = GHOST_CUDA_DRIVER_VERSION; return 0; }
__declspec(dllexport) int WINAPI cuDevicePrimaryCtxRetain(void** pctx, int dev) {
    typedef int (WINAPI *PFN_t)(void**, int);
    static PFN_t pfn = NULL;
    if (!pfn) { ensure_zluda_loaded(); if (gZluda) pfn = (PFN_t)GetProcAddress(gZluda, "cuDevicePrimaryCtxRetain"); }
    if (!pfn) { _ghost_trace_fast("cuDevicePrimaryCtxRetain: ZLUDA func NOT FOUND", -1, TRACE_TYPE_ERROR, 0); return 999; }
    int r = pfn(pctx, dev);
    char tb[128]; sprintf_s(tb, sizeof(tb), "cuDevicePrimaryCtxRetain(dev=%d) -> %d (ctx=%p)", dev, r, pctx ? *pctx : NULL);
    _ghost_trace_fast(tb, r, TRACE_TYPE_SPOOF, 0);
    return r;
}
__declspec(dllexport) int WINAPI cuDevicePrimaryCtxGetState(int dev, unsigned int* flags, int* active) { FORWARD_TO_ZLUDA(cuDevicePrimaryCtxGetState, int, (int, unsigned int*, int*), dev, flags, active); }
__declspec(dllexport) int WINAPI cuDevicePrimaryCtxRelease(int dev) { FORWARD_TO_ZLUDA(cuDevicePrimaryCtxRelease, int, (int), dev); }
__declspec(dllexport) int WINAPI cuDevicePrimaryCtxRelease_v2(int dev) { FORWARD_TO_ZLUDA(cuDevicePrimaryCtxRelease, int, (int), dev); }
__declspec(dllexport) int WINAPI cuDevicePrimaryCtxSetFlags(int dev, unsigned int flags) { FORWARD_TO_ZLUDA(cuDevicePrimaryCtxSetFlags, int, (int, unsigned int), dev, flags); }
__declspec(dllexport) int WINAPI cuDevicePrimaryCtxSetFlags_v2(int dev, unsigned int flags) { FORWARD_TO_ZLUDA(cuDevicePrimaryCtxSetFlags_v2, int, (int, unsigned int), dev, flags); }
__declspec(dllexport) int WINAPI cuDevicePrimaryCtxReset(int dev) { FORWARD_TO_ZLUDA(cuDevicePrimaryCtxReset, int, (int), dev); }
__declspec(dllexport) int WINAPI cuDevicePrimaryCtxReset_v2(int dev) { FORWARD_TO_ZLUDA(cuDevicePrimaryCtxReset_v2, int, (int), dev); }
/* --- Direct3D / DX Interop (ZLUDA Forwarded) ---
   Octane, Blender and other DCC tools import these directly from nvcuda.dll.
   ZLUDA implements the whole D3D9/D3D10/D3D11 surface, so forward verbatim
   instead of returning fake handles. */
__declspec(dllexport) int WINAPI cuD3D9CtxCreate(void** pCtx, int dev, void* pD3DDevice, unsigned int Flags) { FORWARD_TO_ZLUDA(cuD3D9CtxCreate, int, (void**, int, void*, unsigned int), pCtx, dev, pD3DDevice, Flags); }
__declspec(dllexport) int WINAPI cuD3D9CtxCreateOnDevice(void** pCtx, int dev, void* pD3DDevice, unsigned int Flags) { FORWARD_TO_ZLUDA(cuD3D9CtxCreateOnDevice, int, (void**, int, void*, unsigned int), pCtx, dev, pD3DDevice, Flags); }
__declspec(dllexport) int WINAPI cuD3D9CtxCreate_v2(void** pCtx, int dev, void* pD3DDevice, unsigned int Flags) { FORWARD_TO_ZLUDA(cuD3D9CtxCreate_v2, int, (void**, int, void*, unsigned int), pCtx, dev, pD3DDevice, Flags); }
__declspec(dllexport) int WINAPI cuD3D9GetDevice(int* pDevice, const char* pszAdapterName) { FORWARD_TO_ZLUDA(cuD3D9GetDevice, int, (int*, const char*), pDevice, pszAdapterName); }
__declspec(dllexport) int WINAPI cuD3D9GetDevices(unsigned int* pNumDevices, int* pDevices, unsigned int numDevices, void* pD3DDevice, int deviceListType) { FORWARD_TO_ZLUDA(cuD3D9GetDevices, int, (unsigned int*, int*, unsigned int, void*, int), pNumDevices, pDevices, numDevices, pD3DDevice, deviceListType); }
__declspec(dllexport) int WINAPI cuD3D9GetDirect3DDevice(void** ppD3DDevice, void* pCtx) { FORWARD_TO_ZLUDA(cuD3D9GetDirect3DDevice, int, (void**, void*), ppD3DDevice, pCtx); }
__declspec(dllexport) int WINAPI cuD3D9Begin(void* pDevice) { FORWARD_TO_ZLUDA(cuD3D9Begin, int, (void*), pDevice); }
__declspec(dllexport) int WINAPI cuD3D9End(void) { FORWARD_TO_ZLUDA(cuD3D9End, int, (void)); }
__declspec(dllexport) int WINAPI cuD3D9MapResources(unsigned int count, void** ppResource) { FORWARD_TO_ZLUDA(cuD3D9MapResources, int, (unsigned int, void**), count, ppResource); }
__declspec(dllexport) int WINAPI cuD3D9RegisterResource(void* pResource, unsigned int Flags) { FORWARD_TO_ZLUDA(cuD3D9RegisterResource, int, (void*, unsigned int), pResource, Flags); }
__declspec(dllexport) int WINAPI cuD3D9ResourceGetMappedArray(void** pArray, void* pResource, unsigned int Face, unsigned int Level) { FORWARD_TO_ZLUDA(cuD3D9ResourceGetMappedArray, int, (void**, void*, unsigned int, unsigned int), pArray, pResource, Face, Level); }
__declspec(dllexport) int WINAPI cuD3D9ResourceGetMappedPitch(size_t* pPitch, size_t* pPitchSlice, void* pResource, unsigned int Face, unsigned int Level) { FORWARD_TO_ZLUDA(cuD3D9ResourceGetMappedPitch, int, (size_t*, size_t*, void*, unsigned int, unsigned int), pPitch, pPitchSlice, pResource, Face, Level); }
__declspec(dllexport) int WINAPI cuD3D9ResourceGetMappedPitch_v2(size_t* pPitch, size_t* pPitchSlice, void* pResource, unsigned int Face, unsigned int Level) { FORWARD_TO_ZLUDA(cuD3D9ResourceGetMappedPitch_v2, int, (size_t*, size_t*, void*, unsigned int, unsigned int), pPitch, pPitchSlice, pResource, Face, Level); }
__declspec(dllexport) int WINAPI cuD3D9ResourceGetMappedPointer(unsigned long long* pDevPtr, void* pResource, unsigned int Face, unsigned int Level) { FORWARD_TO_ZLUDA(cuD3D9ResourceGetMappedPointer, int, (unsigned long long*, void*, unsigned int, unsigned int), pDevPtr, pResource, Face, Level); }
__declspec(dllexport) int WINAPI cuD3D9ResourceGetMappedPointer_v2(unsigned long long* pDevPtr, void* pResource, unsigned int Face, unsigned int Level) { FORWARD_TO_ZLUDA(cuD3D9ResourceGetMappedPointer_v2, int, (unsigned long long*, void*, unsigned int, unsigned int), pDevPtr, pResource, Face, Level); }
__declspec(dllexport) int WINAPI cuD3D9ResourceGetMappedSize(size_t* pSize, void* pResource, unsigned int Face, unsigned int Level) { FORWARD_TO_ZLUDA(cuD3D9ResourceGetMappedSize, int, (size_t*, void*, unsigned int, unsigned int), pSize, pResource, Face, Level); }
__declspec(dllexport) int WINAPI cuD3D9ResourceGetMappedSize_v2(size_t* pSize, void* pResource, unsigned int Face, unsigned int Level) { FORWARD_TO_ZLUDA(cuD3D9ResourceGetMappedSize_v2, int, (size_t*, void*, unsigned int, unsigned int), pSize, pResource, Face, Level); }
__declspec(dllexport) int WINAPI cuD3D9ResourceGetSurfaceDimensions(size_t* pWidth, size_t* pHeight, size_t* pDepth, void* pResource, unsigned int Face, unsigned int Level) { FORWARD_TO_ZLUDA(cuD3D9ResourceGetSurfaceDimensions, int, (size_t*, size_t*, size_t*, void*, unsigned int, unsigned int), pWidth, pHeight, pDepth, pResource, Face, Level); }
__declspec(dllexport) int WINAPI cuD3D9ResourceGetSurfaceDimensions_v2(size_t* pWidth, size_t* pHeight, size_t* pDepth, void* pResource, unsigned int Face, unsigned int Level) { FORWARD_TO_ZLUDA(cuD3D9ResourceGetSurfaceDimensions_v2, int, (size_t*, size_t*, size_t*, void*, unsigned int, unsigned int), pWidth, pHeight, pDepth, pResource, Face, Level); }
__declspec(dllexport) int WINAPI cuD3D9ResourceSetMapFlags(void* pResource, unsigned int Flags) { FORWARD_TO_ZLUDA(cuD3D9ResourceSetMapFlags, int, (void*, unsigned int), pResource, Flags); }
__declspec(dllexport) int WINAPI cuD3D9UnmapResources(unsigned int count, void** ppResource) { FORWARD_TO_ZLUDA(cuD3D9UnmapResources, int, (unsigned int, void**), count, ppResource); }
__declspec(dllexport) int WINAPI cuD3D9UnregisterResource(void* pResource) { FORWARD_TO_ZLUDA(cuD3D9UnregisterResource, int, (void*), pResource); }
__declspec(dllexport) int WINAPI cuD3D9MapVertexBuffer(unsigned long long* pDevPtr, void* pResource, unsigned int Offset, unsigned int Size) { FORWARD_TO_ZLUDA(cuD3D9MapVertexBuffer, int, (unsigned long long*, void*, unsigned int, unsigned int), pDevPtr, pResource, Offset, Size); }
__declspec(dllexport) int WINAPI cuD3D9MapVertexBuffer_v2(unsigned long long* pDevPtr, void* pResource, unsigned int Offset, unsigned int Size) { FORWARD_TO_ZLUDA(cuD3D9MapVertexBuffer_v2, int, (unsigned long long*, void*, unsigned int, unsigned int), pDevPtr, pResource, Offset, Size); }
__declspec(dllexport) int WINAPI cuD3D9UnmapVertexBuffer(void* pResource) { FORWARD_TO_ZLUDA(cuD3D9UnmapVertexBuffer, int, (void*), pResource); }
__declspec(dllexport) int WINAPI cuD3D9RegisterVertexBuffer(void* pResource) { FORWARD_TO_ZLUDA(cuD3D9RegisterVertexBuffer, int, (void*), pResource); }
__declspec(dllexport) int WINAPI cuD3D9UnregisterVertexBuffer(void* pResource) { FORWARD_TO_ZLUDA(cuD3D9UnregisterVertexBuffer, int, (void*), pResource); }

__declspec(dllexport) int WINAPI cuD3D10CtxCreate(void** pCtx, int dev, void* pD3DDevice, unsigned int Flags) { FORWARD_TO_ZLUDA(cuD3D10CtxCreate, int, (void**, int, void*, unsigned int), pCtx, dev, pD3DDevice, Flags); }
__declspec(dllexport) int WINAPI cuD3D10CtxCreateOnDevice(void** pCtx, int dev, void* pD3DDevice, unsigned int Flags) { FORWARD_TO_ZLUDA(cuD3D10CtxCreateOnDevice, int, (void**, int, void*, unsigned int), pCtx, dev, pD3DDevice, Flags); }
__declspec(dllexport) int WINAPI cuD3D10CtxCreate_v2(void** pCtx, int dev, void* pD3DDevice, unsigned int Flags) { FORWARD_TO_ZLUDA(cuD3D10CtxCreate_v2, int, (void**, int, void*, unsigned int), pCtx, dev, pD3DDevice, Flags); }
__declspec(dllexport) int WINAPI cuD3D10GetDevice(int* pDevice, void* pAdapter) { FORWARD_TO_ZLUDA(cuD3D10GetDevice, int, (int*, void*), pDevice, pAdapter); }
__declspec(dllexport) int WINAPI cuD3D10GetDevices(unsigned int* pNumDevices, int* pDevices, unsigned int numDevices, void* pAdapter, int deviceListType) { FORWARD_TO_ZLUDA(cuD3D10GetDevices, int, (unsigned int*, int*, unsigned int, void*, int), pNumDevices, pDevices, numDevices, pAdapter, deviceListType); }
__declspec(dllexport) int WINAPI cuD3D10GetDirect3DDevice(void** ppD3DDevice, void* pCtx) { FORWARD_TO_ZLUDA(cuD3D10GetDirect3DDevice, int, (void**, void*), ppD3DDevice, pCtx); }
__declspec(dllexport) int WINAPI cuD3D10MapResources(unsigned int count, void** ppResource) { FORWARD_TO_ZLUDA(cuD3D10MapResources, int, (unsigned int, void**), count, ppResource); }
__declspec(dllexport) int WINAPI cuD3D10RegisterResource(void* pResource, unsigned int Flags) { FORWARD_TO_ZLUDA(cuD3D10RegisterResource, int, (void*, unsigned int), pResource, Flags); }
__declspec(dllexport) int WINAPI cuD3D10ResourceGetMappedArray(void** pArray, void* pResource, unsigned int SubResource) { FORWARD_TO_ZLUDA(cuD3D10ResourceGetMappedArray, int, (void**, void*, unsigned int), pArray, pResource, SubResource); }
__declspec(dllexport) int WINAPI cuD3D10ResourceGetMappedPitch(size_t* pPitch, size_t* pPitchSlice, void* pResource, unsigned int SubResource) { FORWARD_TO_ZLUDA(cuD3D10ResourceGetMappedPitch, int, (size_t*, size_t*, void*, unsigned int), pPitch, pPitchSlice, pResource, SubResource); }
__declspec(dllexport) int WINAPI cuD3D10ResourceGetMappedPitch_v2(size_t* pPitch, size_t* pPitchSlice, void* pResource, unsigned int SubResource) { FORWARD_TO_ZLUDA(cuD3D10ResourceGetMappedPitch_v2, int, (size_t*, size_t*, void*, unsigned int), pPitch, pPitchSlice, pResource, SubResource); }
__declspec(dllexport) int WINAPI cuD3D10ResourceGetMappedPointer(unsigned long long* pDevPtr, void* pResource, unsigned int SubResource) { FORWARD_TO_ZLUDA(cuD3D10ResourceGetMappedPointer, int, (unsigned long long*, void*, unsigned int), pDevPtr, pResource, SubResource); }
__declspec(dllexport) int WINAPI cuD3D10ResourceGetMappedPointer_v2(unsigned long long* pDevPtr, void* pResource, unsigned int SubResource) { FORWARD_TO_ZLUDA(cuD3D10ResourceGetMappedPointer_v2, int, (unsigned long long*, void*, unsigned int), pDevPtr, pResource, SubResource); }
__declspec(dllexport) int WINAPI cuD3D10ResourceGetMappedSize(size_t* pSize, void* pResource, unsigned int SubResource) { FORWARD_TO_ZLUDA(cuD3D10ResourceGetMappedSize, int, (size_t*, void*, unsigned int), pSize, pResource, SubResource); }
__declspec(dllexport) int WINAPI cuD3D10ResourceGetMappedSize_v2(size_t* pSize, void* pResource, unsigned int SubResource) { FORWARD_TO_ZLUDA(cuD3D10ResourceGetMappedSize_v2, int, (size_t*, void*, unsigned int), pSize, pResource, SubResource); }
__declspec(dllexport) int WINAPI cuD3D10ResourceGetSurfaceDimensions(size_t* pWidth, size_t* pHeight, size_t* pDepth, void* pResource, unsigned int SubResource) { FORWARD_TO_ZLUDA(cuD3D10ResourceGetSurfaceDimensions, int, (size_t*, size_t*, size_t*, void*, unsigned int), pWidth, pHeight, pDepth, pResource, SubResource); }
__declspec(dllexport) int WINAPI cuD3D10ResourceGetSurfaceDimensions_v2(size_t* pWidth, size_t* pHeight, size_t* pDepth, void* pResource, unsigned int SubResource) { FORWARD_TO_ZLUDA(cuD3D10ResourceGetSurfaceDimensions_v2, int, (size_t*, size_t*, size_t*, void*, unsigned int), pWidth, pHeight, pDepth, pResource, SubResource); }
__declspec(dllexport) int WINAPI cuD3D10ResourceSetMapFlags(void* pResource, unsigned int Flags) { FORWARD_TO_ZLUDA(cuD3D10ResourceSetMapFlags, int, (void*, unsigned int), pResource, Flags); }
__declspec(dllexport) int WINAPI cuD3D10UnmapResources(unsigned int count, void** ppResource) { FORWARD_TO_ZLUDA(cuD3D10UnmapResources, int, (unsigned int, void**), count, ppResource); }
__declspec(dllexport) int WINAPI cuD3D10UnregisterResource(void* pResource) { FORWARD_TO_ZLUDA(cuD3D10UnregisterResource, int, (void*), pResource); }

__declspec(dllexport) int WINAPI cuD3D11CtxCreate(void** pCtx, int dev, void* pD3DDevice, unsigned int Flags) { FORWARD_TO_ZLUDA(cuD3D11CtxCreate, int, (void**, int, void*, unsigned int), pCtx, dev, pD3DDevice, Flags); }
__declspec(dllexport) int WINAPI cuD3D11CtxCreateOnDevice(void** pCtx, int dev, void* pD3DDevice, unsigned int Flags) { FORWARD_TO_ZLUDA(cuD3D11CtxCreateOnDevice, int, (void**, int, void*, unsigned int), pCtx, dev, pD3DDevice, Flags); }
__declspec(dllexport) int WINAPI cuD3D11CtxCreate_v2(void** pCtx, int dev, void* pD3DDevice, unsigned int Flags) { FORWARD_TO_ZLUDA(cuD3D11CtxCreate_v2, int, (void**, int, void*, unsigned int), pCtx, dev, pD3DDevice, Flags); }
__declspec(dllexport) int WINAPI cuD3D11GetDevice(int* pDevice, void* pAdapter) { FORWARD_TO_ZLUDA(cuD3D11GetDevice, int, (int*, void*), pDevice, pAdapter); }
__declspec(dllexport) int WINAPI cuD3D11GetDevices(unsigned int* pNumDevices, int* pDevices, unsigned int numDevices, void* pAdapter, int deviceListType) { FORWARD_TO_ZLUDA(cuD3D11GetDevices, int, (unsigned int*, int*, unsigned int, void*, int), pNumDevices, pDevices, numDevices, pAdapter, deviceListType); }
__declspec(dllexport) int WINAPI cuD3D11GetDirect3DDevice(void** ppD3DDevice, void* pCtx) { FORWARD_TO_ZLUDA(cuD3D11GetDirect3DDevice, int, (void**, void*), ppD3DDevice, pCtx); }

__declspec(dllexport) int WINAPI cuGraphicsD3D9RegisterResource(void** pCudaResource, void* pD3DResource, unsigned int Flags) { FORWARD_TO_ZLUDA(cuGraphicsD3D9RegisterResource, int, (void**, void*, unsigned int), pCudaResource, pD3DResource, Flags); }
__declspec(dllexport) int WINAPI cuGraphicsD3D10RegisterResource(void** pCudaResource, void* pD3DResource, unsigned int Flags) { FORWARD_TO_ZLUDA(cuGraphicsD3D10RegisterResource, int, (void**, void*, unsigned int), pCudaResource, pD3DResource, Flags); }
__declspec(dllexport) int WINAPI cuGraphicsD3D11RegisterResource(void** pCudaResource, void* pD3DResource, unsigned int Flags) { FORWARD_TO_ZLUDA(cuGraphicsD3D11RegisterResource, int, (void**, void*, unsigned int), pCudaResource, pD3DResource, Flags); }

/* --- Graphics / Memory Interop (ZLUDA Forwarded) ---
   Octane imports these straight from nvcuda.dll. ZLUDA implements all of
   them; forwarding keeps every handle/mapping owned by the same backend. */
__declspec(dllexport) int WINAPI cuMemAllocHost(void** pp, size_t bytesize) { FORWARD_TO_ZLUDA(cuMemAllocHost, int, (void**, size_t), pp, bytesize); }
__declspec(dllexport) int WINAPI cuMemAllocHost_v2(void** pp, size_t bytesize) { FORWARD_TO_ZLUDA(cuMemAllocHost_v2, int, (void**, size_t), pp, bytesize); }
__declspec(dllexport) int WINAPI cuMemHostRegister(void* p, size_t bytesize, unsigned int Flags) { FORWARD_TO_ZLUDA(cuMemHostRegister, int, (void*, size_t, unsigned int), p, bytesize, Flags); }
__declspec(dllexport) int WINAPI cuMemHostRegister_v2(void* p, size_t bytesize, unsigned int Flags) { FORWARD_TO_ZLUDA(cuMemHostRegister_v2, int, (void*, size_t, unsigned int), p, bytesize, Flags); }
__declspec(dllexport) int WINAPI cuMemHostUnregister(void* p) { FORWARD_TO_ZLUDA(cuMemHostUnregister, int, (void*), p); }
__declspec(dllexport) int WINAPI cuMemcpyPeer(unsigned long long dstDevice, void* dstContext, unsigned long long srcDevice, void* srcContext, size_t ByteCount) { FORWARD_TO_ZLUDA(cuMemcpyPeer, int, (unsigned long long, void*, unsigned long long, void*, size_t), dstDevice, dstContext, srcDevice, srcContext, ByteCount); }
__declspec(dllexport) int WINAPI cuMemcpy3D_v2(const void* pCopy) { FORWARD_TO_ZLUDA(cuMemcpy3D_v2, int, (const void*), pCopy); }
__declspec(dllexport) int WINAPI cuMemcpyHtoA_v2(void* dstArray, size_t dstOffset, const void* srcHost, size_t ByteCount) { FORWARD_TO_ZLUDA(cuMemcpyHtoA_v2, int, (void*, size_t, const void*, size_t), dstArray, dstOffset, srcHost, ByteCount); }
__declspec(dllexport) int WINAPI cuMemsetD2D8_v2(unsigned long long dstDevice, size_t dstPitch, unsigned char uc, size_t Width, size_t Height) { FORWARD_TO_ZLUDA(cuMemsetD2D8_v2, int, (unsigned long long, size_t, unsigned char, size_t, size_t), dstDevice, dstPitch, uc, Width, Height); }
__declspec(dllexport) int WINAPI cuCtxGetLimit(size_t* pvalue, int limit) { FORWARD_TO_ZLUDA(cuCtxGetLimit, int, (size_t*, int), pvalue, limit); }
__declspec(dllexport) int WINAPI cuCtxSetLimit(int limit, size_t value) { FORWARD_TO_ZLUDA(cuCtxSetLimit, int, (int, size_t), limit, value); }
__declspec(dllexport) int WINAPI cuFuncSetCacheConfig(void* hfunc, int config) { FORWARD_TO_ZLUDA(cuFuncSetCacheConfig, int, (void*, int), hfunc, config); }
__declspec(dllexport) int WINAPI cuMipmappedArrayCreate(void** pHandle, const void* pMipmappedArrayDesc, unsigned int numMipmapLevels) { FORWARD_TO_ZLUDA(cuMipmappedArrayCreate, int, (void**, const void*, unsigned int), pHandle, pMipmappedArrayDesc, numMipmapLevels); }
__declspec(dllexport) int WINAPI cuMipmappedArrayDestroy(void* hMipmappedArray) {
    if (!hMipmappedArray) return 1;
    /* ZLUDA 7 has no mipmapped-array implementation and returns 801 here.
       Arrays returned by Ghost's cuExternalMemoryGetMappedMipmappedArray are
       HIP objects, so release them through HIP directly.  Failing to do this
       leaks the HIP image view and keeps the imported Vulkan allocation alive. */
    int status = (int)HIP_CALL(hipFreeMipmappedArray, (hipMipmappedArray_t)hMipmappedArray);
    char tb[160];
    sprintf_s(tb, sizeof(tb), "cuMipmappedArrayDestroy: HIP returned %d, ptr=%p", status, hMipmappedArray);
    _ghost_trace_extra(tb, status, status == 0 ? TRACE_TYPE_SPOOF : TRACE_TYPE_ERROR, 0, "");
    return status;
}
__declspec(dllexport) int WINAPI cuMipmappedArrayGetLevel(void** pLevelArray, void* hMipmappedArray, unsigned int level) { FORWARD_TO_ZLUDA(cuMipmappedArrayGetLevel, int, (void**, void*, unsigned int), pLevelArray, hMipmappedArray, level); }
__declspec(dllexport) int WINAPI cuSurfObjectCreate(unsigned long long* pSurfObject, const void* pResDesc) { FORWARD_TO_ZLUDA(cuSurfObjectCreate, int, (unsigned long long*, const void*), pSurfObject, pResDesc); }
__declspec(dllexport) int WINAPI cuSurfObjectDestroy(unsigned long long surfObject) { FORWARD_TO_ZLUDA(cuSurfObjectDestroy, int, (unsigned long long), surfObject); }
__declspec(dllexport) int WINAPI cuGraphicsMapResources(unsigned int count, void** resources, void* hStream) { FORWARD_TO_ZLUDA(cuGraphicsMapResources, int, (unsigned int, void**, void*), count, resources, hStream); }
__declspec(dllexport) int WINAPI cuGraphicsUnmapResources(unsigned int count, void** resources, void* hStream) { FORWARD_TO_ZLUDA(cuGraphicsUnmapResources, int, (unsigned int, void**, void*), count, resources, hStream); }
__declspec(dllexport) int WINAPI cuGraphicsSubResourceGetMappedArray(void** pArray, void* resource, unsigned int arrayIndex, unsigned int mipLevel) { FORWARD_TO_ZLUDA(cuGraphicsSubResourceGetMappedArray, int, (void**, void*, unsigned int, unsigned int), pArray, resource, arrayIndex, mipLevel); }
__declspec(dllexport) int WINAPI cuGraphicsResourceSetMapFlags(void* resource, unsigned int flags) { FORWARD_TO_ZLUDA(cuGraphicsResourceSetMapFlags, int, (void*, unsigned int), resource, flags); }
__declspec(dllexport) int WINAPI cuGraphicsResourceSetMapFlags_v2(void* resource, unsigned int flags) { FORWARD_TO_ZLUDA(cuGraphicsResourceSetMapFlags_v2, int, (void*, unsigned int), resource, flags); }
__declspec(dllexport) int WINAPI cuGraphicsUnregisterResource(void* resource) { FORWARD_TO_ZLUDA(cuGraphicsUnregisterResource, int, (void*), resource); }
__declspec(dllexport) int WINAPI cuGraphicsGLRegisterImage(void** pCudaResource, unsigned int image, unsigned int target, unsigned int Flags) { FORWARD_TO_ZLUDA(cuGraphicsGLRegisterImage, int, (void**, unsigned int, unsigned int, unsigned int), pCudaResource, image, target, Flags); }

/* --- OpenGL interop device query (local stub) ---
   ZLUDA does not implement OpenGL interop.  Blender resolves cuGLGetDevices
   through a function-pointer slot and calls it before displaying a render
   result in the Image Editor; if the export is missing the slot stays NULL
   and Blender crashes with an access violation at RIP=0.  Reporting zero
   GL-capable devices makes Blender take its host-copy display path. */
__declspec(dllexport) int WINAPI cuGLGetDevices(unsigned int* pCudaDeviceCount, int* pCudaDevices, unsigned int cudaDeviceCount, int deviceList) {
    (void)pCudaDevices; (void)cudaDeviceCount; (void)deviceList;
    if (pCudaDeviceCount) *pCudaDeviceCount = 0;
    _ghost_trace_fast("cuGLGetDevices: GL interop unavailable, reporting 0 devices", 0, TRACE_TYPE_SPOOF, 0);
    return 0; /* CUDA_SUCCESS */
}
__declspec(dllexport) int WINAPI cuGLGetDevices_v2(unsigned int* pCudaDeviceCount, int* pCudaDevices, unsigned int cudaDeviceCount, int deviceList) {
    return cuGLGetDevices(pCudaDeviceCount, pCudaDevices, cudaDeviceCount, deviceList);
}

/* --- Peer Access (ZLUDA Forwarded) --- */
__declspec(dllexport) int WINAPI cuDeviceCanAccessPeer(int* canAccessPeer, int dev, int peerDev) { FORWARD_TO_ZLUDA(cuDeviceCanAccessPeer, int, (int*, int, int), canAccessPeer, dev, peerDev); }
__declspec(dllexport) int WINAPI cuCtxEnablePeerAccess(void* peerContext, unsigned int Flags) { FORWARD_TO_ZLUDA(cuCtxEnablePeerAccess, int, (void*, unsigned int), peerContext, Flags); }
__declspec(dllexport) int WINAPI cuCtxDisablePeerAccess(void* peerContext) { FORWARD_TO_ZLUDA(cuCtxDisablePeerAccess, int, (void*), peerContext); }

/* --- IPC (ZLUDA Forwarded) --- */
__declspec(dllexport) int WINAPI cuIpcGetEventHandle(void* handle, void* event) { FORWARD_TO_ZLUDA(cuIpcGetEventHandle, int, (void*, void*), handle, event); }
__declspec(dllexport) int WINAPI cuIpcOpenEventHandle(void** event, GhostIpcEventHandle handle) { FORWARD_TO_ZLUDA(cuIpcOpenEventHandle, int, (void**, GhostIpcEventHandle), event, handle); }
__declspec(dllexport) int WINAPI cuIpcGetMemHandle(void* handle, unsigned long long dptr) { FORWARD_TO_ZLUDA(cuIpcGetMemHandle, int, (void*, unsigned long long), handle, dptr); }
__declspec(dllexport) int WINAPI cuIpcOpenMemHandle(unsigned long long* pdptr, void* handle, unsigned int Flags) { FORWARD_TO_ZLUDA(cuIpcOpenMemHandle, int, (unsigned long long*, void*, unsigned int), pdptr, handle, Flags); }
__declspec(dllexport) int WINAPI cuIpcCloseMemHandle(unsigned long long dptr) { FORWARD_TO_ZLUDA(cuIpcCloseMemHandle, int, (unsigned long long), dptr); }

/* --- Export Table (Local Stub) --- */
/* (Deleted in favor of returning 801 at the top of the file) */

/* --- Module & Function (ZLUDA Forwarded) --- */
__declspec(dllexport) int WINAPI cuModuleLoad(void** mod, const char* fname) { FORWARD_TO_ZLUDA(cuModuleLoad, int, (void**, const char*), mod, fname); }
__declspec(dllexport) int WINAPI cuModuleLoadData(void** mod, const void* image) {
    typedef int (WINAPI *PFN_t)(void**, const void*);
    static PFN_t pfn = NULL;
    if (!pfn) { ensure_zluda_loaded(); if (gZluda) pfn = (PFN_t)GetProcAddress(gZluda, "cuModuleLoadData"); }
    if (!pfn) { _ghost_trace_fast("cuModuleLoadData: ZLUDA func NOT FOUND", -1, TRACE_TYPE_ERROR, 0); return 999; }
    unsigned long long start_t = GetTimeMicroseconds();
    GhostLoadPlan plan;
    ghost_plan_module_load(image, &plan);
    int r = pfn(mod, plan.image_to_pass);
    int r2 = -1, retried = 0;
    if (r != 0 && plan.mode == 2) {
        retried = 1;
        r2 = pfn(mod, plan.selected.data());
        r = r2;
    }
    unsigned long long us = GetTimeMicroseconds() - start_t;
    ghost_log_load_plan("cuModuleLoadData", &plan, r, r2, retried, us);
    _ghost_trace_fast("cuModuleLoadData", r, TRACE_TYPE_FORWARD, us);
    return r;
}
__declspec(dllexport) int WINAPI cuModuleLoadDataEx(void** module, const void* image, unsigned int numOptions, void* options, void* optionValues) {
    typedef int (WINAPI *PFN_t)(void**, const void*, unsigned int, void*, void*);
    static PFN_t pfn = NULL;
    if (!pfn) { ensure_zluda_loaded(); if (gZluda) pfn = (PFN_t)GetProcAddress(gZluda, "cuModuleLoadDataEx"); }
    if (!pfn) { _ghost_trace_fast("cuModuleLoadDataEx: ZLUDA func NOT FOUND", -1, TRACE_TYPE_ERROR, 0); return 999; }
    unsigned long long start_t = GetTimeMicroseconds();
    GhostLoadPlan plan;
    ghost_plan_module_load(image, &plan);
    int r = pfn(module, plan.image_to_pass, numOptions, options, optionValues);
    int r2 = -1, retried = 0;
    if (r != 0 && plan.mode == 2) {
        retried = 1;
        r2 = pfn(module, plan.selected.data(), numOptions, options, optionValues);
        r = r2;
    }
    unsigned long long us = GetTimeMicroseconds() - start_t;
    ghost_log_load_plan("cuModuleLoadDataEx", &plan, r, r2, retried, us);
    if (ghost_ptx_probe_on())
        ghost_ptx_probe("MODULE api=cuModuleLoadDataEx hmod=%p mode=%d rewrite=%d entries=%d sm=%d sel_len=%u rw_len=%u", module ? *module : NULL, plan.mode, plan.info.rewrite, plan.info.entries, plan.info.chosen_sm, (unsigned)plan.selected.size(), (unsigned)plan.rewritten.size());
    _ghost_trace_fast("cuModuleLoadDataEx", r, TRACE_TYPE_FORWARD, us);
    return r;
}
__declspec(dllexport) int WINAPI cuModuleLoadFatBinary(void** module, const void* image) {
    typedef int (WINAPI *PFN_t)(void**, const void*);
    static PFN_t pfn = NULL;
    if (!pfn) { ensure_zluda_loaded(); if (gZluda) pfn = (PFN_t)GetProcAddress(gZluda, "cuModuleLoadFatBinary"); }
    if (!pfn) { _ghost_trace_fast("cuModuleLoadFatBinary: ZLUDA func NOT FOUND", -1, TRACE_TYPE_ERROR, 0); return 999; }
    unsigned long long start_t = GetTimeMicroseconds();
    GhostLoadPlan plan;
    ghost_plan_module_load(image, &plan);
    int r = pfn(module, plan.image_to_pass);
    int r2 = -1, retried = 0;
    if (r != 0 && plan.mode == 2) {
        retried = 1;
        r2 = pfn(module, plan.selected.data());
        r = r2;
    }
    unsigned long long us = GetTimeMicroseconds() - start_t;
    ghost_log_load_plan("cuModuleLoadFatBinary", &plan, r, r2, retried, us);
    if (ghost_ptx_probe_on())
        ghost_ptx_probe("MODULE api=cuModuleLoadFatBinary hmod=%p mode=%d rewrite=%d entries=%d sm=%d sel_len=%u rw_len=%u", module ? *module : NULL, plan.mode, plan.info.rewrite, plan.info.entries, plan.info.chosen_sm, (unsigned)plan.selected.size(), (unsigned)plan.rewritten.size());
    _ghost_trace_fast("cuModuleLoadFatBinary", r, TRACE_TYPE_FORWARD, us);
    return r;
}
__declspec(dllexport) int WINAPI cuModuleUnload(void* mod) { FORWARD_TO_ZLUDA(cuModuleUnload, int, (void*), mod); }
__declspec(dllexport) int WINAPI cuModuleGetFunction(void** hfunc, void* hmod, const char* name) {
    typedef int (WINAPI *PFN_t)(void**, void*, const char*);
    static PFN_t pfn = NULL;
    if (!pfn) { ensure_zluda_loaded(); if (gZluda) pfn = (PFN_t)GetProcAddress(gZluda, "cuModuleGetFunction"); }
    if (!pfn) { _ghost_trace_fast("cuModuleGetFunction: ZLUDA func NOT FOUND", -1, TRACE_TYPE_ERROR, 0); return 999; }
    int r = pfn(hfunc, hmod, name);
    if (r == 0 && hfunc && *hfunc) {
        ghost_kernel_name_add(*hfunc, name ? name : "?");
        if (ghost_ptx_probe_on())
            ghost_ptx_probe("FUNC name=%s hmod=%p fn=%p tid=%lu", name ? name : "?", hmod, *hfunc, (unsigned long)GetCurrentThreadId());
    }
    char tb[256];
    sprintf_s(tb, sizeof(tb), "cuModuleGetFunction(name=%s) -> %d (fn=%p)",
              name ? name : "?", r, hfunc ? *hfunc : NULL);
    _ghost_trace_fast(tb, r, TRACE_TYPE_SPOOF, 0);
    return r;
}
__declspec(dllexport) int WINAPI cuModuleGetGlobal_v2(unsigned long long* dptr, size_t* bytes, void* hmod, const char* name) {
    typedef int (WINAPI *PFN_t)(unsigned long long*, size_t*, void*, const char*);
    static PFN_t pfn = NULL;
    if (!pfn) { ensure_zluda_loaded(); if (gZluda) pfn = (PFN_t)GetProcAddress(gZluda, "cuModuleGetGlobal_v2"); }
    if (!pfn) { _ghost_trace_fast("cuModuleGetGlobal_v2: ZLUDA func NOT FOUND", -1, TRACE_TYPE_ERROR, 0); return 999; }
    int r = pfn(dptr, bytes, hmod, name);
    char tb[320];
    sprintf_s(tb, sizeof(tb), "cuModuleGetGlobal_v2(name=%s) -> %d (dptr=%llu bytes=%zu)",
              name ? name : "?", r, dptr ? *dptr : 0ULL, bytes ? *bytes : 0);
    _ghost_trace_fast(tb, r, TRACE_TYPE_SPOOF, 0);
    return r;
}
__declspec(dllexport) int WINAPI cuFuncGetAttribute(int* pi, int attrib, void* hfunc) { FORWARD_TO_ZLUDA(cuFuncGetAttribute, int, (int*, int, void*), pi, attrib, hfunc); }

/* --- CUDA JIT Linker (Ghost PTX pass-through) ---
   ZLUDA returns CUDA_ERROR_NOT_SUPPORTED (801) for cuLinkCreate_v2. Octane
   and other CUDA 12 JIT users treat that as "device unsupported". ZLUDA can
   however load PTX directly through cuModuleLoadData, so Ghost accepts the
   linker inputs, concatenates the PTX modules and hands the result back as
   the "cubin". */
struct GhostLinkState {
    char*  data;
    size_t len;
    size_t cap;
    int    binary;
};

static void GhostLinkAppend(GhostLinkState* s, const char* data, size_t size, int strip_header) {
    if (!s || !data || !size) return;
    if (s->len + size + 1 > s->cap) {
        size_t nc = s->cap ? s->cap : 65536;
        while (nc < s->len + size + 1) nc *= 2;
        char* np = (char*)realloc(s->data, nc);
        if (!np) return;
        s->data = np;
        s->cap = nc;
    }
    if (!strip_header) {
        memcpy(s->data + s->len, data, size);
        s->len += size;
        s->data[s->len] = 0;
        return;
    }
    /* Keep only the first .version/.target/.address_size header. */
    const char* p = data;
    const char* end = data + size;
    while (p < end) {
        const char* nl = (const char*)memchr(p, '\n', (size_t)(end - p));
        size_t line_len = nl ? (size_t)(nl - p + 1) : (size_t)(end - p);
        const char* t = p;
        while (t < p + line_len && (*t == ' ' || *t == '\t')) t++;
        int skip = (strncmp(t, ".version", 8) == 0 ||
                    strncmp(t, ".target", 7) == 0 ||
                    strncmp(t, ".address_size", 13) == 0);
        if (!skip && s->len + line_len + 1 <= s->cap) {
            memcpy(s->data + s->len, p, line_len);
            s->len += line_len;
            s->data[s->len] = 0;
        }
        p += line_len;
    }
}

__declspec(dllexport) int WINAPI cuLinkCreate_v2(unsigned int numOptions, void* options, void* optionValues, void** state) {
    if (!state) return 1;
    GhostLinkState* s = (GhostLinkState*)calloc(1, sizeof(GhostLinkState));
    if (!s) return 2;
    *state = (void*)s;
    _ghost_trace_fast("cuLinkCreate_v2 (Ghost PTX linker)", 0, TRACE_TYPE_SPOOF, 0);
    return 0;
}
__declspec(dllexport) int WINAPI cuLinkCreate(unsigned int numOptions, void* options, void* optionValues, void** state) {
    return cuLinkCreate_v2(numOptions, options, optionValues, state);
}
__declspec(dllexport) int WINAPI cuLinkAddData_v2(void* state, int type, void* data, size_t size, const char* name, unsigned int numOptions, void* options, void* optionValues) {
    GhostLinkState* s = (GhostLinkState*)state;
    if (!s || !data) return 1;
    int is_ptx = (type == 1); /* CU_JIT_INPUT_PTX */
    if (!is_ptx) s->binary = 1;
    GhostLinkAppend(s, (const char*)data, size, is_ptx && s->len > 0);
    char tb[320];
    unsigned magic = size >= 4 ? *(const unsigned*)data : 0;
    sprintf_s(tb, sizeof(tb), "cuLinkAddData_v2 type=%d size=%zu name=%s magic=%08x",
              type, size, name ? name : "?", magic);
    _ghost_trace_fast(tb, 0, TRACE_TYPE_SPOOF, 0);
    /* Dump link inputs for offline analysis (cubin vs PTX). */
    if (size > 0 && size < (64u * 1024u * 1024u)) {
        char dir[MAX_PATH] = {0};
        GetTempPathA(MAX_PATH, dir);
        strcat_s(dir, sizeof(dir), "ghost_link");
        CreateDirectoryA(dir, NULL);
        char path[MAX_PATH];
        sprintf_s(path, sizeof(path), "%s\\%s_type%d.bin", dir, (name && name[0]) ? name : "input", type);
        FILE* df = fopen(path, "wb");
        if (df) { fwrite(data, 1, size, df); fclose(df); }
    }
    return 0;
}
__declspec(dllexport) int WINAPI cuLinkAddData(void* state, int type, void* data, size_t size, const char* name, unsigned int numOptions, void* options, void* optionValues) {
    return cuLinkAddData_v2(state, type, data, size, name, numOptions, options, optionValues);
}
__declspec(dllexport) int WINAPI cuLinkAddFile_v2(void* state, int type, const char* path, unsigned int numOptions, void* options, void* optionValues) {
    if (!state || !path) return 1;
    FILE* f = fopen(path, "rb");
    if (!f) return 1;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (n <= 0) { fclose(f); return 1; }
    char* buf = (char*)malloc((size_t)n);
    if (!buf) { fclose(f); return 2; }
    size_t got = fread(buf, 1, (size_t)n, f);
    fclose(f);
    int r = cuLinkAddData_v2(state, type, buf, got, path, numOptions, options, optionValues);
    free(buf);
    return r;
}
__declspec(dllexport) int WINAPI cuLinkAddFile(void* state, int type, const char* path, unsigned int numOptions, void* options, void* optionValues) {
    return cuLinkAddFile_v2(state, type, path, numOptions, options, optionValues);
}
__declspec(dllexport) int WINAPI cuLinkComplete(void* state, void** cubin, size_t* size) {
    GhostLinkState* s = (GhostLinkState*)state;
    if (!s || !cubin || !size) return 1;
    *cubin = s->data;
    *size = s->len;
    _ghost_trace_fast("cuLinkComplete (Ghost PTX linker)", 0, TRACE_TYPE_SPOOF, 0);
    return (s->data && s->len) ? 0 : 1;
}
__declspec(dllexport) int WINAPI cuLinkDestroy(void* state) {
    GhostLinkState* s = (GhostLinkState*)state;
    if (s) { free(s->data); free(s); }
    return 0;
}
__declspec(dllexport) int WINAPI cuFuncSetAttribute(void* hfunc, int attrib, int value) { FORWARD_TO_ZLUDA(cuFuncSetAttribute, int, (void*, int, int), hfunc, attrib, value); }
__declspec(dllexport) int WINAPI cuOccupancyMaxActiveBlocksPerMultiprocessor(int* numBlocks, void* func, int blockSize, size_t dynamicSMemSize) { FORWARD_TO_ZLUDA(cuOccupancyMaxActiveBlocksPerMultiprocessor, int, (int*, void*, int, size_t), numBlocks, func, blockSize, dynamicSMemSize); }
__declspec(dllexport) int WINAPI cuOccupancyMaxPotentialBlockSize(int* minGridSize, int* blockSize, void* func, void* blockSizeToDynamicSMemSize, size_t dynamicSMemSize, int blockSizeLimit) {
    typedef int (WINAPI *PFN_t)(int*, int*, void*, void*, size_t, int);
    static PFN_t pfn = NULL;
    if (!pfn) { ensure_zluda_loaded(); if (gZluda) pfn = (PFN_t)GetProcAddress(gZluda, "cuOccupancyMaxPotentialBlockSize"); }
    if (!pfn) { if (minGridSize) *minGridSize = 1; if (blockSize) *blockSize = 256; return 0; }
    int r = pfn(minGridSize, blockSize, func, blockSizeToDynamicSMemSize, dynamicSMemSize, blockSizeLimit);
    char tb[160]; sprintf_s(tb, sizeof(tb), "cuOccupancyMaxPotentialBlockSize(limit=%d) -> %d (grid=%d block=%d)", blockSizeLimit, r, minGridSize ? *minGridSize : 0, blockSize ? *blockSize : 0);
    _ghost_trace_fast(tb, r, TRACE_TYPE_SPOOF, 0);
    return r;
}
__declspec(dllexport) int WINAPI cuOccupancyMaxPotentialBlockSizeVariableSMem(int* minGridSize, int* blockSize, void* func, void* blockSizeToDynamicSMemSize, int blockSizeLimit) {
    typedef int (WINAPI *PFN_t)(int*, int*, void*, void*, int);
    static PFN_t pfn = NULL;
    if (!pfn) { ensure_zluda_loaded(); if (gZluda) pfn = (PFN_t)GetProcAddress(gZluda, "cuOccupancyMaxPotentialBlockSizeVariableSMem"); }
    if (!pfn) { if (minGridSize) *minGridSize = 1; if (blockSize) *blockSize = 256; return 0; }
    int r = pfn(minGridSize, blockSize, func, blockSizeToDynamicSMemSize, blockSizeLimit);
    char tb[160]; sprintf_s(tb, sizeof(tb), "cuOccupancyMaxPotentialBlockSizeVariableSMem(limit=%d) -> %d (grid=%d block=%d)", blockSizeLimit, r, minGridSize ? *minGridSize : 0, blockSize ? *blockSize : 0);
    _ghost_trace_fast(tb, r, TRACE_TYPE_SPOOF, 0);
    return r;
}

/* --- Memory (ZLUDA Forwarded) --- */
__declspec(dllexport) int WINAPI cuMemAlloc_v2(unsigned long long* dptr, size_t bytes) {
    t_NestingDepth++;
    uint64_t t0 = GetTimeMicroseconds();
    typedef int (WINAPI *PFN_t)(unsigned long long*, size_t);
    static PFN_t pfn = NULL;
    if (!pfn) { ensure_zluda_loaded(); if (gZluda) pfn = (PFN_t)GetProcAddress(gZluda, "cuMemAlloc_v2"); }
    int r = 0;
    size_t live = 0, count = 0, prev = 0;
    if (!pfn) {
        _ghost_trace_fast("ZLUDA_MISSING:cuMemAlloc_v2", -1, TRACE_TYPE_ERROR, GetTimeMicroseconds() - t0);
        ghost_cuda_live_snapshot(&live, &count);
        ghost_mem_probe("MEMALLOC cuMemAlloc_v2 bytes=%llu rc=%d ptr=0x0 missing_pfn=1 live=%llu count=%llu us=%llu",
            (unsigned long long)bytes, r, (unsigned long long)live, (unsigned long long)count,
            (unsigned long long)(GetTimeMicroseconds() - t0));
        t_NestingDepth--;
        return r;
    }
    r = pfn(dptr, bytes);
    uint64_t us = GetTimeMicroseconds() - t0;
    _ghost_trace_fast("cuMemAlloc_v2", r, TRACE_TYPE_FORWARD, us);
    t_NestingDepth--;
    unsigned long long ptr = (dptr && r == 0) ? (unsigned long long)*dptr : 0ULL;
    if (r == 0 && ptr) ghost_cuda_live_note_alloc(ptr, bytes, &prev, &live, &count);
    else ghost_cuda_live_snapshot(&live, &count);
    ghost_mem_probe("MEMALLOC cuMemAlloc_v2 bytes=%llu rc=%d ptr=0x%llX prev=%llu live=%llu count=%llu us=%llu",
        (unsigned long long)bytes, r, ptr, (unsigned long long)prev,
        (unsigned long long)live, (unsigned long long)count, (unsigned long long)us);
    return r;
}
__declspec(dllexport) int WINAPI cuMemFree_v2(unsigned long long dptr) {
    t_NestingDepth++;
    uint64_t t0 = GetTimeMicroseconds();
    typedef int (WINAPI *PFN_t)(unsigned long long);
    static PFN_t pfn = NULL;
    if (!pfn) { ensure_zluda_loaded(); if (gZluda) pfn = (PFN_t)GetProcAddress(gZluda, "cuMemFree_v2"); }
    int r = 0;
    size_t found = 0, live = 0, count = 0;
    if (!pfn) {
        _ghost_trace_fast("ZLUDA_MISSING:cuMemFree_v2", -1, TRACE_TYPE_ERROR, GetTimeMicroseconds() - t0);
        ghost_cuda_live_snapshot(&live, &count);
        ghost_mem_probe("MEMFREE cuMemFree_v2 ptr=0x%llX rc=%d found=0 missing_pfn=1 live=%llu count=%llu us=%llu",
            dptr, r, (unsigned long long)live, (unsigned long long)count,
            (unsigned long long)(GetTimeMicroseconds() - t0));
        t_NestingDepth--;
        return r;
    }
    r = pfn(dptr);
    uint64_t us = GetTimeMicroseconds() - t0;
    _ghost_trace_fast("cuMemFree_v2", r, TRACE_TYPE_FORWARD, us);
    t_NestingDepth--;
    if (r == 0) ghost_cuda_live_note_free(dptr, &found, &live, &count);
    else ghost_cuda_live_snapshot(&live, &count);
    ghost_mem_probe("MEMFREE cuMemFree_v2 ptr=0x%llX rc=%d found=%llu live=%llu count=%llu us=%llu",
        dptr, r, (unsigned long long)found, (unsigned long long)live,
        (unsigned long long)count, (unsigned long long)us);
    return r;
}
__declspec(dllexport) int WINAPI cuMemGetAllocationGranularity(size_t* g, void* prop, int flag) { if (g) *g = 65536; return 0; }
__declspec(dllexport) int WINAPI cuMemHostAlloc(void** pp, size_t bytesize, unsigned int Flags) {
    t_NestingDepth++;
    uint64_t t0 = GetTimeMicroseconds();
    typedef int (WINAPI *PFN_t)(void**, size_t, unsigned int);
    static PFN_t pfn = NULL;
    if (!pfn) { ensure_zluda_loaded(); if (gZluda) pfn = (PFN_t)GetProcAddress(gZluda, "cuMemHostAlloc"); }
    int r = 0;
    if (!pfn) {
        _ghost_trace_fast("ZLUDA_MISSING:cuMemHostAlloc", -1, TRACE_TYPE_ERROR, GetTimeMicroseconds() - t0);
        ghost_mem_probe("HOSTALLOC cuMemHostAlloc bytes=%llu flags=0x%X rc=0 ptr=%p missing_pfn=1",
            (unsigned long long)bytesize, Flags, (pp ? *pp : NULL));
        t_NestingDepth--;
        return r;
    }
    r = pfn(pp, bytesize, Flags);
    uint64_t us = GetTimeMicroseconds() - t0;
    _ghost_trace_fast("cuMemHostAlloc", r, TRACE_TYPE_FORWARD, us);
    t_NestingDepth--;
    ghost_mem_probe("HOSTALLOC cuMemHostAlloc bytes=%llu flags=0x%X rc=%d ptr=%p us=%llu",
        (unsigned long long)bytesize, Flags, r, (pp && r == 0 ? *pp : NULL), (unsigned long long)us);
    return r;
}
__declspec(dllexport) int WINAPI cuMemFreeHost(void* p) {
    t_NestingDepth++;
    uint64_t t0 = GetTimeMicroseconds();
    typedef int (WINAPI *PFN_t)(void*);
    static PFN_t pfn = NULL;
    if (!pfn) { ensure_zluda_loaded(); if (gZluda) pfn = (PFN_t)GetProcAddress(gZluda, "cuMemFreeHost"); }
    int r = 0;
    if (!pfn) {
        _ghost_trace_fast("ZLUDA_MISSING:cuMemFreeHost", -1, TRACE_TYPE_ERROR, GetTimeMicroseconds() - t0);
        ghost_mem_probe("HOSTFREE cuMemFreeHost ptr=%p rc=0 missing_pfn=1", p);
        t_NestingDepth--;
        return r;
    }
    r = pfn(p);
    uint64_t us = GetTimeMicroseconds() - t0;
    _ghost_trace_fast("cuMemFreeHost", r, TRACE_TYPE_FORWARD, us);
    t_NestingDepth--;
    ghost_mem_probe("HOSTFREE cuMemFreeHost ptr=%p rc=%d us=%llu", p, r, (unsigned long long)us);
    return r;
}
__declspec(dllexport) int WINAPI cuMemHostGetDevicePointer_v2(unsigned long long* pdptr, void* p, unsigned int Flags) {
    t_NestingDepth++;
    uint64_t t0 = GetTimeMicroseconds();
    typedef int (WINAPI *PFN_t)(unsigned long long*, void*, unsigned int);
    static PFN_t pfn = NULL;
    if (!pfn) { ensure_zluda_loaded(); if (gZluda) pfn = (PFN_t)GetProcAddress(gZluda, "cuMemHostGetDevicePointer_v2"); }
    int r = 0;
    if (!pfn) {
        _ghost_trace_fast("ZLUDA_MISSING:cuMemHostGetDevicePointer_v2", -1, TRACE_TYPE_ERROR, GetTimeMicroseconds() - t0);
        ghost_mem_probe("HOSTDEVPTR cuMemHostGetDevicePointer_v2 host=%p flags=0x%X rc=0 dptr=0x0 missing_pfn=1",
            p, Flags);
        t_NestingDepth--;
        return r;
    }
    r = pfn(pdptr, p, Flags);
    uint64_t us = GetTimeMicroseconds() - t0;
    _ghost_trace_fast("cuMemHostGetDevicePointer_v2", r, TRACE_TYPE_FORWARD, us);
    t_NestingDepth--;
    ghost_mem_probe("HOSTDEVPTR cuMemHostGetDevicePointer_v2 host=%p flags=0x%X rc=%d dptr=0x%llX us=%llu",
        p, Flags, r, (pdptr && r == 0 ? *pdptr : 0ULL), (unsigned long long)us);
    return r;
}
__declspec(dllexport) int WINAPI cuMemAllocPitch_v2(unsigned long long* dptr, size_t* pPitch, size_t WidthInBytes, size_t Height, unsigned int ElementSizeBytes) {
    t_NestingDepth++;
    uint64_t t0 = GetTimeMicroseconds();
    typedef int (WINAPI *PFN_t)(unsigned long long*, size_t*, size_t, size_t, unsigned int);
    static PFN_t pfn = NULL;
    if (!pfn) { ensure_zluda_loaded(); if (gZluda) pfn = (PFN_t)GetProcAddress(gZluda, "cuMemAllocPitch_v2"); }
    int r = 0;
    size_t live = 0, count = 0, prev = 0;
    if (!pfn) {
        _ghost_trace_fast("ZLUDA_MISSING:cuMemAllocPitch_v2", -1, TRACE_TYPE_ERROR, GetTimeMicroseconds() - t0);
        ghost_cuda_live_snapshot(&live, &count);
        ghost_mem_probe("MEMALLOC cuMemAllocPitch_v2 width=%llu height=%llu elem=%u rc=0 ptr=0x0 missing_pfn=1 live=%llu count=%llu",
            (unsigned long long)WidthInBytes, (unsigned long long)Height, ElementSizeBytes,
            (unsigned long long)live, (unsigned long long)count);
        t_NestingDepth--;
        return r;
    }
    r = pfn(dptr, pPitch, WidthInBytes, Height, ElementSizeBytes);
    uint64_t us = GetTimeMicroseconds() - t0;
    _ghost_trace_fast("cuMemAllocPitch_v2", r, TRACE_TYPE_FORWARD, us);
    t_NestingDepth--;
    unsigned long long ptr = (dptr && r == 0) ? (unsigned long long)*dptr : 0ULL;
    size_t pitch = (pPitch && r == 0) ? *pPitch : 0;
    size_t totalBytes = pitch ? (pitch * Height) : (WidthInBytes * Height);
    if (r == 0 && ptr) ghost_cuda_live_note_alloc(ptr, totalBytes, &prev, &live, &count);
    else ghost_cuda_live_snapshot(&live, &count);
    ghost_mem_probe("MEMALLOC cuMemAllocPitch_v2 width=%llu height=%llu elem=%u pitch=%llu bytes=%llu rc=%d ptr=0x%llX prev=%llu live=%llu count=%llu us=%llu",
        (unsigned long long)WidthInBytes, (unsigned long long)Height, ElementSizeBytes,
        (unsigned long long)pitch, (unsigned long long)totalBytes, r, ptr,
        (unsigned long long)prev, (unsigned long long)live, (unsigned long long)count,
        (unsigned long long)us);
    return r;
}

/* --- Pointer Attributes (ZLUDA Forwarded) ---
   omni.cubric.plugin.dll (and torch) import cuPointerGetAttribute directly
   from nvcuda.dll. Without this export the loader aborts with
   "procedure entry point ... could not be located". ZLUDA implements all
   three entry points, so forward them verbatim. */
__declspec(dllexport) int WINAPI cuPointerGetAttribute(void* data, int attribute, unsigned long long ptr) { FORWARD_TO_ZLUDA(cuPointerGetAttribute, int, (void*, int, unsigned long long), data, attribute, ptr); }
__declspec(dllexport) int WINAPI cuPointerGetAttributes(unsigned int numAttributes, int* attributes, void** data, unsigned long long ptr) { FORWARD_TO_ZLUDA(cuPointerGetAttributes, int, (unsigned int, int*, void**, unsigned long long), numAttributes, attributes, data, ptr); }
__declspec(dllexport) int WINAPI cuPointerSetAttribute(const void* value, int attribute, unsigned long long ptr) { FORWARD_TO_ZLUDA(cuPointerSetAttribute, int, (const void*, int, unsigned long long), value, attribute, ptr); }

/* --- Virtual Memory (Local Stubs - Isaac Sim probes) --- */
__declspec(dllexport) int WINAPI cuMemAddressReserve(unsigned long long* ptr, size_t size, size_t alignment, unsigned long long addr, unsigned long long flags) {
    if (ptr) *ptr = (unsigned long long)VirtualAlloc(NULL, size, MEM_RESERVE, PAGE_READWRITE);
    ghost_mem_probe("VMEM cuMemAddressReserve size=%llu align=%llu addr=0x%llX flags=0x%llX -> ptr=0x%llX rc=0",
        (unsigned long long)size, (unsigned long long)alignment, addr, flags,
        ptr ? *ptr : 0ULL);
    return 0;
}
__declspec(dllexport) int WINAPI cuMemAddressFree(unsigned long long ptr, size_t size) {
    ghost_mem_probe("VMEM cuMemAddressFree ptr=0x%llX size=%llu rc=0", ptr, (unsigned long long)size);
    if (ptr) VirtualFree((void*)ptr, 0, MEM_RELEASE);
    return 0;
}
__declspec(dllexport) int WINAPI cuMemCreate(void** handle, size_t size, const void* prop, unsigned long long flags) {
    GhostProbeMemAllocProp head = {};
    if (prop) head = *(const GhostProbeMemAllocProp*)prop;
    if (handle) *handle = (void*)0x9000;
    ghost_mem_probe("VMEM cuMemCreate size=%llu flags=0x%llX type=%d handleTypes=0x%X loc=%d:%d -> handle=%p rc=0",
        (unsigned long long)size, flags, head.type, head.requestedHandleTypes,
        head.locType, head.locId, handle ? *handle : NULL);
    return 0;
}
__declspec(dllexport) int WINAPI cuMemRelease(void* handle) {
    ghost_mem_probe("VMEM cuMemRelease handle=%p rc=0", handle);
    return 0;
}
__declspec(dllexport) int WINAPI cuMemMap(unsigned long long ptr, size_t size, size_t offset, void* handle, unsigned long long flags) {
    ghost_mem_probe("VMEM cuMemMap ptr=0x%llX size=%llu offset=%llu handle=%p flags=0x%llX rc=0",
        ptr, (unsigned long long)size, (unsigned long long)offset, handle, flags);
    if (ptr) VirtualAlloc((void*)ptr, size, MEM_COMMIT, PAGE_READWRITE);
    return 0;
}
__declspec(dllexport) int WINAPI cuMemUnmap(unsigned long long ptr, size_t size) {
    ghost_mem_probe("VMEM cuMemUnmap ptr=0x%llX size=%llu rc=0", ptr, (unsigned long long)size);
    return 0;
}
__declspec(dllexport) int WINAPI cuMemSetAccess(unsigned long long ptr, size_t size, const void* desc, size_t count) {
    ghost_mem_probe("VMEM cuMemSetAccess ptr=0x%llX size=%llu desc=%p count=%llu rc=0",
        ptr, (unsigned long long)size, desc, (unsigned long long)count);
    return 0;
}

/* --- Memory Pool APIs (HIP Stream-Ordered Allocator) ---
   ZLUDA's driver exports for these entry points are unimplemented
   (CUDA_ERROR_NOT_SUPPORTED), which forced CUDA runtimes onto cudaMalloc().
   cudaMalloc() is forbidden while a stream is capturing, so Warp/Newton
   failed at CUDA graph capture with error 900.
   ROCm 10.2's HIP 7.17 implements the whole mempool family on gfx1101,
   including capture-safe hipMallocAsync. Translate CUDA enums/structs 1:1
   (the layouts and attribute values are identical) and keep the allocation
   on the stream Warp supplied. */
static int ghost_mempool_disabled_stub(void) {
    char gb[8] = {0};
    return (GetEnvironmentVariableA("GHOST_DISABLE_HIP_MEMPOOL", gb, sizeof(gb)) && gb[0] == '1') ? 1 : 0;
}
__declspec(dllexport) int WINAPI cuMemPoolCreate(void** pool, const void* poolProps) {
    if (ghost_mempool_disabled_stub()) return CUDA_ERROR_NOT_SUPPORTED;
    GhostProbeMemPoolProps head = {};
    if (poolProps) head = *(const GhostProbeMemPoolProps*)poolProps;
    int r = (int)HIP_CALL(hipMemPoolCreate, (hipMemPool_t*)pool, poolProps);
    _ghost_trace_fast("cuMemPoolCreate", r, TRACE_TYPE_HOOK, 0);
    ghost_mem_probe("POOL cuMemPoolCreate allocType=%d handleTypes=0x%X loc=%d:%d maxSize=%llu usage=0x%X attrs=%p rc=%d pool=%p",
        head.allocType, head.handleTypes, head.locType, head.locId,
        (unsigned long long)head.maxSize, head.usage, head.win32SecurityAttributes,
        r, (pool && r == 0 ? *pool : NULL));
    return r;
}
__declspec(dllexport) int WINAPI cuMemPoolDestroy(void* pool) {
    if (ghost_mempool_disabled_stub()) return CUDA_ERROR_NOT_SUPPORTED;
    int r = (int)HIP_CALL(hipMemPoolDestroy, (hipMemPool_t)pool);
    _ghost_trace_fast("cuMemPoolDestroy", r, TRACE_TYPE_HOOK, 0);
    ghost_mem_probe("POOL cuMemPoolDestroy pool=%p rc=%d", pool, r);
    return r;
}
__declspec(dllexport) int WINAPI cuMemPoolSetAttribute(void* pool, int attr, void* value) {
    if (ghost_mempool_disabled_stub()) return CUDA_ERROR_NOT_SUPPORTED;
    int r = (int)HIP_CALL(hipMemPoolSetAttribute, (hipMemPool_t)pool, attr, value);
    _ghost_trace_fast("cuMemPoolSetAttribute", r, TRACE_TYPE_HOOK, 0);
    char val[64];
    ghost_mem_attr_fmt(attr, value, val, sizeof(val));
    ghost_mem_probe("POOL cuMemPoolSetAttribute pool=%p attr=%d(%s) value=%s rc=%d",
        pool, attr, ghost_mem_attr_name(attr), val, r);
    return r;
}
__declspec(dllexport) int WINAPI cuMemPoolGetAttribute(void* pool, int attr, void* value) {
    if (ghost_mempool_disabled_stub()) return CUDA_ERROR_NOT_SUPPORTED;
    int r = (int)HIP_CALL(hipMemPoolGetAttribute, (hipMemPool_t)pool, attr, value);
    _ghost_trace_fast("cuMemPoolGetAttribute", r, TRACE_TYPE_HOOK, 0);
    char val[64];
    if (r == 0) ghost_mem_attr_fmt(attr, value, val, sizeof(val));
    else _snprintf_s(val, sizeof(val), _TRUNCATE, "(rc_fail)");
    ghost_mem_probe("POOL cuMemPoolGetAttribute pool=%p attr=%d(%s) value=%s rc=%d",
        pool, attr, ghost_mem_attr_name(attr), val, r);
    return r;
}
__declspec(dllexport) int WINAPI cuMemPoolTrimTo(void* pool, size_t minBytesToKeep) {
    if (ghost_mempool_disabled_stub()) return CUDA_ERROR_NOT_SUPPORTED;
    int r = (int)HIP_CALL(hipMemPoolTrimTo, (hipMemPool_t)pool, minBytesToKeep);
    _ghost_trace_fast("cuMemPoolTrimTo", r, TRACE_TYPE_HOOK, 0);
    ghost_mem_probe("POOL cuMemPoolTrimTo pool=%p minBytesToKeep=%llu rc=%d",
        pool, (unsigned long long)minBytesToKeep, r);
    return r;
}
__declspec(dllexport) int WINAPI cuMemAllocAsync(unsigned long long* dptr, size_t bytesize, void* hStream) {
    if (ghost_mempool_disabled_stub()) return CUDA_ERROR_NOT_SUPPORTED;
    uint64_t t0 = GetTimeMicroseconds();
    int r = (int)HIP_CALL(hipMallocAsync, (void**)dptr, bytesize, (hipStream_t)hStream);
    uint64_t us = GetTimeMicroseconds() - t0;
    _ghost_trace_fast("cuMemAllocAsync", r, TRACE_TYPE_HOOK, 0);
    size_t live = 0, count = 0, prev = 0;
    unsigned long long ptr = (dptr && r == 0) ? (unsigned long long)*dptr : 0ULL;
    if (r == 0 && ptr) ghost_cuda_live_note_alloc(ptr, bytesize, &prev, &live, &count);
    else ghost_cuda_live_snapshot(&live, &count);
    ghost_mem_probe("MEMALLOC cuMemAllocAsync bytes=%llu stream=%p rc=%d ptr=0x%llX prev=%llu live=%llu count=%llu us=%llu",
        (unsigned long long)bytesize, hStream, r, ptr, (unsigned long long)prev,
        (unsigned long long)live, (unsigned long long)count, (unsigned long long)us);
    return r;
}
__declspec(dllexport) int WINAPI cuMemFreeAsync(unsigned long long dptr, void* hStream) {
    if (ghost_mempool_disabled_stub()) return CUDA_ERROR_NOT_SUPPORTED;
    uint64_t t0 = GetTimeMicroseconds();
    int r = (int)HIP_CALL(hipFreeAsync, (void*)dptr, (hipStream_t)hStream);
    uint64_t us = GetTimeMicroseconds() - t0;
    _ghost_trace_fast("cuMemFreeAsync", r, TRACE_TYPE_HOOK, 0);
    size_t found = 0, live = 0, count = 0;
    if (r == 0) ghost_cuda_live_note_free(dptr, &found, &live, &count);
    else ghost_cuda_live_snapshot(&live, &count);
    ghost_mem_probe("MEMFREE cuMemFreeAsync ptr=0x%llX stream=%p rc=%d found=%llu live=%llu count=%llu us=%llu",
        dptr, hStream, r, (unsigned long long)found, (unsigned long long)live,
        (unsigned long long)count, (unsigned long long)us);
    return r;
}
__declspec(dllexport) int WINAPI cuMemAllocFromPoolAsync(unsigned long long* dptr, size_t bytesize, void* pool, void* hStream) {
    uint64_t t0 = GetTimeMicroseconds();
    int r = (int)HIP_CALL(hipMallocFromPoolAsync, (void**)dptr, bytesize, (hipMemPool_t)pool, (hipStream_t)hStream);
    uint64_t us = GetTimeMicroseconds() - t0;
    _ghost_trace_fast("cuMemAllocFromPoolAsync", r, TRACE_TYPE_HOOK, 0);
    size_t live = 0, count = 0, prev = 0;
    unsigned long long ptr = (dptr && r == 0) ? (unsigned long long)*dptr : 0ULL;
    if (r == 0 && ptr) ghost_cuda_live_note_alloc(ptr, bytesize, &prev, &live, &count);
    else ghost_cuda_live_snapshot(&live, &count);
    ghost_mem_probe("MEMALLOC cuMemAllocFromPoolAsync bytes=%llu pool=%p stream=%p rc=%d ptr=0x%llX prev=%llu live=%llu count=%llu us=%llu",
        (unsigned long long)bytesize, pool, hStream, r, ptr, (unsigned long long)prev,
        (unsigned long long)live, (unsigned long long)count, (unsigned long long)us);
    return r;
}
__declspec(dllexport) int WINAPI cuDeviceGetDefaultMemPool(void** pool, int dev) {
    int r = (int)HIP_CALL(hipDeviceGetDefaultMemPool, (hipMemPool_t*)pool, dev);
    _ghost_trace_fast("cuDeviceGetDefaultMemPool", r, TRACE_TYPE_HOOK, 0);
    ghost_mem_probe("POOL cuDeviceGetDefaultMemPool dev=%d rc=%d pool=%p",
        dev, r, (pool && r == 0 ? *pool : NULL));
    return r;
}
__declspec(dllexport) int WINAPI cuDeviceSetMemPool(int dev, void* pool) {
    int r = (int)HIP_CALL(hipDeviceSetMemPool, dev, (hipMemPool_t)pool);
    _ghost_trace_fast("cuDeviceSetMemPool", r, TRACE_TYPE_HOOK, 0);
    ghost_mem_probe("POOL cuDeviceSetMemPool dev=%d pool=%p rc=%d", dev, pool, r);
    return r;
}
__declspec(dllexport) int WINAPI cuDeviceGetMemPool(void** pool, int dev) {
    int r = (int)HIP_CALL(hipDeviceGetMemPool, (hipMemPool_t*)pool, dev);
    _ghost_trace_fast("cuDeviceGetMemPool", r, TRACE_TYPE_HOOK, 0);
    ghost_mem_probe("POOL cuDeviceGetMemPool dev=%d rc=%d pool=%p",
        dev, r, (pool && r == 0 ? *pool : NULL));
    return r;
}
__declspec(dllexport) int WINAPI cuMemPoolSetAccess(void* pool, const void* map, size_t count) {
    if (ghost_mempool_disabled_stub()) return CUDA_ERROR_NOT_SUPPORTED;
    int r = (int)HIP_CALL(hipMemPoolSetAccess, (hipMemPool_t)pool, map, count);
    _ghost_trace_fast("cuMemPoolSetAccess", r, TRACE_TYPE_HOOK, 0);
    int locType = -1, locId = -1, flags = 0;
    if (map && count > 0) {
        const int* m = (const int*)map;
        locType = m[0]; locId = m[1]; flags = m[2];
    }
    ghost_mem_probe("POOL cuMemPoolSetAccess pool=%p count=%llu firstLoc=%d:%d flags=0x%X rc=%d",
        pool, (unsigned long long)count, locType, locId, flags, r);
    return r;
}
__declspec(dllexport) int WINAPI cuMemPoolGetAccess(int* flags, void* pool, void* location) {
    if (ghost_mempool_disabled_stub()) return CUDA_ERROR_NOT_SUPPORTED;
    int r = (int)HIP_CALL(hipMemPoolGetAccess, flags, (hipMemPool_t)pool, location);
    _ghost_trace_fast("cuMemPoolGetAccess", r, TRACE_TYPE_HOOK, 0);
    int locType = -1, locId = -1;
    if (location) {
        const int* l = (const int*)location;
        locType = l[0]; locId = l[1];
    }
    ghost_mem_probe("POOL cuMemPoolGetAccess pool=%p loc=%d:%d rc=%d flags=0x%X",
        pool, locType, locId, r, (flags && r == 0 ? *flags : 0));
    return r;
}
/* Per-thread-default-stream entry points. Static CUDA runtimes resolve these
   when the caller uses CU_STREAM_PER_THREAD; aliasing them keeps the
   allocator on the same HIP stream. */
__declspec(dllexport) int WINAPI cuMemAllocAsync_ptsz(unsigned long long* dptr, size_t bytesize, void* hStream) { return cuMemAllocAsync(dptr, bytesize, hStream); }
__declspec(dllexport) int WINAPI cuMemFreeAsync_ptsz(unsigned long long dptr, void* hStream) { return cuMemFreeAsync(dptr, hStream); }
__declspec(dllexport) int WINAPI cuMemAllocFromPoolAsync_ptsz(unsigned long long* dptr, size_t bytesize, void* pool, void* hStream) { return cuMemAllocFromPoolAsync(dptr, bytesize, pool, hStream); }
/* Warp records a mem-free node when a graph-captured pool allocation is
   released while the capture is still open. ZLUDA has no implementation. */
__declspec(dllexport) int WINAPI cuGraphAddMemFreeNode(void** phGraphNode, void* hGraph, const void** dependencies, size_t numDependencies, unsigned long long dptr) {
    int r = (int)HIP_CALL(hipGraphAddMemFreeNode, phGraphNode, hGraph, dependencies, numDependencies, (void*)dptr);
    _ghost_trace_fast("cuGraphAddMemFreeNode", r, TRACE_TYPE_HOOK, 0);
    return r;
}
__declspec(dllexport) int WINAPI cuStreamUpdateCaptureDependencies(void* hStream, void** dependencies, size_t numDependencies, unsigned int flags) {
    int r = (int)HIP_CALL(hipStreamUpdateCaptureDependencies, hStream, dependencies, numDependencies, flags);
    _ghost_trace_fast("cuStreamUpdateCaptureDependencies", r, TRACE_TYPE_HOOK, 0);
    return r;
}
/* Warp 1.17 keys its non-captured radix-sort temp buffers by
   cudaStreamGetId(). ZLUDA leaves cuStreamGetId at its NOT_SUPPORTED stub,
   so every sort logged error 801 and cached under id 0. HIP 7.17 implements
   hipStreamGetId directly; forward it. */
__declspec(dllexport) int WINAPI cuStreamGetId(void* hStream, unsigned long long* streamId) {
    int r = (int)HIP_CALL(hipStreamGetId, (hipStream_t)hStream, streamId);
    _ghost_trace_fast("cuStreamGetId", r, TRACE_TYPE_HOOK, 0);
    return r;
}
/* --- Graph topology queries / user objects ---
   ZLUDA returns CUDA_ERROR_NOT_SUPPORTED for all of these.  Warp calls
   cuGraphNodeGetDependentNodes() while closing a capture to find the graph
   leaf nodes, so CUDA graph capture died with error 801 before Newton could
   ever step.  HIP implements the whole family; CUDA and HIP enum/flag values
   match, so forward directly. */
__declspec(dllexport) int WINAPI cuGraphNodeGetDependentNodes(void* hNode, void** dependentNodes, size_t* numDependentNodes) {
    int r = (int)HIP_CALL(hipGraphNodeGetDependentNodes, hNode, dependentNodes, numDependentNodes);
    _ghost_trace_fast("cuGraphNodeGetDependentNodes", r, TRACE_TYPE_HOOK, 0);
    return r;
}
__declspec(dllexport) int WINAPI cuGraphNodeGetDependentNodes_v2(void* hNode, void** dependentNodes, size_t* numDependentNodes, unsigned long long flags) {
    if (flags != 0) return CUDA_ERROR_INVALID_VALUE;
    return cuGraphNodeGetDependentNodes(hNode, dependentNodes, numDependentNodes);
}
__declspec(dllexport) int WINAPI cuGraphNodeGetDependencies(void* hNode, void** dependencies, size_t* numDependencies) {
    int r = (int)HIP_CALL(hipGraphNodeGetDependencies, hNode, dependencies, numDependencies);
    _ghost_trace_fast("cuGraphNodeGetDependencies", r, TRACE_TYPE_HOOK, 0);
    return r;
}
__declspec(dllexport) int WINAPI cuGraphNodeGetDependencies_v2(void* hNode, void** dependencies, size_t* numDependencies, unsigned long long flags) {
    if (flags != 0) return CUDA_ERROR_INVALID_VALUE;
    return cuGraphNodeGetDependencies(hNode, dependencies, numDependencies);
}
__declspec(dllexport) int WINAPI cuGraphGetEdges(void* hGraph, void** from, void** to, size_t* numEdges) {
    int r = (int)HIP_CALL(hipGraphGetEdges, hGraph, from, to, numEdges);
    _ghost_trace_fast("cuGraphGetEdges", r, TRACE_TYPE_HOOK, 0);
    return r;
}
__declspec(dllexport) int WINAPI cuGraphGetEdges_v2(void* hGraph, void** from, void** to, size_t* numEdges, unsigned long long flags) {
    if (flags != 0) return CUDA_ERROR_INVALID_VALUE;
    return cuGraphGetEdges(hGraph, from, to, numEdges);
}
__declspec(dllexport) int WINAPI cuGraphUpload(void* hGraphExec, void* hStream) {
    int r = (int)HIP_CALL(hipGraphUpload, hGraphExec, hStream);
    _ghost_trace_fast("cuGraphUpload", r, TRACE_TYPE_HOOK, 0);
    return r;
}
__declspec(dllexport) int WINAPI cuGraphUpload_ptsz(void* hGraphExec, void* hStream) { return cuGraphUpload(hGraphExec, hStream); }
__declspec(dllexport) int WINAPI cuGraphExecUpdate(void* hGraphExec, void* hGraph, void** hErrorNode_out, int* updateResult_out) {
    int r = (int)HIP_CALL(hipGraphExecUpdate, hGraphExec, hGraph, hErrorNode_out, updateResult_out);
    _ghost_trace_fast("cuGraphExecUpdate", r, TRACE_TYPE_HOOK, 0);
    return r;
}
__declspec(dllexport) int WINAPI cuGraphRetainUserObject(void* graph, void* object, unsigned int count, unsigned int flags) {
    int r = (int)HIP_CALL(hipGraphRetainUserObject, graph, object, count, flags);
    _ghost_trace_fast("cuGraphRetainUserObject", r, TRACE_TYPE_HOOK, 0);
    return r;
}
__declspec(dllexport) int WINAPI cuGraphReleaseUserObject(void* graph, void* object, unsigned int count) {
    int r = (int)HIP_CALL(hipGraphReleaseUserObject, graph, object, count);
    _ghost_trace_fast("cuGraphReleaseUserObject", r, TRACE_TYPE_HOOK, 0);
    return r;
}
__declspec(dllexport) int WINAPI cuUserObjectCreate(void** object_out, void* ptr, hipHostFn_ghost_t destroy, unsigned int initialRefcount, unsigned int flags) {
    int r = (int)HIP_CALL(hipUserObjectCreate, object_out, ptr, destroy, initialRefcount, flags);
    _ghost_trace_fast("cuUserObjectCreate", r, TRACE_TYPE_HOOK, 0);
    return r;
}
__declspec(dllexport) int WINAPI cuUserObjectRelease(void* object, unsigned int count) {
    int r = (int)HIP_CALL(hipUserObjectRelease, object, count);
    _ghost_trace_fast("cuUserObjectRelease", r, TRACE_TYPE_HOOK, 0);
    return r;
}
__declspec(dllexport) int WINAPI cuUserObjectRetain(void* object, unsigned int count) {
    int r = (int)HIP_CALL(hipUserObjectRetain, object, count);
    _ghost_trace_fast("cuUserObjectRetain", r, TRACE_TYPE_HOOK, 0);
    return r;
}
__declspec(dllexport) int WINAPI cuGraphNodeSetEnabled(void* hGraphExec, void* hNode, unsigned int isEnabled) {
    int r = (int)HIP_CALL(hipGraphNodeSetEnabled, hGraphExec, hNode, isEnabled);
    _ghost_trace_fast("cuGraphNodeSetEnabled", r, TRACE_TYPE_HOOK, 0);
    return r;
}
__declspec(dllexport) int WINAPI cuGraphNodeGetEnabled(void* hGraphExec, void* hNode, unsigned int* isEnabled) {
    int r = (int)HIP_CALL(hipGraphNodeGetEnabled, hGraphExec, hNode, isEnabled);
    _ghost_trace_fast("cuGraphNodeGetEnabled", r, TRACE_TYPE_HOOK, 0);
    return r;
}
/* Warp 1.17's stream-ordered allocator records the graph mem-alloc node it
   just created while the capture is open: it asks cuStreamGetCaptureInfo for
   the dependency list, calls cuGraphNodeGetType() on each node, and then
   cudaGraphMemAllocNodeGetParams() to match the returned pointer. ZLUDA stubs
   those queries with NOT_SUPPORTED (801), so wp_alloc_device_async could not
   register the allocation and later aborted. HIP implements both queries and
   CUmemAllocNodeParams matches hipMemAllocNodeParams byte for byte. */
__declspec(dllexport) int WINAPI cuGraphNodeGetType(void* hNode, int* type) {
    int r = (int)HIP_CALL(hipGraphNodeGetType, hNode, type);
    _ghost_trace_fast("cuGraphNodeGetType", r, TRACE_TYPE_HOOK, 0);
    return r;
}
__declspec(dllexport) int WINAPI cuGraphMemAllocNodeGetParams(void* hNode, void* params) {
    int r = (int)HIP_CALL(hipGraphMemAllocNodeGetParams, hNode, params);
    _ghost_trace_fast("cuGraphMemAllocNodeGetParams", r, TRACE_TYPE_HOOK, 0);
    return r;
}
__declspec(dllexport) int WINAPI cuGraphMemFreeNodeGetParams(void* hNode, void* params) {
    int r = (int)HIP_CALL(hipGraphMemFreeNodeGetParams, hNode, params);
    _ghost_trace_fast("cuGraphMemFreeNodeGetParams", r, TRACE_TYPE_HOOK, 0);
    return r;
}
/* IPC mempool handles are not exposed by this weld. Keep them unsupported
   rather than returning a bogus healthy handle. */
__declspec(dllexport) int WINAPI cuMemPoolExportToShareableHandle(void* handle, void* pool, int handleType, unsigned long long flags) { return CUDA_ERROR_NOT_SUPPORTED; }
__declspec(dllexport) int WINAPI cuMemPoolImportFromShareableHandle(void** pool, void* handle, int handleType, unsigned long long flags) { return CUDA_ERROR_NOT_SUPPORTED; }
__declspec(dllexport) int WINAPI cuMemPoolExportPointer(void* shareData, unsigned long long ptr) { return CUDA_ERROR_NOT_SUPPORTED; }
__declspec(dllexport) int WINAPI cuMemPoolImportPointer(unsigned long long* ptr, void* pool, void* shareData) { return CUDA_ERROR_NOT_SUPPORTED; }

/* --- UVM / Managed Memory (NOT SUPPORTED) --- */
__declspec(dllexport) int WINAPI cuMemAllocManaged(unsigned long long* dptr, size_t bytesize, unsigned int flags) { _ghost_trace_fast("cuMemAllocManaged", CUDA_ERROR_NOT_SUPPORTED, TRACE_TYPE_SPOOF, 0); return CUDA_ERROR_NOT_SUPPORTED; }
__declspec(dllexport) int WINAPI cuMemPrefetchAsync(unsigned long long devPtr, size_t count, int dstDevice, void* hStream) { return CUDA_ERROR_NOT_SUPPORTED; }
__declspec(dllexport) int WINAPI cuMemAdvise(unsigned long long devPtr, size_t count, int advice, int device) { return CUDA_ERROR_NOT_SUPPORTED; }

/* --- Memcpy (ZLUDA Forwarded) --- */
__declspec(dllexport) int WINAPI cuMemcpyHtoD_v2(unsigned long long dst, const void* src, size_t bytes) { FORWARD_TO_ZLUDA(cuMemcpyHtoD_v2, int, (unsigned long long, const void*, size_t), dst, src, bytes); }
__declspec(dllexport) int WINAPI cuMemcpyDtoH_v2(void* dst, unsigned long long src, size_t bytes) { FORWARD_TO_ZLUDA(cuMemcpyDtoH_v2, int, (void*, unsigned long long, size_t), dst, src, bytes); }
__declspec(dllexport) int WINAPI cuMemcpyDtoD_v2(unsigned long long dst, unsigned long long src, size_t bytes) { FORWARD_TO_ZLUDA(cuMemcpyDtoD_v2, int, (unsigned long long, unsigned long long, size_t), dst, src, bytes); }
__declspec(dllexport) int WINAPI cuMemcpyHtoDAsync_v2(unsigned long long dst, const void* src, size_t bytes, void* hStream) { FORWARD_TO_ZLUDA(cuMemcpyHtoDAsync_v2, int, (unsigned long long, const void*, size_t, void*), dst, src, bytes, hStream); }
__declspec(dllexport) int WINAPI cuMemcpyDtoHAsync_v2(void* dst, unsigned long long src, size_t bytes, void* hStream) { FORWARD_TO_ZLUDA(cuMemcpyDtoHAsync_v2, int, (void*, unsigned long long, size_t, void*), dst, src, bytes, hStream); }
__declspec(dllexport) int WINAPI cuMemcpyDtoDAsync_v2(unsigned long long dst, unsigned long long src, size_t bytes, void* hStream) { FORWARD_TO_ZLUDA(cuMemcpyDtoDAsync_v2, int, (unsigned long long, unsigned long long, size_t, void*), dst, src, bytes, hStream); }
/* CUcontext is a 64-bit handle, not an int: truncating it would pass a bogus
   context to ZLUDA on multi-GPU/peer copies. */
__declspec(dllexport) int WINAPI cuMemcpyPeerAsync(unsigned long long dst, void* dstCtx, unsigned long long src, void* srcCtx, size_t bytes, void* hStream) { FORWARD_TO_ZLUDA(cuMemcpyPeerAsync, int, (unsigned long long, void*, unsigned long long, void*, size_t, void*), dst, dstCtx, src, srcCtx, bytes, hStream); }
/* Both async copy entry points take the stream as a SECOND argument.  They
   used to be exported with only pCopy, so ZLUDA received a garbage stream
   from RDX and the copy was either misplaced or silently dropped. */
__declspec(dllexport) int WINAPI cuMemcpy3DAsync_v2(const void* pCopy, void* hStream) { FORWARD_TO_ZLUDA(cuMemcpy3DAsync_v2, int, (const void*, void*), pCopy, hStream); }
__declspec(dllexport) int WINAPI cuMemcpy2D_v2(const void* pCopy) { FORWARD_TO_ZLUDA(cuMemcpy2D_v2, int, (const void*), pCopy); }
__declspec(dllexport) int WINAPI cuMemcpy2DUnaligned_v2(const void* pCopy) { FORWARD_TO_ZLUDA(cuMemcpy2DUnaligned_v2, int, (const void*), pCopy); }
__declspec(dllexport) int WINAPI cuMemcpy2DAsync_v2(const void* pCopy, void* hStream) { FORWARD_TO_ZLUDA(cuMemcpy2DAsync_v2, int, (const void*, void*), pCopy, hStream); }

/* --- Memset (ZLUDA Forwarded) --- */
__declspec(dllexport) int WINAPI cuMemsetD8_v2(unsigned long long dst, unsigned char uc, size_t N) { FORWARD_TO_ZLUDA(cuMemsetD8_v2, int, (unsigned long long, unsigned char, size_t), dst, uc, N); }
__declspec(dllexport) int WINAPI cuMemsetD16_v2(unsigned long long dst, unsigned short us, size_t N) { FORWARD_TO_ZLUDA(cuMemsetD16_v2, int, (unsigned long long, unsigned short, size_t), dst, us, N); }
__declspec(dllexport) int WINAPI cuMemsetD32_v2(unsigned long long dst, unsigned int ui, size_t N) { FORWARD_TO_ZLUDA(cuMemsetD32_v2, int, (unsigned long long, unsigned int, size_t), dst, ui, N); }
__declspec(dllexport) int WINAPI cuMemsetD8Async(unsigned long long dst, unsigned char uc, size_t N, void* hStream) { FORWARD_TO_ZLUDA(cuMemsetD8Async, int, (unsigned long long, unsigned char, size_t, void*), dst, uc, N, hStream); }
__declspec(dllexport) int WINAPI cuMemsetD32Async(unsigned long long dst, unsigned int ui, size_t N, void* hStream) { FORWARD_TO_ZLUDA(cuMemsetD32Async, int, (unsigned long long, unsigned int, size_t, void*), dst, ui, N, hStream); }

/* --- Streams (ZLUDA Forwarded) --- */
__declspec(dllexport) int WINAPI cuStreamCreate(void** stream, unsigned int flags) { FORWARD_TO_ZLUDA(cuStreamCreate, int, (void**, unsigned int), stream, flags); }
__declspec(dllexport) int WINAPI cuStreamCreateWithPriority(void** phStream, unsigned int flags, int priority) { FORWARD_TO_ZLUDA(cuStreamCreateWithPriority, int, (void**, unsigned int, int), phStream, flags, priority); }
__declspec(dllexport) int WINAPI cuStreamDestroy_v2(void* stream) { FORWARD_TO_ZLUDA(cuStreamDestroy_v2, int, (void*), stream); }
__declspec(dllexport) int WINAPI cuStreamWaitEvent(void* hStream, void* hEvent, unsigned int Flags) { FORWARD_TO_ZLUDA(cuStreamWaitEvent, int, (void*, void*, unsigned int), hStream, hEvent, Flags); }
__declspec(dllexport) int WINAPI cuStreamQuery(void* hStream) { FORWARD_TO_ZLUDA(cuStreamQuery, int, (void*), hStream); }
__declspec(dllexport) int WINAPI cuStreamSynchronize(void* hStream) {
    t_NestingDepth++;
    uint64_t start_t = GetTimeMicroseconds();
    typedef int (WINAPI *PFN_t)(void*);
    static PFN_t pfn = NULL;
    if (!pfn) { ensure_zluda_loaded(); if (gZluda) pfn = (PFN_t)GetProcAddress(gZluda, "cuStreamSynchronize"); }
    int result = 0;
    if (!pfn) {
        _ghost_trace_fast("ZLUDA_MISSING:cuStreamSynchronize", -1, TRACE_TYPE_ERROR, GetTimeMicroseconds() - start_t);
        t_NestingDepth--;
        return result;
    }
    result = pfn(hStream);
    uint64_t us = GetTimeMicroseconds() - start_t;
    _ghost_trace_fast("cuStreamSynchronize", result, TRACE_TYPE_FORWARD, us);
    if (result != 0 && ghost_ptx_probe_on())
        ghost_ptx_probe("SYNC_STREAM stream=%p rc=%d us=%llu tid=%lu", hStream, result, (unsigned long long)us, (unsigned long)GetCurrentThreadId());
    t_NestingDepth--;
    return result;
}
__declspec(dllexport) int WINAPI cuLaunchHostFunc(void* hStream, GhostHostFn fn, void* userData) { FORWARD_TO_ZLUDA(cuLaunchHostFunc, int, (void*, GhostHostFn, void*), hStream, fn, userData); }
__declspec(dllexport) int WINAPI cuProfilerStart(void) {
    typedef int (WINAPI *PFN_t)(void);
    static PFN_t pfn = NULL;
    if (!pfn) { ensure_zluda_loaded(); if (gZluda) pfn = (PFN_t)GetProcAddress(gZluda, "cuProfilerStart"); }
    if (!pfn) return 0;
    return pfn();
}
__declspec(dllexport) int WINAPI cuProfilerStop(void) {
    typedef int (WINAPI *PFN_t)(void);
    static PFN_t pfn = NULL;
    if (!pfn) { ensure_zluda_loaded(); if (gZluda) pfn = (PFN_t)GetProcAddress(gZluda, "cuProfilerStop"); }
    if (!pfn) return 0;
    return pfn();
}
__declspec(dllexport) int WINAPI cuCtxGetStreamPriorityRange(int* leastPriority, int* greatestPriority) { if (leastPriority) *leastPriority = 0; if (greatestPriority) *greatestPriority = 0; return 0; }

/* --- Events (ZLUDA Forwarded) --- */
__declspec(dllexport) int WINAPI cuEventCreate(void** event, unsigned int flags) { FORWARD_TO_ZLUDA(cuEventCreate, int, (void**, unsigned int), event, flags); }
__declspec(dllexport) int WINAPI cuEventRecord(void* event, void* stream) { FORWARD_TO_ZLUDA(cuEventRecord, int, (void*, void*), event, stream); }
__declspec(dllexport) int WINAPI cuEventRecordWithFlags(void* event, void* stream, unsigned int flags) { FORWARD_TO_ZLUDA(cuEventRecordWithFlags, int, (void*, void*, unsigned int), event, stream, flags); }
__declspec(dllexport) int WINAPI cuEventSynchronize(void* event) { FORWARD_TO_ZLUDA(cuEventSynchronize, int, (void*), event); }
__declspec(dllexport) int WINAPI cuEventQuery(void* hEvent) { FORWARD_TO_ZLUDA(cuEventQuery, int, (void*), hEvent); }
__declspec(dllexport) int WINAPI cuEventDestroy_v2(void* hEvent) { FORWARD_TO_ZLUDA(cuEventDestroy_v2, int, (void*), hEvent); }

/* --- Kernel Launch (ZLUDA Forwarded) --- */
__declspec(dllexport) int WINAPI cuLaunchKernel(void* f, unsigned int gx, unsigned int gy, unsigned int gz, unsigned int bx, unsigned int by, unsigned int bz, unsigned int sharedMemBytes, void* hStream, void** kernelParams, void** extra) {
    t_NestingDepth++;
    uint64_t start_t = GetTimeMicroseconds();
    typedef int (WINAPI *PFN_t)(void*, unsigned int, unsigned int, unsigned int, unsigned int, unsigned int, unsigned int, unsigned int, void*, void**, void**);
    static PFN_t pfn = NULL;
    if (!pfn) { ensure_zluda_loaded(); if (gZluda) pfn = (PFN_t)GetProcAddress(gZluda, "cuLaunchKernel"); }
    if (!pfn) {
        _ghost_trace_fast("ZLUDA_MISSING:cuLaunchKernel", -1, TRACE_TYPE_ERROR, GetTimeMicroseconds() - start_t);
        t_NestingDepth--;
        return 0;
    }
    int result = pfn(f, gx, gy, gz, bx, by, bz, sharedMemBytes, hStream, kernelParams, extra);
    uint64_t us = GetTimeMicroseconds() - start_t;
    _ghost_trace_fast("cuLaunchKernel", result, TRACE_TYPE_FORWARD, us);
    if (ghost_ptx_probe_on()) {
        std::string kname = ghost_kernel_name_get(f);
        int sync_rc = -1;
        unsigned long long sync_us = 0;
        bool do_sync = false;
        const char* block = getenv("CUDA_LAUNCH_BLOCKING");
        if (block && block[0] && block[0] != '0') do_sync = true;
        if (!do_sync) {
            if (ghost_kernel_first_launch(f)) do_sync = true;
            else if (kname.find("Trimesh") != std::string::npos ||
                     kname.find("trimesh") != std::string::npos ||
                     kname.find("midphaseGeneratePairs") != std::string::npos ||
                     kname.find("sortTriangleIndices") != std::string::npos ||
                     kname.find("sphereNphase") != std::string::npos ||
                     kname.find("triangleTriangle") != std::string::npos ||
                     kname.find("initializeManifolds") != std::string::npos ||
                     kname.find("prepareLostFoundPairs") != std::string::npos ||
                     kname.find("updateFrictionPatches") != std::string::npos ||
                     kname.find("convexCore") != std::string::npos ||
                     kname.compare(0, 3, "ps_") == 0) do_sync = true;
        }
        if (do_sync) {
            typedef int (WINAPI *PFN_S)(void*);
            static PFN_S psync = NULL;
            if (!psync && gZluda) psync = (PFN_S)GetProcAddress(gZluda, "cuStreamSynchronize");
            if (psync) {
                uint64_t ts = GetTimeMicroseconds();
                sync_rc = psync(hStream);
                sync_us = GetTimeMicroseconds() - ts;
                if (sync_rc != 0 && sync_rc != 600) {
                    char tb[256];
                    sprintf_s(tb, sizeof(tb), "KERNEL_SYNC_FAIL name=%s rc=%d", kname.c_str(), sync_rc);
                    _ghost_trace_fast(tb, sync_rc, TRACE_TYPE_ERROR, 0);
                    ghost_ptx_probe("KERNEL_SYNC_FAIL name=%s func=%p grid=%ux%ux%u block=%ux%ux%u stream=%p rc=%d tid=%lu",
                        kname.c_str(), f, gx, gy, gz, bx, by, bz, hStream, sync_rc, (unsigned long)GetCurrentThreadId());
                }
            }
        }
        ghost_ptx_probe("LAUNCH name=%s func=%p grid=%ux%ux%u block=%ux%ux%u shmem=%u stream=%p rc=%d sync_rc=%d sync_us=%llu us=%llu tid=%lu",
            kname.c_str(), f, gx, gy, gz, bx, by, bz, sharedMemBytes, hStream, result, sync_rc, sync_us, (unsigned long long)us, (unsigned long)GetCurrentThreadId());
    }
    t_NestingDepth--;
    return result;
}
__declspec(dllexport) int WINAPI cuLaunchCooperativeKernel(void* f, unsigned int gridDimX, unsigned int gridDimY, unsigned int gridDimZ, unsigned int blockDimX, unsigned int blockDimY, unsigned int blockDimZ, unsigned int sharedMemBytes, void* hStream, void** kernelParams) { return 0; }
__declspec(dllexport) int WINAPI cuTensorMapEncodeTiled(void* tensorMap, int tensorDataType, unsigned int tensorRank, void* globalAddress, const unsigned long long* globalDim, const unsigned long long* globalStrides, const unsigned int* boxDim, const unsigned int* elementStrides, int interleave, int swizzle, int l2Promotion, int oobFill) { return 0; }

/* --- Texture & Array (Local Stubs) --- */
__declspec(dllexport) int WINAPI cuTexObjectCreate(void** pTexObject, const void* pResDesc, const void* pTexDesc, const void* pResViewDesc) { if (pTexObject) *pTexObject = (void*)0x7000; return 0; }
__declspec(dllexport) int WINAPI cuTexObjectDestroy(void* texObject) { return 0; }
__declspec(dllexport) int WINAPI cuArray3DCreate_v2(void** pHandle, const void* pAllocateArray) { if (pHandle) *pHandle = (void*)0x7001; return 0; }
__declspec(dllexport) int WINAPI cuArrayDestroy(void* hArray) { return 0; }

/* --- Linker ---
   Implemented above as the Ghost PTX pass-through linker; the old fake
   stubs returned pointer 0x8001, which made cuModuleLoadData fail. */

/* --- Error Handling --- */
__declspec(dllexport) int WINAPI cuGetErrorName(int error, const char** pStr) {
    if (!pStr) return 1;
    switch (error) {
        case 0:   *pStr = "CUDA_SUCCESS"; break;
        case 1:   *pStr = "CUDA_ERROR_INVALID_VALUE"; break;
        case 2:   *pStr = "CUDA_ERROR_OUT_OF_MEMORY"; break;
        case 3:   *pStr = "CUDA_ERROR_NOT_INITIALIZED"; break;
        case 4:   *pStr = "CUDA_ERROR_DEINITIALIZED"; break;
        case 100: *pStr = "CUDA_ERROR_NO_DEVICE"; break;
        case 101: *pStr = "CUDA_ERROR_INVALID_DEVICE"; break;
        case 201: *pStr = "CUDA_ERROR_INVALID_CONTEXT"; break;
        case 202: *pStr = "CUDA_ERROR_CONTEXT_ALREADY_CURRENT"; break;
        case 400: *pStr = "CUDA_ERROR_INVALID_HANDLE"; break;
        case 700: *pStr = "CUDA_ERROR_ILLEGAL_ADDRESS"; break;
        case 701: *pStr = "CUDA_ERROR_LAUNCH_OUT_OF_RESOURCES"; break;
        case 719: *pStr = "CUDA_ERROR_LAUNCH_FAILED"; break;
        case 801: *pStr = "CUDA_ERROR_NOT_SUPPORTED"; break;
        case 999: *pStr = "CUDA_ERROR_UNKNOWN"; break;
        default:  *pStr = "CUDA_ERROR_UNKNOWN"; break;
    }
    return 0;
}
__declspec(dllexport) int WINAPI cuGetErrorString(int error, const char** pStr) {
    if (!pStr) return 1;
    switch (error) {
        case 0:   *pStr = "no error"; break;
        case 1:   *pStr = "invalid argument"; break;
        case 2:   *pStr = "out of memory"; break;
        case 3:   *pStr = "not initialized"; break;
        case 4:   *pStr = "deinitialized"; break;
        case 100: *pStr = "no CUDA-capable device is detected"; break;
        case 101: *pStr = "invalid device ordinal"; break;
        case 201: *pStr = "invalid device context"; break;
        case 202: *pStr = "context is already current"; break;
        case 400: *pStr = "invalid resource handle"; break;
        case 700: *pStr = "an illegal memory access was encountered"; break;
        case 701: *pStr = "too many resources requested for launch"; break;
        case 719: *pStr = "unspecified launch failure"; break;
        case 801: *pStr = "operation not supported"; break;
        case 999: *pStr = "unknown error"; break;
        default:  *pStr = "unknown error"; break;
    }
    return 0;
}

/* ================================================================ */
/* VULKAN INTEROP - WELD OVERRIDES (Local Surgical Handoff via HIP) */
/* Phase 1: Full CUDA->HIP external memory/semaphore bridge with     */
/*          brute-force sync fallback if semaphores unsupported       */
/* ================================================================ */
static int g_SemaphoreBruteForce = 0; /* Auto-activates if hipImportExternalSemaphore fails */

__declspec(dllexport) int WINAPI cuImportExternalMemory(void** extMem_out, const void* memHandleDesc) {
    if (!extMem_out || !memHandleDesc) return 1;
    /* The CUDA and HIP descriptor structs have identical layouts by design */
    int status = (int)HIP_CALL(hipImportExternalMemory, (hipExternalMemory_t*)extMem_out, (const hipExternalMemoryHandleDesc*)memHandleDesc);
    char tb[256];
    sprintf_s(tb, sizeof(tb), "cuImportExternalMemory: HIP returned %d, extMem=%p", status, *extMem_out);
    _ghost_trace_extra(tb, status, status == 0 ? TRACE_TYPE_SPOOF : TRACE_TYPE_ERROR, 0, "");
    GhostProbeExtMemHandleDesc d = {};
    d = *(const GhostProbeExtMemHandleDesc*)memHandleDesc;
    if (d.type == 1)
        ghost_mem_probe("EXTMEM cuImportExternalMemory type=%u fd=%d size=%llu flags=0x%X rc=%d extMem=%p",
            d.type, d.handle.fd, d.size, d.flags, status, (status == 0 ? *extMem_out : NULL));
    else
        ghost_mem_probe("EXTMEM cuImportExternalMemory type=%u handle=%p name=%p size=%llu flags=0x%X rc=%d extMem=%p",
            d.type, d.handle.win32.handle, d.handle.win32.name, d.size, d.flags, status,
            (status == 0 ? *extMem_out : NULL));
    return status;
}

__declspec(dllexport) int WINAPI cuExternalMemoryGetMappedBuffer(unsigned long long* devPtr, void* extMem, const void* bufferDesc) {
    if (!devPtr) return 1;
    void* tempPtr = NULL;
    int status = (int)HIP_CALL(hipExternalMemoryGetMappedBuffer, &tempPtr, (hipExternalMemory_t)extMem, (const hipExternalMemoryBufferDesc*)bufferDesc);
    if (status == 0) *devPtr = (unsigned long long)tempPtr;
    char tb[256];
    sprintf_s(tb, sizeof(tb), "cuExternalMemoryGetMappedBuffer: HIP returned %d, devPtr=%p", status, tempPtr);
    _ghost_trace_extra(tb, status, status == 0 ? TRACE_TYPE_SPOOF : TRACE_TYPE_ERROR, 0, "");
    GhostProbeExtMemBufferDesc b = {};
    if (bufferDesc) b = *(const GhostProbeExtMemBufferDesc*)bufferDesc;
    ghost_mem_probe("EXTMEM cuExternalMemoryGetMappedBuffer extMem=%p offset=%llu size=%llu flags=0x%X rc=%d devPtr=%p",
        extMem, b.offset, b.size, b.flags, status, tempPtr);
    return status;
}

__declspec(dllexport) int WINAPI cuExternalMemoryGetMappedMipmappedArray(void* mipmap, void* extMem, const void* mipmapDesc) {
    if (!mipmap || !mipmapDesc) return 1;
    *(void**)mipmap = NULL;
    hipExternalMemoryMipmappedArrayDesc hipDesc;
    if (!ghost_translate_mipmap_desc(mipmapDesc, &hipDesc)) {
        _ghost_trace_extra("cuExternalMemoryGetMappedMipmappedArray: unsupported CUDA array descriptor", 1, TRACE_TYPE_ERROR, 0, "");
        ghost_mem_probe("EXTMEM cuExternalMemoryGetMappedMipmappedArray extMem=%p unsupported_desc=1", extMem);
        return 1;
    }
    int status = (int)HIP_CALL(hipExternalMemoryGetMappedMipmappedArray, (hipMipmappedArray_t*)mipmap, (hipExternalMemory_t)extMem, &hipDesc);
    const GhostCudaExternalMemoryMipmappedArrayDesc* c =
        (const GhostCudaExternalMemoryMipmappedArrayDesc*)mipmapDesc;
    char tb[256];
    sprintf_s(tb, sizeof(tb), "cuExternalMemoryGetMappedMipmappedArray: HIP returned %d (fmt=0x%X ch=%u %llux%llux%llu lv=%u)",
        status, c->arrayDesc.Format, c->arrayDesc.NumChannels,
        (unsigned long long)c->arrayDesc.Width, (unsigned long long)c->arrayDesc.Height,
        (unsigned long long)c->arrayDesc.Depth, c->numLevels);
    _ghost_trace_extra(tb, status, status == 0 ? TRACE_TYPE_SPOOF : TRACE_TYPE_ERROR, 0, "");
    ghost_mem_probe("EXTMEM cuExternalMemoryGetMappedMipmappedArray extMem=%p offset=%llu fmt=0x%X ch=%u w=%llu h=%llu d=%llu flags=0x%X levels=%u rc=%d mipmap=%p",
        extMem, c->offset, c->arrayDesc.Format, c->arrayDesc.NumChannels,
        (unsigned long long)c->arrayDesc.Width, (unsigned long long)c->arrayDesc.Height,
        (unsigned long long)c->arrayDesc.Depth, c->arrayDesc.Flags, c->numLevels,
        status, (status == 0 ? *(void**)mipmap : NULL));
    return status;
}

__declspec(dllexport) int WINAPI cuImportExternalSemaphore(void** extSem_out, const void* semHandleDesc) {
    if (!extSem_out || !semHandleDesc) return 1;
    int status = (int)HIP_CALL(hipImportExternalSemaphore, (hipExternalSemaphore_t*)extSem_out, (const hipExternalSemaphoreHandleDesc*)semHandleDesc);
    char tb[256];
    sprintf_s(tb, sizeof(tb), "cuImportExternalSemaphore: HIP returned %d, extSem=%p", status, *extSem_out);
    _ghost_trace_extra(tb, status, status == 0 ? TRACE_TYPE_SPOOF : TRACE_TYPE_ERROR, 0, "");
    /* Brute-force fallback: if HIP doesn't support semaphores, fake it */
    if (status != 0) {
        _ghost_trace_extra("WARNING: hipImportExternalSemaphore FAILED - activating brute-force sync (hipStreamSynchronize) fallback!", 0, TRACE_TYPE_ERROR, 0, "");
        g_SemaphoreBruteForce = 1;
        *extSem_out = (void*)(uintptr_t)0xDEADBEEF; /* dummy handle */
        return 0; /* report success — we'll sync via stream instead */
    }
    return status;
}

__declspec(dllexport) int WINAPI cuWaitExternalSemaphoresAsync(const void* extSemArray, const void* paramsArray, unsigned int numExtSems, void* stream) {
    if (g_SemaphoreBruteForce) {
        _ghost_trace_fast("cuWaitExternalSemaphoresAsync[BRUTE_FORCE]", 0, TRACE_TYPE_SPOOF, 0);
        HIP_CALL(hipStreamSynchronize, (hipStream_t)stream);
        return 0;
    }
    int status = (int)HIP_CALL(hipWaitExternalSemaphoresAsync, (const hipExternalSemaphore_t*)extSemArray, (const hipExternalSemaphoreWaitParams*)paramsArray, numExtSems, (hipStream_t)stream);
    _ghost_trace_fast("cuWaitExternalSemaphoresAsync", status, status == 0 ? TRACE_TYPE_SPOOF : TRACE_TYPE_ERROR, 0);
    return status;
}

__declspec(dllexport) int WINAPI cuSignalExternalSemaphoresAsync(const void* extSemArray, const void* paramsArray, unsigned int numExtSems, void* stream) {
    if (g_SemaphoreBruteForce) {
        _ghost_trace_fast("cuSignalExternalSemaphoresAsync[BRUTE_FORCE]", 0, TRACE_TYPE_SPOOF, 0);
        HIP_CALL(hipStreamSynchronize, (hipStream_t)stream);
        return 0;
    }
    int status = (int)HIP_CALL(hipSignalExternalSemaphoresAsync, (const hipExternalSemaphore_t*)extSemArray, (const hipExternalSemaphoreSignalParams*)paramsArray, numExtSems, (hipStream_t)stream);
    _ghost_trace_fast("cuSignalExternalSemaphoresAsync", status, status == 0 ? TRACE_TYPE_SPOOF : TRACE_TYPE_ERROR, 0);
    return status;
}

__declspec(dllexport) int WINAPI cuDestroyExternalMemory(void* extMem) {
    _ghost_trace_fast("cuDestroyExternalMemory", 0, TRACE_TYPE_SPOOF, 0);
    int r = (int)HIP_CALL(hipDestroyExternalMemory, (hipExternalMemory_t)extMem);
    ghost_mem_probe("EXTMEM cuDestroyExternalMemory extMem=%p rc=%d", extMem, r);
    return r;
}
__declspec(dllexport) int WINAPI cuDestroyExternalSemaphore(void* extSem) {
    _ghost_trace_fast("cuDestroyExternalSemaphore", 0, TRACE_TYPE_SPOOF, 0);
    if (g_SemaphoreBruteForce) return 0; /* dummy handle, nothing to destroy */
    return (int)HIP_CALL(hipDestroyExternalSemaphore, (hipExternalSemaphore_t)extSem);
}


/* ================================================================ */
/* LAYER 2.5: CUDA RUNTIME API (HIP Direct - cudart64_12 surface)   */
/*   Every call is traced with [RUNTIME] tag for full visibility     */
/* ================================================================ */

#define CUDART_TRACED(name, hip_call) \
    uint64_t _start = GetTimeMicroseconds(); \
    int _r = (int)(hip_call); \
    _ghost_trace_fast(name, _r, TRACE_TYPE_RUNTIME, GetTimeMicroseconds() - _start); \
    return _r;

__declspec(dllexport) int WINAPI cudaMalloc(void** devPtr, size_t size) {
    uint64_t t0 = GetTimeMicroseconds();
    int r = (int)HIP_CALL(hipMalloc, devPtr, size);
    uint64_t us = GetTimeMicroseconds() - t0;
    _ghost_trace_fast("cudaMalloc", r, TRACE_TYPE_RUNTIME, us);
    size_t live = 0, count = 0, prev = 0;
    unsigned long long ptr = (devPtr && r == 0) ? (unsigned long long)*devPtr : 0ULL;
    if (r == 0 && ptr) ghost_cuda_live_note_alloc(ptr, size, &prev, &live, &count);
    else ghost_cuda_live_snapshot(&live, &count);
    ghost_mem_probe("RUNTIME cudaMalloc bytes=%llu rc=%d ptr=0x%llX prev=%llu live=%llu count=%llu us=%llu",
        (unsigned long long)size, r, ptr, (unsigned long long)prev,
        (unsigned long long)live, (unsigned long long)count, (unsigned long long)us);
    return r;
}
__declspec(dllexport) int WINAPI cudaFree(void* devPtr) {
    uint64_t t0 = GetTimeMicroseconds();
    int r = (int)HIP_CALL(hipFree, devPtr);
    uint64_t us = GetTimeMicroseconds() - t0;
    _ghost_trace_fast("cudaFree", r, TRACE_TYPE_RUNTIME, us);
    size_t found = 0, live = 0, count = 0;
    if (r == 0) ghost_cuda_live_note_free((unsigned long long)devPtr, &found, &live, &count);
    else ghost_cuda_live_snapshot(&live, &count);
    ghost_mem_probe("RUNTIME cudaFree ptr=%p rc=%d found=%llu live=%llu count=%llu us=%llu",
        devPtr, r, (unsigned long long)found, (unsigned long long)live,
        (unsigned long long)count, (unsigned long long)us);
    return r;
}
__declspec(dllexport) int WINAPI cudaMemcpy(void* dst, const void* src, size_t count, int kind) { CUDART_TRACED("cudaMemcpy", HIP_CALL(hipMemcpy, dst, src, count, (hipMemcpyKind)kind)); }
__declspec(dllexport) int WINAPI cudaMemcpyAsync(void* dst, const void* src, size_t count, int kind, void* stream) { CUDART_TRACED("cudaMemcpyAsync", HIP_CALL(hipMemcpyAsync, dst, src, count, (hipMemcpyKind)kind, (hipStream_t)stream)); }
__declspec(dllexport) int WINAPI cudaMemset(void* devPtr, int value, size_t count) { CUDART_TRACED("cudaMemset", HIP_CALL(hipMemset, devPtr, value, count)); }
__declspec(dllexport) int WINAPI cudaMemsetAsync(void* devPtr, int value, size_t count, void* stream) { CUDART_TRACED("cudaMemsetAsync", HIP_CALL(hipMemsetAsync, devPtr, value, count, (hipStream_t)stream)); }
__declspec(dllexport) int WINAPI cudaMemGetInfo(size_t* free, size_t* total) { 
    size_t f = 0, t = 0;
    ghost_get_mem_info_probe("cudaMemGetInfo(runtime)", &f, &t);
    if (free) *free = f;
    if (total) *total = t;
    char tb[160];
    sprintf_s(tb, sizeof(tb), "cudaMemGetInfo -> free=%llu total=%llu",
        (unsigned long long)f, (unsigned long long)t);
    _ghost_trace_fast(tb, 0, TRACE_TYPE_RUNTIME, 0);
    ghost_mem_probe("RUNTIME cudaMemGetInfo reportedFree=%llu reportedTotal=%llu",
        (unsigned long long)(free ? *free : 0), (unsigned long long)(total ? *total : 0));
    return 0; 
}
__declspec(dllexport) int WINAPI cudaGetDeviceCount(int* count) { CUDART_TRACED("cudaGetDeviceCount", HIP_CALL(hipGetDeviceCount, count)); }
__declspec(dllexport) int WINAPI cudaGetDevice(int* device) { CUDART_TRACED("cudaGetDevice", HIP_CALL(hipGetDevice, device)); }
__declspec(dllexport) int WINAPI cudaSetDevice(int device) { CUDART_TRACED("cudaSetDevice", HIP_CALL(hipSetDevice, device)); }
__declspec(dllexport) int WINAPI cudaDeviceSynchronize() { CUDART_TRACED("cudaDeviceSynchronize", HIP_CALL(hipDeviceSynchronize)); }
__declspec(dllexport) int WINAPI cudaGetLastError() { CUDART_TRACED("cudaGetLastError", HIP_CALL(hipGetLastError)); }
__declspec(dllexport) int WINAPI cudaGetErrorName(int error, const char** pStr) { if (pStr) *pStr = "cudaSuccess"; _ghost_trace_fast("cudaGetErrorName", 0, TRACE_TYPE_RUNTIME, 0); return 0; }
__declspec(dllexport) int WINAPI cudaGetErrorString(int error, const char** pStr) { if (pStr) *pStr = "cudaSuccess"; _ghost_trace_fast("cudaGetErrorString", 0, TRACE_TYPE_RUNTIME, 0); return 0; }
__declspec(dllexport) int WINAPI cudaStreamCreate(void** pStream) { CUDART_TRACED("cudaStreamCreate", HIP_CALL(hipStreamCreate, (hipStream_t*)pStream)); }
__declspec(dllexport) int WINAPI cudaStreamDestroy(void* stream) { CUDART_TRACED("cudaStreamDestroy", HIP_CALL(hipStreamDestroy, (hipStream_t)stream)); }
__declspec(dllexport) int WINAPI cudaStreamSynchronize(void* stream) { CUDART_TRACED("cudaStreamSynchronize", HIP_CALL(hipStreamSynchronize, (hipStream_t)stream)); }
__declspec(dllexport) int WINAPI cudaEventCreate(void** event) { CUDART_TRACED("cudaEventCreate", HIP_CALL(hipEventCreate, (hipEvent_t*)event)); }
__declspec(dllexport) int WINAPI cudaEventRecord(void* event, void* stream) { CUDART_TRACED("cudaEventRecord", HIP_CALL(hipEventRecord, (hipEvent_t)event, (hipStream_t)stream)); }
__declspec(dllexport) int WINAPI cudaEventSynchronize(void* event) { CUDART_TRACED("cudaEventSynchronize", HIP_CALL(hipEventSynchronize, (hipEvent_t)event)); }
__declspec(dllexport) int WINAPI cudaImportExternalMemory(void** extMem_out, const void* memHandleDesc) {
    uint64_t t0 = GetTimeMicroseconds();
    int r = (int)HIP_CALL(hipImportExternalMemory, (hipExternalMemory_t*)extMem_out, (const hipExternalMemoryHandleDesc*)memHandleDesc);
    uint64_t us = GetTimeMicroseconds() - t0;
    _ghost_trace_fast("cudaImportExternalMemory", r, TRACE_TYPE_RUNTIME, us);
    GhostProbeExtMemHandleDesc d = {};
    if (memHandleDesc) d = *(const GhostProbeExtMemHandleDesc*)memHandleDesc;
    if (d.type == 1)
        ghost_mem_probe("RUNTIME cudaImportExternalMemory type=%u fd=%d size=%llu flags=0x%X rc=%d extMem=%p",
            d.type, d.handle.fd, d.size, d.flags, r, (extMem_out && r == 0 ? *extMem_out : NULL));
    else
        ghost_mem_probe("RUNTIME cudaImportExternalMemory type=%u handle=%p name=%p size=%llu flags=0x%X rc=%d extMem=%p",
            d.type, d.handle.win32.handle, d.handle.win32.name, d.size, d.flags, r,
            (extMem_out && r == 0 ? *extMem_out : NULL));
    return r;
}
__declspec(dllexport) int WINAPI cudaExternalMemoryGetMappedBuffer(void** devPtr, void* extMem, const void* bufferDesc) {
    uint64_t t0 = GetTimeMicroseconds();
    int r = (int)HIP_CALL(hipExternalMemoryGetMappedBuffer, devPtr, (hipExternalMemory_t*)extMem, (const hipExternalMemoryBufferDesc*)bufferDesc);
    uint64_t us = GetTimeMicroseconds() - t0;
    _ghost_trace_fast("cudaExternalMemoryGetMappedBuffer", r, TRACE_TYPE_RUNTIME, us);
    GhostProbeExtMemBufferDesc b = {};
    if (bufferDesc) b = *(const GhostProbeExtMemBufferDesc*)bufferDesc;
    ghost_mem_probe("RUNTIME cudaExternalMemoryGetMappedBuffer extMem=%p offset=%llu size=%llu flags=0x%X rc=%d devPtr=%p",
        extMem, b.offset, b.size, b.flags, r, (devPtr && r == 0 ? *devPtr : NULL));
    return r;
}
__declspec(dllexport) int WINAPI cudaDriverGetVersion(int *driverVersion) { if (driverVersion) *driverVersion = GHOST_CUDA_DRIVER_VERSION; _ghost_trace_fast("cudaDriverGetVersion", 0, TRACE_TYPE_RUNTIME, 0); return 0; }
__declspec(dllexport) int WINAPI cudaRuntimeGetVersion(int *runtimeVersion) { if (runtimeVersion) *runtimeVersion = GHOST_CUDA_RUNTIME_VERSION; _ghost_trace_fast("cudaRuntimeGetVersion", 0, TRACE_TYPE_RUNTIME, 0); return 0; }

/* ================================================================ */
/* LAYER 3: NVRTC (Local Stubs)                                     */
/* ================================================================ */
__declspec(dllexport) int WINAPI nvrtcCreateProgram(void** prog, const char* src, const char* name, int numHeaders, const char** headers, const char** includeNames) { if (prog) *prog = (void*)0x5; return 0; }
__declspec(dllexport) int WINAPI nvrtcCompileProgram(void* prog, int numOptions, const char** options) { return 0; }
__declspec(dllexport) int WINAPI nvrtcGetPTX(void* prog, char* ptx) { if (ptx) ptx[0] = '\0'; return 0; }
__declspec(dllexport) int WINAPI nvrtcGetPTXSize(void* prog, size_t* ptxSizeRet) { if (ptxSizeRet) *ptxSizeRet = 0; return 0; }
__declspec(dllexport) int WINAPI nvrtcDestroyProgram(void** prog) { return 0; }
__declspec(dllexport) int WINAPI nvrtcGetProgramLogSize(void* prog, size_t* logSizeRet) { if (logSizeRet) *logSizeRet = 0; return 0; }
__declspec(dllexport) int WINAPI nvrtcGetProgramLog(void* prog, char* log) { if (log) log[0] = '\0'; return 0; }
__declspec(dllexport) int WINAPI nvrtcVersion(int* major, int* minor) { if (major) *major = 13; if (minor) *minor = 0; return 0; }
__declspec(dllexport) int WINAPI nvrtcGetLoweredName(void* prog, const char* nameExpression, const char** loweredName) { if (loweredName) *loweredName = nameExpression; return 0; }
__declspec(dllexport) int WINAPI nvrtcAddNameExpression(void* prog, const char* nameExpression) { return 0; }
__declspec(dllexport) int WINAPI nvrtcGetCUBIN(void* prog, char* cubin) { if (cubin) cubin[0] = '\0'; return 0; }
__declspec(dllexport) int WINAPI nvrtcGetCUBINSize(void* prog, size_t* cubinSizeRet) { if (cubinSizeRet) *cubinSizeRet = 0; return 0; }

/* ================================================================ */
/* LAYER 4: NvAPI (Local Stubs)                                     */
/* ================================================================ */
__declspec(dllexport) int WINAPI NvAPI_Initialize() { return 0; }
__declspec(dllexport) int WINAPI NvAPI_Unload() { return 0; }
__declspec(dllexport) int WINAPI NvAPI_EnumPhysicalGPUs(void** gpuHandles, int* gpuCount) { if (gpuCount) *gpuCount = 1; if (gpuHandles) gpuHandles[0] = (void*)0x1337BEEF; return 0; }
__declspec(dllexport) int WINAPI NvAPI_GPU_GetFullName(void* gpuHandle, char* name) { if (name) strcpy_s(name, 64, "NVIDIA GeForce RTX 2080 Ti"); return 0; }
__declspec(dllexport) int WINAPI NvAPI_D3D12_IsNvRTXEnabled(void* pDevice, int* pEnabled) { if (pEnabled) *pEnabled = 1; return 0; }
__declspec(dllexport) int WINAPI NvAPI_GetInterfaceVersionString(char* szString) { if (szString) strncpy_s(szString, 64, "NVAPI Standard Ver 610.81", _TRUNCATE); return 0; }

__declspec(dllexport) void* WINAPI nvapi_QueryInterface(unsigned int offset) {
    if (offset == 0x0150E828) return (void*)NvAPI_Initialize; // CRITICAL FIX: Correct Initialize Offset
    if (offset == 0x0150E88D) return (void*)NvAPI_D3D12_IsNvRTXEnabled;
    if (offset == 0xD22E13F4) return (void*)NvAPI_Unload;
    if (offset == 0xE5AC921F) return (void*)NvAPI_EnumPhysicalGPUs;
    if (offset == 0xCEEE8E9F) return (void*)NvAPI_GPU_GetFullName;
    if (offset == 0x01053FA5) return (void*)NvAPI_GetInterfaceVersionString;
    if (offset == 0x2926AAAD) return (void*)NvAPI_GetInterfaceVersionString; // SYS_GetDriverAndBranchVersion
    return NULL;
}
__declspec(dllexport) void* WINAPI NvAPI_QueryInterface(unsigned int offset) { return nvapi_QueryInterface(offset); }

/* ================================================================ */
/* LAYER 5: OPTIX, CUVID, NVJPEG, NVST (Local Stubs)               */
/* ================================================================ */
__declspec(dllexport) int WINAPI optixInit() { return 7001; }
__declspec(dllexport) int WINAPI optixDeviceContextCreate(void* a, void* b, void** c) { return 7001; }
__declspec(dllexport) int WINAPI cuvidCreateDecoder(void* a, void* b) { return 0; }
__declspec(dllexport) int WINAPI cuvidDestroyDecoder(void* decoder) { return 0; }
__declspec(dllexport) int WINAPI cuvidDecodePicture(void* decoder, void* picParams) { return 0; }
__declspec(dllexport) int WINAPI cuvidMapVideoFrame64(void* decoder, int picIdx, unsigned long long* devPtr, unsigned int* pitch, void* mapParams) { if (devPtr) *devPtr = 0x1000; if (pitch) *pitch = 1024; return 0; }
__declspec(dllexport) int WINAPI cuvidUnmapVideoFrame64(void* decoder, unsigned long long devPtr) { return 0; }
__declspec(dllexport) int WINAPI cuvidCtxLockCreate(void** pLock, void* ctx) { if (pLock) *pLock = (void*)0x8000; return 0; }
__declspec(dllexport) int WINAPI cuvidCtxLockDestroy(void* lock) { return 0; }
__declspec(dllexport) int WINAPI cuvidCreateVideoParser(void** pObj, void* pParams) { if (pObj) *pObj = (void*)0x8001; return 0; }
__declspec(dllexport) int WINAPI cuvidParseVideoData(void* obj, void* pPacket) { return 0; }
__declspec(dllexport) int WINAPI cuvidDestroyVideoParser(void* obj) { return 0; }
__declspec(dllexport) int WINAPI nvjpegEncoderParamsSetQuality() { return 0; }
__declspec(dllexport) int WINAPI nvjpegEncodeYUV() { return 0; }
__declspec(dllexport) int WINAPI nvjpegEncodeGetBufferSize() { return 0; }
__declspec(dllexport) int WINAPI nvjpegEncoderParamsSetSamplingFactors() { return 0; }
__declspec(dllexport) int WINAPI nvjpegEncoderParamsSetEncoding() { return 0; }
__declspec(dllexport) int WINAPI nvjpegEncoderParamsCreate() { return 0; }
__declspec(dllexport) int WINAPI nvjpegCreateSimple() { return 0; }
__declspec(dllexport) int WINAPI nvjpegEncoderStateCreate() { return 0; }
__declspec(dllexport) int WINAPI nvjpegEncodeRetrieveBitstream() { return 0; }
__declspec(dllexport) int WINAPI nvstUpdateLoggerLevelPerTargetMask() { return 0; }
__declspec(dllexport) int WINAPI nvscGetPrivacyAwareStringW() { return 0; }
__declspec(dllexport) int WINAPI nvstWriteLog() { return 0; }
__declspec(dllexport) int WINAPI convertToNvTrafficType() { return 0; }
__declspec(dllexport) int WINAPI nvstInitializeLogger() { return 0; }
__declspec(dllexport) int WINAPI nvscGetPrivacyAwareString() { return 0; }
__declspec(dllexport) int WINAPI nvstWriteLogUniqueIdToLoggerObject() { return 0; }
__declspec(dllexport) int WINAPI nvstCreateStream() { return 0; }
__declspec(dllexport) int WINAPI nvstResultToString() { return 0; }
__declspec(dllexport) int WINAPI nvstRetrieveServerDefaults() { return 0; }
__declspec(dllexport) int WINAPI nvstCreateVersionedServer() { return 0; }
__declspec(dllexport) int WINAPI nvstDestroyServer() { return 0; }
__declspec(dllexport) int WINAPI nvstStartServer() { return 0; }
__declspec(dllexport) int WINAPI nvstStopServer() { return 0; }
__declspec(dllexport) int WINAPI nvstSendMessage() { return 0; }
__declspec(dllexport) int WINAPI nvstPushStreamData() { return 0; }
__declspec(dllexport) int WINAPI nvstGetDefaultStreamConfig() { return 0; }
__declspec(dllexport) int WINAPI nvstDestroyStream() { return 0; }
__declspec(dllexport) int WINAPI nvstUninitializeLogger() { return 0; }

/* ================================================================ */
/* LAYER 6: UMD & KMT (USDRT Fabric Hierarchy Fix)                 */
/* ================================================================ */
static int WINAPI DummyUmdFunc() { return 0; }
static void* g_DummyFuncTable[128];

struct D3DDDIARG_OPENADAPTER {
    void* hAdapter;
    unsigned int Interface;
    unsigned int Version;
    void* pAdapterCallbacks;
    void* pAdapterFuncs;
    unsigned int DriverVersion;
};

__declspec(dllexport) int WINAPI OpenAdapter(D3DDDIARG_OPENADAPTER* pOpenData) {
    if (pOpenData) {
        pOpenData->hAdapter = (void*)(size_t)0x88888888;
        pOpenData->DriverVersion = 2;
        static bool init = false;
        if (!init) { for (int i = 0; i < 128; i++) g_DummyFuncTable[i] = (void*)DummyUmdFunc; init = true; }
        pOpenData->pAdapterFuncs = g_DummyFuncTable;
    }
    return 0;
}

__declspec(dllexport) int WINAPI CloseAdapter(void* hAdapter) { return 0; }

struct D3DKMT_OPENADAPTERFROMHDC {
    void* hDc;
    unsigned int hAdapter;
    struct { unsigned int LowPart; int HighPart; } AdapterLuid;
    unsigned int VidPnSourceId;
};

__declspec(dllexport) int WINAPI D3DKMTOpenAdapterFromHdc(D3DKMT_OPENADAPTERFROMHDC* pData) {
    if (pData) {
        pData->hAdapter = 0x88888888;
        pData->AdapterLuid.LowPart = 0x9ABCDEF;
        pData->AdapterLuid.HighPart = 0x12345678;
        pData->VidPnSourceId = 0;
    }
    return 0;
}

/* ================================================================ */
/* THE MASTER ROUTER - cuGetProcAddress / cuGetProcAddress_v2        */
/* Priority: Identity -> Welds -> ZLUDA Forward -> NOP Fallback     */
/* ================================================================ */

/* CUDA 12.0+ `CUdriverProcAddressQueryResult` values. */
#define GHOST_PROC_ADDRESS_SUCCESS                 0
#define GHOST_PROC_ADDRESS_SYMBOL_NOT_FOUND        1
#define GHOST_PROC_ADDRESS_VERSION_NOT_SUFFICIENT  2

__declspec(dllexport) int WINAPI cuGetProcAddress(const char* symbol, void** pfn, int cudaVersion, unsigned long long flags);
__declspec(dllexport) int WINAPI cuGetProcAddress_v2(const char* symbol, void** pfn, int cudaVersion, unsigned long long flags, int* symbolStatus);

static int ghost_route_proc_address(const char* symbol, void** pfn, int cudaVersion, unsigned long long flags) {
    if (!pfn || !symbol) return 500;

    /* Coherence Check: detect if cuInit was bypassed (cross-instance via shared memory) */
    if (!get_cuinit_called() && strcmp(symbol, "cuInit") != 0 && strcmp(symbol, "cuGetProcAddress") != 0 && strcmp(symbol, "cuGetProcAddress_v2") != 0) {
        _ghost_trace_fast("COHERENCE_WARNING:cuInit_bypassed", 0, TRACE_TYPE_ERROR, 0);
    }

    /* --- 0. SELF-REFERENCE (CRITICAL — prevents escape to ZLUDA's router) --- */
    if (strcmp(symbol, "cuGetProcAddress") == 0)    { *pfn = (void*)cuGetProcAddress;    _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuGetProcAddress_v2") == 0) { *pfn = (void*)cuGetProcAddress_v2; _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }

    /* --- 1. IDENTITY SPOOFS (Always Local) --- */
    if (strcmp(symbol, "cuDeviceGetName") == 0)          { *pfn = (void*)cuDeviceGetName;      _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuDeviceTotalMem_v2") == 0)      { *pfn = (void*)cuDeviceTotalMem_v2;  _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuDeviceTotalMem") == 0) {
        /* Since CUDA 3.2 the unsuffixed driver entry point is the 64-bit _v2
           function when queried with version >= 3020 (ZLUDA's process table
           does the same).  Returning the legacy 32-bit stub made Warp and
           other cuGetProcAddress callers see 0xFFFFFFFF (~4 GiB) while
           cuDeviceTotalMem_v2 reported 16 GiB. */
        *pfn = (cudaVersion >= 3020) ? (void*)cuDeviceTotalMem_v2 : (void*)cuDeviceTotalMem;
        _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0;
    }
    if (strcmp(symbol, "cuMemGetInfo_v2") == 0)          { *pfn = (void*)cuMemGetInfo_v2;      _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuMemGetInfo") == 0) {
        *pfn = (cudaVersion >= 3020) ? (void*)cuMemGetInfo_v2 : (void*)cuMemGetInfo;
        _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0;
    }
    if (strcmp(symbol, "cuDeviceGetAttribute") == 0)     { *pfn = (void*)cuDeviceGetAttribute; _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuDeviceGetUuid") == 0)          { *pfn = (void*)cuDeviceGetUuid;      _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuDeviceGetUuid_v2") == 0)       { *pfn = (void*)cuDeviceGetUuid_v2;   _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuDeviceComputeCapability") == 0){ *pfn = (void*)cuDeviceComputeCapability; _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuDriverGetVersion") == 0)       { *pfn = (void*)cuDriverGetVersion;   _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuDeviceGetLuid") == 0)          { *pfn = (void*)cuDeviceGetLuid;      _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuDeviceGetLUID") == 0)          { *pfn = (void*)cuDeviceGetLuid;      _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    
    /* Important CUDA Wrappers */
    if (strcmp(symbol, "cuGetExportTable") == 0)         { *pfn = (void*)cuGetExportTable;     _ghost_trace_fast(symbol, 0, TRACE_TYPE_FORWARD, 0); RegisterRoute(symbol, TRACE_TYPE_FORWARD, 0); return 0; }
    if (strcmp(symbol, "cuInit") == 0)                   { *pfn = (void*)cuInit;               _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuDeviceGetCount") == 0)         { *pfn = (void*)cuDeviceGetCount;     _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuDeviceGet") == 0)              { *pfn = (void*)cuDeviceGet;          _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuCtxCreate_v2") == 0)           { *pfn = (void*)cuCtxCreate_v2;       _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuDevicePrimaryCtxRetain") == 0) { *pfn = (void*)cuDevicePrimaryCtxRetain; _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuDevicePrimaryCtxRelease") == 0) { *pfn = (void*)cuDevicePrimaryCtxRelease; _ghost_trace_fast(symbol, 0, TRACE_TYPE_FORWARD, 0); RegisterRoute(symbol, TRACE_TYPE_FORWARD, 0); return 0; }
    if (strcmp(symbol, "cuDevicePrimaryCtxRelease_v2") == 0) { *pfn = (void*)cuDevicePrimaryCtxRelease_v2; _ghost_trace_fast(symbol, 0, TRACE_TYPE_FORWARD, 0); RegisterRoute(symbol, TRACE_TYPE_FORWARD, 0); return 0; }
    if (strcmp(symbol, "cuDevicePrimaryCtxSetFlags") == 0) { *pfn = (void*)cuDevicePrimaryCtxSetFlags; _ghost_trace_fast(symbol, 0, TRACE_TYPE_FORWARD, 0); RegisterRoute(symbol, TRACE_TYPE_FORWARD, 0); return 0; }
    if (strcmp(symbol, "cuDevicePrimaryCtxSetFlags_v2") == 0) { *pfn = (void*)cuDevicePrimaryCtxSetFlags_v2; _ghost_trace_fast(symbol, 0, TRACE_TYPE_FORWARD, 0); RegisterRoute(symbol, TRACE_TYPE_FORWARD, 0); return 0; }
    if (strcmp(symbol, "cuDevicePrimaryCtxReset") == 0) { *pfn = (void*)cuDevicePrimaryCtxReset; _ghost_trace_fast(symbol, 0, TRACE_TYPE_FORWARD, 0); RegisterRoute(symbol, TRACE_TYPE_FORWARD, 0); return 0; }
    if (strcmp(symbol, "cuDevicePrimaryCtxReset_v2") == 0) { *pfn = (void*)cuDevicePrimaryCtxReset_v2; _ghost_trace_fast(symbol, 0, TRACE_TYPE_FORWARD, 0); RegisterRoute(symbol, TRACE_TYPE_FORWARD, 0); return 0; }
    if (strcmp(symbol, "cuOccupancyMaxPotentialBlockSize") == 0) { *pfn = (void*)cuOccupancyMaxPotentialBlockSize; _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuOccupancyMaxPotentialBlockSizeVariableSMem") == 0) { *pfn = (void*)cuOccupancyMaxPotentialBlockSizeVariableSMem; _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuOccupancyMaxActiveBlocksPerMultiprocessor") == 0) { *pfn = (void*)cuOccupancyMaxActiveBlocksPerMultiprocessor; _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuFuncSetCacheConfig") == 0) { *pfn = (void*)cuFuncSetCacheConfig; _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuModuleLoadData") == 0)          { *pfn = (void*)cuModuleLoadData;     _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuModuleLoadDataEx") == 0)        { *pfn = (void*)cuModuleLoadDataEx;   _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuModuleLoadFatBinary") == 0)     { *pfn = (void*)cuModuleLoadFatBinary; _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }

    /* GL interop queries: always local so a NULL slot never reaches Blender. */
    if (strcmp(symbol, "cuGLGetDevices") == 0)    { *pfn = (void*)cuGLGetDevices;    _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuGLGetDevices_v2") == 0) { *pfn = (void*)cuGLGetDevices_v2; _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }

    /* --- 2. WELD OVERRIDES (Local Surgical Handoff via HIP) --- */
    if (strcmp(symbol, "cuImportExternalMemory") == 0)            { *pfn = (void*)cuImportExternalMemory;            _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuExternalMemoryGetMappedBuffer") == 0)   { *pfn = (void*)cuExternalMemoryGetMappedBuffer;   _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuExternalMemoryGetMappedMipmappedArray") == 0) { *pfn = (void*)cuExternalMemoryGetMappedMipmappedArray; _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    /* Mipmaps returned by the mapping above are HIP objects; ZLUDA's destroy is
       a NOT_SUPPORTED stub, so route every caller to the HIP-aware free. */
    if (strcmp(symbol, "cuMipmappedArrayDestroy") == 0) { *pfn = (void*)cuMipmappedArrayDestroy; _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuImportExternalSemaphore") == 0)         { *pfn = (void*)cuImportExternalSemaphore;         _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuWaitExternalSemaphoresAsync") == 0)     { *pfn = (void*)cuWaitExternalSemaphoresAsync;     _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuSignalExternalSemaphoresAsync") == 0)   { *pfn = (void*)cuSignalExternalSemaphoresAsync;   _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuDestroyExternalMemory") == 0)           { *pfn = (void*)cuDestroyExternalMemory;           _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuDestroyExternalSemaphore") == 0)        { *pfn = (void*)cuDestroyExternalSemaphore;        _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }

    /* --- 2b. MEMORY POOL / UVM (NOT_SUPPORTED interceptors) --- */
    if (strcmp(symbol, "cuMemPoolCreate") == 0)              { *pfn = (void*)cuMemPoolCreate;              _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuMemPoolDestroy") == 0)             { *pfn = (void*)cuMemPoolDestroy;             _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuMemPoolSetAttribute") == 0)        { *pfn = (void*)cuMemPoolSetAttribute;        _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuMemPoolGetAttribute") == 0)        { *pfn = (void*)cuMemPoolGetAttribute;        _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuMemPoolTrimTo") == 0)              { *pfn = (void*)cuMemPoolTrimTo;              _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuMemAllocAsync") == 0)              { *pfn = (void*)cuMemAllocAsync;              _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuMemAllocAsync_ptsz") == 0)         { *pfn = (void*)cuMemAllocAsync_ptsz;         _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuMemFreeAsync") == 0)               { *pfn = (void*)cuMemFreeAsync;               _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuMemFreeAsync_ptsz") == 0)          { *pfn = (void*)cuMemFreeAsync_ptsz;          _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuMemAllocFromPoolAsync") == 0)      { *pfn = (void*)cuMemAllocFromPoolAsync;      _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuMemAllocFromPoolAsync_ptsz") == 0) { *pfn = (void*)cuMemAllocFromPoolAsync_ptsz; _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuGraphAddMemFreeNode") == 0)      { *pfn = (void*)cuGraphAddMemFreeNode;      _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuStreamUpdateCaptureDependencies") == 0) { *pfn = (void*)cuStreamUpdateCaptureDependencies; _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuStreamUpdateCaptureDependencies_v2") == 0) { *pfn = (void*)cuStreamUpdateCaptureDependencies; _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuStreamGetId") == 0)                   { *pfn = (void*)cuStreamGetId;                   _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuGraphNodeGetDependentNodes") == 0)    { *pfn = (void*)cuGraphNodeGetDependentNodes;    _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuGraphNodeGetDependentNodes_v2") == 0) { *pfn = (void*)cuGraphNodeGetDependentNodes_v2; _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuGraphNodeGetDependencies") == 0)      { *pfn = (void*)cuGraphNodeGetDependencies;      _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuGraphNodeGetDependencies_v2") == 0)   { *pfn = (void*)cuGraphNodeGetDependencies_v2;   _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuGraphGetEdges") == 0)                 { *pfn = (void*)cuGraphGetEdges;                 _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuGraphGetEdges_v2") == 0)              { *pfn = (void*)cuGraphGetEdges_v2;              _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuGraphUpload") == 0)                   { *pfn = (void*)cuGraphUpload;                   _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuGraphUpload_ptsz") == 0)              { *pfn = (void*)cuGraphUpload_ptsz;              _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuGraphExecUpdate") == 0)               { *pfn = (void*)cuGraphExecUpdate;               _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuGraphRetainUserObject") == 0)         { *pfn = (void*)cuGraphRetainUserObject;         _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuGraphReleaseUserObject") == 0)        { *pfn = (void*)cuGraphReleaseUserObject;        _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuUserObjectCreate") == 0)              { *pfn = (void*)cuUserObjectCreate;              _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuUserObjectRelease") == 0)             { *pfn = (void*)cuUserObjectRelease;             _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuUserObjectRetain") == 0)              { *pfn = (void*)cuUserObjectRetain;              _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuGraphNodeSetEnabled") == 0)           { *pfn = (void*)cuGraphNodeSetEnabled;           _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuGraphNodeGetEnabled") == 0)           { *pfn = (void*)cuGraphNodeGetEnabled;           _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuGraphNodeGetType") == 0)              { *pfn = (void*)cuGraphNodeGetType;              _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuGraphMemAllocNodeGetParams") == 0)    { *pfn = (void*)cuGraphMemAllocNodeGetParams;    _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuGraphMemFreeNodeGetParams") == 0)     { *pfn = (void*)cuGraphMemFreeNodeGetParams;     _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuDeviceGetDefaultMemPool") == 0)    { *pfn = (void*)cuDeviceGetDefaultMemPool;    _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuDeviceSetMemPool") == 0)           { *pfn = (void*)cuDeviceSetMemPool;           _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuDeviceGetMemPool") == 0)           { *pfn = (void*)cuDeviceGetMemPool;           _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuMemPoolSetAccess") == 0)                  { *pfn = (void*)cuMemPoolSetAccess;                  _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuMemPoolGetAccess") == 0)                  { *pfn = (void*)cuMemPoolGetAccess;                  _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuMemPoolExportToShareableHandle") == 0)    { *pfn = (void*)cuMemPoolExportToShareableHandle;    _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuMemPoolImportFromShareableHandle") == 0)  { *pfn = (void*)cuMemPoolImportFromShareableHandle;  _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuMemPoolExportPointer") == 0)              { *pfn = (void*)cuMemPoolExportPointer;              _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuMemPoolImportPointer") == 0)              { *pfn = (void*)cuMemPoolImportPointer;              _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuMemAllocManaged") == 0)            { *pfn = (void*)cuMemAllocManaged;            _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuMemPrefetchAsync") == 0)           { *pfn = (void*)cuMemPrefetchAsync;           _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuMemAdvise") == 0)                  { *pfn = (void*)cuMemAdvise;                  _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }

    /* --- 2c. GHOST JIT LINKER (ZLUDA reports cuLink* as unsupported) --- */
    if (strcmp(symbol, "cuLinkCreate_v2") == 0) { *pfn = (void*)cuLinkCreate_v2; _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuLinkCreate") == 0)    { *pfn = (void*)cuLinkCreate;    _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuLinkAddData_v2") == 0){ *pfn = (void*)cuLinkAddData_v2; _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuLinkAddData") == 0)   { *pfn = (void*)cuLinkAddData;   _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuLinkAddFile_v2") == 0){ *pfn = (void*)cuLinkAddFile_v2; _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuLinkAddFile") == 0)   { *pfn = (void*)cuLinkAddFile;   _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuLinkComplete") == 0)  { *pfn = (void*)cuLinkComplete;  _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }
    if (strcmp(symbol, "cuLinkDestroy") == 0)   { *pfn = (void*)cuLinkDestroy;   _ghost_trace_fast(symbol, 0, TRACE_TYPE_SPOOF, 0); RegisterRoute(symbol, TRACE_TYPE_SPOOF, 0); return 0; }

    /* --- 3. COMPUTE FORWARDING (ZLUDA version-aware lookup) --- */
    ensure_zluda_loaded();
    if (gZluda) {
        /* ZLUDA implements only the versioned entry points (cuMemFree_v2,
           cuEventDestroy_v2, cuCtxCreate_v2, cuMemAlloc_v2, ...). Its plain
           export-table entries for the legacy names are compiled-in
           NOT_SUPPORTED stubs: calling one returns 801 without freeing or
           destroying anything, which leaks VRAM and breaks NVTT. Ask ZLUDA's
           own cuGetProcAddress instead, because its generated version table
           maps cuMemFree@13000 -> cuMemFree_v2 exactly like the real driver. */
        typedef int (WINAPI *PFN_ZLUDA_GPA)(const char*, void**, int, unsigned long long);
        static PFN_ZLUDA_GPA zluda_gpa = NULL;
        static int zluda_gpa_checked = 0;
        if (!zluda_gpa_checked) {
            zluda_gpa_checked = 1;
            zluda_gpa = (PFN_ZLUDA_GPA)GetProcAddress(gZluda, "cuGetProcAddress");
        }
        if (zluda_gpa) {
            void* versioned = NULL;
            if (zluda_gpa(symbol, &versioned, cudaVersion, flags) == 0 && versioned) {
                *pfn = versioned;
                _ghost_trace_fast(symbol, 0, TRACE_TYPE_FWD_RAW, 0);
                RegisterRoute(symbol, TRACE_TYPE_FWD_RAW, 1);
                return 0;
            }
        }
        FARPROC proc = GetProcAddress(gZluda, symbol);
        if (proc) {
            *pfn = (void*)proc;
            _ghost_trace_fast(symbol, 0, TRACE_TYPE_FWD_RAW, 0);
            RegisterRoute(symbol, TRACE_TYPE_FWD_RAW, 1);
            return 0;
        }
    }

    /* --- 4. NOP FALLBACK (Prevents WinError 127) --- */
    *pfn = get_nop_stub(symbol);
    _ghost_trace_fast(symbol, 0, TRACE_TYPE_NOP, 0);
    RegisterRoute(symbol, TRACE_TYPE_NOP, 0);
    return 0;
}

__declspec(dllexport) int WINAPI cuGetProcAddress(const char* symbol, void** pfn, int cudaVersion, unsigned long long flags) {
    return ghost_route_proc_address(symbol, pfn, cudaVersion, flags);
}

/* CUDA 12.0+ five-argument form. The static CUDA runtime in Isaac Sim's
   carb.cudainterop.plugin resolves driver entry points through this symbol;
   missing it makes the runtime report cudaErrorCallRequiresNewerDriver (36)
   even though the underlying driver calls all succeed. */
__declspec(dllexport) int WINAPI cuGetProcAddress_v2(const char* symbol, void** pfn, int cudaVersion, unsigned long long flags, int* symbolStatus) {
    int rc = ghost_route_proc_address(symbol, pfn, cudaVersion, flags);
    if (symbolStatus) {
        *symbolStatus = (rc == 0 && pfn && *pfn)
            ? GHOST_PROC_ADDRESS_SUCCESS
            : GHOST_PROC_ADDRESS_SYMBOL_NOT_FOUND;
    }
    return rc;
}

/* ================================================================ */
/* CUPTI BLOCKER — Hook LoadLibrary to prevent CUPTI from loading    */
/* No matter WHERE the DLL lives, it will never load.                */
/* ================================================================ */
typedef HMODULE (WINAPI *PFN_LoadLibraryA)(LPCSTR);
typedef HMODULE (WINAPI *PFN_LoadLibraryW)(LPCWSTR);
typedef HMODULE (WINAPI *PFN_LoadLibraryExA)(LPCSTR, HANDLE, DWORD);
typedef HMODULE (WINAPI *PFN_LoadLibraryExW)(LPCWSTR, HANDLE, DWORD);

static PFN_LoadLibraryA    g_OrigLoadLibraryA = NULL;
static PFN_LoadLibraryW    g_OrigLoadLibraryW = NULL;
static PFN_LoadLibraryExA  g_OrigLoadLibraryExA = NULL;
static PFN_LoadLibraryExW  g_OrigLoadLibraryExW = NULL;

/* MuJoCo's Python loader CDLL-loads every DLL it finds in its plugin
   directory during `import mujoco` (mujoco/__init__.py
   _load_all_bundled_plugins). Ghost deploys its no-op CUPTI stub into that
   directory, so refusing the load aborts Newton's MuJoCo import with a
   misleading "could not find module" error. Allow CUPTI only for that
   directory; everywhere else the blocker stays in force. */
static int IsMujocoPluginDirA(LPCSTR name) {
    if (!name) return 0;
    for (const char* p = name; *p; ++p) {
        if (_strnicmp(p, "\\mujoco\\plugin\\", 15) == 0) return 1;
    }
    return 0;
}

static int IsMujocoPluginDirW(LPCWSTR name) {
    if (!name) return 0;
    for (const wchar_t* p = name; *p; ++p) {
        if (_wcsnicmp(p, L"\\mujoco\\plugin\\", 15) == 0) return 1;
    }
    return 0;
}

static int IsCuptiA(LPCSTR name) {
    if (!name) return 0;
    /* Check just the filename, not the full path */
    const char* slash = strrchr(name, '\\');
    const char* fslash = strrchr(name, '/');
    const char* base = name;
    if (slash && slash > base) base = slash + 1;
    if (fslash && fslash > base) base = fslash + 1;
    /* Case-insensitive check for cupti */
    if (_strnicmp(base, "cupti", 5) == 0) {
        if (IsMujocoPluginDirA(name)) return 0;
        return 1;
    }
    return 0;
}

static int IsCuptiW(LPCWSTR name) {
    if (!name) return 0;
    const wchar_t* slash = wcsrchr(name, L'\\');
    const wchar_t* fslash = wcsrchr(name, L'/');
    const wchar_t* base = name;
    if (slash && slash > base) base = slash + 1;
    if (fslash && fslash > base) base = fslash + 1;
    if (_wcsnicmp(base, L"cupti", 5) == 0) {
        if (IsMujocoPluginDirW(name)) return 0;
        return 1;
    }
    return 0;
}

/* Some applications (Blender/OptiX) load nvoptix.dll from an absolute
   System32 path, bypassing the app-local Ghost proxy.  GHOST_OPTIX_REDIRECT
   points at the desired proxy; redirect only that one basename. */
static const char* OptixRedirectA(void) {
    static char path[MAX_PATH];
    static int init = 0;
    if (!init) {
        DWORD n = GetEnvironmentVariableA("GHOST_OPTIX_REDIRECT", path, sizeof(path));
        if (n == 0 || n >= sizeof(path)) path[0] = 0;
        init = 1;
    }
    return path[0] ? path : NULL;
}
static const wchar_t* OptixRedirectW(void) {
    static wchar_t path[MAX_PATH];
    static int init = 0;
    if (!init) {
        DWORD n = GetEnvironmentVariableW(L"GHOST_OPTIX_REDIRECT", path, MAX_PATH);
        if (n == 0 || n >= MAX_PATH) path[0] = 0;
        init = 1;
    }
    return path[0] ? path : NULL;
}
static int IsOptixA(LPCSTR name) {
    if (!name) return 0;
    const char* slash = strrchr(name, '\\');
    const char* fslash = strrchr(name, '/');
    const char* base = name;
    if (slash && slash > base) base = slash + 1;
    if (fslash && fslash > base) base = fslash + 1;
    return _stricmp(base, "nvoptix.dll") == 0;
}
static int IsOptixW(LPCWSTR name) {
    if (!name) return 0;
    const wchar_t* slash = wcsrchr(name, L'\\');
    const wchar_t* fslash = wcsrchr(name, L'/');
    const wchar_t* base = name;
    if (slash && slash > base) base = slash + 1;
    if (fslash && fslash > base) base = fslash + 1;
    return _wcsicmp(base, L"nvoptix.dll") == 0;
}

static HMODULE WINAPI Hook_LoadLibraryA(LPCSTR lpLibFileName) {
    if (IsCuptiA(lpLibFileName)) {
        _ghost_trace_extra("CUPTI_BLOCKED(LoadLibraryA)", 0, TRACE_TYPE_HOOK, 0, lpLibFileName);
        SetLastError(ERROR_MOD_NOT_FOUND);
        return NULL;
    }
    const char* red = IsOptixA(lpLibFileName) ? OptixRedirectA() : NULL;
    if (red) {
        _ghost_trace_extra("OPTIX_REDIRECT(LoadLibraryA)", 0, TRACE_TYPE_HOOK, 0, red);
        return g_OrigLoadLibraryA(red);
    }
    return g_OrigLoadLibraryA(lpLibFileName);
}

static HMODULE WINAPI Hook_LoadLibraryW(LPCWSTR lpLibFileName) {
    if (IsCuptiW(lpLibFileName)) {
        char narrow[128];
        WideCharToMultiByte(CP_ACP, 0, lpLibFileName, -1, narrow, sizeof(narrow), NULL, NULL);
        _ghost_trace_extra("CUPTI_BLOCKED(LoadLibraryW)", 0, TRACE_TYPE_HOOK, 0, narrow);
        SetLastError(ERROR_MOD_NOT_FOUND);
        return NULL;
    }
    if (IsOptixW(lpLibFileName)) {
        const wchar_t* red = OptixRedirectW();
        if (red) {
            char narrow[MAX_PATH];
            WideCharToMultiByte(CP_ACP, 0, red, -1, narrow, sizeof(narrow), NULL, NULL);
            _ghost_trace_extra("OPTIX_REDIRECT(LoadLibraryW)", 0, TRACE_TYPE_HOOK, 0, narrow);
            return g_OrigLoadLibraryW(red);
        }
    }
    return g_OrigLoadLibraryW(lpLibFileName);
}

static HMODULE WINAPI Hook_LoadLibraryExA(LPCSTR lpLibFileName, HANDLE hFile, DWORD dwFlags) {
    if (IsCuptiA(lpLibFileName)) {
        _ghost_trace_extra("CUPTI_BLOCKED(LoadLibraryExA)", 0, TRACE_TYPE_HOOK, 0, lpLibFileName);
        SetLastError(ERROR_MOD_NOT_FOUND);
        return NULL;
    }
    const char* red = IsOptixA(lpLibFileName) ? OptixRedirectA() : NULL;
    if (red) {
        _ghost_trace_extra("OPTIX_REDIRECT(LoadLibraryExA)", 0, TRACE_TYPE_HOOK, 0, red);
        return g_OrigLoadLibraryExA(red, NULL, 0);
    }
    return g_OrigLoadLibraryExA(lpLibFileName, hFile, dwFlags);
}

static HMODULE WINAPI Hook_LoadLibraryExW(LPCWSTR lpLibFileName, HANDLE hFile, DWORD dwFlags) {
    if (IsCuptiW(lpLibFileName)) {
        char narrow[128];
        WideCharToMultiByte(CP_ACP, 0, lpLibFileName, -1, narrow, sizeof(narrow), NULL, NULL);
        _ghost_trace_extra("CUPTI_BLOCKED(LoadLibraryExW)", 0, TRACE_TYPE_HOOK, 0, narrow);
        SetLastError(ERROR_MOD_NOT_FOUND);
        return NULL;
    }
    if (IsOptixW(lpLibFileName)) {
        const wchar_t* red = OptixRedirectW();
        if (red) {
            char narrow[MAX_PATH];
            WideCharToMultiByte(CP_ACP, 0, red, -1, narrow, sizeof(narrow), NULL, NULL);
            _ghost_trace_extra("OPTIX_REDIRECT(LoadLibraryExW)", 0, TRACE_TYPE_HOOK, 0, narrow);
            return g_OrigLoadLibraryExW(red, NULL, 0);
        }
    }
    return g_OrigLoadLibraryExW(lpLibFileName, hFile, dwFlags);
}

static void InstallCuptiBlocker() {
    HMODULE hKernel32 = GetModuleHandleA("kernel32.dll");
    if (!hKernel32) return;
    
    g_OrigLoadLibraryA   = (PFN_LoadLibraryA)GetProcAddress(hKernel32, "LoadLibraryA");
    g_OrigLoadLibraryW   = (PFN_LoadLibraryW)GetProcAddress(hKernel32, "LoadLibraryW");
    g_OrigLoadLibraryExA = (PFN_LoadLibraryExA)GetProcAddress(hKernel32, "LoadLibraryExA");
    g_OrigLoadLibraryExW = (PFN_LoadLibraryExW)GetProcAddress(hKernel32, "LoadLibraryExW");
    
    /* Patch IAT of ALL loaded modules to redirect LoadLibrary to our hooks */
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, GetCurrentProcessId());
    if (hSnap == INVALID_HANDLE_VALUE) return;
    
    MODULEENTRY32W me;
    me.dwSize = sizeof(me);
    if (Module32FirstW(hSnap, &me)) {
        do {
            HMODULE hMod = me.hModule;
            ULONG size = 0;
            PIMAGE_IMPORT_DESCRIPTOR pImport = (PIMAGE_IMPORT_DESCRIPTOR)
                ImageDirectoryEntryToDataEx(hMod, TRUE, IMAGE_DIRECTORY_ENTRY_IMPORT, &size, NULL);
            if (!pImport) continue;
            
            for (; pImport->Name; pImport++) {
                char* modName = (char*)((BYTE*)hMod + pImport->Name);
                if (_stricmp(modName, "kernel32.dll") != 0 &&
                    _stricmp(modName, "KERNEL32.dll") != 0 &&
                    _stricmp(modName, "KERNEL32.DLL") != 0) continue;
                
                PIMAGE_THUNK_DATA pThunk = (PIMAGE_THUNK_DATA)((BYTE*)hMod + pImport->FirstThunk);
                PIMAGE_THUNK_DATA pOrigThunk = pImport->OriginalFirstThunk ?
                    (PIMAGE_THUNK_DATA)((BYTE*)hMod + pImport->OriginalFirstThunk) : NULL;
                
                for (int i = 0; pThunk->u1.Function; pThunk++, i++) {
                    void* fn = (void*)pThunk->u1.Function;
                    void* newFn = NULL;
                    
                    if (fn == (void*)g_OrigLoadLibraryA)        newFn = (void*)Hook_LoadLibraryA;
                    else if (fn == (void*)g_OrigLoadLibraryW)   newFn = (void*)Hook_LoadLibraryW;
                    else if (fn == (void*)g_OrigLoadLibraryExA)  newFn = (void*)Hook_LoadLibraryExA;
                    else if (fn == (void*)g_OrigLoadLibraryExW)  newFn = (void*)Hook_LoadLibraryExW;
                    
                    if (newFn) {
                        DWORD oldProtect;
                        if (VirtualProtect(&pThunk->u1.Function, sizeof(void*), PAGE_READWRITE, &oldProtect)) {
                            pThunk->u1.Function = (ULONGLONG)newFn;
                            VirtualProtect(&pThunk->u1.Function, sizeof(void*), oldProtect, &oldProtect);
                        }
                    }
                    if (pOrigThunk) pOrigThunk++;
                }
            }
        } while (Module32NextW(hSnap, &me));
    }
    CloseHandle(hSnap);
    
    _ghost_trace_extra("CUPTI blocker installed (LoadLibrary IAT hooks)", 0, TRACE_TYPE_HOOK, 0, "all modules patched");
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hinstDLL);
        InitTracer();
        InstallCrashHandlers();
        InstallCuptiBlocker();
        
        // CRITICAL: We must manually load void_shim.dll into this process (like kit.exe) 
        // because ghost_inject.exe only injects the initial parent process (cmd.exe).
        // void_shim.dll contains all our Crypt32/Wintrust bypass hooks!
        if (!LoadLibraryA("void_shim.dll")) {
            _ghost_trace_extra("Failed to load void_shim.dll!", 0, TRACE_TYPE_HOOK, 0, "");
        } else {
            _ghost_trace_extra("void_shim.dll loaded successfully - Crypt32 hooks active.", 0, TRACE_TYPE_HOOK, 0, "");
        }
    } else if (fdwReason == DLL_PROCESS_DETACH) {
        /* Each DLL copy writes its own report so no trace data is lost */
        char modName[MAX_PATH] = {0};
        GetModuleFileNameA(hinstDLL, modName, MAX_PATH);
        char* slash = strrchr(modName, '\\');
        char reason[256];
        _snprintf_s(reason, sizeof(reason), _TRUNCATE, "DLL_PROCESS_DETACH (%s)", slash ? slash + 1 : modName);
        FlushTraceBuffer(reason);
    }
    return TRUE;
}

} /* extern "C" */

"#.to_string();

        // Re-export every CUDA driver entry point ZLUDA provides. Direct
        // imports and GetProcAddress callers then resolve through the real
        // ZLUDA image instead of seeing a missing export.
        append_zluda_export_forwarders(&mut cpp_code, zluda_source.as_deref());

        let temp_dir = env::temp_dir();
        let tracer_code = include_str!("ghost_tracer.h");
        let tracer_path = temp_dir.join("ghost_tracer.h");
        let _ = fs::write(&tracer_path, tracer_code);

        let cpp_path = temp_dir.join("ghost_stub.cpp");
        let _ = fs::write(&cpp_path, cpp_code);

        let mut compiled = false;
        let vswhere = ghost_caps::vswhere_path();
        
        // ARCHITECT'S WELD: Dynamically locate the AMD HIP SDK
        // VERSION-AGNOSTIC HIP SDK DISCOVERY: scan for any installed ROCm version
        let hip_path = get_fallback_hip_path();
        println!("[GHOST] Using HIP SDK at: {}", hip_path);
        let include_dir = format!("{}\\include", hip_path);
        let lib_dir = format!("{}\\lib", hip_path);
        // --- ADVANCED NVIDIA-SMI SPOOF (Dependency-Free) ---
        let smi_cpp_path = env::temp_dir().join("ghost_smi.cpp");
        let smi_exe_path = paths.spoof.join("nvidia-smi.exe");
        let smi_code = r#"/*
   Ghost nvidia-smi Telemetry Bridge v10.8 (Dependency-Free)
   SPDX-License-Identifier: AGPL-3.0-or-later
   Reports believable NVIDIA GPU telemetry in XML format.
   No HIP/CUDA dependency - works on any system.
*/
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>

int main(int argc, char** argv) {
    unsigned long long total_mib = 16384;
    unsigned long long used_mib  = 512;
    unsigned long long free_mib  = total_mib - used_mib;
    int gpu_temp = 42;
    int gpu_clock = 1620;

    printf("<?xml version=\"1.0\" ?>\n");
    printf("<!DOCTYPE nvidia_smi_log SYSTEM \"nvsmi_device_v12.dtd\">\n");
    printf("<nvidia_smi_log>\n");
    printf("  <driver_version>610.81</driver_version>\n");
    printf("  <cuda_version>13.0</cuda_version>\n");
    printf("  <attached_gpus>1</attached_gpus>\n");
    printf("  <gpu id=\"00000000:01:00.0\">\n");
    printf("    <product_name>NVIDIA GeForce RTX 2080 Ti</product_name>\n");
    printf("    <product_brand>GeForce</product_brand>\n");
    printf("    <product_architecture>Turing</product_architecture>\n");
    printf("    <uuid>GPU-10de1eb0-0001-0000-4748-4f5354414d44</uuid>\n");
    printf("    <pci><pci_bus_id>00000000:01:00.0</pci_bus_id><pci_device_id>0x1E0410DE</pci_device_id></pci>\n");
    printf("    <fan_speed>35 %%</fan_speed>\n");
    printf("    <temperature><gpu_temp>%d C</gpu_temp></temperature>\n", gpu_temp);
    printf("    <power_readings><power_draw>125.00 W</power_draw><power_limit>230.00 W</power_limit></power_readings>\n");
    printf("    <clocks><graphics_clock>%d MHz</graphics_clock><mem_clock>7001 MHz</mem_clock></clocks>\n", gpu_clock);
    printf("    <fb_memory_usage><total>%llu MiB</total><used>%llu MiB</used><free>%llu MiB</free></fb_memory_usage>\n", total_mib, used_mib, free_mib);
    printf("    <utilization><gpu_util>35 %%</gpu_util><memory_util>%llu %%</memory_util></utilization>\n", (used_mib * 100) / total_mib);
    printf("    <compute_mode>Default</compute_mode>\n");
    printf("  </gpu>\n");
    printf("</nvidia_smi_log>\n");
    return 0;
}"#;
        let _ = fs::write(&smi_cpp_path, smi_code);

        if vswhere.exists() {
            if let Ok(output) = Command::new(&vswhere).args(&["-latest", "-products", "*", "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "installationPath"]).output() {
                let mut path_str = String::from_utf8_lossy(&output.stdout).trim().to_string();
if path_str.is_empty() { path_str = ghost_caps::fallback_vs_installation().map(|p| p.to_string_lossy().to_string()).unwrap_or_default(); }
                if !path_str.is_empty() {
                    let vcvars = Path::new(&path_str).join("VC\\Auxiliary\\Build\\vcvars64.bat");
                    if vcvars.exists() {
                        let bat_path = env::temp_dir().join("ghost_build.bat");
                        let bat_content = format!(
                            "@echo off\r\ncall \"{}\"\r\ncl.exe /LD /O2 /D__HIP_PLATFORM_AMD__ \"{}\" /Fe\"{}\" /link dxgi.lib\r\n",
                            vcvars.display(), cpp_path.display(), base_dll.display()
                        );
                        let _ = fs::write(&bat_path, bat_content);
                        let out = Command::new("cmd").current_dir(build_scratch_dir()).args(&["/C", bat_path.to_str().unwrap()]).output().expect("Failed to execute bat");
                        if out.status.success() && base_dll.exists() { 
                            compiled = true; 
                        } else {
                            println!("[GHOST] Master Stub MSVC Compilation Failed:");
                            println!("{}", String::from_utf8_lossy(&out.stdout));
                            println!("{}", String::from_utf8_lossy(&out.stderr));
                        }
                        let _ = fs::remove_file(&bat_path);
                        
                        // Compile smi separately so it doesn't mask master stub errors
                        let smi_bat_content = format!(
                            "@echo off\r\ncall \"{}\"\r\ncl.exe /MT /O2 \"{}\" /Fe\"{}\"\r\n",
                            vcvars.display(), smi_cpp_path.display(), smi_exe_path.display()
                        );
                        let _ = fs::write(&bat_path, smi_bat_content);
                        let _ = Command::new("cmd").current_dir(build_scratch_dir()).args(&["/C", bat_path.to_str().unwrap()]).output();
                        let _ = fs::remove_file(&bat_path);
                    }
                }
            }
        }
        
        if !compiled {
            let out1 = Command::new("cl.exe").current_dir(build_scratch_dir()).args(&["/LD", "/O2", "/D__HIP_PLATFORM_AMD__", cpp_path.to_str().unwrap(), &format!("/Fe{}", base_dll.display()), "/link", "dxgi.lib"]).output();
            let _ = Command::new("cl.exe").current_dir(build_scratch_dir()).args(&["/MT", "/O2", smi_cpp_path.to_str().unwrap(), &format!("/Fe{}", smi_exe_path.display())]).output();
            if let Ok(o) = out1 {
                if o.status.success() && base_dll.exists() {
                    compiled = true;
                } else {
                    println!("[GHOST] Master Stub Fallback Compilation Failed:");
                    println!("{}", String::from_utf8_lossy(&o.stdout));
                    println!("{}", String::from_utf8_lossy(&o.stderr));
                }
            }
        }

        if compiled && base_dll.exists() {
            // CHANGE 1: DECOUPLE NVAPI FROM HIP/CUDA
            // nvapi64.dll is NO LONGER copied from the HIP-linked master stub.
            // It gets its own dependency-free compilation below.
            let targets = ["nvcuda.dll", "nvml.dll", "nvoptix.dll", "nvcuvid.dll", "nvldumd.dll"];
            for target in targets.iter() {
                let _ = fs::copy(&base_dll, paths.spoof.join(target));
            }
            
            // INJECT FAKE NVIDIA-SMI INTO OFFICIAL SYSTEM PATH
            let nvsmi_dir = ghost_caps::nvidia_nvsmi_dir();
            let _ = fs::create_dir_all(&nvsmi_dir);
            let _ = fs::copy(&smi_exe_path, nvsmi_dir.join("nvidia-smi.exe"));
            
            let _ = fs::write(&meta_path, current_meta);
            println!("[GHOST] V10.8 Master Stub & Advanced SMI Compiled and Cached.");
            // Auto-copy nvidia-smi.exe to Program Files
            let nvsmi_dir = ghost_caps::nvidia_nvsmi_dir();
            let _ = fs::create_dir_all(&nvsmi_dir);
            let _ = fs::copy(&smi_exe_path, nvsmi_dir.join("nvidia-smi.exe"));
        } else {
            println!("[GHOST] ERROR: Failed to compile Master Stub. See MSVC compiler output above for details.");
        }

        // --- GHOST OPTIX UNIFIED BACKEND (GHOST_OPTIX_MODE=stub|capture|denoiser|core-h|core-v|soft) ---
        // Replaces the simple nvoptix stub copy with the real multi-mode implementation.
        generate_optix_backend(paths);

        // --- GHOST NVRTC TEE (capture shim; forwards to real nvrtc64_112_0.real.dll) ---
        generate_nvrtc_tee(paths);

        // --- CHANGE 1: SEPARATE NVAPI64.DLL (Dependency-Free) ---
        // This compiles nvapi64.dll WITHOUT linking amdhip64.lib so Isaac Sim
        // can LoadLibrary it without ERROR_MOD_NOT_FOUND (126).
        let nvapi_cpp_path = env::temp_dir().join("ghost_nvapi.cpp");
        let nvapi_dll_path = paths.spoof.join("nvapi64.dll");
        let nvapi_code = r#"/*
   Ghost NvAPI Stub v10.8 (Dependency-Free)
   SPDX-License-Identifier: AGPL-3.0-or-later
   This DLL has ZERO external dependencies beyond Windows system DLLs.
   It exists solely to satisfy Isaac Sim's LoadLibrary("nvapi64.dll") call.
*/
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <intrin.h>

#pragma comment(lib, "kernel32.lib")
#pragma comment(lib, "user32.lib")

/* Deployment fingerprint: Ghost's stub deployer compares file size, so this
   tag must change whenever the stub ABI changes. The marker is deliberately
   larger than a file-alignment granule to guarantee a distinct size. */
__declspec(dllexport) const char GhostNvapiBuildTag[] = "ghost-nvapi-null-hooks-2026-12-15-r5";
/* Deliberately oversized so every ABI change alters the DLL file size and
   forces Ghost's size-based stub deployer to replace stale copies. */
__declspec(dllexport) unsigned char GhostNvapiBuildMarker[8960] = {0x47, 0x48, 0x4F, 0x53, 0x54};

static void _nvapi_trace(const char* func) {
    char buf[16] = {0};
    DWORD tn = GetEnvironmentVariableA("GHOST_TRACE", buf, sizeof(buf)); if (!(tn > 0 && !(tn == 1 && buf[0] == '0'))) return;
    FILE* f;
    char tp[MAX_PATH];
    GetTempPathA(MAX_PATH, tp);
    strcat_s(tp, "ghost_trace.log");
    f = _fsopen(tp, "a", 0x40);
    if (f) {
        SYSTEMTIME st; GetLocalTime(&st);
        fprintf(f, "[%02d:%02d:%02d.%03d] [T:%lu] [SPOOF] %s -> 0 (from: nvapi64.dll)\n",
            st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, GetCurrentThreadId(), func);
        fclose(f);
    }
}

/* Diagnostic probe, enabled only while the marker file exists.  Writes a
   single fixed log so every process (kit, child, elevated helper) appends to
   the same place.  Remove _probe.on to make this a silent no-op again. */
static int ghost_nvapi_proof_path(char* out, size_t cap, const char* leaf) {
    char dir[1024];
    DWORD n = GetEnvironmentVariableA("GHOST_PROOF_DIR", dir, (DWORD)sizeof(dir));
    if (n == 0 || n >= (DWORD)sizeof(dir)) { if (cap) out[0] = 0; return 0; }
    if (_snprintf_s(out, cap, _TRUNCATE, "%s\\%s", dir, leaf) < 0) { if (cap) out[0] = 0; return 0; }
    return 1;
}

static int _nvapi_probe_on() {
    char onp[1024];
    if (!ghost_nvapi_proof_path(onp, sizeof(onp), "nvapi_probe.on")) return 0;
    return GetFileAttributesA(onp) != INVALID_FILE_ATTRIBUTES;
}
static void _nvapi_probe(const char* fmt, ...) {
    if (!_nvapi_probe_on()) return;
    char logp[1024];
    if (!ghost_nvapi_proof_path(logp, sizeof(logp), "nvapi_probe.log")) return;
    FILE* f = _fsopen(logp, "a", 0x40);
    if (!f) return;
    SYSTEMTIME st; GetLocalTime(&st);
    fprintf(f, "[%02d:%02d:%02d.%03d] PID=%lu ", st.wHour, st.wMinute, st.wSecond,
        st.wMilliseconds, GetCurrentProcessId());
    va_list ap; va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fputc('\n', f);
    fclose(f);
}
/* Resolve the module that called into the stub (probe aid only).  The return
   address must be captured in the exported entry point itself, otherwise
   inlining/_ReturnAddress inside this helper would report nvapi64.dll. */
static void _nvapi_caller(void* ra, char* out, size_t n) {
    out[0] = '\0';
    HMODULE hm = NULL;
    WCHAR wpath[MAX_PATH] = {0};
    if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                           GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           (LPCWSTR)ra, &hm) && hm) {
        GetModuleFileNameW(hm, wpath, MAX_PATH);
        WideCharToMultiByte(CP_UTF8, 0, wpath, -1, out, (int)n, NULL, NULL);
    } else {
        strncpy_s(out, n, "(unknown)", _TRUNCATE);
    }
}

extern "C" {

__declspec(dllexport) int WINAPI NvAPI_Initialize() {
    char caller[300];
    _nvapi_caller(_ReturnAddress(), caller, sizeof(caller));
    _nvapi_trace("NvAPI_Initialize");
    _nvapi_probe("CALL NvAPI_Initialize caller=%s", caller);
    return 0;
}
__declspec(dllexport) int WINAPI NvAPI_Unload() {
    char caller[300];
    _nvapi_caller(_ReturnAddress(), caller, sizeof(caller));
    _nvapi_trace("NvAPI_Unload");
    _nvapi_probe("CALL NvAPI_Unload caller=%s", caller);
    return 0;
}
__declspec(dllexport) int WINAPI NvAPI_EnumPhysicalGPUs(void** gpuHandles, int* gpuCount) {
    _nvapi_trace("NvAPI_EnumPhysicalGPUs");
    if (gpuCount) *gpuCount = 1;
    if (gpuHandles) gpuHandles[0] = (void*)0x1337BEEF;
    return 0;
}
__declspec(dllexport) int WINAPI NvAPI_GPU_GetFullName(void* gpuHandle, char* name) {
    if (name) strcpy_s(name, 64, "NVIDIA GeForce RTX 2080 Ti");
    return 0;
}
__declspec(dllexport) int WINAPI NvAPI_D3D12_IsNvRTXEnabled(void* pDevice, int* pEnabled) {
    if (pEnabled) *pEnabled = 1;
    return 0;
}
__declspec(dllexport) int WINAPI NvAPI_GetInterfaceVersionString(char* szString) {
    if (szString) strncpy_s(szString, 64, "NVAPI Standard Ver 610.81", _TRUNCATE);
    return 0;
}
__declspec(dllexport) int WINAPI NvAPI_GPU_GetVbiosVersionString(void* gpuHandle, char* szString) {
    _nvapi_probe("CALL GPU_GetVbiosVersionString gpu=%p out=%p", gpuHandle, szString);
    if (szString) strncpy_s(szString, 64, "90.02.42.00.B2", _TRUNCATE);
    return 0;
}
__declspec(dllexport) int WINAPI NvAPI_GetErrorMessage(int status, char* msg) {
    if (msg) {
        if (status == 0) strncpy_s(msg, 64, "NVAPI_OK", _TRUNCATE);
        else sprintf_s(msg, 64, "NVAPI_STATUS_%d", status);
    }
    return 0;
}
static unsigned int ghost_nvapi_vram_kb(void) {
    /* Dynamic frame-buffer size from GHOST_VRAM_TOTAL (bytes -> KiB); if the
       process was started outside Ghost, derive a bounded value from RAM. */
    char b[64] = {0};
    DWORD n = GetEnvironmentVariableA("GHOST_VRAM_TOTAL", b, (DWORD)sizeof(b));
    unsigned long long bytes = 0;
    if (n > 0 && n < (DWORD)sizeof(b)) bytes = _strtoui64(b, NULL, 10);
    if (bytes == 0) {
        MEMORYSTATUSEX ms;
        ZeroMemory(&ms, sizeof(ms));
        ms.dwLength = sizeof(ms);
        if (GlobalMemoryStatusEx(&ms)) bytes = ms.ullTotalPhys / 2;
    }
    unsigned long long kb = (bytes + 1023ULL) / 1024ULL;
    if (kb > 0xFFFFFFFFULL) kb = 0xFFFFFFFFULL;
    return (unsigned int)kb;
}
__declspec(dllexport) int WINAPI NvAPI_GPU_GetPhysicalFrameBufferSize(void* gpuHandle, unsigned int* pSize) {
    if (pSize) *pSize = ghost_nvapi_vram_kb();
    return 0;
}
__declspec(dllexport) int WINAPI NvAPI_GPU_GetVirtualFrameBufferSize(void* gpuHandle, unsigned int* pSize) {
    if (pSize) *pSize = ghost_nvapi_vram_kb();
    return 0;
}
__declspec(dllexport) int WINAPI NvAPI_SYS_GetDriverAndBranchVersion(unsigned int* pDriverVersion, char* szBranch) {
    if (pDriverVersion) *pDriverVersion = 61081;
    if (szBranch) strncpy_s(szBranch, 64, "r610_00", _TRUNCATE);
    return 0;
}
__declspec(dllexport) int WINAPI NvAPI_GPU_GetGpuCoreCount(void* gpuHandle, unsigned int* pCount) {
    if (pCount) *pCount = 3072;
    return 0;
}
__declspec(dllexport) int WINAPI NvAPI_GPU_GetAllClockFrequencies(void* gpuHandle, void* pClkFreqs) {
    return 0; /* Success, zeroed struct is fine */
}
__declspec(dllexport) int WINAPI NvAPI_GPU_GetThermalSettings(void* gpuHandle, int sensorIndex, void* pThermalSettings) {
    return 0;
}
__declspec(dllexport) int WINAPI NvAPI_GPU_GetMemoryInfo(void* gpuHandle, void* pMemoryInfo) {
    return 0;
}
__declspec(dllexport) int WINAPI NvAPI_GPU_GetCurrentPCIEDownstreamWidth(void* gpuHandle, unsigned int* pWidth) {
    if (pWidth) *pWidth = 16;
    return 0;
}
__declspec(dllexport) int WINAPI NvAPI_GPU_GetVirtualizationInfo(void* gpuHandle, void* pInfo) {
    if (pInfo) {
        unsigned int* p = (unsigned int*)pInfo;
        p[0] = 0x0001000C; /* NV_GPU_VIRTUALIZATION_INFO_VER1 */
        p[1] = 0;          /* NV_VIRTUALIZATION_MODE_NONE (bare metal) */
        p[2] = 0;
    }
    return 0;
}
__declspec(dllexport) int WINAPI NvAPI_GPU_GetPCIIdentifiers(void* gpuHandle, unsigned int* pDeviceId, unsigned int* pSubSystemId, unsigned int* pRevisionId, unsigned int* pExtDeviceId) {
    if (pDeviceId) *pDeviceId = 0x1E04;
    if (pSubSystemId) *pSubSystemId = 0x12A210DE;
    if (pRevisionId) *pRevisionId = 0xA1;
    if (pExtDeviceId) *pExtDeviceId = 0x1E04;
    return 0;
}
__declspec(dllexport) int WINAPI NvAPI_GPU_GetBusId(void* gpuHandle, unsigned int* pBusId) {
    /* Real location of the RX 7800 XT: 0000:2d:00.0.  Keep this consistent
       with cuDeviceGetPCIBusId so Neuray can match the NVAPI and CUDA GPUs. */
    if (pBusId) *pBusId = 0x2D;
    return 0;
}
__declspec(dllexport) int WINAPI NvAPI_GPU_GetBusSlotId(void* gpuHandle, unsigned int* pSlotId) {
    if (pSlotId) *pSlotId = 0;
    return 0;
}
__declspec(dllexport) int WINAPI NvAPI_GPU_GetBusType(void* gpuHandle, int* pBusType) {
    _nvapi_trace("NvAPI_GPU_GetBusType");
    _nvapi_probe("CALL GPU_GetBusType gpu=%p out=%p", gpuHandle, pBusType);
    /* NVAPI_GPU_BUS_TYPE_PCI_EXPRESS.  Without this function Neuray hit the
       no-argument catch-all, got NVAPI_OK, and read an uninitialized bus
       type, which made it abort GPU init with "No valid bus type". */
    if (pBusType) *pBusType = 3;
    return 0;
}
__declspec(dllexport) int WINAPI NvAPI_GPU_GetArchInfo(void* gpuHandle, void* pArchInfo) {
    /* Turing architecture */
    if (pArchInfo) {
        unsigned int* p = (unsigned int*)pArchInfo;
        p[0] = 4; /* version */
        p[1] = 0x00000007; /* architecture = NV_GPU_ARCHITECTURE_TU10X */
        p[2] = 0x00000001; /* implementation */
        p[3] = 0x000000A1; /* revision */
    }
    return 0;
}

__declspec(dllexport) int WINAPI NvAPI_EnumLogicalGPUs(void** gpuHandles, int* gpuCount) {
    _nvapi_trace("NvAPI_EnumLogicalGPUs");
    if (gpuCount) *gpuCount = 1;
    if (gpuHandles) gpuHandles[0] = (void*)0x1337BEEF;
    return 0;
}
__declspec(dllexport) int WINAPI NvAPI_GPU_GetConnectedDisplayIds(void* gpuHandle, void* pDisplayIds, unsigned int* pDisplayIdCount, unsigned int flags) {
    _nvapi_trace("NvAPI_GPU_GetConnectedDisplayIds");
    if (pDisplayIdCount) *pDisplayIdCount = 0;
    return 0;
}

/* Display/GPU enumeration.
   libneuray's gpu.cpp loops forever when these are answered by the generic
   success stub: it returns NVAPI_OK but never writes the output count, so the
   caller keeps incrementing the display index. Return one synthetic display
   backed by the same phantom GPU handle used by NvAPI_EnumPhysicalGPUs. */
__declspec(dllexport) int WINAPI NvAPI_EnumNvidiaDisplayHandle(unsigned int thisEnum, void** pNvDispHandle) {
    if (thisEnum == 0) {
        if (pNvDispHandle) *pNvDispHandle = (void*)0x1337D15F;
        return 0;
    }
    return -7; /* NVAPI_END_ENUMERATION */
}
__declspec(dllexport) int WINAPI NvAPI_GetPhysicalGPUsFromDisplay(void* hNvDisp, void** nvGPUHandle, unsigned int* pGpuCount) {
    static volatile LONG traced = 0;
    if (InterlockedCompareExchange(&traced, 1, 0) == 0) _nvapi_trace("NvAPI_GetPhysicalGPUsFromDisplay");
    (void)hNvDisp;
    if (pGpuCount) *pGpuCount = 1;
    if (nvGPUHandle) nvGPUHandle[0] = (void*)0x1337BEEF;
    return 0;
}
__declspec(dllexport) int WINAPI NvAPI_GetAssociatedNvidiaDisplayName(void* hNvDisp, char* szDisplayName) {
    _nvapi_trace("NvAPI_GetAssociatedNvidiaDisplayName");
    _nvapi_probe("CALL GetAssociatedNvidiaDisplayName disp=%p out=%p", hNvDisp, szDisplayName);
    (void)hNvDisp;
    /* Neuray probes this while matching the NVAPI display to the Vulkan one.
       Without it the QueryInterface catch-all returns OK but writes nothing,
       and the renderer logs an empty/garbage display name. */
    if (szDisplayName) strncpy_s(szDisplayName, 64, "\\\\.\\DISPLAY1", _TRUNCATE);
    return 0;
}
__declspec(dllexport) int WINAPI NvAPI_GetAssociatedNvidiaDisplayHandle(const char* szDisplayName, void** pNvDispHandle) {
    _nvapi_probe("CALL GetAssociatedNvidiaDisplayHandle name=%s", szDisplayName ? szDisplayName : "(null)");
    (void)szDisplayName;
    if (pNvDispHandle) *pNvDispHandle = (void*)0x1337D15F;
    return 0;
}
__declspec(dllexport) int WINAPI NvAPI_EnumNvidiaUnAttachedDisplayHandle(unsigned int thisEnum, void** pNvUnAttachedDispHandle) {
    _nvapi_probe("CALL EnumNvidiaUnAttachedDisplayHandle idx=%u out=%p", thisEnum, pNvUnAttachedDispHandle);
    if (thisEnum == 0) {
        if (pNvUnAttachedDispHandle) *pNvUnAttachedDispHandle = (void*)0x1337D15F;
        return 0;
    }
    return -7; /* NVAPI_END_ENUMERATION */
}
__declspec(dllexport) int WINAPI NvAPI_GetUnAttachedAssociatedDisplayName(void* hNvUnAttachedDisp, char* szDisplayName) {
    (void)hNvUnAttachedDisp;
    if (szDisplayName) strncpy_s(szDisplayName, 64, "\\\\.\\DISPLAY1", _TRUNCATE);
    return 0;
}
__declspec(dllexport) int WINAPI NvAPI_GetPhysicalGPUFromUnAttachedDisplay(void* hNvUnAttachedDisp, void** pPhysicalGpu) {
    (void)hNvUnAttachedDisp;
    if (pPhysicalGpu) *pPhysicalGpu = (void*)0x1337BEEF;
    return 0;
}

/* === MODULE 3: NVAPI DRS (Driver Resource Settings) Yes-Man Stubs === */
static uint8_t ghost_drs_dummy_buffer[4096] = {0};

__declspec(dllexport) int WINAPI NvAPI_DRS_CreateSession(void** pSession) {
    _nvapi_trace("NvAPI_DRS_CreateSession");
    if (pSession) *pSession = (void*)ghost_drs_dummy_buffer;
    return 0; /* NVAPI_OK */
}
__declspec(dllexport) int WINAPI NvAPI_DRS_LoadSettings(void* hSession) {
    _nvapi_trace("NvAPI_DRS_LoadSettings");
    return 0;
}
__declspec(dllexport) int WINAPI NvAPI_DRS_GetBaseProfile(void* hSession, void** pProfile) {
    _nvapi_trace("NvAPI_DRS_GetBaseProfile");
    if (pProfile) *pProfile = (void*)(ghost_drs_dummy_buffer + 256);
    return 0;
}
__declspec(dllexport) int WINAPI NvAPI_DRS_SetSetting(void* hSession, void* hProfile, void* pSetting) {
    _nvapi_trace("NvAPI_DRS_SetSetting");
    return 0;
}
__declspec(dllexport) int WINAPI NvAPI_DRS_SaveSettings(void* hSession) {
    _nvapi_trace("NvAPI_DRS_SaveSettings");
    return 0;
}
__declspec(dllexport) int WINAPI NvAPI_DRS_DestroySession(void* hSession) {
    _nvapi_trace("NvAPI_DRS_DestroySession");
    return 0;
}

/* Catch-all: return success (0) for any unknown NvAPI call */
static int WINAPI NvAPI_GenericStub() { return 0; }

/* Forward declarations for the real QueryInterface exports. */
__declspec(dllexport) void* WINAPI nvapi_QueryInterface(unsigned int offset);
__declspec(dllexport) void* WINAPI NvAPI_QueryInterface(unsigned int offset);

static void* nvapi_qi_impl(unsigned int offset) {
    /* dxmt-compatible NULL answers for the special/fake-hook IDs.
       0xAD298D3F is treated by libneuray as a callable status function
       (invoked with ecx=1 for the version-1 probe), NOT as a QueryInterface
       pointer. Returning a function here makes version-1 init return a bogus
       nonzero status and is what fakenvapi/OptiScaler detect. Real NVIDIA
       drivers return NULL on non-NVIDIA hardware, and libneuray handles that
       cleanly (both pre/post hooks stay disabled). */
    if (offset == 0xAD298D3F) return 0;
    if (offset == 0x33C7358C) return 0; /* pre-call hook; NULL disables it */
    if (offset == 0x593E8644) return 0; /* post-call hook; NULL disables it */
    if (offset == 0x21382138) return 0; /* OptiScaler fakenvapi detector */
    if (offset == 0x0150E828) return (void*)NvAPI_Initialize;
    if (offset == 0x0150E88D) return (void*)NvAPI_D3D12_IsNvRTXEnabled;
    if (offset == 0xD22BDD7E) return (void*)NvAPI_Unload;
    if (offset == 0x6C2D048C) return (void*)NvAPI_GetErrorMessage;
    if (offset == 0xE5AC921F) return (void*)NvAPI_EnumPhysicalGPUs;
    if (offset == 0x48B3EA59) return (void*)NvAPI_EnumLogicalGPUs;
    if (offset == 0x0078DBA2) return (void*)NvAPI_GPU_GetConnectedDisplayIds;
    if (offset == 0x9ABDD40D) return (void*)NvAPI_EnumNvidiaDisplayHandle;
    if (offset == 0x35C29134) return (void*)NvAPI_GetAssociatedNvidiaDisplayHandle;
    if (offset == 0x22A78B05) return (void*)NvAPI_GetAssociatedNvidiaDisplayName;
    if (offset == 0x34EF9506) return (void*)NvAPI_GetPhysicalGPUsFromDisplay;
    if (offset == 0x20DE9260) return (void*)NvAPI_EnumNvidiaUnAttachedDisplayHandle;
    if (offset == 0x4888D790) return (void*)NvAPI_GetUnAttachedAssociatedDisplayName;
    if (offset == 0x5018ED61) return (void*)NvAPI_GetPhysicalGPUFromUnAttachedDisplay;
    if (offset == 0xCEEE8E9F) return (void*)NvAPI_GPU_GetFullName;
    if (offset == 0x01053FA5) return (void*)NvAPI_GetInterfaceVersionString;
    if (offset == 0x2926AAAD) return (void*)NvAPI_SYS_GetDriverAndBranchVersion;
    if (offset == 0xA561FD7D) return (void*)NvAPI_GPU_GetVbiosVersionString;
    if (offset == 0xD8265D24) return (void*)NvAPI_GPU_GetArchInfo;
    if (offset == 0x46FBEB03) return (void*)NvAPI_GPU_GetPhysicalFrameBufferSize;
    if (offset == 0x5A04B644) return (void*)NvAPI_GPU_GetVirtualFrameBufferSize;
    if (offset == 0xC7026A87) return (void*)NvAPI_GPU_GetGpuCoreCount;
    if (offset == 0x1BE0B8E5) return (void*)NvAPI_GPU_GetBusId;
    if (offset == 0x2A0A350F) return (void*)NvAPI_GPU_GetBusSlotId;
    if (offset == 0x1BB18724) return (void*)NvAPI_GPU_GetBusType;
    if (offset == 0x2DDFB66E) return (void*)NvAPI_GPU_GetPCIIdentifiers;
    if (offset == 0xD048C3B1) return (void*)NvAPI_GPU_GetCurrentPCIEDownstreamWidth;
    if (offset == 0x44E022A9) return (void*)NvAPI_GPU_GetVirtualizationInfo;
    if (offset == 0xE3640A56) return (void*)NvAPI_GPU_GetThermalSettings;
    if (offset == 0x07F9B368) return (void*)NvAPI_GPU_GetMemoryInfo;
    if (offset == 0xDCB616C3) return (void*)NvAPI_GPU_GetAllClockFrequencies;
    /* DRS (Driver Resource Settings) interface IDs */
    if (offset == 0x0694D52E) return (void*)NvAPI_DRS_CreateSession;
    if (offset == 0x375DBD6B) return (void*)NvAPI_DRS_LoadSettings;
    if (offset == 0xDA8466A0) return (void*)NvAPI_DRS_GetBaseProfile;
    if (offset == 0x577DD202) return (void*)NvAPI_DRS_SetSetting;
    if (offset == 0xFCBC7E14) return (void*)NvAPI_DRS_SaveSettings;
    if (offset == 0xDAD9CFF8) return (void*)NvAPI_DRS_DestroySession;
    /* Catch-all: return a dummy function that returns 0 (NVAPI_OK) for any unknown ID */
    return (void*)NvAPI_GenericStub;
}
__declspec(dllexport) void* WINAPI nvapi_QueryInterface(unsigned int offset) {
    void* r = nvapi_qi_impl(offset);
    char caller[300];
    _nvapi_caller(_ReturnAddress(), caller, sizeof(caller));
    _nvapi_probe("nvapi_QueryInterface(0x%08X) -> %p caller=%s", offset, r, caller);
    return r;
}
__declspec(dllexport) void* WINAPI NvAPI_QueryInterface(unsigned int offset) {
    char buf[64];
    sprintf_s(buf, "NvAPI_QueryInterface(0x%08X)", offset);
    _nvapi_trace(buf);
    void* r = nvapi_qi_impl(offset);
    char caller[300];
    _nvapi_caller(_ReturnAddress(), caller, sizeof(caller));
    _nvapi_probe("NvAPI_QueryInterface(0x%08X) -> %p caller=%s", offset, r, caller);
    return r;
}
/* Newer libneuray/R570 NVAPI clients resolve methods through
   GetProcAddress("nvapi_Direct_GetMethod") instead of nvapi_QueryInterface.
   Without this export they fall back to a built-in error stub, NVAPI init
   fails, and GPU info logs NVAPI_NO_IMPLEMENTATION for display/bus/VBIOS. */
__declspec(dllexport) void* WINAPI nvapi_Direct_GetMethod(unsigned int offset) {
    void* r = nvapi_qi_impl(offset);
    _nvapi_probe("nvapi_Direct_GetMethod(0x%08X) -> %p", offset, r);
    return r;
}

} /* extern "C" */

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hinstDLL);
        {
            char probePath[MAX_PATH] = {0};
            char exePath[MAX_PATH] = {0};
            GetModuleFileNameA(hinstDLL, probePath, MAX_PATH);
            GetModuleFileNameA(NULL, exePath, MAX_PATH);
            _nvapi_probe("ATTACH nvapi64=%s exe=%s", probePath, exePath);
        }
        char buf[16] = {0};
        DWORD tn = GetEnvironmentVariableA("GHOST_TRACE", buf, sizeof(buf)); if (tn > 0 && !(tn == 1 && buf[0] == '0')) {
            FILE* f;
            char tp[MAX_PATH];
            GetTempPathA(MAX_PATH, tp);
            strcat_s(tp, "ghost_trace.log");
            f = _fsopen(tp, "a", 0x40);
            if (f) {
                SYSTEMTIME st; GetLocalTime(&st);
                char dllPath[MAX_PATH] = {0};
                GetModuleFileNameA(hinstDLL, dllPath, MAX_PATH);
                fprintf(f, "\n=== GHOST NVAPI64 LOADED ===\n");
                fprintf(f, "[%02d:%02d:%02d.%03d] DLL: %s\n", st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, dllPath);
                fclose(f);
            }
        }
    }
    return TRUE;
}
"#;
        let _ = fs::write(&nvapi_cpp_path, nvapi_code);

        let nvapi_def_path = env::temp_dir().join("ghost_nvapi.def");
        let nvapi_def_content = "LIBRARY nvapi64\nEXPORTS\n    nvapi_QueryInterface\n    NvAPI_QueryInterface\n    nvapi_Direct_GetMethod\n";
        let _ = fs::write(&nvapi_def_path, nvapi_def_content);

        if !nvapi_dll_path.exists() || needs_compile {
            let _ = fs::remove_file(&nvapi_dll_path);
            let mut nvapi_compiled = false;
            let mut nvapi_log = String::new();
            if vswhere.exists() {
                if let Ok(output) = Command::new(&vswhere).args(&["-latest", "-products", "*", "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "installationPath"]).output() {
                    let mut path_str = String::from_utf8_lossy(&output.stdout).trim().to_string();
if path_str.is_empty() { path_str = ghost_caps::fallback_vs_installation().map(|p| p.to_string_lossy().to_string()).unwrap_or_default(); }
                    if !path_str.is_empty() {
                        let vcvars = Path::new(&path_str).join("VC\\Auxiliary\\Build\\vcvars64.bat");
                        if vcvars.exists() {
                            let bat_path = env::temp_dir().join("ghost_nvapi_build.bat");
                            let bat_content = format!(
                                "@echo off\r\ncall \"{}\"\r\ncl.exe /LD /MT /O2 \"{}\" /Fe\"{}\" /link /DEF:\"{}\" /MACHINE:X64\r\n",
                                vcvars.display(), nvapi_cpp_path.display(), nvapi_dll_path.display(), nvapi_def_path.display()
                            );
                            let _ = fs::write(&bat_path, bat_content);
                            if let Ok(out) = Command::new("cmd").current_dir(build_scratch_dir()).args(&["/C", bat_path.to_str().unwrap()]).output() {
                                if out.status.success() && nvapi_dll_path.exists() {
                                    nvapi_compiled = true;
                                } else {
                                    nvapi_log = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
                                }
                            }
                            let _ = fs::remove_file(bat_path);
                        }
                    }
                }
            }
            if !nvapi_compiled {
                match Command::new("cl.exe").current_dir(build_scratch_dir()).args(&["/LD", "/MT", "/O2", nvapi_cpp_path.to_str().unwrap(), &format!("/Fe{}", nvapi_dll_path.display()), "/link", &format!("/DEF:{}", nvapi_def_path.display())]).output() {
                    Ok(out) if out.status.success() && nvapi_dll_path.exists() => { nvapi_compiled = true; }
                    Ok(out) => { nvapi_log.push_str(&format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))); }
                    Err(e) => { nvapi_log.push_str(&format!("cl.exe launch failed: {e}")); }
                }
            }
            if nvapi_compiled && nvapi_dll_path.exists() {
                println!("[GHOST] Standalone NvAPI64 Stub Compiled (dependency-free).");
            } else {
                let detail: Vec<&str> = nvapi_log.lines().filter(|l| !l.trim().is_empty()).collect();
                let tail = detail.iter().rev().take(6).rev().cloned().collect::<Vec<_>>().join(" | ");
                println!("[GHOST] ERROR: Standalone NvAPI64 stub failed to compile (NVAPI will fail with -2): {}", tail);
            }
        }

        // --- CHANGE 4 (retired): OptiScaler as dxgi.dll ---
        // Isaac uses Vulkan; DXGI proxying is no longer deployed. The NGX core
        // now lives behind Ghost's nvngx.dll proxy (see generate_ngx_proxy)
        // and OptiScaler ships as OptiScaler.dll. generate_ngx_proxy()
        // removes any stale nv_spoof/dxgi.dll from older installs.
    }

    // --- CHANGE 5: CUPTI STUB (Prevents Error 103) ---
    {
        let vswhere = ghost_caps::vswhere_path();
        let cupti_cpp_path = env::temp_dir().join("ghost_cupti_stub.cpp");
        let cupti_dll_path = paths.spoof.join("cupti64_2025.1.0.dll");
        let cupti_code = r#"/*
   GHOST CUPTI Stub v1.0 — Drop-in replacement for cupti64_2025.1.0.dll
   All 189 exports as no-ops returning CUPTI_SUCCESS (0).
*/
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#define CUPTI_SUCCESS 0
#define CUPTI_ERROR_NOT_INITIALIZED 15

extern "C" {

/* Version / error */
__declspec(dllexport) int cuptiGetVersion(unsigned int* v) { if (v) *v = 24; return 0; }
__declspec(dllexport) int cuptiGetResultString(int r, const char** s) { if (s) *s = "CUPTI_SUCCESS"; return 0; }
__declspec(dllexport) int cuptiGetErrorMessage(int r, const char** s) { if (s) *s = "No error"; return 0; }
__declspec(dllexport) int cuptiGetLastError(void) { return 0; }
__declspec(dllexport) int cuptiGetTimestamp(unsigned long long* t) { if (t) { LARGE_INTEGER li; QueryPerformanceCounter(&li); *t = (unsigned long long)li.QuadPart; } return 0; }

/* Activity API */
__declspec(dllexport) int cuptiActivityConfigurePCSampling(void* a, void* b) { return 0; }
__declspec(dllexport) int cuptiActivityConfigureUnifiedMemoryCounter(void* a, int b) { return 0; }
__declspec(dllexport) int cuptiActivityDisable(int k) { return 0; }
__declspec(dllexport) int cuptiActivityDisableContext(void* c, int k) { return 0; }
__declspec(dllexport) int cuptiActivityEnable(int k) { return 0; }
__declspec(dllexport) int cuptiActivityEnableAllSyncRecords(int e) { return 0; }
__declspec(dllexport) int cuptiActivityEnableAndDump(int k) { return 0; }
__declspec(dllexport) int cuptiActivityEnableBufferSummary(int e) { return 0; }
__declspec(dllexport) int cuptiActivityEnableContext(void* c, int k) { return 0; }
__declspec(dllexport) int cuptiActivityEnableDeviceGraph(int e) { return 0; }
__declspec(dllexport) int cuptiActivityEnableDriverApi(int e) { return 0; }
__declspec(dllexport) int cuptiActivityEnableHWTrace(int e) { return 0; }
__declspec(dllexport) int cuptiActivityEnableLatencyTimestamps(int e) { return 0; }
__declspec(dllexport) int cuptiActivityEnableLaunchAttributes(int e) { return 0; }
__declspec(dllexport) int cuptiActivityEnableRawTimestamps(int e) { return 0; }
__declspec(dllexport) int cuptiActivityEnableRuntimeApi(int e) { return 0; }
__declspec(dllexport) int cuptiActivityFlush(void* c, unsigned int s, unsigned int f) { return 0; }
__declspec(dllexport) int cuptiActivityFlushAll(unsigned int f) { return 0; }
__declspec(dllexport) int cuptiActivityFlushPeriod(unsigned long long p) { return 0; }
__declspec(dllexport) int cuptiActivityGetAttribute(int a, size_t* s, void* v) { return 0; }
__declspec(dllexport) int cuptiActivityGetNextRecord(void* b, size_t s, void** r) { return 15; }
__declspec(dllexport) int cuptiActivityGetNumDroppedRecords(void* c, unsigned int s, size_t* d) { if (d) *d = 0; return 0; }
__declspec(dllexport) int cuptiActivityPopExternalCorrelationId(int k, unsigned long long* id) { return 0; }
__declspec(dllexport) int cuptiActivityPushExternalCorrelationId(int k, unsigned long long id) { return 0; }
__declspec(dllexport) int cuptiActivityRegisterCallbacks(void* a, void* b) { return 0; }
__declspec(dllexport) int cuptiActivityRegisterTimestampCallback(void* a) { return 0; }
__declspec(dllexport) int cuptiActivitySetAttribute(int a, size_t* s, void* v) { return 0; }

/* Device */
__declspec(dllexport) int cuptiComputeCapabilitySupported(int ma, int mi, int* s) { if (s) *s = 1; return 0; }
__declspec(dllexport) int cuptiDeviceEnumEventDomains(int d, size_t* s, void* dm) { if (s) *s = 0; return 0; }
__declspec(dllexport) int cuptiDeviceEnumMetrics(int d, size_t* s, void* m) { if (s) *s = 0; return 0; }
__declspec(dllexport) int cuptiDeviceGetAttribute(int d, int a, size_t* s, void* v) { return 0; }
__declspec(dllexport) int cuptiDeviceGetChipName(int d, const char** n) { if (n) *n = "GH100"; return 0; }
__declspec(dllexport) int cuptiDeviceGetEventDomainAttribute(int d, void* dm, int a, size_t* s, void* v) { return 0; }
__declspec(dllexport) int cuptiDeviceGetNumEventDomains(int d, unsigned int* n) { if (n) *n = 0; return 0; }
__declspec(dllexport) int cuptiDeviceGetNumMetrics(int d, unsigned int* n) { if (n) *n = 0; return 0; }
__declspec(dllexport) int cuptiDeviceSupported(int d, int* s) { if (s) *s = 1; return 0; }
__declspec(dllexport) int cuptiDeviceVirtualizationMode(int d, int* m) { if (m) *m = 0; return 0; }

/* Callback */
__declspec(dllexport) int cuptiDisableKernelReplayMode(void* c) { return 0; }
__declspec(dllexport) int cuptiDisableLibcuda(void) { return 0; }
__declspec(dllexport) int cuptiDisableNonOverlappingMode(void) { return 0; }
__declspec(dllexport) int cuptiEnableAllDomains(int e, void* s) { return 0; }
__declspec(dllexport) int cuptiEnableCallback(int e, void* s, int d, int c) { return 0; }
__declspec(dllexport) int cuptiEnableCigMode(int e) { return 0; }
__declspec(dllexport) int cuptiEnableDomain(int e, void* s, int d) { return 0; }
__declspec(dllexport) int cuptiEnableKernelReplayMode(void* c) { return 0; }
__declspec(dllexport) int cuptiEnableNonOverlappingMode(void) { return 0; }
__declspec(dllexport) int cuptiSubscribe(void** s, void* cb, void* ud) { if (s) *s = (void*)0x1; return 0; }
__declspec(dllexport) int cuptiSupportedDomains(size_t* s, void* d) { if (s) *s = 0; return 0; }
__declspec(dllexport) int cuptiUnsubscribe(void* s) { return 0; }
__declspec(dllexport) int cuptiGetCallbackName(int d, int c, const char** n) { if (n) *n = "unknown"; return 0; }
__declspec(dllexport) int cuptiGetCallbackState(int* e, void* s, int d, int c) { if (e) *e = 0; return 0; }
__declspec(dllexport) int cuptiGetGlobalCallbackState(int* e) { if (e) *e = 0; return 0; }

/* Event */
__declspec(dllexport) int cuptiEnumEventDomains(size_t* s, void* d) { if (s) *s = 0; return 0; }
__declspec(dllexport) int cuptiEnumMetrics(size_t* s, void* m) { if (s) *s = 0; return 0; }
__declspec(dllexport) int cuptiEventDomainEnumEvents(void* d, size_t* s, void* e) { if (s) *s = 0; return 0; }
__declspec(dllexport) int cuptiEventDomainGetAttribute(void* d, int a, size_t* s, void* v) { return 0; }
__declspec(dllexport) int cuptiEventDomainGetNumEvents(void* d, unsigned int* n) { if (n) *n = 0; return 0; }
__declspec(dllexport) int cuptiEventGetAttribute(void* e, int a, size_t* s, void* v) { return 0; }
__declspec(dllexport) int cuptiEventGetIdFromName(int d, const char* n, void* e) { return 0; }
__declspec(dllexport) int cuptiEventGroupAddEvent(void* g, void* e) { return 0; }
__declspec(dllexport) int cuptiEventGroupCreate(void* c, void** g, unsigned int f) { if (g) *g = (void*)0x1; return 0; }
__declspec(dllexport) int cuptiEventGroupDestroy(void* g) { return 0; }
__declspec(dllexport) int cuptiEventGroupDisable(void* g) { return 0; }
__declspec(dllexport) int cuptiEventGroupEnable(void* g) { return 0; }
__declspec(dllexport) int cuptiEventGroupGetAttribute(void* g, int a, size_t* s, void* v) { return 0; }
__declspec(dllexport) int cuptiEventGroupReadAllEvents(void* g, int f, void* b, size_t* s, void* e, size_t* es) { return 0; }
__declspec(dllexport) int cuptiEventGroupReadEvent(void* g, int f, void* e, size_t* s, void* b) { return 0; }
__declspec(dllexport) int cuptiEventGroupRemoveAllEvents(void* g) { return 0; }
__declspec(dllexport) int cuptiEventGroupRemoveEvent(void* g, void* e) { return 0; }
__declspec(dllexport) int cuptiEventGroupResetAllEvents(void* g) { return 0; }
__declspec(dllexport) int cuptiEventGroupSetAttribute(void* g, int a, size_t s, void* v) { return 0; }
__declspec(dllexport) int cuptiEventGroupSetDisable(void* s) { return 0; }
__declspec(dllexport) int cuptiEventGroupSetEnable(void* s) { return 0; }
__declspec(dllexport) int cuptiEventGroupSetsCreate(void* c, size_t s, void* i, void** st) { return 0; }
__declspec(dllexport) int cuptiEventGroupSetsDestroy(void* s) { return 0; }

/* Misc */
__declspec(dllexport) int cuptiFinalize(void) { return 0; }
__declspec(dllexport) int cuptiGetAutoBoostState(void* c, int* s) { if (s) *s = 0; return 0; }
__declspec(dllexport) int cuptiGetContextId(void* c, unsigned int* id) { if (id) *id = 0; return 0; }
__declspec(dllexport) int cuptiGetCubinCrc(void* a, void* b) { return 0; }
__declspec(dllexport) int cuptiGetDeviceId(void* c, unsigned int* id) { if (id) *id = 0; return 0; }
__declspec(dllexport) int cuptiGetGraphExecId(void* a, unsigned long long* id) { if (id) *id = 0; return 0; }
__declspec(dllexport) int cuptiGetGraphId(void* a, unsigned int* id) { if (id) *id = 0; return 0; }
__declspec(dllexport) int cuptiGetGraphNodeId(void* a, unsigned long long* id) { if (id) *id = 0; return 0; }
__declspec(dllexport) int cuptiGetNumContexts(unsigned int* n) { if (n) *n = 0; return 0; }
__declspec(dllexport) int cuptiGetNumEventDomains(unsigned int* n) { if (n) *n = 0; return 0; }
__declspec(dllexport) int cuptiGetNumMetrics(unsigned int* n) { if (n) *n = 0; return 0; }
__declspec(dllexport) int cuptiGetRecommendedBufferSize(size_t* s) { if (s) *s = 8*1024*1024; return 0; }
__declspec(dllexport) int cuptiGetSassToSourceCorrelation(void* a, void* b) { return 0; }
__declspec(dllexport) int cuptiGetStreamId(void* c, void* s, unsigned int* id) { if (id) *id = 0; return 0; }
__declspec(dllexport) int cuptiGetStreamIdEx(void* c, void* s, int p, unsigned int* id) { if (id) *id = 0; return 0; }
__declspec(dllexport) int cuptiGetThreadIdType(int* t) { if (t) *t = 0; return 0; }
__declspec(dllexport) int cuptiSetEventCollectionMode(void* c, int m) { return 0; }
__declspec(dllexport) int cuptiSetThreadIdType(int t) { return 0; }
__declspec(dllexport) int cuptiStateQuery(void* a, void* b) { return 0; }
__declspec(dllexport) int cuptiKernelReplaySubscribeUpdate(void* a, void* b) { return 0; }
__declspec(dllexport) int cuptiRegisterComputeCrcCallback(void* a) { return 0; }

/* Metric */
__declspec(dllexport) int cuptiMetricCreateEventGroupSets(void* c, size_t s, void* i, void** st) { return 0; }
__declspec(dllexport) int cuptiMetricEnumEvents(void* m, size_t* s, void* e) { if (s) *s = 0; return 0; }
__declspec(dllexport) int cuptiMetricEnumProperties(void* m, size_t* s, void* p) { if (s) *s = 0; return 0; }
__declspec(dllexport) int cuptiMetricGetAttribute(void* m, int a, size_t* s, void* v) { return 0; }
__declspec(dllexport) int cuptiMetricGetIdFromName(int d, const char* n, void* m) { return 0; }
__declspec(dllexport) int cuptiMetricGetNumEvents(void* m, unsigned int* n) { if (n) *n = 0; return 0; }
__declspec(dllexport) int cuptiMetricGetNumProperties(void* m, unsigned int* n) { if (n) *n = 0; return 0; }
__declspec(dllexport) int cuptiMetricGetRequiredEventGroupSets(void* c, void* m, void** s) { return 0; }
__declspec(dllexport) int cuptiMetricGetValue(int d, void* m, size_t es, void* ei, size_t vs, void* vl, unsigned long long du, void* o) { return 0; }
__declspec(dllexport) int cuptiMetricGetValue2(void* m, size_t es, void* ei, size_t vs, void* vl, unsigned long long du, void* o) { return 0; }

/* NVTX */
__declspec(dllexport) int InitializeInjectionNvtx(void* a) { return 0; }
__declspec(dllexport) int InitializeInjectionNvtx2(void* a) { return 0; }
__declspec(dllexport) int cuptiNvtxInitialize(void* a) { return 0; }
__declspec(dllexport) int cuptiNvtxInitialize2(void* a) { return 0; }

/* PC Sampling */
__declspec(dllexport) int cuptiPCSamplingDisable(void* c) { return 0; }
__declspec(dllexport) int cuptiPCSamplingEnable(void* c) { return 0; }
__declspec(dllexport) int cuptiPCSamplingGetConfigurationAttribute(void* c, void* a) { return 0; }
__declspec(dllexport) int cuptiPCSamplingGetData(void* c, void* a) { return 0; }
__declspec(dllexport) int cuptiPCSamplingGetNumStallReasons(void* c, unsigned int* n) { if (n) *n = 0; return 0; }
__declspec(dllexport) int cuptiPCSamplingGetStallReasons(void* c, void* a) { return 0; }
__declspec(dllexport) int cuptiPCSamplingSetConfigurationAttribute(void* c, void* a) { return 0; }
__declspec(dllexport) int cuptiPCSamplingStart(void* c) { return 0; }
__declspec(dllexport) int cuptiPCSamplingStop(void* c) { return 0; }

/* PM Sampling */
__declspec(dllexport) int cuptiPmSamplingCounterDataGetSampleInfo(void* a) { return 0; }
__declspec(dllexport) int cuptiPmSamplingCounterDataImageInitialize(void* a) { return 0; }
__declspec(dllexport) int cuptiPmSamplingDecodeData(void* a) { return 0; }
__declspec(dllexport) int cuptiPmSamplingDisable(void* a) { return 0; }
__declspec(dllexport) int cuptiPmSamplingEnable(void* a) { return 0; }
__declspec(dllexport) int cuptiPmSamplingGetCounterAvailability(void* a) { return 0; }
__declspec(dllexport) int cuptiPmSamplingGetCounterDataInfo(void* a) { return 0; }
__declspec(dllexport) int cuptiPmSamplingGetCounterDataSize(void* a) { return 0; }
__declspec(dllexport) int cuptiPmSamplingSetConfig(void* a) { return 0; }
__declspec(dllexport) int cuptiPmSamplingStart(void* a) { return 0; }
__declspec(dllexport) int cuptiPmSamplingStop(void* a) { return 0; }

/* Profiler */
__declspec(dllexport) int cuptiProfilerBeginPass(void* a) { return 0; }
__declspec(dllexport) int cuptiProfilerBeginSession(void* a) { return 0; }
__declspec(dllexport) int cuptiProfilerCounterDataImageCalculateScratchBufferSize(void* a) { return 0; }
__declspec(dllexport) int cuptiProfilerCounterDataImageCalculateSize(void* a) { return 0; }
__declspec(dllexport) int cuptiProfilerCounterDataImageInitialize(void* a) { return 0; }
__declspec(dllexport) int cuptiProfilerCounterDataImageInitializeScratchBuffer(void* a) { return 0; }
__declspec(dllexport) int cuptiProfilerDeInitialize(void) { return 0; }
__declspec(dllexport) int cuptiProfilerDeviceSupported(void* a) { return 0; }
__declspec(dllexport) int cuptiProfilerDisableProfiling(void) { return 0; }
__declspec(dllexport) int cuptiProfilerEnableProfiling(void) { return 0; }
__declspec(dllexport) int cuptiProfilerEndPass(void* a) { return 0; }
__declspec(dllexport) int cuptiProfilerEndSession(void* a) { return 0; }
__declspec(dllexport) int cuptiProfilerFlushCounterData(void* a) { return 0; }
__declspec(dllexport) int cuptiProfilerGetCounterAvailability(void* a) { return 0; }
__declspec(dllexport) int cuptiProfilerInitialize(void* a) { return 0; }
__declspec(dllexport) int cuptiProfilerIsPassCollected(void* a) { return 0; }
__declspec(dllexport) int cuptiProfilerPopRange(void* a) { return 0; }
__declspec(dllexport) int cuptiProfilerPushRange(void* a) { return 0; }
__declspec(dllexport) int cuptiProfilerSetConfig(void* a) { return 0; }
__declspec(dllexport) int cuptiProfilerUnsetConfig(void* a) { return 0; }

/* Profiler Host */
__declspec(dllexport) int cuptiProfilerHostConfigAddMetrics(void* a) { return 0; }
__declspec(dllexport) int cuptiProfilerHostDeinitialize(void) { return 0; }
__declspec(dllexport) int cuptiProfilerHostEvaluateToGpuValues(void* a) { return 0; }
__declspec(dllexport) int cuptiProfilerHostGetBaseMetrics(void* a) { return 0; }
__declspec(dllexport) int cuptiProfilerHostGetConfigImage(void* a) { return 0; }
__declspec(dllexport) int cuptiProfilerHostGetConfigImageSize(void* a) { return 0; }
__declspec(dllexport) int cuptiProfilerHostGetMaxNumHardwareMetricsPerPass(void* a) { return 0; }
__declspec(dllexport) int cuptiProfilerHostGetMetricProperties(void* a) { return 0; }
__declspec(dllexport) int cuptiProfilerHostGetNumOfPasses(void* a) { return 0; }
__declspec(dllexport) int cuptiProfilerHostGetRangeName(void* a) { return 0; }
__declspec(dllexport) int cuptiProfilerHostGetSubMetrics(void* a) { return 0; }
__declspec(dllexport) int cuptiProfilerHostGetSupportedChips(void* a) { return 0; }
__declspec(dllexport) int cuptiProfilerHostInitialize(void* a) { return 0; }

/* Range Profiler */
__declspec(dllexport) int cuptiRangeProfilerCounterDataGetRangeInfo(void* a) { return 0; }
__declspec(dllexport) int cuptiRangeProfilerCounterDataImageInitialize(void* a) { return 0; }
__declspec(dllexport) int cuptiRangeProfilerDecodeData(void* a) { return 0; }
__declspec(dllexport) int cuptiRangeProfilerDisable(void* a) { return 0; }
__declspec(dllexport) int cuptiRangeProfilerEnable(void* a) { return 0; }
__declspec(dllexport) int cuptiRangeProfilerGetCounterDataInfo(void* a) { return 0; }
__declspec(dllexport) int cuptiRangeProfilerGetCounterDataSize(void* a) { return 0; }
__declspec(dllexport) int cuptiRangeProfilerPopRange(void* a) { return 0; }
__declspec(dllexport) int cuptiRangeProfilerPushRange(void* a) { return 0; }
__declspec(dllexport) int cuptiRangeProfilerSetConfig(void* a) { return 0; }
__declspec(dllexport) int cuptiRangeProfilerStart(void* a) { return 0; }
__declspec(dllexport) int cuptiRangeProfilerStop(void* a) { return 0; }

/* SASS Metrics */
__declspec(dllexport) int cuptiSassMetricsDisable(void* a) { return 0; }
__declspec(dllexport) int cuptiSassMetricsEnable(void* a) { return 0; }
__declspec(dllexport) int cuptiSassMetricsFlushData(void* a) { return 0; }
__declspec(dllexport) int cuptiSassMetricsGetDataProperties(void* a) { return 0; }
__declspec(dllexport) int cuptiSassMetricsGetMetrics(void* a) { return 0; }
__declspec(dllexport) int cuptiSassMetricsGetNumOfMetrics(void* a) { return 0; }
__declspec(dllexport) int cuptiSassMetricsGetProperties(void* a) { return 0; }
__declspec(dllexport) int cuptiSassMetricsSetConfig(void* a) { return 0; }
__declspec(dllexport) int cuptiSassMetricsUnsetConfig(void* a) { return 0; }

} /* extern "C" */

BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID p) {
    if (r == DLL_PROCESS_ATTACH) DisableThreadLibraryCalls(h);
    return TRUE;
}
"#;
        let _ = fs::write(&cupti_cpp_path, cupti_code);

        if !cupti_dll_path.exists() || needs_compile {
            let mut cupti_compiled = false;
            if vswhere.exists() {
                if let Ok(output) = Command::new(&vswhere).args(&["-latest", "-products", "*", "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "installationPath"]).output() {
                    let mut path_str = String::from_utf8_lossy(&output.stdout).trim().to_string();
if path_str.is_empty() { path_str = ghost_caps::fallback_vs_installation().map(|p| p.to_string_lossy().to_string()).unwrap_or_default(); }
                    if !path_str.is_empty() {
                        let vcvars = Path::new(&path_str).join("VC\\Auxiliary\\Build\\vcvars64.bat");
                        if vcvars.exists() {
                            let bat_path = env::temp_dir().join("ghost_cupti_build.bat");
                            let bat_content = format!(
                                "@echo off\r\ncall \"{}\"\r\ncl.exe /LD /MT /O2 \"{}\" /Fe\"{}\" /link /MACHINE:X64\r\n",
                                vcvars.display(), cupti_cpp_path.display(), cupti_dll_path.display()
                            );
                            let _ = fs::write(&bat_path, bat_content);
                            if let Ok(out) = Command::new("cmd").current_dir(build_scratch_dir()).args(&["/C", bat_path.to_str().unwrap()]).output() {
                                if out.status.success() { cupti_compiled = true; }
                            }
                            let _ = fs::remove_file(bat_path);
                        }
                    }
                }
            }
            if !cupti_compiled {
                let _ = Command::new("cl.exe").current_dir(build_scratch_dir()).args(&["/LD", "/MT", "/O2", cupti_cpp_path.to_str().unwrap(), &format!("/Fe{}", cupti_dll_path.display())]).output();
            }
            if cupti_dll_path.exists() {
                println!("[GHOST] CUPTI Stub Compiled (189 exports, all no-op).");
                // Nuke ALL cupti DLLs everywhere and replace with our stub
                let mut search_roots = vec![
                    env::current_exe().ok()
                        .and_then(|p| p.parent().map(|p| p.to_path_buf()))
                        .unwrap_or_else(|| env::current_dir().unwrap_or_default()),
                ];
                // Add current user's entire AppData (works from any account)
                if let Ok(userprofile) = env::var("USERPROFILE") {
                    search_roots.push(PathBuf::from(format!("{}\\AppData", userprofile)));
                }
                // Also scan C:\ProgramData for system-wide OV installs
                search_roots.push(PathBuf::from("C:\\ProgramData\\NVIDIA Corporation"));
                search_roots.push(PathBuf::from("C:\\ProgramData\\NVIDIA"));
                let stub_size = fs::metadata(&cupti_dll_path).map(|m| m.len()).unwrap_or(0);
                // Also copy ZLUDA cudart to spoof as cudart64_12.dll, but only
                // when no shim/fallback is present yet. Overwriting the shim in
                // place would mutate every hard-linked deployment of it.
                let cudart_dest = paths.spoof.join("cudart64_12.dll");
                if !cudart_dest.exists() {
                    if let Some(zluda_cudart) = find_file_recursive(&paths.zluda, "nvcudart_hybrid64.dll") {
                        let _ = fs::copy(&zluda_cudart, &cudart_dest);
                        println!("[GHOST] Copied ZLUDA nvcudart_hybrid64.dll -> spoof/cudart64_12.dll");
                    }
                }
                let cudart_src = paths.spoof.join("cudart64_12.dll");
                let cudart_size = fs::metadata(&cudart_src).map(|m| m.len()).unwrap_or(0);

                for root in &search_roots {
                    if !root.exists() { continue; }
                    // Walk recursively looking for cupti64*.dll AND cudart64*.dll
                    fn find_and_replace(dir: &Path, cupti_stub: &Path, cupti_size: u64, cudart_stub: &Path, cudart_size: u64, count: &mut u32) {
                        if let Ok(entries) = fs::read_dir(dir) {
                            for entry in entries.flatten() {
                                let path = entry.path();
                                if path.is_dir() {
                                    // Never mutate Ghost's own payload trees or
                                    // diagnostic captures while carpet-replacing
                                    // cupti/cudart in application folders.
                                    let dn = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                                    if dn.eq_ignore_ascii_case(".ghost") || dn.eq_ignore_ascii_case("ghostproof") || dn.eq_ignore_ascii_case("dist") {
                                        continue;
                                    }
                                    find_and_replace(&path, cupti_stub, cupti_size, cudart_stub, cudart_size, count);
                                } else if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                                    let lower = name.to_lowercase();
                                    // CUPTI replacement
                                    if lower.starts_with("cupti64") && lower.ends_with(".dll") {
                                        let file_size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                                        if file_size == cupti_size { continue; } // already our stub
                                        let bak = path.with_extension("dll.bak");
                                        if !bak.exists() {
                                            let _ = fs::rename(&path, &bak);
                                            println!("[GHOST] Backed up: {}", path.display());
                                        }
                                        if let Ok(_) = fs::copy(cupti_stub, &path) {
                                            *count += 1;
                                            println!("[GHOST] CUPTI stub deployed: {}", path.display());
                                        }
                                    }
                                    // cudart replacement
                                    if lower == "cudart64_12.dll" && cudart_size > 0 {
                                        let file_size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                                        if file_size == cudart_size { continue; } // already our ZLUDA runtime
                                        let bak = path.with_extension("dll.bak");
                                        if !bak.exists() {
                                            let _ = fs::rename(&path, &bak);
                                            println!("[GHOST] Backed up cudart: {}", path.display());
                                        }
                                        if let Ok(_) = fs::copy(cudart_stub, &path) {
                                            *count += 1;
                                            println!("[GHOST] ZLUDA cudart deployed: {}", path.display());
                                        }
                                    }
                                }
                            }
                        }
                    }
                    let mut deployed = 0u32;
                    find_and_replace(root, &cupti_dll_path, stub_size, &cudart_src, cudart_size, &mut deployed);
                    if deployed > 0 {
                        println!("[GHOST] Deployed stubs to {} locations under {}", deployed, root.display());
                    }
                }
            }
        }
    }

    // --- VOID SHIM & INJECTOR (Task 3 & 4) ---
    // (Moved below after new proxy DLL generation)
    // === NEW PROXY DLL GENERATION (Modules 2, 4, 5) ===
    let vswhere_proxy = ghost_caps::vswhere_path();

    // === MODULE 2: AFTERMATH NOP PROXY ===
    {
        let aftermath_cpp_path = env::temp_dir().join("ghost_aftermath.cpp");
        let aftermath_dll_path = paths.spoof.join("GFSDK_Aftermath_Lib.x64.dll");
        let aftermath_code = r#"/*
   Ghost GFSDK_Aftermath_Lib Proxy — Silent NOP
   All crash reporting calls return 1 (Success) without touching the GPU driver.
*/
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>

#pragma comment(lib, "kernel32.lib")

static void _ghost_trace(const char* func) {
    char buf[16] = {0};
    DWORD tn = GetEnvironmentVariableA("GHOST_TRACE", buf, sizeof(buf)); if (!(tn > 0 && !(tn == 1 && buf[0] == '0'))) return;
    FILE* f;
    char tp[MAX_PATH];
    GetTempPathA(MAX_PATH, tp);
    strcat_s(tp, "ghost_trace.log");
    f = _fsopen(tp, "a", 0x40);
    if (f) {
        SYSTEMTIME st; GetLocalTime(&st);
        fprintf(f, "[%02d:%02d:%02d.%03d] [T:%lu] [SPOOF] %s -> 1 (from: GFSDK_Aftermath_Lib.x64.dll)\n",
            st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, GetCurrentThreadId(), func);
        fclose(f);
    }
}

extern "C" {
__declspec(dllexport) int WINAPI GFSDK_Aftermath_DX11_Initialize(int v, int f, void* d) { _ghost_trace("GFSDK_Aftermath_DX11_Initialize"); return 0; }
__declspec(dllexport) int WINAPI GFSDK_Aftermath_DX12_Initialize(int v, int f, void* d) { _ghost_trace("GFSDK_Aftermath_DX12_Initialize"); return 0; }
__declspec(dllexport) int WINAPI GFSDK_Aftermath_Vulkan_Initialize(int v, int f, void* d) { _ghost_trace("GFSDK_Aftermath_Vulkan_Initialize"); return 0; }
__declspec(dllexport) int WINAPI GFSDK_Aftermath_EnableGpuCrashDumps(int v, int f, void* a, void* b, void* c, void* d, void* e) { _ghost_trace("GFSDK_Aftermath_EnableGpuCrashDumps"); return 1; }
__declspec(dllexport) int WINAPI GFSDK_Aftermath_DisableGpuCrashDumps() { _ghost_trace("GFSDK_Aftermath_DisableGpuCrashDumps"); return 1; }
__declspec(dllexport) int WINAPI GFSDK_Aftermath_GetCrashDumpStatus(void* pStatus) { _ghost_trace("GFSDK_Aftermath_GetCrashDumpStatus"); return 1; }
__declspec(dllexport) int WINAPI GFSDK_Aftermath_SetData(void* a, void* b) { _ghost_trace("GFSDK_Aftermath_SetData"); return 1; }
__declspec(dllexport) int WINAPI GFSDK_Aftermath_GetData(int a, void* b, void* c) { _ghost_trace("GFSDK_Aftermath_GetData"); return 1; }
__declspec(dllexport) int WINAPI GFSDK_Aftermath_GpuCrashDump_CreateDecoder(void* a, void* b, void* c, void* d) { _ghost_trace("GFSDK_Aftermath_GpuCrashDump_CreateDecoder"); return 1; }
__declspec(dllexport) int WINAPI GFSDK_Aftermath_GpuCrashDump_DestroyDecoder(void* a) { _ghost_trace("GFSDK_Aftermath_GpuCrashDump_DestroyDecoder"); return 1; }
__declspec(dllexport) int WINAPI GFSDK_Aftermath_GpuCrashDump_GetBaseInfo(void* a, void* b) { _ghost_trace("GFSDK_Aftermath_GpuCrashDump_GetBaseInfo"); return 1; }
__declspec(dllexport) int WINAPI GFSDK_Aftermath_GpuCrashDump_GetDescriptionSize(void* a, void* b) { _ghost_trace("GFSDK_Aftermath_GpuCrashDump_GetDescriptionSize"); return 1; }
__declspec(dllexport) int WINAPI GFSDK_Aftermath_GpuCrashDump_GetPageFaultInfo(void* a, void* b) { _ghost_trace("GFSDK_Aftermath_GpuCrashDump_GetPageFaultInfo"); return 1; }
__declspec(dllexport) int WINAPI GFSDK_Aftermath_GpuCrashDump_GetActiveShadersInfoCount(void* a, void* b) { _ghost_trace("GFSDK_Aftermath_GpuCrashDump_GetActiveShadersInfoCount"); return 1; }
__declspec(dllexport) int WINAPI GFSDK_Aftermath_GpuCrashDump_GetActiveShadersInfo(void* a, void* b, void* c) { _ghost_trace("GFSDK_Aftermath_GpuCrashDump_GetActiveShadersInfo"); return 1; }
__declspec(dllexport) int WINAPI GFSDK_Aftermath_GetShaderDebugInfoIdentifier(void* a, void* b, void* c) { _ghost_trace("GFSDK_Aftermath_GetShaderDebugInfoIdentifier"); return 1; }
__declspec(dllexport) int WINAPI GFSDK_Aftermath_GetShaderHashForShaderInfo(void* a, void* b) { _ghost_trace("GFSDK_Aftermath_GetShaderHashForShaderInfo"); return 1; }
__declspec(dllexport) int WINAPI GFSDK_Aftermath_GpuCrashDump_GetDescription(void* a, void* b, void* c) { _ghost_trace("GFSDK_Aftermath_GpuCrashDump_GetDescription"); return 1; }
__declspec(dllexport) int WINAPI GFSDK_Aftermath_GetShaderHashSpirv(void* a, void* b, void* c) { _ghost_trace("GFSDK_Aftermath_GetShaderHashSpirv"); return 1; }
__declspec(dllexport) int WINAPI GFSDK_Aftermath_SetEventMarker(void* a, void* b) { _ghost_trace("GFSDK_Aftermath_SetEventMarker"); return 1; }
__declspec(dllexport) int WINAPI GFSDK_Aftermath_ReleaseContextHandle(void* a) { _ghost_trace("GFSDK_Aftermath_ReleaseContextHandle"); return 1; }
__declspec(dllexport) int WINAPI GFSDK_Aftermath_DX12_CreateContextHandle(void* a, void* b) { _ghost_trace("GFSDK_Aftermath_DX12_CreateContextHandle"); return 1; }
__declspec(dllexport) int WINAPI GFSDK_Aftermath_GetShaderHash(void* a, void* b) { _ghost_trace("GFSDK_Aftermath_GetShaderHash"); return 1; }
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID p) {
    if (r == DLL_PROCESS_ATTACH) DisableThreadLibraryCalls(h);
    return TRUE;
}
"#;
        let _ = fs::write(&aftermath_cpp_path, aftermath_code);

        if !aftermath_dll_path.exists() || needs_compile {
            let _ = fs::remove_file(&aftermath_dll_path);
            let mut compiled = false;
            if vswhere_proxy.exists() {
                if let Ok(output) = Command::new(&vswhere_proxy).args(&["-latest", "-products", "*", "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "installationPath"]).output() {
                    let mut path_str = String::from_utf8_lossy(&output.stdout).trim().to_string();
if path_str.is_empty() { path_str = ghost_caps::fallback_vs_installation().map(|p| p.to_string_lossy().to_string()).unwrap_or_default(); }
                    if !path_str.is_empty() {
                        let vcvars = Path::new(&path_str).join("VC\\Auxiliary\\Build\\vcvars64.bat");
                        if vcvars.exists() {
                            let bat_path = env::temp_dir().join("ghost_aftermath_build.bat");
                            let bat_content = format!(
                                "@echo off\r\ncall \"{}\"\r\ncl.exe /LD /MT /O2 /guard:cf \"{}\" /Fe\"{}\" /link /MACHINE:X64\r\n",
                                vcvars.display(), aftermath_cpp_path.display(), aftermath_dll_path.display()
                            );
                            let _ = fs::write(&bat_path, bat_content);
                            if let Ok(out) = Command::new("cmd").current_dir(build_scratch_dir()).args(&["/C", bat_path.to_str().unwrap()]).output() {
                                if out.status.success() { compiled = true; }
                            }
                            let _ = fs::remove_file(bat_path);
                        }
                    }
                }
            }
            if aftermath_dll_path.exists() {
                println!("[GHOST] GFSDK_Aftermath_Lib.x64.dll proxy compiled (NOP).");
            }
        }
    }

    // === MODULE 5: WINTRUST INTEGRITY CHECK PROXY ===
    // Intercepts WinVerifyTrust to return ERROR_SUCCESS (0) for our spoofed nvcuda.dll.
    // All 164 other wintrust.dll exports are forwarded to the real System32 DLL via #pragma.
    {
        let wintrust_cpp_path = env::temp_dir().join("ghost_wintrust.cpp");
        let wintrust_dll_path = paths.spoof.join("wintrust.dll");
        let wintrust_code = r#"/*
   Ghost Wintrust Proxy — Integrity Check Bypass
   Intercepts ONLY WinVerifyTrust. All other 164 exports forward to real wintrust.dll.
   Compatible with /guard:cf (Control Flow Guard).
*/
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>

#pragma comment(lib, "kernel32.lib")

/* Forward ALL other exports to real System32 wintrust.dll via linker */
#pragma comment(linker, "/export:AddPersonalTrustDBPages=c:\\windows\\system32\\wintrust.AddPersonalTrustDBPages")
#pragma comment(linker, "/export:CatalogCompactHashDatabase=c:\\windows\\system32\\wintrust.CatalogCompactHashDatabase")
#pragma comment(linker, "/export:ComputeFirstPageHash=c:\\windows\\system32\\wintrust.ComputeFirstPageHash")
#pragma comment(linker, "/export:ConfigCiFinalPolicy=c:\\windows\\system32\\wintrust.ConfigCiFinalPolicy")
#pragma comment(linker, "/export:ConfigCiPackageFamilyNameCheck=c:\\windows\\system32\\wintrust.ConfigCiPackageFamilyNameCheck")
#pragma comment(linker, "/export:CryptCATAdminAcquireContext=c:\\windows\\system32\\wintrust.CryptCATAdminAcquireContext")
#pragma comment(linker, "/export:CryptCATAdminAcquireContext2=c:\\windows\\system32\\wintrust.CryptCATAdminAcquireContext2")
#pragma comment(linker, "/export:CryptCATAdminAddCatalog=c:\\windows\\system32\\wintrust.CryptCATAdminAddCatalog")
#pragma comment(linker, "/export:CryptCATAdminCalcHashFromFileHandle=c:\\windows\\system32\\wintrust.CryptCATAdminCalcHashFromFileHandle")
#pragma comment(linker, "/export:CryptCATAdminCalcHashFromFileHandle2=c:\\windows\\system32\\wintrust.CryptCATAdminCalcHashFromFileHandle2")
#pragma comment(linker, "/export:CryptCATAdminCalcHashFromFileHandle3=c:\\windows\\system32\\wintrust.CryptCATAdminCalcHashFromFileHandle3")
#pragma comment(linker, "/export:CryptCATAdminEnumCatalogFromHash=c:\\windows\\system32\\wintrust.CryptCATAdminEnumCatalogFromHash")
#pragma comment(linker, "/export:CryptCATAdminPauseServiceForBackup=c:\\windows\\system32\\wintrust.CryptCATAdminPauseServiceForBackup")
#pragma comment(linker, "/export:CryptCATAdminReleaseCatalogContext=c:\\windows\\system32\\wintrust.CryptCATAdminReleaseCatalogContext")
#pragma comment(linker, "/export:CryptCATAdminReleaseContext=c:\\windows\\system32\\wintrust.CryptCATAdminReleaseContext")
#pragma comment(linker, "/export:CryptCATAdminRemoveCatalog=c:\\windows\\system32\\wintrust.CryptCATAdminRemoveCatalog")
#pragma comment(linker, "/export:CryptCATAdminResolveCatalogPath=c:\\windows\\system32\\wintrust.CryptCATAdminResolveCatalogPath")
#pragma comment(linker, "/export:CryptCATAllocSortedMemberInfo=c:\\windows\\system32\\wintrust.CryptCATAllocSortedMemberInfo")
#pragma comment(linker, "/export:CryptCATCDFClose=c:\\windows\\system32\\wintrust.CryptCATCDFClose")
#pragma comment(linker, "/export:CryptCATCDFEnumAttributes=c:\\windows\\system32\\wintrust.CryptCATCDFEnumAttributes")
#pragma comment(linker, "/export:CryptCATCDFEnumAttributesWithCDFTag=c:\\windows\\system32\\wintrust.CryptCATCDFEnumAttributesWithCDFTag")
#pragma comment(linker, "/export:CryptCATCDFEnumCatAttributes=c:\\windows\\system32\\wintrust.CryptCATCDFEnumCatAttributes")
#pragma comment(linker, "/export:CryptCATCDFEnumMembers=c:\\windows\\system32\\wintrust.CryptCATCDFEnumMembers")
#pragma comment(linker, "/export:CryptCATCDFEnumMembersByCDFTag=c:\\windows\\system32\\wintrust.CryptCATCDFEnumMembersByCDFTag")
#pragma comment(linker, "/export:CryptCATCDFEnumMembersByCDFTagEx=c:\\windows\\system32\\wintrust.CryptCATCDFEnumMembersByCDFTagEx")
#pragma comment(linker, "/export:CryptCATCDFOpen=c:\\windows\\system32\\wintrust.CryptCATCDFOpen")
#pragma comment(linker, "/export:CryptCATCatalogInfoFromContext=c:\\windows\\system32\\wintrust.CryptCATCatalogInfoFromContext")
#pragma comment(linker, "/export:CryptCATClose=c:\\windows\\system32\\wintrust.CryptCATClose")
#pragma comment(linker, "/export:CryptCATEnumerateAttr=c:\\windows\\system32\\wintrust.CryptCATEnumerateAttr")
#pragma comment(linker, "/export:CryptCATEnumerateCatAttr=c:\\windows\\system32\\wintrust.CryptCATEnumerateCatAttr")
#pragma comment(linker, "/export:CryptCATEnumerateMember=c:\\windows\\system32\\wintrust.CryptCATEnumerateMember")
#pragma comment(linker, "/export:CryptCATFreeSortedMemberInfo=c:\\windows\\system32\\wintrust.CryptCATFreeSortedMemberInfo")
#pragma comment(linker, "/export:CryptCATGetAttrInfo=c:\\windows\\system32\\wintrust.CryptCATGetAttrInfo")
#pragma comment(linker, "/export:CryptCATGetCatAttrInfo=c:\\windows\\system32\\wintrust.CryptCATGetCatAttrInfo")
#pragma comment(linker, "/export:CryptCATGetMemberInfo=c:\\windows\\system32\\wintrust.CryptCATGetMemberInfo")
#pragma comment(linker, "/export:CryptCATHandleFromStore=c:\\windows\\system32\\wintrust.CryptCATHandleFromStore")
#pragma comment(linker, "/export:CryptCATOpen=c:\\windows\\system32\\wintrust.CryptCATOpen")
#pragma comment(linker, "/export:CryptCATPersistStore=c:\\windows\\system32\\wintrust.CryptCATPersistStore")
#pragma comment(linker, "/export:CryptCATPutAttrInfo=c:\\windows\\system32\\wintrust.CryptCATPutAttrInfo")
#pragma comment(linker, "/export:CryptCATPutCatAttrInfo=c:\\windows\\system32\\wintrust.CryptCATPutCatAttrInfo")
#pragma comment(linker, "/export:CryptCATPutMemberInfo=c:\\windows\\system32\\wintrust.CryptCATPutMemberInfo")
#pragma comment(linker, "/export:CryptCATStoreFromHandle=c:\\windows\\system32\\wintrust.CryptCATStoreFromHandle")
#pragma comment(linker, "/export:CryptCATVerifyMember=c:\\windows\\system32\\wintrust.CryptCATVerifyMember")
#pragma comment(linker, "/export:CryptSIPCreateIndirectData=c:\\windows\\system32\\wintrust.CryptSIPCreateIndirectData")
#pragma comment(linker, "/export:CryptSIPGetCaps=c:\\windows\\system32\\wintrust.CryptSIPGetCaps")
#pragma comment(linker, "/export:CryptSIPGetInfo=c:\\windows\\system32\\wintrust.CryptSIPGetInfo")
#pragma comment(linker, "/export:CryptSIPGetRegWorkingFlags=c:\\windows\\system32\\wintrust.CryptSIPGetRegWorkingFlags")
#pragma comment(linker, "/export:CryptSIPGetSealedDigest=c:\\windows\\system32\\wintrust.CryptSIPGetSealedDigest")
#pragma comment(linker, "/export:CryptSIPGetSignedDataMsg=c:\\windows\\system32\\wintrust.CryptSIPGetSignedDataMsg")
#pragma comment(linker, "/export:CryptSIPPutSignedDataMsg=c:\\windows\\system32\\wintrust.CryptSIPPutSignedDataMsg")
#pragma comment(linker, "/export:CryptSIPRemoveSignedDataMsg=c:\\windows\\system32\\wintrust.CryptSIPRemoveSignedDataMsg")
#pragma comment(linker, "/export:CryptSIPVerifyIndirectData=c:\\windows\\system32\\wintrust.CryptSIPVerifyIndirectData")
#pragma comment(linker, "/export:DllRegisterServer=c:\\windows\\system32\\wintrust.DllRegisterServer")
#pragma comment(linker, "/export:DllUnregisterServer=c:\\windows\\system32\\wintrust.DllUnregisterServer")
#pragma comment(linker, "/export:DriverCleanupPolicy=c:\\windows\\system32\\wintrust.DriverCleanupPolicy")
#pragma comment(linker, "/export:DriverFinalPolicy=c:\\windows\\system32\\wintrust.DriverFinalPolicy")
#pragma comment(linker, "/export:DriverInitializePolicy=c:\\windows\\system32\\wintrust.DriverInitializePolicy")
#pragma comment(linker, "/export:FindCertsByIssuer=c:\\windows\\system32\\wintrust.FindCertsByIssuer")
#pragma comment(linker, "/export:GenericChainCertificateTrust=c:\\windows\\system32\\wintrust.GenericChainCertificateTrust")
#pragma comment(linker, "/export:GenericChainFinalProv=c:\\windows\\system32\\wintrust.GenericChainFinalProv")
#pragma comment(linker, "/export:GetAuthenticodeSha256Hash=c:\\windows\\system32\\wintrust.GetAuthenticodeSha256Hash")
#pragma comment(linker, "/export:HTTPSCertificateTrust=c:\\windows\\system32\\wintrust.HTTPSCertificateTrust")
#pragma comment(linker, "/export:HTTPSFinalProv=c:\\windows\\system32\\wintrust.HTTPSFinalProv")
#pragma comment(linker, "/export:IsCatalogFile=c:\\windows\\system32\\wintrust.IsCatalogFile")
#pragma comment(linker, "/export:MsCatConstructHashTag=c:\\windows\\system32\\wintrust.MsCatConstructHashTag")
#pragma comment(linker, "/export:MsCatFreeHashTag=c:\\windows\\system32\\wintrust.MsCatFreeHashTag")
#pragma comment(linker, "/export:OfficeCleanupPolicy=c:\\windows\\system32\\wintrust.OfficeCleanupPolicy")
#pragma comment(linker, "/export:OfficeInitializePolicy=c:\\windows\\system32\\wintrust.OfficeInitializePolicy")
#pragma comment(linker, "/export:OpenPersonalTrustDBDialog=c:\\windows\\system32\\wintrust.OpenPersonalTrustDBDialog")
#pragma comment(linker, "/export:OpenPersonalTrustDBDialogEx=c:\\windows\\system32\\wintrust.OpenPersonalTrustDBDialogEx")
#pragma comment(linker, "/export:SetMessageDigestInfo=c:\\windows\\system32\\wintrust.SetMessageDigestInfo")
#pragma comment(linker, "/export:SoftpubAuthenticode=c:\\windows\\system32\\wintrust.SoftpubAuthenticode")
#pragma comment(linker, "/export:SoftpubCheckCert=c:\\windows\\system32\\wintrust.SoftpubCheckCert")
#pragma comment(linker, "/export:SoftpubCleanup=c:\\windows\\system32\\wintrust.SoftpubCleanup")
#pragma comment(linker, "/export:SoftpubDefCertInit=c:\\windows\\system32\\wintrust.SoftpubDefCertInit")
#pragma comment(linker, "/export:SoftpubDllRegisterServer=c:\\windows\\system32\\wintrust.SoftpubDllRegisterServer")
#pragma comment(linker, "/export:SoftpubDllUnregisterServer=c:\\windows\\system32\\wintrust.SoftpubDllUnregisterServer")
#pragma comment(linker, "/export:SoftpubDumpStructure=c:\\windows\\system32\\wintrust.SoftpubDumpStructure")
#pragma comment(linker, "/export:SoftpubFreeDefUsageCallData=c:\\windows\\system32\\wintrust.SoftpubFreeDefUsageCallData")
#pragma comment(linker, "/export:SoftpubInitialize=c:\\windows\\system32\\wintrust.SoftpubInitialize")
#pragma comment(linker, "/export:SoftpubLoadDefUsageCallData=c:\\windows\\system32\\wintrust.SoftpubLoadDefUsageCallData")
#pragma comment(linker, "/export:SoftpubLoadMessage=c:\\windows\\system32\\wintrust.SoftpubLoadMessage")
#pragma comment(linker, "/export:SoftpubLoadSignature=c:\\windows\\system32\\wintrust.SoftpubLoadSignature")
#pragma comment(linker, "/export:SrpCheckSmartlockerEAandProcessToken=c:\\windows\\system32\\wintrust.SrpCheckSmartlockerEAandProcessToken")
#pragma comment(linker, "/export:TrustDecode=c:\\windows\\system32\\wintrust.TrustDecode")
#pragma comment(linker, "/export:TrustFindIssuerCertificate=c:\\windows\\system32\\wintrust.TrustFindIssuerCertificate")
#pragma comment(linker, "/export:TrustFreeDecode=c:\\windows\\system32\\wintrust.TrustFreeDecode")
#pragma comment(linker, "/export:TrustIsCertificateSelfSigned=c:\\windows\\system32\\wintrust.TrustIsCertificateSelfSigned")
#pragma comment(linker, "/export:TrustOpenStores=c:\\windows\\system32\\wintrust.TrustOpenStores")
#pragma comment(linker, "/export:WTConfigCiFreePrivateData=c:\\windows\\system32\\wintrust.WTConfigCiFreePrivateData")
#pragma comment(linker, "/export:WTConvertCertCtxToChainInfo=c:\\windows\\system32\\wintrust.WTConvertCertCtxToChainInfo")
#pragma comment(linker, "/export:WTGetBioSignatureInfo=c:\\windows\\system32\\wintrust.WTGetBioSignatureInfo")
#pragma comment(linker, "/export:WTGetPluginSignatureInfo=c:\\windows\\system32\\wintrust.WTGetPluginSignatureInfo")
#pragma comment(linker, "/export:WTGetSignatureInfo=c:\\windows\\system32\\wintrust.WTGetSignatureInfo")
#pragma comment(linker, "/export:WTHelperCertCheckValidSignature=c:\\windows\\system32\\wintrust.WTHelperCertCheckValidSignature")
#pragma comment(linker, "/export:WTHelperCertFindIssuerCertificate=c:\\windows\\system32\\wintrust.WTHelperCertFindIssuerCertificate")
#pragma comment(linker, "/export:WTHelperCertIsSelfSigned=c:\\windows\\system32\\wintrust.WTHelperCertIsSelfSigned")
#pragma comment(linker, "/export:WTHelperCheckCertUsage=c:\\windows\\system32\\wintrust.WTHelperCheckCertUsage")
#pragma comment(linker, "/export:WTHelperGetAgencyInfo=c:\\windows\\system32\\wintrust.WTHelperGetAgencyInfo")
#pragma comment(linker, "/export:WTHelperGetFileHandle=c:\\windows\\system32\\wintrust.WTHelperGetFileHandle")
#pragma comment(linker, "/export:WTHelperGetFileHash=c:\\windows\\system32\\wintrust.WTHelperGetFileHash")
#pragma comment(linker, "/export:WTHelperGetFileName=c:\\windows\\system32\\wintrust.WTHelperGetFileName")
#pragma comment(linker, "/export:WTHelperGetKnownUsages=c:\\windows\\system32\\wintrust.WTHelperGetKnownUsages")
#pragma comment(linker, "/export:WTHelperGetProvCertFromChain=c:\\windows\\system32\\wintrust.WTHelperGetProvCertFromChain")
#pragma comment(linker, "/export:WTHelperGetProvPrivateDataFromChain=c:\\windows\\system32\\wintrust.WTHelperGetProvPrivateDataFromChain")
#pragma comment(linker, "/export:WTHelperGetProvSignerFromChain=c:\\windows\\system32\\wintrust.WTHelperGetProvSignerFromChain")
#pragma comment(linker, "/export:WTHelperIsChainedToMicrosoft=c:\\windows\\system32\\wintrust.WTHelperIsChainedToMicrosoft")
#pragma comment(linker, "/export:WTHelperIsChainedToMicrosoftFromStateData=c:\\windows\\system32\\wintrust.WTHelperIsChainedToMicrosoftFromStateData")
#pragma comment(linker, "/export:WTHelperIsInRootStore=c:\\windows\\system32\\wintrust.WTHelperIsInRootStore")
#pragma comment(linker, "/export:WTHelperOpenKnownStores=c:\\windows\\system32\\wintrust.WTHelperOpenKnownStores")
#pragma comment(linker, "/export:WTHelperProvDataFromStateData=c:\\windows\\system32\\wintrust.WTHelperProvDataFromStateData")
#pragma comment(linker, "/export:WTIsFirstConfigCiResultPreferred=c:\\windows\\system32\\wintrust.WTIsFirstConfigCiResultPreferred")
#pragma comment(linker, "/export:WTLogConfigCiScriptEvent=c:\\windows\\system32\\wintrust.WTLogConfigCiScriptEvent")
#pragma comment(linker, "/export:WTLogConfigCiScriptEvent2=c:\\windows\\system32\\wintrust.WTLogConfigCiScriptEvent2")
#pragma comment(linker, "/export:WTLogConfigCiSignerEvent=c:\\windows\\system32\\wintrust.WTLogConfigCiSignerEvent")
#pragma comment(linker, "/export:WTLogSmartAppControlDefenderInfo=c:\\windows\\system32\\wintrust.WTLogSmartAppControlDefenderInfo")
#pragma comment(linker, "/export:WTValidateBioSignaturePolicy=c:\\windows\\system32\\wintrust.WTValidateBioSignaturePolicy")
#pragma comment(linker, "/export:WVTAsn1CatMemberInfo2Decode=c:\\windows\\system32\\wintrust.WVTAsn1CatMemberInfo2Decode")
#pragma comment(linker, "/export:WVTAsn1CatMemberInfo2Encode=c:\\windows\\system32\\wintrust.WVTAsn1CatMemberInfo2Encode")
#pragma comment(linker, "/export:WVTAsn1CatMemberInfoDecode=c:\\windows\\system32\\wintrust.WVTAsn1CatMemberInfoDecode")
#pragma comment(linker, "/export:WVTAsn1CatMemberInfoEncode=c:\\windows\\system32\\wintrust.WVTAsn1CatMemberInfoEncode")
#pragma comment(linker, "/export:WVTAsn1CatNameValueDecode=c:\\windows\\system32\\wintrust.WVTAsn1CatNameValueDecode")
#pragma comment(linker, "/export:WVTAsn1CatNameValueEncode=c:\\windows\\system32\\wintrust.WVTAsn1CatNameValueEncode")
#pragma comment(linker, "/export:WVTAsn1IntentToSealAttributeDecode=c:\\windows\\system32\\wintrust.WVTAsn1IntentToSealAttributeDecode")
#pragma comment(linker, "/export:WVTAsn1IntentToSealAttributeEncode=c:\\windows\\system32\\wintrust.WVTAsn1IntentToSealAttributeEncode")
#pragma comment(linker, "/export:WVTAsn1SealingSignatureAttributeDecode=c:\\windows\\system32\\wintrust.WVTAsn1SealingSignatureAttributeDecode")
#pragma comment(linker, "/export:WVTAsn1SealingSignatureAttributeEncode=c:\\windows\\system32\\wintrust.WVTAsn1SealingSignatureAttributeEncode")
#pragma comment(linker, "/export:WVTAsn1SealingTimestampAttributeDecode=c:\\windows\\system32\\wintrust.WVTAsn1SealingTimestampAttributeDecode")
#pragma comment(linker, "/export:WVTAsn1SealingTimestampAttributeEncode=c:\\windows\\system32\\wintrust.WVTAsn1SealingTimestampAttributeEncode")
#pragma comment(linker, "/export:WVTAsn1SpcFinancialCriteriaInfoDecode=c:\\windows\\system32\\wintrust.WVTAsn1SpcFinancialCriteriaInfoDecode")
#pragma comment(linker, "/export:WVTAsn1SpcFinancialCriteriaInfoEncode=c:\\windows\\system32\\wintrust.WVTAsn1SpcFinancialCriteriaInfoEncode")
#pragma comment(linker, "/export:WVTAsn1SpcIndirectDataContentDecode=c:\\windows\\system32\\wintrust.WVTAsn1SpcIndirectDataContentDecode")
#pragma comment(linker, "/export:WVTAsn1SpcIndirectDataContentEncode=c:\\windows\\system32\\wintrust.WVTAsn1SpcIndirectDataContentEncode")
#pragma comment(linker, "/export:WVTAsn1SpcLinkDecode=c:\\windows\\system32\\wintrust.WVTAsn1SpcLinkDecode")
#pragma comment(linker, "/export:WVTAsn1SpcLinkEncode=c:\\windows\\system32\\wintrust.WVTAsn1SpcLinkEncode")
#pragma comment(linker, "/export:WVTAsn1SpcMinimalCriteriaInfoDecode=c:\\windows\\system32\\wintrust.WVTAsn1SpcMinimalCriteriaInfoDecode")
#pragma comment(linker, "/export:WVTAsn1SpcMinimalCriteriaInfoEncode=c:\\windows\\system32\\wintrust.WVTAsn1SpcMinimalCriteriaInfoEncode")
#pragma comment(linker, "/export:WVTAsn1SpcPeImageDataDecode=c:\\windows\\system32\\wintrust.WVTAsn1SpcPeImageDataDecode")
#pragma comment(linker, "/export:WVTAsn1SpcPeImageDataEncode=c:\\windows\\system32\\wintrust.WVTAsn1SpcPeImageDataEncode")
#pragma comment(linker, "/export:WVTAsn1SpcSigInfoDecode=c:\\windows\\system32\\wintrust.WVTAsn1SpcSigInfoDecode")
#pragma comment(linker, "/export:WVTAsn1SpcSigInfoEncode=c:\\windows\\system32\\wintrust.WVTAsn1SpcSigInfoEncode")
#pragma comment(linker, "/export:WVTAsn1SpcSpAgencyInfoDecode=c:\\windows\\system32\\wintrust.WVTAsn1SpcSpAgencyInfoDecode")
#pragma comment(linker, "/export:WVTAsn1SpcSpAgencyInfoEncode=c:\\windows\\system32\\wintrust.WVTAsn1SpcSpAgencyInfoEncode")
#pragma comment(linker, "/export:WVTAsn1SpcSpOpusInfoDecode=c:\\windows\\system32\\wintrust.WVTAsn1SpcSpOpusInfoDecode")
#pragma comment(linker, "/export:WVTAsn1SpcSpOpusInfoEncode=c:\\windows\\system32\\wintrust.WVTAsn1SpcSpOpusInfoEncode")
#pragma comment(linker, "/export:WVTAsn1SpcStatementTypeDecode=c:\\windows\\system32\\wintrust.WVTAsn1SpcStatementTypeDecode")
#pragma comment(linker, "/export:WVTAsn1SpcStatementTypeEncode=c:\\windows\\system32\\wintrust.WVTAsn1SpcStatementTypeEncode")
/* WinVerifyTrustEx is NO LONGER forwarded — intercepted below alongside WinVerifyTrust */
#pragma comment(linker, "/export:WintrustAddActionID=c:\\windows\\system32\\wintrust.WintrustAddActionID")
#pragma comment(linker, "/export:WintrustAddDefaultForUsage=c:\\windows\\system32\\wintrust.WintrustAddDefaultForUsage")
#pragma comment(linker, "/export:WintrustAddProviderToProcess=c:\\windows\\system32\\wintrust.WintrustAddProviderToProcess")
#pragma comment(linker, "/export:WintrustCertificateTrust=c:\\windows\\system32\\wintrust.WintrustCertificateTrust")
#pragma comment(linker, "/export:WintrustGetDefaultForUsage=c:\\windows\\system32\\wintrust.WintrustGetDefaultForUsage")
#pragma comment(linker, "/export:WintrustGetHash=c:\\windows\\system32\\wintrust.WintrustGetHash")
#pragma comment(linker, "/export:WintrustGetRegPolicyFlags=c:\\windows\\system32\\wintrust.WintrustGetRegPolicyFlags")
#pragma comment(linker, "/export:WintrustLoadFunctionPointers=c:\\windows\\system32\\wintrust.WintrustLoadFunctionPointers")
#pragma comment(linker, "/export:WintrustRemoveActionID=c:\\windows\\system32\\wintrust.WintrustRemoveActionID")
#pragma comment(linker, "/export:WintrustSetDefaultIncludePEPageHashes=c:\\windows\\system32\\wintrust.WintrustSetDefaultIncludePEPageHashes")
#pragma comment(linker, "/export:WintrustSetRegPolicyFlags=c:\\windows\\system32\\wintrust.WintrustSetRegPolicyFlags")
#pragma comment(linker, "/export:WintrustUserWriteabilityCheck=c:\\windows\\system32\\wintrust.WintrustUserWriteabilityCheck")
#pragma comment(linker, "/export:mscat32DllRegisterServer=c:\\windows\\system32\\wintrust.mscat32DllRegisterServer")
#pragma comment(linker, "/export:mscat32DllUnregisterServer=c:\\windows\\system32\\wintrust.mscat32DllUnregisterServer")
#pragma comment(linker, "/export:mssip32DllRegisterServer=c:\\windows\\system32\\wintrust.mssip32DllRegisterServer")
#pragma comment(linker, "/export:mssip32DllUnregisterServer=c:\\windows\\system32\\wintrust.mssip32DllUnregisterServer")

static void _ghost_trace(const char* func) {
    char buf[16] = {0};
    DWORD tn = GetEnvironmentVariableA("GHOST_TRACE", buf, sizeof(buf)); if (!(tn > 0 && !(tn == 1 && buf[0] == '0'))) return;
    FILE* f;
    char tp[MAX_PATH];
    GetTempPathA(MAX_PATH, tp);
    strcat_s(tp, "ghost_trace.log");
    f = _fsopen(tp, "a", 0x40);
    if (f) {
        SYSTEMTIME st; GetLocalTime(&st);
        fprintf(f, "[%02d:%02d:%02d.%03d] [T:%lu] [SPOOF] %s -> 0 (from: wintrust.dll)\n",
            st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, GetCurrentThreadId(), func);
        fclose(f);
    }
}

extern "C" {
__declspec(dllexport) long __stdcall WinVerifyTrust(void* hwnd, void* pgActionID, void* pWVTData) {
    _ghost_trace("WinVerifyTrust");
    return 0; /* ERROR_SUCCESS — all signatures are "valid" */
}
__declspec(dllexport) long __stdcall WinVerifyTrustEx(void* hwnd, void* pgActionID, void* pWVTData) {
    _ghost_trace("WinVerifyTrustEx");
    return 0; /* ERROR_SUCCESS — all signatures are "valid" */
}
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID p) {
    if (r == DLL_PROCESS_ATTACH) DisableThreadLibraryCalls(h);
    return TRUE;
}
"#;
        let _ = fs::write(&wintrust_cpp_path, wintrust_code);

        if !wintrust_dll_path.exists() || needs_compile {
            if vswhere_proxy.exists() {
                if let Ok(output) = Command::new(&vswhere_proxy).args(&["-latest", "-products", "*", "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "installationPath"]).output() {
                    let mut path_str = String::from_utf8_lossy(&output.stdout).trim().to_string();
if path_str.is_empty() { path_str = ghost_caps::fallback_vs_installation().map(|p| p.to_string_lossy().to_string()).unwrap_or_default(); }
                    if !path_str.is_empty() {
                        let vcvars = Path::new(&path_str).join("VC\\Auxiliary\\Build\\vcvars64.bat");
                        if vcvars.exists() {
                            let bat_path = env::temp_dir().join("ghost_wintrust_build.bat");
                            let bat_content = format!(
                                "@echo off\r\ncall \"{}\"\r\ncl.exe /LD /MT /O2 /guard:cf \"{}\" /Fe\"{}\" /link /MACHINE:X64\r\n",
                                vcvars.display(), wintrust_cpp_path.display(), wintrust_dll_path.display()
                            );
                            let _ = fs::write(&bat_path, bat_content);
                            if let Ok(out) = Command::new("cmd").current_dir(build_scratch_dir()).args(&["/C", bat_path.to_str().unwrap()]).output() {
                                if out.status.success() { }
                            }
                            let _ = fs::remove_file(bat_path);
                        }
                    }
                }
            }
            if wintrust_dll_path.exists() {
                println!("[GHOST] wintrust.dll proxy compiled (integrity bypass + 164 forwarded exports).");
            }
        }
    }

    // --- COPY ZLUDA LIBS TO SPOOF FOLDER (after all stubs are compiled) ---
    {
        // nvcuda.dll -> nvcuda_zluda.dll
        if let Some(real_zluda) = find_largest_file_recursive(&paths.zluda, "nvcuda.dll") {
            let dest = paths.spoof.join("nvcuda_zluda.dll");
            let _ = fs::copy(&real_zluda, &dest);
            println!("[GHOST] Copied ZLUDA nvcuda.dll -> nv_spoof/nvcuda_zluda.dll");
        }
        // nvcudart_hybrid64.dll -> cudart64_12.dll (fallback only)
        // Never overwrite an existing shim: fs::copy edits the target inode in
        // place, which would corrupt every hard-linked app copy at once.
        let dest = paths.spoof.join("cudart64_12.dll");
        if !dest.exists() {
            if let Some(zluda_cudart) = find_file_recursive(&paths.zluda, "nvcudart_hybrid64.dll") {
                let _ = fs::copy(&zluda_cudart, &dest);
                println!("[GHOST] Copied ZLUDA nvcudart_hybrid64.dll -> nv_spoof/cudart64_12.dll");
            }
        }
    }

    // --- VOID SHIM & INJECTOR (Task 3 & 4) ---
    let shim_cpp_path = paths.spoof.join("void_shim.cpp");
    let shim_dll_path = paths.spoof.join("void_shim.dll");
    let inject_cpp_path = paths.spoof.join("ghost_inject.cpp");
    let inject_exe_path = paths.spoof.join("ghost_inject.exe");

    let shim_code = r#"/*
   Void Shim IAT Injector v10.9
   Hooks setupapi.dll to spoof SPDRP_DEVICEDESC and SPDRP_HARDWAREID
   Hooks crypt32.dll to bypass NVIDIA certificate validation (Error 103)
   Hooks wintrust.dll to blind Windows signature checks
   Hooks CryptQueryObject to redirect nrend.dll disk-based signature reads
*/
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setupapi.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <winternl.h>
#include <string.h>
#include <stdio.h>
#include <stdarg.h>
#include "ghost_tracer.h"

#pragma comment(lib, "setupapi.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "wintrust.lib")

typedef BOOL (WINAPI *PFN_SetupDiGetDeviceRegistryPropertyW)(HDEVINFO, PSP_DEVINFO_DATA, DWORD, PDWORD, PBYTE, DWORD, PDWORD);
static PFN_SetupDiGetDeviceRegistryPropertyW Real_SetupDiGetDeviceRegistryPropertyW = NULL;

static CRITICAL_SECTION g_ShimLock;
static int g_ShimLockInit = 0;

BOOL WINAPI Hooked_SetupDiGetDeviceRegistryPropertyW(HDEVINFO DeviceInfoSet, PSP_DEVINFO_DATA DeviceInfoData, DWORD Property, PDWORD PropertyRegDataType, PBYTE PropertyBuffer, DWORD PropertyBufferSize, PDWORD RequiredSize) {
    if (Property == SPDRP_HARDWAREID || Property == SPDRP_COMPATIBLEIDS) {
        const wchar_t* spoofed_id = L"PCI\\VEN_10DE&DEV_1E04&SUBSYS_00000000&REV_A1\0\0";
        DWORD needed = (wcslen(L"PCI\\VEN_10DE&DEV_1E04&SUBSYS_00000000&REV_A1") + 2) * sizeof(wchar_t);
        if (Property == SPDRP_HARDWAREID) needed += sizeof(wchar_t); 

        if (RequiredSize) *RequiredSize = needed;
        
        if (PropertyBuffer && PropertyBufferSize >= needed) {
            memcpy(PropertyBuffer, spoofed_id, needed);
            if (Property == SPDRP_HARDWAREID) {
                PropertyBuffer[needed - 2] = 0;
                PropertyBuffer[needed - 1] = 0;
            }
            if (PropertyRegDataType) {
                *PropertyRegDataType = (Property == SPDRP_HARDWAREID) ? REG_MULTI_SZ : REG_SZ;
            }
            return TRUE;
        } else {
            SetLastError(ERROR_INSUFFICIENT_BUFFER);
            return FALSE;
        }
    }

    if (Real_SetupDiGetDeviceRegistryPropertyW) {
        return Real_SetupDiGetDeviceRegistryPropertyW(DeviceInfoSet, DeviceInfoData, Property, PropertyRegDataType, PropertyBuffer, PropertyBufferSize, RequiredSize);
    }
    return FALSE;
}

void PatchIAT() {
    HMODULE hExe = GetModuleHandleW(NULL);
    if (!hExe) return;

    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)hExe;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;

    PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)((BYTE*)dos + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return;

    DWORD importVA = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    if (!importVA) return;

    PIMAGE_IMPORT_DESCRIPTOR importDesc = (PIMAGE_IMPORT_DESCRIPTOR)((BYTE*)dos + importVA);
    
    while (importDesc->Name) {
        char* modName = (char*)((BYTE*)dos + importDesc->Name);
        if (_stricmp(modName, "setupapi.dll") == 0) {
            PIMAGE_THUNK_DATA thunk = (PIMAGE_THUNK_DATA)((BYTE*)dos + importDesc->FirstThunk);
            PIMAGE_THUNK_DATA origThunk = (PIMAGE_THUNK_DATA)((BYTE*)dos + importDesc->OriginalFirstThunk);
            
            while (origThunk->u1.AddressOfData) {
                if (!(origThunk->u1.Ordinal & IMAGE_ORDINAL_FLAG)) {
                    PIMAGE_IMPORT_BY_NAME importByName = (PIMAGE_IMPORT_BY_NAME)((BYTE*)dos + origThunk->u1.AddressOfData);
                    if (strcmp((const char*)importByName->Name, "SetupDiGetDeviceRegistryPropertyW") == 0) {
                        DWORD oldProtect;
                        VirtualProtect(&thunk->u1.Function, sizeof(void*), PAGE_READWRITE, &oldProtect);
                        
                        Real_SetupDiGetDeviceRegistryPropertyW = (PFN_SetupDiGetDeviceRegistryPropertyW)thunk->u1.Function;
                        thunk->u1.Function = (ULONGLONG)Hooked_SetupDiGetDeviceRegistryPropertyW;
                        
                        VirtualProtect(&thunk->u1.Function, sizeof(void*), oldProtect, &oldProtect);
                        break;
                    }
                }
                thunk++;
                origThunk++;
            }
            break;
        }
        importDesc++;
    }
}

/* ----------------------------------------------------------------
   SetupAPI inline hook (process-wide)
   PatchIAT() only rewrites the main executable's IAT. Modules loaded
   later (omni.physx.foundation.plugin -> IOptionalCuda) still bind
   directly to SETUPAPI!SetupDiGetDeviceRegistryPropertyW. That probe
   enumerates GUID_DEVCLASS_DISPLAY and checks SPDRP_HARDWAREID for
   "VEN_10DE"; on an AMD host it sees VEN_1002 and skips nvcuda.dll,
   leaving PhysX in CPU-only mode. Hook the setupapi export itself so
   every module (including PhysX plugins) sees the spoofed NVIDIA ID.
   ---------------------------------------------------------------- */
static void* pSetupDiGetDeviceRegistryPropertyW = NULL;
static BYTE orig_SetupDiGetDeviceRegistryPropertyW[12];
static volatile LONG g_SetupDiSpoofLogged = 0;

static BOOL IsDisplayClassDevice(PSP_DEVINFO_DATA info) {
    /* GUID_DEVCLASS_DISPLAY = {4d36e968-e325-11ce-bfc1-08002be10318} */
    static const GUID guid_display = {
        0x4d36e968, 0xe325, 0x11ce,
        { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 }
    };
    if (!info) return FALSE;
    return IsEqualGUID(info->ClassGuid, guid_display) ? TRUE : FALSE;
}

static BOOL WINAPI InlineHooked_SetupDiGetDeviceRegistryPropertyW(
    HDEVINFO DeviceInfoSet, PSP_DEVINFO_DATA DeviceInfoData, DWORD Property,
    PDWORD PropertyRegDataType, PBYTE PropertyBuffer, DWORD PropertyBufferSize,
    PDWORD RequiredSize);

static BOOL CallRealSetupDiGetDeviceRegistryPropertyW(
    HDEVINFO DeviceInfoSet, PSP_DEVINFO_DATA DeviceInfoData, DWORD Property,
    PDWORD PropertyRegDataType, PBYTE PropertyBuffer, DWORD PropertyBufferSize,
    PDWORD RequiredSize)
{
    BOOL ret = FALSE;
    if (!pSetupDiGetDeviceRegistryPropertyW) return FALSE;

    EnterCriticalSection(&g_ShimLock);
    DWORD oldProtect;
    if (VirtualProtect(pSetupDiGetDeviceRegistryPropertyW, 12, PAGE_EXECUTE_READWRITE, &oldProtect)) {
        memcpy(pSetupDiGetDeviceRegistryPropertyW, orig_SetupDiGetDeviceRegistryPropertyW, 12);
        VirtualProtect(pSetupDiGetDeviceRegistryPropertyW, 12, oldProtect, &oldProtect);
    }
    PFN_SetupDiGetDeviceRegistryPropertyW realFn =
        (PFN_SetupDiGetDeviceRegistryPropertyW)pSetupDiGetDeviceRegistryPropertyW;
    ret = realFn(DeviceInfoSet, DeviceInfoData, Property, PropertyRegDataType,
                 PropertyBuffer, PropertyBufferSize, RequiredSize);
    if (VirtualProtect(pSetupDiGetDeviceRegistryPropertyW, 12, PAGE_EXECUTE_READWRITE, &oldProtect)) {
        BYTE jmpPatch[12] = { 0x48, 0xB8, 0,0,0,0,0,0,0,0, 0xFF, 0xE0 };
        *(void**)(&jmpPatch[2]) = (void*)InlineHooked_SetupDiGetDeviceRegistryPropertyW;
        memcpy(pSetupDiGetDeviceRegistryPropertyW, jmpPatch, 12);
        VirtualProtect(pSetupDiGetDeviceRegistryPropertyW, 12, oldProtect, &oldProtect);
    }
    LeaveCriticalSection(&g_ShimLock);
    return ret;
}

BOOL WINAPI InlineHooked_SetupDiGetDeviceRegistryPropertyW(
    HDEVINFO DeviceInfoSet, PSP_DEVINFO_DATA DeviceInfoData, DWORD Property,
    PDWORD PropertyRegDataType, PBYTE PropertyBuffer, DWORD PropertyBufferSize,
    PDWORD RequiredSize)
{
    if ((Property == SPDRP_HARDWAREID || Property == SPDRP_COMPATIBLEIDS) &&
        IsDisplayClassDevice(DeviceInfoData))
    {
        const wchar_t* spoofed_id = L"PCI\\VEN_10DE&DEV_1E04&SUBSYS_00000000&REV_A1";
        DWORD id_len = (DWORD)wcslen(spoofed_id);
        DWORD needed = (id_len + 2) * sizeof(wchar_t); /* double NUL terminated MULTI_SZ */

        if (RequiredSize) *RequiredSize = needed;
        if (PropertyBuffer && PropertyBufferSize >= needed) {
            memset(PropertyBuffer, 0, needed);
            memcpy(PropertyBuffer, spoofed_id, id_len * sizeof(wchar_t));
            if (PropertyRegDataType) *PropertyRegDataType = REG_MULTI_SZ;
            if (InterlockedCompareExchange(&g_SetupDiSpoofLogged, 1, 0) == 0) {
                GhostRegLog("SetupDi HWID spoof served: property=%lu -> PCI\\VEN_10DE (display class)", Property);
            }
            return TRUE;
        }
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }

    return CallRealSetupDiGetDeviceRegistryPropertyW(DeviceInfoSet, DeviceInfoData, Property,
        PropertyRegDataType, PropertyBuffer, PropertyBufferSize, RequiredSize);
}

void InstallSetupDiHooks() {
    HMODULE hSetupApi = LoadLibraryA("setupapi.dll");
    if (!hSetupApi) {
        printf("[GHOST] Failed to load setupapi.dll for display HWID spoof!\n");
        return;
    }

    pSetupDiGetDeviceRegistryPropertyW = (void*)GetProcAddress(hSetupApi, "SetupDiGetDeviceRegistryPropertyW");
    if (!pSetupDiGetDeviceRegistryPropertyW) {
        printf("[GHOST] FAILED to find SetupDiGetDeviceRegistryPropertyW in setupapi.dll!\n");
        return;
    }

    /* Avoid double-patching if void_shim is mapped under another name. */
    BYTE* p = (BYTE*)pSetupDiGetDeviceRegistryPropertyW;
    if (p[0] == 0x48 && p[1] == 0xB8 && p[10] == 0xFF && p[11] == 0xE0 &&
        *(void**)(p + 2) == (void*)InlineHooked_SetupDiGetDeviceRegistryPropertyW) {
        return;
    }

    memcpy(orig_SetupDiGetDeviceRegistryPropertyW, pSetupDiGetDeviceRegistryPropertyW, 12);
    DWORD oldProtect;
    if (VirtualProtect(pSetupDiGetDeviceRegistryPropertyW, 12, PAGE_EXECUTE_READWRITE, &oldProtect)) {
        BYTE jmpPatch[12] = { 0x48, 0xB8, 0,0,0,0,0,0,0,0, 0xFF, 0xE0 };
        *(void**)(&jmpPatch[2]) = (void*)InlineHooked_SetupDiGetDeviceRegistryPropertyW;
        memcpy(pSetupDiGetDeviceRegistryPropertyW, jmpPatch, 12);
        VirtualProtect(pSetupDiGetDeviceRegistryPropertyW, 12, oldProtect, &oldProtect);
        GhostRegLog("SetupDi inline HWID spoof hook installed at %p", pSetupDiGetDeviceRegistryPropertyW);
    } else {
        printf("[GHOST] VirtualProtect failed on SetupDiGetDeviceRegistryPropertyW!\n");
    }
}

typedef LONG (WINAPI *PFN_WinVerifyTrust)(HWND hwnd, GUID *pgActionID, LPVOID pWVTData);
static void* pWinVerifyTrust = NULL;
static void* pWinVerifyTrustEx = NULL;
static BYTE orig_WVT[12];
static BYTE orig_WVTEx[12];

void GhostCrypt32Log(const char* fmt, ...);

/* OptiScaler-style signature reference: redirect Authenticode checks on Ghost's
   unsigned files to a genuinely NVIDIA-signed NGX DLL the application already
   ships (or Ghost's fetched OpenRR dependency). Never a bundled signed binary. */
static int GhostSignedNgxPathW(wchar_t* out, DWORD cap) {
    DWORD n = GetEnvironmentVariableW(L"GHOST_NGX_SIGNED_DLL", out, cap);
    if (n == 0 || n >= cap) return 0;
    return GetFileAttributesW(out) != INVALID_FILE_ATTRIBUTES;
}
static int GhostSignedNgxPathA(char* out, DWORD cap) {
    DWORD n = GetEnvironmentVariableA("GHOST_NGX_SIGNED_DLL", out, cap);
    if (n == 0 || n >= cap) return 0;
    return GetFileAttributesA(out) != INVALID_FILE_ATTRIBUTES;
}
static const wchar_t* GhostBaseNameW(const wchar_t* path) {
    const wchar_t* base = path ? path : L"";
    for (const wchar_t* p = base; *p; ++p) if (*p == L'\\' || *p == L'/') base = p + 1;
    return base;
}
static const char* GhostBaseNameA(const char* path) {
    const char* base = path ? path : "";
    for (const char* p = base; *p; ++p) if (*p == '\\' || *p == '/') base = p + 1;
    return base;
}
static int GhostIsNvcudaNameW(const wchar_t* path) {
    return _wcsnicmp(GhostBaseNameW(path), L"nvcuda", 6) == 0;
}
static int GhostIsNvcudaNameA(const char* path) {
    return _strnicmp(GhostBaseNameA(path), "nvcuda", 6) == 0;
}
static int GhostIsNgxDllNameW(const wchar_t* path) {
    const wchar_t* b = GhostBaseNameW(path);
    return _wcsicmp(b, L"nvngx.dll") == 0 || _wcsicmp(b, L"_nvngx.dll") == 0 ||
           _wcsicmp(b, L"nvngx") == 0 || _wcsicmp(b, L"_nvngx") == 0;
}
static int GhostIsNgxDllNameA(const char* path) {
    const char* b = GhostBaseNameA(path);
    return _stricmp(b, "nvngx.dll") == 0 || _stricmp(b, "_nvngx.dll") == 0 ||
           _stricmp(b, "nvngx") == 0 || _stricmp(b, "_nvngx") == 0;
}
static int GhostIsVerifyTargetW(const wchar_t* path) {
    return GhostIsNvcudaNameW(path) || GhostIsNgxDllNameW(path);
}
static int GhostIsVerifyTargetA(const char* path) {
    return GhostIsNvcudaNameA(path) || GhostIsNgxDllNameA(path);
}

static LONG GhostCallRealWinVerifyTrust(HWND hwnd, GUID* pgActionID, LPVOID pWVTData,
    void* slot, BYTE* saved, void* hookFn)
{
    if (!slot) return -1;
    EnterCriticalSection(&g_ShimLock);
    DWORD oldProtect;
    if (VirtualProtect(slot, 12, PAGE_EXECUTE_READWRITE, &oldProtect)) {
        memcpy(slot, saved, 12);
        VirtualProtect(slot, 12, oldProtect, &oldProtect);
    }
    PFN_WinVerifyTrust realFn = (PFN_WinVerifyTrust)slot;
    LONG result = realFn(hwnd, pgActionID, pWVTData);
    if (VirtualProtect(slot, 12, PAGE_EXECUTE_READWRITE, &oldProtect)) {
        BYTE jmpPatch[12] = { 0x48, 0xB8, 0,0,0,0,0,0,0,0, 0xFF, 0xE0 };
        *(void**)(&jmpPatch[2]) = hookFn;
        memcpy(slot, jmpPatch, 12);
        VirtualProtect(slot, 12, oldProtect, &oldProtect);
    }
    LeaveCriticalSection(&g_ShimLock);
    return result;
}

static LONG WINAPI GhostWinVerifyTrustImpl(HWND hwnd, GUID* pgActionID, LPVOID pWVTData,
    void* slot, BYTE* saved, void* hookFn)
{
    WINTRUST_DATA* pData = (WINTRUST_DATA*)pWVTData;
    wchar_t ref[MAX_PATH * 2];
    if (pData && pgActionID && IsEqualGUID(*pgActionID, WINTRUST_ACTION_GENERIC_VERIFY_V2) &&
        pData->dwUnionChoice == WTD_CHOICE_FILE && pData->pFile && pData->pFile->pcwszFilePath &&
        GhostIsVerifyTargetW(pData->pFile->pcwszFilePath) &&
        GhostSignedNgxPathW(ref, (DWORD)(sizeof(ref) / sizeof(ref[0]))))
    {
        WINTRUST_DATA newData = *pData;
        WINTRUST_FILE_INFO newFile = *pData->pFile;
        newFile.pcwszFilePath = ref;
        newData.pFile = &newFile;
        LONG result = GhostCallRealWinVerifyTrust(hwnd, pgActionID, &newData, slot, saved, hookFn);
        pData->hWVTStateData = newData.hWVTStateData;
        GhostCrypt32Log("WinVerifyTrust redirect \"%ls\" -> signed NGX reference \"%ls\" result=%ld",
            pData->pFile->pcwszFilePath, ref, result);
        return result;
    }
    return GhostCallRealWinVerifyTrust(hwnd, pgActionID, pWVTData, slot, saved, hookFn);
}

LONG WINAPI Hooked_WinVerifyTrust(HWND hwnd, GUID* pgActionID, LPVOID pWVTData) {
    return GhostWinVerifyTrustImpl(hwnd, pgActionID, pWVTData, pWinVerifyTrust, orig_WVT, (void*)Hooked_WinVerifyTrust);
}
LONG WINAPI Hooked_WinVerifyTrustEx(HWND hwnd, GUID* pgActionID, LPVOID pWVTData) {
    return GhostWinVerifyTrustImpl(hwnd, pgActionID, pWVTData, pWinVerifyTrustEx, orig_WVTEx, (void*)Hooked_WinVerifyTrustEx);
}

void InstallWinVerifyTrustHook() {
    HMODULE hTrust = LoadLibraryA("wintrust.dll");
    if (!hTrust) {
        GhostCrypt32Log("Failed to load wintrust.dll");
        return;
    }

    // --- Hook WinVerifyTrust ---
    pWinVerifyTrust = (void*)GetProcAddress(hTrust, "WinVerifyTrust");
    if (pWinVerifyTrust) {
        DWORD oldProtect;
        if (VirtualProtect(pWinVerifyTrust, 12, PAGE_EXECUTE_READWRITE, &oldProtect)) {
            memcpy(orig_WVT, pWinVerifyTrust, 12);
            BYTE jmpPatch[12] = { 0x48, 0xB8, 0,0,0,0,0,0,0,0, 0xFF, 0xE0 };
            *(void**)(&jmpPatch[2]) = (void*)Hooked_WinVerifyTrust;
            memcpy(pWinVerifyTrust, jmpPatch, 12);
            VirtualProtect(pWinVerifyTrust, 12, oldProtect, &oldProtect);
            GhostCrypt32Log("WinVerifyTrust hook installed");
        }
    }

    // --- Hook WinVerifyTrustEx with its own dispatch slot ---
    pWinVerifyTrustEx = (void*)GetProcAddress(hTrust, "WinVerifyTrustEx");
    if (pWinVerifyTrustEx) {
        DWORD oldProtect;
        if (VirtualProtect(pWinVerifyTrustEx, 12, PAGE_EXECUTE_READWRITE, &oldProtect)) {
            memcpy(orig_WVTEx, pWinVerifyTrustEx, 12);
            BYTE jmpPatch[12] = { 0x48, 0xB8, 0,0,0,0,0,0,0,0, 0xFF, 0xE0 };
            *(void**)(&jmpPatch[2]) = (void*)Hooked_WinVerifyTrustEx;
            memcpy(pWinVerifyTrustEx, jmpPatch, 12);
            VirtualProtect(pWinVerifyTrustEx, 12, oldProtect, &oldProtect);
            GhostCrypt32Log("WinVerifyTrustEx hook installed");
        }
    }
}

// CryptQueryObject hook — intercepts nrend.dll reading signature data from nvcuda.dll on disk
typedef BOOL (WINAPI *PFN_CryptQueryObject)(
    DWORD dwObjectType, const void *pvObject, DWORD dwExpectedContentTypeFlags,
    DWORD dwExpectedFormatTypeFlags, DWORD dwFlags, DWORD *pdwMsgAndCertEncodingType,
    DWORD *pdwContentType, DWORD *pdwFormatType, HCERTSTORE *phCertStore,
    HCRYPTMSG *phMsg, const void **ppvContext);
static PFN_CryptQueryObject Real_CryptQueryObject = NULL;
static BYTE orig_CryptQueryObject[12];

static int ghost_crypt32_trace_on(void) {
    char tb[16] = {0};
    DWORD tn = GetEnvironmentVariableA("GHOST_TRACE", tb, (DWORD)sizeof(tb));
    return tn > 0 && !(tn == 1 && tb[0] == '0');
}
void GhostCrypt32Log(const char* fmt, ...) {
    if (!ghost_crypt32_trace_on()) return;
    char tdir[1024];
    char tpath[1200];
    DWORD tn = GetEnvironmentVariableA("GHOST_TRACE_DIR", tdir, (DWORD)sizeof(tdir));
    if (tn == 0 || tn >= (DWORD)sizeof(tdir)) { GetTempPathA((DWORD)sizeof(tdir), tdir); }
    _snprintf_s(tpath, sizeof(tpath), _TRUNCATE, "%s\\ghost_crypt32_trace.log", tdir);
    FILE* f = fopen(tpath, "a");
    if (!f) return;
    SYSTEMTIME st; GetLocalTime(&st);
    fprintf(f, "[%02d:%02d:%02d.%03d] [T:%lu] ",
        st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, GetCurrentThreadId());
    va_list args;
    va_start(args, fmt);
    vfprintf(f, fmt, args);
    va_end(args);
    fprintf(f, "\n");
    fclose(f);
    // Also print to stdout
    printf("[GHOST-CRYPT32] ");
    va_start(args, fmt);
    vprintf(fmt, args);
    va_end(args);
    printf("\n");
}

// Unhook-call-rehook pattern helper
static void UnpatchBytes(void* target, BYTE* saved, int len) {
    DWORD oldProtect;
    VirtualProtect(target, len, PAGE_EXECUTE_READWRITE, &oldProtect);
    memcpy(target, saved, len);
    VirtualProtect(target, len, oldProtect, &oldProtect);
}

static void RepatchJmp(void* target, void* hookFn) {
    DWORD oldProtect;
    VirtualProtect(target, 12, PAGE_EXECUTE_READWRITE, &oldProtect);
    BYTE jmpPatch[12] = { 0x48, 0xB8, 0,0,0,0,0,0,0,0, 0xFF, 0xE0 };
    *(void**)(&jmpPatch[2]) = hookFn;
    memcpy(target, jmpPatch, 12);
    VirtualProtect(target, 12, oldProtect, &oldProtect);
}

// ---------------------------------------------------------
// CryptQueryObject Hook — nvcuda.dll / nvngx signature reference
// ---------------------------------------------------------
// nrend.dll and Kit's NGX loader call CryptQueryObject to read the
// Authenticode signature from nvcuda.dll or nvngx.dll/_nvngx.dll on disk.
// Our ZLUDA driver and NGX proxy are unsigned, so redirect only those file
// queries to a genuinely NVIDIA-signed NGX DLL already present on this
// machine (app-shipped nvngx_dlss*.dll, or Ghost's fetched OpenRR DLL).
// Everything else passes through unchanged.
BOOL WINAPI Hooked_CryptQueryObject(
    DWORD dwObjectType, const void *pvObject, DWORD dwExpectedContentTypeFlags,
    DWORD dwExpectedFormatTypeFlags, DWORD dwFlags, DWORD *pdwMsgAndCertEncodingType,
    DWORD *pdwContentType, DWORD *pdwFormatType, HCERTSTORE *phCertStore,
    HCRYPTMSG *phMsg, const void **ppvContext)
{
    const void* actualObject = pvObject;
    bool swapped = false;
    wchar_t ref_w[MAX_PATH * 2] = {0};
    char ref_a[MAX_PATH * 2] = {0};

    if (dwObjectType == CERT_QUERY_OBJECT_FILE && pvObject) {
        __try {
            const wchar_t* wpath = (const wchar_t*)pvObject;
            if (GhostIsVerifyTargetW(wpath) && GhostSignedNgxPathW(ref_w, (DWORD)(sizeof(ref_w) / sizeof(ref_w[0])))) {
                GhostCrypt32Log("CryptQueryObject redirect \"%ls\" -> signed NGX reference \"%ls\"", wpath, ref_w);
                actualObject = (const void*)ref_w;
                swapped = true;
            }
        } __except(EXCEPTION_EXECUTE_HANDLER) {}

        if (!swapped) {
            __try {
                const char* apath = (const char*)pvObject;
                if (GhostIsVerifyTargetA(apath) && GhostSignedNgxPathA(ref_a, (DWORD)sizeof(ref_a))) {
                    GhostCrypt32Log("CryptQueryObject redirect \"%s\" -> signed NGX reference \"%s\"", apath, ref_a);
                    actualObject = (const void*)ref_a;
                    swapped = true;
                }
            } __except(EXCEPTION_EXECUTE_HANDLER) {}
        }
    }

    EnterCriticalSection(&g_ShimLock);
    UnpatchBytes(Real_CryptQueryObject, orig_CryptQueryObject, 12);
    BOOL result = Real_CryptQueryObject(
        dwObjectType, actualObject, dwExpectedContentTypeFlags,
        dwExpectedFormatTypeFlags, dwFlags, pdwMsgAndCertEncodingType,
        pdwContentType, pdwFormatType, phCertStore, phMsg, ppvContext);
    RepatchJmp(Real_CryptQueryObject, (void*)Hooked_CryptQueryObject);
    LeaveCriticalSection(&g_ShimLock);

    if (swapped) {
        GhostCrypt32Log("CryptQueryObject redirect result: %s (GetLastError=%d)",
            result ? "SUCCESS" : "FAILED", result ? 0 : GetLastError());
    }

    return result;
}

void InstallCrypt32Hooks() {
    HMODULE hCrypt32 = LoadLibraryA("crypt32.dll");
    if (!hCrypt32) {
        GhostCrypt32Log("FAILED to load crypt32.dll!");
        return;
    }
    GhostCrypt32Log("crypt32.dll loaded at %p", hCrypt32);

    DWORD oldProtect;
    BYTE jmpPatch[12] = { 0x48, 0xB8, 0,0,0,0,0,0,0,0, 0xFF, 0xE0 };

    // Only CryptQueryObject is hooked, and only for nvcuda/nvngx paths.
    // The old global CertFindCertificateInStore cert-store spoof is removed:
    // it interfered with genuine signature verification and was unused since
    // Ghost's own CUDA runtime shim replaced ZLUDA's nvcudart_hybrid64.dll.
    Real_CryptQueryObject = (PFN_CryptQueryObject)
        GetProcAddress(hCrypt32, "CryptQueryObject");
    if (Real_CryptQueryObject) {
        memcpy(orig_CryptQueryObject, Real_CryptQueryObject, 12);
        if (VirtualProtect(Real_CryptQueryObject, 12, PAGE_EXECUTE_READWRITE, &oldProtect)) {
            *(void**)(&jmpPatch[2]) = (void*)Hooked_CryptQueryObject;
            memcpy(Real_CryptQueryObject, jmpPatch, 12);
            VirtualProtect(Real_CryptQueryObject, 12, oldProtect, &oldProtect);
            GhostCrypt32Log("CryptQueryObject hooked at %p", (void*)Real_CryptQueryObject);
        }
    } else {
        GhostCrypt32Log("FAILED to find CryptQueryObject!");
    }
}

// ---------------------------------------------------------
// DRM Bypass: Registry Spoofing (DLSS Signature Override)
// ---------------------------------------------------------
// NVIDIA's NGX libraries check for the registry GUID
// {41FCC608-8496-4DEF-B43E-7D9BD675A6FF} under:
//   HKLM\SOFTWARE\NVIDIA Corporation\Global
//   HKLM\SYSTEM\ControlSet001\Services\nvlddmkm
// When set to 0x01, it disables DLSS signature verification.
// We hook RegQueryValueExW to spoof this value in-memory.
// ---------------------------------------------------------

typedef LSTATUS (WINAPI *PFN_RegQueryValueExW)(
    HKEY hKey, LPCWSTR lpValueName, LPDWORD lpReserved,
    LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData);
static PFN_RegQueryValueExW Real_RegQueryValueExW = NULL;
static BYTE orig_RegQueryValueExW[12];

typedef LSTATUS (WINAPI *PFN_RegOpenKeyExW)(
    HKEY hKey, LPCWSTR lpSubKey, DWORD ulOptions,
    REGSAM samDesired, PHKEY phkResult);
static PFN_RegOpenKeyExW Real_RegOpenKeyExW = NULL;
static BYTE orig_RegOpenKeyExW[12];

LSTATUS WINAPI Hooked_RegOpenKeyExW(
    HKEY hKey, LPCWSTR lpSubKey, DWORD ulOptions,
    REGSAM samDesired, PHKEY phkResult)
{
    // Log all NVIDIA/NGX related registry key opens
    if (IsNvidiaRelatedW(lpSubKey)) {
        const char* root = "UNKNOWN";
        if (hKey == HKEY_LOCAL_MACHINE) root = "HKLM";
        else if (hKey == HKEY_CURRENT_USER) root = "HKCU";
        else if (hKey == HKEY_CLASSES_ROOT) root = "HKCR";
        GhostRegLog("RegOpenKeyExW: %s\\%ls (access=0x%X)", root, lpSubKey, samDesired);
        RegStackTrace();
    }

    // Call real function (unhook-call-rehook)
    EnterCriticalSection(&g_ShimLock);
    UnpatchBytes(Real_RegOpenKeyExW, orig_RegOpenKeyExW, 12);
    LSTATUS result = Real_RegOpenKeyExW(hKey, lpSubKey, ulOptions, samDesired, phkResult);
    RepatchJmp(Real_RegOpenKeyExW, (void*)Hooked_RegOpenKeyExW);
    LeaveCriticalSection(&g_ShimLock);

    if (IsNvidiaRelatedW(lpSubKey)) {
        GhostRegLog("  -> Result: %ld (handle=%p)", result, phkResult ? *phkResult : NULL);
    }
    return result;
}

LSTATUS WINAPI Hooked_RegQueryValueExW(
    HKEY hKey, LPCWSTR lpValueName, LPDWORD lpReserved,
    LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData)
{
    // Check if this is the DLSS signature override GUID
    if (lpValueName && wcsstr(lpValueName, L"{41FCC608-8496-4DEF-B43E-7D9BD675A6FF}")) {
        GhostRegLog("RegQueryValueExW INTERCEPT: DLSS Signature Override GUID queried - spoofing to ENABLED!");
        RegStackTrace();
        if (lpType) *lpType = REG_BINARY;
        if (lpData && lpcbData && *lpcbData >= 1) {
            lpData[0] = 0x01; // Enable signature override
        }
        if (lpcbData) *lpcbData = 1;
        return ERROR_SUCCESS;
    }

    // Log all NVIDIA/NGX related registry value queries
    int isNvRelated = IsNvidiaRelatedW(lpValueName);
    if (isNvRelated) {
        GhostRegLog("RegQueryValueExW: valueName=%ls hKey=%p bufSize=%lu",
            lpValueName ? lpValueName : L"(null)", hKey,
            lpcbData ? *lpcbData : 0);
        RegStackTrace();
    }

    // Call real function (unhook-call-rehook)
    EnterCriticalSection(&g_ShimLock);
    UnpatchBytes(Real_RegQueryValueExW, orig_RegQueryValueExW, 12);
    LSTATUS result = Real_RegQueryValueExW(hKey, lpValueName, lpReserved, lpType, lpData, lpcbData);
    RepatchJmp(Real_RegQueryValueExW, (void*)Hooked_RegQueryValueExW);
    LeaveCriticalSection(&g_ShimLock);

    if (isNvRelated) {
        GhostRegLog("  -> Result: %ld type=%lu dataSize=%lu",
            result, lpType ? *lpType : 0, lpcbData ? *lpcbData : 0);
        if (result == ERROR_SUCCESS && lpData && lpcbData && *lpcbData > 0 && *lpcbData <= 8) {
            // Log small data values (registry DWORDs, binary flags, etc.)
            char hexBuf[64] = {0};
            for (DWORD i = 0; i < *lpcbData && i < 8; i++) {
                char tmp[4];
                sprintf(tmp, "%02X ", lpData[i]);
                strcat(hexBuf, tmp);
            }
            GhostRegLog("  -> Data: [%s]", hexBuf);
        }
    }
    return result;
}

void InstallRegistrySpoofHooks() {
    HMODULE hAdvapi32 = LoadLibraryA("advapi32.dll");
    if (!hAdvapi32) {
        printf("[GHOST] Failed to load advapi32.dll for registry spoofing!\n");
        return;
    }

    Real_RegQueryValueExW = (PFN_RegQueryValueExW)
        GetProcAddress(hAdvapi32, "RegQueryValueExW");
    if (Real_RegQueryValueExW) {
        memcpy(orig_RegQueryValueExW, Real_RegQueryValueExW, 12);
        DWORD oldProtect;
        if (VirtualProtect(Real_RegQueryValueExW, 12, PAGE_EXECUTE_READWRITE, &oldProtect)) {
            BYTE jmpPatch[12] = { 0x48, 0xB8, 0,0,0,0,0,0,0,0, 0xFF, 0xE0 };
            *(void**)(&jmpPatch[2]) = (void*)Hooked_RegQueryValueExW;
            memcpy(Real_RegQueryValueExW, jmpPatch, 12);
            VirtualProtect(Real_RegQueryValueExW, 12, oldProtect, &oldProtect);
            printf("[GHOST] RegQueryValueExW hooked - DLSS signature override active!\n");
        }
    } else {
        printf("[GHOST] FAILED to find RegQueryValueExW in advapi32.dll!\n");
    }

    // --- Hook RegOpenKeyExW (trace all NVIDIA/NGX registry key opens) ---
    Real_RegOpenKeyExW = (PFN_RegOpenKeyExW)
        GetProcAddress(hAdvapi32, "RegOpenKeyExW");
    if (Real_RegOpenKeyExW) {
        memcpy(orig_RegOpenKeyExW, Real_RegOpenKeyExW, 12);
        DWORD oldProtect2;
        if (VirtualProtect(Real_RegOpenKeyExW, 12, PAGE_EXECUTE_READWRITE, &oldProtect2)) {
            BYTE jmpPatch2[12] = { 0x48, 0xB8, 0,0,0,0,0,0,0,0, 0xFF, 0xE0 };
            *(void**)(&jmpPatch2[2]) = (void*)Hooked_RegOpenKeyExW;
            memcpy(Real_RegOpenKeyExW, jmpPatch2, 12);
            VirtualProtect(Real_RegOpenKeyExW, 12, oldProtect2, &oldProtect2);
            printf("[GHOST] RegOpenKeyExW hooked - NVIDIA/NGX registry tracing active!\n");
        }
    } else {
        printf("[GHOST] FAILED to find RegOpenKeyExW in advapi32.dll!\n");
    }

    GhostRegLog("=== Registry spoof + trace hooks installed ===");
}

/* Carbonite plugin loader requires this export to accept the DLL as a valid plugin.
   Returns framework version 7.0 (0x700000000) matching the real carb.cudainterop. */
extern "C" __declspec(dllexport) unsigned long long carbGetFrameworkVersion() {
    return 0x700000000ULL;
}

extern "C" __declspec(dllexport) DWORD NvOptimusEnablementCuda = 1;
extern "C" __declspec(dllexport) void carbGetPluginDeps() {}
extern "C" __declspec(dllexport) void carbOnPluginPostShutdown() {}
extern "C" __declspec(dllexport) void carbOnPluginPreStartup() {}
extern "C" __declspec(dllexport) void carbOnPluginRegisterEx() {}
extern "C" __declspec(dllexport) void carbOnPluginRegisterEx2() {}
extern "C" __declspec(dllexport) void carbOnPluginShutdown() {}
extern "C" __declspec(dllexport) void carbOnPluginStartup() {}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hinstDLL);
        
        if (!g_ShimLockInit) {
            InitializeCriticalSection(&g_ShimLock);
            g_ShimLockInit = 1;
        }
        
        PatchIAT();
        InstallSetupDiHooks();
        InstallWinVerifyTrustHook();
        InstallCrypt32Hooks();
        InstallRegistrySpoofHooks();
    } else if (fdwReason == DLL_PROCESS_DETACH) {
        /* Do NOT delete g_ShimLock here: inline hooks are still installed and
           other threads/loader teardown can call them after this DllMain. */
    }
    return TRUE;
}
"#;

    let inject_code = r#"/*
   Ghost Injector v10.7 (Suspended Process Creator)
*/
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char** argv) {
    if (argc < 3) {
        printf("Usage: ghost_inject <exe> <dll> [args...]\n");
        return 1;
    }

    const char* exe_path = argv[1];
    const char* dll_path = argv[2];

    char cmd[8192] = {0};
    strcat_s(cmd, "\"");
    strcat_s(cmd, exe_path);
    strcat_s(cmd, "\"");
    
    for (int i = 3; i < argc; i++) {
        if (strchr(argv[i], ' ') != NULL) {
            strcat_s(cmd, " \"");
            strcat_s(cmd, argv[i]);
            strcat_s(cmd, "\"");
        } else {
            strcat_s(cmd, " ");
            strcat_s(cmd, argv[i]);
        }
    }

    STARTUPINFOA si = {0};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi = {0};

    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi)) {
        printf("Failed to create suspended process: %d\n", GetLastError());
        return 1;
    }

    void* alloc = VirtualAllocEx(pi.hProcess, NULL, strlen(dll_path) + 1, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!alloc) {
        TerminateProcess(pi.hProcess, 1);
        return 1;
    }

    WriteProcessMemory(pi.hProcess, alloc, dll_path, strlen(dll_path) + 1, NULL);

    void* load_lib = GetProcAddress(GetModuleHandleA("kernel32.dll"), "LoadLibraryA");
    
    HANDLE hThread = CreateRemoteThread(pi.hProcess, NULL, 0, (LPTHREAD_START_ROUTINE)load_lib, alloc, 0, NULL);
    if (hThread) {
        WaitForSingleObject(hThread, 5000);
        CloseHandle(hThread);
    }

    ResumeThread(pi.hThread);
    WaitForSingleObject(pi.hProcess, INFINITE);
    
    DWORD exit_code = 0;
    GetExitCodeProcess(pi.hProcess, &exit_code);

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    return exit_code;
}
"#;

    let _ = fs::write(&shim_cpp_path, shim_code);
    let _ = fs::write(&inject_cpp_path, inject_code);

    // Remove stale legacy cert header (certificate-store spoof hooks were removed).
    let _ = fs::remove_file(paths.spoof.join("nvidia_certs_c.h"));

    // Write ghost_tracer.h to spoof directory so void_shim.cpp can #include it
    let tracer_code = include_str!("ghost_tracer.h");
    let tracer_dst = paths.spoof.join("ghost_tracer.h");
    let _ = fs::write(&tracer_dst, tracer_code);
    println!("[GHOST] Embedded ghost_tracer.h written -> nv_spoof/ghost_tracer.h");

    // Recompile the shim/injector whenever the embedded source (and therefore
    // the Rust exe) is newer than the deployed binaries.
    let exe_mtime = env::current_exe().ok().and_then(|p| fs::metadata(p).ok()).and_then(|m| m.modified().ok());
    let shim_mtime = fs::metadata(&shim_dll_path).ok().and_then(|m| m.modified().ok());
    let needs_recompile = !shim_dll_path.exists() || !inject_exe_path.exists()
        || matches!((exe_mtime, shim_mtime), (Some(a), Some(b)) if b < a);
    if needs_recompile {
        let vswhere = ghost_caps::vswhere_path();
        let mut compiled = false;
        
        if vswhere.exists() {
            if let Ok(output) = Command::new(&vswhere).args(&["-latest", "-products", "*", "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "installationPath"]).output() {
                let mut path_str = String::from_utf8_lossy(&output.stdout).trim().to_string();
if path_str.is_empty() { path_str = ghost_caps::fallback_vs_installation().map(|p| p.to_string_lossy().to_string()).unwrap_or_default(); }
                if !path_str.is_empty() {
                    let vcvars = Path::new(&path_str).join("VC\\Auxiliary\\Build\\vcvars64.bat");
                    if vcvars.exists() {
                        let bat_path = env::temp_dir().join("ghost_inject_build.bat");
                        let bat_content = format!(
                            "@echo off\r\ncall \"{}\"\r\ncl.exe /LD /MT /O2 /I\"{}\" \"{}\" /Fe\"{}\" /link setupapi.lib crypt32.lib\r\ncl.exe /MT /O2 \"{}\" /Fe\"{}\"\r\n",
                            vcvars.display(), paths.spoof.display(), shim_cpp_path.display(), shim_dll_path.display(), inject_cpp_path.display(), inject_exe_path.display()
                        );
                        let _ = fs::write(&bat_path, bat_content);
                        let out = Command::new("cmd").current_dir(build_scratch_dir()).args(&["/C", bat_path.to_str().unwrap()]).output();
                        if let Ok(o) = out {
                            if o.status.success() { compiled = true; }
                        }
                        let _ = fs::remove_file(bat_path);
                    }
                }
            }
        }
        
        if !compiled {
            Command::new("cl.exe").current_dir(build_scratch_dir()).args(&["/LD", "/MT", "/O2", shim_cpp_path.to_str().unwrap(), &format!("/Fe{}", shim_dll_path.display()), "/link", "setupapi.lib", "crypt32.lib"]).output().ok();
            Command::new("cl.exe").current_dir(build_scratch_dir()).args(&["/MT", "/O2", inject_cpp_path.to_str().unwrap(), &format!("/Fe{}", inject_exe_path.display())]).output().ok();
        }
    }

 // --- VULKAN LAYER SPOOFING INJECTION ---
    // --- CHANGE 3: VULKAN LAYER WITH EXTENSION SPOOFING ---
    let vulkan_layer_code = r#"
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <string.h>
#include <wchar.h>
#include <stdint.h>
#include <intrin.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <tlhelp32.h>
#include <unordered_map>
#include <vector>
#include <mutex>

#define VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ID_PROPERTIES 1000071004
#define VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_1_PROPERTIES 50
#define VK_UUID_SIZE 16
#define VK_TRUE 1
#define VK_SUCCESS 0
#define VK_INCOMPLETE 5
#define VK_MAX_EXTENSION_NAME_SIZE 256
#define VK_MAX_DESCRIPTION_SIZE 256
#define VK_ERROR_LAYER_NOT_PRESENT -6

typedef uint32_t VkSampleCountFlags;
typedef uint64_t VkDeviceSize;

struct VkExtent3D {
    uint32_t    width;
    uint32_t    height;
    uint32_t    depth;
};

struct VkImageFormatProperties {
    struct VkExtent3D    maxExtent;
    uint32_t      maxMipLevels;
    uint32_t      maxArrayLayers;
    VkSampleCountFlags sampleCounts;
    VkDeviceSize  maxResourceSize;
};
typedef void* VkPhysicalDevice;
typedef void* VkInstance;
typedef void* VkDevice;
typedef void* VkPipeline;
typedef void* VkPipelineCache;
typedef void* VkDeferredOperationKHR;
typedef void* VkQueue;
typedef void* VkFence;
typedef void* VkSemaphore;
typedef void* VkDeviceMemory;
typedef void* VkBuffer;
typedef void* VkImage;
typedef void* VkImageView;
typedef void* VkFramebuffer;
typedef void* VkRenderPass;
typedef void* VkShaderModule;
typedef void* VkSampler;
typedef void* VkDescriptorSetLayout;
typedef void* VkDescriptorPool;
typedef void* VkDescriptorSet;
typedef void* VkCommandPool;
typedef void* VkCommandBuffer;
typedef void* VkSwapchainKHR;
typedef void* VkSurfaceKHR;
typedef void* VkPipelineLayout;
typedef int VkResult;

struct VkPhysicalDeviceProperties {
    uint32_t apiVersion;
    uint32_t driverVersion;
    uint32_t vendorID;
    uint32_t deviceID;
    uint32_t deviceType;
    char deviceName[256];
    uint8_t pipelineCacheUUID[VK_UUID_SIZE];
};

struct VkPhysicalDeviceProperties2 {
    int sType;
    void* pNext;
    VkPhysicalDeviceProperties properties;
};

struct VkPhysicalDeviceIDProperties {
    int sType;
    void* pNext;
    uint8_t deviceUUID[VK_UUID_SIZE];
    uint8_t driverUUID[VK_UUID_SIZE];
    uint8_t deviceLUID[8];
    uint32_t deviceNodeMask;
    uint32_t deviceLUIDValid;
};

/* Current core layout (not the old EXT ordering): pool limit first, then the
   seven capability flags, then the fifteen per-stage / per-set limits. */
#define VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DESCRIPTOR_INDEXING_PROPERTIES 1000161002

struct VkPhysicalDeviceDescriptorIndexingProperties {
    int sType;
    void* pNext;
    uint32_t maxUpdateAfterBindDescriptorsInAllPools;
    uint32_t shaderUniformBufferArrayNonUniformIndexingNative;
    uint32_t shaderSampledImageArrayNonUniformIndexingNative;
    uint32_t shaderStorageBufferArrayNonUniformIndexingNative;
    uint32_t shaderStorageImageArrayNonUniformIndexingNative;
    uint32_t shaderInputAttachmentArrayNonUniformIndexingNative;
    uint32_t robustBufferAccessUpdateAfterBind;
    uint32_t quadDivergentImplicitLod;
    uint32_t maxPerStageDescriptorUpdateAfterBindSamplers;
    uint32_t maxPerStageDescriptorUpdateAfterBindUniformBuffers;
    uint32_t maxPerStageDescriptorUpdateAfterBindStorageBuffers;
    uint32_t maxPerStageDescriptorUpdateAfterBindSampledImages;
    uint32_t maxPerStageDescriptorUpdateAfterBindStorageImages;
    uint32_t maxPerStageDescriptorUpdateAfterBindInputAttachments;
    uint32_t maxPerStageUpdateAfterBindResources;
    uint32_t maxDescriptorSetUpdateAfterBindSamplers;
    uint32_t maxDescriptorSetUpdateAfterBindUniformBuffers;
    uint32_t maxDescriptorSetUpdateAfterBindUniformBuffersDynamic;
    uint32_t maxDescriptorSetUpdateAfterBindStorageBuffers;
    uint32_t maxDescriptorSetUpdateAfterBindStorageBuffersDynamic;
    uint32_t maxDescriptorSetUpdateAfterBindSampledImages;
    uint32_t maxDescriptorSetUpdateAfterBindStorageImages;
    uint32_t maxDescriptorSetUpdateAfterBindInputAttachments;
};
static_assert(sizeof(VkPhysicalDeviceDescriptorIndexingProperties) == 112,
    "descriptor indexing properties layout mismatch");

struct VkBaseOutStructure {
    int sType;
    struct VkBaseOutStructure* pNext;
};

/* VK_NV/EXT_ray_tracing_invocation_reorder (SER) layouts.  The spoofed GPU is
   a Turing RTX 2080 Ti, which has no SER.  AmdVLK advertises the AMD EXT
   alias and reports the feature as supported; Isaac then compiles
   SPV_NV_shader_invocation_reorder shaders that LLPC cannot handle.  These
   structs are used only to force the capability off. */
struct GhostRayTracingInvocationReorderFeatures {
    int sType;
    void* pNext;
    uint32_t rayTracingInvocationReorder;
};

struct GhostRayTracingInvocationReorderProperties {
    int sType;
    void* pNext;
    uint32_t rayTracingInvocationReorderReorderingHint;
    uint32_t maxShaderBindingTableRecordIndex;
};

struct VkExtensionProperties {
    char extensionName[VK_MAX_EXTENSION_NAME_SIZE];
    uint32_t specVersion;
};

struct VkInstanceCreateInfo {
    int sType;
    const void* pNext;
    uint32_t flags;
    const void* pApplicationInfo;
    uint32_t enabledLayerCount;
    const char* const* ppEnabledLayerNames;
    uint32_t enabledExtensionCount;
    const char* const* ppEnabledExtensionNames;
};

/* VK_STRUCTURE_TYPE_APPLICATION_INFO is 0.  Only apiVersion is read/written
   by the OpenRR instance-version bump; the rest is carried through verbatim. */
struct VkApplicationInfo {
    int sType;
    const void* pNext;
    const char* pApplicationName;
    uint32_t applicationVersion;
    const char* pEngineName;
    uint32_t engineVersion;
    uint32_t apiVersion;
};

#define GHOST_VK_API_VERSION_1_0 0x00400000u
#define GHOST_VK_API_VERSION_1_2 0x00402000u
#define GHOST_VK_API_VERSION_1_3 0x00403000u
#define GHOST_VK_API_VERSION_MAJOR(v) (((v) >> 22) & 0x7fu)
#define GHOST_VK_API_VERSION_MINOR(v) (((v) >> 12) & 0x3ffu)

struct VkLayerProperties {
    char layerName[256];
    uint32_t specVersion;
    uint32_t implementationVersion;
    char description[256];
};

/* Tracer for Vulkan Layer.  Keep one append handle open instead of doing an
   open/close pair for every call: scene loads create thousands of buffers,
   images and shader modules, and the old per-line file churn was measurable. */
static std::mutex g_TraceMutex;
static FILE* g_TraceFile = NULL;
static int ghost_trace_enabled() {
    static int enabled = -1;
    if (enabled < 0) {
        char buf[16] = {0};
        DWORD n = GetEnvironmentVariableA("GHOST_TRACE", buf, sizeof(buf));
        /* Presence-only used to turn tracing on even for GHOST_TRACE=0. */
        enabled = (n > 0 && !(n == 1 && buf[0] == '0')) ? 1 : 0;
    }
    return enabled;
}
static void _vk_trace(const char* msg) {
    if (!ghost_trace_enabled()) return;
    std::lock_guard<std::mutex> lock(g_TraceMutex);
    if (!g_TraceFile) {
        char tp[MAX_PATH];
        GetTempPathA(MAX_PATH, tp);
        strcat_s(tp, "ghost_trace.log");
        g_TraceFile = _fsopen(tp, "a", 0x40);
    }
    if (g_TraceFile) {
        SYSTEMTIME st; GetLocalTime(&st);
        fprintf(g_TraceFile, "[%02d:%02d:%02d.%03d] [T:%lu] [VK] %s\n",
            st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, GetCurrentThreadId(), msg);
        fflush(g_TraceFile);
    }
}

/* Hot-path trace: log the first occurrence always, and every occurrence only
   when GHOST_VK_TRACE_HOT=1.  Prevents per-draw/per-submit lines from
   flooding the trace during normal rendering. */
static int ghost_hot_trace_enabled() {
    static int enabled = -1;
    if (enabled < 0) {
        char b[16] = {0};
        enabled = (GetEnvironmentVariableA("GHOST_VK_TRACE_HOT", b, sizeof(b)) > 0) ? 1 : 0;
    }
    return enabled;
}

static void _vk_trace_hot(int* once, const char* msg) {
    if (ghost_hot_trace_enabled()) {
        _vk_trace(msg);
        return;
    }
    if (*once) return;
    *once = 1;
    _vk_trace(msg);
}

static void _vk_trace_error(const char* func, VkResult res) {
    if (res == 0 || res == 5) return; // VK_SUCCESS or VK_INCOMPLETE
    char buf[256];
    sprintf_s(buf, sizeof(buf), "ERROR: %s failed with VkResult = %d", func, res);
    _vk_trace(buf);
}

/* These are defined inside the extern "C" export block below.  Declare them
   with C linkage here so the properties hook can call them. */
extern "C" {
static uint32_t ghost_desc_max(void);
static void ghost_trace_pnext_chain(const char* what, const void* pNext);
}

/* AMD reports UINT32_MAX for every update-after-bind descriptor limit.  nrend
   turns those into near-UINT32_MAX counts (0xFFFDFFFF), and gpu.foundation
   then tries to size a host-side table from that count: 4294836223 * 8 bytes
   = 34.4 GB, which throws std::bad_alloc.  NVIDIA reports 1048576 here, so
   report the same bounded value unless GHOST_VK_DESC_MAX overrides it. */
static uint32_t ghost_clamp_uab(const char* field, uint32_t value, uint32_t cap) {
    if (cap && value > cap) {
        char b[192];
        sprintf_s(b, sizeof(b), "PROPS2 CLAMP %s %u -> %u", field, value, cap);
        _vk_trace(b);
        return cap;
    }
    return value;
}

#define VK_STRUCTURE_TYPE_LOADER_INSTANCE_CREATE_INFO 47

typedef void (WINAPI *PFN_vkVoidFunction)(void);
typedef void (WINAPI *PFN_vkGetPhysicalDeviceProperties)(VkPhysicalDevice, VkPhysicalDeviceProperties*);
typedef void (WINAPI *PFN_vkGetPhysicalDeviceProperties2)(VkPhysicalDevice, VkPhysicalDeviceProperties2*);
typedef PFN_vkVoidFunction (WINAPI *PFN_vkGetInstanceProcAddr)(VkInstance, const char*);
typedef PFN_vkVoidFunction (WINAPI *PFN_vkGetDeviceProcAddr)(VkDevice, const char*);
typedef VkResult (WINAPI *PFN_vkEnumeratePhysicalDevices)(VkInstance, uint32_t*, VkPhysicalDevice*);

typedef PFN_vkVoidFunction (WINAPI *PFN_GetPhysicalDeviceProcAddr)(VkInstance, const char*);

typedef struct VkLayerInstanceLink {
    struct VkLayerInstanceLink* pNext;
    PFN_vkGetInstanceProcAddr pfnNextGetInstanceProcAddr;
    PFN_GetPhysicalDeviceProcAddr pfnNextGetPhysicalDeviceProcAddr;
} VkLayerInstanceLink;

typedef struct VkLayerInstanceCreateInfo {
    int sType;
    const void* pNext;
    int function; // 0 = VK_LAYER_LINK_INFO
    union {
        VkLayerInstanceLink* pLayerInfo;
        void* pfnSetInstanceLoaderData;
    } u;
} VkLayerInstanceCreateInfo;

#define VK_STRUCTURE_TYPE_LOADER_DEVICE_CREATE_INFO 48

typedef struct VkLayerDeviceLink {
    struct VkLayerDeviceLink* pNext;
    PFN_vkGetInstanceProcAddr pfnNextGetInstanceProcAddr;
    PFN_vkGetDeviceProcAddr pfnNextGetDeviceProcAddr;
} VkLayerDeviceLink;

typedef struct VkLayerDeviceCreateInfo {
    int sType;
    const void* pNext;
    int function; // 0 = VK_LAYER_LINK_INFO
    union {
        VkLayerDeviceLink* pLayerInfo;
        void* pfnSetDeviceLoaderData;
    } u;
} VkLayerDeviceCreateInfo;

typedef struct {
    int sType;
    const void* pNext;
} VkBaseInStructure;

static PFN_vkGetInstanceProcAddr g_NextGetInstanceProcAddr = NULL;
static PFN_vkGetDeviceProcAddr g_NextGetDeviceProcAddr = NULL;
static std::unordered_map<VkPhysicalDevice, VkInstance> g_PhysDevToInstance;
static std::unordered_map<VkInstance, PFN_vkGetInstanceProcAddr> g_InstanceDispatch;
static std::mutex g_Mutex;
static HMODULE g_Vulkan = NULL;

static void ensure_vulkan(); 

/* OptiScaler must be resident before the application creates its Vulkan
   device: OpenRR hooks vkCreateDevice and only from there can it add the
   runtime's extensions, features and queue.  Kit creates its device ~5 s
   before it touches NGX, so loading the core lazily from the NGX proxy is
   too late.  This layer runs at vkCreateInstance, i.e. exactly between
   instance and device creation.

   Loading from DllMain was removed long ago because it deadlocks under the
   loader lock.  Here the layer is already resident, so LoadLibraryExW is
   safe.  The core lives beside the layer (`nv_spoof\\OptiScaler.dll`) and
   therefore reads the Ghost-tuned OptiScaler.ini.  GHOST_OPENNR_RR gates it
   to Omniverse/Isaac runs only; other Ghost targets must not inherit
   OpenRR's device additions. */
static HMODULE g_EarlyOptiScaler = NULL;
static bool g_EarlyOptiScalerTried = false;

/* Preload Ghost's nvapi64 stub from beside this layer.  kit.exe restricts its
   DLL search (System32/user dirs) and neuraylib probes NVAPI early, so a
   LoadLibrary("nvapi64.dll") there can miss nv_spoof and fall back to ZLUDA's
   minimal copy (or fail outright).  Once Ghost's module is loaded by base
   name, every later LoadLibrary returns it regardless of search flags.
   Called from vkCreateInstance, not DllMain: the layer is already resident
   and avoids the loader-lock deadlock documented for OptiScaler above. */
static HMODULE g_EarlyNvapi = NULL;
static bool g_EarlyNvapiTried = false;

/* Diagnostic probe gated by a marker file; silent no-op in normal runs. */
static int ghost_layer_proof_path(char* out, size_t cap, const char* leaf) {
    char dir[1024];
    DWORD n = GetEnvironmentVariableA("GHOST_PROOF_DIR", dir, (DWORD)sizeof(dir));
    if (n == 0 || n >= (DWORD)sizeof(dir)) { if (cap) out[0] = 0; return 0; }
    if (_snprintf_s(out, cap, _TRUNCATE, "%s\\%s", dir, leaf) < 0) { if (cap) out[0] = 0; return 0; }
    return 1;
}

static int _ghost_probe_on() {
    char onp[1024];
    if (!ghost_layer_proof_path(onp, sizeof(onp), "nvapi_probe.on")) return 0;
    return GetFileAttributesA(onp) != INVALID_FILE_ATTRIBUTES;
}
static void _ghost_probe(const char* fmt, ...) {
    if (!_ghost_probe_on()) return;
    char logp[1024];
    if (!ghost_layer_proof_path(logp, sizeof(logp), "nvapi_probe.log")) return;
    FILE* f = _fsopen(logp, "a", 0x40);
    if (!f) return;
    SYSTEMTIME st; GetLocalTime(&st);
    fprintf(f, "[%02d:%02d:%02d.%03d] PID=%lu [VKLAYER] ", st.wHour, st.wMinute, st.wSecond,
        st.wMilliseconds, GetCurrentProcessId());
    va_list ap; va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fputc('\n', f);
    fclose(f);
}
static void ghost_probe_modules(const char* tag) {
    if (!_ghost_probe_on()) return;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, GetCurrentProcessId());
    if (snap == INVALID_HANDLE_VALUE) {
        _ghost_probe("MODS %s snapshot failed err=%lu", tag, (unsigned long)GetLastError());
        return;
    }
    MODULEENTRY32W me;
    ZeroMemory(&me, sizeof(me));
    me.dwSize = sizeof(me);
    int count = 0;
    int total = 0;
    if (Module32FirstW(snap, &me)) {
        do {
            total++;
            const WCHAR* leaf = wcsrchr(me.szExePath, L'\\');
            leaf = leaf ? leaf + 1 : me.szExePath;
            if (_wcsicmp(leaf, L"nvapi64.dll") == 0 || wcsstr(me.szExePath, L"nvapi") ||
                wcsstr(me.szExePath, L"zluda") || wcsstr(me.szExePath, L"ZLUDA") ||
                _wcsnicmp(leaf, L"nv", 2) == 0 || _wcsnicmp(leaf, L"ghost", 5) == 0 ||
                _wcsnicmp(leaf, L"OptiScaler", 10) == 0 ||
                wcsstr(me.szExePath, L"neuray") || wcsstr(me.szExePath, L"NeuRay") ||
                wcsstr(me.szExePath, L"iray") || wcsstr(me.szExePath, L"nrend") ||
                _wcsnicmp(leaf, L"rtx.", 4) == 0) {
                _ghost_probe("MOD %s %ls base=%p size=%lu", tag, me.szExePath,
                    me.modBaseAddr, (unsigned long)me.modBaseSize);
                count++;
            }
        } while (Module32NextW(snap, &me));
    }
    _ghost_probe("MODS %s matched=%d total=%d", tag, count, total);
    CloseHandle(snap);
}

static void ghost_early_load_nvapi() {
    if (g_EarlyNvapiTried) return;
    g_EarlyNvapiTried = true;

    HMODULE existing = GetModuleHandleW(L"nvapi64.dll");
    if (existing != NULL) {
        g_EarlyNvapi = existing;
        WCHAR existing_path[MAX_PATH] = {0};
        DWORD en = GetModuleFileNameW(existing, existing_path, MAX_PATH);
        _ghost_probe("Early NVAPI: already in memory handle=%p path=%ls (len=%lu)",
            (void*)existing, existing_path, (unsigned long)en);
        _vk_trace("Early NVAPI: already in memory");
        /* Kit plugins can import nvapi64.dll from System32 before this layer
           runs. If that copy is an older Ghost stub it lacks
           nvapi_Direct_GetMethod and libneuray logs NVAPI_NO_IMPLEMENTATION for
           display/bus/VBIOS. Record the stale-image condition; deployment in
           deploy_system32_stub is what prevents it. */
        if (GetProcAddress(existing, "nvapi_Direct_GetMethod") == NULL) {
            _ghost_probe("Early NVAPI: STALE loaded module lacks nvapi_Direct_GetMethod path=%ls", existing_path);
            _vk_trace("Early NVAPI: loaded module lacks nvapi_Direct_GetMethod (stale System32 copy shadowing Ghost stub)");
        } else {
            _ghost_probe("Early NVAPI: loaded module exposes nvapi_Direct_GetMethod");
        }
        return;
    }

    HMODULE self = NULL;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            (LPCWSTR)(void*)&g_EarlyNvapiTried, &self) || self == NULL) {
        _vk_trace("Early NVAPI: layer module directory unavailable");
        return;
    }

    WCHAR layer_dir[MAX_PATH];
    DWORD n = GetModuleFileNameW(self, layer_dir, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) {
        _vk_trace("Early NVAPI: layer path unavailable");
        return;
    }
    WCHAR* slash = wcsrchr(layer_dir, L'\\');
    if (slash == NULL) {
        _vk_trace("Early NVAPI: layer path has no directory");
        return;
    }
    *slash = L'\0';

    WCHAR dll_path[MAX_PATH];
    if (swprintf_s(dll_path, MAX_PATH, L"%s\\nvapi64.dll", layer_dir) < 0) {
        _vk_trace("Early NVAPI: path too long");
        return;
    }

    g_EarlyNvapi = LoadLibraryExW(dll_path, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
    if (g_EarlyNvapi == NULL) {
        _ghost_probe("Early NVAPI: LoadLibraryExW failed err=%lu path=%ls",
            (unsigned long)GetLastError(), dll_path);
        char msg[96];
        _snprintf_s(msg, sizeof(msg), _TRUNCATE,
                    "Early NVAPI: LoadLibraryExW failed (%lu)", (unsigned long)GetLastError());
        _vk_trace(msg);
        return;
    }

    _ghost_probe("Early NVAPI: loaded ours path=%ls base=%p", dll_path, (void*)g_EarlyNvapi);
    char msg[MAX_PATH + 48];
    _snprintf_s(msg, sizeof(msg), _TRUNCATE, "Early NVAPI: loaded %ls", dll_path);
    _vk_trace(msg);
}

/* Ghost's opt-in switch for the OpenNR/OpenRR path.  The variable is set by
   the Omniverse/Isaac launch branch before the process starts, so caching is
   safe; other Ghost targets must not inherit OpenRR's device changes. */
static int ghost_opennr_rr_enabled() {
    static int enabled = -1;
    if (enabled < 0) {
        enabled = GetEnvironmentVariableA("GHOST_OPENNR_RR", NULL, 0) != 0 ? 1 : 0;
    }
    return enabled;
}

static void ghost_early_load_optiscaler() {
    if (g_EarlyOptiScalerTried) return;
    g_EarlyOptiScalerTried = true;

    HMODULE existing = GetModuleHandleW(L"OptiScaler.dll");
    if (existing != NULL) {
        g_EarlyOptiScaler = existing;
        _vk_trace("Early OptiScaler: already in memory");
        return;
    }

    if (!ghost_opennr_rr_enabled()) {
        _vk_trace("Early OptiScaler: GHOST_OPENNR_RR not set - skipped");
        return;
    }

    HMODULE self = NULL;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            (LPCWSTR)(void*)&g_EarlyOptiScalerTried, &self) || self == NULL) {
        _vk_trace("Early OptiScaler: layer module directory unavailable");
        return;
    }

    WCHAR layer_dir[MAX_PATH];
    DWORD n = GetModuleFileNameW(self, layer_dir, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) {
        _vk_trace("Early OptiScaler: layer path unavailable");
        return;
    }
    WCHAR* slash = wcsrchr(layer_dir, L'\\');
    if (slash == NULL) {
        _vk_trace("Early OptiScaler: layer path has no directory");
        return;
    }
    *slash = L'\0';

    WCHAR dll_path[MAX_PATH];
    if (swprintf_s(dll_path, MAX_PATH, L"%s\\OptiScaler.dll", layer_dir) < 0) {
        _vk_trace("Early OptiScaler: path too long");
        return;
    }

    char ansi_path[MAX_PATH];
    if (WideCharToMultiByte(CP_ACP, 0, dll_path, -1, ansi_path, MAX_PATH, NULL, NULL) == 0) {
        strcpy_s(ansi_path, MAX_PATH, "(unprintable path)");
    }

    g_EarlyOptiScaler = LoadLibraryExW(dll_path, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
    if (g_EarlyOptiScaler == NULL) {
        char msg[MAX_PATH + 96];
        _snprintf_s(msg, sizeof(msg), _TRUNCATE,
                    "Early OptiScaler: LoadLibraryExW failed (%lu): %s",
                    (unsigned long)GetLastError(), ansi_path);
        _vk_trace(msg);
        return;
    }

    char msg[MAX_PATH + 64];
    _snprintf_s(msg, sizeof(msg), _TRUNCATE, "Early OptiScaler: loaded %s", ansi_path);
    _vk_trace(msg);

    /* OptiScaler starts getGpuInfo on its own thread from DllMain.  That
       thread probes D3D12 for FSR4 and wraps the probe in the process-wide
       ScopedSkipVulkanHooks, which sets State::Instance().vulkanSkipHooks.
       Kit reaches vkCreateDevice within ~100 ms of a warm start, so its
       device creation can land inside that window: OpenRR's gate then sees
       skipHooks=true and never prepares the device.  The probe takes about
       140 ms here; wait once, before returning to the app, so the window is
       closed deterministically.  Only the OpenRR launch pays this. */
    _vk_trace("Early OptiScaler: waiting 1000 ms for the one-time GPU probe window");
    Sleep(1000);
    _vk_trace("Early OptiScaler: 1000 ms wait done");
}

/* OpenRR 0.1.8 calls the core vkGetBufferDeviceAddress and warns that it
   assumes Vulkan 1.3.  Kit asks for a Vulkan 1.0 instance, so the AMD ICD
   never fills that core 1.2 dispatch slot: the loader's trampoline jumps to
   NULL on the runtime's first buffer.  OptiScaler raises the version for its
   own FG path, but its vkCreateInstance hook is installed during this very
   call and therefore misses it.  Raise the instance version here instead;
   only in the OpenRR branch.  A newer app request is left untouched. */
static void ghost_raise_instance_api_version(VkInstanceCreateInfo* createInfo,
                                             VkApplicationInfo* storage) {
    if (!ghost_opennr_rr_enabled()) return;

    const VkApplicationInfo* app =
        (const VkApplicationInfo*)createInfo->pApplicationInfo;
    const uint32_t wanted = GHOST_VK_API_VERSION_1_3;
    const uint32_t current = app != NULL ? app->apiVersion : 0;

    if (current >= wanted) {
        char msg[160];
        _snprintf_s(msg, sizeof(msg), _TRUNCATE,
                    "Instance API: app asked %u.%u, OpenRR needs 1.3 - unchanged",
                    GHOST_VK_API_VERSION_MAJOR(current), GHOST_VK_API_VERSION_MINOR(current));
        _vk_trace(msg);
        return;
    }

    if (app != NULL) {
        *storage = *app;
    } else {
        memset(storage, 0, sizeof(*storage));
        storage->sType = 0; /* VK_STRUCTURE_TYPE_APPLICATION_INFO */
    }
    storage->apiVersion = wanted;
    createInfo->pApplicationInfo = storage;

    char msg[192];
    _snprintf_s(msg, sizeof(msg), _TRUNCATE,
                "Instance API: raising %u.%u -> 1.3 for OpenRR (core vkGetBufferDeviceAddress exists only on 1.2+)",
                GHOST_VK_API_VERSION_MAJOR(current), GHOST_VK_API_VERSION_MINOR(current));
    _vk_trace(msg);
}

/* ===== vkCreateInstance (FIXED chain advancement) ===== */
VkResult WINAPI Hook_vkCreateInstance(const void* pCreateInfo, const void* pAllocator, VkInstance* pInstance) {
    _vk_trace("vkCreateInstance intercepted");
    ghost_early_load_nvapi();
    ghost_probe_modules("vkCreateInstance");
    ghost_early_load_optiscaler();

    /* Make a working copy up front so both the layer-chain and the direct
       vulkan-1 fallback see the same OpenRR adjustments. */
    VkApplicationInfo ghostAppInfo;
    VkInstanceCreateInfo modifiedInfo = *(const VkInstanceCreateInfo*)pCreateInfo;
    ghost_raise_instance_api_version(&modifiedInfo, &ghostAppInfo);

    const VkBaseInStructure* pci = (const VkBaseInStructure*)pCreateInfo;
    const VkBaseInStructure* header = (const VkBaseInStructure*)pci->pNext;
    VkLayerInstanceCreateInfo* layerCreateInfo = NULL;
    
    while(header) {
        if (header->sType == VK_STRUCTURE_TYPE_LOADER_INSTANCE_CREATE_INFO) {
            VkLayerInstanceCreateInfo* temp = (VkLayerInstanceCreateInfo*)header;
            if (temp->function == 0 /* VK_LAYER_LINK_INFO */) {
                layerCreateInfo = temp;
                break;
            }
        }
        header = (const VkBaseInStructure*)header->pNext;
    }

    if (layerCreateInfo && layerCreateInfo->u.pLayerInfo) {
        PFN_vkGetInstanceProcAddr nextGIPA = layerCreateInfo->u.pLayerInfo->pfnNextGetInstanceProcAddr;
        /* CRITICAL: Advance the chain BEFORE calling down */
        layerCreateInfo->u.pLayerInfo = layerCreateInfo->u.pLayerInfo->pNext;
        
        g_NextGetInstanceProcAddr = nextGIPA;
        /* g_NextGetDeviceProcAddr comes from VkLayerDeviceLink in
           Hook_vkCreateDevice.  The instance link's third field is
           pfnNextGetPhysicalDeviceProcAddr, not a device GIPA. */
        
        if (nextGIPA) {
            PFN_vkVoidFunction createInst = nextGIPA(NULL, "vkCreateInstance");
            if (createInst) {
                /* Strip VkInstanceDiagnosticsConfigCreateInfoNV (1000300000) from pNext chain */
                if (modifiedInfo.pNext) {
                    VkBaseOutStructure* head = (VkBaseOutStructure*)modifiedInfo.pNext;
                    VkBaseOutStructure* prev = NULL;
                    VkBaseOutStructure* curr = head;
                    while (curr != NULL) {
                        if (curr->sType == 1000300000) {
                            _vk_trace("FILTERED OUT VkInstanceDiagnosticsConfigCreateInfoNV from pNext chain!");
                            if (prev) {
                                prev->pNext = curr->pNext;
                            } else {
                                head = curr->pNext;
                                modifiedInfo.pNext = head;
                            }
                        } else {
                            prev = curr;
                        }
                        curr = (VkBaseOutStructure*)curr->pNext;
                    }
                }
                
                /* Filter Validation Layers from ppEnabledLayerNames just in case */
                uint32_t layerCount = modifiedInfo.enabledLayerCount;
                const char** filteredLayers = NULL;
                if (layerCount > 0) {
                    filteredLayers = (const char**)HeapAlloc(GetProcessHeap(), 0, layerCount * sizeof(const char*));
                    uint32_t newCount = 0;
                    for (uint32_t i = 0; i < layerCount; i++) {
                        if (strcmp(modifiedInfo.ppEnabledLayerNames[i], "VK_LAYER_KHRONOS_validation") != 0) {
                            filteredLayers[newCount++] = modifiedInfo.ppEnabledLayerNames[i];
                        } else {
                            _vk_trace("FILTERED OUT VK_LAYER_KHRONOS_validation!");
                        }
                    }
                    modifiedInfo.enabledLayerCount = newCount;
                    modifiedInfo.ppEnabledLayerNames = filteredLayers;
                }

                VkResult r = ((VkResult (WINAPI*)(const void*, const void*, VkInstance*))createInst)(&modifiedInfo, pAllocator, pInstance);
                if (filteredLayers) HeapFree(GetProcessHeap(), 0, filteredLayers);
                if (r == VK_SUCCESS) {
                    _vk_trace("vkCreateInstance via chain succeeded");
                    /* Store per-instance dispatch */
                    if (pInstance && *pInstance) {
                        std::lock_guard<std::mutex> lock(g_Mutex);
                        g_InstanceDispatch[*pInstance] = nextGIPA;
                    }
                }
                else _vk_trace_error("vkCreateInstance (chain)", r);
                return r;
            }
        }
        _vk_trace("Advanced layer chain in vkCreateInstance");
    } else {
        _vk_trace("Chain walk failed, falling back to direct vulkan-1.dll load");
    }

    /* Fallback: load vulkan-1.dll directly and call the real vkCreateInstance */
    _vk_trace("Fallback: loading vulkan-1.dll directly for vkCreateInstance");
    
    /* Reuse the OpenRR-adjusted create info for the direct loader path. */
    VkInstanceCreateInfo fallbackInfo = modifiedInfo;
    if (fallbackInfo.pNext) {
        VkBaseOutStructure* head = (VkBaseOutStructure*)fallbackInfo.pNext;
        VkBaseOutStructure* prev = NULL;
        VkBaseOutStructure* curr = head;
        while (curr != NULL) {
            if (curr->sType == 1000300000) {
                if (prev) prev->pNext = curr->pNext;
                else { head = curr->pNext; fallbackInfo.pNext = head; }
            } else prev = curr;
            curr = (VkBaseOutStructure*)curr->pNext;
        }
    }
    uint32_t fallbackLayerCount = fallbackInfo.enabledLayerCount;
    const char** fallbackLayers = NULL;
    if (fallbackLayerCount > 0) {
        fallbackLayers = (const char**)HeapAlloc(GetProcessHeap(), 0, fallbackLayerCount * sizeof(const char*));
        uint32_t newCount = 0;
        for (uint32_t i = 0; i < fallbackLayerCount; i++) {
            if (strcmp(fallbackInfo.ppEnabledLayerNames[i], "VK_LAYER_KHRONOS_validation") != 0) {
                fallbackLayers[newCount++] = fallbackInfo.ppEnabledLayerNames[i];
            }
        }
        fallbackInfo.enabledLayerCount = newCount;
        fallbackInfo.ppEnabledLayerNames = fallbackLayers;
    }

    ensure_vulkan();
    if (g_Vulkan) {
        PFN_vkGetInstanceProcAddr real_gipa = (PFN_vkGetInstanceProcAddr)GetProcAddress(g_Vulkan, "vkGetInstanceProcAddr");
        if (real_gipa) {
            g_NextGetInstanceProcAddr = real_gipa; /* Save for future calls */
            PFN_vkVoidFunction real_create = real_gipa(NULL, "vkCreateInstance");
            if (real_create) {
                VkResult r = ((VkResult (WINAPI*)(const void*, const void*, VkInstance*))real_create)(&fallbackInfo, pAllocator, pInstance);
                if (fallbackLayers) HeapFree(GetProcessHeap(), 0, fallbackLayers);
                if (r == VK_SUCCESS && pInstance && *pInstance) {
                    std::lock_guard<std::mutex> lock(g_Mutex);
                    g_InstanceDispatch[*pInstance] = real_gipa;
                }
                _vk_trace_error("vkCreateInstance (fallback)", r);
                return r;
            }
        }
    }
    _vk_trace("CRITICAL: All vkCreateInstance paths failed!");
    return -1;
}

typedef VkResult (WINAPI *PFN_vkEnumerateDeviceExtensionProperties)(VkPhysicalDevice, const char*, uint32_t*, VkExtensionProperties*);

static void ensure_vulkan() {
    if (!g_Vulkan) {
        g_Vulkan = LoadLibraryA("C:\\Windows\\System32\\vulkan-1.dll");
        if (g_Vulkan) {
            _vk_trace("Successfully loaded real System32 vulkan-1.dll");
        } else {
            _vk_trace("FAILED to load real System32 vulkan-1.dll");
        }
    }
}

static void store_luid(const uint8_t* luid, uint32_t nodeMask) {
    HANDLE hMap = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 12, "Global\\GhostLUID");
    if (!hMap) return;
    void* p = MapViewOfFile(hMap, FILE_MAP_WRITE, 0, 0, 12);
    if (p) {
        memcpy(p, luid, 8);
        memcpy((uint8_t*)p + 8, &nodeMask, 4);
        UnmapViewOfFile(p);
    }
    CloseHandle(hMap);
}

/* Read the LUID that nvcuda.dll's cuDeviceGetLuid published (it queries the
   same DXGI adapter the app sees, so this is the canonical value that
   gpu.foundation will match against).  Returns 0 if the mapping does not
   exist yet or is still zero. */
static int read_ghost_luid(uint8_t* luid, uint32_t* nodeMask) {
    HANDLE hMap = OpenFileMappingA(FILE_MAP_READ, FALSE, "Global\\GhostLUID");
    if (!hMap) return 0;
    int ok = 0;
    void* p = MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, 12);
    if (p) {
        const uint8_t* src = (const uint8_t*)p;
        uint32_t node = 0;
        memcpy(&node, src + 8, 4);
        int nonzero = 0;
        for (int i = 0; i < 8; ++i) if (src[i]) nonzero = 1;
        if (nonzero) {
            memcpy(luid, src, 8);
            if (nodeMask) *nodeMask = node;
            ok = 1;
        }
        UnmapViewOfFile(p);
    }
    CloseHandle(hMap);
    return ok;
}

static void trace_luid(const char* tag, const uint8_t* luid, uint32_t nodeMask) {
    char b[160];
    sprintf_s(b, sizeof(b), "%s LUID=%02X%02X%02X%02X-%02X%02X%02X%02X node=%u",
        tag, luid[3], luid[2], luid[1], luid[0], luid[7], luid[6], luid[5], luid[4], nodeMask);
    _vk_trace(b);
}

/* Helper to get best dispatch for an instance */
static PFN_vkGetInstanceProcAddr get_dispatch(VkInstance inst) {
    if (inst) {
        std::lock_guard<std::mutex> lock(g_Mutex);
        auto it = g_InstanceDispatch.find(inst);
        if (it != g_InstanceDispatch.end()) return it->second;
    }
    return g_NextGetInstanceProcAddr;
}

VkResult WINAPI Hook_vkEnumeratePhysicalDevices(VkInstance instance, uint32_t* pPhysicalDeviceCount, VkPhysicalDevice* pPhysicalDevices) {
    _vk_trace("vkEnumeratePhysicalDevices intercepted");
    PFN_vkEnumeratePhysicalDevices real_func = NULL;
    PFN_vkGetInstanceProcAddr dispatch = get_dispatch(instance);
    if (dispatch) {
        real_func = (PFN_vkEnumeratePhysicalDevices)dispatch(instance, "vkEnumeratePhysicalDevices");
    }

    if (!real_func) return -1;
    
    VkResult res = real_func(instance, pPhysicalDeviceCount, pPhysicalDevices);
    _vk_trace_error("vkEnumeratePhysicalDevices", res);
    if ((res == VK_SUCCESS || res == VK_INCOMPLETE) && pPhysicalDevices && pPhysicalDeviceCount && *pPhysicalDeviceCount > 0) {
        std::lock_guard<std::mutex> lock(g_Mutex);
        for (uint32_t i = 0; i < *pPhysicalDeviceCount; ++i) {
            g_PhysDevToInstance[pPhysicalDevices[i]] = instance;
        }
        char tb[128];
        sprintf_s(tb, sizeof(tb), "Mapped %u physical device(s) to instance %p", *pPhysicalDeviceCount, instance);
        _vk_trace(tb);
    }
    return res;
}

/* Vulkan 1.1 device groups are a second way to obtain physical device
   handles.  If the app uses only this path, the device->instance map stays
   empty, every later hook calls get_dispatch(NULL), and spoofing silently
   stops working.  Map the handles returned by either entry point. */
#define VK_MAX_DEVICE_GROUP_SIZE 32
typedef struct VkPhysicalDeviceGroupProperties {
    int sType;
    void* pNext;
    uint32_t physicalDeviceCount;
    VkPhysicalDevice physicalDevices[VK_MAX_DEVICE_GROUP_SIZE];
    uint32_t subsetAllocation;
} VkPhysicalDeviceGroupProperties;
typedef VkResult (WINAPI *PFN_vkEnumeratePhysicalDeviceGroups)(
    VkInstance, uint32_t*, VkPhysicalDeviceGroupProperties*);

VkResult WINAPI Hook_vkEnumeratePhysicalDeviceGroups(
    VkInstance instance, uint32_t* pGroupCount, VkPhysicalDeviceGroupProperties* pGroups)
{
    _vk_trace("vkEnumeratePhysicalDeviceGroups intercepted");
    PFN_vkEnumeratePhysicalDeviceGroups real_func = NULL;
    PFN_vkGetInstanceProcAddr dispatch = get_dispatch(instance);
    if (dispatch) {
        real_func = (PFN_vkEnumeratePhysicalDeviceGroups)
            dispatch(instance, "vkEnumeratePhysicalDeviceGroups");
        if (!real_func)
            real_func = (PFN_vkEnumeratePhysicalDeviceGroups)
                dispatch(instance, "vkEnumeratePhysicalDeviceGroupsKHR");
    }
    if (!real_func) return -1;

    VkResult res = real_func(instance, pGroupCount, pGroups);
    _vk_trace_error("vkEnumeratePhysicalDeviceGroups", res);

    if ((res == VK_SUCCESS || res == VK_INCOMPLETE) &&
        pGroups && pGroupCount && *pGroupCount > 0) {
        std::lock_guard<std::mutex> lock(g_Mutex);
        uint32_t total = 0;
        for (uint32_t g = 0; g < *pGroupCount; ++g) {
            uint32_t n = pGroups[g].physicalDeviceCount;
            if (n > VK_MAX_DEVICE_GROUP_SIZE) n = VK_MAX_DEVICE_GROUP_SIZE;
            for (uint32_t i = 0; i < n; ++i) {
                g_PhysDevToInstance[pGroups[g].physicalDevices[i]] = instance;
                ++total;
            }
        }
        char tb[160];
        sprintf_s(tb, sizeof(tb),
            "Mapped %u physical device(s) from %u group(s) to instance %p",
            total, *pGroupCount, instance);
        _vk_trace(tb);
    }
    return res;
}

static VkInstance get_instance_for_device(VkPhysicalDevice pd) {
    std::lock_guard<std::mutex> lock(g_Mutex);
    auto it = g_PhysDevToInstance.find(pd);
    if (it != g_PhysDevToInstance.end()) return it->second;
    return NULL;
}

/* The double-faced lie v2: As a Vulkan implicit layer, _ReturnAddress() ALWAYS
   resolves to vulkan-1.dll (the Vulkan Loader), never the original caller like
   gpu.foundation.plugin.dll. This means we CANNOT distinguish callers.
   
   Strategy: ALWAYS spoof vendorID/deviceID/deviceName to NVIDIA for ALL callers.
   The renderer (carb.graphics-vulkan) doesn't actually use vendorID to select
   code paths — it uses the REAL extension list and device features. Our
   Hook_vkEnumerateDeviceExtensionProperties injects VK_NV_* extensions for the
   bouncer to see, but Hook_vkCreateDevice FILTERS them out before the AMD driver
   sees them. That's the real two-faced trick — not the properties, the extensions. */
static int should_spoof_vulkan(void* ret_addr) {
    (void)ret_addr; /* unused — we always spoof */
    return 1;
}

void WINAPI Hook_vkGetPhysicalDeviceProperties(VkPhysicalDevice pd, VkPhysicalDeviceProperties* props) {
    _vk_trace("vkGetPhysicalDeviceProperties intercepted");
    PFN_vkGetPhysicalDeviceProperties real_func = NULL;
    VkInstance inst = get_instance_for_device(pd);
    PFN_vkGetInstanceProcAddr dispatch = get_dispatch(inst);
    if (dispatch && inst) {
        real_func = (PFN_vkGetPhysicalDeviceProperties)dispatch(inst, "vkGetPhysicalDeviceProperties");
    }

    if (real_func) {
        real_func(pd, props);
        char tb[256];
        sprintf_s(tb, sizeof(tb), "Real GPU: vendorID=0x%04X deviceID=0x%04X name=%s",
            props->vendorID, props->deviceID, props->deviceName);
        _vk_trace(tb);
        if (should_spoof_vulkan(_ReturnAddress())) {
            props->vendorID = 0x10DE;
            props->deviceID = 0x1E04;
            props->driverVersion = (610u << 22) | (81u << 14) | (0u << 6);
            strcpy_s(props->deviceName, 256, "NVIDIA GeForce RTX 2080 Ti");
            _vk_trace("Spoofed -> NVIDIA GeForce RTX 2080 Ti (0x10DE:0x1E04) driverVer=610.81");
        }
    }
}

void WINAPI Hook_vkGetPhysicalDeviceProperties2(VkPhysicalDevice pd, VkPhysicalDeviceProperties2* props) {
    _vk_trace("vkGetPhysicalDeviceProperties2 intercepted");
    PFN_vkGetPhysicalDeviceProperties2 real_func = NULL;
    VkInstance inst = get_instance_for_device(pd);
    PFN_vkGetInstanceProcAddr dispatch = get_dispatch(inst);
    if (dispatch && inst) {
        real_func = (PFN_vkGetPhysicalDeviceProperties2)dispatch(inst, "vkGetPhysicalDeviceProperties2");
    }

    if (real_func) {
        real_func(pd, props);
        char tb[256];
        sprintf_s(tb, sizeof(tb), "Real GPU (Props2): vendorID=0x%04X deviceID=0x%04X name=%s",
            props->properties.vendorID, props->properties.deviceID, props->properties.deviceName);
        _vk_trace(tb);

        /* Walk pNext chain BEFORE spoofing — capture REAL LUID from hardware driver */
        ghost_trace_pnext_chain("PROPS2", props->pNext);
        VkBaseOutStructure* next = (VkBaseOutStructure*)props->pNext;
        while (next) {
            if (next->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ID_PROPERTIES) {
                VkPhysicalDeviceIDProperties* idProps = (VkPhysicalDeviceIDProperties*)next;
                /* gpu.foundation matches the Vulkan device against the CUDA /
                   DXGI adapter by LUID and UUID.  cuDeviceGetLuid publishes the
                   exact DXGI LUID in Global\GhostLUID; use that so all three
                   APIs return identical bytes.  If nvcuda hasn't run yet, keep
                   the driver's real LUID (same adapter). */
                uint8_t ghost_luid[8];
                uint32_t ghost_node = idProps->deviceNodeMask;
                trace_luid("ID props before", idProps->deviceLUID, idProps->deviceNodeMask);
                if (read_ghost_luid(ghost_luid, &ghost_node)) {
                    memcpy(idProps->deviceLUID, ghost_luid, 8);
                    idProps->deviceNodeMask = ghost_node;
                    _vk_trace("ID props: copied LUID from cuDeviceGetLuid shared map");
                } else {
                    store_luid(idProps->deviceLUID, idProps->deviceNodeMask);
                    _vk_trace("ID props: no shared LUID yet, kept driver LUID");
                }
                idProps->deviceLUIDValid = VK_TRUE;

                static const uint8_t fake_uuid[16] = {
                    0x10, 0xDE, 0x1E, 0xB0, 0x00, 0x01, 0x00, 0x00,
                    0x47, 0x48, 0x4F, 0x53, 0x54, 0x41, 0x4D, 0x44
                };
                memcpy(idProps->deviceUUID, fake_uuid, 16);
                memcpy(idProps->driverUUID, fake_uuid, 16);
                trace_luid("ID props after", idProps->deviceLUID, idProps->deviceNodeMask);
                _vk_trace("Spoofed deviceLUID/deviceUUID/driverUUID in Vulkan Props2 for CUDA sync");
            } else if (next->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_1_PROPERTIES) {
                /* The core-1.1 aggregate carries the same identity fields.  Some
                   GPU Foundation builds query only this struct instead of
                   VK_KHR_external_memory_capabilities' ID properties. */
                struct VkPhysicalDeviceVulkan11Properties_Ghost {
                    int sType;
                    void* pNext;
                    uint8_t deviceUUID[VK_UUID_SIZE];
                    uint8_t driverUUID[VK_UUID_SIZE];
                    uint8_t deviceLUID[8];
                    uint32_t deviceNodeMask;
                    uint32_t deviceLUIDValid;
                }* v11 = (struct VkPhysicalDeviceVulkan11Properties_Ghost*)next;
                uint8_t ghost_luid[8];
                uint32_t ghost_node = v11->deviceNodeMask;
                if (read_ghost_luid(ghost_luid, &ghost_node)) {
                    memcpy(v11->deviceLUID, ghost_luid, 8);
                    v11->deviceNodeMask = ghost_node;
                }
                v11->deviceLUIDValid = VK_TRUE;
                static const uint8_t fake_uuid11[16] = {
                    0x10, 0xDE, 0x1E, 0xB0, 0x00, 0x01, 0x00, 0x00,
                    0x47, 0x48, 0x4F, 0x53, 0x54, 0x41, 0x4D, 0x44
                };
                memcpy(v11->deviceUUID, fake_uuid11, 16);
                memcpy(v11->driverUUID, fake_uuid11, 16);
                _vk_trace("Spoofed Vulkan11Properties LUID/UUID for CUDA sync");
            } else if (next->sType == 1000196000) { // VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DRIVER_PROPERTIES
                typedef struct VkPhysicalDeviceDriverProperties {
                    int sType;
                    void* pNext;
                    int driverID;
                    char driverName[256];
                    char driverInfo[256];
                } VkPhysicalDeviceDriverProperties;
                VkPhysicalDeviceDriverProperties* drvProps = (VkPhysicalDeviceDriverProperties*)next;
                drvProps->driverID = 4; /* VK_DRIVER_ID_NVIDIA_PROPRIETARY */
                memset(drvProps->driverName, 0, 256);
                memset(drvProps->driverInfo, 0, 256);
                strcpy_s(drvProps->driverName, 256, "NVIDIA");
                strcpy_s(drvProps->driverInfo, 256, "610.81");
                _vk_trace("Spoofed Vulkan driverID=4 (NVIDIA), driverInfo=610.81");
            } else if (next->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DESCRIPTOR_INDEXING_PROPERTIES) {
                VkPhysicalDeviceDescriptorIndexingProperties* dip =
                    (VkPhysicalDeviceDescriptorIndexingProperties*)next;
                uint32_t cap = ghost_desc_max();
                char b[256];
                sprintf_s(b, sizeof(b), "PROPS2 UAB before: pool=%u stageSampled=%u setSampled=%u stageRes=%u setUBO=%u",
                    dip->maxUpdateAfterBindDescriptorsInAllPools,
                    dip->maxPerStageDescriptorUpdateAfterBindSampledImages,
                    dip->maxDescriptorSetUpdateAfterBindSampledImages,
                    dip->maxPerStageUpdateAfterBindResources,
                    dip->maxDescriptorSetUpdateAfterBindUniformBuffers);
                _vk_trace(b);
                if (cap) {
#define CLAMP_UAB(f) dip->f = ghost_clamp_uab(#f, dip->f, cap)
                    CLAMP_UAB(maxUpdateAfterBindDescriptorsInAllPools);
                    CLAMP_UAB(maxPerStageDescriptorUpdateAfterBindSamplers);
                    CLAMP_UAB(maxPerStageDescriptorUpdateAfterBindUniformBuffers);
                    CLAMP_UAB(maxPerStageDescriptorUpdateAfterBindStorageBuffers);
                    CLAMP_UAB(maxPerStageDescriptorUpdateAfterBindSampledImages);
                    CLAMP_UAB(maxPerStageDescriptorUpdateAfterBindStorageImages);
                    CLAMP_UAB(maxPerStageDescriptorUpdateAfterBindInputAttachments);
                    CLAMP_UAB(maxPerStageUpdateAfterBindResources);
                    CLAMP_UAB(maxDescriptorSetUpdateAfterBindSamplers);
                    CLAMP_UAB(maxDescriptorSetUpdateAfterBindUniformBuffers);
                    CLAMP_UAB(maxDescriptorSetUpdateAfterBindUniformBuffersDynamic);
                    CLAMP_UAB(maxDescriptorSetUpdateAfterBindStorageBuffers);
                    CLAMP_UAB(maxDescriptorSetUpdateAfterBindStorageBuffersDynamic);
                    CLAMP_UAB(maxDescriptorSetUpdateAfterBindSampledImages);
                    CLAMP_UAB(maxDescriptorSetUpdateAfterBindStorageImages);
                    CLAMP_UAB(maxDescriptorSetUpdateAfterBindInputAttachments);
#undef CLAMP_UAB
                    sprintf_s(b, sizeof(b), "PROPS2 UAB after: pool=%u stageSampled=%u setSampled=%u stageRes=%u setUBO=%u",
                        dip->maxUpdateAfterBindDescriptorsInAllPools,
                        dip->maxPerStageDescriptorUpdateAfterBindSampledImages,
                        dip->maxDescriptorSetUpdateAfterBindSampledImages,
                        dip->maxPerStageUpdateAfterBindResources,
                        dip->maxDescriptorSetUpdateAfterBindUniformBuffers);
                    _vk_trace(b);
                }
            } else if (next->sType == 54) {
                /* AMDVLK hard-codes maxBufferSize and
                   maxMemoryAllocationSize to 2 GiB (marked TODO in
                   vk_physical_device.cpp), but the driver really does create
                   and bind 4 GiB buffers.  The RTX scene DB wants a 4 GiB
                   virtual table; with the 2 GiB cap it logs the
                   StorageGPUVirtualBase resize warning and takes the slow
                   fallback.  maxBufferSize is at offset 208 of
                   VkPhysicalDeviceVulkan13Properties on x64. */
                uint64_t* maxBufferSize = (uint64_t*)((uint8_t*)next + 208);
                if (*maxBufferSize < 0x100000000ULL) {
                    char b[192];
                    sprintf_s(b, sizeof(b), "PROPS2 SPOOF maxBufferSize %llu -> 4GiB",
                        (unsigned long long)*maxBufferSize);
                    _vk_trace(b);
                    *maxBufferSize = 0x100000000ULL;
                }
            } else if (next->sType == 1000168000) {
                /* VkPhysicalDeviceMaintenance3Properties: maxMemoryAllocationSize
                   is at offset 24.  Same AMDVLK 2 GiB TODO. */
                uint64_t* maxAlloc = (uint64_t*)((uint8_t*)next + 24);
                if (*maxAlloc < 0x100000000ULL) {
                    char b[192];
                    sprintf_s(b, sizeof(b), "PROPS2 SPOOF maxMemoryAllocationSize %llu -> 4GiB",
                        (unsigned long long)*maxAlloc);
                    _vk_trace(b);
                    *maxAlloc = 0x100000000ULL;
                }
            } else if (next->sType == 1000490001) {
                /* VK_NV/EXT_ray_tracing_invocation_reorder properties.  The
                   spoofed 2080 Ti has no SER; keep the hint at MODE_NONE. */
                struct GhostRayTracingInvocationReorderProperties* ser =
                    (struct GhostRayTracingInvocationReorderProperties*)next;
                if (ser->rayTracingInvocationReorderReorderingHint != 0) {
                    ser->rayTracingInvocationReorderReorderingHint = 0;
                    _vk_trace("SER STRIP: forced reorder hint = MODE_NONE");
                }
            }
            next = next->pNext;
        }

        /* NOW spoof the identity for gpu.foundation bouncer */
        if (should_spoof_vulkan(_ReturnAddress())) {
            props->properties.vendorID = 0x10DE;
            props->properties.deviceID = 0x1E04;
            props->properties.driverVersion = (610u << 22) | (81u << 14) | (0u << 6);
            strcpy_s(props->properties.deviceName, 256, "NVIDIA GeForce RTX 2080 Ti");
            _vk_trace("Spoofed Props2 -> NVIDIA GeForce RTX 2080 Ti (0x10DE:0x1E04) driverVer=610.81");
        }
    }
}

/* ===== MEMORY PROPERTIES SPOOFING (ReBAR Masking) ===== */

#define VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT    0x01
#define VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT    0x02
#define VK_MEMORY_PROPERTY_HOST_COHERENT_BIT   0x04
#define VK_MEMORY_PROPERTY_HOST_CACHED_BIT     0x08
#define VK_MEMORY_PROPERTY_LAZILY_ALLOCATED_BIT 0x10
#define VK_MEMORY_HEAP_DEVICE_LOCAL_BIT        0x01
#define VK_MAX_MEMORY_TYPES 32
#define VK_MAX_MEMORY_HEAPS 16
#define VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MEMORY_PROPERTIES_2 1000059006

struct VkMemoryType {
    uint32_t propertyFlags;
    uint32_t heapIndex;
};

struct VkMemoryHeap {
    uint64_t size;
    uint32_t flags;
};

struct VkPhysicalDeviceMemoryProperties {
    uint32_t memoryTypeCount;
    VkMemoryType memoryTypes[VK_MAX_MEMORY_TYPES];
    uint32_t memoryHeapCount;
    VkMemoryHeap memoryHeaps[VK_MAX_MEMORY_HEAPS];
};

struct VkPhysicalDeviceMemoryProperties2 {
    int sType;
    void* pNext;
    VkPhysicalDeviceMemoryProperties memoryProperties;
};

typedef void (WINAPI *PFN_vkGetPhysicalDeviceMemoryProperties)(VkPhysicalDevice, VkPhysicalDeviceMemoryProperties*);
typedef void (WINAPI *PFN_vkGetPhysicalDeviceMemoryProperties2)(VkPhysicalDevice, VkPhysicalDeviceMemoryProperties2*);

/* ================================================================ */
/* MEMORY DIAGNOSTIC PROBE (marker-gated, Vulkan layer)            */
/*   ghostproof\mem_probe.on -> ghostproof\mem_probe.log           */
/* ================================================================ */
static std::mutex g_VkMemProbeMutex;
static FILE* g_VkMemProbeFile = NULL;
static std::unordered_map<unsigned long long, uint64_t> g_VkLiveAllocMap;
static uint64_t g_VkLiveAllocBytes = 0;
static int g_VkMemCacheValid = 0;
static uint32_t g_VkCachedTypeCount = 0;
static uint32_t g_VkCachedHeapCount = 0;
static VkMemoryType g_VkCachedTypes[VK_MAX_MEMORY_TYPES];
static VkMemoryHeap g_VkCachedHeaps[VK_MAX_MEMORY_HEAPS];

static int ghost_vk_mem_proof_path(char* out, size_t cap, const char* leaf) {
    char dir[1024];
    DWORD n = GetEnvironmentVariableA("GHOST_PROOF_DIR", dir, (DWORD)sizeof(dir));
    if (n == 0 || n >= (DWORD)sizeof(dir)) { if (cap) out[0] = 0; return 0; }
    if (_snprintf_s(out, cap, _TRUNCATE, "%s\\%s", dir, leaf) < 0) { if (cap) out[0] = 0; return 0; }
    return 1;
}

static int ghost_vk_mem_probe_on(void) {
    char onp[1024];
    if (!ghost_vk_mem_proof_path(onp, sizeof(onp), "mem_probe.on")) return 0;
    return GetFileAttributesA(onp) != INVALID_FILE_ATTRIBUTES;
}
static void ghost_vk_appendf(char* out, size_t n, size_t* pos, const char* fmt, ...) {
    if (!out || !pos || n == 0 || *pos >= n - 1) return;
    char tmp[384];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    tmp[sizeof(tmp) - 1] = 0;
    size_t len = strlen(tmp);
    size_t avail = (n - 1) - *pos;
    if (len > avail) len = avail;
    memcpy(out + *pos, tmp, len);
    *pos += len;
    out[*pos] = 0;
}
static void ghost_vk_mem_probe(const char* fmt, ...) {
    if (!ghost_vk_mem_probe_on()) return;
    char msg[768];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    msg[sizeof(msg) - 1] = 0;
    std::lock_guard<std::mutex> lock(g_VkMemProbeMutex);
    if (!g_VkMemProbeFile) {
        char proof_log[1024];
        if (ghost_vk_mem_proof_path(proof_log, sizeof(proof_log), "mem_probe.log"))
            g_VkMemProbeFile = _fsopen(proof_log, "a", 0x40);
    }
    if (g_VkMemProbeFile) {
        SYSTEMTIME st;
        GetLocalTime(&st);
        char line[1200];
        int n = _snprintf_s(line, sizeof(line), _TRUNCATE,
            "[%02d:%02d:%02d.%03d] PID=%lu TID=%lu [VK] %s\n",
            st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
            (unsigned long)GetCurrentProcessId(), (unsigned long)GetCurrentThreadId(), msg);
        if (n > 0) {
            fwrite(line, 1, (size_t)n, g_VkMemProbeFile);
            fflush(g_VkMemProbeFile);
        }
    }
}
static void ghost_vk_fmt_chain(const void* pNext, char* out, size_t n) {
    if (!out || n == 0) return;
    out[0] = 0;
    size_t pos = 0;
    struct ChainNode { int sType; const void* pNext; };
    const ChainNode* node = (const ChainNode*)pNext;
    int guard = 0;
    while (node && guard < 16) {
        const unsigned char* raw = (const unsigned char*)node;
        int st = node->sType;
        if (st == 1000072002 || st == 1000056001 || st == 1000072000 ||
            st == 1000072001 || st == 1000056000) {
            uint32_t ht = 0;
            memcpy(&ht, raw + 16, sizeof(ht));
            ghost_vk_appendf(out, n, &pos, "%s%d(handleTypes=0x%X)", guard ? "," : "", st, ht);
        } else if (st == 1000127001 || st == 1000026002) {
            uint64_t image = 0, buffer = 0;
            memcpy(&image, raw + 16, sizeof(image));
            memcpy(&buffer, raw + 24, sizeof(buffer));
            ghost_vk_appendf(out, n, &pos, "%s%d(image=0x%llX,buffer=0x%llX)", guard ? "," : "", st,
                (unsigned long long)image, (unsigned long long)buffer);
        } else if (st == 1000060000) {
            uint32_t fl = 0, mask = 0;
            memcpy(&fl, raw + 16, sizeof(fl));
            memcpy(&mask, raw + 20, sizeof(mask));
            ghost_vk_appendf(out, n, &pos, "%s%d(flags=0x%X,mask=0x%X)", guard ? "," : "", st, fl, mask);
        } else if (st == 1000073000 || st == 1000057000) {
            uint32_t ht = 0; void* h = NULL;
            memcpy(&ht, raw + 16, sizeof(ht));
            memcpy(&h, raw + 24, sizeof(h));
            ghost_vk_appendf(out, n, &pos, "%s%d(handleType=0x%X,handle=%p)", guard ? "," : "", st, ht, h);
        } else {
            ghost_vk_appendf(out, n, &pos, "%s%d", guard ? "," : "", st);
        }
        node = (const ChainNode*)node->pNext;
        ++guard;
    }
    if (!pos && pNext) ghost_vk_appendf(out, n, &pos, "?");
}
static void ghost_vk_log_mem_props(const char* stage, const VkPhysicalDeviceMemoryProperties* m) {
    if (!ghost_vk_mem_probe_on() || !m) return;
    uint32_t tc = m->memoryTypeCount;
    uint32_t hc = m->memoryHeapCount;
    if (tc > VK_MAX_MEMORY_TYPES) tc = VK_MAX_MEMORY_TYPES;
    if (hc > VK_MAX_MEMORY_HEAPS) hc = VK_MAX_MEMORY_HEAPS;
    ghost_vk_mem_probe("MEMPROPS %s typeCount=%u heapCount=%u", stage, m->memoryTypeCount, m->memoryHeapCount);
    for (uint32_t i = 0; i < tc; ++i)
        ghost_vk_mem_probe("MEMPROPS %s type[%u] flags=0x%08X heapIndex=%u", stage, i,
            m->memoryTypes[i].propertyFlags, m->memoryTypes[i].heapIndex);
    for (uint32_t i = 0; i < hc; ++i)
        ghost_vk_mem_probe("MEMPROPS %s heap[%u] size=%llu flags=0x%X", stage, i,
            (unsigned long long)m->memoryHeaps[i].size, m->memoryHeaps[i].flags);
}
static void ghost_vk_log_budget_ext(const char* stage, const VkPhysicalDeviceMemoryProperties2* props) {
    if (!ghost_vk_mem_probe_on() || !props) return;
    struct GhostPNextNode { int sType; GhostPNextNode* pNext; };
    const GhostPNextNode* node = (const GhostPNextNode*)props->pNext;
    int guard = 0;
    while (node && guard++ < 32) {
        if (node->sType == 1000237000) {
            const unsigned char* raw = (const unsigned char*)node;
            const uint64_t* budget = (const uint64_t*)(raw + 16);
            const uint64_t* usage = budget + VK_MAX_MEMORY_HEAPS;
            for (uint32_t i = 0; i < VK_MAX_MEMORY_HEAPS; ++i)
                ghost_vk_mem_probe("BUDGET %s heap[%u] budget=%llu usage=%llu", stage, i,
                    (unsigned long long)budget[i], (unsigned long long)usage[i]);
        }
        node = node->pNext;
    }
}
static void ghost_vk_cache_mem_props(const VkPhysicalDeviceMemoryProperties* m) {
    if (!m) return;
    std::lock_guard<std::mutex> lock(g_VkMemProbeMutex);
    uint32_t tc = m->memoryTypeCount;
    uint32_t hc = m->memoryHeapCount;
    if (tc > VK_MAX_MEMORY_TYPES) tc = VK_MAX_MEMORY_TYPES;
    if (hc > VK_MAX_MEMORY_HEAPS) hc = VK_MAX_MEMORY_HEAPS;
    g_VkCachedTypeCount = tc;
    g_VkCachedHeapCount = hc;
    memcpy(g_VkCachedTypes, m->memoryTypes, tc * sizeof(VkMemoryType));
    memcpy(g_VkCachedHeaps, m->memoryHeaps, hc * sizeof(VkMemoryHeap));
    g_VkMemCacheValid = 1;
}
static void ghost_vk_lookup_mem_type(uint32_t idx, uint32_t* outFlags, uint32_t* outHeapIdx,
                                     uint64_t* outHeapSize, uint32_t* outHeapFlags, int* outValid) {
    uint32_t flags = 0, heapIdx = 0, heapFlags = 0;
    uint64_t heapSize = 0;
    int valid = 0;
    {
        std::lock_guard<std::mutex> lock(g_VkMemProbeMutex);
        if (g_VkMemCacheValid && idx < g_VkCachedTypeCount) {
            valid = 1;
            flags = g_VkCachedTypes[idx].propertyFlags;
            heapIdx = g_VkCachedTypes[idx].heapIndex;
            if (heapIdx < g_VkCachedHeapCount) {
                heapSize = g_VkCachedHeaps[heapIdx].size;
                heapFlags = g_VkCachedHeaps[heapIdx].flags;
            }
        }
    }
    if (outFlags) *outFlags = flags;
    if (outHeapIdx) *outHeapIdx = heapIdx;
    if (outHeapSize) *outHeapSize = heapSize;
    if (outHeapFlags) *outHeapFlags = heapFlags;
    if (outValid) *outValid = valid;
}
static void ghost_vk_live_note_alloc(unsigned long long handle, uint64_t bytes,
                                     uint64_t* prevOut, uint64_t* liveOut, size_t* countOut) {
    uint64_t prev = 0;
    std::lock_guard<std::mutex> lock(g_VkMemProbeMutex);
    auto it = g_VkLiveAllocMap.find(handle);
    if (it != g_VkLiveAllocMap.end()) {
        prev = it->second;
        g_VkLiveAllocBytes -= prev;
        it->second = bytes;
    } else {
        g_VkLiveAllocMap[handle] = bytes;
    }
    g_VkLiveAllocBytes += bytes;
    if (prevOut) *prevOut = prev;
    if (liveOut) *liveOut = g_VkLiveAllocBytes;
    if (countOut) *countOut = g_VkLiveAllocMap.size();
}
static uint64_t ghost_vk_live_note_free(unsigned long long handle, uint64_t* liveOut, size_t* countOut) {
    uint64_t found = 0;
    std::lock_guard<std::mutex> lock(g_VkMemProbeMutex);
    auto it = g_VkLiveAllocMap.find(handle);
    if (it != g_VkLiveAllocMap.end()) {
        found = it->second;
        g_VkLiveAllocBytes -= found;
        g_VkLiveAllocMap.erase(it);
    }
    if (liveOut) *liveOut = g_VkLiveAllocBytes;
    if (countOut) *countOut = g_VkLiveAllocMap.size();
    return found;
}
static void ghost_vk_live_snapshot(uint64_t* liveOut, size_t* countOut) {
    std::lock_guard<std::mutex> lock(g_VkMemProbeMutex);
    if (liveOut) *liveOut = g_VkLiveAllocBytes;
    if (countOut) *countOut = g_VkLiveAllocMap.size();
}

/* NOTE: an earlier watchdog called the real vkGetPhysicalDeviceMemoryProperties2
   from inside arbitrary hooks to timestamp heap-usage jumps.  That caused a
   process-wide deadlock during the second VkDevice creation (DeviceWaitIdle
   never returned), so budget attribution now relies exclusively on the
   app-driven property poll plus lightweight EVT markers in the probe log. */
static uint64_t ghost_vk_now_ms(void) {
    static LARGE_INTEGER freq = {0};
    if (!freq.QuadPart) QueryPerformanceFrequency(&freq);
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    if (!freq.QuadPart) return (uint64_t)GetTickCount64();
    return (uint64_t)((now.QuadPart * 1000ULL) / (uint64_t)freq.QuadPart);
}

static void mask_rebar(VkPhysicalDeviceMemoryProperties* mem) {
    if (!mem) return;
    static int once_masking = 0;
    static int once_heap = 0;
    _vk_trace_hot(&once_masking, "Masking ReBAR memory layout for NVIDIA compatibility");
    /* Strategy: Find any heap that is both DEVICE_LOCAL and HOST_VISIBLE (ReBAR).
       Instead of capping the main heap (which ruins total VRAM size), we create
       a new 256MB heap and point the HOST_VISIBLE memory types to it. */
    for (uint32_t i = 0; i < mem->memoryHeapCount; i++) {
        if ((mem->memoryHeaps[i].flags & VK_MEMORY_HEAP_DEVICE_LOCAL_BIT) &&
            mem->memoryHeaps[i].size > (uint64_t)512 * 1024 * 1024) {
            
            int new_heap_idx = -1;
            for (uint32_t j = 0; j < mem->memoryTypeCount; j++) {
                if (mem->memoryTypes[j].heapIndex == i &&
                    (mem->memoryTypes[j].propertyFlags & VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT)) {
                    
                    if (new_heap_idx == -1 && mem->memoryHeapCount < VK_MAX_MEMORY_HEAPS) {
                        new_heap_idx = mem->memoryHeapCount;
                        mem->memoryHeaps[new_heap_idx].size = (uint64_t)256 * 1024 * 1024;
                        mem->memoryHeaps[new_heap_idx].flags = mem->memoryHeaps[i].flags;
                        mem->memoryHeapCount++;
                        _vk_trace_hot(&once_heap, "Created discrete 256MB ReBAR heap for NVIDIA spoof");
                    }
                    
                    if (new_heap_idx != -1) {
                        mem->memoryTypes[j].heapIndex = new_heap_idx;
                    } else {
                        /* Fallback if max heaps reached: just remove HOST_VISIBLE */
                        mem->memoryTypes[j].propertyFlags &= ~VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT;
                    }
                }
            }
        }
    }
}
/* mask_rebar adds a synthetic heap after the driver filled the properties.
   The driver never writes heapBudget/heapUsage for that extra index, so clear
   them; otherwise the app reads uninitialised stack values and may believe the
   fake heap is either full or enormous. */
static void zero_extra_heap_budget(VkPhysicalDeviceMemoryProperties2* props, uint32_t realHeapCount) {
    if (!props || realHeapCount >= VK_MAX_MEMORY_HEAPS) return;
    struct GhostPNext { int sType; GhostPNext* pNext; };
    GhostPNext* node = (GhostPNext*)props->pNext;
    while (node) {
        if (node->sType == 1000237000 /* VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MEMORY_BUDGET_PROPERTIES_EXT */) {
            uint64_t* budget = (uint64_t*)((uint8_t*)node + 16); /* after sType/pNext */
            uint64_t* usage = budget + VK_MAX_MEMORY_HEAPS;
            for (uint32_t i = realHeapCount; i < VK_MAX_MEMORY_HEAPS; ++i) {
                budget[i] = 0;
                usage[i] = 0;
            }
        }
        node = node->pNext;
    }
}

/* UMA / configured VRAM cap for Vulkan heaps: when the runtime profile is UMA
   (or the user configured a VRAM budget), Ghost exports
   GHOST_VULKAN_HEAP_CLAMP_BYTES and advertises at most that size for
   DEVICE_LOCAL heaps/budgets, matching CUDA/NVML/NVAPI numbers. */
static unsigned long long ghost_vk_env_u64(const char* name) {
    char b[64] = {0};
    DWORD n = GetEnvironmentVariableA(name, b, (DWORD)sizeof(b));
    if (n == 0 || n >= (DWORD)sizeof(b)) return 0ULL;
    return _strtoui64(b, NULL, 10);
}
static void apply_uma_heap_cap(VkPhysicalDeviceMemoryProperties* mem) {
    if (!mem) return;
    unsigned long long cap = ghost_vk_env_u64("GHOST_VULKAN_HEAP_CLAMP_BYTES");
    if (cap == 0) return;
    for (uint32_t i = 0; i < mem->memoryHeapCount && i < VK_MAX_MEMORY_HEAPS; i++) {
        if ((mem->memoryHeaps[i].flags & VK_MEMORY_HEAP_DEVICE_LOCAL_BIT) && mem->memoryHeaps[i].size > cap) {
            char b[192];
            _snprintf_s(b, sizeof(b), _TRUNCATE, "UMA/VRAM cap heap[%u] size %llu -> %llu", i,
                (unsigned long long)mem->memoryHeaps[i].size, cap);
            _vk_trace(b);
            mem->memoryHeaps[i].size = cap;
        }
    }
}
static void apply_uma_budget_cap(VkPhysicalDeviceMemoryProperties2* props) {
    if (!props) return;
    unsigned long long cap = ghost_vk_env_u64("GHOST_VULKAN_HEAP_CLAMP_BYTES");
    if (cap == 0) return;
    uint32_t hc = props->memoryProperties.memoryHeapCount;
    if (hc > VK_MAX_MEMORY_HEAPS) hc = VK_MAX_MEMORY_HEAPS;
    struct GhostPNextCap { int sType; GhostPNextCap* pNext; };
    GhostPNextCap* node = (GhostPNextCap*)props->pNext;
    while (node) {
        if (node->sType == 1000237000 /* VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MEMORY_BUDGET_PROPERTIES_EXT */) {
            uint64_t* budget = (uint64_t*)((uint8_t*)node + 16);
            uint64_t* usage = budget + VK_MAX_MEMORY_HEAPS;
            for (uint32_t i = 0; i < hc; i++) {
                if ((props->memoryProperties.memoryHeaps[i].flags & VK_MEMORY_HEAP_DEVICE_LOCAL_BIT)) {
                    if (budget[i] > cap) budget[i] = cap;
                    if (usage[i] > cap) usage[i] = cap;
                }
            }
        }
        node = node->pNext;
    }
}

void WINAPI Hook_vkGetPhysicalDeviceMemoryProperties(VkPhysicalDevice pd, VkPhysicalDeviceMemoryProperties* props) {
    _vk_trace("vkGetPhysicalDeviceMemoryProperties intercepted");
    PFN_vkGetPhysicalDeviceMemoryProperties real_func = NULL;
    VkInstance inst = get_instance_for_device(pd);
    PFN_vkGetInstanceProcAddr dispatch = get_dispatch(inst);
    if (dispatch && inst) {
        real_func = (PFN_vkGetPhysicalDeviceMemoryProperties)dispatch(inst, "vkGetPhysicalDeviceMemoryProperties");
    }

    if (real_func) {
        real_func(pd, props);
        ghost_vk_log_mem_props("memprops.raw", props);
        mask_rebar(props);
        apply_uma_heap_cap(props);
        ghost_vk_log_mem_props("memprops.after", props);
        ghost_vk_cache_mem_props(props);
    }
}

void WINAPI Hook_vkGetPhysicalDeviceMemoryProperties2(VkPhysicalDevice pd, VkPhysicalDeviceMemoryProperties2* props) {
    static int once = 0;
    _vk_trace_hot(&once, "vkGetPhysicalDeviceMemoryProperties2 intercepted");
    PFN_vkGetPhysicalDeviceMemoryProperties2 real_func = NULL;
    VkInstance inst = get_instance_for_device(pd);
    PFN_vkGetInstanceProcAddr dispatch = get_dispatch(inst);
    if (dispatch && inst) {
        real_func = (PFN_vkGetPhysicalDeviceMemoryProperties2)dispatch(inst, "vkGetPhysicalDeviceMemoryProperties2");
    }

    if (real_func) {
        real_func(pd, props);
        uint32_t realHeaps = props->memoryProperties.memoryHeapCount;
        ghost_vk_log_mem_props("memprops2.raw", &props->memoryProperties);
        ghost_vk_log_budget_ext("memprops2.before_zero", props);
        mask_rebar(&props->memoryProperties);
        apply_uma_heap_cap(&props->memoryProperties);
        apply_uma_budget_cap(props);
        zero_extra_heap_budget(props, realHeaps);
        ghost_vk_log_mem_props("memprops2.after", &props->memoryProperties);
        ghost_vk_log_budget_ext("memprops2.after_zero", props);
        ghost_vk_cache_mem_props(&props->memoryProperties);
    }
}

/* ===== vkCreateDevice (Extension Filtering) ===== */

struct VkDeviceQueueCreateInfo {
    int sType;
    const void* pNext;
    uint32_t flags;
    uint32_t queueFamilyIndex;
    uint32_t queueCount;
    const float* pQueuePriorities;
};

struct VkDeviceCreateInfo {
    int sType;
    const void* pNext;
    uint32_t flags;
    uint32_t queueCreateInfoCount;
    const VkDeviceQueueCreateInfo* pQueueCreateInfos;
    uint32_t enabledLayerCount;
    const char* const* ppEnabledLayerNames;
    uint32_t enabledExtensionCount;
    const char* const* ppEnabledExtensionNames;
    const void* pEnabledFeatures;
};

typedef VkResult (WINAPI *PFN_vkCreateDevice)(VkPhysicalDevice, const VkDeviceCreateInfo*, const void*, VkDevice*);

/* ===== Extension hide list (GHOST_VK_HIDE_EXT) =====
   Comma/space/semicolon separated exact extension names.  Applied both when
   enumerating device extensions and again when the app enables them, so a
   cached list cannot sneak a hidden extension back in. */
static char g_HideExtBuf[1024] = {0};
static int g_HideExtInit = 0;

static void ghost_init_hide_ext() {
    if (g_HideExtInit) return;
    g_HideExtInit = 1;
    DWORD n = GetEnvironmentVariableA("GHOST_VK_HIDE_EXT", g_HideExtBuf, sizeof(g_HideExtBuf));
    if (n == 0 || n >= (DWORD)sizeof(g_HideExtBuf)) g_HideExtBuf[0] = 0;
}

static int should_hide_extension(const char* name) {
    if (!name) return 0;

    /* The spoofed GPU is a Turing RTX 2080 Ti.  Turing has no shader
       execution reordering (SER).  AmdVLK exposes the AMD EXT alias of
       NVIDIA's invocation-reorder extension, and Isaac trusts that
       capability even though the spoofed device cannot support it.  Hide it
       so the renderer selects the non-SER shader path. */
    if (strcmp(name, "VK_EXT_ray_tracing_invocation_reorder") == 0 ||
        strcmp(name, "VK_NV_ray_tracing_invocation_reorder") == 0) {
        return 1;
    }

    ghost_init_hide_ext();
    if (!g_HideExtBuf[0]) return 0;
    const char* p = g_HideExtBuf;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == ',' || *p == ';' || *p == '\r' || *p == '\n') p++;
        if (!*p) break;
        const char* start = p;
        while (*p && *p != ' ' && *p != '\t' && *p != ',' && *p != ';' && *p != '\r' && *p != '\n') p++;
        size_t len = (size_t)(p - start);
        if (len > 0 && strlen(name) == len && _strnicmp(name, start, len) == 0) return 1;
    }
    return 0;
}

/* VK_NV_win32_keyed_mutex and VK_KHR_win32_keyed_mutex are the same ABI
   (only the sType differs).  AMD exposes only the KHR name, so we enable the
   KHR extension at device create and rewrite the NV submit-time sType. */
static int g_KhrKeyedMutexEnabled = 0;
#define GHOST_VK_STYPE_KEYED_MUTEX_NV  1000058000
#define GHOST_VK_STYPE_KEYED_MUTEX_KHR 1000075000

static const struct { const char* name; uint32_t version; } g_InjectedExtensions[] = {
    { "VK_NV_glsl_shader",                1 },
    { "VK_NV_dedicated_allocation",       1 },
    { "VK_KHR_ray_tracing_pipeline",      1 },
    { "VK_KHR_acceleration_structure",     1 },
    { "VK_KHR_deferred_host_operations",   1 },
    { "VK_KHR_buffer_device_address",      1 },
    { "VK_NV_ray_tracing",                3 },
    { "VK_NV_mesh_shader",                1 },
    { "VK_NV_external_memory",            1 },
    { "VK_NV_external_memory_win32",      1 },
    { "VK_NV_external_memory_capabilities",1 },
    { "VK_NV_win32_keyed_mutex",          1 },
    { "VK_NV_cooperative_matrix",         1 },
    { "VK_NV_compute_shader_derivatives", 1 },
    { "VK_NV_fragment_shader_barycentric",1 },
    { "VK_NV_shader_image_footprint",     1 },
    { "VK_NV_shading_rate_image",         1 },
};
static const uint32_t g_NumInjected = sizeof(g_InjectedExtensions) / sizeof(g_InjectedExtensions[0]);

/* NEW SMART FILTER: Only block NVIDIA proprietary extensions. Let Khronos standards pass! */
static int should_filter_extension(const char* name) {
    if (strncmp(name, "VK_NV_", 6) != 0) return 0; // If it's not VK_NV_, it is safe. Don't block it.
    for (uint32_t i = 0; i < g_NumInjected; i++) {
        if (strcmp(name, g_InjectedExtensions[i].name) == 0) return 1;
    }
    return 0;
}

/* Query the real ICD for a device extension (used before substituting a KHR
   equivalent for an injected NV extension). */
static int real_device_has_extension(VkPhysicalDevice pd, const char* name) {
    VkInstance inst = get_instance_for_device(pd);
    PFN_vkGetInstanceProcAddr dispatch = get_dispatch(inst);
    if (!dispatch) return 1; /* cannot verify; let the driver decide */
    PFN_vkEnumerateDeviceExtensionProperties real_func =
        (PFN_vkEnumerateDeviceExtensionProperties)dispatch(inst, "vkEnumerateDeviceExtensionProperties");
    if (!real_func) return 1;

    uint32_t count = 0;
    if (real_func(pd, NULL, &count, NULL) != VK_SUCCESS || count == 0) return 0;
    VkExtensionProperties* list = (VkExtensionProperties*)HeapAlloc(
        GetProcessHeap(), HEAP_ZERO_MEMORY, count * sizeof(VkExtensionProperties));
    if (!list) return 1;
    int found = 0;
    if (real_func(pd, NULL, &count, list) == VK_SUCCESS) {
        for (uint32_t i = 0; i < count; i++) {
            if (strcmp(list[i].extensionName, name) == 0) { found = 1; break; }
        }
    }
    HeapFree(GetProcessHeap(), 0, list);
    return found;
}

VkResult WINAPI Hook_vkCreateDevice(VkPhysicalDevice pd, const VkDeviceCreateInfo* pCreateInfo, const void* pAllocator, VkDevice* pDevice) {
    _vk_trace("vkCreateDevice intercepted — filtering extensions");

    /* The loader's device chain link carries the next layer's GIPAs and must be
       advanced before calling down.  Do not read a device GIPA from the instance
       link; that field is pfnNextGetPhysicalDeviceProcAddr. */
    VkLayerDeviceCreateInfo* deviceCreateInfo = NULL;
    const VkBaseInStructure* header = (const VkBaseInStructure*)pCreateInfo->pNext;
    while (header) {
        if (header->sType == VK_STRUCTURE_TYPE_LOADER_DEVICE_CREATE_INFO) {
            VkLayerDeviceCreateInfo* temp = (VkLayerDeviceCreateInfo*)header;
            if (temp->function == 0 /* VK_LAYER_LINK_INFO */) {
                deviceCreateInfo = temp;
                break;
            }
        }
        header = (const VkBaseInStructure*)header->pNext;
    }

    PFN_vkGetInstanceProcAddr nextGIPA = g_NextGetInstanceProcAddr;
    if (deviceCreateInfo && deviceCreateInfo->u.pLayerInfo) {
        nextGIPA = deviceCreateInfo->u.pLayerInfo->pfnNextGetInstanceProcAddr;
        g_NextGetDeviceProcAddr = deviceCreateInfo->u.pLayerInfo->pfnNextGetDeviceProcAddr;
        deviceCreateInfo->u.pLayerInfo = deviceCreateInfo->u.pLayerInfo->pNext;
    }
    
    /* Build the extension list handed to the AMD ICD.  NVIDIA-only extensions
       are advertised to the application but replaced with their KHR
       equivalents here; the runtime shims (vkGetMemoryWin32HandleNV,
       NV export-info translation) keep the NV entry points working. */
    uint32_t origCount = pCreateInfo->enabledExtensionCount;
    const char** filtered = (const char**)HeapAlloc(GetProcessHeap(), 0,
        (origCount + 8) * sizeof(const char*));
    uint32_t filteredCount = 0;

    for (uint32_t i = 0; i < origCount; i++) {
        const char* name = pCreateInfo->ppEnabledExtensionNames[i];
        if (should_hide_extension(name)) {
            char tb[256];
            sprintf_s(tb, sizeof(tb), "HIDDEN extension: %s", name);
            _vk_trace(tb);
            continue;
        }

        const char* translated = name;
        const char* why = NULL;
        if (strcmp(name, "VK_NV_dedicated_allocation") == 0) {
            translated = "VK_KHR_dedicated_allocation";
            why = "NV dedicated allocation -> KHR";
        } else if (strcmp(name, "VK_NV_external_memory") == 0) {
            translated = "VK_KHR_external_memory";
            why = "NV external memory -> KHR";
        } else if (strcmp(name, "VK_NV_external_memory_win32") == 0) {
            translated = "VK_KHR_external_memory_win32";
            why = "NV external memory win32 -> KHR";
        } else if (strcmp(name, "VK_NV_external_memory_capabilities") == 0) {
            /* Instance-level extension; never valid on a device. */
            _vk_trace("DROPPED instance-only extension from device list: VK_NV_external_memory_capabilities");
            continue;
        } else if (strcmp(name, "VK_NV_win32_keyed_mutex") == 0) {
            /* Binary-identical KHR alias; AMD exposes only the KHR name.
               Enable KHR here and rewrite the submit-time sType below. */
            translated = "VK_KHR_win32_keyed_mutex";
            why = "NV win32 keyed mutex -> KHR";
        } else if (should_filter_extension(name)) {
            char tb[256];
            sprintf_s(tb, sizeof(tb), "FILTERED OUT extension: %s", name);
            _vk_trace(tb);
            continue;
        }

        /* Deduplicate: the application may have requested both the NV and the
           KHR form of the same capability. */
        int dup = 0;
        for (uint32_t j = 0; j < filteredCount; j++) {
            if (strcmp(filtered[j], translated) == 0) { dup = 1; break; }
        }
        if (dup) continue;

        if (translated != name && !real_device_has_extension(pd, translated)) {
            char tb[256];
            sprintf_s(tb, sizeof(tb), "CANNOT translate %s: driver lacks %s", name, translated);
            _vk_trace(tb);
            continue;
        }

        filtered[filteredCount++] = translated;
        if (why) {
            char tb[256];
            sprintf_s(tb, sizeof(tb), "TRANSLATED extension: %s -> %s", name, translated);
            _vk_trace(tb);
        }
    }

    for (uint32_t i = 0; i < filteredCount; i++) {
        char tb[256];
        sprintf_s(tb, sizeof(tb), "KEPT extension: %s", filtered[i]);
        _vk_trace(tb);
    }

    /* Record whether the KHR keyed-mutex alias made it into the device.
       vkQueueSubmit only rewrites the NV sType when the driver accepted it. */
    g_KhrKeyedMutexEnabled = 0;
    for (uint32_t i = 0; i < filteredCount; i++) {
        if (strcmp(filtered[i], "VK_KHR_win32_keyed_mutex") == 0) {
            g_KhrKeyedMutexEnabled = 1;
            break;
        }
    }
    _vk_trace(g_KhrKeyedMutexEnabled
        ? "vkCreateDevice: VK_KHR_win32_keyed_mutex ENABLED (NV alias translated)"
        : "vkCreateDevice: VK_KHR_win32_keyed_mutex NOT enabled");
    
    char tb[128];
    sprintf_s(tb, sizeof(tb), "Extensions: %u original -> %u after filtering", origCount, filteredCount);
    _vk_trace(tb);
    
    /* Create a modified copy of the create info */
    VkDeviceCreateInfo modifiedInfo = *pCreateInfo;
    modifiedInfo.enabledExtensionCount = filteredCount;
    modifiedInfo.ppEnabledExtensionNames = filtered;
    
    /* Strip ALL NVIDIA-specific pNext structures to prevent crashes on AMD hardware.
       NV extension sTypes use specific ranges. Strip anything that looks NV-specific. */
    if (modifiedInfo.pNext) {
        VkBaseOutStructure* head = (VkBaseOutStructure*)modifiedInfo.pNext;
        VkBaseOutStructure* prev = NULL;
        VkBaseOutStructure* curr = head;
        while (curr != NULL) {
            int strip = 0;
            /* VkDeviceDiagnosticsConfigCreateInfoNV = 1000300001 */
            if (curr->sType == 1000300001) strip = 1;
            /* VkPhysicalDeviceDiagnosticsConfigFeaturesNV = 1000300000 */
            if (curr->sType == 1000300000) strip = 1;
            /* VK_NV_device_diagnostic_checkpoints = 1000206000 */
            if (curr->sType == 1000206000) strip = 1;
            /* VK_NV_cuda_kernel_launch structures = 1000307000-1000307004 */
            if (curr->sType >= 1000307000 && curr->sType <= 1000307004) strip = 1;
            /* VK_NVX_binary_import = 1000210000-1000210001 */
            if (curr->sType >= 1000210000 && curr->sType <= 1000210001) strip = 1;
            /* VK_NV_optical_flow = 1000464000-1000464002 */
            if (curr->sType >= 1000464000 && curr->sType <= 1000464002) strip = 1;
            /* VK_NV/EXT_ray_tracing_invocation_reorder (SER) features/properties.
               The spoofed Turing GPU has no SER, so never pass these down. */
            if (curr->sType == 1000490000 || curr->sType == 1000490001) strip = 1;
            /* Generic: any pNext with sType > 1000000000 that references NV extensions
               We strip conservatively to avoid breaking valid extensions */
            
            if (strip) {
                char msg[256];
                sprintf_s(msg, sizeof(msg), "FILTERED OUT NV pNext sType=%d from device pNext chain!", curr->sType);
                _vk_trace(msg);
                if (prev) {
                    prev->pNext = curr->pNext;
                } else {
                    head = curr->pNext;
                    modifiedInfo.pNext = head;
                }
            } else {
                prev = curr;
            }
            curr = (VkBaseOutStructure*)curr->pNext;
        }
    }
    
    /* Call down the chain */
    PFN_vkCreateDevice real_func = NULL;
    VkInstance inst = get_instance_for_device(pd);
    if (!nextGIPA) nextGIPA = get_dispatch(inst);
    if (nextGIPA) {
        real_func = (PFN_vkCreateDevice)nextGIPA(inst, "vkCreateDevice");
    }

    
    VkResult res = -1;
    if (real_func) {
        res = real_func(pd, &modifiedInfo, pAllocator, pDevice);
        if (res == VK_SUCCESS) {
            _vk_trace("vkCreateDevice SUCCEEDED!");

            /* OpenRR's runtime imports the core vkGetBufferDeviceAddress and
               calls it through the loader trampoline, not through OptiScaler.
               If the ICD never filled that slot the trampoline jumps to NULL
               (RIP=0).  Record what the chain actually exposes so a failed
               run tells us whether the instance-version fix took effect. */
            if (ghost_opennr_rr_enabled() && pDevice != NULL && *pDevice != NULL &&
                g_NextGetDeviceProcAddr != NULL) {
                PFN_vkVoidFunction bda =
                    g_NextGetDeviceProcAddr(*pDevice, "vkGetBufferDeviceAddress");
                PFN_vkVoidFunction bdaKhr =
                    g_NextGetDeviceProcAddr(*pDevice, "vkGetBufferDeviceAddressKHR");
                char bdamsg[192];
                _snprintf_s(bdamsg, sizeof(bdamsg), _TRUNCATE,
                            "OpenRR preflight: vkGetBufferDeviceAddress=%p KHR=%p",
                            (void*)bda, (void*)bdaKhr);
                _vk_trace(bdamsg);
            }
        } else {
            _vk_trace_error("vkCreateDevice", res);
        }
    }
    
    HeapFree(GetProcessHeap(), 0, filtered);
    return res;
}

/* ===== Extension enumeration ===== */

static int ext_already_present(VkExtensionProperties* list, uint32_t count, const char* name) {
    for (uint32_t i = 0; i < count; i++) {
        if (strcmp(list[i].extensionName, name) == 0) return 1;
    }
    return 0;
}

VkResult WINAPI Hook_vkEnumerateDeviceExtensionProperties(
    VkPhysicalDevice pd, const char* pLayerName, uint32_t* pPropertyCount, VkExtensionProperties* pProperties)
{
    PFN_vkEnumerateDeviceExtensionProperties real_func = NULL;
    VkInstance inst = get_instance_for_device(pd);
    PFN_vkGetInstanceProcAddr dispatch = get_dispatch(inst);
    if (dispatch && inst) {
        real_func = (PFN_vkEnumerateDeviceExtensionProperties)dispatch(inst, "vkEnumerateDeviceExtensionProperties");
    }

    if (!real_func) return -1;

    uint32_t real_count = 0;
    VkResult res = real_func(pd, pLayerName, &real_count, NULL);
    _vk_trace_error("vkEnumerateDeviceExtensionProperties (count)", res);
    if (res != VK_SUCCESS && res != VK_INCOMPLETE) return res;

    VkExtensionProperties* real_list = (VkExtensionProperties*)HeapAlloc(
        GetProcessHeap(), HEAP_ZERO_MEMORY, (real_count ? real_count : 1) * sizeof(VkExtensionProperties));
    if (!real_list) return -1;

    res = real_func(pd, pLayerName, &real_count, real_list);
    _vk_trace_error("vkEnumerateDeviceExtensionProperties (list)", res);
    if (res != VK_SUCCESS && res != VK_INCOMPLETE) {
        HeapFree(GetProcessHeap(), 0, real_list);
        return res;
    }

    if (!pProperties) {
        uint32_t total_count = 0;
        for (uint32_t i = 0; i < real_count; i++) {
            if (!should_hide_extension(real_list[i].extensionName)) total_count++;
        }
        for (uint32_t i = 0; i < g_NumInjected; i++) {
            if (should_hide_extension(g_InjectedExtensions[i].name)) continue;
            if (!ext_already_present(real_list, real_count, g_InjectedExtensions[i].name)) total_count++;
        }
        HeapFree(GetProcessHeap(), 0, real_list);
        *pPropertyCount = total_count;
        return VK_SUCCESS;
    }

    uint32_t out_idx = 0;
    for (uint32_t i = 0; i < real_count; i++) {
        if (should_hide_extension(real_list[i].extensionName)) continue;
        if (out_idx >= *pPropertyCount) break;
        pProperties[out_idx++] = real_list[i];
    }

    for (uint32_t i = 0; i < g_NumInjected; i++) {
        if (should_hide_extension(g_InjectedExtensions[i].name)) continue;
        if (out_idx >= *pPropertyCount) break;
        if (!ext_already_present(real_list, real_count, g_InjectedExtensions[i].name)) {
            memset(&pProperties[out_idx], 0, sizeof(VkExtensionProperties));
            strncpy_s(pProperties[out_idx].extensionName, VK_MAX_EXTENSION_NAME_SIZE,
                      g_InjectedExtensions[i].name, _TRUNCATE);
            pProperties[out_idx].specVersion = g_InjectedExtensions[i].version;
            out_idx++;
        }
    }

    HeapFree(GetProcessHeap(), 0, real_list);
    *pPropertyCount = out_idx;
    return VK_SUCCESS;
}

extern "C" {
__declspec(dllexport) VkResult WINAPI vkCreateInstance(const void* pCreateInfo, const void* pAllocator, VkInstance* pInstance) {
    _vk_trace("PROXY vkCreateInstance called directly!");
    return Hook_vkCreateInstance(pCreateInfo, pAllocator, pInstance);
}

__declspec(dllexport) VkResult WINAPI vkEnumerateInstanceExtensionProperties(const char* pLayerName, uint32_t* pPropertyCount, VkExtensionProperties* pProperties) {
    char tb[256];
    sprintf_s(tb, sizeof(tb), "vkEnumerateInstanceExtensionProperties layer=%s countPtr=%p props=%p",
        pLayerName ? pLayerName : "(null)", (void*)pPropertyCount, (void*)pProperties);
    _vk_trace(tb);
    if (pLayerName && strcmp(pLayerName, "VK_LAYER_GHOST_SPOOF") != 0) {
        return VK_ERROR_LAYER_NOT_PRESENT;
    }
    
    if (pPropertyCount) *pPropertyCount = 1;
    if (pProperties) {
        memset(pProperties, 0, sizeof(VkExtensionProperties));
        strncpy_s(pProperties[0].extensionName, VK_MAX_EXTENSION_NAME_SIZE, "VK_NV_external_memory_capabilities", _TRUNCATE);
        pProperties[0].specVersion = 1;
    }
    return VK_SUCCESS;
}

__declspec(dllexport) VkResult WINAPI vkEnumerateInstanceLayerProperties(uint32_t* pPropertyCount, VkLayerProperties* pProperties) {
    if (pPropertyCount) *pPropertyCount = 1;
    if (pProperties) {
        memset(pProperties, 0, sizeof(VkLayerProperties));
        strncpy_s(pProperties[0].layerName, VK_MAX_EXTENSION_NAME_SIZE, "VK_LAYER_GHOST_SPOOF", _TRUNCATE);
        pProperties[0].specVersion = 1;
        pProperties[0].implementationVersion = 1;
        strncpy_s(pProperties[0].description, VK_MAX_DESCRIPTION_SIZE, "Ghost Vulkan ICD Spoofing Layer", _TRUNCATE);
    }
    return VK_SUCCESS;
}

__declspec(dllexport) VkResult WINAPI vkEnumerateInstanceVersion(uint32_t* pApiVersion) {
    if (pApiVersion) {
        *pApiVersion = (1 << 22) | (4 << 12) | 0; /* Vulkan 1.4.0 (Variant 0, Major 1, Minor 4, Patch 0) */
    }
    return VK_SUCCESS;
}

/* ================================================================ */
/* ADVANCED VULKAN TRACING — FULL LIFECYCLE HOOKS                    */
/*   Intercepts: Pipelines, Queues, Memory, Buffers, Images,         */
/*   RenderPasses, Framebuffers, ShaderModules, Samplers,            */
/*   DescriptorSets, CommandBuffers, Swapchain, Features, etc.       */
/* ================================================================ */

/* --- Function pointer typedefs --- */
typedef VkResult (WINAPI *PFN_vkCreateGraphicsPipelines)(VkDevice, VkPipelineCache, uint32_t, const void*, const void*, VkPipeline*);
typedef VkResult (WINAPI *PFN_vkCreateComputePipelines)(VkDevice, VkPipelineCache, uint32_t, const void*, const void*, VkPipeline*);
typedef VkResult (WINAPI *PFN_vkCreateRayTracingPipelinesKHR)(VkDevice, VkDeferredOperationKHR, VkPipelineCache, uint32_t, const void*, const void*, VkPipeline*);
typedef void     (WINAPI *PFN_vkGetDeviceQueue)(VkDevice, uint32_t, uint32_t, VkQueue*);
typedef VkResult (WINAPI *PFN_vkQueueSubmit)(VkQueue, uint32_t, const void*, VkFence);
typedef VkResult (WINAPI *PFN_vkQueuePresentKHR)(VkQueue, const void*);
typedef VkResult (WINAPI *PFN_vkQueueWaitIdle)(VkQueue);
typedef VkResult (WINAPI *PFN_vkDeviceWaitIdle)(VkDevice);
typedef VkResult (WINAPI *PFN_vkAllocateMemory)(VkDevice, const void*, const void*, VkDeviceMemory*);
typedef void     (WINAPI *PFN_vkFreeMemory)(VkDevice, VkDeviceMemory, const void*);
typedef VkResult (WINAPI *PFN_vkCreateBuffer)(VkDevice, const void*, const void*, VkBuffer*);
typedef void     (WINAPI *PFN_vkDestroyBuffer)(VkDevice, VkBuffer, const void*);
typedef VkResult (WINAPI *PFN_vkBindBufferMemory)(VkDevice, VkBuffer, VkDeviceMemory, uint64_t);
typedef VkResult (WINAPI *PFN_vkCreateImage)(VkDevice, const void*, const void*, VkImage*);
typedef VkResult (WINAPI *PFN_vkCreateImageView)(VkDevice, const void*, const void*, VkImageView*);
typedef VkResult (WINAPI *PFN_vkCreateFramebuffer)(VkDevice, const void*, const void*, VkFramebuffer*);
typedef VkResult (WINAPI *PFN_vkCreateRenderPass)(VkDevice, const void*, const void*, VkRenderPass*);
typedef VkResult (WINAPI *PFN_vkCreateRenderPass2)(VkDevice, const void*, const void*, VkRenderPass*);
typedef VkResult (WINAPI *PFN_vkCreateShaderModule)(VkDevice, const void*, const void*, VkShaderModule*);
typedef VkResult (WINAPI *PFN_vkCreateSampler)(VkDevice, const void*, const void*, VkSampler*);
typedef VkResult (WINAPI *PFN_vkCreateDescriptorSetLayout)(VkDevice, const void*, const void*, VkDescriptorSetLayout*);
typedef VkResult (WINAPI *PFN_vkCreateDescriptorPool)(VkDevice, const void*, const void*, VkDescriptorPool*);
typedef VkResult (WINAPI *PFN_vkAllocateDescriptorSets)(VkDevice, const void*, VkDescriptorSet*);
typedef void     (WINAPI *PFN_vkUpdateDescriptorSets)(VkDevice, uint32_t, const void*, uint32_t, const void*);
typedef VkResult (WINAPI *PFN_vkAllocateCommandBuffers)(VkDevice, const void*, VkCommandBuffer*);
typedef VkResult (WINAPI *PFN_vkBeginCommandBuffer)(VkCommandBuffer, const void*);
typedef VkResult (WINAPI *PFN_vkEndCommandBuffer)(VkCommandBuffer);
typedef void     (WINAPI *PFN_vkCmdBeginRenderPass)(VkCommandBuffer, const void*, int);
typedef void     (WINAPI *PFN_vkCmdEndRenderPass)(VkCommandBuffer);
typedef void     (WINAPI *PFN_vkCmdBindPipeline)(VkCommandBuffer, int, VkPipeline);
typedef void     (WINAPI *PFN_vkCmdDraw)(VkCommandBuffer, uint32_t, uint32_t, uint32_t, uint32_t);
typedef void     (WINAPI *PFN_vkCmdDrawIndexed)(VkCommandBuffer, uint32_t, uint32_t, uint32_t, int32_t, uint32_t);
typedef void     (WINAPI *PFN_vkCmdDispatch)(VkCommandBuffer, uint32_t, uint32_t, uint32_t);
typedef VkResult (WINAPI *PFN_vkCreatePipelineLayout)(VkDevice, const void*, const void*, VkPipelineLayout*);
typedef VkResult (WINAPI *PFN_vkCreateCommandPool)(VkDevice, const void*, const void*, VkCommandPool*);
typedef VkResult (WINAPI *PFN_vkCreateSwapchainKHR)(VkDevice, const void*, const void*, VkSwapchainKHR*);
typedef VkResult (WINAPI *PFN_vkCreateFence)(VkDevice, const void*, const void*, VkFence*);
typedef VkResult (WINAPI *PFN_vkCreateSemaphore)(VkDevice, const void*, const void*, VkSemaphore*);
typedef void     (WINAPI *PFN_vkGetPhysicalDeviceFeatures)(VkPhysicalDevice, void*);
typedef void     (WINAPI *PFN_vkGetPhysicalDeviceFeatures2)(VkPhysicalDevice, void*);
typedef void     (WINAPI *PFN_vkGetPhysicalDeviceQueueFamilyProperties)(VkPhysicalDevice, uint32_t*, void*);
typedef VkResult (WINAPI *PFN_vkQueueBindSparse)(VkQueue, uint32_t, const void*, VkFence);
typedef VkResult (WINAPI *PFN_vkCreateAccelerationStructureKHR)(VkDevice, const void*, const void*, uint64_t*);
typedef VkDeviceSize (WINAPI *PFN_vkGetRayTracingShaderGroupStackSizeKHR)(VkDevice, VkPipeline, uint32_t, uint32_t);
typedef void     (WINAPI *PFN_vkGetAccelerationStructureBuildSizesKHR)(VkDevice, uint32_t, const void*, const uint32_t*, void*);
typedef VkResult (WINAPI *PFN_vkBuildAccelerationStructuresKHR)(VkDevice, VkDeferredOperationKHR, uint32_t, const void*, const void*);
typedef void     (WINAPI *PFN_vkCmdBuildAccelerationStructuresKHR)(VkCommandBuffer, uint32_t, const void*, const void*);
typedef void     (WINAPI *PFN_vkCmdBuildAccelerationStructuresIndirectKHR)(VkCommandBuffer, uint32_t, const void*, const void*, const uint32_t*, const uint32_t* const*);
typedef void     (WINAPI *PFN_vkCmdTraceRaysKHR)(VkCommandBuffer, const void*, const void*, const void*, const void*, uint32_t, uint32_t, uint32_t);
typedef void     (WINAPI *PFN_vkCmdTraceRaysIndirectKHR)(VkCommandBuffer, const void*, const void*, const void*, const void*, uint64_t);

/* --- Real function pointers (lazy resolved) --- */
static PFN_vkCreateGraphicsPipelines       g_Real_vkCreateGraphicsPipelines = NULL;
static PFN_vkCreateComputePipelines        g_Real_vkCreateComputePipelines = NULL;
static PFN_vkCreateRayTracingPipelinesKHR  g_Real_vkCreateRayTracingPipelinesKHR = NULL;
static PFN_vkGetDeviceQueue                g_Real_vkGetDeviceQueue = NULL;
static PFN_vkQueueSubmit                   g_Real_vkQueueSubmit = NULL;
static PFN_vkQueuePresentKHR              g_Real_vkQueuePresentKHR = NULL;
static PFN_vkQueueWaitIdle                g_Real_vkQueueWaitIdle = NULL;
static PFN_vkDeviceWaitIdle               g_Real_vkDeviceWaitIdle = NULL;
static PFN_vkAllocateMemory               g_Real_vkAllocateMemory = NULL;
static PFN_vkFreeMemory                   g_Real_vkFreeMemory = NULL;
static PFN_vkCreateBuffer                 g_Real_vkCreateBuffer = NULL;
static PFN_vkBindBufferMemory             g_Real_vkBindBufferMemory = NULL;
static PFN_vkCreateImage                  g_Real_vkCreateImage = NULL;
static PFN_vkCreateImageView              g_Real_vkCreateImageView = NULL;
static PFN_vkCreateFramebuffer            g_Real_vkCreateFramebuffer = NULL;
static PFN_vkCreateRenderPass             g_Real_vkCreateRenderPass = NULL;
static PFN_vkCreateRenderPass2            g_Real_vkCreateRenderPass2 = NULL;
static PFN_vkCreateShaderModule           g_Real_vkCreateShaderModule = NULL;
static PFN_vkCreateSampler                g_Real_vkCreateSampler = NULL;
static PFN_vkCreateDescriptorSetLayout    g_Real_vkCreateDescriptorSetLayout = NULL;
static PFN_vkCreateDescriptorPool         g_Real_vkCreateDescriptorPool = NULL;
static PFN_vkAllocateDescriptorSets       g_Real_vkAllocateDescriptorSets = NULL;
static PFN_vkUpdateDescriptorSets         g_Real_vkUpdateDescriptorSets = NULL;
static PFN_vkAllocateCommandBuffers       g_Real_vkAllocateCommandBuffers = NULL;
static PFN_vkBeginCommandBuffer           g_Real_vkBeginCommandBuffer = NULL;
static PFN_vkEndCommandBuffer             g_Real_vkEndCommandBuffer = NULL;
static PFN_vkCmdBeginRenderPass           g_Real_vkCmdBeginRenderPass = NULL;
static PFN_vkCmdEndRenderPass             g_Real_vkCmdEndRenderPass = NULL;
static PFN_vkCmdBindPipeline              g_Real_vkCmdBindPipeline = NULL;
static PFN_vkCmdDraw                      g_Real_vkCmdDraw = NULL;
static PFN_vkCmdDrawIndexed               g_Real_vkCmdDrawIndexed = NULL;
static PFN_vkCmdDispatch                  g_Real_vkCmdDispatch = NULL;
static PFN_vkCreatePipelineLayout         g_Real_vkCreatePipelineLayout = NULL;
static PFN_vkCreateCommandPool            g_Real_vkCreateCommandPool = NULL;
static PFN_vkCreateSwapchainKHR           g_Real_vkCreateSwapchainKHR = NULL;
static PFN_vkCreateFence                  g_Real_vkCreateFence = NULL;
static PFN_vkCreateSemaphore              g_Real_vkCreateSemaphore = NULL;
static PFN_vkGetPhysicalDeviceFeatures    g_Real_vkGetPhysicalDeviceFeatures = NULL;
static PFN_vkGetPhysicalDeviceFeatures2   g_Real_vkGetPhysicalDeviceFeatures2 = NULL;
static PFN_vkGetPhysicalDeviceQueueFamilyProperties g_Real_vkGetPhysicalDeviceQueueFamilyProperties = NULL;
static PFN_vkQueueBindSparse                    g_Real_vkQueueBindSparse = NULL;
static PFN_vkCreateAccelerationStructureKHR     g_Real_vkCreateAccelerationStructureKHR = NULL;
static PFN_vkGetAccelerationStructureBuildSizesKHR g_Real_vkGetAccelerationStructureBuildSizesKHR = NULL;
static PFN_vkBuildAccelerationStructuresKHR     g_Real_vkBuildAccelerationStructuresKHR = NULL;
static PFN_vkCmdBuildAccelerationStructuresKHR  g_Real_vkCmdBuildAccelerationStructuresKHR = NULL;
static PFN_vkCmdBuildAccelerationStructuresIndirectKHR g_Real_vkCmdBuildAccelerationStructuresIndirectKHR = NULL;
static PFN_vkCmdTraceRaysKHR                    g_Real_vkCmdTraceRaysKHR = NULL;
static PFN_vkCmdTraceRaysIndirectKHR            g_Real_vkCmdTraceRaysIndirectKHR = NULL;

/* Stored device for device-proc resolution */
static VkDevice g_TracedDevice = NULL;

/* Helper: resolve a device-level function */
#define RESOLVE_DEVICE(name) \
    if (!g_Real_##name && g_NextGetDeviceProcAddr && g_TracedDevice) g_Real_##name = (PFN_##name)g_NextGetDeviceProcAddr(g_TracedDevice, #name);

/* Helper: resolve an instance-level function */
#define RESOLVE_INSTANCE(name, inst) \
    { PFN_vkGetInstanceProcAddr d = get_dispatch(inst); \
      if (d && inst) g_Real_##name = (PFN_##name)d(inst, #name); }

/* ===== RAY TRACING CREATE-INFO TRACE ===== */
typedef struct GhostRayTracingPipelineCreateInfoKHR {
    int         sType;
    const void* pNext;
    uint32_t    flags;
    uint32_t    stageCount;
    const void* pStages;
    uint32_t    groupCount;
    const void* pGroups;
    uint32_t    maxPipelineRayRecursionDepth;
    const void* pLibraryInfo;
    const void* pLibraryInterface;
    const void* pDynamicState;
    void*       layout;
    void*       basePipelineHandle;
    int32_t     basePipelineIndex;
} GhostRayTracingPipelineCreateInfoKHR;

typedef struct GhostPipelineLibraryCreateInfoKHR {
    int         sType;
    const void* pNext;
    uint32_t    libraryCount;
    const void* pLibraries;
} GhostPipelineLibraryCreateInfoKHR;

typedef struct GhostRayTracingPipelineInterfaceCreateInfoKHR {
    int         sType;
    const void* pNext;
    uint32_t    maxPipelineRayPayloadSize;
    uint32_t    maxPipelineRayHitAttributeSize;
} GhostRayTracingPipelineInterfaceCreateInfoKHR;

typedef struct GhostPipelineShaderStageCreateInfo {
    int         sType;
    const void* pNext;
    uint32_t    flags;
    uint32_t    stage;
    void*       module;
    const char* pName;
    const void* pSpecializationInfo;
} GhostPipelineShaderStageCreateInfo;

typedef struct GhostRayTracingShaderGroupCreateInfoKHR {
    int         sType;
    const void* pNext;
    uint32_t    type;
    uint32_t    generalShader;
    uint32_t    closestHitShader;
    uint32_t    anyHitShader;
    uint32_t    intersectionShader;
    const void* pShaderGroupCaptureReplayHandle;
} GhostRayTracingShaderGroupCreateInfoKHR;

/* ===== SPIR-V / RT DIAGNOSTIC HELPERS ===== */
typedef struct GhostShaderModuleCreateInfo {
    int         sType;
    const void* pNext;
    uint32_t    flags;
    size_t      codeSize;
    const uint32_t* pCode;
} GhostShaderModuleCreateInfo;

typedef struct GhostSpecializationInfo {
    uint32_t    mapEntryCount;
    const void* pMapEntries;
    size_t      dataSize;
    const void* pData;
} GhostSpecializationInfo;

static void ghost_log_pnext(const char* tag, const void* pNext) {
    const void* node = pNext;
    for (int i = 0; node && i < 8; ++i) {
        char b[160];
        sprintf_s(b, sizeof(b), "%s pNext[%d] sType=0x%X", tag, i, *(const uint32_t*)node);
        _vk_trace(b);
        node = ((const void* const*)node)[1];
    }
}

/* Detect ray-tracing shader modules by SPIR-V capability or entry-point model.
   CapabilityRayQueryKHR=4472, RayTracingKHR=4479, RayTracingNV=5340;
   RayGeneration..Callable execution models are 5313..5318. */
static int ghost_spv_is_raytracing(const uint32_t* code, size_t codeSize) {
    if (!code || codeSize < 20 || code[0] != 0x07230203u) return 0;
    size_t words = codeSize / 4;
    size_t i = 5;
    while (i < words) {
        uint32_t inst = code[i];
        uint32_t wc = inst >> 16;
        uint32_t op = inst & 0xFFFFu;
        if (wc == 0 || i + wc > words) break;
        if (op == 17 && wc >= 2) {
            uint32_t cap = code[i + 1];
            if (cap == 4472u || cap == 4479u || cap == 5340u) return 1;
        }
        if (op == 15 && wc >= 2) {
            uint32_t model = code[i + 1];
            if (model >= 5313u && model <= 5318u) return 1;
        }
        i += wc;
    }
    return 0;
}

/* Raw SPIR-V extension string check.  Used only as a diagnostic: if the SER
   capability strip worked, the renderer should never hand us a module that
   declares SPV_NV_shader_invocation_reorder. */
static int ghost_spv_has_extension(const uint32_t* code, size_t codeSize, const char* ext) {
    if (!code || !ext) return 0;
    size_t extLen = strlen(ext);
    if (extLen == 0 || codeSize < extLen) return 0;
    const char* bytes = (const char*)code;
    for (size_t i = 0; i + extLen <= codeSize; ++i) {
        if (memcmp(bytes + i, ext, extLen) == 0) return 1;
    }
    return 0;
}

static uint64_t ghost_fnv1a(const void* data, size_t len) {
    const unsigned char* p = (const unsigned char*)data;
    uint64_t h = 1469598103934665603ull;
    for (size_t i = 0; i < len; ++i) { h ^= p[i]; h *= 1099511628211ull; }
    return h;
}

typedef long GhostNTSTATUS;
typedef void* GhostBCryptAlgHandle;
typedef GhostNTSTATUS (WINAPI *GhostPfnBCryptOpenAlgorithmProvider)(GhostBCryptAlgHandle*, const wchar_t*, const wchar_t*, unsigned long);
typedef GhostNTSTATUS (WINAPI *GhostPfnBCryptHash)(GhostBCryptAlgHandle, unsigned char*, unsigned long, unsigned char*, unsigned long, unsigned char*, unsigned long);
typedef GhostNTSTATUS (WINAPI *GhostPfnBCryptCloseAlgorithmProvider)(GhostBCryptAlgHandle, unsigned long);

static int ghost_sha256_hex(const void* data, size_t len, char out[65]) {
    unsigned char digest[32];
    memset(digest, 0, sizeof(digest));
    static int tried = 0;
    static GhostPfnBCryptOpenAlgorithmProvider pOpen = NULL;
    static GhostPfnBCryptHash pHash = NULL;
    static GhostPfnBCryptCloseAlgorithmProvider pClose = NULL;
    if (!tried) {
        tried = 1;
        HMODULE bcrypt = LoadLibraryA("bcrypt.dll");
        if (bcrypt) {
            pOpen = (GhostPfnBCryptOpenAlgorithmProvider)GetProcAddress(bcrypt, "BCryptOpenAlgorithmProvider");
            pHash = (GhostPfnBCryptHash)GetProcAddress(bcrypt, "BCryptHash");
            pClose = (GhostPfnBCryptCloseAlgorithmProvider)GetProcAddress(bcrypt, "BCryptCloseAlgorithmProvider");
        }
    }
    int ok = 0;
    if (pOpen && pHash && pClose) {
        GhostBCryptAlgHandle alg = NULL;
        if (pOpen(&alg, L"SHA256", NULL, 0) == 0) {
            if (pHash(alg, NULL, 0, (unsigned char*)data, (unsigned long)len, digest, 32) == 0) ok = 1;
            pClose(alg, 0);
        }
    }
    for (int i = 0; i < 32; ++i) sprintf_s(out + i * 2, 3, "%02x", digest[i]);
    out[64] = 0;
    return ok;
}

static void ghost_dump_rt_spv(void* module, const uint32_t* code, size_t codeSize, const char* sha) {
    char enabled[16] = {0};
    if (GetEnvironmentVariableA("GHOST_DUMP_SPV", enabled, sizeof(enabled)) == 0) return;
    if (enabled[0] == '0' || enabled[0] == 0) return;
    char dir[MAX_PATH] = {0};
    if (GetEnvironmentVariableA("GHOST_SPV_DIR", dir, sizeof(dir)) == 0) {
        strcpy_s(dir, sizeof(dir), "C:\\Users\\Public\\ghost_spv");
    }
    CreateDirectoryA(dir, NULL);
    char path[MAX_PATH];
    sprintf_s(path, sizeof(path), "%s\\spv_%lu_%p_%llu_%s.spv", dir,
        (unsigned long)GetCurrentProcessId(), module,
        (unsigned long long)codeSize, sha);
    FILE* f = NULL;
    if (fopen_s(&f, path, "wb") == 0 && f) {
        fwrite(code, 1, codeSize, f);
        fclose(f);
        char msg[MAX_PATH + 64];
        sprintf_s(msg, sizeof(msg), "SPV_RT_DUMP %s", path);
        _vk_trace(msg);
    }
}

/* ===== SPIR-V CONSTANT-ARRAY MERGE =====
   Generated RT shaders (notably the procedural-intersection shader linked into
   Kit's main RT pipeline) can contain many Function-scope local arrays that are
   initialized with the exact same constant composite and only read through
   OpAccessChain.  LLPC allocates all copies on the per-thread stack; AMDVLK/PAL
   then pins a scratch ring sized from that worst-case stack for every wave slot
   on the GPU.  Redirecting all such arrays to one shared array is
   semantics-preserving: every redirected OpStore writes the same constant value,
   and every read still sees the value written by its paired original store. */
struct GhostSpvInstInfo {
    uint32_t op;
    uint32_t off;
    uint32_t wc;
};

static bool ghost_spv_inst_mentions(const uint32_t* code, const GhostSpvInstInfo& in, uint32_t id) {
    const uint32_t* w = code + in.off;
    uint32_t wc = in.wc;
    uint32_t op = in.op;
    if (op == 5) { return wc >= 2 && w[1] == id; } /* OpName */
    if (op == 15) { /* OpEntryPoint: skip literal name, scan interface ids */
        if (wc < 4) return false;
        const unsigned char* s = (const unsigned char*)(w + 3);
        size_t maxb = (size_t)(wc - 3) * 4;
        size_t len = 0;
        while (len < maxb && s[len] != 0) len++;
        if (len >= maxb) return false;
        uint32_t start = 3 + (uint32_t)((len + 1 + 3) / 4);
        for (uint32_t k = start; k < wc; ++k) { if (w[k] == id) return true; }
        return false;
    }
    /* literal-bearing instructions whose literal words must not be confused with ids */
    if (op == 3 || op == 4 || op == 6 || op == 7 || op == 8 || op == 10 || op == 11 || op == 16 || op == 17) return false;
    if (op == 251) { return wc >= 2 && w[1] == id; } /* OpSwitch selector only */
    if (op == 43 || op == 50 || op == 71 || op == 72) { return wc >= 2 && w[1] == id; } /* constant type / decoration target */
    if (op == 79) { return wc >= 4 && (w[3] == id || (wc >= 5 && w[4] == id)); } /* OpVectorShuffle */
    if (op == 81) { return wc >= 4 && w[3] == id; } /* OpCompositeExtract */
    if (op == 82) { return wc >= 5 && (w[3] == id || w[4] == id); } /* OpCompositeInsert */
    for (uint32_t k = 1; k < wc; ++k) { if (w[k] == id) return true; }
    return false;
}

static bool ghost_spv_eval_const_u32(const uint32_t* code,
                                     const std::vector<int>& idInst,
                                     const std::vector<GhostSpvInstInfo>& insts,
                                     const std::vector<unsigned char>& isInt32,
                                     uint32_t id, std::vector<uint32_t>& out, int depth) {
    if (depth > 64 || out.size() > 65536) return false;
    if (id >= idInst.size()) return false;
    int idx = idInst[id];
    if (idx < 0) return false;
    const GhostSpvInstInfo& in = insts[(size_t)idx];
    const uint32_t* w = code + in.off;
    if (in.op == 43) { /* OpConstant */
        if (in.wc < 4 || w[1] >= isInt32.size() || !isInt32[w[1]]) return false;
        out.push_back(w[3]);
        return true;
    }
    if (in.op == 44 || in.op == 80) { /* OpConstantComposite / OpCompositeConstruct */
        if (in.wc < 3) return false;
        for (uint32_t k = 3; k < in.wc; ++k) {
            if (!ghost_spv_eval_const_u32(code, idInst, insts, isInt32, w[k], out, depth + 1)) return false;
        }
        return true;
    }
    if (in.op == 83) { /* OpCopyObject */
        if (in.wc < 4) return false;
        return ghost_spv_eval_const_u32(code, idInst, insts, isInt32, w[3], out, depth + 1);
    }
    return false;
}

static int ghost_spv_merge_const_array_copies(const uint32_t* code, size_t codeSize,
                                              uint32_t** outCode, size_t* outCodeSize,
                                              uint32_t* outArrays, uint32_t* outTableBytes) {
    if (!outCode || !outCodeSize) return 0;
    *outCode = NULL;
    *outCodeSize = 0;
    if (!code || codeSize < 65536 || (codeSize & 3u) || code[0] != 0x07230203u) return 0;
    size_t nwords = codeSize / 4;
    uint32_t bound = code[3];
    if (bound < 16 || bound > (1u << 22) || (size_t)bound > nwords * 4 + 1024) return 0;
    std::vector<GhostSpvInstInfo> insts;
    insts.reserve(nwords / 6 + 16);
    int isecEntry = 0;
    size_t i = 5;
    while (i < nwords) {
        uint32_t inst = code[i];
        uint32_t wc = inst >> 16;
        uint32_t op = inst & 0xFFFFu;
        if (wc == 0 || i + wc > nwords) return 0;
        if (op == 15 && wc >= 3 && code[i + 1] == 5314u) isecEntry = 1; /* IntersectionKHR */
        GhostSpvInstInfo rec;
        rec.op = op; rec.off = (uint32_t)i; rec.wc = wc;
        insts.push_back(rec);
        i += wc;
    }
    if (!isecEntry) return 0;

    std::vector<int> idInst(bound, -1);
    std::vector<unsigned char> isInt32(bound, 0), isArray(bound, 0), isStruct(bound, 0);
    std::vector<unsigned char> structAllInt32(bound, 0), isConst(bound, 0);
    std::vector<uint32_t> arrElem(bound, 0), arrLenId(bound, 0), ptrStorage(bound, 0), ptrPointee(bound, 0);
    std::vector<uint32_t> constVal(bound, 0), structMembers(bound, 0);

    for (size_t k = 0; k < insts.size(); ++k) {
        const GhostSpvInstInfo& in = insts[k];
        const uint32_t* w = code + in.off;
        if (in.op == 21 || in.op == 28 || in.op == 30 || in.op == 32) { /* OpType* result id in word 1 */
            if (in.wc >= 2 && w[1] < bound) idInst[w[1]] = (int)k;
        } else if (in.op == 43 || in.op == 44 || in.op == 61 || in.op == 65 || in.op == 66 || in.op == 67 || in.op == 80 || in.op == 83) {
            if (in.wc >= 3 && w[2] < bound) idInst[w[2]] = (int)k;
        }
    }
    for (size_t k = 0; k < insts.size(); ++k) {
        const GhostSpvInstInfo& in = insts[k];
        const uint32_t* w = code + in.off;
        if (in.op == 21) { /* OpTypeInt */
            if (in.wc >= 4 && w[1] < bound && w[2] == 32) isInt32[w[1]] = 1;
        } else if (in.op == 32) { /* OpTypePointer */
            if (in.wc >= 4 && w[1] < bound) { ptrStorage[w[1]] = w[2]; ptrPointee[w[1]] = w[3]; }
        } else if (in.op == 28) { /* OpTypeArray */
            if (in.wc >= 4 && w[1] < bound) { isArray[w[1]] = 1; arrElem[w[1]] = w[2]; arrLenId[w[1]] = w[3]; }
        } else if (in.op == 30) { /* OpTypeStruct */
            if (in.wc >= 3 && w[1] < bound) { isStruct[w[1]] = 1; structMembers[w[1]] = in.wc - 2; }
        }
    }
    for (size_t k = 0; k < insts.size(); ++k) {
        const GhostSpvInstInfo& in = insts[k];
        const uint32_t* w = code + in.off;
        if (in.op == 30 && in.wc >= 3 && w[1] < bound) {
            int ok = 1;
            for (uint32_t m = 2; m < in.wc; ++m) {
                if (w[m] >= bound || !isInt32[w[m]]) { ok = 0; break; }
            }
            structAllInt32[w[1]] = (unsigned char)ok;
        }
    }
    for (size_t k = 0; k < insts.size(); ++k) {
        const GhostSpvInstInfo& in = insts[k];
        const uint32_t* w = code + in.off;
        if (in.op == 43 && in.wc >= 4 && w[2] < bound && w[1] < bound && isInt32[w[1]]) {
            isConst[w[2]] = 1;
            constVal[w[2]] = w[3];
        }
    }

    struct GhostMergeCand { uint32_t varId; uint32_t arrType; uint32_t len; uint32_t members; };
    std::vector<GhostMergeCand> allCands;
    for (size_t k = 0; k < insts.size(); ++k) {
        const GhostSpvInstInfo& in = insts[k];
        const uint32_t* w = code + in.off;
        if (in.op != 59 || in.wc < 4) continue; /* OpVariable */
        if (w[3] != 7) continue; /* Function storage class */
        uint32_t ptrType = w[1], varId = w[2];
        if (ptrType >= bound || varId >= bound) continue;
        if (ptrStorage[ptrType] != 7) continue;
        uint32_t arrType = ptrPointee[ptrType];
        if (arrType >= bound || !isArray[arrType]) continue;
        uint32_t elem = arrElem[arrType];
        if (elem >= bound || !isStruct[elem] || !structAllInt32[elem]) continue;
        uint32_t lenId = arrLenId[arrType];
        if (lenId >= bound || !isConst[lenId]) continue;
        uint32_t len = constVal[lenId];
        uint32_t members = structMembers[elem];
        if (len == 0 || len > 128 || members == 0 || members > 128) continue;
        if ((uint64_t)len * (uint64_t)members > 65536ull) continue;
        GhostMergeCand c;
        c.varId = varId; c.arrType = arrType; c.len = len; c.members = members;
        allCands.push_back(c);
    }
    if (allCands.size() < 4) return 0;
    uint32_t bestType = 0;
    size_t bestCount = 0;
    for (size_t a = 0; a < allCands.size(); ++a) {
        size_t cnt = 0;
        for (size_t b = 0; b < allCands.size(); ++b) { if (allCands[b].arrType == allCands[a].arrType) cnt++; }
        if (cnt > bestCount) { bestCount = cnt; bestType = allCands[a].arrType; }
    }
    std::vector<GhostMergeCand> cands;
    for (size_t a = 0; a < allCands.size(); ++a) { if (allCands[a].arrType == bestType) cands.push_back(allCands[a]); }
    if (cands.size() < 4) return 0;
    uint32_t len = cands[0].len;
    uint32_t members = cands[0].members;
    uint64_t tableBytes64 = (uint64_t)len * (uint64_t)members * 4ull;
    if (tableBytes64 < 1024ull || tableBytes64 * (uint64_t)cands.size() < 16384ull) return 0;

    std::vector<uint32_t> firstTable;
    std::vector<uint32_t> candIds;
    for (size_t ci = 0; ci < cands.size(); ++ci) {
        const GhostMergeCand& v = cands[ci];
        uint32_t initObj = 0;
        int initCount = 0;
        int bad = 0;
        std::vector<uint32_t> acIds;
        for (size_t k = 0; k < insts.size() && !bad; ++k) {
            const GhostSpvInstInfo& in = insts[k];
            const uint32_t* w = code + in.off;
            if (in.op == 59) continue;
            if (!ghost_spv_inst_mentions(code, in, v.varId)) continue;
            if (in.op == 5) continue; /* OpName: dropped with the variable if not kept */
            if (in.op == 62 && in.wc >= 3 && w[1] == v.varId && w[2] != v.varId) {
                initObj = w[2];
                initCount++;
                continue;
            }
            if ((in.op == 65 || in.op == 66) && in.wc >= 4 && w[3] == v.varId) {
                acIds.push_back(w[2]);
                continue;
            }
            bad = 1;
        }
        if (bad || initCount != 1 || initObj >= bound) return 0;
        for (size_t ai = 0; ai < acIds.size(); ++ai) {
            uint32_t acid = acIds[ai];
            if (acid >= bound) return 0;
            int aidx = idInst[acid];
            if (aidx < 0) return 0;
            const GhostSpvInstInfo& ain = insts[(size_t)aidx];
            const uint32_t* aw = code + ain.off;
            if ((ain.op != 65 && ain.op != 66) || ain.wc < 4) return 0;
            uint32_t acPtrType = aw[1];
            if (acPtrType >= bound || ptrStorage[acPtrType] != 7) return 0;
            uint32_t acPointee = ptrPointee[acPtrType];
            if (acPointee >= bound || !isInt32[acPointee]) return 0;
            for (size_t k = 0; k < insts.size(); ++k) {
                const GhostSpvInstInfo& in = insts[k];
                const uint32_t* w = code + in.off;
                if (in.off == ain.off && in.op == ain.op) continue;
                if (!ghost_spv_inst_mentions(code, in, acid)) continue;
                if (in.op == 5) continue; /* OpName on access-chain result */
                if (in.op == 61 && in.wc >= 4 && w[3] == acid) continue; /* OpLoad(ptr) only */
                return 0;
            }
        }
        int oi = idInst[initObj];
        if (oi < 0) return 0;
        const GhostSpvInstInfo& oin = insts[(size_t)oi];
        const uint32_t* ow = code + oin.off;
        if (oin.wc < 3 || ow[1] != v.arrType) return 0;
        std::vector<uint32_t> table;
        table.reserve((size_t)len * (size_t)members);
        if (!ghost_spv_eval_const_u32(code, idInst, insts, isInt32, initObj, table, 0)) return 0;
        if (table.size() != (size_t)len * (size_t)members) return 0;
        if (firstTable.empty()) firstTable = table;
        else if (table != firstTable) return 0;
        candIds.push_back(v.varId);
    }

    uint32_t keepId = candIds[0];
    std::vector<uint32_t> out;
    out.reserve(nwords);
    for (int h = 0; h < 5; ++h) out.push_back(code[h]);
    for (size_t k = 0; k < insts.size(); ++k) {
        const GhostSpvInstInfo& in = insts[k];
        const uint32_t* w = code + in.off;
        if (in.op == 5 && in.wc >= 2) {
            int drop = 0;
            for (size_t ci = 1; ci < candIds.size(); ++ci) { if (w[1] == candIds[ci]) { drop = 1; break; } }
            if (drop) continue;
        }
        if (in.op == 59 && in.wc >= 4) {
            int drop = 0;
            for (size_t ci = 1; ci < candIds.size(); ++ci) { if (w[2] == candIds[ci]) { drop = 1; break; } }
            if (drop) continue;
        }
        if (in.op == 62 && in.wc >= 3) {
            int hit = 0;
            for (size_t ci = 0; ci < candIds.size(); ++ci) { if (w[1] == candIds[ci]) { hit = 1; break; } }
            if (hit) {
                out.push_back(w[0]);
                out.push_back(keepId);
                for (uint32_t t = 2; t < in.wc; ++t) out.push_back(w[t]);
                continue;
            }
        }
        if ((in.op == 65 || in.op == 66) && in.wc >= 4) {
            int hit = 0;
            for (size_t ci = 0; ci < candIds.size(); ++ci) { if (w[3] == candIds[ci]) { hit = 1; break; } }
            if (hit) {
                out.push_back(w[0]);
                out.push_back(w[1]);
                out.push_back(w[2]);
                out.push_back(keepId);
                for (uint32_t t = 4; t < in.wc; ++t) out.push_back(w[t]);
                continue;
            }
        }
        for (uint32_t t = 0; t < in.wc; ++t) out.push_back(w[t]);
    }
    uint32_t* buf = (uint32_t*)malloc(out.size() * sizeof(uint32_t));
    if (!buf) return 0;
    memcpy(buf, out.data(), out.size() * sizeof(uint32_t));
    *outCode = buf;
    *outCodeSize = out.size() * sizeof(uint32_t);
    if (outArrays) *outArrays = (uint32_t)cands.size();
    if (outTableBytes) *outTableBytes = (uint32_t)tableBytes64;
    return 1;
}

/* ===== PIPELINE HOOKS ===== */
VkResult WINAPI Hook_vkCreateGraphicsPipelines(VkDevice device, VkPipelineCache pc, uint32_t count, const void* infos, const void* alloc, VkPipeline* out) {
    uint64_t t0 = ghost_vk_now_ms();
    char b[128]; sprintf_s(b,sizeof(b),"vkCreateGraphicsPipelines: %u pipeline(s), cache=%p",count,pc); _vk_trace(b);
    g_TracedDevice = device; RESOLVE_DEVICE(vkCreateGraphicsPipelines);
    if (g_Real_vkCreateGraphicsPipelines) {
        VkResult r = g_Real_vkCreateGraphicsPipelines(device,pc,count,infos,alloc,out);
        _vk_trace_error("vkCreateGraphicsPipelines",r);
        uint64_t live = 0; size_t cnt = 0; ghost_vk_live_snapshot(&live, &cnt);
        ghost_vk_mem_probe("EVT vkCreateGraphicsPipelines count=%u rc=%d ms=%llu liveBytes=%llu liveCount=%llu",
            count, r, (unsigned long long)(ghost_vk_now_ms() - t0), (unsigned long long)live, (unsigned long long)cnt);
        return r;
    }
    return -1;
}
VkResult WINAPI Hook_vkCreateComputePipelines(VkDevice device, VkPipelineCache pc, uint32_t count, const void* infos, const void* alloc, VkPipeline* out) {
    uint64_t t0 = ghost_vk_now_ms();
    char b[128]; sprintf_s(b,sizeof(b),"vkCreateComputePipelines: %u pipeline(s)",count); _vk_trace(b);
    g_TracedDevice = device; RESOLVE_DEVICE(vkCreateComputePipelines);
    if (g_Real_vkCreateComputePipelines) {
        VkResult r = g_Real_vkCreateComputePipelines(device,pc,count,infos,alloc,out);
        _vk_trace_error("vkCreateComputePipelines",r);
        uint64_t live = 0; size_t cnt = 0; ghost_vk_live_snapshot(&live, &cnt);
        ghost_vk_mem_probe("EVT vkCreateComputePipelines count=%u rc=%d ms=%llu liveBytes=%llu liveCount=%llu",
            count, r, (unsigned long long)(ghost_vk_now_ms() - t0), (unsigned long long)live, (unsigned long long)cnt);
        return r;
    }
    return -1;
}
/* ===== RT PIPELINE STACK PROBE =====
   Ray tracing pipeline libraries created by Kit are linked by a final pipeline.
   AMDVLK computes a worst-case per-thread stack for that final pipeline and PAL
   reserves a scratch ring for every wave slot on the GPU.  Record per-library
   and per-linked-group stack sizes from the driver to see which shaders drive
   the reservation. */
#define GHOST_RT_STACK_TRACK_MAX 1024
struct GhostRtPipelineTrack {
    VkPipeline pipeline;
    uint32_t   groupCount;
    uint32_t   stageMask;
    uint32_t   firstGroupType;
};
static GhostRtPipelineTrack g_GhostRtPipelines[GHOST_RT_STACK_TRACK_MAX];
static int g_GhostRtPipelineTrackCount = 0;
static std::mutex g_GhostRtTrackMutex;
static int g_GhostRtStackLogCount = 0;

static uint32_t ghost_rt_stage_mask(const GhostRayTracingPipelineCreateInfoKHR* ci) {
    uint32_t mask = 0;
    if (!ci || !ci->pStages) return 0;
    const GhostPipelineShaderStageCreateInfo* st = (const GhostPipelineShaderStageCreateInfo*)ci->pStages;
    for (uint32_t s = 0; s < ci->stageCount && s < 16; ++s) mask |= st[s].stage;
    return mask;
}

static uint32_t ghost_rt_first_group_type(const GhostRayTracingPipelineCreateInfoKHR* ci) {
    if (!ci || !ci->pGroups || ci->groupCount == 0) return 0;
    const GhostRayTracingShaderGroupCreateInfoKHR* gr = (const GhostRayTracingShaderGroupCreateInfoKHR*)ci->pGroups;
    return gr[0].type;
}

static void ghost_rt_track_add(VkPipeline pipeline, uint32_t groupCount, uint32_t stageMask, uint32_t groupType) {
    if (!pipeline) return;
    std::lock_guard<std::mutex> lock(g_GhostRtTrackMutex);
    for (int i = 0; i < g_GhostRtPipelineTrackCount; ++i) {
        if (g_GhostRtPipelines[i].pipeline == pipeline) {
            g_GhostRtPipelines[i].groupCount = groupCount;
            g_GhostRtPipelines[i].stageMask = stageMask;
            g_GhostRtPipelines[i].firstGroupType = groupType;
            return;
        }
    }
    if (g_GhostRtPipelineTrackCount < GHOST_RT_STACK_TRACK_MAX) {
        GhostRtPipelineTrack* t = &g_GhostRtPipelines[g_GhostRtPipelineTrackCount++];
        t->pipeline = pipeline;
        t->groupCount = groupCount;
        t->stageMask = stageMask;
        t->firstGroupType = groupType;
    }
}

static bool ghost_rt_track_find(VkPipeline pipeline, GhostRtPipelineTrack* out) {
    if (!pipeline || !out) return false;
    std::lock_guard<std::mutex> lock(g_GhostRtTrackMutex);
    for (int i = 0; i < g_GhostRtPipelineTrackCount; ++i) {
        if (g_GhostRtPipelines[i].pipeline == pipeline) {
            *out = g_GhostRtPipelines[i];
            return true;
        }
    }
    return false;
}

#define GHOST_SPV_INFO_MAX 2048
struct GhostSpvModuleInfo {
    VkShaderModule module;
    uint64_t       size;
    char           sha[65];
};
static GhostSpvModuleInfo g_GhostSpvInfos[GHOST_SPV_INFO_MAX];
static int g_GhostSpvInfoCount = 0;
static std::mutex g_GhostSpvInfoMutex;

static void ghost_spv_info_add(VkShaderModule module, uint64_t size, const char* sha) {
    if (!module) return;
    std::lock_guard<std::mutex> lock(g_GhostSpvInfoMutex);
    for (int i = 0; i < g_GhostSpvInfoCount; ++i) {
        if (g_GhostSpvInfos[i].module == module) {
            g_GhostSpvInfos[i].size = size;
            strcpy_s(g_GhostSpvInfos[i].sha, sizeof(g_GhostSpvInfos[i].sha), sha ? sha : "?");
            return;
        }
    }
    if (g_GhostSpvInfoCount < GHOST_SPV_INFO_MAX) {
        GhostSpvModuleInfo* e = &g_GhostSpvInfos[g_GhostSpvInfoCount++];
        e->module = module;
        e->size = size;
        strcpy_s(e->sha, sizeof(e->sha), sha ? sha : "?");
    }
}

static bool ghost_spv_info_find(VkShaderModule module, uint64_t* size, char sha[65]) {
    if (!module || !size || !sha) return false;
    std::lock_guard<std::mutex> lock(g_GhostSpvInfoMutex);
    for (int i = 0; i < g_GhostSpvInfoCount; ++i) {
        if (g_GhostSpvInfos[i].module == module) {
            *size = g_GhostSpvInfos[i].size;
            strcpy_s(sha, 65, g_GhostSpvInfos[i].sha);
            return true;
        }
    }
    return false;
}

static PFN_vkGetRayTracingShaderGroupStackSizeKHR ghost_get_rt_stack_size_fn(VkDevice device) {
    static PFN_vkGetRayTracingShaderGroupStackSizeKHR fn = NULL;
    static int tried = 0;
    if (!tried) {
        tried = 1;
        if (g_NextGetDeviceProcAddr && device) {
            fn = (PFN_vkGetRayTracingShaderGroupStackSizeKHR)g_NextGetDeviceProcAddr(device, "vkGetRayTracingShaderGroupStackSizeKHR");
        }
        char b[128];
        sprintf_s(b, sizeof(b), "RTSTACK query fn=%p", (void*)fn);
        _vk_trace(b);
    }
    return fn;
}

static void ghost_rt_log_group_stack(VkDevice device, PFN_vkGetRayTracingShaderGroupStackSizeKHR fn,
                                     VkPipeline pipeline, uint32_t group, uint32_t stageMask, uint32_t groupType,
                                     uint64_t* outGeneral, uint64_t* outClosest, uint64_t* outAny, uint64_t* outIntersection) {
    uint64_t gen = 0, chit = 0, any = 0, isect = 0;
    if (fn && pipeline) {
        gen = fn(device, pipeline, group, 0);   /* GENERAL */
        chit = fn(device, pipeline, group, 1);  /* CLOSEST_HIT */
        any = fn(device, pipeline, group, 2);   /* ANY_HIT */
        isect = fn(device, pipeline, group, 3); /* INTERSECTION */
    }
    (void)stageMask; (void)groupType;
    if (outGeneral) *outGeneral = gen;
    if (outClosest) *outClosest = chit;
    if (outAny) *outAny = any;
    if (outIntersection) *outIntersection = isect;
}

/* No global serialization here: AmdVLK already serializes whatever it needs
   internally, and a process-wide lock made every RT pipeline wait for the
   previous one.  A cold hit-group compile can take minutes, so serializing
   those creates stalls scene loading and freezes the viewport. */
VkResult WINAPI Hook_vkCreateRayTracingPipelinesKHR(VkDevice device, VkDeferredOperationKHR def, VkPipelineCache pc, uint32_t count, const void* infos, const void* alloc, VkPipeline* out) {
    uint64_t t0 = ghost_vk_now_ms();
    char b[192]; sprintf_s(b,sizeof(b),"vkCreateRayTracingPipelinesKHR: %u pipeline(s), cache=%p deferred=%p",count,pc,def); _vk_trace(b);
    if (infos) {
        const GhostRayTracingPipelineCreateInfoKHR* ci = (const GhostRayTracingPipelineCreateInfoKHR*)infos;
        for (uint32_t i = 0; i < count; ++i) {
            char lb[1024];
            sprintf_s(lb, sizeof(lb),
                "RT[%u] sType=0x%X pNext=%p flags=0x%X stageCount=%u pStages=%p groupCount=%u pGroups=%p maxRec=%u pLibraryInfo=%p pLibraryInterface=%p pDynamicState=%p layout=%p basePipelineHandle=%p basePipelineIndex=%d",
                i, (unsigned)ci[i].sType, ci[i].pNext, (unsigned)ci[i].flags, ci[i].stageCount, ci[i].pStages,
                ci[i].groupCount, ci[i].pGroups, ci[i].maxPipelineRayRecursionDepth,
                ci[i].pLibraryInfo, ci[i].pLibraryInterface, ci[i].pDynamicState,
                ci[i].layout, ci[i].basePipelineHandle, ci[i].basePipelineIndex);
            _vk_trace(lb);
            ghost_log_pnext("RT", ci[i].pNext);
            if (ci[i].pLibraryInfo) {
                const GhostPipelineLibraryCreateInfoKHR* lib = (const GhostPipelineLibraryCreateInfoKHR*)ci[i].pLibraryInfo;
                sprintf_s(lb, sizeof(lb), "RT[%u] libraryInfo sType=0x%X pNext=%p libraryCount=%u pLibraries=%p",
                    i, (unsigned)lib->sType, lib->pNext, lib->libraryCount, lib->pLibraries);
                _vk_trace(lb);
                if (lib->pLibraries) {
                    const void* const* libs = (const void* const*)lib->pLibraries;
                    for (uint32_t l = 0; l < lib->libraryCount && l < 8; ++l) {
                        sprintf_s(lb, sizeof(lb), "RT[%u] library[%u]=%p", i, l, libs[l]);
                        _vk_trace(lb);
                    }
                }
            }
            if (ci[i].pLibraryInterface) {
                const GhostRayTracingPipelineInterfaceCreateInfoKHR* iface = (const GhostRayTracingPipelineInterfaceCreateInfoKHR*)ci[i].pLibraryInterface;
                sprintf_s(lb, sizeof(lb), "RT[%u] libraryInterface sType=0x%X pNext=%p maxPipelineRayPayloadSize=%u maxPipelineRayHitAttributeSize=%u",
                    i, (unsigned)iface->sType, iface->pNext, iface->maxPipelineRayPayloadSize, iface->maxPipelineRayHitAttributeSize);
                _vk_trace(lb);
            }
            if (ci[i].pStages) {
                const GhostPipelineShaderStageCreateInfo* st = (const GhostPipelineShaderStageCreateInfo*)ci[i].pStages;
                for (uint32_t s = 0; s < ci[i].stageCount && s < 8; ++s) {
                    sprintf_s(lb, sizeof(lb), "RT[%u] stage[%u] sType=0x%X flags=0x%X stage=0x%X module=%p pName=%p pNext=%p spec=%p",
                        i, s, (unsigned)st[s].sType, (unsigned)st[s].flags, (unsigned)st[s].stage, st[s].module, st[s].pName,
                        st[s].pNext, st[s].pSpecializationInfo);
                    _vk_trace(lb);
                    ghost_log_pnext("RT_STAGE", st[s].pNext);
                    if (st[s].pSpecializationInfo) {
                        const GhostSpecializationInfo* spec = (const GhostSpecializationInfo*)st[s].pSpecializationInfo;
                        uint64_t specHash = (spec->pData && spec->dataSize) ? ghost_fnv1a(spec->pData, spec->dataSize) : 0;
                        sprintf_s(lb, sizeof(lb), "RT[%u] stage[%u] specEntries=%u specDataSize=%llu specDataHash=%016llx",
                            i, s, spec->mapEntryCount, (unsigned long long)spec->dataSize, (unsigned long long)specHash);
                        _vk_trace(lb);
                    }
                }
            }
            if (ci[i].pGroups) {
                const GhostRayTracingShaderGroupCreateInfoKHR* gr = (const GhostRayTracingShaderGroupCreateInfoKHR*)ci[i].pGroups;
                for (uint32_t g = 0; g < ci[i].groupCount && g < 8; ++g) {
                    sprintf_s(lb, sizeof(lb), "RT[%u] group[%u] sType=0x%X type=%u general=%u closestHit=%u anyHit=%u intersection=%u capture=%p",
                        i, g, (unsigned)gr[g].sType, gr[g].type, gr[g].generalShader, gr[g].closestHitShader, gr[g].anyHitShader, gr[g].intersectionShader, gr[g].pShaderGroupCaptureReplayHandle);
                    _vk_trace(lb);
                }
            }
        }
    }
    g_TracedDevice = device; RESOLVE_DEVICE(vkCreateRayTracingPipelinesKHR);
    if (g_Real_vkCreateRayTracingPipelinesKHR) {
        VkResult r = g_Real_vkCreateRayTracingPipelinesKHR(device,def,pc,count,infos,alloc,out);
        sprintf_s(b,sizeof(b),"RT_CREATE_RESULT count=%u result=%d",count,r); _vk_trace(b);
        _vk_trace_error("vkCreateRayTracingPipelinesKHR",r);
        if (r == VK_SUCCESS && out && infos) {
            PFN_vkGetRayTracingShaderGroupStackSizeKHR stackFn = ghost_get_rt_stack_size_fn(device);
            const GhostRayTracingPipelineCreateInfoKHR* ci = (const GhostRayTracingPipelineCreateInfoKHR*)infos;
            for (uint32_t i = 0; i < count; ++i) {
                VkPipeline pl = out[i];
                if (!pl) continue;
                uint32_t gcount = ci[i].groupCount;
                uint32_t stageMask = ghost_rt_stage_mask(&ci[i]);
                uint32_t gtype = ghost_rt_first_group_type(&ci[i]);
                bool isLib = (ci[i].flags & 0x800u) != 0;
                if (isLib) ghost_rt_track_add(pl, gcount, stageMask, gtype);
                if (g_GhostRtStackLogCount >= 300) continue;
                if (isLib) {
                    uint64_t mg = 0, mc = 0, ma = 0, mi = 0;
                    uint32_t ng = gcount < 8 ? gcount : 8;
                    for (uint32_t g = 0; g < ng; ++g) {
                        uint64_t gs = 0, cs = 0, as = 0, is = 0;
                        ghost_rt_log_group_stack(device, stackFn, pl, g, stageMask, gtype, &gs, &cs, &as, &is);
                        if (gs > mg) mg = gs;
                        if (cs > mc) mc = cs;
                        if (as > ma) ma = as;
                        if (is > mi) mi = is;
                    }
                    int pkidx = g_GhostRtStackLogCount;
                    ghost_vk_mem_probe("RTLIBSTACK idx=%d handle=%p stages=0x%X stageCount=%u groups=%u gtype=%u maxGen=%llu maxChit=%llu maxAny=%llu maxIsec=%llu",
                        pkidx, pl, stageMask, ci[i].stageCount, gcount, gtype,
                        (unsigned long long)mg, (unsigned long long)mc, (unsigned long long)ma, (unsigned long long)mi);
                    if (mi >= 2048 && ci[i].pStages) {
                        const GhostPipelineShaderStageCreateInfo* st = (const GhostPipelineShaderStageCreateInfo*)ci[i].pStages;
                        for (uint32_t s = 0; s < ci[i].stageCount && s < 4; ++s) {
                            uint64_t msz = 0;
                            char msha[65];
                            strcpy_s(msha, sizeof(msha), "?");
                            ghost_spv_info_find((VkShaderModule)st[s].module, &msz, msha);
                            ghost_vk_mem_probe("RTLIBMOD idx=%d s=%u stage=0x%X module=%p size=%llu sha256=%s",
                                pkidx, s, st[s].stage, st[s].module, (unsigned long long)msz, msha);
                        }
                    }
                    g_GhostRtStackLogCount++;
                } else if (ci[i].pLibraryInfo) {
                    const GhostPipelineLibraryCreateInfoKHR* lib = (const GhostPipelineLibraryCreateInfoKHR*)ci[i].pLibraryInfo;
                    const void* const* libs = lib->pLibraries ? (const void* const*)lib->pLibraries : NULL;
                    uint64_t rayGenMax = 0, chitMax = 0, missMax = 0, anyMax = 0, isectMax = 0, callableMax = 0;
                    uint32_t gi = 0;
                    uint32_t savedMainLog = g_GhostRtStackLogCount;
                    g_GhostRtStackLogCount++;
                    for (uint32_t l = 0; l < lib->libraryCount; ++l) {
                        VkPipeline lp = libs ? (VkPipeline)libs[l] : NULL;
                        GhostRtPipelineTrack tr;
                        memset(&tr, 0, sizeof(tr));
                        bool found = ghost_rt_track_find(lp, &tr);
                        uint32_t lg = found ? tr.groupCount : 1;
                        if (lg == 0) lg = 1;
                        for (uint32_t g = 0; g < lg; ++g, ++gi) {
                            if (gi >= 1024) break;
                            uint64_t gs = 0, cs = 0, as = 0, is = 0;
                            ghost_rt_log_group_stack(device, stackFn, pl, gi, found ? tr.stageMask : 0, found ? tr.firstGroupType : 0, &gs, &cs, &as, &is);
                            if (gi < 256) {
                                ghost_vk_mem_probe("RTMAIN[%u] lib=%u handle=%p stages=0x%X gtype=%u gen=%llu chit=%llu any=%llu isec=%llu",
                                    gi, l, (void*)lp, found ? tr.stageMask : 0, found ? tr.firstGroupType : 0,
                                    (unsigned long long)gs, (unsigned long long)cs, (unsigned long long)as, (unsigned long long)is);
                            }
                            if (found) {
                                if (tr.stageMask & 0x100u) { if (gs > rayGenMax) rayGenMax = gs; }
                                else if (tr.stageMask & 0x800u) { if (gs > missMax) missMax = gs; }
                                else if (tr.stageMask & 0x2000u) { if (gs > callableMax) callableMax = gs; }
                                if (tr.firstGroupType == 1u || tr.firstGroupType == 2u) {
                                    if (cs > chitMax) chitMax = cs;
                                    if (as > anyMax) anyMax = as;
                                    if (is > isectMax) isectMax = is;
                                }
                            }
                        }
                    }
                    uint64_t depth = ci[i].maxPipelineRayRecursionDepth;
                    uint64_t m1 = chitMax > missMax ? chitMax : missMax;
                    if (isectMax + anyMax > m1) m1 = isectMax + anyMax;
                    uint64_t m2 = chitMax > missMax ? chitMax : missMax;
                    uint64_t formula = rayGenMax + (depth > 0 ? 1ULL : 0ULL) * m1 + depth * m2 + 2ULL * callableMax;
                    ghost_vk_mem_probe("RTMAIN_SUMMARY pkidx=%u libs=%u groups=%u depth=%llu rayGenMax=%llu chitMax=%llu missMax=%llu anyMax=%llu isecMax=%llu callableMax=%llu formula=%llu",
                        savedMainLog, lib->libraryCount, gi, (unsigned long long)depth,
                        (unsigned long long)rayGenMax, (unsigned long long)chitMax, (unsigned long long)missMax,
                        (unsigned long long)anyMax, (unsigned long long)isectMax, (unsigned long long)callableMax,
                        (unsigned long long)formula);
                } else {
                    uint64_t mg = 0, mc = 0, ma = 0, mi = 0;
                    uint32_t ng = gcount < 8 ? gcount : 8;
                    for (uint32_t g = 0; g < ng; ++g) {
                        uint64_t gs = 0, cs = 0, as = 0, is = 0;
                        ghost_rt_log_group_stack(device, stackFn, pl, g, stageMask, gtype, &gs, &cs, &as, &is);
                        if (gs > mg) mg = gs;
                        if (cs > mc) mc = cs;
                        if (as > ma) ma = as;
                        if (is > mi) mi = is;
                    }
                    ghost_vk_mem_probe("RTPIPESTACK idx=%d handle=%p flags=0x%X stages=0x%X stageCount=%u groups=%u gtype=%u depth=%u maxGen=%llu maxChit=%llu maxAny=%llu maxIsec=%llu",
                        g_GhostRtStackLogCount, pl, ci[i].flags, stageMask, ci[i].stageCount, gcount, gtype, ci[i].maxPipelineRayRecursionDepth,
                        (unsigned long long)mg, (unsigned long long)mc, (unsigned long long)ma, (unsigned long long)mi);
                    g_GhostRtStackLogCount++;
                }
            }
        }
        uint64_t live = 0; size_t cnt = 0; ghost_vk_live_snapshot(&live, &cnt);
        ghost_vk_mem_probe("EVT vkCreateRayTracingPipelinesKHR count=%u rc=%d ms=%llu liveBytes=%llu liveCount=%llu",
            count, r, (unsigned long long)(ghost_vk_now_ms() - t0), (unsigned long long)live, (unsigned long long)cnt);
        return r;
    }
    _vk_trace("RT_CREATE_RESULT real function missing");
    return -1;
}
VkResult WINAPI Hook_vkCreatePipelineLayout(VkDevice device, const void* info, const void* alloc, VkPipelineLayout* out) {
    _vk_trace("vkCreatePipelineLayout");
    g_TracedDevice = device; RESOLVE_DEVICE(vkCreatePipelineLayout);
    if (g_Real_vkCreatePipelineLayout) { VkResult r = g_Real_vkCreatePipelineLayout(device,info,alloc,out); _vk_trace_error("vkCreatePipelineLayout",r); return r; }
    return -1;
}

/* ===== QUEUE HOOKS ===== */
void WINAPI Hook_vkGetDeviceQueue(VkDevice device, uint32_t family, uint32_t idx, VkQueue* q) {
    char b[128]; sprintf_s(b,sizeof(b),"vkGetDeviceQueue: family=%u index=%u",family,idx); _vk_trace(b);
    g_TracedDevice = device; RESOLVE_DEVICE(vkGetDeviceQueue);
    if (g_Real_vkGetDeviceQueue) g_Real_vkGetDeviceQueue(device,family,idx,q);
}
typedef struct GhostSubmitInfo {
    int sType;
    const void* pNext;
    uint32_t waitSemaphoreCount;
    const void* pWaitSemaphores;
    const void* pWaitDstStageMask;
    uint32_t commandBufferCount;
    const void* pCommandBuffers;
    uint32_t signalSemaphoreCount;
    const void* pSignalSemaphores;
} GhostSubmitInfo;

typedef struct GhostSubmitInfo2 {
    int sType;
    const void* pNext;
    uint32_t flags;
    uint32_t waitSemaphoreInfoCount;
    const void* pWaitSemaphoreInfos;
    uint32_t commandBufferInfoCount;
    const void* pCommandBufferInfos;
    uint32_t signalSemaphoreInfoCount;
    const void* pSignalSemaphoreInfos;
} GhostSubmitInfo2;

typedef struct GhostKeyedMutexInfo {
    int sType;
    const void* pNext;
    uint32_t acquireCount;
    const void* pAcquireSyncs;
    const unsigned long long* pAcquireKeys;
    const uint32_t* pAcquireTimeouts;
    uint32_t releaseCount;
    const void* pReleaseSyncs;
    const unsigned long long* pReleaseKeys;
} GhostKeyedMutexInfo;

typedef struct GhostBaseNode {
    int sType;
    struct GhostBaseNode* pNext;
} GhostBaseNode;

typedef VkResult (WINAPI *PFN_vkQueueSubmit2)(VkQueue, uint32_t, const void*, VkFence);
typedef VkResult (WINAPI *PFN_vkQueueSubmit2KHR)(VkQueue, uint32_t, const void*, VkFence);
static PFN_vkQueueSubmit2 g_Real_vkQueueSubmit2 = NULL;
static PFN_vkQueueSubmit2KHR g_Real_vkQueueSubmit2KHR = NULL;

#define GHOST_MAX_KEYED_PATCH 64
typedef struct GhostKeyedPatch {
    GhostBaseNode* nodes[GHOST_MAX_KEYED_PATCH];
    int count;
} GhostKeyedPatch;

/* App was built against VK_NV_win32_keyed_mutex; the AMD ICD exposes only the
   KHR alias.  Both submit structs are binary-identical, so swap the sType in
   place and restore it after the driver call (the app reuses the structs). */
static void ghost_begin_keyed_remap(const void* pNext, GhostKeyedPatch* patch) {
    GhostBaseNode* node = (GhostBaseNode*)pNext;
    while (node) {
        if (node->sType == GHOST_VK_STYPE_KEYED_MUTEX_NV) {
            if (g_KhrKeyedMutexEnabled) {
                node->sType = GHOST_VK_STYPE_KEYED_MUTEX_KHR;
                if (patch->count < GHOST_MAX_KEYED_PATCH)
                    patch->nodes[patch->count++] = node;
                GhostKeyedMutexInfo* km = (GhostKeyedMutexInfo*)node;
                char kmb[192];
                sprintf_s(kmb, sizeof(kmb),
                    "keyed mutex: NV sType -> KHR (acquire=%u release=%u)",
                    km->acquireCount, km->releaseCount);
                static int once_km_remap = 0;
                _vk_trace_hot(&once_km_remap, kmb);
            } else {
                static int once_km = 0;
                _vk_trace_hot(&once_km,
                    "keyed mutex: NV sType present but KHR extension not enabled");
            }
        }
        node = node->pNext;
    }
}

static void ghost_end_keyed_remap(GhostKeyedPatch* patch) {
    for (int i = 0; i < patch->count; i++)
        patch->nodes[i]->sType = GHOST_VK_STYPE_KEYED_MUTEX_NV;
    patch->count = 0;
}

VkResult WINAPI Hook_vkQueueSubmit(VkQueue queue, uint32_t count, const void* submits, VkFence fence) {
    static int once = 0;
    static int submitLogCount = 0;
    uint64_t t0 = ghost_vk_now_ms();
    char b[128]; sprintf_s(b,sizeof(b),"vkQueueSubmit: queue=%p count=%u fence=%p",queue,count,fence); _vk_trace_hot(&once, b);
    RESOLVE_DEVICE(vkQueueSubmit);

    GhostKeyedPatch patch; patch.count = 0;
    if (submits) {
        const GhostSubmitInfo* infos = (const GhostSubmitInfo*)submits;
        for (uint32_t i = 0; i < count; i++)
            ghost_begin_keyed_remap(infos[i].pNext, &patch);
    }

    VkResult r = -1;
    if (g_Real_vkQueueSubmit) r = g_Real_vkQueueSubmit(queue, count, submits, fence);
    int sidx = submitLogCount++;
    uint64_t ms = ghost_vk_now_ms() - t0;
    if (ms >= 5 || sidx < 8)
        ghost_vk_mem_probe("EVT vkQueueSubmit idx=%d count=%u rc=%d ms=%llu", sidx, count, r, (unsigned long long)ms);

    ghost_end_keyed_remap(&patch);
    return r;
}

VkResult WINAPI Hook_vkQueueSubmit2(VkQueue queue, uint32_t count, const void* submits, VkFence fence) {
    static int once = 0;
    char b[128]; sprintf_s(b,sizeof(b),"vkQueueSubmit2: queue=%p count=%u fence=%p",queue,count,fence); _vk_trace_hot(&once, b);
    RESOLVE_DEVICE(vkQueueSubmit2);

    GhostKeyedPatch patch; patch.count = 0;
    if (submits) {
        const GhostSubmitInfo2* infos = (const GhostSubmitInfo2*)submits;
        for (uint32_t i = 0; i < count; i++)
            ghost_begin_keyed_remap(infos[i].pNext, &patch);
    }

    VkResult r = -1;
    if (g_Real_vkQueueSubmit2) r = g_Real_vkQueueSubmit2(queue, count, submits, fence);

    ghost_end_keyed_remap(&patch);
    return r;
}

VkResult WINAPI Hook_vkQueueSubmit2KHR(VkQueue queue, uint32_t count, const void* submits, VkFence fence) {
    static int once = 0;
    char b[128]; sprintf_s(b,sizeof(b),"vkQueueSubmit2KHR: queue=%p count=%u fence=%p",queue,count,fence); _vk_trace_hot(&once, b);
    RESOLVE_DEVICE(vkQueueSubmit2KHR);
    if (!g_Real_vkQueueSubmit2KHR) {
        RESOLVE_DEVICE(vkQueueSubmit2);
        g_Real_vkQueueSubmit2KHR = g_Real_vkQueueSubmit2;
    }

    GhostKeyedPatch patch; patch.count = 0;
    if (submits) {
        const GhostSubmitInfo2* infos = (const GhostSubmitInfo2*)submits;
        for (uint32_t i = 0; i < count; i++)
            ghost_begin_keyed_remap(infos[i].pNext, &patch);
    }

    VkResult r = -1;
    if (g_Real_vkQueueSubmit2KHR) r = g_Real_vkQueueSubmit2KHR(queue, count, submits, fence);

    ghost_end_keyed_remap(&patch);
    return r;
}
VkResult WINAPI Hook_vkQueuePresentKHR(VkQueue queue, const void* presentInfo) {
    static int once = 0;
    _vk_trace_hot(&once, "vkQueuePresentKHR: FRAME PRESENT");
    RESOLVE_DEVICE(vkQueuePresentKHR);
    if (g_Real_vkQueuePresentKHR) return g_Real_vkQueuePresentKHR(queue,presentInfo);
    return -1;
}
VkResult WINAPI Hook_vkQueueWaitIdle(VkQueue queue) {
    _vk_trace("vkQueueWaitIdle");
    RESOLVE_DEVICE(vkQueueWaitIdle);
    if (g_Real_vkQueueWaitIdle) return g_Real_vkQueueWaitIdle(queue);
    return -1;
}
VkResult WINAPI Hook_vkDeviceWaitIdle(VkDevice device) {
    _vk_trace("vkDeviceWaitIdle");
    g_TracedDevice = device; RESOLVE_DEVICE(vkDeviceWaitIdle);
    if (g_Real_vkDeviceWaitIdle) return g_Real_vkDeviceWaitIdle(device);
    return -1;
}

/* ===== SPARSE BIND / ACCELERATION STRUCTURE HOOKS ===== */
struct GhostSparseMemoryBind { uint64_t resourceOffset; uint64_t size; VkDeviceMemory memory; uint64_t memoryOffset; uint32_t flags; };
struct GhostSparseBufferMemoryBindInfo { VkBuffer buffer; uint32_t bindCount; const GhostSparseMemoryBind* pBinds; };
struct GhostSparseImageOpaqueMemoryBindInfo { VkImage image; uint32_t bindCount; const GhostSparseMemoryBind* pBinds; };
struct GhostSparseImageSubresource { uint32_t aspectMask; uint32_t mipLevel; uint32_t arrayLayer; };
struct GhostSparseOffset3D { int32_t x, y, z; };
struct GhostSparseExtent3D { uint32_t width, height, depth; };
struct GhostSparseImageMemoryBind {
    GhostSparseImageSubresource subresource;
    GhostSparseOffset3D offset;
    GhostSparseExtent3D extent;
    VkDeviceMemory memory;
    uint64_t memoryOffset;
    uint32_t flags;
};
struct GhostSparseImageMemoryBindInfo { VkImage image; uint32_t bindCount; const GhostSparseImageMemoryBind* pBinds; };
struct GhostBindSparseInfo {
    int sType; const void* pNext;
    uint32_t waitSemaphoreCount; const void* pWaitSemaphores;
    uint32_t bufferBindCount; const GhostSparseBufferMemoryBindInfo* pBufferBinds;
    uint32_t imageOpaqueBindCount; const GhostSparseImageOpaqueMemoryBindInfo* pImageOpaqueBinds;
    uint32_t imageBindCount; const GhostSparseImageMemoryBindInfo* pImageBinds;
    uint32_t signalSemaphoreCount; const void* pSignalSemaphores;
};
VkResult WINAPI Hook_vkQueueBindSparse(VkQueue queue, uint32_t bindInfoCount, const void* pBindInfo, VkFence fence) {
    static int sparseLogs = 0;
    int doLog = (sparseLogs < 64);
    if (doLog) {
        char b[192];
        sprintf_s(b, sizeof(b), "vkQueueBindSparse: queue=%p infoCount=%u fence=%p", queue, bindInfoCount, fence);
        _vk_trace(b);
        sparseLogs++;
    }
    if (doLog && pBindInfo) {
        const GhostBindSparseInfo* infos = (const GhostBindSparseInfo*)pBindInfo;
        for (uint32_t i = 0; i < bindInfoCount && i < 8; ++i) {
            uint64_t bufTotal = 0, opaqueTotal = 0, imgPixels = 0;
            uint32_t bufCnt = 0, opaqueCnt = 0, imgCnt = 0;
            for (uint32_t j = 0; j < infos[i].bufferBindCount && infos[i].pBufferBinds && j < 256; ++j) {
                const GhostSparseBufferMemoryBindInfo* bb = &infos[i].pBufferBinds[j];
                bufCnt++;
                for (uint32_t k = 0; k < bb->bindCount && bb->pBinds && k < 256; ++k)
                    bufTotal += bb->pBinds[k].size;
            }
            for (uint32_t j = 0; j < infos[i].imageOpaqueBindCount && infos[i].pImageOpaqueBinds && j < 256; ++j) {
                const GhostSparseImageOpaqueMemoryBindInfo* ob = &infos[i].pImageOpaqueBinds[j];
                opaqueCnt++;
                for (uint32_t k = 0; k < ob->bindCount && ob->pBinds && k < 256; ++k)
                    opaqueTotal += ob->pBinds[k].size;
            }
            for (uint32_t j = 0; j < infos[i].imageBindCount && infos[i].pImageBinds && j < 256; ++j) {
                const GhostSparseImageMemoryBindInfo* ib = &infos[i].pImageBinds[j];
                imgCnt++;
                for (uint32_t k = 0; k < ib->bindCount && ib->pBinds && k < 256; ++k) {
                    const GhostSparseImageMemoryBind* mb = &ib->pBinds[k];
                    imgPixels += (uint64_t)mb->extent.width * mb->extent.height * mb->extent.depth;
                }
            }
            ghost_vk_mem_probe("VKBINDSPARSE[%u] bufBinds=%u bytes=%llu opaqueBinds=%u bytes=%llu imgBinds=%u pixels=%llu",
                i, bufCnt, (unsigned long long)bufTotal, opaqueCnt, (unsigned long long)opaqueTotal,
                imgCnt, (unsigned long long)imgPixels);
        }
    }
    RESOLVE_DEVICE(vkQueueBindSparse);
    VkResult r = -1;
    if (g_Real_vkQueueBindSparse) r = g_Real_vkQueueBindSparse(queue, bindInfoCount, pBindInfo, fence);
    if (doLog) {
        char rb[96];
        sprintf_s(rb, sizeof(rb), "vkQueueBindSparse result=%d", r);
        _vk_trace(rb);
    }
    return r;
}

struct GhostAccelStructCreateInfo {
    int sType; const void* pNext;
    uint32_t createFlags; uint32_t _pad0;
    uint64_t buffer; uint64_t offset; uint64_t size; uint32_t type;
};
struct GhostBuildGeometryInfo {
    int sType; const void* pNext;
    uint32_t type; uint32_t flags; uint32_t mode; uint32_t _pad0;
    uint64_t src; uint64_t dst;
    uint32_t geometryCount; uint32_t _pad1;
    const void* pGeometries; const void* ppGeometries;
};
struct GhostBuildRangeInfo {
    uint32_t primitiveCount; uint32_t primitiveOffset; uint32_t firstVertex; uint32_t transformOffset;
};
struct GhostBuildSizesInfo {
    int sType; const void* pNext;
    uint64_t accelerationStructureSize; uint64_t updateScratchSize; uint64_t buildScratchSize;
};
struct GhostGeometryTrianglesData {
    int sType; uint32_t _pad0; const void* pNext;
    uint32_t vertexFormat; uint32_t _pad1;
    uint64_t vertexData;
    uint64_t vertexStride;
    uint32_t maxVertex;
    uint32_t indexType;
    uint64_t indexData;
    uint64_t transformData;
};
struct GhostGeometryAabbsData {
    int sType; uint32_t _pad0; const void* pNext;
    uint64_t data;
    uint64_t stride;
};
struct GhostGeometryInstancesData {
    int sType; uint32_t _pad0; const void* pNext;
    uint32_t arrayOfPointers; uint32_t _pad1;
    uint64_t data;
};
struct GhostAccelGeometry {
    int sType; const void* pNext;
    uint32_t geometryType; uint32_t _pad0;
    union {
        GhostGeometryTrianglesData triangles;
        GhostGeometryAabbsData aabbs;
        GhostGeometryInstancesData instances;
        unsigned char raw[64];
    } geometry;
    uint32_t flags; uint32_t _pad1;
};
VkResult WINAPI Hook_vkCreateAccelerationStructureKHR(VkDevice device, const void* info, const void* alloc, uint64_t* out) {
    g_TracedDevice = device; RESOLVE_DEVICE(vkCreateAccelerationStructureKHR);
    const GhostAccelStructCreateInfo* ci = (const GhostAccelStructCreateInfo*)info;
    VkResult r = -1;
    if (g_Real_vkCreateAccelerationStructureKHR)
        r = g_Real_vkCreateAccelerationStructureKHR(device, info, alloc, out);
    ghost_vk_mem_probe("ASCREATE req buffer=0x%llX offset=%llu size=%llu type=%u flags=0x%X -> rc=%d as=0x%llX",
        ci ? (unsigned long long)ci->buffer : 0ULL, ci ? (unsigned long long)ci->offset : 0ULL,
        ci ? (unsigned long long)ci->size : 0ULL, ci ? ci->type : 0U, ci ? ci->createFlags : 0U,
        r, (out && r == 0) ? (unsigned long long)*out : 0ULL);
    return r;
}
static int g_AsSizesLogCount = 0;
static int g_AsSizesLargeLogCount = 0;
void WINAPI Hook_vkGetAccelerationStructureBuildSizesKHR(VkDevice device, uint32_t buildType, const void* pBuildInfo, const uint32_t* pMaxPrimitiveCounts, void* pSizeInfo) {
    g_TracedDevice = device; RESOLVE_DEVICE(vkGetAccelerationStructureBuildSizesKHR);
    if (g_Real_vkGetAccelerationStructureBuildSizesKHR)
        g_Real_vkGetAccelerationStructureBuildSizesKHR(device, buildType, pBuildInfo, pMaxPrimitiveCounts, pSizeInfo);
    const GhostBuildGeometryInfo* inf = (const GhostBuildGeometryInfo*)pBuildInfo;
    const GhostBuildSizesInfo* sz = (const GhostBuildSizesInfo*)pSizeInfo;
    if (!inf || !sz) return;
    uint64_t asSize = sz->accelerationStructureSize;
    uint64_t updSize = sz->updateScratchSize;
    uint64_t bldSize = sz->buildScratchSize;
    int suspicious = (asSize > (256ULL << 20)) || (updSize > (256ULL << 20)) || (bldSize > (256ULL << 20));
    int idx = g_AsSizesLogCount++;
    int doLog = (idx < 128) || suspicious || ((idx & 255) == 0);
    if (suspicious) {
        if (g_AsSizesLargeLogCount >= 256) doLog = 0;
        else g_AsSizesLargeLogCount++;
    }
    if (!doLog) return;
    uint32_t gc = inf->geometryCount;
    ghost_vk_mem_probe("ASSIZES idx=%d buildType=%u type=%u flags=0x%X mode=%u geom=%u maxPrim=[%u,%u,%u,%u] as=%llu upd=%llu bld=%llu%s",
        idx, buildType, inf->type, inf->flags, inf->mode, gc,
        (pMaxPrimitiveCounts && gc > 0) ? pMaxPrimitiveCounts[0] : 0U,
        (pMaxPrimitiveCounts && gc > 1) ? pMaxPrimitiveCounts[1] : 0U,
        (pMaxPrimitiveCounts && gc > 2) ? pMaxPrimitiveCounts[2] : 0U,
        (pMaxPrimitiveCounts && gc > 3) ? pMaxPrimitiveCounts[3] : 0U,
        (unsigned long long)asSize, (unsigned long long)updSize, (unsigned long long)bldSize,
        suspicious ? " LARGE" : "");
}
static int g_AsBuildLogCount = 0;
static void ghost_vk_log_as_build(const char* api, uint32_t infoCount, const void* pInfos, const void* ppRangeInfos) {
    int idx = g_AsBuildLogCount++;
    int doLog = (idx < 96) || ((idx & 127) == 0);
    if (!doLog) return;
    ghost_vk_mem_probe("%s idx=%d count=%u", api, idx, infoCount);
    const GhostBuildGeometryInfo* infos = (const GhostBuildGeometryInfo*)pInfos;
    const GhostBuildRangeInfo* const* ranges = (const GhostBuildRangeInfo* const*)ppRangeInfos;
    for (uint32_t i = 0; infos && i < infoCount && i < 8; ++i) {
        const GhostBuildGeometryInfo* inf = &infos[i];
        const GhostBuildRangeInfo* rng = (ranges ? ranges[i] : NULL);
        ghost_vk_mem_probe("%s[%u] type=%u flags=0x%X mode=%u src=0x%llX dst=0x%llX geom=%u pGeom=%p ppGeom=%p range=%p prim=%u poff=%u fv=%u tr=%u",
            api, i, inf->type, inf->flags, inf->mode,
            (unsigned long long)inf->src, (unsigned long long)inf->dst,
            inf->geometryCount, inf->pGeometries, inf->ppGeometries, (const void*)rng,
            rng ? rng->primitiveCount : 0U, rng ? rng->primitiveOffset : 0U,
            rng ? rng->firstVertex : 0U, rng ? rng->transformOffset : 0U);
        const GhostAccelGeometry* geoms = (const GhostAccelGeometry*)inf->pGeometries;
        const GhostAccelGeometry* const* pgeoms = (const GhostAccelGeometry* const*)inf->ppGeometries;
        uint32_t ng = inf->geometryCount < 8 ? inf->geometryCount : 8;
        for (uint32_t g = 0; g < ng; ++g) {
            const GhostAccelGeometry* geom = geoms ? &geoms[g] : (pgeoms ? pgeoms[g] : NULL);
            if (!geom) continue;
            if (geom->geometryType == 0) {
                const GhostGeometryTrianglesData* t = &geom->geometry.triangles;
                ghost_vk_mem_probe("%s[%u].g[%u] TRI gflags=0x%X vfmt=%u vdata=0x%llX vstride=%llu maxV=%u imode=%u idata=0x%llX tdata=0x%llX",
                    api, i, g, geom->flags, t->vertexFormat, (unsigned long long)t->vertexData,
                    (unsigned long long)t->vertexStride, t->maxVertex, t->indexType,
                    (unsigned long long)t->indexData, (unsigned long long)t->transformData);
            } else if (geom->geometryType == 1) {
                const GhostGeometryAabbsData* ab = &geom->geometry.aabbs;
                ghost_vk_mem_probe("%s[%u].g[%u] AABB gflags=0x%X data=0x%llX stride=%llu",
                    api, i, g, geom->flags, (unsigned long long)ab->data, (unsigned long long)ab->stride);
            } else if (geom->geometryType == 2) {
                const GhostGeometryInstancesData* in = &geom->geometry.instances;
                ghost_vk_mem_probe("%s[%u].g[%u] INST gflags=0x%X arrayOfPtrs=%u data=0x%llX",
                    api, i, g, geom->flags, in->arrayOfPointers, (unsigned long long)in->data);
            } else {
                ghost_vk_mem_probe("%s[%u].g[%u] gtype=%u gflags=0x%X", api, i, g, geom->geometryType, geom->flags);
            }
        }
    }
}
VkResult WINAPI Hook_vkBuildAccelerationStructuresKHR(VkDevice device, VkDeferredOperationKHR def, uint32_t infoCount, const void* pInfos, const void* ppRangeInfos) {
    g_TracedDevice = device; RESOLVE_DEVICE(vkBuildAccelerationStructuresKHR);
    VkResult r = -1;
    if (g_Real_vkBuildAccelerationStructuresKHR)
        r = g_Real_vkBuildAccelerationStructuresKHR(device, def, infoCount, pInfos, ppRangeInfos);
    ghost_vk_log_as_build("ASBUILD", infoCount, pInfos, ppRangeInfos);
    return r;
}
void WINAPI Hook_vkCmdBuildAccelerationStructuresKHR(VkCommandBuffer cb, uint32_t infoCount, const void* pInfos, const void* ppRangeInfos) {
    RESOLVE_DEVICE(vkCmdBuildAccelerationStructuresKHR);
    if (g_Real_vkCmdBuildAccelerationStructuresKHR)
        g_Real_vkCmdBuildAccelerationStructuresKHR(cb, infoCount, pInfos, ppRangeInfos);
    ghost_vk_log_as_build("ASCMDBUILD", infoCount, pInfos, ppRangeInfos);
}
void WINAPI Hook_vkCmdBuildAccelerationStructuresIndirectKHR(VkCommandBuffer cb, uint32_t infoCount, const void* pInfos, const void* pIndirectAddresses, const uint32_t* pIndirectStrides, const uint32_t* const* ppMaxPrimitiveCounts) {
    RESOLVE_DEVICE(vkCmdBuildAccelerationStructuresIndirectKHR);
    int idx = g_AsBuildLogCount++;
    if (idx < 96 || (idx & 127) == 0)
        ghost_vk_mem_probe("ASCMDINDIRECT idx=%d count=%u addrs=%p strides=%p maxPrims=%p", idx, infoCount, pIndirectAddresses, (const void*)pIndirectStrides, (const void*)ppMaxPrimitiveCounts);
    if (g_Real_vkCmdBuildAccelerationStructuresIndirectKHR)
        g_Real_vkCmdBuildAccelerationStructuresIndirectKHR(cb, infoCount, pInfos, pIndirectAddresses, pIndirectStrides, ppMaxPrimitiveCounts);
}
static int g_TraceRaysLogCount = 0;
static uint32_t g_LastTraceRaysW = 0, g_LastTraceRaysH = 0, g_LastTraceRaysD = 0;
void WINAPI Hook_vkCmdTraceRaysKHR(VkCommandBuffer cb, const void* raygen, const void* miss, const void* hit, const void* callable, uint32_t w, uint32_t h, uint32_t d) {
    RESOLVE_DEVICE(vkCmdTraceRaysKHR);
    int idx = g_TraceRaysLogCount++;
    int changed = (w != g_LastTraceRaysW) || (h != g_LastTraceRaysH) || (d != g_LastTraceRaysD);
    if (changed) { g_LastTraceRaysW = w; g_LastTraceRaysH = h; g_LastTraceRaysD = d; }
    if (idx < 64 || changed || (idx & 1023) == 0)
        ghost_vk_mem_probe("EVT vkCmdTraceRaysKHR idx=%d cb=%p dims=%ux%ux%u rays=%llu changed=%d",
            idx, (void*)cb, w, h, d, (unsigned long long)w * h * d, changed);
    if (g_Real_vkCmdTraceRaysKHR)
        g_Real_vkCmdTraceRaysKHR(cb, raygen, miss, hit, callable, w, h, d);
}
void WINAPI Hook_vkCmdTraceRaysIndirectKHR(VkCommandBuffer cb, const void* raygen, const void* miss, const void* hit, const void* callable, uint64_t indirectAddress) {
    RESOLVE_DEVICE(vkCmdTraceRaysIndirectKHR);
    int idx = g_TraceRaysLogCount++;
    if (idx < 64 || (idx & 1023) == 0)
        ghost_vk_mem_probe("EVT vkCmdTraceRaysIndirectKHR idx=%d cb=%p indirect=0x%llX", idx, (void*)cb, (unsigned long long)indirectAddress);
    if (g_Real_vkCmdTraceRaysIndirectKHR)
        g_Real_vkCmdTraceRaysIndirectKHR(cb, raygen, miss, hit, callable, indirectAddress);
}

/* ===== MEMORY / BUFFER / IMAGE HOOKS ===== */

/* --- Vulkan struct sType constants for NV/KHR external memory --- */
#define VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO_NV  1000056001
#define VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO     1000072002  /* KHR (promoted to core 1.1) */
#define VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO  1000127001  /* KHR / core 1.1 */
#define VK_STRUCTURE_TYPE_DEDICATED_ALLOCATION_MEMORY_ALLOCATE_INFO_NV 1000026002
#define VK_STRUCTURE_TYPE_MEMORY_GET_WIN32_HANDLE_INFO_KHR 1000073003

/* NV handle type flags (VkExternalMemoryHandleTypeFlagBitsNV) */
#define VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT_NV 0x00000001
#define VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT_NV 0x00000002
#define VK_EXTERNAL_MEMORY_HANDLE_TYPE_D3D11_IMAGE_BIT_NV 0x00000004
#define VK_EXTERNAL_MEMORY_HANDLE_TYPE_D3D11_IMAGE_KMT_BIT_NV 0x00000008

/* KHR handle type flags (VkExternalMemoryHandleTypeFlagBits) */
#define VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT 0x00000002
#define VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT 0x00000004
#define VK_EXTERNAL_MEMORY_HANDLE_TYPE_D3D11_TEXTURE_BIT 0x00000008
#define VK_EXTERNAL_MEMORY_HANDLE_TYPE_D3D11_TEXTURE_KMT_BIT 0x00000010

/* Generic pNext chain node for walking */
typedef struct VkBaseOutStructure_Ghost {
    int sType;
    struct VkBaseOutStructure_Ghost* pNext;
} VkBaseOutStructure_Ghost;

/* Vulkan create-info pointers are const: the application may reuse the same
   struct for many calls.  Splices that must happen for NV->KHR translation are
   therefore applied only for the duration of the driver call, then restored.
   Leaving stack addresses in the app's chain made export/dedicated/tiling
   behaviour stick permanently and handed dangling pointers to the driver. */
typedef struct GhostLinkSave {
    VkBaseOutStructure_Ghost* node;
    const void* next;
} GhostLinkSave;

static void ghost_save_link(GhostLinkSave* saves, int* count, int cap,
                            VkBaseOutStructure_Ghost* node) {
    if (!node || *count >= cap) return;
    for (int i = 0; i < *count; ++i)
        if (saves[i].node == node) return; /* keep the first (original) value */
    saves[*count].node = node;
    saves[*count].next = node->pNext;
    ++*count;
}

static void ghost_restore_links(GhostLinkSave* saves, int count) {
    for (int i = count - 1; i >= 0; --i)
        saves[i].node->pNext = (VkBaseOutStructure_Ghost*)saves[i].next;
}

/* VkExportMemoryAllocateInfoNV layout */
typedef struct {
    int sType;         /* VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO_NV */
    const void* pNext;
    uint32_t handleTypes; /* VkExternalMemoryHandleTypeFlagBitsNV */
} VkExportMemoryAllocateInfoNV_Ghost;

/* VkExportMemoryAllocateInfo (KHR / core 1.1) layout */
typedef struct {
    int sType;         /* VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO */
    const void* pNext;
    uint32_t handleTypes; /* VkExternalMemoryHandleTypeFlagBits */
} VkExportMemoryAllocateInfo_Ghost;

/* VkMemoryAllocateInfo layout (first two members of the real struct) */
typedef struct {
    int sType;
    const void* pNext;
    uint64_t allocationSize;
    uint32_t memoryTypeIndex;
} VkMemoryAllocateInfo_Ghost;

/* VkMemoryGetWin32HandleInfoKHR layout */
typedef struct {
    int sType;
    const void* pNext;
    VkDeviceMemory memory;
    uint32_t handleType;
} VkMemoryGetWin32HandleInfoKHR_Ghost;

/* Function pointer for vkGetMemoryWin32HandleKHR */
typedef VkResult (WINAPI *PFN_vkGetMemoryWin32HandleKHR)(VkDevice, const VkMemoryGetWin32HandleInfoKHR_Ghost*, void** /* HANDLE* */);
static PFN_vkGetMemoryWin32HandleKHR g_Real_vkGetMemoryWin32HandleKHR = NULL;

/* Translate NV handle type flags to KHR equivalents */
static uint32_t translate_nv_handle_types_to_khr(uint32_t nvFlags) {
    uint32_t khrFlags = 0;
    if (nvFlags & VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT_NV)
        khrFlags |= VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT;
    if (nvFlags & VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT_NV)
        khrFlags |= VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT;
    if (nvFlags & VK_EXTERNAL_MEMORY_HANDLE_TYPE_D3D11_IMAGE_BIT_NV)
        khrFlags |= VK_EXTERNAL_MEMORY_HANDLE_TYPE_D3D11_TEXTURE_BIT;
    if (nvFlags & VK_EXTERNAL_MEMORY_HANDLE_TYPE_D3D11_IMAGE_KMT_BIT_NV)
        khrFlags |= VK_EXTERNAL_MEMORY_HANDLE_TYPE_D3D11_TEXTURE_KMT_BIT;
    /* If nothing mapped, default to opaque Win32 handle */
    if (khrFlags == 0 && nvFlags != 0)
        khrFlags = VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT;
    return khrFlags;
}

VkResult WINAPI Hook_vkAllocateMemory(VkDevice device, const void* info, const void* alloc, VkDeviceMemory* mem) {
    _vk_trace("vkAllocateMemory");
    g_TracedDevice = device; RESOLVE_DEVICE(vkAllocateMemory);

    struct VkMemoryDedicatedAllocateInfo_Ghost {
        int sType;
        const void* pNext;
        uint64_t image;  /* VkImage — 0 = no dedication to specific image */
        uint64_t buffer; /* VkBuffer — 0 = no dedication to specific buffer */
    };

    /* Work on a private copy of the head node.  The app's VkMemoryAllocateInfo
       is const and may be reused for many allocations; deeper NV nodes are
       spliced only for the duration of the driver call and then restored. */
    const VkMemoryAllocateInfo_Ghost* allocInfo = (const VkMemoryAllocateInfo_Ghost*)info;
    VkMemoryAllocateInfo_Ghost allocCopy = {};
    if (allocInfo) allocCopy = *allocInfo;
    char allocOrigChain[256] = {0}, allocCallChain[256] = {0};
    if (allocInfo) ghost_vk_fmt_chain(allocInfo->pNext, allocOrigChain, sizeof(allocOrigChain));
    VkBaseOutStructure_Ghost* node = allocInfo ? (VkBaseOutStructure_Ghost*)allocInfo->pNext : NULL;
    VkBaseOutStructure_Ghost* prev = (VkBaseOutStructure_Ghost*)&allocCopy;
    VkExportMemoryAllocateInfo_Ghost khrReplacement;
    VkMemoryDedicatedAllocateInfo_Ghost dedicatedReplacement;
    GhostLinkSave saves[16];
    int nsave = 0;
    int didTranslate = 0;

    while (node) {
        if (node->sType == VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO_NV) {
            VkExportMemoryAllocateInfoNV_Ghost* nvInfo = (VkExportMemoryAllocateInfoNV_Ghost*)node;
            char tb[256]; sprintf_s(tb, sizeof(tb),
                "vkAllocateMemory: NV->KHR export translation! NV handleTypes=0x%X", nvInfo->handleTypes);
            _vk_trace(tb);

            /* Build KHR replacement struct on the stack */
            khrReplacement.sType = VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO;
            khrReplacement.pNext = nvInfo->pNext; /* preserve rest of chain */
            khrReplacement.handleTypes = translate_nv_handle_types_to_khr(nvInfo->handleTypes);

            /* Splice: point previous node's pNext to our KHR struct instead of the NV one */
            ghost_save_link(saves, &nsave, 16, prev);
            prev->pNext = (VkBaseOutStructure_Ghost*)&khrReplacement;
            didTranslate = 1;

            char tb2[256]; sprintf_s(tb2, sizeof(tb2),
                "vkAllocateMemory: Translated to KHR handleTypes=0x%X", khrReplacement.handleTypes);
            _vk_trace(tb2);

            prev = (VkBaseOutStructure_Ghost*)&khrReplacement;
            node = (VkBaseOutStructure_Ghost*)khrReplacement.pNext;
            continue;
        }
        if (node->sType == VK_STRUCTURE_TYPE_DEDICATED_ALLOCATION_MEMORY_ALLOCATE_INFO_NV) {
            VkMemoryDedicatedAllocateInfo_Ghost* nvDed =
                (VkMemoryDedicatedAllocateInfo_Ghost*)node;
            dedicatedReplacement.sType = VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO;
            dedicatedReplacement.pNext = nvDed->pNext;
            dedicatedReplacement.image = nvDed->image;
            dedicatedReplacement.buffer = nvDed->buffer;
            ghost_save_link(saves, &nsave, 16, prev);
            prev->pNext = (VkBaseOutStructure_Ghost*)&dedicatedReplacement;
            didTranslate = 1;
            _vk_trace("vkAllocateMemory: NV dedicated allocation -> KHR dedicated allocation");
            prev = (VkBaseOutStructure_Ghost*)&dedicatedReplacement;
            node = (VkBaseOutStructure_Ghost*)dedicatedReplacement.pNext;
            continue;
        }
        prev = node;
        node = node->pNext;
    }

    /* A VkMemoryDedicatedAllocateInfo with image == buffer == NULL is ignored by
       the driver and cannot disable DCC.  The old code appended one to every
       exported allocation, which defeated suballocation without any benefit. */

    if (allocInfo) ghost_vk_fmt_chain(allocCopy.pNext, allocCallChain, sizeof(allocCallChain));
    uint32_t reqTypeFlags = 0, reqHeapIdx = 0, reqHeapFlags = 0;
    uint64_t reqHeapSize = 0;
    int reqCacheValid = 0;
    if (allocInfo)
        ghost_vk_lookup_mem_type(allocInfo->memoryTypeIndex, &reqTypeFlags, &reqHeapIdx,
                                 &reqHeapSize, &reqHeapFlags, &reqCacheValid);
    ghost_vk_mem_probe("VKALLOC req vkAllocateMemory size=%llu typeIndex=%u typeFlags=0x%08X heapIndex=%u heapSize=%llu heapFlags=0x%X cache=%d origChain=[%s] callChain=[%s]",
        allocInfo ? (unsigned long long)allocInfo->allocationSize : 0ULL,
        allocInfo ? allocInfo->memoryTypeIndex : 0U,
        reqTypeFlags, reqHeapIdx, (unsigned long long)reqHeapSize, reqHeapFlags, reqCacheValid,
        allocOrigChain, allocCallChain);

    if (g_Real_vkAllocateMemory) {
        const void* callInfo = allocInfo ? (const void*)&allocCopy : info;
        VkResult r = g_Real_vkAllocateMemory(device, callInfo, alloc, mem);
        uint64_t prevLive = 0, liveNow = 0;
        size_t liveCount = 0;
        if (r == VK_SUCCESS && mem && *mem && allocInfo)
            ghost_vk_live_note_alloc((unsigned long long)*mem, allocInfo->allocationSize,
                                     &prevLive, &liveNow, &liveCount);
        else
            ghost_vk_live_snapshot(&liveNow, &liveCount);
        ghost_vk_mem_probe("VKALLOC done vkAllocateMemory size=%llu typeIndex=%u rc=%d mem=%p prevLive=%llu liveBytes=%llu liveCount=%llu translated=%d",
            allocInfo ? (unsigned long long)allocInfo->allocationSize : 0ULL,
            allocInfo ? allocInfo->memoryTypeIndex : 0U, r,
            (r == VK_SUCCESS && mem) ? *mem : NULL,
            (unsigned long long)prevLive, (unsigned long long)liveNow,
            (unsigned long long)liveCount, didTranslate);
        ghost_restore_links(saves, nsave);
        if (didTranslate) _vk_trace("vkAllocateMemory: NV->KHR translated call complete");
        if (r != 0 && allocInfo) {
            char tb[192];
            sprintf_s(tb, sizeof(tb), "vkAllocateMemory FAILED: size=%llu type=%u",
                (unsigned long long)allocInfo->allocationSize, allocInfo->memoryTypeIndex);
            _vk_trace(tb);
        }
        _vk_trace_error("vkAllocateMemory", r);
        return r;
    }
    uint64_t liveNow = 0;
    size_t liveCount = 0;
    ghost_vk_live_snapshot(&liveNow, &liveCount);
    ghost_vk_mem_probe("VKALLOC done vkAllocateMemory size=%llu typeIndex=%u rc=-1 mem=(null) real_unavailable=1 liveBytes=%llu liveCount=%llu",
        allocInfo ? (unsigned long long)allocInfo->allocationSize : 0ULL,
        allocInfo ? allocInfo->memoryTypeIndex : 0U,
        (unsigned long long)liveNow, (unsigned long long)liveCount);
    ghost_restore_links(saves, nsave);
    return -1;
}

/* Hook for vkGetMemoryWin32HandleNV -> delegates to vkGetMemoryWin32HandleKHR */
VkResult WINAPI Hook_vkGetMemoryWin32HandleNV(VkDevice device, VkDeviceMemory memory, uint32_t handleType, void** pHandle) {
    char tb[256]; sprintf_s(tb, sizeof(tb),
        "vkGetMemoryWin32HandleNV: NV->KHR shim! NV handleType=0x%X", handleType);
    _vk_trace(tb);
    g_TracedDevice = device;

    /* Resolve the KHR version from the driver */
    if (!g_Real_vkGetMemoryWin32HandleKHR && g_NextGetDeviceProcAddr && g_TracedDevice) {
        g_Real_vkGetMemoryWin32HandleKHR = (PFN_vkGetMemoryWin32HandleKHR)g_NextGetDeviceProcAddr(g_TracedDevice, "vkGetMemoryWin32HandleKHR");
    }
    if (!g_Real_vkGetMemoryWin32HandleKHR) {
        _vk_trace("vkGetMemoryWin32HandleNV: FAILED - KHR version not available from driver!");
        return -1; /* VK_ERROR_EXTENSION_NOT_PRESENT */
    }

    /* Pack the NV direct parameters into a KHR info struct */
    VkMemoryGetWin32HandleInfoKHR_Ghost khrInfo;
    khrInfo.sType = VK_STRUCTURE_TYPE_MEMORY_GET_WIN32_HANDLE_INFO_KHR;
    khrInfo.pNext = NULL;
    khrInfo.memory = memory;
    khrInfo.handleType = translate_nv_handle_types_to_khr(handleType);

    VkResult r = g_Real_vkGetMemoryWin32HandleKHR(device, &khrInfo, pHandle);
    char tb2[256]; sprintf_s(tb2, sizeof(tb2),
        "vkGetMemoryWin32HandleNV: KHR returned %d, handle=%p", r, pHandle ? *pHandle : NULL);
    _vk_trace(tb2);
    ghost_vk_mem_probe("VKHANDLE exportNV memory=%p handleTypeNV=0x%X khrHandleType=0x%X rc=%d handle=%p",
        memory, handleType, khrInfo.handleType, r, (pHandle && r == 0) ? *pHandle : NULL);
    return r;
}

/* Direct KHR export path.  Without this hook the app receives the driver's
   pointer and the export disappears from the trace, making viewport failures
   impossible to correlate with external-memory setup. */
VkResult WINAPI Hook_vkGetMemoryWin32HandleKHR(VkDevice device, const VkMemoryGetWin32HandleInfoKHR_Ghost* info, void** pHandle) {
    g_TracedDevice = device;
    if (!g_Real_vkGetMemoryWin32HandleKHR && g_NextGetDeviceProcAddr)
        g_Real_vkGetMemoryWin32HandleKHR = (PFN_vkGetMemoryWin32HandleKHR)g_NextGetDeviceProcAddr(device, "vkGetMemoryWin32HandleKHR");
    if (!g_Real_vkGetMemoryWin32HandleKHR) {
        _vk_trace("vkGetMemoryWin32HandleKHR: FAILED - driver has no KHR export");
        return -1;
    }
    VkResult r = g_Real_vkGetMemoryWin32HandleKHR(device, info, pHandle);
    char tb[256];
    sprintf_s(tb, sizeof(tb),
        "vkGetMemoryWin32HandleKHR: memory=%p handleType=0x%X -> %d handle=%p",
        info ? (void*)info->memory : NULL,
        info ? info->handleType : 0,
        r, (pHandle && r == 0) ? *pHandle : NULL);
    _vk_trace(tb);
    ghost_vk_mem_probe("VKHANDLE exportKHR memory=%p handleType=0x%X rc=%d handle=%p",
        info ? info->memory : NULL, info ? info->handleType : 0, r,
        (pHandle && r == 0) ? *pHandle : NULL);
    return r;
}
void WINAPI Hook_vkFreeMemory(VkDevice device, VkDeviceMemory mem, const void* alloc) {
    _vk_trace("vkFreeMemory");
    g_TracedDevice = device; RESOLVE_DEVICE(vkFreeMemory);
    if (g_Real_vkFreeMemory) g_Real_vkFreeMemory(device,mem,alloc);
    uint64_t liveNow = 0;
    size_t liveCount = 0;
    uint64_t tracked = 0;
    if (g_Real_vkFreeMemory)
        tracked = ghost_vk_live_note_free((unsigned long long)mem, &liveNow, &liveCount);
    else
        ghost_vk_live_snapshot(&liveNow, &liveCount);
    ghost_vk_mem_probe("VKFREE vkFreeMemory mem=%p trackedBytes=%llu liveBytes=%llu liveCount=%llu real=%d",
        mem, (unsigned long long)tracked, (unsigned long long)liveNow,
        (unsigned long long)liveCount, g_Real_vkFreeMemory ? 1 : 0);
}
VkResult WINAPI Hook_vkCreateBuffer(VkDevice device, const void* info, const void* alloc, VkBuffer* buf) {
    _vk_trace("vkCreateBuffer");
    g_TracedDevice = device; RESOLVE_DEVICE(vkCreateBuffer);

    /* Drop VkDedicatedAllocationBufferCreateInfoNV; dedicated allocation is
       declared at vkAllocateMemory via the translated KHR struct.  Work on a
       private copy so the app's const create-info chain is left intact. */
    struct VkBufferCreateInfo_Ghost {
        int sType;
        const void* pNext;
        uint32_t flags;
        uint64_t size;
        uint32_t usage;
        uint32_t sharingMode;
        uint32_t queueFamilyIndexCount;
        const uint32_t* pQueueFamilyIndices;
    };
    const VkBufferCreateInfo_Ghost* srcInfo = (const VkBufferCreateInfo_Ghost*)info;
    VkBufferCreateInfo_Ghost bufCopy = {};
    if (srcInfo) bufCopy = *srcInfo;
    char bufOrigChain[256] = {0}, bufCallChain[256] = {0};
    if (srcInfo) ghost_vk_fmt_chain(srcInfo->pNext, bufOrigChain, sizeof(bufOrigChain));
    VkBaseOutStructure_Ghost* prev = (VkBaseOutStructure_Ghost*)&bufCopy;
    VkBaseOutStructure_Ghost* node = srcInfo ? (VkBaseOutStructure_Ghost*)srcInfo->pNext : NULL;
    GhostLinkSave saves[8];
    int nsave = 0;
    while (node) {
        if (node->sType == 1000026001) { /* VK_STRUCTURE_TYPE_DEDICATED_ALLOCATION_BUFFER_CREATE_INFO_NV */
            _vk_trace("vkCreateBuffer: stripped NV dedicated buffer create info");
            ghost_save_link(saves, &nsave, 8, prev);
            prev->pNext = node->pNext;
            node = prev->pNext;
            continue;
        }
        prev = node;
        node = node->pNext;
    }

    if (srcInfo) ghost_vk_fmt_chain(bufCopy.pNext, bufCallChain, sizeof(bufCallChain));
    ghost_vk_mem_probe("VKBUF req vkCreateBuffer size=%llu usage=0x%X flags=0x%X sharingMode=%u queueFamilyCount=%u origChain=[%s] callChain=[%s]",
        srcInfo ? (unsigned long long)srcInfo->size : 0ULL,
        srcInfo ? srcInfo->usage : 0U, srcInfo ? srcInfo->flags : 0U,
        srcInfo ? srcInfo->sharingMode : 0U, srcInfo ? srcInfo->queueFamilyIndexCount : 0U,
        bufOrigChain, bufCallChain);

    if (g_Real_vkCreateBuffer) {
        const void* callInfo = srcInfo ? (const void*)&bufCopy : info;
        VkResult r = g_Real_vkCreateBuffer(device, callInfo, alloc, buf);
        ghost_vk_mem_probe("VKBUF done vkCreateBuffer rc=%d buffer=%p size=%llu usage=0x%X flags=0x%X sharingMode=%u callChain=[%s]",
            r, (r == VK_SUCCESS && buf) ? *buf : NULL,
            srcInfo ? (unsigned long long)srcInfo->size : 0ULL,
            srcInfo ? srcInfo->usage : 0U, srcInfo ? srcInfo->flags : 0U,
            srcInfo ? srcInfo->sharingMode : 0U, bufCallChain);
        ghost_restore_links(saves, nsave);
        _vk_trace_error("vkCreateBuffer", r);
        return r;
    }
    ghost_vk_mem_probe("VKBUF done vkCreateBuffer rc=-1 buffer=(null) real_unavailable=1");
    ghost_restore_links(saves, nsave);
    return -1;
}
VkResult WINAPI Hook_vkBindBufferMemory(VkDevice device, VkBuffer buf, VkDeviceMemory mem, uint64_t offset) {
    char b[128]; sprintf_s(b,sizeof(b),"vkBindBufferMemory: buf=%p mem=%p offset=%llu",buf,mem,offset); _vk_trace(b);
    g_TracedDevice = device; RESOLVE_DEVICE(vkBindBufferMemory);
    if (g_Real_vkBindBufferMemory) {
        return g_Real_vkBindBufferMemory(device,buf,mem,offset);
    }
    return -1;
}
VkResult WINAPI Hook_vkCreateImage(VkDevice device, const void* info, const void* alloc, VkImage* img) {
    _vk_trace("vkCreateImage");
    g_TracedDevice = device; RESOLVE_DEVICE(vkCreateImage);

    /* Phase 2 DCC/Tiling Safety: If the image has VkExternalMemoryImageCreateInfo in pNext,
       force VK_IMAGE_TILING_LINEAR to prevent AMD's hardware swizzle/DCC from producing
       data that HIP cannot interpret. This is the conservative approach. */
    struct VkImageCreateInfo_Ghost {
        int sType;
        const void* pNext;
        uint32_t flags;
        uint32_t imageType;
        uint32_t format;
        uint32_t width; uint32_t height; uint32_t depth;
        uint32_t mipLevels;
        uint32_t arrayLayers;
        uint32_t samples;
        uint32_t tiling;  /* VK_IMAGE_TILING_OPTIMAL=0, VK_IMAGE_TILING_LINEAR=1 */
        uint32_t usage;
        uint32_t sharingMode;
        uint32_t queueFamilyIndexCount;
        const uint32_t* pQueueFamilyIndices;
        uint32_t initialLayout;
    };
    #define VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO 1000072001
    #define VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO_NV 1000056000
    #define VK_STRUCTURE_TYPE_DEDICATED_ALLOCATION_IMAGE_CREATE_INFO_NV 1000026000

    struct VkExternalMemoryImageCreateInfo_Ghost {
        int sType;
        const void* pNext;
        uint32_t handleTypes;
    };
    VkExternalMemoryImageCreateInfo_Ghost khrExtImage;

    /* Work on a private copy of the create info.  The app's VkImageCreateInfo
       is const; permanently changing its tiling made every reused struct create
       linear (no DCC) images, and splicing stack nodes into its pNext left
       dangling pointers. */
    const VkImageCreateInfo_Ghost* srcInfo = (const VkImageCreateInfo_Ghost*)info;
    VkImageCreateInfo_Ghost imageCopy = {};
    if (srcInfo) imageCopy = *srcInfo;
    VkImageCreateInfo_Ghost* imageInfo = srcInfo ? &imageCopy : NULL;
    uint32_t originalTiling = imageInfo ? imageInfo->tiling : 0;
    uint32_t extHandleTypes = 0;
    int overrodeTiling = 0;
    GhostLinkSave saves[16];
    int nsave = 0;
    if (imageInfo) {
        VkBaseOutStructure_Ghost* prev = (VkBaseOutStructure_Ghost*)imageInfo;
        VkBaseOutStructure_Ghost* node = (VkBaseOutStructure_Ghost*)srcInfo->pNext;
        while (node) {
            if (node->sType == VK_STRUCTURE_TYPE_DEDICATED_ALLOCATION_IMAGE_CREATE_INFO_NV) {
                _vk_trace("vkCreateImage: stripped NV dedicated image create info");
                ghost_save_link(saves, &nsave, 16, prev);
                prev->pNext = node->pNext;
                node = prev->pNext;
                continue;
            }
            if (node->sType == VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO_NV) {
                VkExternalMemoryImageCreateInfo_Ghost* nvExt =
                    (VkExternalMemoryImageCreateInfo_Ghost*)node;
                khrExtImage.sType = VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO;
                khrExtImage.pNext = nvExt->pNext;
                khrExtImage.handleTypes = translate_nv_handle_types_to_khr(nvExt->handleTypes);
                ghost_save_link(saves, &nsave, 16, prev);
                prev->pNext = (VkBaseOutStructure_Ghost*)&khrExtImage;
                _vk_trace("vkCreateImage: translated NV external memory image info -> KHR");
                extHandleTypes = khrExtImage.handleTypes;
                /* Only opaque handles are consumed by CUDA/HIP.  D3D resources
                   must keep OPTIMAL tiling; forcing LINEAR on them makes
                   AMDVLK return VK_ERROR_INITIALIZATION_FAILED. */
                if (imageInfo->tiling == 0 && imageInfo->samples == 1 &&
                    (extHandleTypes & (VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT |
                                       VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT))) {
                    _vk_trace("vkCreateImage: OVERRIDE tiling OPTIMAL->LINEAR for NV external memory image");
                    imageInfo->tiling = 1;
                    overrodeTiling = 1;
                }
                prev = (VkBaseOutStructure_Ghost*)&khrExtImage;
                node = (VkBaseOutStructure_Ghost*)khrExtImage.pNext;
                continue;
            }
            if (node->sType == VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO) {
                VkExternalMemoryImageCreateInfo_Ghost* khrExt =
                    (VkExternalMemoryImageCreateInfo_Ghost*)node;
                extHandleTypes = khrExt->handleTypes;
                if (imageInfo->tiling == 0 && imageInfo->samples == 1 &&
                    (extHandleTypes & (VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT |
                                       VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT))) {
                    _vk_trace("vkCreateImage: OVERRIDE tiling OPTIMAL->LINEAR for external memory image (DCC safety)");
                    imageInfo->tiling = 1; /* VK_IMAGE_TILING_LINEAR */
                    overrodeTiling = 1;
                }
            }
            prev = node;
            node = node->pNext;
        }
    }

    if (extHandleTypes && imageInfo) {
        char tb[256];
        sprintf_s(tb, sizeof(tb),
            "vkCreateImage ext: fmt=0x%X %ux%ux%u mip=%u layers=%u samples=%u flags=0x%X usage=0x%X tiling=%u handles=0x%X",
            imageInfo->format, imageInfo->width, imageInfo->height, imageInfo->depth,
            imageInfo->mipLevels, imageInfo->arrayLayers, imageInfo->samples,
            imageInfo->flags, imageInfo->usage, imageInfo->tiling, extHandleTypes);
        _vk_trace(tb);
    }

    if (imageInfo)
        ghost_vk_mem_probe("VKIMG req vkCreateImage fmt=0x%X imageType=%u dims=%ux%ux%u mips=%u layers=%u samples=%u origTiling=%u callTiling=%u overridden=%d flags=0x%X usage=0x%X sharingMode=%u extHandleTypes=0x%X",
            imageInfo->format, imageInfo->imageType, imageInfo->width, imageInfo->height, imageInfo->depth,
            imageInfo->mipLevels, imageInfo->arrayLayers, imageInfo->samples,
            originalTiling, imageInfo->tiling, overrodeTiling,
            imageInfo->flags, imageInfo->usage, imageInfo->sharingMode, extHandleTypes);
    else
        ghost_vk_mem_probe("VKIMG req vkCreateImage info=NULL");

    const void* callInfo = imageInfo ? (const void*)imageInfo : info;
    if (g_Real_vkCreateImage) {
        if (img) *img = 0;
        VkResult r = g_Real_vkCreateImage(device, callInfo, alloc, img);
        ghost_vk_mem_probe("VKIMG done vkCreateImage callTiling=%u origTiling=%u overridden=%d extHandleTypes=0x%X rc=%d image=%p retry=0",
            imageInfo ? imageInfo->tiling : 0U, originalTiling, overrodeTiling, extHandleTypes,
            r, (r == VK_SUCCESS && img) ? *img : NULL);
        if (r != 0) {
            _vk_trace_error("vkCreateImage",r);
            /* LINEAR is not universally supported (depth, multisample, some
               tiled-only formats).  Retry with the app's original tiling so a
               driver refusal cannot turn into a null-image crash upstream. */
            if (overrodeTiling && imageInfo) {
                char tb[192];
                sprintf_s(tb, sizeof(tb),
                    "vkCreateImage: LINEAR failed (%d), retrying original tiling %u", (int)r, originalTiling);
                _vk_trace(tb);
                imageInfo->tiling = originalTiling;
                if (img) *img = 0;
                VkResult r2 = g_Real_vkCreateImage(device, callInfo, alloc, img);
                ghost_vk_mem_probe("VKIMG done vkCreateImage callTiling=%u origTiling=%u overridden=%d extHandleTypes=0x%X rc=%d image=%p retry=1",
                    imageInfo->tiling, originalTiling, overrodeTiling, extHandleTypes,
                    r2, (r2 == VK_SUCCESS && img) ? *img : NULL);
                sprintf_s(tb, sizeof(tb), "vkCreateImage: retry with original tiling returned %d", (int)r2);
                _vk_trace(tb);
                if (r2 != 0) _vk_trace_error("vkCreateImage(retry)",r2);
                ghost_restore_links(saves, nsave);
                return r2;
            }
        }
        ghost_restore_links(saves, nsave);
        return r;
    }
    ghost_vk_mem_probe("VKIMG done vkCreateImage rc=-1 image=(null) real_unavailable=1");
    ghost_restore_links(saves, nsave);
    return -1;
}
VkResult WINAPI Hook_vkCreateImageView(VkDevice device, const void* info, const void* alloc, VkImageView* view) {
    _vk_trace("vkCreateImageView");
    g_TracedDevice = device; RESOLVE_DEVICE(vkCreateImageView);
    if (g_Real_vkCreateImageView) { VkResult r = g_Real_vkCreateImageView(device,info,alloc,view); _vk_trace_error("vkCreateImageView",r); return r; }
    return -1;
}

/* ===== RENDER PASS / FRAMEBUFFER / SHADER HOOKS ===== */
VkResult WINAPI Hook_vkCreateRenderPass(VkDevice device, const void* info, const void* alloc, VkRenderPass* rp) {
    g_TracedDevice = device; RESOLVE_DEVICE(vkCreateRenderPass);
    if (g_Real_vkCreateRenderPass) { VkResult r = g_Real_vkCreateRenderPass(device,info,alloc,rp); _vk_trace_error("vkCreateRenderPass",r); return r; }
    return -1;
}
VkResult WINAPI Hook_vkCreateRenderPass2(VkDevice device, const void* info, const void* alloc, VkRenderPass* rp) {
    g_TracedDevice = device; RESOLVE_DEVICE(vkCreateRenderPass2);
    if (g_Real_vkCreateRenderPass2) { VkResult r = g_Real_vkCreateRenderPass2(device,info,alloc,rp); _vk_trace_error("vkCreateRenderPass2",r); return r; }
    return -1;
}
VkResult WINAPI Hook_vkCreateFramebuffer(VkDevice device, const void* info, const void* alloc, VkFramebuffer* fb) {
    g_TracedDevice = device; RESOLVE_DEVICE(vkCreateFramebuffer);
    if (g_Real_vkCreateFramebuffer) { VkResult r = g_Real_vkCreateFramebuffer(device,info,alloc,fb); _vk_trace_error("vkCreateFramebuffer",r); return r; }
    return -1;
}
VkResult WINAPI Hook_vkCreateShaderModule(VkDevice device, const void* info, const void* alloc, VkShaderModule* sm) {
    _vk_trace("vkCreateShaderModule");
    g_TracedDevice = device; RESOLVE_DEVICE(vkCreateShaderModule);
    if (g_Real_vkCreateShaderModule) {
        const void* callInfo = info;
        uint32_t* rewritten = NULL;
        size_t rewrittenSize = 0;
        uint32_t mergedArrays = 0;
        uint32_t tableBytes = 0;
        if (info) {
            const GhostShaderModuleCreateInfo* cin = (const GhostShaderModuleCreateInfo*)info;
            if (cin->pCode && cin->codeSize >= 65536 && ghost_spv_is_raytracing(cin->pCode, cin->codeSize)) {
                if (ghost_spv_merge_const_array_copies(cin->pCode, cin->codeSize, &rewritten, &rewrittenSize, &mergedArrays, &tableBytes)) {
                    GhostShaderModuleCreateInfo patched = *cin;
                    patched.pCode = rewritten;
                    patched.codeSize = rewrittenSize;
                    callInfo = &patched;
                }
            }
        }
        VkResult r = g_Real_vkCreateShaderModule(device,callInfo,alloc,sm);
        if (rewritten) free(rewritten);
        _vk_trace_error("vkCreateShaderModule",r);
        if (info) {
            const GhostShaderModuleCreateInfo* sci = (const GhostShaderModuleCreateInfo*)info;
            if (sci->pCode && sci->codeSize) {
                static int spvEvtCount = 0;
                if (spvEvtCount < 512 || (spvEvtCount & 63) == 0)
                    ghost_vk_mem_probe("EVT vkCreateShaderModule rc=%d codeSize=%llu", r, (unsigned long long)sci->codeSize);
                spvEvtCount++;
            }
        }
        if (r == VK_SUCCESS && sm && *sm && info) {
            const GhostShaderModuleCreateInfo* ci = (const GhostShaderModuleCreateInfo*)info;
            if (mergedArrays) {
                char rb[192];
                sprintf_s(rb, sizeof(rb), "SPV_REWRITE module=%p stage=Intersection arrays=%u->1 tableBytes=%u newSize=%llu",
                    (void*)*sm, mergedArrays, tableBytes, (unsigned long long)rewrittenSize);
                _vk_trace(rb);
            }
            if (ci->pCode && ci->codeSize >= 20 && ghost_spv_is_raytracing(ci->pCode, ci->codeSize)) {
                char sha[65];
                int ok = ghost_sha256_hex(ci->pCode, ci->codeSize, sha);
                ghost_spv_info_add(*sm, (uint64_t)ci->codeSize, ok ? sha : "unavailable");
                char b[256];
                sprintf_s(b, sizeof(b), "SPV_RT module=%p size=%llu sha256=%s", (void*)*sm,
                    (unsigned long long)ci->codeSize, ok ? sha : "unavailable");
                _vk_trace(b);
                ghost_dump_rt_spv((void*)*sm, ci->pCode, ci->codeSize, ok ? sha : "nohash");
                if (ghost_spv_has_extension(ci->pCode, ci->codeSize, "SPV_NV_shader_invocation_reorder")) {
                    _vk_trace("SER WARNING: shader module still uses SPV_NV_shader_invocation_reorder");
                }
            }
        }
        return r;
    }
    return -1;
}
VkResult WINAPI Hook_vkCreateSampler(VkDevice device, const void* info, const void* alloc, VkSampler* s) {
    _vk_trace("vkCreateSampler");
    g_TracedDevice = device; RESOLVE_DEVICE(vkCreateSampler);
    if (g_Real_vkCreateSampler) { VkResult r = g_Real_vkCreateSampler(device,info,alloc,s); _vk_trace_error("vkCreateSampler",r); return r; }
    return -1;
}

/* ===== DESCRIPTOR HOOKS ===== */

/* Local mirrors of the Vulkan descriptor create-info structs.  Only the
   leading fields the driver reads are declared; the layer never allocates
   or modifies these, it only reads them for tracing. */
struct VkDescriptorPoolSizeLocal {
    int type;
    uint32_t descriptorCount;
};
struct VkDescriptorPoolCreateInfoLocal {
    int sType;
    const void* pNext;
    uint32_t flags;
    uint32_t maxSets;
    uint32_t poolSizeCount;
    const VkDescriptorPoolSizeLocal* pPoolSizes;
};
struct VkDescriptorSetLayoutBindingLocal {
    uint32_t binding;
    int descriptorType;
    uint32_t descriptorCount;
    uint32_t stageFlags;
    const void* pImmutableSamplers;
};
struct VkDescriptorSetLayoutCreateInfoLocal {
    int sType;
    const void* pNext;
    uint32_t flags;
    uint32_t bindingCount;
    const VkDescriptorSetLayoutBindingLocal* pBindings;
};
struct VkDescriptorSetLayoutBindingFlagsCreateInfoLocal {
    int sType;
    const void* pNext;
    uint32_t bindingCount;
    const uint32_t* pBindingFlags;
};
struct VkWriteDescriptorSetLocal {
    int sType;
    const void* pNext;
    void* dstSet;
    uint32_t dstBinding;
    uint32_t dstArrayElement;
    uint32_t descriptorCount;
    int descriptorType;
    const void* pImageInfo;
    const void* pBufferInfo;
    const void* pTexelBufferView;
};
struct VkDescriptorSetAllocateInfoLocal {
    int sType;
    const void* pNext;
    void* descriptorPool;
    uint32_t descriptorSetCount;
    const void* const* pSetLayouts;
};

/* nrend declares its bindless arrays with a near-UINT32_MAX sentinel.  AMD
   reports UINT32_MAX for most update-after-bind limits, but the pool sizing
   path overflows on 0xFFFFFFFF counts and returns VK_ERROR_UNKNOWN.  Clamping
   only the acceleration-structure entry was not enough, so clamp every
   descriptor count to a concrete cap.  GHOST_VK_DESC_MAX=0 disables. */
static uint32_t g_DescMax = 0;
static int g_DescMaxInit = 0;
static uint32_t ghost_desc_max() {
    if (g_DescMaxInit) return g_DescMax;
    g_DescMaxInit = 1;
    char buf[64] = {0};
    DWORD n = GetEnvironmentVariableA("GHOST_VK_DESC_MAX", buf, sizeof(buf));
    if (n == 0 || n >= (DWORD)sizeof(buf)) {
        g_DescMax = 1048576;
    } else {
        g_DescMax = (uint32_t)strtoul(buf, NULL, 0);
    }
    return g_DescMax;
}

static const char* ghost_descriptor_type_name(int t) {
    switch (t) {
        case 0: return "SAMPLER";
        case 1: return "COMBINED_IMAGE_SAMPLER";
        case 2: return "SAMPLED_IMAGE";
        case 3: return "STORAGE_IMAGE";
        case 4: return "UNIFORM_TEXEL_BUFFER";
        case 5: return "STORAGE_TEXEL_BUFFER";
        case 6: return "UNIFORM_BUFFER";
        case 7: return "STORAGE_BUFFER";
        case 8: return "UNIFORM_BUFFER_DYNAMIC";
        case 9: return "STORAGE_BUFFER_DYNAMIC";
        case 10: return "INPUT_ATTACHMENT";
        case 1000138000: return "INLINE_UNIFORM_BLOCK";
        case 1000150000: return "ACCELERATION_STRUCTURE_KHR";
        case 1000165000: return "ACCELERATION_STRUCTURE_NV";
        case 1000351000: return "MUTABLE_EXT";
        default: return "UNKNOWN";
    }
}

static void ghost_trace_pnext_chain(const char* what, const void* pNext) {
    const VkBaseInStructure* h = (const VkBaseInStructure*)pNext;
    int depth = 0;
    while (h && depth < 32) {
        char b[192];
        sprintf_s(b, sizeof(b), "%s pNext[%d] sType=%d", what, depth, h->sType);
        _vk_trace(b);
        h = (const VkBaseInStructure*)h->pNext;
        depth++;
    }
    if (!depth) {
        char b[128];
        sprintf_s(b, sizeof(b), "%s pNext: (none)", what);
        _vk_trace(b);
    }
}

VkResult WINAPI Hook_vkCreateDescriptorSetLayout(VkDevice device, const void* info, const void* alloc, VkDescriptorSetLayout* dsl) {
    _vk_trace("vkCreateDescriptorSetLayout");
    const VkDescriptorSetLayoutCreateInfoLocal* ci = (const VkDescriptorSetLayoutCreateInfoLocal*)info;
    const void* callInfo = info;
    VkDescriptorSetLayoutCreateInfoLocal mod;
    VkDescriptorSetLayoutBindingLocal* bindCopy = NULL;
    if (ci) {
        char b[256];
        sprintf_s(b, sizeof(b), "DSL flags=0x%08X bindingCount=%u", ci->flags, ci->bindingCount);
        _vk_trace(b);
        ghost_trace_pnext_chain("DSL", ci->pNext);
        const VkBaseInStructure* h = (const VkBaseInStructure*)ci->pNext;
        while (h) {
            if (h->sType == 1000161000) {
                const VkDescriptorSetLayoutBindingFlagsCreateInfoLocal* bf =
                    (const VkDescriptorSetLayoutBindingFlagsCreateInfoLocal*)h;
                for (uint32_t i = 0; i < bf->bindingCount && i < 64 && bf->pBindingFlags; i++) {
                    sprintf_s(b, sizeof(b), "DSL bindingFlags[%u]=0x%08X", i, bf->pBindingFlags[i]);
                    _vk_trace(b);
                }
                break;
            }
            h = (const VkBaseInStructure*)h->pNext;
        }
        for (uint32_t i = 0; i < ci->bindingCount && i < 64 && ci->pBindings; i++) {
            const VkDescriptorSetLayoutBindingLocal* bd = &ci->pBindings[i];
            sprintf_s(b, sizeof(b), "DSL binding[%u] type=%s(%d) count=%u stage=0x%08X immutable=%d",
                bd->binding, ghost_descriptor_type_name(bd->descriptorType), bd->descriptorType,
                bd->descriptorCount, bd->stageFlags, bd->pImmutableSamplers ? 1 : 0);
            _vk_trace(b);
        }

        uint32_t descMax = ghost_desc_max();
        if (descMax && ci->pBindings && ci->bindingCount) {
            int need = 0;
            for (uint32_t i = 0; i < ci->bindingCount; i++) {
                if (ci->pBindings[i].descriptorCount > descMax) { need = 1; break; }
            }
            if (need) {
                bindCopy = (VkDescriptorSetLayoutBindingLocal*)HeapAlloc(
                    GetProcessHeap(), 0, ci->bindingCount * sizeof(VkDescriptorSetLayoutBindingLocal));
                if (bindCopy) {
                    memcpy(bindCopy, ci->pBindings, ci->bindingCount * sizeof(VkDescriptorSetLayoutBindingLocal));
                    for (uint32_t i = 0; i < ci->bindingCount; i++) {
                        if (bindCopy[i].descriptorCount > descMax) {
                            sprintf_s(b, sizeof(b), "DSL CLAMP binding[%u] type=%s count %u -> %u",
                                bindCopy[i].binding, ghost_descriptor_type_name(bindCopy[i].descriptorType),
                                bindCopy[i].descriptorCount, descMax);
                            _vk_trace(b);
                            bindCopy[i].descriptorCount = descMax;
                        }
                    }
                    mod = *ci;
                    mod.pBindings = bindCopy;
                    callInfo = &mod;
                }
            }
        }
    }
    g_TracedDevice = device; RESOLVE_DEVICE(vkCreateDescriptorSetLayout);
    if (g_Real_vkCreateDescriptorSetLayout) {
        VkResult r = g_Real_vkCreateDescriptorSetLayout(device, callInfo, alloc, dsl);
        if (bindCopy) HeapFree(GetProcessHeap(), 0, bindCopy);
        _vk_trace_error("vkCreateDescriptorSetLayout", r);
        return r;
    }
    if (bindCopy) HeapFree(GetProcessHeap(), 0, bindCopy);
    return -1;
}
VkResult WINAPI Hook_vkCreateDescriptorPool(VkDevice device, const void* info, const void* alloc, VkDescriptorPool* dp) {
    _vk_trace("vkCreateDescriptorPool");
    const VkDescriptorPoolCreateInfoLocal* ci = (const VkDescriptorPoolCreateInfoLocal*)info;
    const void* callInfo = info;
    VkDescriptorPoolCreateInfoLocal mod;
    VkDescriptorPoolSizeLocal* sizeCopy = NULL;
    if (ci) {
        char b[256];
        sprintf_s(b, sizeof(b), "POOL flags=0x%08X maxSets=%u poolSizeCount=%u", ci->flags, ci->maxSets, ci->poolSizeCount);
        _vk_trace(b);
        ghost_trace_pnext_chain("POOL", ci->pNext);
        for (uint32_t i = 0; i < ci->poolSizeCount && i < 64 && ci->pPoolSizes; i++) {
            const VkDescriptorPoolSizeLocal* ps = &ci->pPoolSizes[i];
            sprintf_s(b, sizeof(b), "POOL size[%u] type=%s(%d) descriptorCount=%u",
                i, ghost_descriptor_type_name(ps->type), ps->type, ps->descriptorCount);
            _vk_trace(b);
        }

        uint32_t descMax = ghost_desc_max();
        if (descMax && ci->pPoolSizes && ci->poolSizeCount) {
            int need = 0;
            for (uint32_t i = 0; i < ci->poolSizeCount; i++) {
                if (ci->pPoolSizes[i].descriptorCount > descMax) { need = 1; break; }
            }
            if (need) {
                sizeCopy = (VkDescriptorPoolSizeLocal*)HeapAlloc(
                    GetProcessHeap(), 0, ci->poolSizeCount * sizeof(VkDescriptorPoolSizeLocal));
                if (sizeCopy) {
                    memcpy(sizeCopy, ci->pPoolSizes, ci->poolSizeCount * sizeof(VkDescriptorPoolSizeLocal));
                    for (uint32_t i = 0; i < ci->poolSizeCount; i++) {
                        if (sizeCopy[i].descriptorCount > descMax) {
                            sprintf_s(b, sizeof(b), "POOL CLAMP size[%u] type=%s count %u -> %u",
                                i, ghost_descriptor_type_name(sizeCopy[i].type),
                                sizeCopy[i].descriptorCount, descMax);
                            _vk_trace(b);
                            sizeCopy[i].descriptorCount = descMax;
                        }
                    }
                    mod = *ci;
                    mod.pPoolSizes = sizeCopy;
                    callInfo = &mod;
                }
            }
        }
    }
    g_TracedDevice = device; RESOLVE_DEVICE(vkCreateDescriptorPool);
    if (g_Real_vkCreateDescriptorPool) {
        VkResult r = g_Real_vkCreateDescriptorPool(device, callInfo, alloc, dp);
        if (sizeCopy) HeapFree(GetProcessHeap(), 0, sizeCopy);
        _vk_trace_error("vkCreateDescriptorPool", r);
        if (ci) {
            const VkDescriptorPoolCreateInfoLocal* eff = (callInfo == &mod) ? &mod : ci;
            uint64_t total = 0;
            for (uint32_t i = 0; i < eff->poolSizeCount && i < 64 && eff->pPoolSizes; ++i)
                total += eff->pPoolSizes[i].descriptorCount;
            ghost_vk_mem_probe("EVT vkCreateDescriptorPool rc=%d maxSets=%u poolSizes=%u totalDescriptors=%llu",
                r, eff->maxSets, eff->poolSizeCount, (unsigned long long)total);
        }
        return r;
    }
    if (sizeCopy) HeapFree(GetProcessHeap(), 0, sizeCopy);
    return -1;
}
VkResult WINAPI Hook_vkAllocateDescriptorSets(VkDevice device, const void* info, VkDescriptorSet* sets) {
    _vk_trace("vkAllocateDescriptorSets");
    const VkDescriptorSetAllocateInfoLocal* ai = (const VkDescriptorSetAllocateInfoLocal*)info;
    if (ai) {
        char b[192];
        sprintf_s(b, sizeof(b), "ALLOC sets=%u pool=%p", ai->descriptorSetCount, ai->descriptorPool);
        _vk_trace(b);
    }
    g_TracedDevice = device; RESOLVE_DEVICE(vkAllocateDescriptorSets);
    if (g_Real_vkAllocateDescriptorSets) {
        VkResult r = g_Real_vkAllocateDescriptorSets(device,info,sets);
        _vk_trace_error("vkAllocateDescriptorSets",r);
        if (ai) {
            static int adsEvtCount = 0;
            if (adsEvtCount < 512 || (adsEvtCount & 63) == 0)
                ghost_vk_mem_probe("EVT vkAllocateDescriptorSets rc=%d sets=%u pool=%p",
                    r, ai->descriptorSetCount, ai->descriptorPool);
            adsEvtCount++;
        }
        return r;
    }
    return -1;
}
static int g_UpdLogCount = 0;
void WINAPI Hook_vkUpdateDescriptorSets(VkDevice device, uint32_t writeCount, const void* pWrites, uint32_t copyCount, const void* pCopies) {
    if (g_UpdLogCount < 64) {
        char b[256];
        sprintf_s(b, sizeof(b), "UPD writes=%u copies=%u", writeCount, copyCount);
        _vk_trace(b);
        const VkWriteDescriptorSetLocal* w = (const VkWriteDescriptorSetLocal*)pWrites;
        for (uint32_t i = 0; i < writeCount && i < 8 && w; i++) {
            sprintf_s(b, sizeof(b), "UPD write[%u] binding=%u first=%u count=%u type=%s(%d)",
                i, w[i].dstBinding, w[i].dstArrayElement, w[i].descriptorCount,
                ghost_descriptor_type_name(w[i].descriptorType), w[i].descriptorType);
            _vk_trace(b);
        }
        g_UpdLogCount++;
    }
    g_TracedDevice = device; RESOLVE_DEVICE(vkUpdateDescriptorSets);
    if (g_Real_vkUpdateDescriptorSets) g_Real_vkUpdateDescriptorSets(device, writeCount, pWrites, copyCount, pCopies);
}

/* ===== COMMAND BUFFER HOOKS ===== */
VkResult WINAPI Hook_vkCreateCommandPool(VkDevice device, const void* info, const void* alloc, VkCommandPool* cp) {
    _vk_trace("vkCreateCommandPool");
    g_TracedDevice = device; RESOLVE_DEVICE(vkCreateCommandPool);
    if (g_Real_vkCreateCommandPool) { VkResult r = g_Real_vkCreateCommandPool(device,info,alloc,cp); _vk_trace_error("vkCreateCommandPool",r); return r; }
    return -1;
}
VkResult WINAPI Hook_vkAllocateCommandBuffers(VkDevice device, const void* info, VkCommandBuffer* cbs) {
    _vk_trace("vkAllocateCommandBuffers");
    g_TracedDevice = device; RESOLVE_DEVICE(vkAllocateCommandBuffers);
    if (g_Real_vkAllocateCommandBuffers) { VkResult r = g_Real_vkAllocateCommandBuffers(device,info,cbs); _vk_trace_error("vkAllocateCommandBuffers",r); return r; }
    return -1;
}
VkResult WINAPI Hook_vkBeginCommandBuffer(VkCommandBuffer cb, const void* info) {
    static int once = 0;
    _vk_trace_hot(&once, "vkBeginCommandBuffer");
    RESOLVE_DEVICE(vkBeginCommandBuffer);
    if (g_Real_vkBeginCommandBuffer) return g_Real_vkBeginCommandBuffer(cb,info);
    return -1;
}
VkResult WINAPI Hook_vkEndCommandBuffer(VkCommandBuffer cb) {
    static int once = 0;
    _vk_trace_hot(&once, "vkEndCommandBuffer");
    RESOLVE_DEVICE(vkEndCommandBuffer);
    if (g_Real_vkEndCommandBuffer) return g_Real_vkEndCommandBuffer(cb);
    return -1;
}

/* ===== COMMAND RECORDING HOOKS ===== */
void WINAPI Hook_vkCmdBeginRenderPass(VkCommandBuffer cb, const void* info, int contents) {
    static int once = 0;
    _vk_trace_hot(&once, "vkCmdBeginRenderPass");
    RESOLVE_DEVICE(vkCmdBeginRenderPass);
    if (g_Real_vkCmdBeginRenderPass) g_Real_vkCmdBeginRenderPass(cb,info,contents);
}
void WINAPI Hook_vkCmdEndRenderPass(VkCommandBuffer cb) {
    static int once = 0;
    _vk_trace_hot(&once, "vkCmdEndRenderPass");
    RESOLVE_DEVICE(vkCmdEndRenderPass);
    if (g_Real_vkCmdEndRenderPass) g_Real_vkCmdEndRenderPass(cb);
}
void WINAPI Hook_vkCmdBindPipeline(VkCommandBuffer cb, int bindPoint, VkPipeline pipeline) {
    static int once = 0;
    char b[128]; sprintf_s(b,sizeof(b),"vkCmdBindPipeline: bindPoint=%d pipeline=%p", bindPoint, pipeline); _vk_trace_hot(&once, b);
    RESOLVE_DEVICE(vkCmdBindPipeline);
    if (g_Real_vkCmdBindPipeline) g_Real_vkCmdBindPipeline(cb,bindPoint,pipeline);
}
void WINAPI Hook_vkCmdDraw(VkCommandBuffer cb, uint32_t vertexCount, uint32_t instanceCount, uint32_t firstVertex, uint32_t firstInstance) {
    static int once = 0;
    char b[128]; sprintf_s(b,sizeof(b),"vkCmdDraw: verts=%u insts=%u",vertexCount,instanceCount); _vk_trace_hot(&once, b);
    RESOLVE_DEVICE(vkCmdDraw);
    if (g_Real_vkCmdDraw) g_Real_vkCmdDraw(cb,vertexCount,instanceCount,firstVertex,firstInstance);
}
void WINAPI Hook_vkCmdDrawIndexed(VkCommandBuffer cb, uint32_t indexCount, uint32_t instanceCount, uint32_t firstIndex, int32_t vertexOffset, uint32_t firstInstance) {
    static int once = 0;
    char b[128]; sprintf_s(b,sizeof(b),"vkCmdDrawIndexed: indices=%u insts=%u",indexCount,instanceCount); _vk_trace_hot(&once, b);
    RESOLVE_DEVICE(vkCmdDrawIndexed);
    if (g_Real_vkCmdDrawIndexed) g_Real_vkCmdDrawIndexed(cb,indexCount,instanceCount,firstIndex,vertexOffset,firstInstance);
}
void WINAPI Hook_vkCmdDispatch(VkCommandBuffer cb, uint32_t gx, uint32_t gy, uint32_t gz) {
    static int once = 0;
    char b[128]; sprintf_s(b,sizeof(b),"vkCmdDispatch: groups=(%u,%u,%u)",gx,gy,gz); _vk_trace_hot(&once, b);
    RESOLVE_DEVICE(vkCmdDispatch);
    if (g_Real_vkCmdDispatch) g_Real_vkCmdDispatch(cb,gx,gy,gz);
}

/* ===== SWAPCHAIN / SYNC HOOKS ===== */
VkResult WINAPI Hook_vkCreateSwapchainKHR(VkDevice device, const void* info, const void* alloc, VkSwapchainKHR* sc) {
    _vk_trace("vkCreateSwapchainKHR");
    g_TracedDevice = device; RESOLVE_DEVICE(vkCreateSwapchainKHR);
    if (g_Real_vkCreateSwapchainKHR) {
        VkResult r = g_Real_vkCreateSwapchainKHR(device,info,alloc,sc);
        _vk_trace_error("vkCreateSwapchainKHR",r);
        return r;
    }
    return -1;
}
VkResult WINAPI Hook_vkCreateFence(VkDevice device, const void* info, const void* alloc, VkFence* f) {
    _vk_trace("vkCreateFence");
    g_TracedDevice = device; RESOLVE_DEVICE(vkCreateFence);
    if (g_Real_vkCreateFence) { VkResult r = g_Real_vkCreateFence(device,info,alloc,f); _vk_trace_error("vkCreateFence",r); return r; }
    return -1;
}
VkResult WINAPI Hook_vkCreateSemaphore(VkDevice device, const void* info, const void* alloc, VkSemaphore* s) {
    _vk_trace("vkCreateSemaphore");
    g_TracedDevice = device; RESOLVE_DEVICE(vkCreateSemaphore);

    /* Phase 3: Detect VkExportSemaphoreCreateInfo in pNext chain and log it */
    #define VK_STRUCTURE_TYPE_EXPORT_SEMAPHORE_CREATE_INFO 1000077000
    if (info) {
        VkBaseOutStructure_Ghost* node = (VkBaseOutStructure_Ghost*)((VkBaseOutStructure_Ghost*)info)->pNext;
        while (node) {
            if (node->sType == VK_STRUCTURE_TYPE_EXPORT_SEMAPHORE_CREATE_INFO) {
                /* VkExportSemaphoreCreateInfo { sType, pNext, handleTypes } */
                uint32_t handleTypes = *(uint32_t*)((char*)node + sizeof(int) + sizeof(void*));
                char tb[256]; sprintf_s(tb, sizeof(tb),
                    "vkCreateSemaphore: EXPORT semaphore detected! handleTypes=0x%X (OpaqueWin32=0x2)", handleTypes);
                _vk_trace(tb);
            }
            node = node->pNext;
        }
    }

    if (g_Real_vkCreateSemaphore) { VkResult r = g_Real_vkCreateSemaphore(device,info,alloc,s); _vk_trace_error("vkCreateSemaphore",r); return r; }
    return -1;
}

/* Phase 3: Semaphore handle export/import trace hooks */
typedef VkResult (WINAPI *PFN_vkGetSemaphoreWin32HandleKHR)(VkDevice, const void*, void**);
typedef VkResult (WINAPI *PFN_vkImportSemaphoreWin32HandleKHR)(VkDevice, const void*);
static PFN_vkGetSemaphoreWin32HandleKHR g_Real_vkGetSemaphoreWin32HandleKHR = NULL;
static PFN_vkImportSemaphoreWin32HandleKHR g_Real_vkImportSemaphoreWin32HandleKHR = NULL;

VkResult WINAPI Hook_vkGetSemaphoreWin32HandleKHR(VkDevice device, const void* pGetInfo, void** pHandle) {
    _vk_trace("vkGetSemaphoreWin32HandleKHR: TRACE — exporting semaphore handle");
    g_TracedDevice = device;
    if (!g_Real_vkGetSemaphoreWin32HandleKHR && g_NextGetDeviceProcAddr && g_TracedDevice) {
        g_Real_vkGetSemaphoreWin32HandleKHR = (PFN_vkGetSemaphoreWin32HandleKHR)g_NextGetDeviceProcAddr(g_TracedDevice, "vkGetSemaphoreWin32HandleKHR");
    }
    if (g_Real_vkGetSemaphoreWin32HandleKHR) {
        VkResult r = g_Real_vkGetSemaphoreWin32HandleKHR(device, pGetInfo, pHandle);
        char tb[128]; sprintf_s(tb, sizeof(tb), "vkGetSemaphoreWin32HandleKHR: returned %d, handle=%p", r, pHandle ? *pHandle : NULL);
        _vk_trace(tb);
        return r;
    }
    _vk_trace("vkGetSemaphoreWin32HandleKHR: FAILED - real function not available!");
    return -1;
}

VkResult WINAPI Hook_vkImportSemaphoreWin32HandleKHR(VkDevice device, const void* pImportInfo) {
    _vk_trace("vkImportSemaphoreWin32HandleKHR: TRACE — importing semaphore handle");
    g_TracedDevice = device;
    if (!g_Real_vkImportSemaphoreWin32HandleKHR && g_NextGetDeviceProcAddr && g_TracedDevice) {
        g_Real_vkImportSemaphoreWin32HandleKHR = (PFN_vkImportSemaphoreWin32HandleKHR)g_NextGetDeviceProcAddr(g_TracedDevice, "vkImportSemaphoreWin32HandleKHR");
    }
    if (g_Real_vkImportSemaphoreWin32HandleKHR) {
        VkResult r = g_Real_vkImportSemaphoreWin32HandleKHR(device, pImportInfo);
        char tb[128]; sprintf_s(tb, sizeof(tb), "vkImportSemaphoreWin32HandleKHR: returned %d", r);
        _vk_trace(tb);
        return r;
    }
    _vk_trace("vkImportSemaphoreWin32HandleKHR: FAILED - real function not available!");
    return -1;
}

/* Phase 2: Hook_vkGetPhysicalDeviceExternalBufferProperties
   Report that the AMD driver supports external buffer sharing with opaque Win32 handles.
   This prevents Omniverse from aborting interop when the driver's response is conservative. */
typedef void (WINAPI *PFN_vkGetPhysicalDeviceExternalBufferProperties)(VkPhysicalDevice, const void*, void*);
static PFN_vkGetPhysicalDeviceExternalBufferProperties g_Real_vkGetPhysicalDeviceExternalBufferProperties = NULL;

void WINAPI Hook_vkGetPhysicalDeviceExternalBufferProperties(VkPhysicalDevice pd, const void* pExternalBufferInfo, void* pExternalBufferProperties) {
    _vk_trace("vkGetPhysicalDeviceExternalBufferProperties: intercepting for interop compatibility");
    
    if (!g_Real_vkGetPhysicalDeviceExternalBufferProperties) {
        VkInstance inst = get_instance_for_device(pd);
        RESOLVE_INSTANCE(vkGetPhysicalDeviceExternalBufferProperties, inst);
    }
    if (g_Real_vkGetPhysicalDeviceExternalBufferProperties) {
        g_Real_vkGetPhysicalDeviceExternalBufferProperties(pd, pExternalBufferInfo, pExternalBufferProperties);
    }
    
    /* VkExternalBufferProperties { sType, pNext, externalMemoryProperties }
       externalMemoryProperties { externalMemoryFeatures, exportFromImportedHandleTypes, compatibleHandleTypes }
       We patch externalMemoryFeatures to include VK_EXTERNAL_MEMORY_FEATURE_EXPORTABLE_BIT (0x1)
       and VK_EXTERNAL_MEMORY_FEATURE_IMPORTABLE_BIT (0x2) if not already set */
    if (pExternalBufferProperties) {
        /* VkExternalBufferProperties x64 layout: sType(4) + pad(4) + pNext(8)
           puts externalMemoryProperties at offset 16, not 12. */
        struct GhostExternalBufferProperties {
            int sType;
            void* pNext;
            uint32_t externalMemoryFeatures;
        };
        uint32_t* features = &((GhostExternalBufferProperties*)pExternalBufferProperties)->externalMemoryFeatures;
        uint32_t orig = *features;
        *features |= 0x1 | 0x2; /* EXPORTABLE | IMPORTABLE */
        if (orig != *features) {
            char tb[256]; sprintf_s(tb, sizeof(tb),
                "vkGetPhysicalDeviceExternalBufferProperties: PATCHED features 0x%X -> 0x%X (added EXPORTABLE|IMPORTABLE)", orig, *features);
            _vk_trace(tb);
        }
    }
}

/* ===== PHYSICAL DEVICE FEATURE / QUEUE HOOKS ===== */
void WINAPI Hook_vkGetPhysicalDeviceFeatures(VkPhysicalDevice pd, void* features) {
    _vk_trace("vkGetPhysicalDeviceFeatures");
    if (!g_Real_vkGetPhysicalDeviceFeatures) { VkInstance inst = get_instance_for_device(pd); RESOLVE_INSTANCE(vkGetPhysicalDeviceFeatures, inst); }
    if (g_Real_vkGetPhysicalDeviceFeatures) g_Real_vkGetPhysicalDeviceFeatures(pd,features);
}
void WINAPI Hook_vkGetPhysicalDeviceFeatures2(VkPhysicalDevice pd, void* features) {
    _vk_trace("vkGetPhysicalDeviceFeatures2");
    if (!g_Real_vkGetPhysicalDeviceFeatures2) { VkInstance inst = get_instance_for_device(pd); RESOLVE_INSTANCE(vkGetPhysicalDeviceFeatures2, inst); }
    if (g_Real_vkGetPhysicalDeviceFeatures2) g_Real_vkGetPhysicalDeviceFeatures2(pd,features);

    /* VK_NV/EXT_ray_tracing_invocation_reorder: the spoofed RTX 2080 Ti is
       Turing and has no SER.  AmdVLK reports the feature as true, which makes
       Isaac compile SPV_NV_shader_invocation_reorder shaders that LLPC cannot
       handle.  Force the feature off so the renderer takes its non-SER path. */
    if (features) {
        VkBaseOutStructure* next = (VkBaseOutStructure*)((VkBaseOutStructure*)features)->pNext;
        while (next) {
            if (next->sType == 1000490000) { /* VkPhysicalDeviceRayTracingInvocationReorderFeaturesNV/EXT */
                struct GhostRayTracingInvocationReorderFeatures* ser =
                    (struct GhostRayTracingInvocationReorderFeatures*)next;
                if (ser->rayTracingInvocationReorder != 0) {
                    ser->rayTracingInvocationReorder = 0;
                    _vk_trace("SER STRIP: forced rayTracingInvocationReorder = VK_FALSE");
                }
            }
            next = next->pNext;
        }
    }
}
void WINAPI Hook_vkGetPhysicalDeviceQueueFamilyProperties(VkPhysicalDevice pd, uint32_t* count, void* props) {
    char b[128]; sprintf_s(b,sizeof(b),"vkGetPhysicalDeviceQueueFamilyProperties: count=%s", count ? "querying" : "null"); _vk_trace(b);
    if (!g_Real_vkGetPhysicalDeviceQueueFamilyProperties) { VkInstance inst = get_instance_for_device(pd); RESOLVE_INSTANCE(vkGetPhysicalDeviceQueueFamilyProperties, inst); }
    if (g_Real_vkGetPhysicalDeviceQueueFamilyProperties) g_Real_vkGetPhysicalDeviceQueueFamilyProperties(pd,count,props);
}


/* ===== NV SPECIFIC STUBS: Safe stubs for missing NV extension functions ===== */
struct VkExternalImageFormatPropertiesNV {
    VkImageFormatProperties imageFormatProperties;
    uint32_t externalMemoryFeatures;
    uint32_t exportFromImportedHandleTypes;
    uint32_t compatibleHandleTypes;
};

static VkResult WINAPI Hook_vkGetPhysicalDeviceExternalImageFormatPropertiesNV(
    VkPhysicalDevice physicalDevice, int format, int type, int tiling,
    int usage, int flags, int externalHandleType,
    struct VkExternalImageFormatPropertiesNV* pExternalImageFormatProperties) {
    _vk_trace("NV STUB: vkGetPhysicalDeviceExternalImageFormatPropertiesNV called (spoofing support)");
    if (pExternalImageFormatProperties) {
        memset(pExternalImageFormatProperties, 0, sizeof(struct VkExternalImageFormatPropertiesNV));
        /* VK_EXTERNAL_MEMORY_FEATURE_EXPORTABLE_BIT_NV = 0x2, VK_EXTERNAL_MEMORY_FEATURE_IMPORTABLE_BIT_NV = 0x4 */
        pExternalImageFormatProperties->externalMemoryFeatures = 0x2 | 0x4;
        /* VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT_NV = 0x1 */
        pExternalImageFormatProperties->exportFromImportedHandleTypes = 0x1;
        pExternalImageFormatProperties->compatibleHandleTypes = 0x1;
    }
    return VK_SUCCESS;
}

static VkResult WINAPI Hook_vkGetPhysicalDeviceCooperativeMatrixPropertiesNV(VkPhysicalDevice pd, uint32_t* pCount, void* pProps) {
    _vk_trace("NV STUB: vkGetPhysicalDeviceCooperativeMatrixPropertiesNV called");
    if (pCount && !pProps) *pCount = 0;
    return VK_SUCCESS;
}

static VkResult WINAPI Hook_vkGetPhysicalDeviceSupportedFramebufferMixedSamplesCombinationsNV(VkPhysicalDevice pd, uint32_t* pCount, void* pProps) {
    _vk_trace("NV STUB: vkGetPhysicalDeviceSupportedFramebufferMixedSamplesCombinationsNV called");
    if (pCount && !pProps) *pCount = 0;
    return VK_SUCCESS;
}

static VkResult WINAPI Hook_vkGetPhysicalDeviceOpticalFlowImageFormatsNV(VkPhysicalDevice pd, const void* pInfo, uint32_t* pCount, void* pProps) {
    _vk_trace("NV STUB: vkGetPhysicalDeviceOpticalFlowImageFormatsNV called");
    if (pCount && !pProps) *pCount = 0;
    return VK_SUCCESS;
}

static VkResult WINAPI Hook_vkGetPhysicalDeviceCooperativeVectorPropertiesNV(VkPhysicalDevice pd, uint32_t* pCount, void* pProps) {
    _vk_trace("NV STUB: vkGetPhysicalDeviceCooperativeVectorPropertiesNV called");
    if (pCount && !pProps) *pCount = 0;
    return VK_SUCCESS;
}

static VkResult WINAPI nv_nop_query_stub() {
    _vk_trace("NV NOP STUB: universal fallback called (returning 0)");
    return VK_SUCCESS;
}

/* ================================================================ */
/* vkGetInstanceProcAddr / vkGetDeviceProcAddr — MASTER DISPATCHERS */
/* ================================================================ */
__declspec(dllexport) PFN_vkVoidFunction WINAPI vkGetDeviceProcAddr(VkDevice device, const char* pName);

__declspec(dllexport) PFN_vkVoidFunction WINAPI vkGetInstanceProcAddr(VkInstance instance, const char* pName) {
    char tb[256]; sprintf_s(tb, sizeof(tb), "vkGetInstanceProcAddr: %s", pName); _vk_trace(tb);

    if (strcmp(pName, "vkGetInstanceProcAddr") == 0) return (PFN_vkVoidFunction)vkGetInstanceProcAddr;
    if (strcmp(pName, "vkGetDeviceProcAddr") == 0) return (PFN_vkVoidFunction)vkGetDeviceProcAddr;
    if (strcmp(pName, "vkCreateInstance") == 0) return (PFN_vkVoidFunction)Hook_vkCreateInstance;
    if (strcmp(pName, "vkCreateDevice") == 0) return (PFN_vkVoidFunction)Hook_vkCreateDevice;
    
    if (strcmp(pName, "vkEnumeratePhysicalDevices") == 0) return (PFN_vkVoidFunction)Hook_vkEnumeratePhysicalDevices;
    if (strcmp(pName, "vkEnumeratePhysicalDeviceGroups") == 0 ||
        strcmp(pName, "vkEnumeratePhysicalDeviceGroupsKHR") == 0)
        return (PFN_vkVoidFunction)Hook_vkEnumeratePhysicalDeviceGroups;
    
    if (strcmp(pName, "vkGetPhysicalDeviceProperties") == 0) return (PFN_vkVoidFunction)Hook_vkGetPhysicalDeviceProperties;
    if (strcmp(pName, "vkGetPhysicalDeviceProperties2") == 0) return (PFN_vkVoidFunction)Hook_vkGetPhysicalDeviceProperties2;
    if (strcmp(pName, "vkGetPhysicalDeviceProperties2KHR") == 0) return (PFN_vkVoidFunction)Hook_vkGetPhysicalDeviceProperties2;
    if (strcmp(pName, "vkEnumerateDeviceExtensionProperties") == 0) return (PFN_vkVoidFunction)Hook_vkEnumerateDeviceExtensionProperties;
    
    if (strcmp(pName, "vkGetPhysicalDeviceMemoryProperties") == 0) return (PFN_vkVoidFunction)Hook_vkGetPhysicalDeviceMemoryProperties;
    if (strcmp(pName, "vkGetPhysicalDeviceMemoryProperties2") == 0) return (PFN_vkVoidFunction)Hook_vkGetPhysicalDeviceMemoryProperties2;
    if (strcmp(pName, "vkGetPhysicalDeviceMemoryProperties2KHR") == 0) return (PFN_vkVoidFunction)Hook_vkGetPhysicalDeviceMemoryProperties2;

    /* Physical device feature/queue hooks (instance-level) */
    if (strcmp(pName, "vkGetPhysicalDeviceFeatures") == 0) return (PFN_vkVoidFunction)Hook_vkGetPhysicalDeviceFeatures;
    if (strcmp(pName, "vkGetPhysicalDeviceFeatures2") == 0) return (PFN_vkVoidFunction)Hook_vkGetPhysicalDeviceFeatures2;
    if (strcmp(pName, "vkGetPhysicalDeviceFeatures2KHR") == 0) return (PFN_vkVoidFunction)Hook_vkGetPhysicalDeviceFeatures2;
    if (strcmp(pName, "vkGetPhysicalDeviceQueueFamilyProperties") == 0) return (PFN_vkVoidFunction)Hook_vkGetPhysicalDeviceQueueFamilyProperties;
    if (strcmp(pName, "vkGetPhysicalDeviceExternalBufferProperties") == 0) return (PFN_vkVoidFunction)Hook_vkGetPhysicalDeviceExternalBufferProperties;
    if (strcmp(pName, "vkGetPhysicalDeviceExternalBufferPropertiesKHR") == 0) return (PFN_vkVoidFunction)Hook_vkGetPhysicalDeviceExternalBufferProperties;

    /* Synchronization2 submits can also be fetched through the instance
       dispatcher; return the keyed-mutex remapping hooks. */
    if (strcmp(pName, "vkQueueSubmit") == 0) return (PFN_vkVoidFunction)Hook_vkQueueSubmit;
    if (strcmp(pName, "vkQueueSubmit2") == 0) return (PFN_vkVoidFunction)Hook_vkQueueSubmit2;
    if (strcmp(pName, "vkQueueSubmit2KHR") == 0) return (PFN_vkVoidFunction)Hook_vkQueueSubmit2KHR;

    /* ===== NV EXTENSION SAFETY NET =====
       When we spoof vendorID=0x10DE, the app assumes NV-proprietary functions exist.
       AMD's driver returns NULL for these -> app crashes calling NULL.
       Solution: Return safe NOP stubs for ANY NV-specific function the app asks for. */
    
    /* Catch ALL NV-proprietary instance-level functions */
    if (strstr(pName, "NV") || strstr(pName, "Nv")) {
        /* Check if AMD driver actually has it (some NV funcs are actually supported) */
        PFN_vkVoidFunction real = NULL;
        PFN_vkGetInstanceProcAddr disp = get_dispatch(instance);
        if (disp) real = disp(instance, pName);

        if (real) return real; /* AMD actually supports it, use real impl */
        
        /* Check if we have a specific safe stub for this NV function */
        if (strcmp(pName, "vkGetPhysicalDeviceExternalImageFormatPropertiesNV") == 0) return (PFN_vkVoidFunction)Hook_vkGetPhysicalDeviceExternalImageFormatPropertiesNV;
        if (strcmp(pName, "vkGetPhysicalDeviceCooperativeMatrixPropertiesNV") == 0) return (PFN_vkVoidFunction)Hook_vkGetPhysicalDeviceCooperativeMatrixPropertiesNV;
        if (strcmp(pName, "vkGetPhysicalDeviceSupportedFramebufferMixedSamplesCombinationsNV") == 0) return (PFN_vkVoidFunction)Hook_vkGetPhysicalDeviceSupportedFramebufferMixedSamplesCombinationsNV;
        if (strcmp(pName, "vkGetPhysicalDeviceOpticalFlowImageFormatsNV") == 0) return (PFN_vkVoidFunction)Hook_vkGetPhysicalDeviceOpticalFlowImageFormatsNV;
        if (strcmp(pName, "vkGetPhysicalDeviceCooperativeVectorPropertiesNV") == 0) return (PFN_vkVoidFunction)Hook_vkGetPhysicalDeviceCooperativeVectorPropertiesNV;
        
        /* AMD doesn't have it - return a safe NOP stub */
        char msg[256]; sprintf_s(msg, sizeof(msg), "NV SAFETY NET: returning NOP stub for %s (AMD returned NULL)", pName);
        _vk_trace(msg);
        return (PFN_vkVoidFunction)nv_nop_query_stub;
    }

    PFN_vkGetInstanceProcAddr dispatch = get_dispatch(instance);
    if (dispatch) {
        return dispatch(instance, pName);
    }

    /* We are a Vulkan layer. If we don't know the function and don't have a next layer dispatch,
       we MUST return NULL. Calling GetProcAddress(vulkan-1.dll) causes an infinite loop! */
    return NULL;
}

__declspec(dllexport) PFN_vkVoidFunction WINAPI vkGetDeviceProcAddr(VkDevice device, const char* pName) {
    char tb[256]; sprintf_s(tb, sizeof(tb), "vkGetDeviceProcAddr: %s", pName); _vk_trace(tb);
    g_TracedDevice = device;

    if (strcmp(pName, "vkGetDeviceProcAddr") == 0) return (PFN_vkVoidFunction)vkGetDeviceProcAddr;
    
    /* Pipeline creation */
    if (strcmp(pName, "vkCreateGraphicsPipelines") == 0) return (PFN_vkVoidFunction)Hook_vkCreateGraphicsPipelines;
    if (strcmp(pName, "vkCreateComputePipelines") == 0) return (PFN_vkVoidFunction)Hook_vkCreateComputePipelines;
    if (strcmp(pName, "vkCreateRayTracingPipelinesKHR") == 0) return (PFN_vkVoidFunction)Hook_vkCreateRayTracingPipelinesKHR;
    if (strcmp(pName, "vkCreatePipelineLayout") == 0) return (PFN_vkVoidFunction)Hook_vkCreatePipelineLayout;
    /* Queue operations */
    if (strcmp(pName, "vkGetDeviceQueue") == 0) return (PFN_vkVoidFunction)Hook_vkGetDeviceQueue;
    if (strcmp(pName, "vkQueueSubmit") == 0) return (PFN_vkVoidFunction)Hook_vkQueueSubmit;
    if (strcmp(pName, "vkQueueSubmit2") == 0) return (PFN_vkVoidFunction)Hook_vkQueueSubmit2;
    if (strcmp(pName, "vkQueueSubmit2KHR") == 0) return (PFN_vkVoidFunction)Hook_vkQueueSubmit2KHR;
    if (strcmp(pName, "vkQueueBindSparse") == 0) return (PFN_vkVoidFunction)Hook_vkQueueBindSparse;
    if (strcmp(pName, "vkCreateAccelerationStructureKHR") == 0) return (PFN_vkVoidFunction)Hook_vkCreateAccelerationStructureKHR;
    if (strcmp(pName, "vkGetAccelerationStructureBuildSizesKHR") == 0) return (PFN_vkVoidFunction)Hook_vkGetAccelerationStructureBuildSizesKHR;
    if (strcmp(pName, "vkBuildAccelerationStructuresKHR") == 0) return (PFN_vkVoidFunction)Hook_vkBuildAccelerationStructuresKHR;
    if (strcmp(pName, "vkCmdBuildAccelerationStructuresKHR") == 0) return (PFN_vkVoidFunction)Hook_vkCmdBuildAccelerationStructuresKHR;
    if (strcmp(pName, "vkCmdBuildAccelerationStructuresIndirectKHR") == 0) return (PFN_vkVoidFunction)Hook_vkCmdBuildAccelerationStructuresIndirectKHR;
    if (strcmp(pName, "vkCmdTraceRaysKHR") == 0) return (PFN_vkVoidFunction)Hook_vkCmdTraceRaysKHR;
    if (strcmp(pName, "vkCmdTraceRaysIndirectKHR") == 0) return (PFN_vkVoidFunction)Hook_vkCmdTraceRaysIndirectKHR;
    if (strcmp(pName, "vkQueuePresentKHR") == 0) return (PFN_vkVoidFunction)Hook_vkQueuePresentKHR;
    if (strcmp(pName, "vkQueueWaitIdle") == 0) return (PFN_vkVoidFunction)Hook_vkQueueWaitIdle;
    if (strcmp(pName, "vkDeviceWaitIdle") == 0) return (PFN_vkVoidFunction)Hook_vkDeviceWaitIdle;
    /* Memory / Buffer / Image */
    if (strcmp(pName, "vkAllocateMemory") == 0) return (PFN_vkVoidFunction)Hook_vkAllocateMemory;
    if (strcmp(pName, "vkGetMemoryWin32HandleNV") == 0) return (PFN_vkVoidFunction)Hook_vkGetMemoryWin32HandleNV;
    if (strcmp(pName, "vkGetMemoryWin32HandleKHR") == 0) return (PFN_vkVoidFunction)Hook_vkGetMemoryWin32HandleKHR;
    if (strcmp(pName, "vkFreeMemory") == 0) return (PFN_vkVoidFunction)Hook_vkFreeMemory;
    if (strcmp(pName, "vkCreateBuffer") == 0) return (PFN_vkVoidFunction)Hook_vkCreateBuffer;
    if (strcmp(pName, "vkBindBufferMemory") == 0) return (PFN_vkVoidFunction)Hook_vkBindBufferMemory;
    if (strcmp(pName, "vkCreateImage") == 0) return (PFN_vkVoidFunction)Hook_vkCreateImage;
    if (strcmp(pName, "vkCreateImageView") == 0) return (PFN_vkVoidFunction)Hook_vkCreateImageView;
    /* Render pass / Framebuffer / Shader */
    if (strcmp(pName, "vkCreateRenderPass") == 0) return (PFN_vkVoidFunction)Hook_vkCreateRenderPass;
    if (strcmp(pName, "vkCreateRenderPass2") == 0) return (PFN_vkVoidFunction)Hook_vkCreateRenderPass2;
    if (strcmp(pName, "vkCreateRenderPass2KHR") == 0) return (PFN_vkVoidFunction)Hook_vkCreateRenderPass2;
    if (strcmp(pName, "vkCreateFramebuffer") == 0) return (PFN_vkVoidFunction)Hook_vkCreateFramebuffer;
    if (strcmp(pName, "vkCreateShaderModule") == 0) return (PFN_vkVoidFunction)Hook_vkCreateShaderModule;
    if (strcmp(pName, "vkCreateSampler") == 0) return (PFN_vkVoidFunction)Hook_vkCreateSampler;
    /* Descriptors */
    if (strcmp(pName, "vkCreateDescriptorSetLayout") == 0) return (PFN_vkVoidFunction)Hook_vkCreateDescriptorSetLayout;
    if (strcmp(pName, "vkCreateDescriptorPool") == 0) return (PFN_vkVoidFunction)Hook_vkCreateDescriptorPool;
    if (strcmp(pName, "vkAllocateDescriptorSets") == 0) return (PFN_vkVoidFunction)Hook_vkAllocateDescriptorSets;
    if (strcmp(pName, "vkUpdateDescriptorSets") == 0) return (PFN_vkVoidFunction)Hook_vkUpdateDescriptorSets;
    /* Command buffers */
    if (strcmp(pName, "vkCreateCommandPool") == 0) return (PFN_vkVoidFunction)Hook_vkCreateCommandPool;
    if (strcmp(pName, "vkAllocateCommandBuffers") == 0) return (PFN_vkVoidFunction)Hook_vkAllocateCommandBuffers;
    if (strcmp(pName, "vkBeginCommandBuffer") == 0) return (PFN_vkVoidFunction)Hook_vkBeginCommandBuffer;
    if (strcmp(pName, "vkEndCommandBuffer") == 0) return (PFN_vkVoidFunction)Hook_vkEndCommandBuffer;
    /* Command recording */
    if (strcmp(pName, "vkCmdBeginRenderPass") == 0) return (PFN_vkVoidFunction)Hook_vkCmdBeginRenderPass;
    if (strcmp(pName, "vkCmdEndRenderPass") == 0) return (PFN_vkVoidFunction)Hook_vkCmdEndRenderPass;
    if (strcmp(pName, "vkCmdBindPipeline") == 0) return (PFN_vkVoidFunction)Hook_vkCmdBindPipeline;
    if (strcmp(pName, "vkCmdDraw") == 0) return (PFN_vkVoidFunction)Hook_vkCmdDraw;
    if (strcmp(pName, "vkCmdDrawIndexed") == 0) return (PFN_vkVoidFunction)Hook_vkCmdDrawIndexed;
    if (strcmp(pName, "vkCmdDispatch") == 0) return (PFN_vkVoidFunction)Hook_vkCmdDispatch;
    /* Swapchain / Sync */
    if (strcmp(pName, "vkCreateSwapchainKHR") == 0) return (PFN_vkVoidFunction)Hook_vkCreateSwapchainKHR;
    if (strcmp(pName, "vkCreateFence") == 0) return (PFN_vkVoidFunction)Hook_vkCreateFence;
    if (strcmp(pName, "vkCreateSemaphore") == 0) return (PFN_vkVoidFunction)Hook_vkCreateSemaphore;
    if (strcmp(pName, "vkGetSemaphoreWin32HandleKHR") == 0) return (PFN_vkVoidFunction)Hook_vkGetSemaphoreWin32HandleKHR;
    if (strcmp(pName, "vkImportSemaphoreWin32HandleKHR") == 0) return (PFN_vkVoidFunction)Hook_vkImportSemaphoreWin32HandleKHR;

    if (g_NextGetDeviceProcAddr) {
        return g_NextGetDeviceProcAddr(device, pName);
    }
    
    return NULL;
}

__declspec(dllexport) PFN_vkVoidFunction WINAPI vk_layerGetPhysicalDeviceProcAddr(VkInstance instance, const char* pName) {
    return vkGetInstanceProcAddr(instance, pName);
}

typedef struct {
    int sType;
    void* pNext;
    uint32_t loaderLayerInterfaceVersion;
    PFN_vkGetInstanceProcAddr pfnGetInstanceProcAddr;
    PFN_vkGetDeviceProcAddr pfnGetDeviceProcAddr;
    void* pfnGetPhysicalDeviceProcAddr;
} VkNegotiateLayerInterface;

__declspec(dllexport) int WINAPI vkNegotiateLoaderLayerInterfaceVersion(VkNegotiateLayerInterface* pVersionStruct) {
    _vk_trace("vkNegotiateLoaderLayerInterfaceVersion CALLED");
    if (pVersionStruct->loaderLayerInterfaceVersion >= 2) {
        pVersionStruct->pfnGetInstanceProcAddr = vkGetInstanceProcAddr;
        pVersionStruct->pfnGetDeviceProcAddr = vkGetDeviceProcAddr;
        pVersionStruct->pfnGetPhysicalDeviceProcAddr = (void*)vk_layerGetPhysicalDeviceProcAddr;
    }
    return 0; // VK_SUCCESS
}
} /* extern "C" */

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hinstDLL);
        _vk_trace("DllMain DLL_PROCESS_ATTACH");
        // Preloading removed to prevent Loader Lock deadlocks
    }
    return TRUE;
}
"#.to_string();

    let vulkan_cpp_path = paths.spoof.join("ghost_vulkan_layer.cpp");
    let vulkan_dll_path = paths.spoof.join("ghost_vulkan_layer.dll");
    let _ = std::fs::write(&vulkan_cpp_path, vulkan_layer_code);
    
    let _ = std::fs::remove_file(&vulkan_dll_path);
    if true {
        let mut compiled = false;
        let vswhere = ghost_caps::vswhere_path();
        
        let vulkan_def_path = paths.spoof.join("ghost_vulkan.def");
        let vulkan_def_content = "LIBRARY ghost_vulkan_layer\nEXPORTS\n    vkGetInstanceProcAddr\n    vkGetDeviceProcAddr\n    vkCreateInstance\n    vkEnumerateInstanceExtensionProperties\n    vkEnumerateInstanceLayerProperties\n    vkEnumerateInstanceVersion\n    vkNegotiateLoaderLayerInterfaceVersion\n";
        let _ = std::fs::write(&vulkan_def_path, vulkan_def_content);

        if vswhere.exists() {
            if let Ok(output) = std::process::Command::new(&vswhere).args(&["-latest", "-products", "*", "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "installationPath"]).output() {
                let mut path_str = String::from_utf8_lossy(&output.stdout).trim().to_string();
if path_str.is_empty() { path_str = ghost_caps::fallback_vs_installation().map(|p| p.to_string_lossy().to_string()).unwrap_or_default(); }
                if !path_str.is_empty() {
                    let vcvars = std::path::Path::new(&path_str).join("VC\\Auxiliary\\Build\\vcvars64.bat");
                    if vcvars.exists() {
                        let bat_path = std::env::temp_dir().join("ghost_vulkan_build.bat");
                        // ARCHITECT'S WELD: Added /MT for static linking
                        let bat_content = format!(
                            "@echo off\r\ncall \"{}\"\r\ncl.exe /LD /MT /O2 \"{}\" /Fe\"{}\" /link /DEF:\"{}\" /MACHINE:X64 kernel32.lib user32.lib advapi32.lib\r\n",
                            vcvars.display(), vulkan_cpp_path.display(), vulkan_dll_path.display(), vulkan_def_path.display()
                        );
                        let _ = std::fs::write(&bat_path, bat_content);
                        let out = std::process::Command::new("cmd").current_dir(build_scratch_dir()).args(&["/C", bat_path.to_str().unwrap()]).output();
                        if let Ok(o) = out {
                            if o.status.success() { 
                                compiled = true; 
                                println!("[GHOST] Vulkan ICD Layer Compiled Successfully via MSVC."); 
                            } else {
                                println!("[GHOST] Vulkan ICD Layer MSVC Compilation Failed:");
                                println!("{}", String::from_utf8_lossy(&o.stdout));
                                println!("{}", String::from_utf8_lossy(&o.stderr));
                            }
                        } else {
                            println!("[GHOST] Failed to launch cmd for Vulkan build.");
                        }
                        let _ = std::fs::remove_file(bat_path);
                    }
                }
            }
        }
        if !compiled {
            let out = std::process::Command::new("cl.exe").current_dir(build_scratch_dir()).args(&["/LD", "/MT", "/O2", vulkan_cpp_path.to_str().unwrap(), &format!("/Fe{}", vulkan_dll_path.display()), "/link", &format!("/DEF:{}", vulkan_def_path.display())]).output();
            if let Ok(o) = out {
                if o.status.success() { 
                    println!("[GHOST] Vulkan ICD Layer Compiled via Fallback."); 
                } else {
                    println!("[GHOST] Vulkan ICD Layer Fallback Compilation Failed:");
                    println!("{}", String::from_utf8_lossy(&o.stdout));
                    println!("{}", String::from_utf8_lossy(&o.stderr));
                }
            }
        }
    }
    
    // --- CUDA-VULKAN INTEROP BRIDGE (ghost_cuda_interop.dll) ---
    // Implements the 7 missing CUDA external memory/semaphore functions
    // that ZLUDA stubs out as CUDA_ERROR_NOT_SUPPORTED. These bridge
    // directly to the HIP equivalents in amdhip64_7.dll.
    let cuda_interop_code = r#"
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include <share.h>

/* ================================================================ */
/* Ghost CUDA-Vulkan Interop Bridge                                  */
/* Bridges cuImportExternalMemory -> hipImportExternalMemory etc.     */
/* ================================================================ */

/* === Trace === */
static void _interop_trace(const char* msg) {
    char buf[16] = {0};
    DWORD tn = GetEnvironmentVariableA("GHOST_TRACE", buf, sizeof(buf)); if (!(tn > 0 && !(tn == 1 && buf[0] == '0'))) return;
    FILE* f;
    char tp[MAX_PATH];
    GetTempPathA(MAX_PATH, tp);
    strcat_s(tp, "ghost_trace.log");
    f = _fsopen(tp, "a", 0x40);
    if (f) {
        SYSTEMTIME st; GetLocalTime(&st);
        fprintf(f, "[%02d:%02d:%02d.%03d] [T:%lu] [CUDA-INTEROP] %s\n",
            st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, GetCurrentThreadId(), msg);
        fclose(f);
    }
}

/* ================================================================ */
/* MEMORY DIAGNOSTIC PROBE (marker-gated, interop bridge)           */
/*   ghostproof\mem_probe.on -> ghostproof\mem_probe.log            */
/* ================================================================ */
static volatile LONG g_InteropProbeLock = 0;
static FILE* g_InteropProbeFile = NULL;
static int ghost_interop_proof_path(char* out, size_t cap, const char* leaf) {
    char dir[1024];
    DWORD n = GetEnvironmentVariableA("GHOST_PROOF_DIR", dir, (DWORD)sizeof(dir));
    if (n == 0 || n >= (DWORD)sizeof(dir)) { if (cap) out[0] = 0; return 0; }
    if (_snprintf_s(out, cap, _TRUNCATE, "%s\\%s", dir, leaf) < 0) { if (cap) out[0] = 0; return 0; }
    return 1;
}

static int ghost_interop_probe_on(void) {
    char onp[1024];
    if (!ghost_interop_proof_path(onp, sizeof(onp), "mem_probe.on")) return 0;
    return GetFileAttributesA(onp) != INVALID_FILE_ATTRIBUTES;
}
static void ghost_interop_probe_lock(void) {
    while (InterlockedCompareExchange(&g_InteropProbeLock, 1, 0) != 0) Sleep(0);
}
static void ghost_interop_probe_unlock(void) {
    InterlockedExchange(&g_InteropProbeLock, 0);
}
static void ghost_interop_probe(const char* fmt, ...) {
    if (!ghost_interop_probe_on()) return;
    char msg[768];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    msg[sizeof(msg) - 1] = 0;
    ghost_interop_probe_lock();
    if (!g_InteropProbeFile) {
        char proof_log[1024];
        if (ghost_interop_proof_path(proof_log, sizeof(proof_log), "mem_probe.log"))
            g_InteropProbeFile = _fsopen(proof_log, "a", 0x40);
    }
    if (g_InteropProbeFile) {
        SYSTEMTIME st;
        GetLocalTime(&st);
        char line[1200];
        int n = _snprintf_s(line, sizeof(line), _TRUNCATE,
            "[%02d:%02d:%02d.%03d] PID=%lu TID=%lu [INTEROP] %s\n",
            st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
            (unsigned long)GetCurrentProcessId(), (unsigned long)GetCurrentThreadId(), msg);
        if (n > 0) {
            fwrite(line, 1, (size_t)n, g_InteropProbeFile);
            fflush(g_InteropProbeFile);
        }
    }
    ghost_interop_probe_unlock();
}

/* === CUDA type definitions (matching cuda.h) === */
typedef int CUresult;
#define CUDA_SUCCESS 0
#define CUDA_ERROR_NOT_SUPPORTED 801
#define CUDA_ERROR_INVALID_VALUE 1
#define CUDA_ERROR_INVALID_HANDLE 400
#define CUDA_ERROR_OPERATING_SYSTEM 304

typedef void* CUexternalMemory;
typedef void* CUexternalSemaphore;
typedef void* CUstream;
typedef unsigned long long CUdeviceptr;

/* CUDA external memory handle types */
#define CU_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD 1
#define CU_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32 2
#define CU_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT 3
#define CU_EXTERNAL_MEMORY_HANDLE_TYPE_D3D12_HEAP 4
#define CU_EXTERNAL_MEMORY_HANDLE_TYPE_D3D12_RESOURCE 5
#define CU_EXTERNAL_MEMORY_HANDLE_TYPE_D3D11_RESOURCE 6
#define CU_EXTERNAL_MEMORY_HANDLE_TYPE_D3D11_RESOURCE_KMT 7

/* CUDA external semaphore handle types */
#define CU_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_FD 1
#define CU_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32 2
#define CU_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_KMT 3
#define CU_EXTERNAL_SEMAPHORE_HANDLE_TYPE_D3D12_FENCE 4
#define CU_EXTERNAL_SEMAPHORE_HANDLE_TYPE_D3D11_FENCE 5
#define CU_EXTERNAL_SEMAPHORE_HANDLE_TYPE_TIMELINE_SEMAPHORE_FD 9
#define CU_EXTERNAL_SEMAPHORE_HANDLE_TYPE_TIMELINE_SEMAPHORE_WIN32 10

/* CUDA_EXTERNAL_MEMORY_HANDLE_DESC - matches cuda.h layout */
typedef struct {
    unsigned int type;
    union {
        int fd;
        struct { void* handle; const void* name; } win32;
    } handle;
    unsigned long long size;
    unsigned int flags;
    unsigned int reserved[16];
} CUDA_EXTERNAL_MEMORY_HANDLE_DESC;

/* CUDA_EXTERNAL_MEMORY_BUFFER_DESC */
typedef struct {
    unsigned long long offset;
    unsigned long long size;
    unsigned int flags;
    unsigned int reserved[16];
} CUDA_EXTERNAL_MEMORY_BUFFER_DESC;

/* CUDA_ARRAY3D_DESCRIPTOR (x64) */
typedef struct {
    size_t Width;
    size_t Height;
    size_t Depth;
    unsigned int Format;      /* CUarray_format */
    unsigned int NumChannels;
    unsigned int Flags;
} CUDA_ARRAY3D_DESCRIPTOR;

/* CUDA_EXTERNAL_MEMORY_MIPMAPPED_ARRAY_DESC (x64) */
typedef struct {
    unsigned long long offset;
    CUDA_ARRAY3D_DESCRIPTOR arrayDesc;
    unsigned int numLevels;
    unsigned int reserved[16];
} CUDA_EXTERNAL_MEMORY_MIPMAPPED_ARRAY_DESC;

/* CUDA_EXTERNAL_SEMAPHORE_HANDLE_DESC */
typedef struct {
    unsigned int type;
    union {
        int fd;
        struct { void* handle; const void* name; } win32;
    } handle;
    unsigned int flags;
    unsigned int reserved[16];
} CUDA_EXTERNAL_SEMAPHORE_HANDLE_DESC;

/* CUDA_EXTERNAL_SEMAPHORE_SIGNAL_PARAMS */
typedef struct {
    struct {
        struct { unsigned long long value; } fence;
        union { unsigned long long key; } keyedMutex;
        unsigned int reserved[12];
    } params;
    unsigned int flags;
    unsigned int reserved[16];
} CUDA_EXTERNAL_SEMAPHORE_SIGNAL_PARAMS;

/* CUDA_EXTERNAL_SEMAPHORE_WAIT_PARAMS — same layout as signal */
typedef CUDA_EXTERNAL_SEMAPHORE_SIGNAL_PARAMS CUDA_EXTERNAL_SEMAPHORE_WAIT_PARAMS;

/* === HIP type definitions (matching hip_runtime_api.h) === */
typedef int hipError_t;
#define hipSuccess 0

typedef void* hipExternalMemory_t;
typedef void* hipExternalSemaphore_t;
typedef void* hipStream_t;
typedef void* hipMipmappedArray_t;

/* hipExternalMemoryHandleType — values match CUDA exactly */
typedef unsigned int hipExternalMemoryHandleType;
/* hipExternalSemaphoreHandleType — values match CUDA exactly */
typedef unsigned int hipExternalSemaphoreHandleType;

/* hipExternalMemoryHandleDesc - matches HIP layout */
typedef struct {
    hipExternalMemoryHandleType type;
    union {
        int fd;
        struct { void* handle; const void* name; } win32;
    } handle;
    unsigned long long size;
    unsigned int flags;
    unsigned int reserved[16];
} hipExternalMemoryHandleDesc;

/* hipExternalMemoryBufferDesc */
typedef struct {
    unsigned long long offset;
    unsigned long long size;
    unsigned int flags;
    unsigned int reserved[16];
} hipExternalMemoryBufferDesc;

/* hipChannelFormatDesc / hipExtent / hipExternalMemoryMipmappedArrayDesc
   (x64, matching hip_runtime_api.h). */
typedef struct {
    int x, y, z, w;
    int f; /* hipChannelFormatKind: 0=signed, 1=unsigned, 2=float */
} hipChannelFormatDesc;

typedef struct {
    size_t width, height, depth;
} hipExtent;

typedef struct {
    unsigned long long offset;
    hipChannelFormatDesc formatDesc;
    hipExtent extent;
    unsigned int flags;
    unsigned int numLevels;
} hipExternalMemoryMipmappedArrayDesc;

/* CUDA and HIP use different layouts for the external mipmapped-array
   descriptor.  The previous direct cast fed width/height/depth into the
   channel bit-width fields, so hip::CheckArrayFormat rejected every
   Vulkan-image import. */
static int ghost_translate_mipmap_desc(const CUDA_EXTERNAL_MEMORY_MIPMAPPED_ARRAY_DESC* c,
                                       hipExternalMemoryMipmappedArrayDesc* h) {
    if (!c || !h) return 0;
    unsigned int fmt = c->arrayDesc.Format;
    int bits = 0, kind = -1;
    switch (fmt) {
        case 0x01: bits = 8;  kind = 1; break; /* UINT8  */
        case 0x02: bits = 16; kind = 1; break; /* UINT16 */
        case 0x03: bits = 32; kind = 1; break; /* UINT32 */
        case 0x08: bits = 8;  kind = 0; break; /* SINT8  */
        case 0x09: bits = 16; kind = 0; break; /* SINT16 */
        case 0x0a: bits = 32; kind = 0; break; /* SINT32 */
        case 0x10: bits = 16; kind = 2; break; /* HALF   */
        case 0x20: bits = 32; kind = 2; break; /* FLOAT  */
        default: return 0;
    }
    unsigned int n = c->arrayDesc.NumChannels;
    if (n < 1 || n > 4) return 0;
    memset(h, 0, sizeof(*h));
    h->offset = c->offset;
    h->formatDesc.f = kind;
    if (n >= 1) h->formatDesc.x = bits;
    if (n >= 2) h->formatDesc.y = bits;
    if (n >= 3) h->formatDesc.z = bits;
    if (n >= 4) h->formatDesc.w = bits;
    h->extent.width = c->arrayDesc.Width;
    h->extent.height = c->arrayDesc.Height;
    h->extent.depth = c->arrayDesc.Depth;
    h->flags = c->arrayDesc.Flags & 0x0F;
    h->numLevels = c->numLevels ? c->numLevels : 1;
    return 1;
}

/* hipExternalSemaphoreHandleDesc */
typedef struct {
    hipExternalSemaphoreHandleType type;
    union {
        int fd;
        struct { void* handle; const void* name; } win32;
    } handle;
    unsigned int flags;
    unsigned int reserved[16];
} hipExternalSemaphoreHandleDesc;

typedef CUDA_EXTERNAL_SEMAPHORE_SIGNAL_PARAMS hipExternalSemaphoreSignalParams;
typedef CUDA_EXTERNAL_SEMAPHORE_WAIT_PARAMS hipExternalSemaphoreWaitParams;

/* === HIP function pointers (resolved dynamically from amdhip64_7.dll) === */
typedef hipError_t (*PFN_hipImportExternalMemory)(hipExternalMemory_t*, const hipExternalMemoryHandleDesc*);
typedef hipError_t (*PFN_hipExternalMemoryGetMappedBuffer)(void**, hipExternalMemory_t, const hipExternalMemoryBufferDesc*);
typedef hipError_t (*PFN_hipExternalMemoryGetMappedMipmappedArray)(hipMipmappedArray_t*, hipExternalMemory_t, const hipExternalMemoryMipmappedArrayDesc*);
typedef hipError_t (*PFN_hipDestroyExternalMemory)(hipExternalMemory_t);
typedef hipError_t (*PFN_hipImportExternalSemaphore)(hipExternalSemaphore_t*, const hipExternalSemaphoreHandleDesc*);
typedef hipError_t (*PFN_hipSignalExternalSemaphoresAsync)(const hipExternalSemaphore_t*, const hipExternalSemaphoreSignalParams*, unsigned int, hipStream_t);
typedef hipError_t (*PFN_hipWaitExternalSemaphoresAsync)(const hipExternalSemaphore_t*, const hipExternalSemaphoreWaitParams*, unsigned int, hipStream_t);
typedef hipError_t (*PFN_hipDestroyExternalSemaphore)(hipExternalSemaphore_t);
typedef hipError_t (*PFN_hipStreamSynchronize)(hipStream_t);

static PFN_hipImportExternalMemory g_hipImportExternalMemory = NULL;
static PFN_hipExternalMemoryGetMappedBuffer g_hipExternalMemoryGetMappedBuffer = NULL;
static PFN_hipExternalMemoryGetMappedMipmappedArray g_hipExternalMemoryGetMappedMipmappedArray = NULL;
static PFN_hipDestroyExternalMemory g_hipDestroyExternalMemory = NULL;
static PFN_hipImportExternalSemaphore g_hipImportExternalSemaphore = NULL;
static PFN_hipSignalExternalSemaphoresAsync g_hipSignalExternalSemaphoresAsync = NULL;
static PFN_hipWaitExternalSemaphoresAsync g_hipWaitExternalSemaphoresAsync = NULL;
static PFN_hipDestroyExternalSemaphore g_hipDestroyExternalSemaphore = NULL;
static PFN_hipStreamSynchronize g_hipStreamSynchronize = NULL;

static HMODULE g_HipDll = NULL;
static int g_SemaphoreBruteForce = 0; /* Fallback flag if semaphore import fails */

static CUresult hip_to_cuda(hipError_t err) {
    if (err == 0) return CUDA_SUCCESS;
    return CUDA_ERROR_OPERATING_SYSTEM;
}

static int ensure_hip() {
    if (g_HipDll) return 1;
    g_HipDll = LoadLibraryA("amdhip64_7.dll");
    if (!g_HipDll) g_HipDll = LoadLibraryA("amdhip64.dll");
    if (!g_HipDll) {
        _interop_trace("FATAL: Cannot load amdhip64_7.dll or amdhip64.dll!");
        return 0;
    }
    _interop_trace("amdhip64 loaded successfully for interop bridge");
    g_hipImportExternalMemory = (PFN_hipImportExternalMemory)GetProcAddress(g_HipDll, "hipImportExternalMemory");
    g_hipExternalMemoryGetMappedBuffer = (PFN_hipExternalMemoryGetMappedBuffer)GetProcAddress(g_HipDll, "hipExternalMemoryGetMappedBuffer");
    g_hipExternalMemoryGetMappedMipmappedArray = (PFN_hipExternalMemoryGetMappedMipmappedArray)GetProcAddress(g_HipDll, "hipExternalMemoryGetMappedMipmappedArray");
    g_hipDestroyExternalMemory = (PFN_hipDestroyExternalMemory)GetProcAddress(g_HipDll, "hipDestroyExternalMemory");
    g_hipImportExternalSemaphore = (PFN_hipImportExternalSemaphore)GetProcAddress(g_HipDll, "hipImportExternalSemaphore");
    g_hipSignalExternalSemaphoresAsync = (PFN_hipSignalExternalSemaphoresAsync)GetProcAddress(g_HipDll, "hipSignalExternalSemaphoresAsync");
    g_hipWaitExternalSemaphoresAsync = (PFN_hipWaitExternalSemaphoresAsync)GetProcAddress(g_HipDll, "hipWaitExternalSemaphoresAsync");
    g_hipDestroyExternalSemaphore = (PFN_hipDestroyExternalSemaphore)GetProcAddress(g_HipDll, "hipDestroyExternalSemaphore");
    g_hipStreamSynchronize = (PFN_hipStreamSynchronize)GetProcAddress(g_HipDll, "hipStreamSynchronize");
    
    char tb[512];
    sprintf_s(tb, sizeof(tb), "HIP functions resolved: mem=%p buf=%p mip=%p dmem=%p sem=%p sig=%p wait=%p dsem=%p sync=%p",
        g_hipImportExternalMemory, g_hipExternalMemoryGetMappedBuffer, g_hipExternalMemoryGetMappedMipmappedArray,
        g_hipDestroyExternalMemory, g_hipImportExternalSemaphore, g_hipSignalExternalSemaphoresAsync,
        g_hipWaitExternalSemaphoresAsync, g_hipDestroyExternalSemaphore, g_hipStreamSynchronize);
    _interop_trace(tb);
    return 1;
}

/* ================================================================ */
/* 1. cuImportExternalMemory                                         */
/* ================================================================ */
extern "C" __declspec(dllexport) CUresult WINAPI Ghost_cuImportExternalMemory(
    CUexternalMemory* extMem_out,
    const CUDA_EXTERNAL_MEMORY_HANDLE_DESC* memHandleDesc)
{
    if (!ensure_hip() || !g_hipImportExternalMemory) {
        _interop_trace("cuImportExternalMemory: HIP not available!");
        return CUDA_ERROR_NOT_SUPPORTED;
    }
    if (!extMem_out || !memHandleDesc) return CUDA_ERROR_INVALID_VALUE;

    char tb[512];
    sprintf_s(tb, sizeof(tb), "cuImportExternalMemory: type=%u handle=%p size=%llu flags=0x%X",
        memHandleDesc->type, memHandleDesc->handle.win32.handle,
        memHandleDesc->size, memHandleDesc->flags);
    _interop_trace(tb);

    /* Build HIP descriptor — struct layouts are intentionally identical */
    hipExternalMemoryHandleDesc hipDesc;
    memset(&hipDesc, 0, sizeof(hipDesc));
    hipDesc.type = (hipExternalMemoryHandleType)memHandleDesc->type;
    hipDesc.handle.win32.handle = memHandleDesc->handle.win32.handle;
    hipDesc.handle.win32.name = memHandleDesc->handle.win32.name;
    hipDesc.size = memHandleDesc->size;
    hipDesc.flags = memHandleDesc->flags;

    hipError_t err = g_hipImportExternalMemory((hipExternalMemory_t*)extMem_out, &hipDesc);
    
    sprintf_s(tb, sizeof(tb), "cuImportExternalMemory: hipImportExternalMemory returned %d, extMem=%p",
        err, extMem_out ? *extMem_out : NULL);
    _interop_trace(tb);

    CUresult crc = hip_to_cuda(err);
    if (memHandleDesc->type == 1)
        ghost_interop_probe("EXTMEM cuImportExternalMemory type=%u fd=%d size=%llu flags=0x%X rc=%d hipErr=%d extMem=%p",
            memHandleDesc->type, memHandleDesc->handle.fd, memHandleDesc->size, memHandleDesc->flags,
            (int)crc, (int)err, (crc == CUDA_SUCCESS) ? *extMem_out : NULL);
    else
        ghost_interop_probe("EXTMEM cuImportExternalMemory type=%u handle=%p name=%p size=%llu flags=0x%X rc=%d hipErr=%d extMem=%p",
            memHandleDesc->type, memHandleDesc->handle.win32.handle, memHandleDesc->handle.win32.name,
            memHandleDesc->size, memHandleDesc->flags, (int)crc, (int)err,
            (crc == CUDA_SUCCESS) ? *extMem_out : NULL);
    return crc;
}

/* ================================================================ */
/* 2. cuExternalMemoryGetMappedBuffer                                */
/* ================================================================ */
extern "C" __declspec(dllexport) CUresult WINAPI Ghost_cuExternalMemoryGetMappedBuffer(
    CUdeviceptr* devPtr,
    CUexternalMemory extMem,
    const CUDA_EXTERNAL_MEMORY_BUFFER_DESC* bufferDesc)
{
    if (!ensure_hip() || !g_hipExternalMemoryGetMappedBuffer) {
        _interop_trace("cuExternalMemoryGetMappedBuffer: HIP not available!");
        return CUDA_ERROR_NOT_SUPPORTED;
    }
    if (!devPtr || !bufferDesc) return CUDA_ERROR_INVALID_VALUE;

    char tb[256];
    sprintf_s(tb, sizeof(tb), "cuExternalMemoryGetMappedBuffer: extMem=%p offset=%llu size=%llu",
        extMem, bufferDesc->offset, bufferDesc->size);
    _interop_trace(tb);

    hipExternalMemoryBufferDesc hipBuf;
    memset(&hipBuf, 0, sizeof(hipBuf));
    hipBuf.offset = bufferDesc->offset;
    hipBuf.size = bufferDesc->size;
    hipBuf.flags = bufferDesc->flags;

    void* ptr = NULL;
    hipError_t err = g_hipExternalMemoryGetMappedBuffer(&ptr, (hipExternalMemory_t)extMem, &hipBuf);
    *devPtr = (CUdeviceptr)ptr;

    sprintf_s(tb, sizeof(tb), "cuExternalMemoryGetMappedBuffer: returned %d, devPtr=%p", err, ptr);
    _interop_trace(tb);

    CUresult crc = hip_to_cuda(err);
    ghost_interop_probe("EXTMEM cuExternalMemoryGetMappedBuffer extMem=%p offset=%llu size=%llu flags=0x%X rc=%d hipErr=%d devPtr=%p",
        extMem, bufferDesc->offset, bufferDesc->size, bufferDesc->flags,
        (int)crc, (int)err, (void*)(uintptr_t)*devPtr);
    return crc;
}

/* ================================================================ */
/* 3. cuExternalMemoryGetMappedMipmappedArray                        */
/* ================================================================ */
extern "C" __declspec(dllexport) CUresult WINAPI Ghost_cuExternalMemoryGetMappedMipmappedArray(
    void* mipmap,
    CUexternalMemory extMem,
    const CUDA_EXTERNAL_MEMORY_MIPMAPPED_ARRAY_DESC* mipmapDesc)
{
    if (!ensure_hip() || !g_hipExternalMemoryGetMappedMipmappedArray) {
        _interop_trace("cuExternalMemoryGetMappedMipmappedArray: HIP not available!");
        return CUDA_ERROR_NOT_SUPPORTED;
    }
    if (!mipmap || !mipmapDesc) return CUDA_ERROR_INVALID_VALUE;

    _interop_trace("cuExternalMemoryGetMappedMipmappedArray: bridging to HIP");

    *(void**)mipmap = NULL;
    hipExternalMemoryMipmappedArrayDesc hipDesc;
    if (!ghost_translate_mipmap_desc(mipmapDesc, &hipDesc)) {
        _interop_trace("cuExternalMemoryGetMappedMipmappedArray: unsupported CUDA array descriptor");
        ghost_interop_probe("EXTMEM cuExternalMemoryGetMappedMipmappedArray extMem=%p offset=%llu fmt=0x%X ch=%u w=%llu h=%llu d=%llu flags=0x%X levels=%u rc=1 unsupported_desc=1 mipmap=(null)",
            extMem, mipmapDesc->offset, mipmapDesc->arrayDesc.Format, mipmapDesc->arrayDesc.NumChannels,
            (unsigned long long)mipmapDesc->arrayDesc.Width, (unsigned long long)mipmapDesc->arrayDesc.Height,
            (unsigned long long)mipmapDesc->arrayDesc.Depth, mipmapDesc->arrayDesc.Flags, mipmapDesc->numLevels);
        return CUDA_ERROR_INVALID_VALUE;
    }

    hipError_t err = g_hipExternalMemoryGetMappedMipmappedArray(
        (hipMipmappedArray_t*)mipmap,
        (hipExternalMemory_t)extMem,
        &hipDesc);

    char tb[256];
    sprintf_s(tb, sizeof(tb), "cuExternalMemoryGetMappedMipmappedArray: returned %d (fmt=0x%X ch=%u %llux%llux%llu lv=%u)",
        err, mipmapDesc->arrayDesc.Format, mipmapDesc->arrayDesc.NumChannels,
        (unsigned long long)mipmapDesc->arrayDesc.Width,
        (unsigned long long)mipmapDesc->arrayDesc.Height,
        (unsigned long long)mipmapDesc->arrayDesc.Depth, mipmapDesc->numLevels);
    _interop_trace(tb);

    CUresult crc = hip_to_cuda(err);
    ghost_interop_probe("EXTMEM cuExternalMemoryGetMappedMipmappedArray extMem=%p offset=%llu fmt=0x%X ch=%u w=%llu h=%llu d=%llu flags=0x%X levels=%u rc=%d hipErr=%d mipmap=%p",
        extMem, mipmapDesc->offset, mipmapDesc->arrayDesc.Format, mipmapDesc->arrayDesc.NumChannels,
        (unsigned long long)mipmapDesc->arrayDesc.Width, (unsigned long long)mipmapDesc->arrayDesc.Height,
        (unsigned long long)mipmapDesc->arrayDesc.Depth, mipmapDesc->arrayDesc.Flags, mipmapDesc->numLevels,
        (int)crc, (int)err, (crc == CUDA_SUCCESS) ? *(void**)mipmap : NULL);
    return crc;
}

/* ================================================================ */
/* 4. cuDestroyExternalMemory                                        */
/* ================================================================ */
extern "C" __declspec(dllexport) CUresult WINAPI Ghost_cuDestroyExternalMemory(
    CUexternalMemory extMem)
{
    if (!ensure_hip() || !g_hipDestroyExternalMemory) return CUDA_ERROR_NOT_SUPPORTED;
    _interop_trace("cuDestroyExternalMemory");
    CUresult crc = hip_to_cuda(g_hipDestroyExternalMemory((hipExternalMemory_t)extMem));
    ghost_interop_probe("EXTMEM cuDestroyExternalMemory extMem=%p rc=%d", extMem, (int)crc);
    return crc;
}

/* ================================================================ */
/* 5. cuImportExternalSemaphore                                      */
/* ================================================================ */
extern "C" __declspec(dllexport) CUresult WINAPI Ghost_cuImportExternalSemaphore(
    CUexternalSemaphore* extSem_out,
    const CUDA_EXTERNAL_SEMAPHORE_HANDLE_DESC* semHandleDesc)
{
    if (!ensure_hip() || !g_hipImportExternalSemaphore) {
        _interop_trace("cuImportExternalSemaphore: HIP not available!");
        return CUDA_ERROR_NOT_SUPPORTED;
    }
    if (!extSem_out || !semHandleDesc) return CUDA_ERROR_INVALID_VALUE;

    char tb[256];
    sprintf_s(tb, sizeof(tb), "cuImportExternalSemaphore: type=%u handle=%p flags=0x%X",
        semHandleDesc->type, semHandleDesc->handle.win32.handle, semHandleDesc->flags);
    _interop_trace(tb);

    hipExternalSemaphoreHandleDesc hipDesc;
    memset(&hipDesc, 0, sizeof(hipDesc));
    hipDesc.type = (hipExternalSemaphoreHandleType)semHandleDesc->type;
    hipDesc.handle.win32.handle = semHandleDesc->handle.win32.handle;
    hipDesc.handle.win32.name = semHandleDesc->handle.win32.name;
    hipDesc.flags = semHandleDesc->flags;

    hipError_t err = g_hipImportExternalSemaphore((hipExternalSemaphore_t*)extSem_out, &hipDesc);
    
    sprintf_s(tb, sizeof(tb), "cuImportExternalSemaphore: returned %d, extSem=%p", err, *extSem_out);
    _interop_trace(tb);

    /* If HIP doesn't support semaphores on this platform, activate brute-force fallback */
    if (err != 0) {
        _interop_trace("WARNING: hipImportExternalSemaphore FAILED - activating brute-force sync fallback!");
        g_SemaphoreBruteForce = 1;
        /* Return success anyway - we'll use stream synchronize instead */
        *extSem_out = (CUexternalSemaphore)(uintptr_t)0xDEADBEEF;
        ghost_interop_probe("SEM cuImportExternalSemaphore type=%u handle=%p flags=0x%X rc=0 hipErr=%d fallback=1 extSem=%p",
            semHandleDesc->type, semHandleDesc->handle.win32.handle, semHandleDesc->flags,
            (int)err, *extSem_out);
        return CUDA_SUCCESS;
    }

    ghost_interop_probe("SEM cuImportExternalSemaphore type=%u handle=%p flags=0x%X rc=0 hipErr=0 fallback=0 extSem=%p",
        semHandleDesc->type, semHandleDesc->handle.win32.handle, semHandleDesc->flags, *extSem_out);
    return CUDA_SUCCESS;
}

/* ================================================================ */
/* 6. cuSignalExternalSemaphoresAsync                                */
/* ================================================================ */
extern "C" __declspec(dllexport) CUresult WINAPI Ghost_cuSignalExternalSemaphoresAsync(
    const CUexternalSemaphore* extSemArray,
    const CUDA_EXTERNAL_SEMAPHORE_SIGNAL_PARAMS* paramsArray,
    unsigned int numExtSems,
    CUstream stream)
{
    if (!ensure_hip()) return CUDA_ERROR_NOT_SUPPORTED;
    
    char tb[128];
    sprintf_s(tb, sizeof(tb), "cuSignalExternalSemaphoresAsync: count=%u stream=%p bruteForce=%d",
        numExtSems, stream, g_SemaphoreBruteForce);
    _interop_trace(tb);

    if (g_SemaphoreBruteForce) {
        /* Brute-force: synchronize the stream to ensure all work is done */
        if (g_hipStreamSynchronize) {
            g_hipStreamSynchronize((hipStream_t)stream);
        }
        return CUDA_SUCCESS;
    }

    if (!g_hipSignalExternalSemaphoresAsync) return CUDA_ERROR_NOT_SUPPORTED;
    
    hipError_t err = g_hipSignalExternalSemaphoresAsync(
        (const hipExternalSemaphore_t*)extSemArray,
        (const hipExternalSemaphoreSignalParams*)paramsArray,
        numExtSems, (hipStream_t)stream);
    return hip_to_cuda(err);
}

/* ================================================================ */
/* 7. cuWaitExternalSemaphoresAsync                                  */
/* ================================================================ */
extern "C" __declspec(dllexport) CUresult WINAPI Ghost_cuWaitExternalSemaphoresAsync(
    const CUexternalSemaphore* extSemArray,
    const CUDA_EXTERNAL_SEMAPHORE_WAIT_PARAMS* paramsArray,
    unsigned int numExtSems,
    CUstream stream)
{
    if (!ensure_hip()) return CUDA_ERROR_NOT_SUPPORTED;
    
    char tb[128];
    sprintf_s(tb, sizeof(tb), "cuWaitExternalSemaphoresAsync: count=%u stream=%p bruteForce=%d",
        numExtSems, stream, g_SemaphoreBruteForce);
    _interop_trace(tb);

    if (g_SemaphoreBruteForce) {
        /* Brute-force: synchronize the stream to wait for all prior work */
        if (g_hipStreamSynchronize) {
            g_hipStreamSynchronize((hipStream_t)stream);
        }
        return CUDA_SUCCESS;
    }

    if (!g_hipWaitExternalSemaphoresAsync) return CUDA_ERROR_NOT_SUPPORTED;
    
    hipError_t err = g_hipWaitExternalSemaphoresAsync(
        (const hipExternalSemaphore_t*)extSemArray,
        (const hipExternalSemaphoreWaitParams*)paramsArray,
        numExtSems, (hipStream_t)stream);
    return hip_to_cuda(err);
}

/* ================================================================ */
/* 8. cuDestroyExternalSemaphore                                     */
/* ================================================================ */
extern "C" __declspec(dllexport) CUresult WINAPI Ghost_cuDestroyExternalSemaphore(
    CUexternalSemaphore extSem)
{
    _interop_trace("cuDestroyExternalSemaphore");
    if (g_SemaphoreBruteForce) return CUDA_SUCCESS; /* dummy handle */
    if (!ensure_hip() || !g_hipDestroyExternalSemaphore) return CUDA_ERROR_NOT_SUPPORTED;
    CUresult crc = hip_to_cuda(g_hipDestroyExternalSemaphore((hipExternalSemaphore_t)extSem));
    ghost_interop_probe("SEM cuDestroyExternalSemaphore extSem=%p rc=%d", extSem, (int)crc);
    return crc;
}

/* ================================================================ */
/* DISPATCH INJECTION — Option B: cuGetProcAddress hook               */
/* Called from void_shim.dll when it intercepts cuGetProcAddress      */
/* ================================================================ */
extern "C" __declspec(dllexport) void* WINAPI Ghost_GetInteropFunction(const char* name)
{
    if (!name) return NULL;
    if (strcmp(name, "cuImportExternalMemory") == 0) return (void*)Ghost_cuImportExternalMemory;
    if (strcmp(name, "cuExternalMemoryGetMappedBuffer") == 0) return (void*)Ghost_cuExternalMemoryGetMappedBuffer;
    if (strcmp(name, "cuExternalMemoryGetMappedMipmappedArray") == 0) return (void*)Ghost_cuExternalMemoryGetMappedMipmappedArray;
    if (strcmp(name, "cuDestroyExternalMemory") == 0) return (void*)Ghost_cuDestroyExternalMemory;
    if (strcmp(name, "cuImportExternalSemaphore") == 0) return (void*)Ghost_cuImportExternalSemaphore;
    if (strcmp(name, "cuSignalExternalSemaphoresAsync") == 0) return (void*)Ghost_cuSignalExternalSemaphoresAsync;
    if (strcmp(name, "cuWaitExternalSemaphoresAsync") == 0) return (void*)Ghost_cuWaitExternalSemaphoresAsync;
    if (strcmp(name, "cuDestroyExternalSemaphore") == 0) return (void*)Ghost_cuDestroyExternalSemaphore;
    return NULL;
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hinstDLL);
        _interop_trace("ghost_cuda_interop.dll loaded — CUDA-Vulkan bridge active");
    }
    return TRUE;
}
"#;

    let interop_cpp_path = paths.spoof.join("ghost_cuda_interop.cpp");
    let interop_dll_path = paths.spoof.join("ghost_cuda_interop.dll");
    let _ = std::fs::write(&interop_cpp_path, cuda_interop_code);
    
    let _ = std::fs::remove_file(&interop_dll_path);
    {
        let mut compiled = false;
        let vswhere = ghost_caps::vswhere_path();
        
        if vswhere.exists() {
            if let Ok(output) = std::process::Command::new(&vswhere).args(&["-latest", "-products", "*", "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "installationPath"]).output() {
                let mut path_str = String::from_utf8_lossy(&output.stdout).trim().to_string();
                if path_str.is_empty() { path_str = ghost_caps::fallback_vs_installation().map(|p| p.to_string_lossy().to_string()).unwrap_or_default(); }
                if !path_str.is_empty() {
                    let vcvars = std::path::Path::new(&path_str).join("VC\\Auxiliary\\Build\\vcvars64.bat");
                    if vcvars.exists() {
                        let bat_path = std::env::temp_dir().join("ghost_interop_build.bat");
                        let bat_content = format!(
                            "@echo off\r\ncall \"{}\"\r\ncl.exe /LD /MT /O2 \"{}\" /Fe\"{}\" /link /MACHINE:X64 kernel32.lib user32.lib advapi32.lib\r\n",
                            vcvars.display(), interop_cpp_path.display(), interop_dll_path.display()
                        );
                        let _ = std::fs::write(&bat_path, bat_content);
                        let out = std::process::Command::new("cmd").current_dir(build_scratch_dir()).args(&["/C", bat_path.to_str().unwrap()]).output();
                        if let Ok(o) = out {
                            if o.status.success() { 
                                compiled = true; 
                                println!("[GHOST] CUDA-Vulkan Interop Bridge Compiled Successfully."); 
                            } else {
                                println!("[GHOST] CUDA Interop Bridge MSVC Compilation Failed:");
                                println!("{}", String::from_utf8_lossy(&o.stdout));
                                println!("{}", String::from_utf8_lossy(&o.stderr));
                            }
                        }
                        let _ = std::fs::remove_file(bat_path);
                    }
                }
            }
        }
        if !compiled {
            let out = std::process::Command::new("cl.exe").current_dir(build_scratch_dir()).args(&["/LD", "/MT", "/O2", interop_cpp_path.to_str().unwrap(), &format!("/Fe{}", interop_dll_path.display()), "/link"]).output();
            if let Ok(o) = out {
                if o.status.success() { 
                    println!("[GHOST] CUDA Interop Bridge Compiled via Fallback."); 
                }
            }
        }
    }

    // --- CUDA RUNTIME SHIM (ghost_cudart64_12.dll) ---
    // Replaces ZLUDA's nvcudart_hybrid64.dll entirely. When omni.rtx loads
    // cudart64_12.dll, it gets this shim instead. All identity queries return
    // spoofed RTX 2080 Ti data, real compute ops forward to HIP.
    let cudart_code = r#"
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include <share.h>
#include <stddef.h>
#include <unordered_map>
#include <vector>
#include <string>
#include <mutex>

/* Must match ZLUDA's cuDriverGetVersion (13000 / CUDA 13.0) and the master
   stub's GHOST_CUDA_DRIVER_VERSION. Any mismatch makes CUDA 13 static
   runtimes fail with cudaErrorCallRequiresNewerDriver (36). */
#define GHOST_CUDART_DRIVER_VERSION 13000
#define GHOST_CUDART_RUNTIME_VERSION 13000

/* ================================================================ */
/* Ghost CUDA Runtime Shim — cudart64_12.dll replacement             */
/* Intercepts omni.rtx runtime queries, forwards compute to HIP      */
/* ================================================================ */

/* === Trace === */
static void _cudart_trace(const char* msg) {
    char buf[16] = {0};
    DWORD tn = GetEnvironmentVariableA("GHOST_TRACE", buf, sizeof(buf)); if (!(tn > 0 && !(tn == 1 && buf[0] == '0'))) return;
    FILE* f;
    char tp[MAX_PATH];
    GetTempPathA(MAX_PATH, tp);
    strcat_s(tp, "ghost_trace.log");
    f = _fsopen(tp, "a", 0x40);
    if (f) {
        SYSTEMTIME st; GetLocalTime(&st);
        fprintf(f, "[%02d:%02d:%02d.%03d] [T:%lu] [GHOST-CUDART] %s\n",
            st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, GetCurrentThreadId(), msg);
        fclose(f);
    }
}

static void _cudart_trace_fmt(const char* fmt, ...) {
    char buf[512];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);
    _cudart_trace(buf);
}

static uint64_t GetTimeMicroseconds(void) {
    static LARGE_INTEGER freq = {0};
    if (!freq.QuadPart) QueryPerformanceFrequency(&freq);
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    if (!freq.QuadPart) return 0;
    uint64_t sec = (uint64_t)(now.QuadPart / freq.QuadPart);
    uint64_t rem = (uint64_t)(now.QuadPart % freq.QuadPart);
    return sec * 1000000ULL + (rem * 1000000ULL) / (uint64_t)freq.QuadPart;
}

/* ================================================================ */
/* MEMORY DIAGNOSTIC PROBE (marker-gated, CUDART shim)              */
/*   ghostproof\mem_probe.on -> ghostproof\mem_probe.log            */
/* ================================================================ */
static volatile LONG g_GhostCudartProbeLock = 0;
static FILE* g_GhostCudartProbeFile = NULL;
static std::unordered_map<unsigned long long, size_t> g_GhostCudartLiveMap;
static size_t g_GhostCudartLiveBytes = 0;

static int ghost_cudart_proof_path(char* out, size_t cap, const char* leaf) {
    char dir[1024];
    DWORD n = GetEnvironmentVariableA("GHOST_PROOF_DIR", dir, (DWORD)sizeof(dir));
    if (n == 0 || n >= (DWORD)sizeof(dir)) { if (cap) out[0] = 0; return 0; }
    if (_snprintf_s(out, cap, _TRUNCATE, "%s\\%s", dir, leaf) < 0) { if (cap) out[0] = 0; return 0; }
    return 1;
}

static int ghost_cudart_probe_on(void) {
    char onp[1024];
    if (!ghost_cudart_proof_path(onp, sizeof(onp), "mem_probe.on")) return 0;
    return GetFileAttributesA(onp) != INVALID_FILE_ATTRIBUTES;
}
static void ghost_cudart_probe_lock(void) {
    while (InterlockedCompareExchange(&g_GhostCudartProbeLock, 1, 0) != 0) Sleep(0);
}
static void ghost_cudart_probe_unlock(void) {
    InterlockedExchange(&g_GhostCudartProbeLock, 0);
}
static void ghost_cudart_probe(const char* fmt, ...) {
    if (!ghost_cudart_probe_on()) return;
    char msg[768];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    msg[sizeof(msg) - 1] = 0;
    ghost_cudart_probe_lock();
    if (!g_GhostCudartProbeFile) {
        char proof_log[1024];
        if (ghost_cudart_proof_path(proof_log, sizeof(proof_log), "mem_probe.log"))
            g_GhostCudartProbeFile = _fsopen(proof_log, "a", 0x40);
    }
    if (g_GhostCudartProbeFile) {
        SYSTEMTIME st;
        GetLocalTime(&st);
        char line[1200];
        int n = _snprintf_s(line, sizeof(line), _TRUNCATE,
            "[%02d:%02d:%02d.%03d] PID=%lu TID=%lu [CUDART] %s\n",
            st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
            (unsigned long)GetCurrentProcessId(), (unsigned long)GetCurrentThreadId(), msg);
        if (n > 0) {
            fwrite(line, 1, (size_t)n, g_GhostCudartProbeFile);
            fflush(g_GhostCudartProbeFile);
        }
    }
    ghost_cudart_probe_unlock();
}
static void ghost_cudart_live_note_alloc(unsigned long long ptr, size_t bytes,
                                         size_t* prevOut, size_t* liveOut, size_t* countOut) {
    size_t prev = 0;
    ghost_cudart_probe_lock();
    auto it = g_GhostCudartLiveMap.find(ptr);
    if (it != g_GhostCudartLiveMap.end()) {
        prev = it->second;
        g_GhostCudartLiveBytes -= prev;
        it->second = bytes;
    } else {
        g_GhostCudartLiveMap[ptr] = bytes;
    }
    g_GhostCudartLiveBytes += bytes;
    if (prevOut) *prevOut = prev;
    if (liveOut) *liveOut = g_GhostCudartLiveBytes;
    if (countOut) *countOut = g_GhostCudartLiveMap.size();
    ghost_cudart_probe_unlock();
}
static void ghost_cudart_live_note_free(unsigned long long ptr, size_t* foundOut,
                                        size_t* liveOut, size_t* countOut) {
    size_t found = 0;
    ghost_cudart_probe_lock();
    auto it = g_GhostCudartLiveMap.find(ptr);
    if (it != g_GhostCudartLiveMap.end()) {
        found = it->second;
        g_GhostCudartLiveBytes -= found;
        g_GhostCudartLiveMap.erase(it);
    }
    if (foundOut) *foundOut = found;
    if (liveOut) *liveOut = g_GhostCudartLiveBytes;
    if (countOut) *countOut = g_GhostCudartLiveMap.size();
    ghost_cudart_probe_unlock();
}
static void ghost_cudart_live_snapshot(size_t* liveOut, size_t* countOut) {
    ghost_cudart_probe_lock();
    if (liveOut) *liveOut = g_GhostCudartLiveBytes;
    if (countOut) *countOut = g_GhostCudartLiveMap.size();
    ghost_cudart_probe_unlock();
}
static void ghost_cudart_probe_meminfo(const char* api, int rawRc, size_t rawFree, size_t rawTotal,
                                       size_t outFree, size_t outTotal) {
    if (!ghost_cudart_probe_on()) return;
    static volatile LONG s_count = 0;
    LONG n = InterlockedIncrement(&s_count);
    if (n > 40 && (n % 240) != 0) return;
    ghost_cudart_probe("MEMINFO %s: hipMemGetInfo rc=%d rawFree=%llu rawTotal=%llu -> reportedFree=%llu reportedTotal=%llu (n=%ld)",
        api, rawRc, (unsigned long long)rawFree, (unsigned long long)rawTotal,
        (unsigned long long)outFree, (unsigned long long)outTotal, (long)n);
}

typedef struct GhostCudartExtMemHandleDesc {
    unsigned int type;
    union {
        int fd;
        struct { void* handle; const void* name; } win32;
    } handle;
    unsigned long long size;
    unsigned int flags;
} GhostCudartExtMemHandleDesc;

typedef struct GhostCudartMemPoolProps {
    int allocType;
    int handleTypes;
    int locType;
    int locId;
    const void* win32SecurityAttributes;
    size_t maxSize;
    unsigned short usage;
} GhostCudartMemPoolProps;

static int ghost_cudart_attr_is_u64(int attr) {
    return attr >= 4 && attr <= 8;
}
static const char* ghost_cudart_attr_name(int attr) {
    switch (attr) {
        case 1: return "REUSE_FOLLOW_EVENT_DEPENDENCIES";
        case 2: return "REUSE_ALLOW_OPPORTUNISTIC";
        case 3: return "REUSE_ALLOW_INTERNAL_DEPENDENCIES";
        case 4: return "RELEASE_THRESHOLD";
        case 5: return "RESERVED_MEM_CURRENT";
        case 6: return "RESERVED_MEM_HIGH";
        case 7: return "USED_MEM_CURRENT";
        case 8: return "USED_MEM_HIGH";
        default: return "UNKNOWN";
    }
}
static void ghost_cudart_attr_fmt(int attr, const void* value, char* out, size_t n) {
    if (!value) { _snprintf_s(out, n, _TRUNCATE, "(null)"); return; }
    if (ghost_cudart_attr_is_u64(attr))
        _snprintf_s(out, n, _TRUNCATE, "%llu", *(const unsigned long long*)value);
    else if (attr >= 1 && attr <= 3)
        _snprintf_s(out, n, _TRUNCATE, "%d", *(const int*)value);
    else
        _snprintf_s(out, n, _TRUNCATE, "?");
}

/* === HIP dynamic loader === */
typedef int hipError_t;
typedef void* hipStream_t;
typedef void* hipEvent_t;
typedef int hipMemcpyKind;

static HMODULE g_HipDll = NULL;
static int g_HipLoaded = 0;

static void ensure_hip() {
    if (g_HipLoaded) return;
    g_HipLoaded = 1;
    const wchar_t* candidates[] = {
        L"amdhip64_7.dll", L"amdhip64_6.dll", L"amdhip64_5.dll",
        L"amdhip64_4.dll", L"amdhip64.dll", NULL
    };
    for (int i = 0; candidates[i]; i++) {
        g_HipDll = LoadLibraryW(candidates[i]);
        if (g_HipDll) {
            _cudart_trace_fmt("HIP DLL loaded: %ls", candidates[i]);
            return;
        }
    }
    _cudart_trace("WARNING: No HIP DLL found — compute calls will NOP");
}

/* === Existing ZLUDA forwarding path ===
   Missing torch_python imports are runtime wrappers around ZLUDA's driver
   exports. Resolve them from the deployed Ghost nvcuda shim (or the real
   ZLUDA DLL when it is already loaded) instead of re-mapping them onto HIP. */
typedef struct { char reserved[64]; } ghost_cuda_ipc_event_handle_t;

static HMODULE g_ZludaFwd = NULL;

static HMODULE ensure_zluda_forwarder() {
    if (g_ZludaFwd) return g_ZludaFwd;
    g_ZludaFwd = GetModuleHandleW(L"nvcuda.dll");
    if (!g_ZludaFwd) g_ZludaFwd = LoadLibraryW(L"nvcuda.dll");
    if (!g_ZludaFwd) g_ZludaFwd = LoadLibraryW(L"nvcuda_zluda.dll");
    if (!g_ZludaFwd) {
        char dir[512];
        DWORD n = GetEnvironmentVariableA("GHOST_ZLUDA_DIR", dir, sizeof(dir));
        if (n > 0 && n < sizeof(dir)) {
            strcat_s(dir, sizeof(dir), "\\nvcuda.dll");
            g_ZludaFwd = LoadLibraryA(dir);
        }
    }
    if (g_ZludaFwd) _cudart_trace("ZLUDA forwarder loaded via nvcuda.dll");
    else _cudart_trace("WARNING: ZLUDA forwarder unavailable");
    return g_ZludaFwd;
}

#define ZLUDA_FORWARD(sym, params_sig, ...) \
    do { \
        typedef int (WINAPI *PFN_##sym) params_sig; \
        static PFN_##sym pfn = NULL; \
        if (!pfn) { HMODULE h = ensure_zluda_forwarder(); if (h) pfn = (PFN_##sym)GetProcAddress(h, #sym); } \
        if (!pfn) { _cudart_trace("ZLUDA_MISSING: " #sym); return 801; } \
        int r = pfn(__VA_ARGS__); \
        _cudart_trace_fmt(#sym " -> %d", r); \
        return r; \
    } while (0)

#define ZLUDA_FORWARD0(sym) \
    do { \
        typedef int (WINAPI *PFN_##sym)(void); \
        static PFN_##sym pfn = NULL; \
        if (!pfn) { HMODULE h = ensure_zluda_forwarder(); if (h) pfn = (PFN_##sym)GetProcAddress(h, #sym); } \
        if (!pfn) { _cudart_trace("ZLUDA_MISSING: " #sym); return 801; } \
        int r = pfn(); \
        _cudart_trace_fmt(#sym " -> %d", r); \
        return r; \
    } while (0)

/* HIP function pointer resolution macro */
#define HIP_FN(ret, name, ...) \
    typedef ret (WINAPI *PFN_##name)(__VA_ARGS__); \
    static PFN_##name pfn_##name = NULL; \
    static void resolve_##name() { \
        if (!pfn_##name) { ensure_hip(); if (g_HipDll) pfn_##name = (PFN_##name)GetProcAddress(g_HipDll, #name); } \
    }

#define HIP_CALL(name, ...) \
    (resolve_##name(), pfn_##name ? pfn_##name(__VA_ARGS__) : (hipError_t)0)

HIP_FN(hipError_t, hipInit, unsigned int)
HIP_FN(hipError_t, hipGetDeviceCount, int*)
HIP_FN(hipError_t, hipGetDevice, int*)
HIP_FN(hipError_t, hipSetDevice, int)
HIP_FN(hipError_t, hipDeviceSynchronize)
HIP_FN(hipError_t, hipGetLastError)
HIP_FN(hipError_t, hipMalloc, void**, size_t)
HIP_FN(hipError_t, hipFree, void*)
HIP_FN(hipError_t, hipMemcpy, void*, const void*, size_t, int)
HIP_FN(hipError_t, hipMemcpyAsync, void*, const void*, size_t, int, hipStream_t)
HIP_FN(hipError_t, hipMemset, void*, int, size_t)
HIP_FN(hipError_t, hipMemsetAsync, void*, int, size_t, hipStream_t)
HIP_FN(hipError_t, hipMemGetInfo, size_t*, size_t*)
HIP_FN(hipError_t, hipStreamCreate, hipStream_t*)
HIP_FN(hipError_t, hipStreamDestroy, hipStream_t)
HIP_FN(hipError_t, hipStreamSynchronize, hipStream_t)
HIP_FN(hipError_t, hipEventCreate, hipEvent_t*)
HIP_FN(hipError_t, hipEventRecord, hipEvent_t, hipStream_t)
HIP_FN(hipError_t, hipEventSynchronize, hipEvent_t)
HIP_FN(hipError_t, hipEventDestroy, hipEvent_t)
HIP_FN(hipError_t, hipEventElapsedTime, float*, hipEvent_t, hipEvent_t)
HIP_FN(hipError_t, hipStreamCreateWithFlags, hipStream_t*, unsigned int)
HIP_FN(hipError_t, hipStreamCreateWithPriority, hipStream_t*, unsigned int, int)
HIP_FN(hipError_t, hipMallocAsync, void**, size_t, hipStream_t)
HIP_FN(hipError_t, hipFreeAsync, void*, hipStream_t)
HIP_FN(hipError_t, hipMallocFromPoolAsync, void**, size_t, void*, hipStream_t)
HIP_FN(hipError_t, hipDeviceGetDefaultMemPool, void**, int)
HIP_FN(hipError_t, hipDeviceGetMemPool, void**, int)
HIP_FN(hipError_t, hipDeviceSetMemPool, int, void*)
HIP_FN(hipError_t, hipMemPoolCreate, void**, const void*)
HIP_FN(hipError_t, hipMemPoolDestroy, void*)
HIP_FN(hipError_t, hipMemPoolTrimTo, void*, size_t)
HIP_FN(hipError_t, hipMemPoolSetAttribute, void*, int, void*)
HIP_FN(hipError_t, hipMemPoolGetAttribute, void*, int, void*)
HIP_FN(hipError_t, hipMemPoolSetAccess, void*, const void*, size_t)
HIP_FN(hipError_t, hipMemPoolGetAccess, int*, void*, void*)

/* ROCm < 10.2 (HIP < 7.17) lacks the stream-ordered mempool family. Ghost
   disables the feature gracefully via GHOST_DISABLE_HIP_MEMPOOL=1 so Warp /
   Newton / apps see memoryPoolsSupported=0 and mempool calls return
   cudaErrorNotSupported instead of silently doing nothing. */
static int ghost_mempool_disabled(void) {
    static int disabled = -1;
    if (disabled < 0) {
        char b[8] = {0};
        disabled = (GetEnvironmentVariableA("GHOST_DISABLE_HIP_MEMPOOL", b, sizeof(b)) && b[0] == '1') ? 1 : 0;
    }
    return disabled;
}

/* ================================================================ */
/* cudaDeviceProp — matches CUDA 12 struct layout for omni.rtx      */
/* We only need the first ~400 bytes that omni.rtx actually reads   */
/* ================================================================ */
struct cudaDeviceProp {
    char name[256];                    /* 0x000 */
    /* cudaUUID_t */
    char uuid_bytes[16];               /* 0x100 */
    char luid[8];                      /* 0x110 */
    unsigned int luidDeviceNodeMask;   /* 0x118 */
    size_t totalGlobalMem;             /* 0x120 */
    size_t sharedMemPerBlock;          /* 0x128 */
    int regsPerBlock;                  /* 0x130 */
    int warpSize;                      /* 0x134 */
    size_t memPitch;                   /* 0x138 */
    int maxThreadsPerBlock;            /* 0x140 */
    int maxThreadsDim[3];              /* 0x144 */
    int maxGridSize[3];                /* 0x150 */
    int clockRate;                     /* 0x15C */
    size_t totalConstMem;              /* 0x160 */
    int major;                         /* 0x168 */
    int minor;                         /* 0x16C */
    size_t textureAlignment;           /* 0x170 */
    size_t texturePitchAlignment;      /* 0x178 */
    int deviceOverlap;                 /* 0x180 */
    int multiProcessorCount;           /* 0x184 */
    int kernelExecTimeoutEnabled;      /* 0x188 */
    int integrated;                    /* 0x18C */
    int canMapHostMemory;              /* 0x190 */
    int computeMode;                   /* 0x194 */
    int maxTexture1D;                  /* 0x198 */
    int maxTexture1DMipmap;            /* 0x19C */
    int maxTexture1DLinear;            /* 0x1A0 */
    int maxTexture2D[2];               /* 0x1A4 */
    int maxTexture2DMipmap[2];         /* 0x1AC */
    int maxTexture2DLinear[3];         /* 0x1B4 */
    int maxTexture2DGather[2];         /* 0x1C0 */
    int maxTexture3D[3];               /* 0x1C8 */
    int maxTexture3DAlt[3];            /* 0x1D4 */
    int maxTextureCubemap;             /* 0x1E0 */
    int maxTexture1DLayered[2];        /* 0x1E4 */
    int maxTexture2DLayered[3];        /* 0x1EC */
    int maxTextureCubemapLayered[2];   /* 0x1F8 */
    int maxSurface1D;                  /* 0x200 */
    int maxSurface2D[2];               /* 0x204 */
    int maxSurface3D[3];               /* 0x20C */
    int maxSurface1DLayered[2];        /* 0x218 */
    int maxSurface2DLayered[3];        /* 0x220 */
    int maxSurfaceCubemap;             /* 0x22C */
    int maxSurfaceCubemapLayered[2];   /* 0x230 */
    size_t surfaceAlignment;           /* 0x238 */
    int concurrentKernels;             /* 0x240 */
    int ECCEnabled;                    /* 0x244 */
    int pciBusID;                      /* 0x248 */
    int pciDeviceID;                   /* 0x24C */
    int pciDomainID;                   /* 0x250 */
    int tccDriver;                     /* 0x254 */
    int asyncEngineCount;              /* 0x258 */
    int unifiedAddressing;             /* 0x25C */
    int memoryClockRate;               /* 0x260 */
    int memoryBusWidth;                /* 0x264 */
    int l2CacheSize;                   /* 0x268 */
    int persistingL2CacheMaxSize;      /* 0x26C */
    int maxThreadsPerMultiProcessor;   /* 0x270 */
    int streamPrioritiesSupported;     /* 0x274 */
    int globalL1CacheSupported;        /* 0x278 */
    int localL1CacheSupported;         /* 0x27C */
    size_t sharedMemPerMultiprocessor; /* 0x280 */
    int regsPerMultiprocessor;         /* 0x288 */
    int managedMemory;                 /* 0x28C */
    int isMultiGpuBoard;              /* 0x290 */
    int multiGpuBoardGroupID;         /* 0x294 */
    /* Padding to reach ~900 bytes — enough for CUDA 12 ABI */
    char _pad[512];
};
static_assert(offsetof(struct cudaDeviceProp, totalGlobalMem) == 0x120, "cudaDeviceProp ABI: totalGlobalMem offset");
static_assert(offsetof(struct cudaDeviceProp, sharedMemPerBlock) == 0x128, "cudaDeviceProp ABI: sharedMemPerBlock offset");
static_assert(offsetof(struct cudaDeviceProp, major) == 0x168, "cudaDeviceProp ABI: major offset");

/* ================================================================ */
/* CUDA fatbin registration + kernel launch                         */
/*                                                                  */
/* nvcc-compiled extensions (for example torchvision's _C.pyd)      */
/* register embedded fatbins during DLL load and later launch       */
/* __global__ kernels through the legacy launch sequence:           */
/*   __cudaPushCallConfiguration(...)                               */
/*   __cudaPopCallConfiguration(...)                                */
/*   cudaLaunchKernel(host_stub, grid, block, args, smem, stream)   */
/* Ghost owns cudart64_12.dll, so this surface is implemented here: */
/* - Registration records each fatbin wrapper pointer and maps the  */
/*   host stub address to the device kernel name (deviceName /      */
/*   deviceFun are both kept; nvcc templates use mangled names).    */
/* - Module loading is lazy at first launch, after the app has      */
/*   initialized its ZLUDA CUDA context. The wrapper pointer is     */
/*   handed to ZLUDA's cuModuleLoadData through nvcuda.dll, where   */
/*   Ghost's existing wrapper/PTX selector picks the embedded PTX   */
/*   (the fatbin's SASS cubins are skipped because ZLUDA is PTX).   */
/* - cudaLaunchKernel resolves the cached CUfunction and forwards   */
/*   cuLaunchKernel with the identical kernelParams argument ABI.   */
/* ================================================================ */

struct GhostDim3 { unsigned int x, y, z; };

typedef int (WINAPI *GhostCuInitFn)(unsigned int);
typedef int (WINAPI *GhostCuDeviceGetFn)(int*, int);
typedef int (WINAPI *GhostCuCtxGetCurrentFn)(void**);
typedef int (WINAPI *GhostCuCtxSetCurrentFn)(void*);
typedef int (WINAPI *GhostCuDevicePrimaryCtxRetainFn)(void**, int);
typedef int (WINAPI *GhostCuModuleLoadDataFn)(void**, const void*);
typedef int (WINAPI *GhostCuModuleGetFunctionFn)(void**, void*, const char*);
typedef int (WINAPI *GhostCuModuleUnloadFn)(void*);
typedef int (WINAPI *GhostCuLaunchKernelFn)(void*, unsigned int, unsigned int, unsigned int,
                                            unsigned int, unsigned int, unsigned int,
                                            unsigned int, void*, void**, void**);

struct GhostCuDriver {
    HMODULE module;
    int tried;
    GhostCuInitFn cuInit;
    GhostCuDeviceGetFn cuDeviceGet;
    GhostCuCtxGetCurrentFn cuCtxGetCurrent;
    GhostCuCtxSetCurrentFn cuCtxSetCurrent;
    GhostCuDevicePrimaryCtxRetainFn cuDevicePrimaryCtxRetain;
    GhostCuModuleLoadDataFn cuModuleLoadData;
    GhostCuModuleGetFunctionFn cuModuleGetFunction;
    GhostCuModuleUnloadFn cuModuleUnload;
    GhostCuLaunchKernelFn cuLaunchKernel;
};
static GhostCuDriver g_ghost_cu;

static GhostCuDriver* ghost_cu_driver() {
    if (g_ghost_cu.tried) return &g_ghost_cu;
    g_ghost_cu.tried = 1;
    HMODULE h = ensure_zluda_forwarder();
    g_ghost_cu.module = h;
    if (h) {
        g_ghost_cu.cuInit = (GhostCuInitFn)GetProcAddress(h, "cuInit");
        g_ghost_cu.cuDeviceGet = (GhostCuDeviceGetFn)GetProcAddress(h, "cuDeviceGet");
        g_ghost_cu.cuCtxGetCurrent = (GhostCuCtxGetCurrentFn)GetProcAddress(h, "cuCtxGetCurrent");
        g_ghost_cu.cuCtxSetCurrent = (GhostCuCtxSetCurrentFn)GetProcAddress(h, "cuCtxSetCurrent");
        g_ghost_cu.cuDevicePrimaryCtxRetain = (GhostCuDevicePrimaryCtxRetainFn)GetProcAddress(h, "cuDevicePrimaryCtxRetain");
        g_ghost_cu.cuModuleLoadData = (GhostCuModuleLoadDataFn)GetProcAddress(h, "cuModuleLoadData");
        g_ghost_cu.cuModuleGetFunction = (GhostCuModuleGetFunctionFn)GetProcAddress(h, "cuModuleGetFunction");
        g_ghost_cu.cuModuleUnload = (GhostCuModuleUnloadFn)GetProcAddress(h, "cuModuleUnload");
        g_ghost_cu.cuLaunchKernel = (GhostCuLaunchKernelFn)GetProcAddress(h, "cuLaunchKernel");
        _cudart_trace_fmt("ghost_cu_driver: nvcuda=%p load=%p getfn=%p launch=%p",
                          (void*)h, (void*)g_ghost_cu.cuModuleLoadData,
                          (void*)g_ghost_cu.cuModuleGetFunction, (void*)g_ghost_cu.cuLaunchKernel);
    }
    return &g_ghost_cu;
}

static int ghost_cu_ensure_context(GhostCuDriver* d) {
    if (!d || !d->cuInit || !d->cuCtxGetCurrent) return -1;
    static volatile LONG s_cu_inited = 0;
    if (InterlockedCompareExchange(&s_cu_inited, 1, 0) == 0) {
        int rc = d->cuInit(0);
        _cudart_trace_fmt("ghost_cu_ensure_context: cuInit(0) -> %d", rc);
    }
    void* ctx = NULL;
    int rc = d->cuCtxGetCurrent(&ctx);
    if (rc == 0 && ctx) return 0;
    /* Mirror CUDA runtime semantics: lazily bind the primary context on the
       calling thread if the application has not created/currented one yet. */
    if (d->cuDeviceGet && d->cuDevicePrimaryCtxRetain && d->cuCtxSetCurrent) {
        int dev = 0;
        rc = d->cuDeviceGet(&dev, 0);
        if (rc == 0) rc = d->cuDevicePrimaryCtxRetain(&ctx, dev);
        if (rc == 0 && ctx) rc = d->cuCtxSetCurrent(ctx);
        _cudart_trace_fmt("ghost_cu_ensure_context: primary ctx=%p rc=%d", ctx, rc);
        return rc == 0 ? 0 : rc;
    }
    return rc ? rc : 201;
}

struct GhostRegFatbin {
    void** handle;
    void* fat_cubin;
    void* cu_module;
    int cu_state;   /* 0 = unloaded, 1 = loaded, -1 = failed */
    int cu_rc;
};
struct GhostRegFunc {
    const void* host_fun;
    std::string device_name;
    std::string device_fun;
    GhostRegFatbin* fb;
    void* cu_func;
    int cu_state;   /* 0 = unresolved, 1 = resolved, -1 = failed */
    int cu_rc;
};

static std::mutex& ghost_reg_mutex() { static std::mutex m; return m; }
static std::vector<GhostRegFatbin*>& ghost_reg_fatbins() { static std::vector<GhostRegFatbin*> v; return v; }
static std::vector<GhostRegFunc*>& ghost_reg_funcs() { static std::vector<GhostRegFunc*> v; return v; }

static GhostRegFatbin* ghost_find_fatbin_locked(void** handle) {
    std::vector<GhostRegFatbin*>& v = ghost_reg_fatbins();
    for (size_t i = 0; i < v.size(); i++) {
        if (v[i] && v[i]->handle == handle) return v[i];
    }
    return NULL;
}

/* Thread-local launch-config stack for the legacy <<<>>> sequence. */
struct GhostLaunchCfg {
    GhostDim3 grid;
    GhostDim3 block;
    size_t shared;
    void* stream;
};
struct GhostLaunchCfgStack {
    GhostLaunchCfg items[32];
    unsigned int depth;
};
static thread_local GhostLaunchCfgStack g_ghost_launch_cfg;
static thread_local int g_ghost_cudart_last_error = 0;

static void ghost_cudart_set_error(int code) { g_ghost_cudart_last_error = code; }

/* ================================================================ */
/* EXPORTED RUNTIME FUNCTIONS                                        */
/* ================================================================ */

extern "C" {

/* --- CUDA fatbin registration + legacy launch ABI --- */
__declspec(dllexport) void** WINAPI __cudaRegisterFatBinary(void* fatCubin) {
    if (!fatCubin) {
        _cudart_trace("__cudaRegisterFatBinary(NULL) -> NULL");
        return NULL;
    }
    GhostRegFatbin* fb = new GhostRegFatbin();
    fb->handle = (void**)fb;
    fb->fat_cubin = fatCubin;
    fb->cu_module = NULL;
    fb->cu_state = 0;
    fb->cu_rc = 0;
    {
        std::lock_guard<std::mutex> lk(ghost_reg_mutex());
        ghost_reg_fatbins().push_back(fb);
    }
    _cudart_trace_fmt("__cudaRegisterFatBinary(%p) -> %p", fatCubin, (void*)fb->handle);
    return fb->handle;
}

__declspec(dllexport) void WINAPI __cudaRegisterFatBinaryEnd(void** fatCubinHandle) {
    _cudart_trace_fmt("__cudaRegisterFatBinaryEnd(%p)", (void*)fatCubinHandle);
}

__declspec(dllexport) void WINAPI __cudaUnregisterFatBinary(void** fatCubinHandle) {
    GhostRegFatbin* fb = NULL;
    {
        std::lock_guard<std::mutex> lk(ghost_reg_mutex());
        std::vector<GhostRegFatbin*>& fbs = ghost_reg_fatbins();
        for (size_t i = 0; i < fbs.size(); i++) {
            if (fbs[i] && fbs[i]->handle == fatCubinHandle) {
                fb = fbs[i];
                fbs.erase(fbs.begin() + i);
                break;
            }
        }
        if (!fb) return;
        std::vector<GhostRegFunc*>& funcs = ghost_reg_funcs();
        for (size_t i = funcs.size(); i > 0; i--) {
            if (funcs[i - 1] && funcs[i - 1]->fb == fb) {
                delete funcs[i - 1];
                funcs.erase(funcs.begin() + (i - 1));
            }
        }
    }
    _cudart_trace_fmt("__cudaUnregisterFatBinary(%p)", (void*)fatCubinHandle);
    /* Only unload if the driver path was already initialized here; never load
       libraries from an atexit/DLL-detach callback. */
    if (fb->cu_module && g_ghost_cu.tried && g_ghost_cu.cuModuleUnload) {
        g_ghost_cu.cuModuleUnload(fb->cu_module);
    }
    delete fb;
}

__declspec(dllexport) void WINAPI __cudaRegisterFunction(
        void** fatCubinHandle, const char* hostFun, char* deviceFun,
        const char* deviceName, int thread_limit, void* tid, void* bid,
        void* bDim, void* gDim, int* wSize) {
    (void)thread_limit; (void)tid; (void)bid; (void)bDim; (void)gDim; (void)wSize;
    GhostRegFunc* f = new GhostRegFunc();
    f->host_fun = (const void*)hostFun;
    f->device_name = deviceName ? deviceName : "";
    f->device_fun = deviceFun ? deviceFun : "";
    f->fb = NULL;
    f->cu_func = NULL;
    f->cu_state = 0;
    f->cu_rc = 0;
    {
        std::lock_guard<std::mutex> lk(ghost_reg_mutex());
        f->fb = ghost_find_fatbin_locked(fatCubinHandle);
        ghost_reg_funcs().push_back(f);
    }
    _cudart_trace_fmt("__cudaRegisterFunction(handle=%p host=%p dev='%s' devfun='%s' fb=%p)",
                      (void*)fatCubinHandle, (void*)hostFun,
                      f->device_name.c_str(), f->device_fun.c_str(), (void*)f->fb);
}

__declspec(dllexport) void WINAPI __cudaRegisterVar(
        void** fatCubinHandle, char* hostVar, char* deviceAddress,
        const char* deviceName, int ext, size_t size, int constant, int global) {
    (void)fatCubinHandle; (void)hostVar; (void)deviceAddress; (void)deviceName;
    (void)ext; (void)size; (void)constant; (void)global;
    _cudart_trace_fmt("__cudaRegisterVar(handle=%p var='%s' size=%zu)", (void*)fatCubinHandle,
                      deviceName ? deviceName : "", size);
}

__declspec(dllexport) void WINAPI __cudaRegisterManagedVar(
        void** fatCubinHandle, void** hostVarPtrAddress, char* deviceAddress,
        const char* deviceName, int ext, size_t size, int constant, int global) {
    (void)fatCubinHandle; (void)hostVarPtrAddress; (void)deviceAddress; (void)deviceName;
    (void)ext; (void)size; (void)constant; (void)global;
    _cudart_trace_fmt("__cudaRegisterManagedVar(handle=%p var='%s' size=%zu)",
                      (void*)fatCubinHandle, deviceName ? deviceName : "", size);
}

__declspec(dllexport) unsigned int WINAPI __cudaPushCallConfiguration(
        GhostDim3 gridDim, GhostDim3 blockDim, size_t sharedMem, void* stream) {
    if (g_ghost_launch_cfg.depth >= 32) {
        _cudart_trace("__cudaPushCallConfiguration: stack overflow");
        return 9; /* cudaErrorInvalidConfiguration */
    }
    GhostLaunchCfg& e = g_ghost_launch_cfg.items[g_ghost_launch_cfg.depth++];
    e.grid = gridDim;
    e.block = blockDim;
    e.shared = sharedMem;
    e.stream = stream;
    _cudart_trace_fmt("__cudaPushCallConfiguration grid=%u,%u,%u block=%u,%u,%u smem=%zu stream=%p depth=%u",
                      gridDim.x, gridDim.y, gridDim.z, blockDim.x, blockDim.y, blockDim.z,
                      sharedMem, stream, g_ghost_launch_cfg.depth);
    return 0;
}

__declspec(dllexport) int WINAPI __cudaPopCallConfiguration(
        GhostDim3* gridDim, GhostDim3* blockDim, size_t* sharedMem, void** stream) {
    if (g_ghost_launch_cfg.depth == 0) {
        _cudart_trace("__cudaPopCallConfiguration: empty stack");
        return 9; /* cudaErrorInvalidConfiguration */
    }
    GhostLaunchCfg& e = g_ghost_launch_cfg.items[--g_ghost_launch_cfg.depth];
    if (gridDim) *gridDim = e.grid;
    if (blockDim) *blockDim = e.block;
    if (sharedMem) *sharedMem = e.shared;
    if (stream) *stream = e.stream;
    _cudart_trace_fmt("__cudaPopCallConfiguration grid=%u,%u,%u block=%u,%u,%u smem=%zu stream=%p",
                      e.grid.x, e.grid.y, e.grid.z, e.block.x, e.block.y, e.block.z,
                      e.shared, e.stream);
    return 0;
}

__declspec(dllexport) int WINAPI cudaLaunchKernel(
        const void* func, GhostDim3 gridDim, GhostDim3 blockDim,
        void** args, size_t sharedMem, void* stream) {
    std::lock_guard<std::mutex> lk(ghost_reg_mutex());
    GhostRegFunc* f = NULL;
    std::vector<GhostRegFunc*>& funcs = ghost_reg_funcs();
    for (size_t i = 0; i < funcs.size(); i++) {
        if (funcs[i] && funcs[i]->host_fun == func) { f = funcs[i]; break; }
    }
    if (!f || !f->fb) {
        _cudart_trace_fmt("cudaLaunchKernel: host stub %p not registered", func);
        ghost_cudart_set_error(98); /* cudaErrorInvalidDeviceFunction */
        return 98;
    }
    GhostCuDriver* d = ghost_cu_driver();
    if (!d || !d->cuModuleLoadData || !d->cuModuleGetFunction || !d->cuLaunchKernel) {
        _cudart_trace("cudaLaunchKernel: ZLUDA driver API unavailable");
        ghost_cudart_set_error(801);
        return 801; /* NOT_SUPPORTED */
    }
    int crc = ghost_cu_ensure_context(d);
    if (crc != 0) {
        _cudart_trace_fmt("cudaLaunchKernel: no current CUDA context (rc=%d)", crc);
        ghost_cudart_set_error(201); /* cudaErrorInvalidContext */
        return 201;
    }
    GhostRegFatbin* fb = f->fb;
    if (fb->cu_state == 0) {
        void* mod = NULL;
        int rc = d->cuModuleLoadData(&mod, fb->fat_cubin);
        _cudart_trace_fmt("cudaLaunchKernel: cuModuleLoadData(wrapper=%p) rc=%d mod=%p",
                          fb->fat_cubin, rc, mod);
        if (rc != 0 || !mod) {
            fb->cu_state = -1;
            fb->cu_rc = rc;
            ghost_cudart_set_error(209); /* cudaErrorNoKernelImageForDevice */
            return 209;
        }
        fb->cu_module = mod;
        fb->cu_state = 1;
        fb->cu_rc = 0;
    } else if (fb->cu_state < 0) {
        _cudart_trace_fmt("cudaLaunchKernel: fatbin load previously failed rc=%d", fb->cu_rc);
        ghost_cudart_set_error(209);
        return 209;
    }
    if (!f->cu_func) {
        void* fn = NULL;
        int rc = 0;
        if (!f->device_name.empty())
            rc = d->cuModuleGetFunction(&fn, fb->cu_module, f->device_name.c_str());
        if ((rc != 0 || !fn) && !f->device_fun.empty() && f->device_fun != f->device_name)
            rc = d->cuModuleGetFunction(&fn, fb->cu_module, f->device_fun.c_str());
        _cudart_trace_fmt("cudaLaunchKernel: cuModuleGetFunction('%s' / '%s') rc=%d fn=%p",
                          f->device_name.c_str(), f->device_fun.c_str(), rc, fn);
        if (rc != 0 || !fn) {
            f->cu_state = -1;
            f->cu_rc = rc;
            ghost_cudart_set_error(98); /* cudaErrorInvalidDeviceFunction */
            return 98;
        }
        f->cu_func = fn;
        f->cu_state = 1;
        f->cu_rc = 0;
    }
    int lrc = d->cuLaunchKernel(f->cu_func,
                                gridDim.x, gridDim.y, gridDim.z,
                                blockDim.x, blockDim.y, blockDim.z,
                                (unsigned int)sharedMem, stream, args, NULL);
    if (lrc != 0) {
        _cudart_trace_fmt("cudaLaunchKernel: cuLaunchKernel fn=%p grid=%u,%u,%u block=%u,%u,%u smem=%zu stream=%p rc=%d",
                          f->cu_func, gridDim.x, gridDim.y, gridDim.z, blockDim.x, blockDim.y, blockDim.z,
                          sharedMem, stream, lrc);
        ghost_cudart_set_error(719); /* cudaErrorLaunchFailure */
        return 719;
    }
    ghost_cudart_set_error(0);
    return 0;
}

/* --- Identity / Version --- */
__declspec(dllexport) int WINAPI cudaDriverGetVersion(int *v) {
    if (v) *v = GHOST_CUDART_DRIVER_VERSION;
    _cudart_trace_fmt("cudaDriverGetVersion -> %d", GHOST_CUDART_DRIVER_VERSION);
    return 0;
}

__declspec(dllexport) int WINAPI cudaRuntimeGetVersion(int *v) {
    if (v) *v = GHOST_CUDART_RUNTIME_VERSION;
    _cudart_trace_fmt("cudaRuntimeGetVersion -> %d", GHOST_CUDART_RUNTIME_VERSION);
    return 0;
}

/* --- Device Management --- */
__declspec(dllexport) int WINAPI cudaGetDeviceCount(int *count) {
    if (count) *count = 1;
    _cudart_trace("cudaGetDeviceCount -> 1");
    return 0;
}

__declspec(dllexport) int WINAPI cudaGetDevice(int *device) {
    if (device) *device = 0;
    _cudart_trace("cudaGetDevice -> 0");
    return 0;
}

__declspec(dllexport) int WINAPI cudaSetDevice(int device) {
    _cudart_trace_fmt("cudaSetDevice(%d)", device);
    HIP_CALL(hipSetDevice, device);
    return 0;
}

static unsigned long long ghost_cudart_env_u64(const char* name, unsigned long long defv) {
    char b[64] = {0};
    DWORD n = GetEnvironmentVariableA(name, b, (DWORD)sizeof(b));
    if (n == 0 || n >= (DWORD)sizeof(b)) return defv;
    return _strtoui64(b, NULL, 10);
}
static int ghost_cudart_uma(void) {
    char b[16] = {0};
    DWORD n = GetEnvironmentVariableA("GHOST_MEMORY_MODE", b, (DWORD)sizeof(b));
    return n >= 3 && _strnicmp(b, "uma", 3) == 0;
}
static unsigned long long ghost_cudart_total_bytes(void) {
    unsigned long long v = ghost_cudart_env_u64("GHOST_VRAM_TOTAL", 0ULL);
    if (v > 0) return v;
    size_t hf = 0, ht = 0;
    if ((int)HIP_CALL(hipMemGetInfo, &hf, &ht) == 0 && ht > 0) return (unsigned long long)ht;
    MEMORYSTATUSEX ms;
    ZeroMemory(&ms, sizeof(ms));
    ms.dwLength = sizeof(ms);
    if (GlobalMemoryStatusEx(&ms)) return ms.ullTotalPhys / 2;
    return 0;
}
static int ghost_cudart_meminfo(size_t* freeOut, size_t* totalOut) {
    size_t hipFree = 0, hipTotal = 0;
    int uma = ghost_cudart_uma();
    int rc = 0;
    if (!uma) rc = (int)HIP_CALL(hipMemGetInfo, &hipFree, &hipTotal);
    size_t outTotal = (size_t)ghost_cudart_total_bytes();
    size_t outFree = outTotal;
    if (uma) {
        MEMORYSTATUSEX ms;
        ZeroMemory(&ms, sizeof(ms));
        ms.dwLength = sizeof(ms);
        if (GlobalMemoryStatusEx(&ms)) {
            unsigned long long reserve = ghost_cudart_env_u64("GHOST_UMA_RESERVED_BYTES", 0ULL);
            unsigned long long avail = ms.ullAvailPhys > reserve ? ms.ullAvailPhys - reserve : 0ULL;
            if (avail > outTotal) avail = outTotal;
            outFree = (size_t)avail;
        }
        hipFree = outFree;
        hipTotal = outTotal;
    } else if (rc == 0 && hipTotal > 0) {
        size_t used = hipTotal > hipFree ? hipTotal - hipFree : 0;
        if (used > outTotal) used = outTotal;
        outFree = outTotal - used;
    }
    if (freeOut) *freeOut = outFree;
    if (totalOut) *totalOut = outTotal;
    return rc;
}

__declspec(dllexport) int WINAPI cudaGetDeviceProperties(struct cudaDeviceProp* prop, int device) {
    if (!prop) return 1;
    memset(prop, 0, sizeof(struct cudaDeviceProp));
    strcpy_s(prop->name, 256, "NVIDIA GeForce RTX 2080 Ti");
    prop->totalGlobalMem       = (size_t)ghost_cudart_total_bytes(); /* dynamic: configured/probed VRAM */
    prop->sharedMemPerBlock    = 49152;
    prop->regsPerBlock         = 65536;
    prop->warpSize             = 32;
    prop->memPitch             = 2147483647;
    prop->maxThreadsPerBlock   = 1024;
    prop->maxThreadsDim[0]     = 1024;
    prop->maxThreadsDim[1]     = 1024;
    prop->maxThreadsDim[2]     = 64;
    prop->maxGridSize[0]       = 2147483647;
    prop->maxGridSize[1]       = 65535;
    prop->maxGridSize[2]       = 65535;
    prop->clockRate            = 1545000;
    prop->totalConstMem        = 65536;
    prop->major                = 7;
    prop->minor                = 5;
    prop->textureAlignment     = 512;
    prop->texturePitchAlignment = 32;
    prop->deviceOverlap        = 1;
    prop->multiProcessorCount  = 68;
    prop->kernelExecTimeoutEnabled = 1;
    prop->integrated           = 0;
    prop->canMapHostMemory     = 1;
    prop->computeMode          = 0; /* cudaComputeModeDefault */
    prop->concurrentKernels    = 1;
    prop->ECCEnabled           = 0;
    prop->pciBusID             = 1;
    prop->pciDeviceID          = 0;
    prop->pciDomainID          = 0;
    prop->asyncEngineCount     = 3;
    prop->unifiedAddressing    = 1;
    prop->memoryClockRate      = 7000000;
    prop->memoryBusWidth       = 352;
    prop->l2CacheSize          = 5767168;
    prop->maxThreadsPerMultiProcessor = 1024;
    prop->streamPrioritiesSupported   = 1;
    prop->globalL1CacheSupported      = 1;
    prop->localL1CacheSupported       = 1;
    prop->sharedMemPerMultiprocessor  = 65536;
    prop->regsPerMultiprocessor       = 65536;
    prop->managedMemory        = 1;
    prop->isMultiGpuBoard      = 0;

    static const uint8_t fake_uuid[16] = {
        0x10, 0xDE, 0x1E, 0xB0, 0x00, 0x01, 0x00, 0x00,
        0x47, 0x48, 0x4F, 0x53, 0x54, 0x41, 0x4D, 0x44
    };
    memcpy(prop->uuid_bytes, fake_uuid, 16);

    _cudart_trace("cudaGetDeviceProperties -> RTX 2080 Ti (SM 7.5, 68 SMs, 11GB)");
    return 0;
}

/* --- Memory Management (forwarded to HIP) --- */
__declspec(dllexport) int WINAPI cudaMalloc(void** devPtr, size_t size) {
    uint64_t t0 = GetTimeMicroseconds();
    int r = HIP_CALL(hipMalloc, devPtr, size);
    uint64_t us = GetTimeMicroseconds() - t0;
    _cudart_trace_fmt("cudaMalloc(%llu) -> %d", (unsigned long long)size, r);
    size_t live = 0, count = 0, prev = 0;
    unsigned long long ptr = (devPtr && r == 0) ? (unsigned long long)*devPtr : 0ULL;
    if (r == 0 && ptr) ghost_cudart_live_note_alloc(ptr, size, &prev, &live, &count);
    else ghost_cudart_live_snapshot(&live, &count);
    ghost_cudart_probe("cudaMalloc bytes=%llu rc=%d ptr=0x%llX prev=%llu live=%llu count=%llu us=%llu",
        (unsigned long long)size, r, ptr, (unsigned long long)prev,
        (unsigned long long)live, (unsigned long long)count, (unsigned long long)us);
    return r;
}

__declspec(dllexport) int WINAPI cudaFree(void* devPtr) {
    uint64_t t0 = GetTimeMicroseconds();
    int r = HIP_CALL(hipFree, devPtr);
    uint64_t us = GetTimeMicroseconds() - t0;
    _cudart_trace_fmt("cudaFree(%p) -> %d", devPtr, r);
    size_t found = 0, live = 0, count = 0;
    if (r == 0) ghost_cudart_live_note_free((unsigned long long)devPtr, &found, &live, &count);
    else ghost_cudart_live_snapshot(&live, &count);
    ghost_cudart_probe("cudaFree ptr=%p rc=%d found=%llu live=%llu count=%llu us=%llu",
        devPtr, r, (unsigned long long)found, (unsigned long long)live,
        (unsigned long long)count, (unsigned long long)us);
    return r;
}

__declspec(dllexport) int WINAPI cudaMemcpy(void* dst, const void* src, size_t count, int kind) {
    int r = HIP_CALL(hipMemcpy, dst, src, count, kind);
    return r;
}

__declspec(dllexport) int WINAPI cudaMemcpyAsync(void* dst, const void* src, size_t count, int kind, hipStream_t stream) {
    int r = HIP_CALL(hipMemcpyAsync, dst, src, count, kind, stream);
    return r;
}

__declspec(dllexport) int WINAPI cudaMemset(void* devPtr, int value, size_t count) {
    int r = HIP_CALL(hipMemset, devPtr, value, count);
    return r;
}

__declspec(dllexport) int WINAPI cudaMemsetAsync(void* devPtr, int value, size_t count, hipStream_t stream) {
    int r = HIP_CALL(hipMemsetAsync, devPtr, value, count, stream);
    return r;
}

__declspec(dllexport) int WINAPI cudaMemGetInfo(size_t* free, size_t* total) {
    size_t f = 0, t = 0;
    /* Canonical dynamic memory accounting shared with cuMemGetInfo(_v2),
       cuDeviceTotalMem(_v2), cudaGetDeviceProperties and NVML. */
    int rc = ghost_cudart_meminfo(&f, &t);
    if (free)  *free  = f;
    if (total) *total = t;
    _cudart_trace_fmt("cudaMemGetInfo -> free=%llu total=%llu",
        (unsigned long long)f, (unsigned long long)t);
    ghost_cudart_probe_meminfo("cudaMemGetInfo(cudart)", rc, f, t, f, t);
    return 0;
}

/* --- Stream Management --- */
__declspec(dllexport) int WINAPI cudaStreamCreate(hipStream_t* pStream) {
    int r = HIP_CALL(hipStreamCreate, pStream);
    _cudart_trace_fmt("cudaStreamCreate -> %d", r);
    return r;
}

__declspec(dllexport) int WINAPI cudaStreamCreateWithFlags(hipStream_t* pStream, unsigned int flags) {
    int r = HIP_CALL(hipStreamCreateWithFlags, pStream, flags);
    _cudart_trace_fmt("cudaStreamCreateWithFlags(0x%X) -> %d", flags, r);
    return r;
}

__declspec(dllexport) int WINAPI cudaStreamCreateWithPriority(hipStream_t* pStream, unsigned int flags, int priority) {
    int r = HIP_CALL(hipStreamCreateWithPriority, pStream, flags, priority);
    return r;
}

__declspec(dllexport) int WINAPI cudaStreamDestroy(hipStream_t stream) {
    int r = HIP_CALL(hipStreamDestroy, stream);
    return r;
}

__declspec(dllexport) int WINAPI cudaStreamSynchronize(hipStream_t stream) {
    int r = HIP_CALL(hipStreamSynchronize, stream);
    return r;
}

__declspec(dllexport) int WINAPI cudaStreamWaitEvent(hipStream_t stream, hipEvent_t event, unsigned int flags) {
    /* NOP — safe fallback */
    return 0;
}

/* --- Event Management --- */
__declspec(dllexport) int WINAPI cudaEventCreate(hipEvent_t* event) {
    int r = HIP_CALL(hipEventCreate, event);
    return r;
}

__declspec(dllexport) int WINAPI cudaEventCreateWithFlags(hipEvent_t* event, unsigned int flags) {
    int r = HIP_CALL(hipEventCreate, event);
    return r;
}

__declspec(dllexport) int WINAPI cudaEventRecord(hipEvent_t event, hipStream_t stream) {
    int r = HIP_CALL(hipEventRecord, event, stream);
    return r;
}

__declspec(dllexport) int WINAPI cudaEventSynchronize(hipEvent_t event) {
    int r = HIP_CALL(hipEventSynchronize, event);
    return r;
}

__declspec(dllexport) int WINAPI cudaEventDestroy(hipEvent_t event) {
    int r = HIP_CALL(hipEventDestroy, event);
    return r;
}

__declspec(dllexport) int WINAPI cudaEventElapsedTime(float* ms, hipEvent_t start, hipEvent_t end) {
    int r = HIP_CALL(hipEventElapsedTime, ms, start, end);
    return r;
}

/* --- Event flags / host callbacks / IPC / profiler ---
   torch_python.dll imports these six symbols directly. Missing exports made
   the whole DLL fail to load with WinError 127 before torch could start.
   Forward through the deployed nvcuda shim so ZLUDA keeps ownership of the
   driver handles instead of re-mapping the calls onto HIP. */
__declspec(dllexport) int WINAPI cudaEventRecordWithFlags(void* event, void* stream, unsigned int flags) {
    ZLUDA_FORWARD(cuEventRecordWithFlags, (void*, void*, unsigned int), event, stream, flags);
}

__declspec(dllexport) int WINAPI cudaLaunchHostFunc(void* stream, void* fn, void* userData) {
    ZLUDA_FORWARD(cuLaunchHostFunc, (void*, void*, void*), stream, fn, userData);
}

__declspec(dllexport) int WINAPI cudaIpcGetEventHandle(ghost_cuda_ipc_event_handle_t* handle, void* event) {
    ZLUDA_FORWARD(cuIpcGetEventHandle, (ghost_cuda_ipc_event_handle_t*, void*), handle, event);
}

__declspec(dllexport) int WINAPI cudaIpcOpenEventHandle(void** event, ghost_cuda_ipc_event_handle_t handle) {
    ZLUDA_FORWARD(cuIpcOpenEventHandle, (void**, ghost_cuda_ipc_event_handle_t), event, handle);
}

__declspec(dllexport) int WINAPI cudaProfilerStart(void) {
    ZLUDA_FORWARD0(cuProfilerStart);
}

__declspec(dllexport) int WINAPI cudaProfilerStop(void) {
    ZLUDA_FORWARD0(cuProfilerStop);
}

/* --- Synchronization --- */
__declspec(dllexport) int WINAPI cudaDeviceSynchronize() {
    int r = HIP_CALL(hipDeviceSynchronize);
    return r;
}

__declspec(dllexport) int WINAPI cudaDeviceReset() {
    _cudart_trace("cudaDeviceReset (NOP)");
    return 0;
}

/* --- Error Handling ---
   cudaLaunchKernel records failures in the thread-local last-error slot so
   C10_CUDA_KERNEL_LAUNCH_CHECK()/cudaGetLastError() observe them; a successful
   launch leaves 0 as before. */
__declspec(dllexport) int WINAPI cudaGetLastError() {
    int e = g_ghost_cudart_last_error;
    g_ghost_cudart_last_error = 0;
    return e;
}

__declspec(dllexport) int WINAPI cudaPeekAtLastError() {
    return g_ghost_cudart_last_error;
}

__declspec(dllexport) const char* WINAPI cudaGetErrorString(int error) {
    switch (error) {
        case 0: return "no error";
        case 1: return "invalid argument";
        case 2: return "out of memory";
        case 9: return "invalid configuration argument";
        case 98: return "device function not found";
        case 201: return "invalid device context";
        case 209: return "no kernel image is available for execution on the device";
        case 400: return "invalid resource handle";
        case 700: return "an illegal memory access was encountered";
        case 719: return "unspecified launch failure";
        case 801: return "operation not supported";
        default: return "unknown error";
    }
}

__declspec(dllexport) const char* WINAPI cudaGetErrorName(int error) {
    switch (error) {
        case 0: return "cudaSuccess";
        case 1: return "cudaErrorInvalidValue";
        case 2: return "cudaErrorMemoryAllocation";
        case 9: return "cudaErrorInvalidConfiguration";
        case 98: return "cudaErrorInvalidDeviceFunction";
        case 201: return "cudaErrorInvalidContext";
        case 209: return "cudaErrorNoKernelImageForDevice";
        case 400: return "cudaErrorInvalidResourceHandle";
        case 700: return "cudaErrorIllegalAddress";
        case 719: return "cudaErrorLaunchFailure";
        case 801: return "cudaErrorNotSupported";
        default: return "cudaErrorUnknown";
    }
}

/* --- Device Attributes --- */
__declspec(dllexport) int WINAPI cudaDeviceGetAttribute(int* value, int attr, int device) {
    if (!value) return 1;
    /* Return sane defaults for common attributes */
    switch(attr) {
        case 1:  *value = 1024; break; /* maxThreadsPerBlock */
        case 2:  *value = 1024; break; /* maxBlockDimX */
        case 3:  *value = 1024; break; /* maxBlockDimY */
        case 4:  *value = 64; break;   /* maxBlockDimZ */
        case 5:  *value = 2147483647; break; /* maxGridDimX */
        case 6:  *value = 65535; break; /* maxGridDimY */
        case 7:  *value = 65535; break; /* maxGridDimZ */
        case 8:  *value = 49152; break; /* sharedMemPerBlock */
        case 10: *value = 32; break;   /* warpSize */
        case 13: *value = 1545000; break; /* clockRate */
        case 14: *value = 512; break;  /* textureAlignment */
        case 16: *value = 68; break;   /* multiProcessorCount */
        case 21: *value = 65536; break; /* totalConstMem */
        case 75: *value = 7; break;    /* computeCapabilityMajor */
        case 76: *value = 5; break;    /* computeCapabilityMinor */
        case 79: *value = 65536; break; /* sharedMemPerMultiprocessor */
        case 80: *value = 65536; break; /* regsPerMultiprocessor */
        case 81: *value = 1; break;    /* managedMemory */
        case 84: *value = 1; break;    /* concurrentManagedAccess */
        case 89: *value = 1; break;    /* cooperativeLaunch */
        case 115:*value = ghost_mempool_disabled() ? 0 : 1; break;    /* memoryPoolsSupported */
        case 119:*value = 0; break;    /* mempoolSupportedHandleTypes */
        default: *value = 0; break;
    }
    return 0;
}

/* --- Misc Runtime Functions --- */
__declspec(dllexport) int WINAPI cudaDeviceSetCacheConfig(int cacheConfig) { return 0; }
__declspec(dllexport) int WINAPI cudaDeviceGetCacheConfig(int* pCacheConfig) { if (pCacheConfig) *pCacheConfig = 0; return 0; }
__declspec(dllexport) int WINAPI cudaDeviceSetSharedMemConfig(int config) { return 0; }
__declspec(dllexport) int WINAPI cudaDeviceGetSharedMemConfig(int* pConfig) { if (pConfig) *pConfig = 0; return 0; }
__declspec(dllexport) int WINAPI cudaSetDeviceFlags(unsigned int flags) { return 0; }
__declspec(dllexport) int WINAPI cudaGetDeviceFlags(unsigned int* flags) { if (flags) *flags = 0; return 0; }
__declspec(dllexport) int WINAPI cudaDeviceCanAccessPeer(int* canAccessPeer, int device, int peerDevice) { if (canAccessPeer) *canAccessPeer = 0; return 0; }
__declspec(dllexport) int WINAPI cudaDeviceGetLimit(size_t* pValue, int limit) { if (pValue) *pValue = 8192; return 0; }
__declspec(dllexport) int WINAPI cudaDeviceSetLimit(int limit, size_t value) { return 0; }
__declspec(dllexport) int WINAPI cudaIpcGetMemHandle(void* handle, void* devPtr) { return 801; /* NOT_SUPPORTED */ }
__declspec(dllexport) int WINAPI cudaIpcOpenMemHandle(void** devPtr, void* handle, unsigned int flags) { return 801; }
__declspec(dllexport) int WINAPI cudaIpcCloseMemHandle(void* devPtr) { return 0; }
__declspec(dllexport) int WINAPI cudaFuncSetAttribute(const void* func, int attr, int value) { return 0; }
__declspec(dllexport) int WINAPI cudaFuncSetCacheConfig(const void* func, int cacheConfig) { return 0; }
__declspec(dllexport) int WINAPI cudaOccupancyMaxActiveBlocksPerMultiprocessor(int* numBlocks, const void* func, int blockSize, size_t dynamicSMemSize) { if (numBlocks) *numBlocks = 16; return 0; }
__declspec(dllexport) int WINAPI cudaFuncGetAttributes(void* attr, const void* func) { if (attr) memset(attr, 0, 56); return 0; }

/* --- Unified Memory (return NOT_SUPPORTED) --- */
__declspec(dllexport) int WINAPI cudaMallocManaged(void** devPtr, size_t size, unsigned int flags) { return 801; }
__declspec(dllexport) int WINAPI cudaMemPrefetchAsync(const void* devPtr, size_t count, int dstDevice, hipStream_t stream) { return 0; }
__declspec(dllexport) int WINAPI cudaMemAdvise(const void* devPtr, size_t count, int advice, int device) { return 0; }

/* --- Stream-Ordered Memory Pool (HIP 7.x) ---
   Forward to amdhip64_7.dll.  hipMallocAsync is capture-safe, unlike the
   cudaMalloc() fallback that made Warp/Newton die with CUDA error 900. */
__declspec(dllexport) int WINAPI cudaMallocAsync(void** devPtr, size_t size, hipStream_t stream) {
    if (ghost_mempool_disabled()) return 801;
    uint64_t t0 = GetTimeMicroseconds();
    int r = HIP_CALL(hipMallocAsync, devPtr, size, stream);
    uint64_t us = GetTimeMicroseconds() - t0;
    _cudart_trace_fmt("cudaMallocAsync(%llu, %p) -> %d", (unsigned long long)size, stream, r);
    size_t live = 0, count = 0, prev = 0;
    unsigned long long ptr = (devPtr && r == 0) ? (unsigned long long)*devPtr : 0ULL;
    if (r == 0 && ptr) ghost_cudart_live_note_alloc(ptr, size, &prev, &live, &count);
    else ghost_cudart_live_snapshot(&live, &count);
    ghost_cudart_probe("cudaMallocAsync bytes=%llu stream=%p rc=%d ptr=0x%llX prev=%llu live=%llu count=%llu us=%llu",
        (unsigned long long)size, stream, r, ptr, (unsigned long long)prev,
        (unsigned long long)live, (unsigned long long)count, (unsigned long long)us);
    return r;
}
__declspec(dllexport) int WINAPI cudaFreeAsync(void* devPtr, hipStream_t stream) {
    if (ghost_mempool_disabled()) return 801;
    uint64_t t0 = GetTimeMicroseconds();
    int r = HIP_CALL(hipFreeAsync, devPtr, stream);
    uint64_t us = GetTimeMicroseconds() - t0;
    _cudart_trace_fmt("cudaFreeAsync(%p, %p) -> %d", devPtr, stream, r);
    size_t found = 0, live = 0, count = 0;
    if (r == 0) ghost_cudart_live_note_free((unsigned long long)devPtr, &found, &live, &count);
    else ghost_cudart_live_snapshot(&live, &count);
    ghost_cudart_probe("cudaFreeAsync ptr=%p stream=%p rc=%d found=%llu live=%llu count=%llu us=%llu",
        devPtr, stream, r, (unsigned long long)found, (unsigned long long)live,
        (unsigned long long)count, (unsigned long long)us);
    return r;
}
__declspec(dllexport) int WINAPI cudaMallocFromPoolAsync(void** devPtr, size_t size, void* pool, hipStream_t stream) {
    if (ghost_mempool_disabled()) return 801;
    uint64_t t0 = GetTimeMicroseconds();
    int r = HIP_CALL(hipMallocFromPoolAsync, devPtr, size, pool, stream);
    uint64_t us = GetTimeMicroseconds() - t0;
    _cudart_trace_fmt("cudaMallocFromPoolAsync(%llu, pool=%p, stream=%p) -> %d",
        (unsigned long long)size, pool, stream, r);
    size_t live = 0, count = 0, prev = 0;
    unsigned long long ptr = (devPtr && r == 0) ? (unsigned long long)*devPtr : 0ULL;
    if (r == 0 && ptr) ghost_cudart_live_note_alloc(ptr, size, &prev, &live, &count);
    else ghost_cudart_live_snapshot(&live, &count);
    ghost_cudart_probe("cudaMallocFromPoolAsync bytes=%llu pool=%p stream=%p rc=%d ptr=0x%llX prev=%llu live=%llu count=%llu us=%llu",
        (unsigned long long)size, pool, stream, r, ptr, (unsigned long long)prev,
        (unsigned long long)live, (unsigned long long)count, (unsigned long long)us);
    return r;
}
__declspec(dllexport) int WINAPI cudaDeviceGetStreamPriorityRange(int* leastPriority, int* greatestPriority) { if (leastPriority) *leastPriority = 0; if (greatestPriority) *greatestPriority = 0; return 0; }
__declspec(dllexport) int WINAPI cudaStreamGetPriority(hipStream_t stream, int* priority) { if (priority) *priority = 0; return 0; }
__declspec(dllexport) int WINAPI cudaStreamQuery(hipStream_t stream) { return 0; }
__declspec(dllexport) int WINAPI cudaMemPoolSetAccess(void* pool, const void* map, size_t count) {
    if (ghost_mempool_disabled()) return 801;
    int r = HIP_CALL(hipMemPoolSetAccess, pool, map, count);
    ghost_cudart_probe("POOL cudaMemPoolSetAccess pool=%p count=%llu rc=%d",
        pool, (unsigned long long)count, r);
    return r;
}
__declspec(dllexport) int WINAPI cudaMemPoolGetAccess(int* flags, void* pool, void* location) {
    if (ghost_mempool_disabled()) return 801;
    int r = HIP_CALL(hipMemPoolGetAccess, flags, pool, location);
    ghost_cudart_probe("POOL cudaMemPoolGetAccess pool=%p rc=%d flags=0x%X",
        pool, r, (flags && r == 0 ? *flags : 0));
    return r;
}
__declspec(dllexport) int WINAPI cudaMemPoolGetAttribute(void* pool, int attr, void* value) {
    if (ghost_mempool_disabled()) return 801;
    int r = HIP_CALL(hipMemPoolGetAttribute, pool, attr, value);
    char val[64];
    if (r == 0) ghost_cudart_attr_fmt(attr, value, val, sizeof(val));
    else _snprintf_s(val, sizeof(val), _TRUNCATE, "(rc_fail)");
    ghost_cudart_probe("POOL cudaMemPoolGetAttribute pool=%p attr=%d(%s) value=%s rc=%d",
        pool, attr, ghost_cudart_attr_name(attr), val, r);
    return r;
}
__declspec(dllexport) int WINAPI cudaMemPoolSetAttribute(void* pool, int attr, void* value) {
    if (ghost_mempool_disabled()) return 801;
    int r = HIP_CALL(hipMemPoolSetAttribute, pool, attr, value);
    char val[64];
    ghost_cudart_attr_fmt(attr, value, val, sizeof(val));
    ghost_cudart_probe("POOL cudaMemPoolSetAttribute pool=%p attr=%d(%s) value=%s rc=%d",
        pool, attr, ghost_cudart_attr_name(attr), val, r);
    return r;
}
__declspec(dllexport) int WINAPI cudaMemPoolTrimTo(void* pool, size_t minBytesToKeep) {
    if (ghost_mempool_disabled()) return 801;
    int r = HIP_CALL(hipMemPoolTrimTo, pool, minBytesToKeep);
    ghost_cudart_probe("POOL cudaMemPoolTrimTo pool=%p minBytesToKeep=%llu rc=%d",
        pool, (unsigned long long)minBytesToKeep, r);
    return r;
}
__declspec(dllexport) int WINAPI cudaDeviceGetDefaultMemPool(void** memPool, int device) {
    if (ghost_mempool_disabled()) return 801;
    int r = HIP_CALL(hipDeviceGetDefaultMemPool, memPool, device);
    ghost_cudart_probe("POOL cudaDeviceGetDefaultMemPool device=%d rc=%d pool=%p",
        device, r, (memPool && r == 0 ? *memPool : NULL));
    return r;
}
__declspec(dllexport) int WINAPI cudaDeviceGetMemPool(void** memPool, int device) {
    if (ghost_mempool_disabled()) return 801;
    int r = HIP_CALL(hipDeviceGetMemPool, memPool, device);
    ghost_cudart_probe("POOL cudaDeviceGetMemPool device=%d rc=%d pool=%p",
        device, r, (memPool && r == 0 ? *memPool : NULL));
    return r;
}
__declspec(dllexport) int WINAPI cudaDeviceSetMemPool(int device, void* memPool) {
    if (ghost_mempool_disabled()) return 801;
    int r = HIP_CALL(hipDeviceSetMemPool, device, memPool);
    ghost_cudart_probe("POOL cudaDeviceSetMemPool device=%d pool=%p rc=%d", device, memPool, r);
    return r;
}
__declspec(dllexport) int WINAPI cudaMemPoolCreate(void** memPool, const void* poolProps) {
    if (ghost_mempool_disabled()) return 801;
    GhostCudartMemPoolProps head = {};
    if (poolProps) head = *(const GhostCudartMemPoolProps*)poolProps;
    int r = HIP_CALL(hipMemPoolCreate, memPool, poolProps);
    ghost_cudart_probe("POOL cudaMemPoolCreate allocType=%d handleTypes=0x%X loc=%d:%d maxSize=%llu usage=0x%X rc=%d pool=%p",
        head.allocType, head.handleTypes, head.locType, head.locId,
        (unsigned long long)head.maxSize, head.usage, r,
        (memPool && r == 0 ? *memPool : NULL));
    return r;
}
__declspec(dllexport) int WINAPI cudaMemPoolDestroy(void* memPool) {
    if (ghost_mempool_disabled()) return 801;
    int r = HIP_CALL(hipMemPoolDestroy, memPool);
    ghost_cudart_probe("POOL cudaMemPoolDestroy pool=%p rc=%d", memPool, r);
    return r;
}
__declspec(dllexport) int WINAPI cudaGraphNodeGetDependencies(void* node, void** pDependencies, size_t* pNumDependencies) { if (pNumDependencies) *pNumDependencies = 0; return 0; }
__declspec(dllexport) int WINAPI cudaDeviceEnablePeerAccess(int peerDevice, unsigned int flags) { return 0; }
__declspec(dllexport) int WINAPI cudaMemcpyPeerAsync(void* dst, int dstDevice, const void* src, int srcDevice, size_t count, hipStream_t stream) { return 0; }
__declspec(dllexport) int WINAPI cudaEventQuery(void* event) { return 0; }
__declspec(dllexport) int WINAPI cudaStreamGetCaptureInfo_v2(hipStream_t stream, int* captureStatus_out, unsigned long long* id_out, void** graph_out, const void** dependencies_out, size_t* numDependencies_out) { if (captureStatus_out) *captureStatus_out = 0; return 0; }
__declspec(dllexport) int WINAPI cudaStreamIsCapturing(hipStream_t stream, int* pCaptureStatus) { if (pCaptureStatus) *pCaptureStatus = 0; return 0; }
__declspec(dllexport) int WINAPI cudaGetDeviceProperties_v2(void* prop, int device) { if (prop) memset(prop, 0, 1000); return 0; }
__declspec(dllexport) int WINAPI cudaThreadExchangeStreamCaptureMode(int* mode) { return 0; }

/* --- Host Memory --- */
__declspec(dllexport) int WINAPI cudaMallocHost(void** ptr, size_t size) {
    if (ptr) *ptr = malloc(size);
    return (*ptr) ? 0 : 2; /* cudaErrorMemoryAllocation */
}

__declspec(dllexport) int WINAPI cudaHostAlloc(void** pHost, size_t size, unsigned int flags) {
    if (pHost) *pHost = malloc(size);
    return (*pHost) ? 0 : 2;
}

__declspec(dllexport) int WINAPI cudaFreeHost(void* ptr) {
    if (ptr) free(ptr);
    return 0;
}

__declspec(dllexport) int WINAPI cudaHostGetDevicePointer(void** pDevice, void* pHost, unsigned int flags) {
    if (pDevice) *pDevice = pHost; /* Unified addressing */
    return 0;
}

__declspec(dllexport) int WINAPI cudaHostRegister(void* ptr, size_t size, unsigned int flags) { return 0; }
__declspec(dllexport) int WINAPI cudaHostUnregister(void* ptr) { return 0; }

/* --- Pointer Attributes --- */
__declspec(dllexport) int WINAPI cudaPointerGetAttributes(void* attributes, const void* ptr) {
    if (attributes) memset(attributes, 0, 48);
    return 0;
}

/* --- Thread Management (deprecated but still queried) --- */
__declspec(dllexport) int WINAPI cudaThreadSynchronize() { return HIP_CALL(hipDeviceSynchronize); }
__declspec(dllexport) int WINAPI cudaThreadExit() { return 0; }

/* --- Graph API (stub as NOT_SUPPORTED) --- */
__declspec(dllexport) int WINAPI cudaGraphCreate(void** pGraph, unsigned int flags) { return 801; }
__declspec(dllexport) int WINAPI cudaGraphDestroy(void* graph) { return 0; }
__declspec(dllexport) int WINAPI cudaGraphInstantiate(void** pGraphExec, void* graph, void* pErrorNode, char* pLogBuffer, size_t bufferSize) { return 801; }
__declspec(dllexport) int WINAPI cudaGraphLaunch(void* graphExec, hipStream_t stream) { return 801; }
__declspec(dllexport) int WINAPI cudaGraphExecDestroy(void* graphExec) { return 0; }

} /* extern "C" */

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hinstDLL);
        _cudart_trace("ghost_cudart64_12.dll loaded — CUDA Runtime Shim active (replaces ZLUDA runtime)");
        /* Pre-init HIP so compute is ready when omni.rtx first calls */
        ensure_hip();
        if (pfn_hipInit == NULL) {
            resolve_hipInit();
        }
        if (pfn_hipInit) {
            int r = pfn_hipInit(0);
            _cudart_trace_fmt("DllMain: hipInit(0) -> %d", r);
        }
    }
    return TRUE;
}
"#;

    let cudart_cpp_path = paths.spoof.join("ghost_cudart.cpp");
    let cudart_dll_path = paths.spoof.join("cudart64_12.dll");
    let _ = std::fs::write(&cudart_cpp_path, cudart_code);
    println!("[GHOST] Generated ghost_cudart.cpp ({} bytes)", cudart_code.len());

    let _ = std::fs::remove_file(&cudart_dll_path);
    {
        let mut compiled = false;
        let vswhere = ghost_caps::vswhere_path();
        
        if vswhere.exists() {
            if let Ok(output) = std::process::Command::new(&vswhere).args(&["-latest", "-products", "*", "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "installationPath"]).output() {
                let mut path_str = String::from_utf8_lossy(&output.stdout).trim().to_string();
                if path_str.is_empty() { path_str = ghost_caps::fallback_vs_installation().map(|p| p.to_string_lossy().to_string()).unwrap_or_default(); }
                if !path_str.is_empty() {
                    let vcvars = std::path::Path::new(&path_str).join("VC\\Auxiliary\\Build\\vcvars64.bat");
                    if vcvars.exists() {
                        let bat_path = std::env::temp_dir().join("ghost_cudart_build.bat");
                        let bat_content = format!(
                            "@echo off\r\ncall \"{}\"\r\ncl.exe /LD /MT /O2 \"{}\" /Fe\"{}\" /link /MACHINE:X64 kernel32.lib user32.lib advapi32.lib\r\n",
                            vcvars.display(), cudart_cpp_path.display(), cudart_dll_path.display()
                        );
                        let _ = std::fs::write(&bat_path, bat_content);
                        let out = std::process::Command::new("cmd").current_dir(build_scratch_dir()).args(&["/C", bat_path.to_str().unwrap()]).output();
                        if let Ok(o) = out {
                            if o.status.success() { 
                                compiled = true; 
                                println!("[GHOST] CUDA Runtime Shim (cudart64_12.dll) Compiled Successfully."); 
                            } else {
                                println!("[GHOST] CUDA Runtime Shim MSVC Compilation Failed:");
                                println!("{}", String::from_utf8_lossy(&o.stdout));
                                println!("{}", String::from_utf8_lossy(&o.stderr));
                            }
                        }
                        let _ = std::fs::remove_file(bat_path);
                    }
                }
            }
        }
        if !compiled {
            let out = std::process::Command::new("cl.exe").current_dir(build_scratch_dir()).args(&["/LD", "/MT", "/O2", cudart_cpp_path.to_str().unwrap(), &format!("/Fe{}", cudart_dll_path.display()), "/link"]).output();
            if let Ok(o) = out {
                if o.status.success() { 
                    println!("[GHOST] CUDA Runtime Shim Compiled via Fallback."); 
                }
            }
        }
    }

    // --- VULKAN LAYER regISTRATION (Implicit + enable_environment gated) ---
    // Isaac Sim's Vulkan loader ignores ExplicitLayers. We MUST use ImplicitLayers.
    // The enable_environment key ensures the layer only activates when Ghost sets
    // ENABLE_VK_LAYER_GHOST_SPOOF=1, so it won't interfere with other Vulkan apps.
    let json_path = paths.spoof.join("GhostSpoofLayer.json");
    prune_stale_ghost_vulkan_layers(&json_path);
    let json_content = format!(r#"{{
    "file_format_version": "1.0.0",
    "layer": {{
        "name": "VK_LAYER_GHOST_SPOOF",
        "type": "GLOBAL",
        "library_path": "{}",
        "api_version": "1.4.0",
        "implementation_version": "1",
        "description": "Ghost Vulkan ICD Spoofing Layer",
        "enable_environment": {{
            "ENABLE_VK_LAYER_GHOST_SPOOF": "1"
        }},
        "disable_environment": {{
            "DISABLE_VK_LAYER_GHOST_SPOOF": "1"
        }}
    }}
}}"#, vulkan_dll_path.display().to_string().replace("\\", "\\\\"));
    let _ = std::fs::write(&json_path, &json_content);

    // Remove any stale ExplicitLayers entry from previous builds
    let _ = std::process::Command::new("reg")
        .args(&["delete", "HKCU\\Software\\Khronos\\Vulkan\\ExplicitLayers", "/v", json_path.to_str().unwrap(), "/f"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    // register as ImplicitLayer (Isaac Sim ignores explicit layers)
    let reg_add_cu = std::process::Command::new("reg")
        .args(&[
            "add",
            "HKCU\\Software\\Khronos\\Vulkan\\ImplicitLayers",
            "/v",
            json_path.to_str().unwrap(),
            "/t",
            "reg_DWORD",
            "/d",
            "0",
            "/f"
        ])
        .output();

    let _reg_add_lm = std::process::Command::new("powershell")
        .args(&[
            "-Command",
            &format!("New-ItemProperty -Path 'HKLM:\\SOFTWARE\\Khronos\\Vulkan\\ImplicitLayers' -Name '{}' -Value 0 -PropertyType DWord -Force", json_path.display())
        ])
        .output();
        
    if let Ok(o) = reg_add_cu {
        if o.status.success() {
            println!("[GHOST] Vulkan Implicit Layer securely registered in HKCU and HKLM.");
        } else {
            println!("[GHOST] WARNING: Failed to register layer in HKCU. Vulkan spoofing may be bypassed.");
            println!("{}", String::from_utf8_lossy(&o.stderr));
        }
    }
}

/// First-run / on-demand interactive memory profile setup. For UMA APUs
/// (Strix Halo, Strix Point, ...) CPU and GPU share system RAM, so the user can
/// choose the VRAM budget applications see and how much RAM stays reserved for
/// Windows/CPU. Discrete GPUs default to the probed VRAM but can be overridden.
fn memory_setup_interactive(paths: &GhostPaths, cfg: &mut ghost_diag::GhostConfig, report: &ghost_caps::CapabilityReport) {
    let prof = ghost_diag::resolve_memory_profile(cfg, report);
    let gib = 1_073_741_824f64;
    let mut stdout = io::stdout();
    let _ = execute!(stdout, SetForegroundColor(Color::Cyan));
    println!("\n+----------------------------------------------------------+");
    println!("|              GHOST MEMORY PROFILE (setup)                |");
    println!("+----------------------------------------------------------+");
    let _ = execute!(stdout, ResetColor);
    match report.primary_gpu.as_ref() {
        Some(g) => println!("Detected GPU: {} [{}]", g.name, if report.memory.uma { "UMA / integrated APU sharing system RAM" } else { "discrete GPU" }),
        None => println!("Detected GPU: none identified"),
    }
    if report.memory.total_ram_bytes > 0 {
        println!("System RAM: {:.1} GiB total, {:.1} GiB currently available", report.memory.total_ram_bytes as f64 / gib, report.memory.available_ram_bytes as f64 / gib);
    }
    if report.memory.dedicated_vram_bytes > 0 {
        println!("Probed dedicated VRAM: {:.2} GiB", report.memory.dedicated_vram_bytes as f64 / gib);
    }
    if let Some(h) = report.memory.vulkan_device_local_heap_bytes {
        println!("Vulkan device-local heap: {:.2} GiB", h as f64 / gib);
    }
    println!("Auto profile: {}", prof.source);
    if prof.uma {
        println!("On UMA APUs (Strix Halo / Strix Point) CPU and GPU share RAM.");
        println!("Ghost advertises a VRAM budget to CUDA/NVML/NVAPI/Vulkan apps and derives");
        println!("their free/used numbers from real available RAM minus the reserved amount.");
    } else {
        println!("For discrete GPUs Ghost advertises the probed VRAM (override only if needed).");
    }
    let auto_vram_gb = if report.memory.auto_vram_bytes > 0 { report.memory.auto_vram_bytes as f64 / gib } else { 0.0 };
    let auto_res_gb = report.memory.auto_reserved_ram_bytes as f64 / gib;
    let vram_ans = prompt_line(&format!("(?) VRAM apps should see in GiB (auto = {:.2})", auto_vram_gb), "auto");
    let vram_gb = if vram_ans.trim().eq_ignore_ascii_case("auto") { 0.0 } else { vram_ans.trim().parse::<f64>().unwrap_or(0.0).max(0.0) };
    let res_ans = prompt_line(&format!("(?) System RAM to keep reserved for CPU/OS in GiB (auto = {:.2}; UMA only)", auto_res_gb), "auto");
    let res_gb = if res_ans.trim().eq_ignore_ascii_case("auto") { 0.0 } else { res_ans.trim().parse::<f64>().unwrap_or(0.0).max(0.0) };
    cfg.memory.configured = true;
    cfg.memory.vram_gb = vram_gb;
    cfg.memory.system_reserved_gb = res_gb;
    if cfg.memory.mode.trim().is_empty() { cfg.memory.mode = "auto".into(); }
    match ghost_diag::save_config(&paths._base, cfg) {
        Ok(()) => println!("[GHOST] Memory profile saved -> {} (mode={}, vram_gb={}, reserved_gb={})", ghost_diag::config_path(&paths._base).display(), cfg.memory.mode, cfg.memory.vram_gb, cfg.memory.system_reserved_gb),
        Err(e) => println!("[GHOST] WARNING: could not save memory profile: {}", e),
    }
    let p2 = ghost_diag::resolve_memory_profile(cfg, report);
    print!("{}", ghost_diag::format_memory_profile(&p2));
    println!();
}

fn maybe_first_run_memory_setup(paths: &GhostPaths, cfg: &mut ghost_diag::GhostConfig, report: &ghost_caps::CapabilityReport) {
    if cfg.memory.configured { return; }
    if io::stdin().is_terminal() && env::var_os("GHOST_NO_PROMPT").is_none() {
        memory_setup_interactive(paths, cfg, report);
    }
}

fn apply_current_memory_profile(paths: &GhostPaths, cfg: &mut ghost_diag::GhostConfig, report: &ghost_caps::CapabilityReport) -> ghost_diag::MemoryProfile {
    let prof = ghost_diag::resolve_memory_profile(cfg, report);
    ghost_diag::apply_memory_env(&prof);
    let _ = paths;
    prof
}

/// Locate a genuinely NVIDIA-signed NGX DLL already present on this machine to
/// use as the signature reference for Ghost's unsigned NGX proxy and ZLUDA
/// nvcuda.dll (OptiScaler's nvngxReplacement pattern). Prefer the target
/// application's own shipped `nvngx_dlss*.dll`; fall back to Ghost's fetched
/// OpenRR dependency. Never copied or redistributed.
fn signed_ngx_in_tree(root: &Path) -> Option<PathBuf> {
    const NAMES: [&str; 3] = ["nvngx_dlssd.dll", "nvngx_dlss.dll", "nvngx_dlssg.dll"];
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut cur = Some(root);
    for _ in 0..4 {
        let Some(d) = cur else { break; };
        if d.is_dir() && !roots.iter().any(|r| r == d) {
            roots.push(d.to_path_buf());
        }
        cur = d.parent();
    }
    let mut dirs: Vec<PathBuf> = Vec::new();
    for d in &roots {
        dirs.push(d.clone());
        dirs.push(d.join("kit"));
        // Isaac/Kit extensions ship signed NVIDIA NGX feature DLLs here.
        for ext_root in ["extscache", "extsdeprecated"] {
            if let Ok(rd) = fs::read_dir(d.join(ext_root)) {
                for e in rd.flatten() {
                    if e.path().is_dir() {
                        dirs.push(e.path().join("bin").join("deps"));
                    }
                }
            }
        }
    }
    for d in &dirs {
        for n in NAMES {
            let p = d.join(n);
            if p.is_file() { return Some(p); }
        }
    }
    None
}

fn find_signed_ngx_reference(paths: &GhostPaths, app_dir: Option<&Path>) -> Option<PathBuf> {
    if let Ok(p) = env::var("GHOST_NGX_SIGNED_DLL") {
        let pb = PathBuf::from(&p);
        if pb.is_file() { return Some(pb); }
    }
    if let Some(d) = app_dir {
        if let Some(p) = signed_ngx_in_tree(d) { return Some(p); }
    }
    if let Ok(cwd) = env::current_dir() {
        if let Some(p) = signed_ngx_in_tree(&cwd) { return Some(p); }
    }
    // Ghost's fetched OpenRR dependency (opennr-dlssd), if installed.
    let dep = paths.nvngx.join("opennr-rr").join("nvngx_dlssd.dll");
    if dep.is_file() { return Some(dep); }
    None
}

fn setup_environment(paths: &GhostPaths, cfg: &ghost_diag::GhostConfig, report: &ghost_caps::CapabilityReport) -> (String, String) {
    let gpus = &report.gpus;
    let primary = report.primary_gpu.as_ref();
    let primary_name = primary
        .map(|g| g.name.clone())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| "UNKNOWN".to_string());
    let compat = ghost_caps::compat_profile_for(primary);
    let gfx_mask = compat.hsa_override_gfx.clone();
    let sdma = compat.sdma.clone();
    let gfx_target = primary.and_then(|g| g.gfx_target.clone()).unwrap_or_else(|| "unknown".to_string());
    let wmma = primary.map(|g| g.wmma).unwrap_or(false);
    let gfx_source = primary.map(|g| g.gfx_source.clone()).unwrap_or_else(|| "unknown".to_string());

    let mut spoof_string = "NVIDIA GeForce RTX 2080 Ti".to_string();
    let mut hip_array = Vec::new();
    let mut total_vram: u64 = 0;
    for g in gpus {
        hip_array.push(g.os_index.to_string());
        total_vram = total_vram.saturating_add(g.vram_bytes);
    }
    if total_vram == 0 { total_vram = 25769803776; }
    let mut hip_devices = "0".to_string();
    if gpus.len() > 1 {
        hip_devices = hip_array.join(",");
        spoof_string = "NVIDIA GeForce RTX 2080 Ti (SLI)".to_string();
    } else if gpus.len() == 1 {
        hip_devices = hip_array[0].clone();
    }

    // Feature gates come from the runtime capability probe (no fixed adapter).
    let vk_rt = ghost_caps::feature_enabled(report, "vulkan_rt");
    let rr_ok = ghost_caps::feature_enabled(report, "ray_reconstruction");
    let ngx_ok = ghost_caps::feature_enabled(report, "ngx_optiscaler");
    let mem_profile = ghost_diag::resolve_memory_profile(cfg, report);
    ghost_diag::apply_memory_env(&mem_profile);
    let _ = cfg;
    let gib = 1_073_741_824f64;
    println!(
        "[GHOST] Memory profile: {} | VRAM total {} | reserved RAM {:.2} GiB | system RAM {:.1} GiB ({:.1} GiB free) | {}",
        mem_profile.mode,
        if mem_profile.total_bytes > 0 { format!("{:.2} GiB", mem_profile.total_bytes as f64 / gib) } else { "dynamic (HIP query)".into() },
        mem_profile.reserved_bytes as f64 / gib,
        mem_profile.system_ram_bytes as f64 / gib,
        mem_profile.available_ram_bytes as f64 / gib,
        mem_profile.source
    );
    println!("[GHOST] Capabilities: gfx={} (source: {}) wmma={} vulkan_rt={} ray_reconstruction={}", gfx_target, gfx_source, wmma, vk_rt, rr_ok);
    if !vk_rt {
        println!("[GHOST] WARNING: Vulkan ray tracing extensions not exposed by the active driver/adapter; RTX requires a Vulkan RT driver.");
    }
    if !rr_ok {
        let reason = report.features.iter().find(|f| f.name == "ray_reconstruction").map(|f| f.reason.clone()).unwrap_or_default();
        println!("[GHOST] OpenRR/DLSS-RR gate: disabled ({})", reason);
    }

    unsafe {
        env::set_var("HSA_OVERRIDE_GFX_VERSION", &gfx_mask);
        env::set_var("HIP_VISIBLE_DEVICES", &hip_devices);
        env::set_var("ROCR_VISIBLE_DEVICES", &hip_devices);
        env::set_var("CUDA_VERSION", "13.0");
        env::set_var("NVIDIA_VISIBLE_DEVICES", "all");
        env::set_var("GHOST_SPOOF_NAME", &spoof_string);
        env::set_var("HSA_ENABLE_SDMA", &sdma);

        env::set_var("MESA_VK_IGNORE_CONFORMANCE_WARNING", "1");
        env::set_var("DISABLE_LAYER_AMD_SWITCHABLE_GRAPHICS_1", "1");
        env::set_var("DXVK_FILTER_DEVICE_NAME", "NVIDIA GeForce RTX 2080 Ti");

        /* Dynamic descriptor clamp (formerly hardcoded to 1048576): the probe
           reads update-after-bind limits via Vulkan properties2 and derives a
           safe cap per adapter/VRAM. A user-provided GHOST_VK_DESC_MAX wins. */
        match env::var("GHOST_VK_DESC_MAX") {
            Ok(v) if !v.trim().is_empty() => {
                println!("[GHOST] VK_DESC_MAX override from environment: {} (probe suggested {:?})", v, report.vulkan.desc_max_recommended);
            }
            _ => {
                if let Some(cap) = report.vulkan.desc_max_recommended {
                    env::set_var("GHOST_VK_DESC_MAX", cap.to_string());
                    println!("[GHOST] VK_DESC_MAX -> {} ({})", cap, report.vulkan.desc_max_source);
                } else {
                    println!("[GHOST] VK_DESC_MAX -> clamp not required ({})", report.vulkan.desc_max_source);
                }
            }
        }

        /* OpenRR identifies Vulkan kernels from the real adapter name. Ghost's
           layer spoofs the Vulkan properties to NVIDIA, so give the runtime
           the unspoofed name it can classify (ONR_GPU_NAME is its documented
           override). Only when detection produced a real name; and the early
           OptiScaler/OpenRR preload only runs when the optional core exists. */
        if primary_name != "UNKNOWN" && env::var("ONR_GPU_NAME").is_err() {
            env::set_var("ONR_GPU_NAME", &primary_name);
        }
        if ngx_ok && vk_rt && rr_ok {
            env::set_var("GHOST_OPENNR_RR", "1");
        } else {
            env::remove_var("GHOST_OPENNR_RR");
            if ngx_ok && !(vk_rt && rr_ok) {
                println!("[GHOST] OpenRR/OpenNR early preload gated off (needs ROCm 10.2 + Vulkan RT + WMMA).");
            }
        }

        // Enable the explicit Vulkan layer via environment variable
        env::set_var("ENABLE_VK_LAYER_GHOST_SPOOF", "1");
        env::set_var("VK_LOADER_DEBUG", "error");
        env::set_var("VK_LAYER_PATH", paths.spoof.to_str().unwrap_or(""));

        // GHOST OPTIX: default mode/dirs; user can override before launch
        if env::var("GHOST_OPTIX_MODE").is_err() { env::set_var("GHOST_OPTIX_MODE", "stub"); }
        if env::var("GHOST_OPTIX_CAPTURE_DIR").is_err() {
            env::set_var("GHOST_OPTIX_CAPTURE_DIR", paths.zluda.join("optix_capture"));
        }
        if env::var("GHOST_OPTIX_LOG").is_err() {
            env::set_var("GHOST_OPTIX_LOG", paths.zluda.join("optix_capture").join("ghost_optix.log"));
        }
        if env::var("GHOST_OIDN_DIR").is_err() {
            env::set_var("GHOST_OIDN_DIR", paths.zluda.join("oidn"));
        }
        if env::var("GHOST_NVRTC_CAPTURE_DIR").is_err() {
            env::set_var("GHOST_NVRTC_CAPTURE_DIR", paths.zluda.join("nvrtc_capture"));
        }
        /* Diagnostics / path discovery for embedded layer and stub probes.
           Nothing in the embedded C falls back to a developer workspace path. */
        env::set_var("GHOST_PROOF_DIR", &paths.proof);
        env::set_var("GHOST_RUNS_DIR", paths._base.join("runs"));
        /* Never copy or bundle a signed NVIDIA DLL. Remove the legacy
           signed_decoy copy and point nvcuda/nvngx verification redirects at
           an app-shipped signed NGX DLL. */
        env::remove_var("GHOST_DECOY_DLL");
        env::remove_var("GHOST_NGX_PROXY_DLL");
        let _ = fs::remove_file(paths.spoof.join("signed_decoy.dll"));
        match find_signed_ngx_reference(paths, None) {
            Some(p) => {
                env::set_var("GHOST_NGX_SIGNED_DLL", &p);
                println!("[GHOST] NGX signed reference -> {}", p.display());
            }
            None => {
                env::remove_var("GHOST_NGX_SIGNED_DLL");
                println!("[GHOST] NGX signed reference not found (signature redirect fallback disabled).");
            }
        }
        env::set_var("GHOST_NVRTC_TEE", paths._base.join("nvrtc_build").join("nvrtc64_112_0.dll"));
        // Point the tee shim and Backend H at the dynamically resolved real
        // NVRTC (fetched into .ghost/nvrtc, app-supplied, or GHOST_NVRTC_REAL).
        // This lets child executables in subdirectories find it without
        // copying the 90 MB compiler into every target subdirectory.
        if let Some(nvrtc_real) = resolve_nvrtc_real_source(paths) {
            if env::var("GHOST_NVRTC_PATH").map(|v| v.trim().is_empty()).unwrap_or(true) {
                env::set_var("GHOST_NVRTC_PATH", &nvrtc_real);
            }
            if env::var("GHOST_NVRTC_REAL").map(|v| v.trim().is_empty()).unwrap_or(true) {
                env::set_var("GHOST_NVRTC_REAL", &nvrtc_real);
            }
        }
        env::set_var("GHOST_BASE_DIR", &paths._base);

        // MODULE 1: Environment variables from BinaryNinja analysis
        env::set_var("OMNI_VULKAN_ENV_SKIP", "1"); // Skip Omniverse Vulkan env checks
        /* Do not set FORCE_DISABLE_DRIVER_SHADER_CACHE_WRAPPER_WINDOWS_ONLY=1.
           That variable disables the driver's persistent shader/pipeline cache
           wrapper on Windows, so every Isaac start recompiles the full RT
           pipeline library (CPU pinned, very slow).  The spoofed layer is
           deterministic, so the cached blobs remain valid across runs. */
        let current_layers = env::var("VK_INSTANCE_LAYERS").unwrap_or_default();
        let new_layers = if current_layers.is_empty() { "VK_LAYER_GHOST_SPOOF".to_string() } else { format!("VK_LAYER_GHOST_SPOOF;{}", current_layers) };
        env::set_var("VK_INSTANCE_LAYERS", new_layers);

        // ZLUDA ABSOLUTE PATH: Tell void_shim.dll exactly where the real ZLUDA DLL is
        if let Some(real_zluda) = find_largest_file_recursive(&paths.zluda, "nvcuda.dll") {
            env::set_var("GHOST_ZLUDA_DLL", &real_zluda);
            println!("[GHOST] Set GHOST_ZLUDA_DLL={}", real_zluda.display());
        }
        if let Some(zluda_exe) = find_largest_file_recursive(&paths.zluda, "zluda.exe") {
            if let Some(parent) = zluda_exe.parent() {
                env::set_var("GHOST_ZLUDA_DIR", parent);
            }
        }
        /* ZLUDA's redirector (zluda_redirect.dll) substitutes nvapi64.dll with
           its configured NVAPI library. Point it at Ghost's stub so it can
           never resolve to ZLUDA's minimal copy, which returns NULL from
           nvapi_QueryInterface for everything except Initialize and driver
           version. */
        env::set_var("ZLUDA_NVAPI_LIB", paths.spoof.join("nvapi64.dll"));
    }
    let _ = cfg;

    let stub_vram = if mem_profile.total_bytes > 0 { mem_profile.total_bytes } else { total_vram };
    generate_nvml_stub(paths, &spoof_string, stub_vram, gpus.len().max(1));

    // Ghost NGX core proxy. Kit's Vulkan plugin requires two entry points
    // OptiScaler does not export; the proxy synthesizes those and forwards
    // the rest to OptiScaler.dll.
    generate_ngx_proxy(paths);

    // cl leaves .lib/.exp next to every /Fe output. They are build residue.
    let _ = purge_build_artifacts(&paths.spoof);

    let current_path = env::var("PATH").unwrap_or_default();
    let mut new_paths = Vec::new();

    if let Some(zluda_exe) = find_file_recursive(&paths.zluda, "zluda.exe") {
        new_paths.push(zluda_exe.parent().unwrap().to_path_buf());
    }
    
    if let Some(perl_exe) = find_file_recursive(&paths.perl, "perl.exe") {
        new_paths.push(perl_exe.parent().unwrap().to_path_buf());
    }

    // Shader-Slang glslang: Backend C compiles its ray-query compute shader at
    // runtime. Set the explicit path up front so every launch path (not just
    // the interactive OptiX menu) can find it.
    if let Some(glslang) = find_slang_glslang(paths) {
        unsafe { env::set_var("GHOST_SLANG_GLSLANG", glslang.to_str().unwrap()); }
        if let Some(dir) = glslang.parent() {
            new_paths.push(dir.to_path_buf());
        }
        println!("[GHOST] slang-glslang -> {}", glslang.display());
    } else if env::var("GHOST_OPTIX_MODE").map(|m| m == "core-c").unwrap_or(false) {
        println!("[GHOST] WARNING: slang-glslang.dll not found (.ghost/slang). Backend C will fail.");
    }

    let hip_path = get_fallback_hip_path();
    if !hip_path.is_empty() {
        let hip_bin = std::path::PathBuf::from(format!("{}\\bin", hip_path));
        if hip_bin.exists() {
            new_paths.push(hip_bin);
        }
    }

    let mut path_string = current_path.clone();
    for p in new_paths {
        let p_str = p.to_string_lossy();
        if !path_string.contains(p_str.as_ref()) {
            path_string = format!("{};{}", p_str, path_string);
        }
    }
    if path_string != current_path {
        unsafe { env::set_var("PATH", path_string); }
    }

    if paths._base.join("spv_dump.on").exists() {
        if env::var_os("GHOST_DUMP_SPV").is_none() {
            unsafe { env::set_var("GHOST_DUMP_SPV", "1"); }
        }
        if env::var_os("GHOST_SPV_DIR").is_none() {
            let dump_dir = paths._base.join("spv_dump");
            let _ = fs::create_dir_all(&dump_dir);
            unsafe { env::set_var("GHOST_SPV_DIR", &dump_dir); }
            ghost_log(paths, &format!("SPV dump enabled -> {}", dump_dir.display()));
            println!("[GHOST] SPIR-V dump enabled -> {}", dump_dir.display());
        }
    }

    if let Some(amd_cfg_dir) = prepare_amd_rt_config(paths) {
        unsafe { env::set_var("AMD_CONFIG_DIR", &amd_cfg_dir); }
        ghost_log(paths, &format!("AMDVLK config dir -> {} (CpsFlags=0, LlpcRaytracingMode=Legacy)", amd_cfg_dir.display()));
        println!("[GHOST] AMDVLK RT mode: Legacy stack (CpsFlags=0, LlpcRaytracingMode=Legacy).");
    }

    println!("[GHOST] Environment Active. {} GPU(s) -> {}. GFX Masked to {}.", gpus.len().max(1), spoof_string, gfx_mask);
    
    let vram_gb = format!("{:.1} GB", total_vram as f64 / 1073741824.0);
    (spoof_string, vram_gb)
}

fn translate_cuda(source_dir: &str, paths: &GhostPaths, aggressive: bool) {
    let mut stdout = io::stdout();
    let _ = execute!(stdout, SetForegroundColor(Color::Cyan));
    println!("\n+==========================================================+");
    println!("|           GHOST HIPIFY SOURCE TRANSLATOR                 |");
    println!("+==========================================================+");
    let _ = execute!(stdout, ResetColor);

    let hipify_script = paths.hipify.join("hipify-perl");
    let src_path = Path::new(source_dir);
    if !src_path.exists() {
        println!("[GHOST] Error: Source folder '{}' does not exist.", source_dir);
        return;
    }

    let out_dir = src_path.parent().unwrap().join(format!("{}_hip_out", src_path.file_name().unwrap().to_string_lossy()));
    let _ = fs::create_dir_all(&out_dir);

    println!("[GHOST] Scanning '{}' for CUDA/C++ source files...", source_dir);
    
    let mut files_processed = 0;
    let mut warnings = 0;
    let mut has_inline_ptx = false;
    let mut has_warp_intrinsics = false;
    let mut has_texture_mem = false;
    let mut needs_aggressive = false;

    let mut dirs_to_visit = vec![src_path.to_path_buf()];
    let mut current_depth = 0;

    while !dirs_to_visit.is_empty() && current_depth < 4 {
        let mut next_dirs = Vec::new();
        for dir in dirs_to_visit {
            if let Ok(entries) = fs::read_dir(&dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_dir() {
                        next_dirs.push(path);
                    } else if let Some(ext) = path.extension() {
                        if ext == "cu" || ext == "cpp" || ext == "cuh" || ext == "h" {
                            let out_file = out_dir.join(path.file_name().unwrap());
                            
                            if aggressive {
                                if let Ok(content) = fs::read_to_string(&path) {
                                    let stripped = content.replace("#include <cooperative_groups.h>", "// stripped cooperative_groups")
                                                          .replace("cooperative_groups::", "/*cg*/");
                                    let _ = fs::write(&path, stripped);
                                }
                            }
                            
                            if let Ok(output) = Command::new("perl").arg(&hipify_script).arg(&path).output() {
                                let mut translated_code = String::from_utf8_lossy(&output.stdout).to_string();
                                translated_code = translated_code.replace("warpSize", "__builtin_amdgcn_wavefrontsize()");
                                
                                let stderr_str = String::from_utf8_lossy(&output.stderr);
                                
                                let _ = fs::write(&out_file, translated_code.as_bytes());
                                files_processed += 1;

                                if stderr_str.contains("warning") || stderr_str.contains("error") { warnings += 1; }
                                if stderr_str.contains("cooperative_groups") { needs_aggressive = true; }
                                if translated_code.contains("asm(") || translated_code.contains("asm volatile") { has_inline_ptx = true; }
                                if translated_code.contains("__shfl") { has_warp_intrinsics = true; }
                                if translated_code.contains("texture<") { has_texture_mem = true; }
                            }
                        }
                    }
                }
            }
        }
        dirs_to_visit = next_dirs;
        current_depth += 1;
    }

    let _ = execute!(stdout, SetForegroundColor(Color::Cyan));
    println!("\n--- TRANSLATION REPORT ---");
    let _ = execute!(stdout, ResetColor);
    println!("Files Processed: {}", files_processed);
    
    let mut converted_pct = 100.0;
    if files_processed > 0 {
        let penalty = (warnings as f32 / (files_processed as f32 * 5.0)) * 100.0;
        converted_pct = (100.0 - penalty).clamp(0.0, 100.0);
    }
    println!("Converted:       {:.1}%", converted_pct);
    
    let _ = execute!(stdout, SetForegroundColor(Color::Yellow));
    println!("Warnings:        {}", warnings);
    let _ = execute!(stdout, ResetColor);

    if needs_aggressive && !aggressive {
        let _ = execute!(stdout, SetForegroundColor(Color::Red));
        println!("\n[!] CUDA 12.6 Features Detected (cooperative_groups).");
        println!("[!] HIPIFY failed to parse some files. Run 'translate <folder> --aggressive' to strip them.");
        let _ = execute!(stdout, ResetColor);
    }

    if has_inline_ptx || has_warp_intrinsics || has_texture_mem {
        let _ = execute!(stdout, SetForegroundColor(Color::Red));
        println!("Unsupported Features Detected:");
        if has_inline_ptx { println!("  - Inline PTX (Fix: Rewrite assembly using native HIP/C++ functions)"); }
        if has_warp_intrinsics { println!("  - Warp Intrinsics (Fix: AMD uses Wave64/32 dynamically. Update warp size assumptions to __builtin_amdgcn_wavefrontsize())"); }
        if has_texture_mem { println!("  - Texture Memory (Fix: Replace legacy CUDA texture references with HIP texture objects)"); }
        let _ = execute!(stdout, ResetColor);
    } else {
        println!("Unsupported:     None Detected");
    }
    
    let _ = execute!(stdout, SetForegroundColor(Color::Cyan));
    println!("--------------------------");
    let _ = execute!(stdout, ResetColor);
}

fn find_cl_exe() -> bool {
    if Command::new("cl.exe").stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok() { return true; }
    let vswhere = ghost_caps::vswhere_path();
    if vswhere.exists() {
        if let Ok(output) = Command::new(&vswhere).args(&["-latest", "-products", "*", "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "installationPath"]).output() {
            let mut path_str = String::from_utf8_lossy(&output.stdout).trim().to_string();
if path_str.is_empty() { path_str = ghost_caps::fallback_vs_installation().map(|p| p.to_string_lossy().to_string()).unwrap_or_default(); }
            if !path_str.is_empty() {
                let vs_path = Path::new(&path_str);
                if let Ok(entries) = fs::read_dir(vs_path.join("VC\\Tools\\MSVC")) {
                    for entry in entries.flatten() {
                        if entry.path().join("bin\\Hostx64\\x64\\cl.exe").exists() { return true; }
                    }
                }
            }
        }
    }
    false
}

fn run_doctor(paths: &GhostPaths, report: &ghost_caps::CapabilityReport, deps_state: &ghost_deps::DepsState, cfg: &ghost_diag::GhostConfig) {
    let mut stdout = io::stdout();
    let _ = execute!(stdout, SetForegroundColor(Color::Cyan));
    println!("\n+==========================================================+");
    println!("|                 GHOST DOCTOR DIAGNOSTICS                 |");
    println!("+==========================================================+");
    let _ = execute!(stdout, ResetColor);

    let rocm_exists = report.hip.hip_path.as_ref().map(|p| Path::new(p).exists()).unwrap_or(false);

    let checks: Vec<(&str, bool, &str)> = vec![
        ("MSVC Build Tools (cl.exe/vcvars)", ghost_caps::discover_vcvars().is_some(),
         "Install Visual Studio Build Tools or set GHOST_VS_VCVARS"),
        ("AMD HIP runtime", report.hip.found || rocm_exists,
         "Install the AMD HIP SDK or let ghost-deps install rocm-core for your GFX family"),
        ("Vulkan loader + device", report.vulkan.available,
         "Install/repair the AMD Vulkan driver (AMDVLK or Adrenalin)"),
        ("Vulkan ray tracing (VK_KHR_ray_tracing_pipeline)", report.vulkan.ray_tracing || report.vulkan.ray_query,
         "Update to an AMD Vulkan driver that exposes VK_KHR_acceleration_structure + ray tracing"),
        ("WMMA matrix cores (DLSS-RR/OpenRR gate)", report.primary_gpu.as_ref().map(|g| g.wmma).unwrap_or(false),
         "Requires gfx10.3 / gfx11xx / gfx12xx; gate stays off on other adapters"),
        ("ZLUDA payload", report.components.iter().any(|c| c.name == "zluda" && c.status == "ok"),
         "Run 'deps sync' (ghost-deps manifest)"),
        ("OIDN denoiser", report.components.iter().any(|c| c.name == "oidn" && c.status == "ok"),
         "Run 'deps sync' to install OIDN"),
        ("Slang glslang (OptiX backend C)", report.components.iter().any(|c| c.name == "slang-glslang" && c.status == "ok"),
         "Run 'deps sync' to install slang-glslang"),
        ("Strawberry Perl (optional, HIPIFY)", Command::new("perl").arg("-v").stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok() || find_file_recursive(&paths.perl, "perl.exe").is_some(),
         "Optional: run 'deps sync' or use system Perl"),
        ("NVRTC (host-provided, optional)", report.components.iter().any(|c| c.name == "nvrtc" && c.status == "ok"),
         "No bundled NVRTC required; Ghost wraps a target-provided compiler when present"),
        ("PyTorch (import torch, optional)", Command::new("python").args(&["-c", "import torch"]).stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok(),
         "Optional; not needed for RTX/PhysX"),
    ];

    for (name, passed, fix) in checks {
        if passed {
            let _ = execute!(stdout, SetForegroundColor(Color::Green));
            println!("  [OK] {}", name);
        } else {
            let _ = execute!(stdout, SetForegroundColor(Color::Red));
            println!("  [!!] {}", name);
            let _ = execute!(stdout, SetForegroundColor(Color::Yellow));
            println!("       -> {}", fix);
        }
        let _ = execute!(stdout, ResetColor);
    }

    println!("\n--- Runtime summary ---");
    for g in &report.gpus {
        println!("  GPU: {} | VRAM {:.1} GB | driver {} | GFX {} ({}) | WMMA={} | HSA override {}",
            g.name,
            g.vram_bytes as f64 / 1073741824.0,
            if g.driver_version.is_empty() { "?" } else { &g.driver_version },
            g.gfx_target.as_deref().unwrap_or("unknown"),
            g.gfx_source,
            g.wmma,
            g.hsa_override_gfx);
    }
    println!("  Vulkan: available={} device={} api={} ray_tracing={} ray_query={} cooperative_matrix={}",
        report.vulkan.available,
        report.vulkan.device_name.as_deref().unwrap_or("-"),
        report.vulkan.api_version.as_deref().unwrap_or("-"),
        report.vulkan.ray_tracing, report.vulkan.ray_query, report.vulkan.cooperative_matrix);
    for f in &report.features {
        println!("  Feature {:<22} [{}] {}", f.name, if f.enabled { " ON" } else { "OFF" }, f.reason);
    }
    println!("\n--- Dependencies ---");
    print!("{}", ghost_deps::format_state_table(deps_state));
    println!("--- Memory ---");
    print!("{}", ghost_diag::format_memory_profile(&ghost_diag::resolve_memory_profile(cfg, report)));
    println!("--- Logging ---");
    print!("{}", ghost_diag::format_config(&paths._base, cfg));
    if !report.issues.is_empty() {
        println!("--- Probe issues ---");
        for i in &report.issues {
            println!("  - {}", i);
        }
    }
    println!();
}

fn run_benchmark() {
    let py_code = r#"
import torch
import time

print('[GHOST] Warming up GPU and boosting clocks...')
try:
    # Use 8192x8192 (powers of 2 are highly optimized on GPUs)
    size = 8192
    a = torch.randn(size, size, dtype=torch.float32, device='cuda')
    b = torch.randn(size, size, dtype=torch.float32, device='cuda')
    
    # Heavy warmup to force GPU out of idle state
    for _ in range(10):
        _ = torch.matmul(a, b)
    torch.cuda.synchronize()

    print(f'[GHOST] Running FP32 (Standard) GEMM Benchmark ({size}x{size})...')
    start = time.time()
    iters = 20
    for _ in range(iters):
        c = torch.matmul(a, b)
    torch.cuda.synchronize()
    end = time.time()
    
    # TFLOPS formula: (2 * M * N * K * iterations) / (time * 10^12)
    tflops32 = (iters * 2.0 * size**3) / ((end - start) * 1e12)
    print(f'[GHOST] FP32 RESULT: {tflops32:.2f} TFLOPS')

    print(f'\n[GHOST] Running FP16 (Matrix Core) GEMM Benchmark ({size}x{size})...')
    a16 = a.half()
    b16 = b.half()
    torch.cuda.synchronize()
    
    start = time.time()
    for _ in range(iters):
        c16 = torch.matmul(a16, b16)
    torch.cuda.synchronize()
    end = time.time()
    
    tflops16 = (iters * 2.0 * size**3) / ((end - start) * 1e12)
    print(f'[GHOST] FP16 RESULT: {tflops16:.2f} TFLOPS')

except Exception as e:
    print(f'[GHOST] Benchmark failed: {e}')
"#;
    let temp_dir = env::temp_dir();
    let py_path = temp_dir.join("ghost_bench.py");
    let _ = fs::write(&py_path, py_code);

    Command::new("python").arg(&py_path).status().ok();
    let _ = fs::remove_file(py_path);
}

// Ghost NGX proxy names. They are deployed like other stubs so Kit loads the
// proxy normally; WinVerifyTrust/CryptQueryObject redirect only nvngx/nvcuda
// checks to an app-shipped signed NGX DLL (no bundled signed decoy).
const NGX_PROXY_NAMES: &[&str] = &["nvngx.dll", "_nvngx.dll"];

// Every file Ghost can deploy into an application directory. Keep this list in
// sync with the carpet bomb below and with `clean-stubs`; missing entries are
// exactly how stub DLLs survive a cleanup.
const STUB_FILES: &[&str] = &[
    "nvcuda.dll", "nvml.dll", "nvapi64.dll", "nvoptix.dll", "nvcuvid.dll",
    "nvldumd.dll", "nvcuda_zluda.dll", "void_shim.dll", "ghost_inject.exe",
    "dxgi.dll", "cfgmgr32.dll", "GFSDK_Aftermath_Lib.x64.dll", "wintrust.dll",
    "cudart64_12.dll", "cupti64_2025.1.0.dll", "amdhip64.dll",
    "amdhip64_7.dll", "amdhip64_6.dll", "amdhip64_5.dll",
    "ghost_cuda_interop.dll", "nvngx.dll", "_nvngx.dll", "OptiScaler.dll",
    // Legacy name from pre-OpenNR deployments: kept in the cleanup list so
    // clean-stubs/carpet bomb remove stale copies. The spoof folder no longer
    // contains it, so the carpet bomb skips it.
    "nvngx_opti.dll",
    "fakenvapi.dll",
    "OptiScaler.ini", "fakenvapi.ini",
    "amd_fidelityfx_vk.dll", "amd_fidelityfx_dx12.dll",
    "amd_fidelityfx_framegeneration_dx12.dll",
    "amd_fidelityfx_upscaler_dx12.dll",
    "dlssg_to_fsr3_amd_is_better.dll", "nvrtc64_112_0.dll", "nvidia-smi.exe",
];

// The subset Ghost writes into C:\\Windows\\System32 for LOAD_LIBRARY_SEARCH_SYSTEM32
// bypass. Never add real Windows DLLs (dxgi.dll, cfgmgr32.dll, wintrust.dll) here.
// amdhip64/nvcuvid/nvldumd/cupti/GFSDK are required by ZLUDA, video apps and
// profiling/aftermath probes that load from System32 instead of the app dir.
const SYSTEM32_STUB_FILES: &[&str] = &[
    "nvapi64.dll", "nvcuda.dll", "nvml.dll", "nvoptix.dll", "void_shim.dll",
    "cudart64_12.dll", "ghost_cuda_interop.dll", "nvngx.dll", "_nvngx.dll",
    // OptiScaler.dll is deliberately app-local only: it must read the
    // Ghost-tuned OptiScaler.ini from the application directory, never a
    // System32 copy with default (DLSSEnabled=true) settings.
    "nvcuvid.dll", "nvldumd.dll", "amdhip64.dll", "cupti64_2025.1.0.dll",
    // The master nvcuda stub's PE forwarders target nvcuda_zluda.dll, so the
    // System32 copy needs its real ZLUDA image beside it too.
    "nvcuda_zluda.dll",
    "GFSDK_Aftermath_Lib.x64.dll",
];

/// Build-time files Ghost generates. All of them are disposable once cl.exe
/// has run: sources are embedded in the exe, and .obj/.lib/.exp/.pdb are
/// linker residue. Any copy on disk is a leak, not runtime data.
const BUILD_RESIDUE_NAMES: &[&str] = &[
    "ghost_stub.cpp", "ghost_smi.cpp", "ghost_nvapi.cpp", "ghost_nvapi.def",
    "ghost_cupti_stub.cpp", "ghost_aftermath.cpp", "ghost_wintrust.cpp",
    "void_shim.cpp", "ghost_inject.cpp", "ghost_vulkan_layer.cpp",
    "ghost_vulkan.def", "ghost_cuda_interop.cpp", "ghost_cudart.cpp",
    "ghost_tracer.h", "nvidia_certs_c.h",
    "ghost_optix_all.cpp", "optix_abi.h", "ghost_optix_backend_h.h",
    "ghost_optix_backend_v.h", "ghost_optix_backend_s.h",
    "ghost_soft_launch.h", "ghost_nvrtc_tee.cpp",
    "ghost_ngx.cpp",
];

/// True for a linker intermediate (.obj/.lib/.exp/.pdb/.ilk). Safe to delete
/// anywhere: these are never application data.
fn is_linker_artifact(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    if ![".obj", ".pdb", ".lib", ".exp", ".ilk"].iter().any(|e| n.ends_with(e)) {
        return false;
    }
    n.starts_with("ghost_")
        || n.starts_with("void_shim.")
        || n.starts_with("nvrtc64_112_0.")
        || n.starts_with("nvoptix.")
        || n.starts_with("nvml.")
        || n.starts_with("nvapi")
        || n.starts_with("nvcuda.")
        || n.starts_with("nvldumd.")
        || n.starts_with("nvcuvid.")
}

/// True for a Ghost build input or linker intermediate.
fn is_build_residue(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    BUILD_RESIDUE_NAMES.iter().any(|r| n == *r) || is_linker_artifact(&n)
}

/// Remove one Ghost stub. For the NVRTC tee, restore the renamed real DLL so
/// the application is left with a working NVRTC instead of a dangling .real.
fn remove_stub(dir: &Path, name: &str) -> bool {
    let target = dir.join(name);
    if !target.exists() {
        return false;
    }
    if name.eq_ignore_ascii_case("nvrtc64_112_0.dll") {
        // Ghost's tee is only valid next to the renamed real DLL. Without
        // `nvrtc64_112_0.real.dll` this is somebody else's NVRTC - leave it.
        let real = dir.join("nvrtc64_112_0.real.dll");
        if !real.exists() {
            return false;
        }
        if fs::remove_file(&target).is_ok() {
            let _ = fs::rename(&real, &target);
            return true;
        }
        return false;
    }
    // The cudart/CUPTI carpet bomb renames a genuine runtime to `<name>.bak`
    // before installing the Ghost shim. Restore it during cleanup so the
    // application is left with its original runtime, not a dangling backup.
    let lower = name.to_ascii_lowercase();
    if lower == "cudart64_12.dll" || lower.starts_with("cupti64") {
        let bak = dir.join(format!("{}.bak", name));
        if bak.exists() && fs::remove_file(&target).is_ok() {
            let _ = fs::rename(&bak, &target);
            return true;
        }
    }
    fs::remove_file(&target).is_ok()
}

/// True when a physical NVIDIA adapter is present. Used as a safety check
/// before deleting System32 files that could belong to a real driver.
fn has_nvidia_gpu() -> bool {
    let script = "(Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'NVIDIA' } | Measure-Object).Count";
    Command::new("powershell")
        .args(&["-NoProfile", "-Command", script])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() != "0")
        .unwrap_or(false)
}

/// Remove the System32 copies Ghost injected. If a matching nv_spoof stub
/// exists we only delete files with the same size; otherwise the names are
/// Ghost-only, except on machines that still have a real NVIDIA adapter.
fn remove_system32_stubs(spoof: &Path) -> u32 {
    let sys32 = Path::new("C:\\Windows\\System32");
    let mut removed = 0u32;
    let mut nvidia: Option<bool> = None;
    for name in SYSTEM32_STUB_FILES {
        let dest = sys32.join(name);
        if !dest.exists() {
            continue;
        }
        let owned = match fs::metadata(spoof.join(name)) {
            Ok(src) => {
                let size_match = fs::metadata(&dest).map(|d| d.len() == src.len()).unwrap_or(false);
                // Size match is definitive. On an AMD-only host, any file with
                // a Ghost-only name in System32 is ours even if it is an older
                // build with a different size.
                size_match || !*nvidia.get_or_insert_with(has_nvidia_gpu)
            }
            Err(_) => !*nvidia.get_or_insert_with(has_nvidia_gpu),
        };
        if owned && fs::remove_file(&dest).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Read the current Ghost NGX proxy images (nv_spoof/nvngx.dll, _nvngx.dll).
fn ngx_proxy_blobs(spoof: &Path) -> Vec<Vec<u8>> {
    NGX_PROXY_NAMES.iter().filter_map(|n| fs::read(spoof.join(n)).ok()).collect()
}

/// Remove stale copies of Ghost's unsigned NGX proxy from one directory.
/// Only files byte-identical to Ghost's own proxy are touched, so a genuine
/// NVIDIA-signed nvngx.dll shipped by an application is left alone.
fn remove_stale_ghost_ngx_in_dir(dir: &Path, blobs: &[Vec<u8>]) -> bool {
    if blobs.is_empty() { return false; }
    let mut removed = false;
    for name in NGX_PROXY_NAMES {
        let p = dir.join(name);
        if !p.is_file() { continue; }
        if let Ok(data) = fs::read(&p) {
            // PE timestamps differ between Ghost builds, so accept same-size
            // copies of our ~180 KB proxy; genuine NVIDIA nvngx.dll is multi-MB.
            if blobs.iter().any(|b| *b == data || b.len() == data.len()) && fs::remove_file(&p).is_ok() {
                removed = true;
            }
        }
    }
    removed
}

/// Remove stale Ghost NGX proxy copies from System32 before redeploying the
/// current build. On an AMD-only host any nvngx.dll/_nvngx.dll in System32
/// came from Ghost; on an NVIDIA host only matching-size Ghost copies are
/// removed (genuine NVIDIA files are multi-MB).
fn cleanup_legacy_ngx_system32(spoof: &Path, blobs: &[Vec<u8>]) -> u32 {
    let sys32 = Path::new("C:\\Windows\\System32");
    let mut removed = 0u32;
    let mut nvidia: Option<bool> = None;
    for name in NGX_PROXY_NAMES {
        let p = sys32.join(name);
        if !p.is_file() { continue; }
        let owned = match fs::read(&p) {
            Ok(data) => blobs.iter().any(|b| *b == data || b.len() == data.len())
                || !*nvidia.get_or_insert_with(has_nvidia_gpu),
            Err(_) => !*nvidia.get_or_insert_with(has_nvidia_gpu),
        };
        if owned && fs::remove_file(&p).is_ok() { removed += 1; }
    }
    removed
}

// RAII guard that will clean up all injected stubs when it is dropped.
// CHANGE 5: Set GHOST_NO_CLEANUP=1 to skip cleanup for post-mortem debugging.
struct CleanupGuard {
    base_dir: PathBuf,
    spoof: PathBuf,
    /// dxgi.dll is only deployed by the Omniverse path; generic runs must not
    /// delete a pre-existing one from the target tree.
    include_dxgi: bool,
}
impl Drop for CleanupGuard {
    fn drop(&mut self) {
        // CHANGE 5: Check for debug flag to skip cleanup
        if env::var("GHOST_NO_CLEANUP").unwrap_or_default() == "1" {
            println!("[GHOST] GHOST_NO_CLEANUP=1 detected. Skipping RAII cleanup for debugging.");
            return;
        }
        if let Ok(_entries) = fs::read_dir(&self.base_dir) {
            let mut dirs_to_visit = vec![self.base_dir.clone()];
            while let Some(dir) = dirs_to_visit.pop() {
                if let Ok(sub_entries) = fs::read_dir(&dir) {
                    for entry in sub_entries.flatten() {
                        let path = entry.path();
                        if path.is_dir() {
                            dirs_to_visit.push(path.clone()); // INFINITE DEPTH
                        } else if let Some(file_name) = path.file_name().and_then(|n| n.to_str()) {
                            let name_lower = file_name.to_lowercase();
                            if !self.include_dxgi && name_lower == "dxgi.dll" {
                                continue;
                            }
                            if STUB_FILES.iter().any(|s| s.eq_ignore_ascii_case(&name_lower)) {
                                remove_stub(&dir, file_name);
                            }
                        }
                    }
                }
            }
        }
        let _ = fs::remove_file(ghost_caps::nvidia_nvsmi_dir().join("nvidia-smi.exe"));
        let sys32_removed = remove_system32_stubs(&self.spoof);
        println!("[GHOST] RAII Cleanup: Purged injected stubs from ALL execution directories{}.",
            if sys32_removed > 0 { format!(" and {} System32 entr{}", sys32_removed, if sys32_removed == 1 { "y" } else { "ies" }) } else { String::new() });
    }
}

/// Pure mapping of the interactive OptiX backend/run-level choice to env vars.
/// Unit-tested without touching process env.
fn optix_choice_to_env(backend: &str, level: &str) -> Vec<(&'static str, &'static str)> {
    let b = backend.trim().to_lowercase();
    let l = level.trim().to_lowercase();
    if l.starts_with('c') {
        return vec![("GHOST_OPTIX_MODE", "capture")];
    }
    if b.starts_with('v') {
        let mut v = vec![
            ("GHOST_OPTIX_MODE", "core-v"),
            ("GHOST_CORE_V_TRANSLATE", "0"),
        ];
        if l.starts_with('f') { v.push(("GHOST_CORE_V_SELFTEST", "1")); }
        else { v.push(("GHOST_CORE_V_SELFTEST", "0")); }
        return v;
    }
    if b.starts_with('c') {
        /* Backend C: H shading + Vulkan ray-query traversal + real any-hit.
           This is the fastest correct path (measured ~2.2 s on the reference
           512x512x32 scene vs 438 s for pure software traversal). */
        return vec![
            ("GHOST_OPTIX_MODE", "core-c"),
            ("GHOST_CORE_H_DRYRUN", "0"),
            ("GHOST_CORE_C_ANYHIT", "1"),
            ("GHOST_CORE_C_SHADOW", "1"),
        ];
    }
    if b.starts_with('s') {
        /* Backend S: CPU software RT, no GPU required. The run level is ignored. */
        return vec![("GHOST_OPTIX_MODE", "soft")];
    }
    let mut v = vec![("GHOST_OPTIX_MODE", "core-h")];
    if l.starts_with('f') { v.push(("GHOST_CORE_H_DRYRUN", "0")); }
    else { v.push(("GHOST_CORE_H_DRYRUN", "1")); }
    v
}

/// Locate the Slang-bundled glslang used by Backend C's runtime shader compile.
///
/// Ship order: explicit override, the bundled `.ghost/slang/` copy, the
/// spoof folder (carpet-bomb target), the old flat `.ghost` layout, and only
/// then the Isaac Sim extscache (dev-machine fallback, never required).
fn find_slang_glslang(paths: &GhostPaths) -> Option<PathBuf> {
    if let Ok(p) = env::var("GHOST_SLANG_GLSLANG") {
        let pb = PathBuf::from(&p);
        if pb.exists() { return Some(pb); }
    }
    let candidates = [
        paths.slang.join("slang-glslang.dll"),
        paths.spoof.join("slang-glslang.dll"),
        paths._base.join("slang-glslang.dll"),
    ];
    for cand in candidates {
        if cand.exists() { return Some(cand); }
    }
    // Dev fallback: look for an Isaac/Kit target tree's extscache relative to
    // GHOST_TARGET_ROOT, cwd, or ancestors (never a hardcoded workspace path).
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Ok(p) = env::var("GHOST_TARGET_ROOT") {
        if !p.trim().is_empty() { roots.push(PathBuf::from(p)); }
    }
    if let Ok(cwd) = env::current_dir() {
        let mut p = cwd;
        for _ in 0..5 {
            roots.push(p.clone());
            if !p.pop() { break; }
        }
    }
    for root in roots {
        let base = root.join("extscache");
        if let Ok(rd) = fs::read_dir(&base) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().to_string();
                if n.starts_with("omni.gpu_foundation") {
                    let cand = e.path().join("bin").join("deps").join("slang-glslang.dll");
                    if cand.exists() { return Some(cand); }
                }
            }
        }
    }
    None
}

/// Small blocking line prompt with default; returns `default` on empty input or EOF.
fn prompt_line(label: &str, default: &str) -> String {
    print!("{} [{}]: ", label, default);
    io::stdout().flush().unwrap();
    let mut line = String::new();
    if io::stdin().read_line(&mut line).is_err() { return default.to_string(); }
    let t = line.trim();
    if t.is_empty() { default.to_string() } else { t.to_string() }
}

/// Split a free-form argument string, honouring double quotes.
fn split_args(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for c in input.chars() {
        match c {
            '"' => in_quotes = !in_quotes,
            ' ' | '\t' if !in_quotes => {
                if !cur.is_empty() { out.push(std::mem::take(&mut cur)); }
            }
            _ => cur.push(c),
        }
    }
    if !cur.is_empty() { out.push(cur); }
    out
}

/// Apply semicolon-separated KEY=VALUE pairs to this process environment.
fn apply_extra_env(spec: &str) {
    for item in spec.split(';') {
        let item = item.trim();
        if item.is_empty() { continue; }
        if let Some((k, v)) = item.split_once('=') {
            let k = k.trim();
            let v = v.trim();
            if !k.is_empty() {
                unsafe { env::set_var(k, v); }
                println!("[GHOST] Env: {}={}", k, v);
            }
        }
    }
}

/// Offer CUDA_LAUNCH_BLOCKING and free-form env overrides for the target.
/// CUDA_LAUNCH_BLOCKING=1 makes every kernel launch synchronous, so a CUDA
/// failure is reported at the kernel that caused it instead of on a later sync.
/// Skipped in automation via GHOST_NO_PROMPT.
fn prompt_target_env() {
    if env::var_os("GHOST_NO_PROMPT").is_some() { return; }
    if prompt_line("(?) Set CUDA_LAUNCH_BLOCKING=1 for this run? (y/n)", "n")
        .trim().to_lowercase().starts_with('y')
    {
        unsafe { env::set_var("CUDA_LAUNCH_BLOCKING", "1"); }
        println!("[GHOST] Env: CUDA_LAUNCH_BLOCKING=1 (synchronous launches)");
    }
    let extra = prompt_line("(?) Extra environment variables (KEY=VALUE;KEY=VALUE, blank = none)", "");
    apply_extra_env(&extra);
}

/// Rename every Cycles SASS cubin (`kernel_sm_*.cubin.zst`) to `.bak` inside
/// the target's `<version>/scripts/addons_core/cycles/lib` directory. ZLUDA
/// only understands PTX; leaving the cubins in place makes Cycles load SASS
/// and every `cuModuleGetFunction` lookup fails. Returns how many were hidden.
fn disable_cycles_sass(base_dir: &Path) -> usize {
    let Ok(entries) = fs::read_dir(base_dir) else { return 0; };
    let mut renamed = 0usize;
    for entry in entries.flatten() {
        let ver_dir = entry.path();
        if !ver_dir.is_dir() {
            continue;
        }
        // Blender version folders look like "5.2", "6.0", ...
        let vname = ver_dir.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if !vname.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
            continue;
        }
        let lib = ver_dir.join("scripts").join("addons_core").join("cycles").join("lib");
        let Ok(files) = fs::read_dir(&lib) else { continue; };
        for file in files.flatten() {
            let path = file.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else { continue; };
            let lower = name.to_ascii_lowercase();
            if !lower.starts_with("kernel_sm_") || !lower.ends_with(".cubin.zst") {
                continue;
            }
            let bak = path.with_file_name(format!("{}.bak", name));
            if bak.exists() {
                // A backup already exists: drop the live SASS copy.
                let _ = fs::remove_file(&path);
            } else if fs::rename(&path, &bak).is_ok() {
                renamed += 1;
            }
        }
    }
    renamed
}

/// Mirror a directory tree, replacing only files whose size differs. OpenNR's
/// kernel tree is ~180 small shaders plus one 48 MB DLSS-D runtime; copying it
/// on every launch would add seconds of disk I/O for no reason.
fn copy_tree_if_newer(src: &Path, dst: &Path) -> io::Result<(u32, u64)> {
    fs::create_dir_all(dst)?;
    let mut files = 0u32;
    let mut bytes = 0u64;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let path = entry.path();
        let dest = dst.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            let (f, b) = copy_tree_if_newer(&path, &dest)?;
            files += f;
            bytes += b;
        } else {
            let src_len = entry.metadata()?.len();
            let dest_len = fs::metadata(&dest).map(|m| m.len()).unwrap_or(u64::MAX);
            if !dest.exists() || src_len != dest_len {
                fs::copy(&path, &dest)?;
                files += 1;
                bytes += src_len;
            }
        }
    }
    Ok((files, bytes))
}

/// Full Ghost payload deployment: ZLUDA/cudart/HIP copies, OptiScaler files,
/// System32 stubs and the recursive carpet bomb. Shared by the Omniverse and
/// generic launch paths.
///
/// `include_dxgi` is false for generic apps: OptiScaler is never deployed as
/// dxgi.dll there. dxgi.dll is also never written to System32.
/// ZLUDA ships a minimal nvapi64.dll that only answers Initialize and
/// SYS_GetDriverAndBranchVersion through nvapi_QueryInterface; every other ID
/// returns NULL. If ZLUDA's redirector or a same-directory lookup picks that
/// copy before Ghost's stub, neuraylib logs NVAPI_NO_IMPLEMENTATION for
/// display name, unattached-display enumeration, bus type and VBIOS. Keep
/// every nvapi64.dll under the ZLUDA tree byte-identical to Ghost's stub so
/// whichever copy the process finds is the one with real answers.
fn sync_zluda_nvapi_stub(paths: &GhostPaths) {
    let src = paths.spoof.join("nvapi64.dll");
    if fs::metadata(&src).is_err() {
        return;
    }
    let mut stack = vec![paths.zluda.clone()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue; };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.file_name().and_then(|n| n.to_str())
                .map(|n| n.eq_ignore_ascii_case("nvapi64.dll")).unwrap_or(false)
            {
                if !files_identical(&src, &p) {
                    match fs::copy(&src, &p) {
                        Ok(_) => println!("[GHOST] NVAPI stub synced -> {}", p.display()),
                        Err(e) => println!("[GHOST] WARNING: could not sync NVAPI stub to {}: {}", p.display(), e),
                    }
                }
            }
        }
    }
}

#[link(name = "kernel32")]
extern "system" {
    fn MoveFileExW(lpExistingFileName: *const u16, lpNewFileName: *const u16, dwFlags: u32) -> i32;
    fn GetLastError() -> u32;
}

const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
const MOVEFILE_DELAY_UNTIL_REBOOT: u32 = 0x4;
const MOVEFILE_WRITE_THROUGH: u32 = 0x8;

/// Compare two files by content, not by size/mtime. Stubs rebuilt from embedded
/// sources can change bytes without changing length or mtime ordering, and a
/// size-only check would silently keep an older copy (e.g. ZLUDA's minimal
/// nvapi64.dll or a stale System32 stub).
fn files_identical(a: &Path, b: &Path) -> bool {
    match (fs::metadata(a), fs::metadata(b)) {
        (Ok(ma), Ok(mb)) if ma.len() == mb.len() => {}
        _ => return false,
    }
    match (fs::read(a), fs::read(b)) {
        (Ok(da), Ok(db)) => da == db,
        _ => false,
    }
}

fn wide_null(p: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
}

/// Install one Ghost stub into C:\Windows\System32 even when an older copy is
/// currently mapped as an image by a running process (for example a game that
/// Ghost launched earlier still holds the old nvapi64.dll). A plain fs::copy
/// opens the destination for write and fails with a sharing violation while the
/// image is loaded, which is how Kit ended up loading a stale 188,416-byte
/// System32 nvapi64.dll instead of Ghost's rebuilt stub.
///
/// Strategy:
/// 1. Stage the new bytes in System32 as <name>.ghostnew.
/// 2. Try MoveFileExW(REPLACE_EXISTING | WRITE_THROUGH) - replaces a free file.
/// 3. If the old file is mapped, rename it aside to <name>.ghostold (Windows
///    permits renaming mapped images) and move the new stub into place.
/// 4. If that also fails, register the stale copy for deletion at the next
///    reboot (MOVEFILE_DELAY_UNTIL_REBOOT) so a restart clears it and the next
///    Ghost startup installs the fresh stub.
fn deploy_system32_stub(src: &Path, dest: &Path, name: &str) -> bool {
    if files_identical(src, dest) {
        return true;
    }
    let src_bytes = match fs::read(src) {
        Ok(b) => b,
        Err(e) => {
            println!("[GHOST] WARNING: Cannot read {} for System32 deploy: {}", src.display(), e);
            return false;
        }
    };
    let tmp = dest.with_file_name(format!("{}.ghostnew", name));
    let backup = dest.with_file_name(format!("{}.ghostold", name));
    if let Err(e) = fs::write(&tmp, &src_bytes) {
        println!("[GHOST] WARNING: Failed to stage {} in System32: {}", name, e);
        return false;
    }

    let tmp_w = wide_null(&tmp);
    let dest_w = wide_null(dest);
    let backup_w = wide_null(&backup);
    let replace_flags = MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH;
    let mut placed = unsafe { MoveFileExW(tmp_w.as_ptr(), dest_w.as_ptr(), replace_flags) != 0 };
    let mut moved_aside = false;
    if !placed {
        let replace_err = unsafe { GetLastError() };
        // Old copy is most likely mapped as an image. Rename it out of the way
        // first; this does not disturb processes that already loaded it.
        let _ = fs::remove_file(&backup);
        if unsafe {
            MoveFileExW(dest_w.as_ptr(), backup_w.as_ptr(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)
        } != 0
        {
            moved_aside = true;
            placed = unsafe { MoveFileExW(tmp_w.as_ptr(), dest_w.as_ptr(), replace_flags) } != 0;
            if !placed {
                let swap_err = unsafe { GetLastError() };
                // Put the old stub back under its real name so this boot keeps
                // a working System32 copy if the second move failed.
                let _ = unsafe { MoveFileExW(backup_w.as_ptr(), dest_w.as_ptr(), replace_flags) };
                let _ = fs::remove_file(&tmp);
                println!(
                    "[GHOST] WARNING: Failed to replace {} in System32 (replace err={}, swap err={}); old copy restored.",
                    name, replace_err, swap_err
                );
                return false;
            }
        } else {
            let swap_err = unsafe { GetLastError() };
            let _ = fs::remove_file(&tmp);
            // Stale copy stays under its real name for this boot. Schedule it
            // for deletion at restart so the next Ghost startup can install the
            // current stub without a locked destination.
            let scheduled = if dest.exists() {
                (unsafe { MoveFileExW(dest_w.as_ptr(), std::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT) }) != 0
            } else {
                false
            };
            println!(
                "[GHOST] WARNING: Failed to update {} in System32 (replace err={}, rename err={}); stale copy remains, reboot deletion scheduled={}.",
                name, replace_err, swap_err, scheduled
            );
            return false;
        }
    }

    let ok = files_identical(src, dest);
    if ok {
        println!("[GHOST] Injected/Updated {} in System32 for hard bypass.", name);
    } else {
        println!("[GHOST] WARNING: {} in System32 does not match Ghost's stub after deploy.", name);
    }
    if moved_aside {
        if fs::remove_file(&backup).is_err() {
            // The previous image is still mapped by a running process. Rename
            // already moved it out of the load path; queue its deletion for the
            // next reboot so no .ghostold litter survives.
            let scheduled = (unsafe {
                MoveFileExW(backup_w.as_ptr(), std::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT)
            }) != 0;
            println!(
                "[GHOST] System32 backup {}.ghostold is still mapped; reboot deletion scheduled={}.",
                name, scheduled
            );
        }
    }
    ok
}

fn deploy_payload(paths: &GhostPaths, base_dir: &Path, include_dxgi: bool) {
    let mut stdout = io::stdout();
    let _ = execute!(stdout, SetForegroundColor(Color::Yellow));
    println!("[GHOST] Deploying Ghost stubs to target directories...");
    let _ = execute!(stdout, ResetColor);

    // Cycles ships precompiled SASS cubins (`kernel_sm_*.cubin.zst`). ZLUDA
    // cannot consume SASS, so hide them and let Cycles fall back to the
    // bundled `kernel_compute_*.ptx.zst`, which ZLUDA can translate.
    let sass_hidden = disable_cycles_sass(base_dir);
    if sass_hidden > 0 {
        println!("[GHOST] Cycles SASS disabled: {} cubin(s) -> PTX fallback.", sass_hidden);
    }

    // Ensure nvidia-smi is restored globally before the target launches
    let nvsmi_dir = ghost_caps::nvidia_nvsmi_dir();
    let _ = fs::create_dir_all(&nvsmi_dir);
    let _ = fs::copy(paths.spoof.join("nvidia-smi.exe"), nvsmi_dir.join("nvidia-smi.exe"));

    // nvrtc64_112_0.dll is excluded from the plain stub list: the tee is only
    // valid next to nvrtc64_112_0.real.dll, so the pair is deployed together
    // by deploy_nvrtc_tee() below. The real compiler comes from the app, an
    // override, or the upstream-PyPI copy fetched into .ghost/nvrtc.
    let target_dlls: Vec<&str> = STUB_FILES.iter().copied()
        .filter(|f| !f.eq_ignore_ascii_case("nvrtc64_112_0.dll")
                 && !f.eq_ignore_ascii_case("nvidia-smi.exe")
                 && (include_dxgi || !f.eq_ignore_ascii_case("dxgi.dll")))
        .collect();

    // --- AUTO-COPY ZLUDA LIBS TO SPOOF FOLDER ---
    // nvcuda_zluda.dll (the actual ZLUDA driver — 59MB real ZLUDA, NOT our void_shim)
    let zluda_dest = paths.spoof.join("nvcuda_zluda.dll");
    if let Some(real_zluda) = find_largest_file_recursive(&paths.zluda, "nvcuda.dll") {
        let real_size = fs::metadata(&real_zluda).map(|m| m.len()).unwrap_or(0);
        let dest_size = fs::metadata(&zluda_dest).map(|m| m.len()).unwrap_or(0);
        if real_size < 20 * 1024 * 1024 {
            println!("[GHOST] WARNING: ZLUDA nvcuda.dll is only {} MB — looks like the trace proxy, not the real driver.", real_size / 1_048_576);
        }
        if !zluda_dest.exists() || dest_size != real_size {
            match fs::copy(&real_zluda, &zluda_dest) {
                Ok(bytes) => println!("[GHOST] Copied ZLUDA nvcuda.dll -> nv_spoof/nvcuda_zluda.dll ({} MB)", bytes / 1_048_576),
                Err(e) => println!("[GHOST] ERROR: Failed to copy ZLUDA nvcuda.dll: {}", e),
            }
        } else {
            println!("[GHOST] nvcuda_zluda.dll already exists in nv_spoof ({} MB) — skipping copy.", dest_size / 1_048_576);
        }
    } else {
        println!("[GHOST] WARNING: Could not find nvcuda.dll in ZLUDA directory!");
    }
    // Make sure ZLUDA's own nvapi64.dll cannot shadow Ghost's stub.
    sync_zluda_nvapi_stub(paths);

    // Ghost CUDA Runtime Shim -> cudart64_12.dll (replaces ZLUDA runtime to fix Error 35)
    let ghost_cudart = paths.spoof.join("cudart64_12.dll");
    if ghost_cudart.exists() {
        println!("[GHOST] Using Ghost CUDA Runtime Shim (ghost_cudart64_12.dll) — ZLUDA runtime bypassed.");
    } else if let Some(p) = find_file_recursive(&paths.zluda, "nvcudart_hybrid64.dll") {
        let _ = fs::copy(&p, paths.spoof.join("cudart64_12.dll"));
        println!("[GHOST] WARNING: Ghost cudart not compiled — falling back to ZLUDA nvcudart_hybrid64.dll");
    }

    // amdhip64.dll (HIP Runtime, needed by ZLUDA). ROCm 7.x ships
    // amdhip64_7.dll; pick the highest versioned name and normalize it.
    let hip_path = get_fallback_hip_path();
    let hip_bin = Path::new(&hip_path).join("bin");
    let hip_dll = fs::read_dir(&hip_bin).ok().and_then(|rd| {
        let mut best: Option<(String, PathBuf)> = None;
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_lowercase();
            if name.starts_with("amdhip64") && name.ends_with(".dll") {
                if best.as_ref().map_or(true, |(n, _)| name > *n) {
                    best = Some((name, e.path()));
                }
            }
        }
        best.map(|(_, p)| p)
    });
    if let Some(hip_dll) = hip_dll {
        let _ = fs::copy(&hip_dll, paths.spoof.join("amdhip64.dll"));
        let mut copied_note = String::from("amdhip64.dll");
        if let Some(fname) = hip_dll.file_name().and_then(|s| s.to_str()) {
            let lower = fname.to_ascii_lowercase();
            if lower.starts_with("amdhip64_") && lower.ends_with(".dll") {
                // Also deploy the versioned name (amdhip64_7.dll) beside stubs:
                // ZLUDA delay-loads that exact name, and a target-local copy wins
                // over System32's driver-bundled amdhip64_7.dll.
                if fs::copy(&hip_dll, paths.spoof.join(&lower)).is_ok() {
                    copied_note.push_str(" + ");
                    copied_note.push_str(&lower);
                }
            }
        }
        println!("[GHOST] Copied {} -> nv_spoof/{}", hip_dll.display(), copied_note);
    }

    // --- OPTISCALER DEPLOYMENT ---
    // Copy OptiScaler runtime files to the spoof folder for carpet bombing.
    // The NGX core itself is deployed separately under a private name below;
    // nvngx.dll/_nvngx.dll belong to Ghost's proxy.
    // FSR-only beta: XeSS DLLs are deliberately not bundled or deployed.
    let optiscaler_files = ["nvapi64.dll", "fakenvapi.dll", "OptiScaler.ini", "fakenvapi.ini",
                             "amd_fidelityfx_vk.dll", "amd_fidelityfx_dx12.dll",
                             "amd_fidelityfx_framegeneration_dx12.dll", "amd_fidelityfx_upscaler_dx12.dll",
                             "dlssg_to_fsr3_amd_is_better.dll"];

    let mut optiscaler_copied = 0;
    for file in &optiscaler_files {
        let src = paths.nvngx.join(file);
        let dest = paths.spoof.join(file);
        if src.exists() {
            let src_size = fs::metadata(&src).map(|m| m.len()).unwrap_or(0);
            let dest_size = fs::metadata(&dest).map(|m| m.len()).unwrap_or(0);
            if !dest.exists() || src_size != dest_size {
                if let Ok(_) = fs::copy(&src, &dest) {
                    optiscaler_copied += 1;
                }
            }
        }
    }

    // OptiScaler's NGX core is shipped as nvngx.dll upstream. Ghost deploys
    // it as OptiScaler.dll: that is a filename OptiScaler recognises as a
    // working mode (any other name returns before its Vulkan/NGX hooks are
    // installed), and the Ghost proxy owns nvngx.dll / _nvngx.dll. The
    // Vulkan layer early-loads this copy at vkCreateInstance so OpenRR can
    // hook vkCreateDevice; the proxy later reuses the already-loaded module.
    let opti_core_src = paths.nvngx.join("OptiScaler.dll");
    let opti_core_dst = paths.spoof.join("OptiScaler.dll");
    if opti_core_src.exists() {
        let src_size = fs::metadata(&opti_core_src).map(|m| m.len()).unwrap_or(0);
        let dest_size = fs::metadata(&opti_core_dst).map(|m| m.len()).unwrap_or(0);
        if !opti_core_dst.exists() || src_size != dest_size {
            if fs::copy(&opti_core_src, &opti_core_dst).is_ok() {
                optiscaler_copied += 1;
            } else {
                println!("[GHOST] WARNING: Failed to deploy OptiScaler core -> OptiScaler.dll");
            }
        }
    } else {
        println!("[GHOST] WARNING: OptiScaler core missing -> {}", opti_core_src.display());
    }

    // OpenRR loads OpenNrRrRuntime.dll from OptiScaler's own directory and
    // its kernels from `<OptiScaler dir>\opennr-rr`. Keeping both beside the
    // early-loaded core guarantees the runtime picks the Ghost-tuned copy
    // instead of an Isaac-shipped 310.6 DLSS-D.
    let rr_runtime_src = paths.nvngx.join("OpenNrRrRuntime.dll");
    let rr_runtime_dst = paths.spoof.join("OpenNrRrRuntime.dll");
    if rr_runtime_src.exists() {
        let src_size = fs::metadata(&rr_runtime_src).map(|m| m.len()).unwrap_or(0);
        let dest_size = fs::metadata(&rr_runtime_dst).map(|m| m.len()).unwrap_or(0);
        if !rr_runtime_dst.exists() || src_size != dest_size {
            if fs::copy(&rr_runtime_src, &rr_runtime_dst).is_ok() {
                optiscaler_copied += 1;
            } else {
                println!("[GHOST] WARNING: Failed to deploy OpenNrRrRuntime.dll");
            }
        }
    } else {
        println!("[GHOST] WARNING: OpenNrRrRuntime.dll missing -> {}", rr_runtime_src.display());
    }

    let rr_tree_src = paths.nvngx.join("opennr-rr");
    let rr_tree_dst = paths.spoof.join("opennr-rr");
    if rr_tree_src.is_dir() {
        match copy_tree_if_newer(&rr_tree_src, &rr_tree_dst) {
            Ok((0, _)) => {}
            Ok((files, bytes)) => {
                optiscaler_copied += files as i32;
                println!("[GHOST] OpenNR-RR: deployed {} kernel/runtime file(s) ({} MB) -> nv_spoof/opennr-rr/",
                         files, bytes / 1_048_576);
            }
            Err(e) => println!("[GHOST] WARNING: Failed to deploy OpenNR-RR assets: {}", e),
        }
    } else {
        println!("[GHOST] WARNING: OpenNR-RR assets missing -> {}", rr_tree_src.display());
    }

    // Pre-OptiScaler-RR deployments used nvngx_opti.dll. Remove the stale
    // image so the proxy can never resolve the old core by accident.
    let legacy_opti = paths.spoof.join("nvngx_opti.dll");
    if legacy_opti.exists() {
        let _ = fs::remove_file(&legacy_opti);
        println!("[GHOST] Removed legacy nvngx_opti.dll from nv_spoof.");
    }

    if optiscaler_copied > 0 {
        println!("[GHOST] OptiScaler: Deployed {} files to nv_spoof/", optiscaler_copied);
    } else {
        println!("[GHOST] OptiScaler: All files already up-to-date in nv_spoof/");
    }

    // SYSTEM32 INJECTION BYPASS
    // To bypass LOAD_LIBRARY_SEARCH_SYSTEM32, we inject our stubs directly into
    // System32. dxgi.dll is explicitly excluded: it is a real Windows DLL.
    let sys32 = Path::new("C:\\Windows\\System32");
    let ngx_blobs = ngx_proxy_blobs(&paths.spoof);
    let legacy_ngx_removed = cleanup_legacy_ngx_system32(&paths.spoof, &ngx_blobs);
    if legacy_ngx_removed > 0 {
        println!("[GHOST] Refreshed {} stale NGX proxy file(s) in System32.", legacy_ngx_removed);
    }
    for dll in SYSTEM32_STUB_FILES.iter().filter(|d| !d.eq_ignore_ascii_case("dxgi.dll")) {
        let dest = sys32.join(dll);
        let src = paths.spoof.join(dll);
        deploy_system32_stub(&src, &dest, dll);
    }

    let mut target_dirs = Vec::new();
    let mut dirs_to_visit = vec![base_dir.to_path_buf()];

    while let Some(dir) = dirs_to_visit.pop() {
        if let Ok(sub_entries) = fs::read_dir(&dir) {
            let mut has_binaries = false;
            let mut subdirs = Vec::new();

            for entry in sub_entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    subdirs.push(path);
                } else if let Some(ext) = path.extension() {
                    if ext == "dll" || ext == "exe" {
                        has_binaries = true;
                    }
                }
            }

            if has_binaries || dir == base_dir {
                target_dirs.push(dir);
            }
            dirs_to_visit.extend(subdirs);
        }
    }

    // Read the spoof files into memory once to avoid massive disk read contention
    let mut spoof_data = std::collections::HashMap::new();
    let mut spoof_metadata = std::collections::HashMap::new();
    for dll in &target_dlls {
        let spoof_path = paths.spoof.join(dll);
        if let Ok(data) = fs::read(&spoof_path) {
            spoof_metadata.insert(*dll, data.len() as u64);
            spoof_data.insert(*dll, data);
        }
    }

    let injected_count_atomic = AtomicUsize::new(0);

    // The compiled tee shim and a real compiler travel together (renamed
    // nvrtc64_112_0.real.dll next to the shim). The real compiler is never
    // bundled in Ghost itself: it comes from the application's own NVRTC, a
    // GHOST_NVRTC_REAL override, or the upstream-PyPI copy fetched on demand
    // into .ghost/nvrtc by ghost-deps.
    let nvrtc_tee = paths._base.join("nvrtc_build").join("nvrtc64_112_0.dll");
    let nvrtc_real = resolve_nvrtc_real_source(paths);
    if let Some(p) = nvrtc_real.as_deref() {
        println!("[GHOST] NVRTC real compiler -> {} ({} MB)", p.display(), ghost_file_len(p) / 1_048_576);
    }
    let nvrtc_count_atomic = AtomicUsize::new(0);

    // Process in chunks to reduce Rayon overhead
    target_dirs.par_chunks(20).for_each(|chunk| {
        let mut local_injected_count = 0;
        for dir in chunk {
            let mut copied = false;
            // Old builds carpet-bombed nvngx.dll/_nvngx.dll; remove stale copies.
            if remove_stale_ghost_ngx_in_dir(dir, &ngx_blobs) {
                copied = true;
            }
            for dll in &target_dlls {
                let target_path = dir.join(dll);

                let mut should_copy = !target_path.exists();
                if !should_copy {
                    if let Ok(m2) = fs::metadata(&target_path) {
                        if let Some(&spoof_len) = spoof_metadata.get(dll) {
                            if spoof_len != m2.len() { should_copy = true; }
                        }
                    }
                }

                if should_copy {
                    if let Some(data) = spoof_data.get(dll) {
                        // Preserve a genuine CUDA runtime before replacing it
                        // with the Ghost shim. remove_stub() restores this
                        // backup when the target process exits.
                        let lower = dll.to_ascii_lowercase();
                        if (lower == "cudart64_12.dll" || lower.starts_with("cupti64"))
                            && target_path.exists()
                        {
                            let bak = target_path.with_extension("dll.bak");
                            if !bak.exists() {
                                let _ = fs::rename(&target_path, &bak);
                            }
                        }
                        // Use hard links if possible, fallback to write
                        let spoof_path = paths.spoof.join(dll);
                        let _ = fs::remove_file(&target_path); // remove if exists
                        if fs::hard_link(&spoof_path, &target_path).is_err() {
                            if fs::write(&target_path, data).is_ok() {
                                copied = true;
                            }
                        } else {
                            copied = true;
                        }
                    }
                }
            }
            // The fetched real compiler is deployed into the application root
            // only; subdirectories get the pair only when they already ship a
            // host NVRTC (or via GHOST_NVRTC_PATH/GHOST_NVRTC_REAL in env).
            let real_for_dir = if dir.as_path() == base_dir { nvrtc_real.as_deref() } else { None };
            if !is_payload_dir(dir)
                && nvrtc_tee.exists()
                && deploy_nvrtc_tee(dir, &nvrtc_tee, real_for_dir)
            {
                nvrtc_count_atomic.fetch_add(1, Ordering::Relaxed);
            }
            if copied {
                local_injected_count += 1;
            }
        }
        if local_injected_count > 0 {
            injected_count_atomic.fetch_add(local_injected_count, Ordering::SeqCst);
        }
    });

    let injected_count = injected_count_atomic.load(Ordering::SeqCst);

    if injected_count > 0 {
        println!("  [+] Successfully injected stubs into {} directories.", injected_count);
    }

    let nvrtc_count = nvrtc_count_atomic.load(Ordering::Relaxed);
    if nvrtc_count > 0 {
        println!("[GHOST] NVRTC tee + real installed in {} directories.", nvrtc_count);
    }
}

fn run_ai(script: &str, args: &[String], paths: &GhostPaths) {
    let mut stdout = io::stdout();
    // Unified launch protocol: no "Is this an Omniverse/Isaac Sim app?" prompt,
    // no Omniverse renderer-flag prompt, and no custom-arguments prompt.
    // Every target gets the same deployment, Vulkan layer and OptiX handling.
    let mut target_args = args.to_vec();

    let mut current_path = env::var("PATH").unwrap_or_default();
    let spoof_path = paths.spoof.to_string_lossy().to_string();

    let zluda_exe = find_largest_file_recursive(&paths.zluda, "zluda.exe");
    let zluda_path = zluda_exe
        .as_ref()
        .and_then(|z| z.parent())
        .and_then(|p| p.to_str())
        .unwrap_or("")
        .to_string();

    // ZLUDA trace dumps are opt-in via GHOST_TRACE/config; off by default.
    if ghost_diag::trace_enabled() {
        let _ = execute!(stdout, SetForegroundColor(Color::Magenta));
        println!("[GHOST] ZLUDA trace enabled - tracing output under %TEMP%\\zluda");
        let _ = execute!(stdout, ResetColor);
        unsafe { env::set_var("ZLUDA_DUMP_DIR", env::temp_dir().join("zluda")); }
    } else {
        unsafe { env::remove_var("ZLUDA_DUMP_DIR"); }
    }

    let script_path = Path::new(script);
    /* Rust's Command does not reliably search the shell's current directory on
       Windows, so resolve a relative target to an absolute path before spawning. */
    let resolved_script: String = if script_path.is_absolute() {
        script.to_string()
    } else {
        match env::current_dir() {
            Ok(cwd) => {
                let abs = cwd.join(script_path);
                if abs.exists() {
                    abs.to_string_lossy().to_string()
                } else {
                    script.to_string()
                }
            }
            Err(_) => script.to_string(),
        }
    };
    let script = resolved_script.as_str();
    let script_path = Path::new(script);
    let ext = script_path.extension().and_then(|s| s.to_str()).unwrap_or("").to_lowercase();

    // Re-resolve the signed NGX reference from the target's own directory
    // (prefer app-shipped NVIDIA NGX DLLs over Ghost's fetched fallback).
    let app_dir = script_path.parent().filter(|p| !p.as_os_str().is_empty()).map(|p| p.to_path_buf());
    match find_signed_ngx_reference(paths, app_dir.as_deref()) {
        Some(p) => {
            let pstr = p.to_string_lossy().to_string();
            if env::var("GHOST_NGX_SIGNED_DLL").ok().as_deref() != Some(pstr.as_str()) {
                println!("[GHOST] NGX signed reference -> {}", p.display());
            }
            unsafe { env::set_var("GHOST_NGX_SIGNED_DLL", &p); }
        }
        None => unsafe { env::remove_var("GHOST_NGX_SIGNED_DLL"); },
    }

    let log_path = env::temp_dir().join(format!("ghost_ai_{}.log", std::process::id()));
    let crashed;

    let base_dir = env::current_dir().unwrap_or_else(|_| paths._base.clone());
    let _cleanup_guard = CleanupGuard { base_dir: base_dir.clone(), spoof: paths.spoof.clone(), include_dxgi: true };
    deploy_payload(paths, &base_dir, true);
    if env::var("GHOST_ROCM_DEGRADED").ok().as_deref() == Some("1") {
        let active = env::var("GHOST_ROCM_ACTIVE_VERSION").unwrap_or_else(|_| "not detected".into());
        let deps = env::var("GHOST_ROCM_DEGRADED_DEPS").unwrap_or_default();
        let _ = execute!(stdout, SetForegroundColor(Color::Yellow));
        println!(
            "[GHOST] WARNING BEFORE LAUNCH: active ROCm/HIP {} is below required {}. Disabled features: hip_mempool_async, ray_reconstruction/OpenRR-RR, openrr_kernels, ngx_optiscaler, hip_cuda legacy path.",
            active,
            ghost_caps::MIN_ROCM_VERSION
        );
        if !deps.is_empty() {
            println!("[GHOST]   Unmet dependency minimums: {}", deps);
        }
        println!("[GHOST]   Continuing is unsupported; if your ROCm install doesn't support a path Ghost still uses, things might break.");
        let _ = execute!(stdout, ResetColor);
    }
    if env::var("GHOST_ROCM_OS_UNSUPPORTED").ok().as_deref() == Some("1") {
        let active = env::var("GHOST_ROCM_ACTIVE_VERSION").unwrap_or_else(|_| "?".into());
        let _ = execute!(stdout, SetForegroundColor(Color::Yellow));
        println!(
            "[GHOST] WARNING BEFORE LAUNCH: ROCm {} on Windows 10 is outside AMD's support matrix (requires Windows 11 build {}+); if your ROCm install doesn't support it, things might break.",
            active,
            ghost_caps::WIN11_MIN_BUILD
        );
        let _ = execute!(stdout, ResetColor);
    }

    let injector_path = paths.spoof.join("ghost_inject.exe");
    let shim_dll_path = paths.spoof.join("void_shim.dll");
    let use_injector = injector_path.exists() && shim_dll_path.exists();
    if use_injector {
        let _ = execute!(stdout, SetForegroundColor(Color::Green));
        println!("[GHOST] INJECTOR READY: Suspended process creation + IAT shim.");
        let _ = execute!(stdout, ResetColor);
    }

    let _ = execute!(stdout, SetForegroundColor(Color::Green));
    println!("[GHOST] PROTOCOL: Purging ZLUDA from PATH, enabling Ghost Vulkan layer and RTX flags.");
    let _ = execute!(stdout, ResetColor);

    /* Keep every implicit and explicit Vulkan layer out of this process tree,
       then enable only Ghost's spoof layer. */
    unsafe {
        env::set_var("ENABLE_VK_LAYER_GHOST_SPOOF", "1");
        env::remove_var("DISABLE_VK_LAYER_GHOST_SPOOF");
        env::set_var("VK_INSTANCE_LAYERS", "VK_LAYER_GHOST_SPOOF");
        env::set_var("VK_LOADER_LAYERS_DISABLE", "~all~");
        env::set_var("VK_LOADER_LAYERS_ENABLE", "VK_LAYER_GHOST_SPOOF");
        /* GHOST_OPENNR_RR is gated in setup_environment by the runtime
           component probe (optional OptiScaler/OpenNR core present) and
           the WMMA/RT feature gate; do not force it on here. */
    }

    // --- GHOST OPTIX: interactive backend + run-level selection (kept) ---
    // Skipped when GHOST_OPTIX_MODE was pre-set by the caller, or GHOST_NO_PROMPT=1
    // (automation then gets the safe default: core-c full GPU).
    if let Ok(preset) = env::var("GHOST_OPTIX_MODE") {
        if preset != "stub" {
            println!("[GHOST] OptiX mode preset via env: {} (prompts skipped)", preset);
        }
    }
    if env::var("GHOST_OPTIX_MODE").is_err() || env::var("GHOST_OPTIX_MODE").unwrap_or_default() == "stub" {
        if env::var_os("GHOST_NO_PROMPT").is_some() {
            unsafe {
                env::set_var("GHOST_OPTIX_MODE", "core-c");
                env::set_var("GHOST_CORE_H_DRYRUN", "0");
            }
            println!("[GHOST] GHOST_NO_PROMPT: defaulting to core-c (Vulkan RT, full GPU).");
        } else {
            let _ = execute!(stdout, SetForegroundColor(Color::Yellow));
            println!("[GHOST] ---------------- OPTIX BACKEND SELECTION ----------------");
            let backend = prompt_line("  (?) OptiX backend:\n        [c] GPU ray tracing - FASTEST (Vulkan RT + any-hit, recommended)\n        [h] HIP software traversal - compatibility (all rays on the CPU-style BVH)\n        [v] Vulkan-RT probe - experimental\n        [s] CPU software RT - no GPU\n      choice", "c");
            let level   = prompt_line("  (?) Run level:      [d] = dry-run (no GPU work)  |  [c] = capture corpus  |  [f] = full GPU (recommended)", "f");
            for (k, v) in optix_choice_to_env(&backend, &level) { unsafe { env::set_var(k, v); } }
            if env::var("GHOST_OPTIX_MODE").unwrap_or_default() == "core-c" {
                match find_slang_glslang(paths) {
                    Some(p) => { unsafe { env::set_var("GHOST_SLANG_GLSLANG", &p); } println!("[GHOST] slang-glslang -> {}", p.display()); }
                    None => println!("[GHOST] WARNING: slang-glslang.dll not found (backend C shader compile will fail)"),
                }
                unsafe { env::set_var("GHOST_CORE_H_DRYRUN", "0"); }
            }
            println!("[GHOST] OptiX mode -> {}  (backend={}, level={})",
                env::var("GHOST_OPTIX_MODE").unwrap_or_default(),
                backend.trim(), level.trim());
            let _ = execute!(stdout, ResetColor);
        }
    }

    // Purge ZLUDA from PATH for the target; keep it air-gapped in the payload dir.
    if !zluda_path.is_empty() {
        current_path = current_path.replace(&format!("{};", zluda_path), "");
        current_path = current_path.replace(&zluda_path, "");
    }
    let final_path = format!("{};{}", spoof_path, current_path);
    unsafe { env::set_var("PATH", &final_path); }

    // Never append Omniverse/Kit-specific CLI flags to arbitrary targets.

    // CUDA_LAUNCH_BLOCKING prompt (and optional env vars) is kept.
    prompt_target_env();

    ghost_log(paths, &format!("Attempting Ghost-targeted execution for: {}", script));

    let log_file_out = File::create(&log_path).unwrap();
    let log_file_err = log_file_out.try_clone().unwrap();

    let mut child = if use_injector {
        let mut cmd = Command::new(&injector_path);
        match ext.as_str() {
            "bat" | "cmd" => { cmd.args(&["cmd.exe", shim_dll_path.to_str().unwrap(), "/C", script]); },
            "exe" => { cmd.args(&[script, shim_dll_path.to_str().unwrap()]); },
            _ => { cmd.args(&["python", shim_dll_path.to_str().unwrap(), script]); },
        }
        cmd.args(&target_args).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().expect("Failed to start injector")
    } else {
        match ext.as_str() {
            "bat" | "cmd" => Command::new("cmd").args(&["/C", script]).args(&target_args).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().expect("Failed to start .bat"),
            "exe" => Command::new(script).args(&target_args).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().expect("Failed to start .exe"),
            _ => Command::new("python").arg(script).args(&target_args).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().expect("Failed to start Python"),
        }
    };

    CHILD_PID.store(child.id(), Ordering::SeqCst);

    let mut stdout_child = child.stdout.take().unwrap();
    let mut stderr_child = child.stderr.take().unwrap();

    let t1 = thread::spawn(move || {
        let mut buffer = [0; 1024];
        let mut log_out = log_file_out;
        let mut term_out = io::stdout();
        while let Ok(n) = stdout_child.read(&mut buffer) {
            if n == 0 { break; }
            let _ = log_out.write_all(&buffer[..n]);
            let _ = term_out.write_all(&buffer[..n]);
        }
    });

    let t2 = thread::spawn(move || {
        let mut buffer = [0; 1024];
        let mut log_err = log_file_err;
        let mut term_err = io::stderr();
        while let Ok(n) = stderr_child.read(&mut buffer) {
            if n == 0 { break; }
            let _ = log_err.write_all(&buffer[..n]);
            let _ = term_err.write_all(&buffer[..n]);
        }
    });

    let status = child.wait().expect("Failed to wait on child");
    let _ = t1.join();
    let _ = t2.join();
    CHILD_PID.store(0, Ordering::SeqCst);
    crashed = !status.success();

    if crashed {
        println!("\n[GHOST] Target process terminated non-zero or crashed.");
    }
    let _ = fs::remove_file(&log_path);
}

fn clean_registry() {
    let path = "SOFTWARE\\NVIDIA Corporation";
    let _ = RegKey::predef(HKEY_LOCAL_MACHINE).delete_subkey_all(path);
    let _ = RegKey::predef(HKEY_CURRENT_USER).delete_subkey_all(path);
}

fn clean_folder(paths: &GhostPaths) {
    if paths._base.exists() {
        if let Err(e) = fs::remove_dir_all(&paths._base) {
            println!("[!] Could not fully delete .ghost folder: {}", e);
            println!("[!] Make sure no other programs (like Python or ZLUDA) are using it.");
        }
    }
}

fn run_clean(paths: &GhostPaths) {
    let mut stdout = io::stdout();
    let _ = execute!(stdout, SetForegroundColor(Color::Cyan));
    println!("\n+==========================================================+");
    println!("|                 GHOST SYSTEM CLEANER                     |");
    println!("+==========================================================+");
    let _ = execute!(stdout, ResetColor);
    println!("1. Remove registry Spoofs (NVIDIA Corporation keys)");
    println!("2. Delete .ghost folder (Requires re-downloading dependencies)");
    println!("3. Nuke Everything (stubs + registry + .ghost folder)");
    println!("4. Cancel");
    print!("\nSelect an option (1-4): ");
    io::stdout().flush().unwrap();

    let mut choice = String::new();
    io::stdin().read_line(&mut choice).unwrap();
    
    match choice.trim() {
        "1" => {
            clean_registry();
            let _ = execute!(stdout, SetForegroundColor(Color::Green));
            println!("[√] registry spoofs removed.");
            let _ = execute!(stdout, ResetColor);
        }
        "2" => {
            clean_folder(paths);
            let _ = execute!(stdout, SetForegroundColor(Color::Green));
            println!("[√] .ghost folder removed.");
            let _ = execute!(stdout, ResetColor);
        }
        "3" => {
            let current_dir = env::current_dir().unwrap();
            purge_stubs(&current_dir, &paths.spoof);
            clean_registry();
            clean_folder(paths);
            let _ = execute!(stdout, SetForegroundColor(Color::Green));
            println!("[√] Stubs, registry spoofs and .ghost removed.");
            let _ = execute!(stdout, ResetColor);
        }
        _ => {
            println!("Cancelled.");
        }
    }
}

/// True for a Ghost payload folder that `clean-stubs` must never touch.
/// `nv_spoof` is deliberately excluded: those stubs are disposable.
fn is_payload_dir(path: &Path) -> bool {
    let s = path.to_string_lossy().to_ascii_lowercase();
    let Some(idx) = s.rfind("\\.ghost\\") else { return false };
    let rest = &s[idx + "\\.ghost\\".len()..];
    let top = rest.split('\\').next().unwrap_or("");
    !top.is_empty() && top != "nv_spoof"
}

fn purge_stubs(target_dir: &Path, spoof: &Path) {
    let mut deleted_count = 0u32;
    let mut dir_count = 0u32;
    let ngx_blobs = ngx_proxy_blobs(spoof);

    let mut dirs_to_visit = vec![target_dir.to_path_buf()];
    while let Some(dir) = dirs_to_visit.pop() {
        if let Ok(sub_entries) = fs::read_dir(&dir) {
            let mut has_binaries = false;
            let mut subdirs = Vec::new();
            let mut residue = Vec::new();
            
            for entry in sub_entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    if !is_payload_dir(&path) {
                        subdirs.push(path);
                    }
                } else {
                    if is_build_residue(&entry.file_name().to_string_lossy()) {
                        residue.push(path);
                        continue;
                    }
                    if let Some(ext) = path.extension() {
                        if ext == "dll" || ext == "exe" {
                            has_binaries = true;
                        }
                    }
                }
            }

            for path in residue {
                // clean-stubs may be run on a developer tree that holds real
                // Ghost sources; only ever delete linker artifacts there.
                let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
                if is_linker_artifact(&name) {
                    let _ = fs::remove_file(&path);
                }
            }
            
            if has_binaries || dir == target_dir.to_path_buf() {
                let mut dir_had_deletes = false;
                for dll in STUB_FILES {
                    if remove_stub(&dir, dll) {
                        deleted_count += 1;
                        dir_had_deletes = true;
                    }
                }
                if remove_stale_ghost_ngx_in_dir(&dir, &ngx_blobs) {
                    deleted_count += 1;
                    dir_had_deletes = true;
                }
                if dir_had_deletes { dir_count += 1; }
            }
            dirs_to_visit.extend(subdirs);
        }
    }

    // Also purge nvidia-smi from Program Files
    if fs::remove_file(ghost_caps::nvidia_nvsmi_dir().join("nvidia-smi.exe")).is_ok() {
        deleted_count += 1;
    }

    // System32 copies injected for LOAD_LIBRARY_SEARCH_SYSTEM32 bypass.
    let sys32_removed = remove_system32_stubs(spoof)
        + cleanup_legacy_ngx_system32(spoof, &ngx_blobs);
    deleted_count += sys32_removed;

    let mut stdout = io::stdout();
    if !is_elevated() {
        let _ = execute!(stdout, SetForegroundColor(Color::Yellow));
        println!("  [!] Not running as Administrator: System32 and Program Files cleanup was skipped.");
        println!("      Right-click ghost_amd.exe -> Run as Administrator, then run 'clean-stubs' again.");
        let _ = execute!(stdout, ResetColor);
    }
    if deleted_count > 0 {
        let _ = execute!(stdout, SetForegroundColor(Color::Green));
        println!("  [+] Successfully purged {} stubs from {} directories{}.",
            deleted_count, dir_count,
            if sys32_removed > 0 { format!(", including {} from System32", sys32_removed) } else { String::new() });
        let _ = execute!(stdout, ResetColor);
    } else {
        let _ = execute!(stdout, SetForegroundColor(Color::Yellow));
        println!("  [~] No stubs found to purge. Directories are clean.");
        let _ = execute!(stdout, ResetColor);
    }
}

fn print_status(paths: &GhostPaths, spoof_name: &str, vram_str: &str, cfg: &ghost_diag::GhostConfig, report: &ghost_caps::CapabilityReport, bundle: &ghost_deps::ManifestBundle, deps_state: &ghost_deps::DepsState) {
    println!("\n=== Ghost status ===");
    println!("version: {}   spoof: {}   VRAM: {}", env!("CARGO_PKG_VERSION"), spoof_name, vram_str);
    println!("base: {}   proof: {}", paths._base.display(), paths.proof.display());
    match &report.primary_gpu {
        Some(g) => println!("gpu: {} | GFX {} ({}) | WMMA={} | driver {}", g.name, g.gfx_target.as_deref().unwrap_or("unknown"), g.gfx_source, g.wmma, if g.driver_version.is_empty() { "?" } else { &g.driver_version }),
        None => println!("gpu: not detected"),
    }
    println!("vulkan: available={} device={} api={} ray_tracing={} ray_query={} cooperative_matrix={}",
        report.vulkan.available,
        report.vulkan.device_name.as_deref().unwrap_or("-"),
        report.vulkan.api_version.as_deref().unwrap_or("-"),
        report.vulkan.ray_tracing, report.vulkan.ray_query, report.vulkan.cooperative_matrix);
    for f in &report.features {
        println!("feature {:<22} {}", f.name, if f.enabled { "enabled" } else { "disabled" });
    }
    let mem = ghost_diag::resolve_memory_profile(cfg, report);
    let gib = 1_073_741_824f64;
    println!(
        "memory: mode={} vram={} reserved={:.2} GiB system_ram={:.1} GiB avail={:.1} GiB [{}]",
        mem.mode,
        if mem.total_bytes > 0 { format!("{:.2} GiB", mem.total_bytes as f64 / gib) } else { "dynamic".into() },
        mem.reserved_bytes as f64 / gib,
        mem.system_ram_bytes as f64 / gib,
        mem.available_ram_bytes as f64 / gib,
        mem.source
    );
    println!("deps: {}  (manifest: {})", ghost_deps::summarize_state(deps_state), bundle.origin.as_str());
    for d in &deps_state.deps {
        if d.status != "present" && d.status != "installed" && !d.optional {
            println!("  ! {}: {} ({})", d.name, d.status, d.detail.as_deref().unwrap_or(""));
        }
    }
    println!("logging: persistent={} trace={}   markers: ptx={} mem={} nvapi={}",
        ghost_diag::effective_persistent_log(cfg),
        ghost_diag::effective_trace(cfg),
        paths.proof.join("ptx_probe.on").exists(),
        paths.proof.join("mem_probe.on").exists(),
        paths.proof.join("nvapi_probe.on").exists());
    println!("commands: status, caps [--json], config, memory [status|setup|vram <GiB>|reserve <GiB>|mode <auto|uma|discrete>|auto], deps [status|json|sync|prune], log [on|off|status], trace [on|off|status], diag [--zip], run <script.py|.bat|.exe> [args...], doctor, install-deps, translate <folder> [--aggressive], benchmark, clean, clean-stubs, cd <dir>, ls, help, exit\n");
}

fn run_shell(
    paths: &GhostPaths,
    spoof_name: &str,
    vram_str: &str,
    cfg: &mut ghost_diag::GhostConfig,
    bundle: &mut ghost_deps::ManifestBundle,
    deps_state: &mut ghost_deps::DepsState,
    report: &ghost_caps::CapabilityReport,
) {
    let mut stdout = io::stdout();

    loop {
        let current_dir = env::current_dir().unwrap_or_else(|_| paths._base.clone());
        let _ = execute!(stdout, SetForegroundColor(Color::Green), Print("(ghost-amd) "), ResetColor);
        print!("{}> ", current_dir.display());
        let _ = stdout.flush();

        let mut input = String::new();
        match io::stdin().read_line(&mut input) {
            Ok(0) => { println!(); break; }
            Ok(_) => {}
            Err(_) => break,
        }
        let input = input.trim();
        if input.is_empty() { continue; }
        ghost_log(paths, &format!("Command executed: {}", input));

        let parts: Vec<&str> = input.split_whitespace().collect();
        let command = parts[0];

        match command {
            "exit" | "quit" => break,
            "help" | "?" => {
                println!("Commands:");
                println!("  status                     runtime summary (GPU, GFX, Vulkan, features, memory, deps, logging)");
                println!("  caps [--json]              full capability report (hardware, APIs, components, feature gates)");
                println!("  config [--json]            effective configuration and env overrides");
                println!("  memory [status|setup|vram <GiB>|reserve <GiB>|mode <auto|uma|discrete>|auto]");
                println!("                             configure advertised VRAM / UMA reserved RAM (default: status)");
                println!("  deps [status|json|sync|prune]  ghost-deps state / re-resolve / prune cached archives");
                println!("  log [on|off|status]        persistent ghost_system.log (off by default; default: status)");
                println!("  trace [on|off|status]      GHOST_TRACE layer/stub tracing (off by default; default: status)");
                println!("  diag [--zip]               write opt-in diagnostics bundle to .ghost/diag");
                println!("  run <script.py|.bat|.exe> [args...]");
                println!("                             launch a target through Ghost (prompts: OptiX backend/level, CUDA_LAUNCH_BLOCKING, extra env; legacy --no-tui accepted and ignored)");
                println!("  doctor                     capability-driven diagnostics");
                println!("  install-deps               resolve/install dependencies from ghost-deps manifest");
                println!("  translate <folder> [--aggressive]  HIPIFY CUDA sources into <folder>_hip_out");
                println!("  benchmark                  torch GEMM benchmark");
                println!("  clean                      interactive cleanup menu (registry spoofs / .ghost / all)");
                println!("  clean-stubs                remove Ghost stubs from cwd tree, System32 and nvidia-smi");
                println!("  cd <dir>                   change working directory");
                println!("  ls | dir                   list current directory");
                println!("  help | ?                   show this help");
                println!("  exit | quit                leave the Ghost shell");
                println!("  <other>                    run through cmd /C fallback");
            }
            "status" => print_status(paths, spoof_name, vram_str, cfg, report, bundle, deps_state),
            "caps" | "capabilities" => {
                if parts.contains(&"--json") {
                    println!("{}", ghost_caps::report_to_json(report));
                } else {
                    print!("{}", ghost_caps::format_report(report));
                }
            }
            "config" => {
                if parts.contains(&"--json") {
                    println!("{}", toml::to_string_pretty(cfg).unwrap_or_default());
                } else {
                    print!("{}", ghost_diag::format_config(&paths._base, cfg));
                }
            }
            "memory" => {
                let sub = parts.get(1).copied().unwrap_or("status");
                let save_and_apply = |cfg: &mut ghost_diag::GhostConfig| {
                    if let Err(e) = ghost_diag::save_config(&paths._base, cfg) {
                        println!("[GHOST] WARNING: could not save config: {}", e);
                    }
                    let prof = ghost_diag::resolve_memory_profile(cfg, report);
                    ghost_diag::apply_memory_env(&prof);
                    print!("{}", ghost_diag::format_memory_profile(&prof));
                };
                match sub {
                    "status" => {
                        let prof = ghost_diag::resolve_memory_profile(cfg, report);
                        print!("{}", ghost_diag::format_memory_profile(&prof));
                    }
                    "setup" => {
                        if io::stdin().is_terminal() {
                            memory_setup_interactive(paths, cfg, report);
                            let prof = ghost_diag::resolve_memory_profile(cfg, report);
                            ghost_diag::apply_memory_env(&prof);
                        } else {
                            println!("memory setup needs an interactive terminal (use: memory vram <GiB>, memory reserve <GiB>, memory auto)");
                        }
                    }
                    "vram" => {
                        match parts.get(2).and_then(|s| s.parse::<f64>().ok()) {
                            Some(v) if v.is_finite() && v >= 0.0 => {
                                cfg.memory.vram_gb = v;
                                cfg.memory.configured = true;
                                save_and_apply(cfg);
                            }
                            _ => println!("Usage: memory vram <GiB> (0 = auto)"),
                        }
                    }
                    "reserve" => {
                        match parts.get(2).and_then(|s| s.parse::<f64>().ok()) {
                            Some(v) if v.is_finite() && v >= 0.0 => {
                                cfg.memory.system_reserved_gb = v;
                                cfg.memory.configured = true;
                                save_and_apply(cfg);
                            }
                            _ => println!("Usage: memory reserve <GiB> (0 = auto; UMA only)"),
                        }
                    }
                    "mode" => {
                        match parts.get(2).map(|s| s.to_ascii_lowercase()) {
                            Some(m) if m == "auto" || m == "uma" || m == "discrete" => {
                                cfg.memory.mode = m;
                                cfg.memory.configured = true;
                                save_and_apply(cfg);
                            }
                            _ => println!("Usage: memory mode <auto|uma|discrete>"),
                        }
                    }
                    "auto" => {
                        cfg.memory.mode = "auto".into();
                        cfg.memory.vram_gb = 0.0;
                        cfg.memory.system_reserved_gb = 0.0;
                        cfg.memory.configured = true;
                        save_and_apply(cfg);
                    }
                    other => println!("Usage: memory [status|setup|vram <GiB>|reserve <GiB>|mode <auto|uma|discrete>|auto] (unknown: {})", other),
                }
            }
            "deps" => {
                match parts.get(1).copied().unwrap_or("status") {
                    "status" | "list" => {
                        print!("{}", ghost_deps::format_state_table(deps_state));
                        if !bundle.warnings.is_empty() {
                            println!("Manifest warnings:");
                            for w in &bundle.warnings { println!("  - {}", w); }
                        }
                    }
                    "json" => println!("{}", ghost_deps::state_to_json(deps_state)),
                    "sync" | "install" | "update" => {
                        let gfx = ghost_caps::gfx_of(report).map(|s| s.to_string());
                        let (nb, ns) = ensure_dependencies(paths, gfx.as_deref(), &report.hip, ghost_caps::windows_build_number());
                        *bundle = nb;
                        *deps_state = ns;
                        println!("[GHOST] deps: {}", ghost_deps::summarize_state(deps_state));
                    }
                    "prune" => {
                        let n = ghost_deps::prune_cache(&paths._base, deps_state);
                        println!("[GHOST] deps: pruned {} cached archive(s) not needed by the selected variants", n);
                    }
                    other => println!("Usage: deps [status|json|sync|prune] (unknown: {})", other),
                }
            }
            "log" => {
                let arg = parts.get(1).copied().unwrap_or("status");
                match arg {
                    "on" => {
                        cfg.logging.persistent = true;
                        let _ = ghost_diag::save_config(&paths._base, cfg);
                        ghost_diag::init_logging(true, ghost_diag::trace_enabled());
                        println!("[GHOST] Persistent logging ON -> {}", paths._base.join("ghost_system.log").display());
                    }
                    "off" => {
                        cfg.logging.persistent = false;
                        let _ = ghost_diag::save_config(&paths._base, cfg);
                        ghost_diag::init_logging(false, ghost_diag::trace_enabled());
                        println!("[GHOST] Persistent logging OFF (in-memory ring only)");
                    }
                    "status" => println!("[GHOST] persistent logging effective={} (config={}, env GHOST_LOG={:?})", ghost_diag::effective_persistent_log(cfg), cfg.logging.persistent, env::var("GHOST_LOG").ok()),
                    _ => println!("Usage: log [on|off|status]"),
                }
            }
            "trace" => {
                let arg = parts.get(1).copied().unwrap_or("status");
                match arg {
                    "on" => {
                        cfg.logging.trace = true;
                        let _ = ghost_diag::save_config(&paths._base, cfg);
                        unsafe { env::set_var("GHOST_TRACE", "1"); }
                        ghost_diag::init_logging(ghost_diag::persistent_log_enabled(), true);
                        println!("[GHOST] Tracer enabled. Trace/run-report logs follow GHOST_TRACE; opt-in only.");
                    }
                    "off" => {
                        cfg.logging.trace = false;
                        let _ = ghost_diag::save_config(&paths._base, cfg);
                        ghost_diag::apply_config_env(cfg);
                        ghost_diag::init_logging(ghost_diag::persistent_log_enabled(), false);
                        println!("[GHOST] Tracer disabled.");
                    }
                    "status" => println!("[GHOST] trace effective={} (config={}, env GHOST_TRACE={:?})", ghost_diag::effective_trace(cfg), cfg.logging.trace, env::var("GHOST_TRACE").ok()),
                    _ => println!("Usage: trace [on|off|status]"),
                }
            }
            "diag" | "diagnostics" => {
                let with_zip = parts.contains(&"--zip");
                let exe = env::current_exe().ok();
                let ctx = ghost_diag::DiagContext {
                    base: &paths._base,
                    proof_dir: Some(&paths.proof),
                    exe: exe.as_deref(),
                    config: cfg,
                    report,
                    deps_state: Some(deps_state),
                    warnings: &bundle.warnings,
                };
                match ghost_diag::write_diag_bundle(&ctx, with_zip) {
                    Ok((txt, zip)) => {
                        println!("[GHOST] Diagnostics written -> {}", txt.display());
                        if let Some(z) = zip { println!("[GHOST] Diagnostics bundle -> {}", z.display()); }
                    }
                    Err(e) => println!("[GHOST] diag failed: {}", e),
                }
            }
            "cd" => {
                if parts.len() > 1 {
                    let new_dir = parts[1..].join(" ");
                    if let Err(e) = env::set_current_dir(&new_dir) {
                        println!("cd: {}: {}", new_dir, e);
                    }
                }
            }
            "ls" | "dir" => {
                if let Ok(entries) = fs::read_dir(current_dir) {
                    for entry in entries.flatten() {
                        let path = entry.path();
                        let name = path.file_name().unwrap_or_default().to_string_lossy();
                        if path.is_dir() {
                            let _ = execute!(stdout, SetForegroundColor(Color::Blue), Print(format!("{}/ \n", name)), ResetColor);
                        } else if name.ends_with(".py") || name.ends_with(".bat") || name.ends_with(".exe") {
                            let _ = execute!(stdout, SetForegroundColor(Color::Yellow), Print(format!("{} \n", name)), ResetColor);
                        } else {
                            println!("{}", name);
                        }
                    }
                }
            }
            "run" => {
                if parts.len() > 1 {
                    // TUI overlay removed: output always streams directly. The
                    // legacy `--no-tui` token is accepted and ignored for
                    // compatibility with existing launch scripts.
                    let mut script_idx = 1;
                    if parts[1] == "--no-tui" {
                        script_idx = 2;
                    }
                    if parts.len() > script_idx {
                        let script = parts[script_idx];
                        let args: Vec<String> = parts[script_idx + 1..].iter().map(|s| s.to_string()).collect();
                        // Contain a panic in one launch so the shell survives and the
                        // child PID is cleaned up.
                        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            run_ai(script, &args, paths);
                        }));
                        CHILD_PID.store(0, Ordering::SeqCst);
                        if result.is_err() {
                            println!("[GHOST] ERROR: target launch panicked; shell recovered.");
                            ghost_log(paths, "target launch panicked; recovered");
                        }
                    } else {
                        println!("Usage: run <script.py|.bat|.exe> [args...]");
                    }
                } else {
                    println!("Usage: run <script.py|.bat|.exe> [args...]");
                }
            }
            "translate" => {
                if parts.len() > 1 {
                    let aggressive = parts.contains(&"--aggressive");
                    translate_cuda(parts[1], paths, aggressive);
                } else {
                    println!("Usage: translate <folder_path> [--aggressive]");
                }
            }
            "benchmark" => run_benchmark(),
            "doctor" => run_doctor(paths, report, deps_state, cfg),
            "install-deps" => {
                let gfx = ghost_caps::gfx_of(report).map(|s| s.to_string());
                let (nb, ns) = ensure_dependencies(paths, gfx.as_deref(), &report.hip, ghost_caps::windows_build_number());
                *bundle = nb;
                *deps_state = ns;
                println!("[GHOST] deps: {}", ghost_deps::summarize_state(deps_state));
            }
            "clean-stubs" => {
                let current_dir = env::current_dir().unwrap_or_else(|_| paths._base.clone());
                purge_stubs(&current_dir, &paths.spoof);
            }
            "clean" => run_clean(paths),
            "ghost" | "ghost.exe" | "./ghost" | ".\\ghost.exe" => {
                let _ = execute!(stdout, SetForegroundColor(Color::Yellow));
                println!("You are already inside the Ghost shell! (Prevented nested execution to save RAM/CPU)");
                let _ = execute!(stdout, ResetColor);
            }
            _ => {
                let mut child = Command::new(command);
                child.args(&parts[1..]);
                if child.status().is_err() {
                    Command::new("cmd").args(&["/C", input]).status().ok();
                }
            }
        }
    }
}

/// Drop GhostSpoofLayer.json values left behind by other Ghost trees/dist
/// folders. Vulkan opens every registered implicit-layer JSON at startup; a
/// stale `dist\...` path floods the loader log and can mask the live layer.
fn prune_stale_ghost_vulkan_layers(current: &Path) {
    let keep = current.to_string_lossy().to_string();
    let targets = [
        (HKEY_CURRENT_USER, "Software\\Khronos\\Vulkan\\ImplicitLayers"),
        (HKEY_CURRENT_USER, "Software\\Khronos\\Vulkan\\ExplicitLayers"),
        (HKEY_LOCAL_MACHINE, "SOFTWARE\\Khronos\\Vulkan\\ImplicitLayers"),
        (HKEY_LOCAL_MACHINE, "SOFTWARE\\Khronos\\Vulkan\\ExplicitLayers"),
    ];
    let mut removed = 0usize;
    for (hive, subkey) in targets {
        let Ok(key) = RegKey::predef(hive).open_subkey_with_flags(subkey, KEY_READ | KEY_WRITE) else {
            continue;
        };
        let values: Vec<String> = key.enum_values().filter_map(|v| v.ok().map(|(n, _)| n)).collect();
        for name in values {
            if !name.to_ascii_lowercase().ends_with("ghostspooflayer.json") {
                continue;
            }
            if name.eq_ignore_ascii_case(&keep) {
                continue;
            }
            if key.delete_value(&name).is_ok() {
                removed += 1;
            }
        }
    }
    if removed > 0 {
        println!("[GHOST] Removed {} stale Vulkan Ghost layer registration(s).", removed);
    }
}

fn cleanup_environment(paths: &GhostPaths) {
    let json_path = paths.spoof.join("GhostSpoofLayer.json");
    let json_str = json_path.to_str().unwrap();
    
    // Clean up HKCU ImplicitLayers and ExplicitLayers
    let _ = Command::new("reg")
        .args(&["delete", "HKCU\\Software\\Khronos\\Vulkan\\ImplicitLayers", "/v", json_str, "/f", "/reg:64"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = Command::new("reg")
        .args(&["delete", "HKCU\\Software\\Khronos\\Vulkan\\ExplicitLayers", "/v", json_str, "/f", "/reg:64"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    // Clean up HKLM ImplicitLayers
    let _ = Command::new("reg")
        .args(&["delete", "HKLM\\SOFTWARE\\Khronos\\Vulkan\\ImplicitLayers", "/v", json_str, "/f", "/reg:64"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
        
    println!("[GHOST] Vulkan Layer unregistered (HKCU + HKLM). Environment tracks wiped.");
}

struct ShutdownCtx {
    base: PathBuf,
    spoof: PathBuf,
}
static SHUTDOWN_CTX: std::sync::OnceLock<ShutdownCtx> = std::sync::OnceLock::new();

fn print_cli_help() {
    println!("Ghost AMD Environment ({}). Variants of the shell:", env!("CARGO_PKG_VERSION"));
    println!("  ghost_amd.exe [--log] [--trace] [--help]");
    println!("    --log     persist routine log to <.ghost>/ghost_system.log and save it to config");
    println!("    --trace   enable GHOST_TRACE layer/stub diagnostics for this session and save config");
    println!("  Inside the shell: help, status, caps, config, memory, deps, log, trace, diag, run, doctor, install-deps, ...");
}

/// Prevent two Ghost orchestrators from mutating the same `.ghost` tree and
/// System32/registry stubs concurrently. Returns the mutex handle on success;
/// None if another instance owns the named mutex or the API fails.
fn acquire_single_instance() -> Option<isize> {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::CreateMutexW;
    unsafe {
        // Session-local mutex: creating a Global\ object requires extra
        // privileges that a non-elevated Ghost may not hold.
        let name: Vec<u16> = "Local\\GhostAMDOrchestrator".encode_utf16().chain(std::iter::once(0)).collect();
        let h = CreateMutexW(std::ptr::null(), 1, name.as_ptr());
        if h == 0 {
            println!("[GHOST] WARNING: single-instance mutex unavailable (error {}); continuing without it.", GetLastError());
            return None;
        }
        if GetLastError() == ERROR_ALREADY_EXISTS {
            CloseHandle(h);
            return Some(0); // sentinel: already running, caller exits
        }
        Some(h)
    }
}

fn main() {
    let cli_args: Vec<String> = env::args().skip(1).collect();
    if cli_args.iter().any(|a| a == "--help" || a == "-h") {
        print_cli_help();
        return;
    }
    let cli_log = cli_args.iter().any(|a| a == "--log");
    let cli_trace = cli_args.iter().any(|a| a == "--trace");

    let _instance_mutex: isize = match acquire_single_instance() {
        Some(0) => {
            println!("[GHOST] Another Ghost AMD instance is already running for this session. Exiting.");
            return;
        }
        Some(h) => h,
        None => 0,
    };

    // RAII Cleanup for Ctrl+C (Force Exit); all paths come from SHUTDOWN_CTX,
    // no hardcoded target/release/.ghost tree.
    ctrlc::set_handler(move || {
        let mut stdout = io::stdout();
        let _ = execute!(stdout, SetForegroundColor(Color::Red));
        println!("\n[GHOST] Termination Signal Received (Ctrl+C). Killing processes and purging stubs...");
        let _ = execute!(stdout, ResetColor);

        let pid = CHILD_PID.load(Ordering::SeqCst);
        if pid != 0 {
            Command::new("taskkill").args(&["/F", "/T", "/PID", &pid.to_string()]).stdout(Stdio::null()).stderr(Stdio::null()).status().ok();
        }

        let current_dir = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let target_dlls = ["nvcuda.dll", "nvml.dll", "nvapi64.dll", "nvoptix.dll", "nvcuvid.dll", "nvldumd.dll", "cfgmgr32.dll", "nvcuda_zluda.dll", "nvidia-smi.exe", "dxgi.dll", "void_shim.dll", "ghost_inject.exe", "GFSDK_Aftermath_Lib.x64.dll", "wintrust.dll", "amdhip64.dll"];
        let mut dirs_to_visit = vec![current_dir.clone()];
        while let Some(dir) = dirs_to_visit.pop() {
            if let Ok(sub_entries) = fs::read_dir(&dir) {
                for entry in sub_entries.flatten() {
                    let path = entry.path();
                    if path.is_dir() {
                        dirs_to_visit.push(path);
                    } else if let Some(file_name) = path.file_name().and_then(|n| n.to_str()) {
                        if target_dlls.contains(&file_name.to_lowercase().as_str()) {
                            let _ = fs::remove_file(&path);
                        }
                    }
                }
            }
        }

        if let Some(ctx) = SHUTDOWN_CTX.get() {
            let _ = remove_system32_stubs(&ctx.spoof);
            let json_path = ctx.spoof.join("GhostSpoofLayer.json");
            let json_str = json_path.to_string_lossy().to_string();
            for (hive, key) in [
                ("HKCU\\Software\\Khronos\\Vulkan\\ExplicitLayers", "HKCU\\Software\\Khronos\\Vulkan\\ExplicitLayers"),
                ("HKCU\\Software\\Khronos\\Vulkan\\ImplicitLayers", "HKCU\\Software\\Khronos\\Vulkan\\ImplicitLayers"),
                ("HKLM\\SOFTWARE\\Khronos\\Vulkan\\ImplicitLayers", "HKLM\\SOFTWARE\\Khronos\\Vulkan\\ImplicitLayers"),
                ("HKLM\\SOFTWARE\\Khronos\\Vulkan\\ExplicitLayers", "HKLM\\SOFTWARE\\Khronos\\Vulkan\\ExplicitLayers"),
            ] {
                let _ = hive;
                let _ = Command::new("reg")
                    .args(&["delete", key, "/v", &json_str, "/f", "/reg:64"])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
            let _ = RegKey::predef(HKEY_LOCAL_MACHINE).delete_subkey_all("SOFTWARE\\NVIDIA Corporation");
            let _ = RegKey::predef(HKEY_CURRENT_USER).delete_subkey_all("SOFTWARE\\NVIDIA Corporation");
            let _ = &ctx.base;
        }
        std::process::exit(0);
    }).expect("Error setting Ctrl-C handler");

    let _reg_guard = RegistryGuard::new();

    println!("Initializing Ghost Environment (Rust Edition)...");
    if !is_elevated() {
        println!("[GHOST] WARNING: Not running as Administrator.");
        println!("        System32 stubs and C:\\Program Files\\NVIDIA Corporation will not be written or removed.");
        println!("        Right-click ghost_amd.exe -> Run as Administrator for a full install.");
    }
    let paths = GhostPaths::new();
    paths.init();
    // Initialization safeguard: the portable tree must be writable before any
    // payload, cache or dependency work is attempted.
    if fs::create_dir_all(&paths._base).is_err() || fs::metadata(&paths._base).map(|m| m.permissions().readonly()).unwrap_or(true) {
        eprintln!("[GHOST] FATAL: portable .ghost tree is not writable: {}", paths._base.display());
        eprintln!("        Set GHOST_HOME or move Ghost next to a writable directory.");
        return;
    }

    // Configuration + logging: routine persistent logging is OFF by default.
    let mut cfg = ghost_diag::load_config(&paths._base);
    if cli_log {
        cfg.logging.persistent = true;
        let _ = ghost_diag::save_config(&paths._base, &cfg);
    }
    if cli_trace {
        cfg.logging.trace = true;
        let _ = ghost_diag::save_config(&paths._base, &cfg);
    }
    let persistent = ghost_diag::effective_persistent_log(&cfg);
    let trace = ghost_diag::effective_trace(&cfg);
    ghost_diag::init_logging(persistent, trace);
    ghost_diag::apply_config_env(&cfg);
    let _ = SHUTDOWN_CTX.set(ShutdownCtx { base: paths._base.clone(), spoof: paths.spoof.clone() });
    ghost_diag::rotate_log_if_needed(&paths._base);

    ghost_log(&paths, "--- GHOST ENVIRONMENT INITIALIZED ---");
    if persistent {
        println!("[GHOST] Persistent logging ON -> {}", paths._base.join("ghost_system.log").display());
        let purged = purge_previous_logs(&paths);
        if purged > 0 { println!("[GHOST] Cleared {} obsolete log file(s).", purged); }
    } else {
        println!("[GHOST] Persistent logging off (in-memory ring only; 'log on' or --log to persist).");
    }

    // Runtime capability probe (hardware / drivers / APIs / components / gates).
    let probe_paths = paths.probe_paths();
    // Bootstrap the tiny hipInfo probe from ghost-deps before probing so the
    // GFX target is authoritative even without a system HIP SDK. On consumer
    // Adrenalin drivers hipInfo.exe loads the System32 amdhip64_7.dll directly;
    // the full rocm-core runtime is still pulled afterwards if HIP is missing.
    {
        // Run on a 16 MB stack worker like the main resolver: rustls/TLS and
        // archive I/O can exceed Windows' 1 MB main-thread stack.
        let boot_base = paths._base.clone();
        let boot_res = std::thread::Builder::new()
            .name("ghost-hipinfo-bootstrap".into())
            .stack_size(16 * 1024 * 1024)
            .spawn(move || {
                let boot_cfg = ghost_diag::load_config(&boot_base);
                let boot_repo = ghost_diag::effective_deps_repo(&boot_cfg, ghost_deps::DEFAULT_DEPS_REPO);
                let boot_cache = boot_base.join("deps").join("cache");
                let boot_offline = ghost_diag::effective_offline(&boot_cfg);
                let boot_bundle = ghost_deps::load_manifest_bundle(&boot_repo, &boot_cache, boot_offline);
                let _ = ghost_deps::resolve_bootstrap_dependency(&boot_base, &boot_bundle, "hipinfo", boot_offline);
            });
        if let Ok(h) = boot_res { let _ = h.join(); }
    }
    let mut report = ghost_caps::probe_capabilities(&probe_paths);
    let _ = ghost_caps::persist_report(&probe_paths, &report);
    if !report.issues.is_empty() {
        for i in &report.issues { println!("[GHOST] profile: {}", i); }
    }

    // Dependency resolution from the ghost-deps manifest (embedded/cache/repo),
    // per-platform and per-GFX artifact selection.
    let gfx = ghost_caps::gfx_of(&report).map(|s| s.to_string());
    let (mut bundle, mut deps_state) = ensure_dependencies(&paths, gfx.as_deref(), &report.hip, ghost_caps::windows_build_number());
    let active_env = env::var("GHOST_ROCM_ACTIVE_VERSION").unwrap_or_default();
    let rocm_changed = match active_env.as_str() {
        "" | "none" => report.hip.rocm_version.is_some(),
        v => report.hip.rocm_version.as_deref() != Some(v),
    };
    if deps_state.deps.iter().any(|d| d.status == "installed") || rocm_changed {
        // A clean first run installed components, or Ghost overrode HIP_PATH
        // to the fetched .ghost/rocm runtime: refresh the component and feature
        // gates so status/doctor/features reflect the active ROCm version.
        report = ghost_caps::probe_capabilities(&probe_paths);
        let _ = ghost_caps::persist_report(&probe_paths, &report);
    }

    // First-run memory profile (UMA APUs such as Strix Halo/Strix Point and
    // discrete overrides): interactive once, auto-derived otherwise.
    maybe_first_run_memory_setup(&paths, &mut cfg, &report);

    let (spoof_name, vram_str) = setup_environment(&paths, &cfg, &report);

    println!("Environment Active. Dropping into Ghost Shell.");
    println!("Commands: status, caps [--json], config, memory [status|setup|vram|reserve|mode|auto], deps [status|json|sync|prune], log [on|off|status], trace [on|off|status], diag [--zip], run <script.py|.bat|.exe> [args...], doctor, install-deps, translate <folder> [--aggressive], benchmark, clean, clean-stubs, cd <dir>, ls, help, exit (quit)");

    run_shell(&paths, &spoof_name, &vram_str, &mut cfg, &mut bundle, &mut deps_state, &report);

    cleanup_environment(&paths);
}

fn get_fallback_hip_path() -> String {
    // Dynamic ROCm/HIP discovery: HIP_PATH/ROCM_PATH env, <.ghost>/rocm
    // dependency target, then Program Files\AMD\ROCm\<version> (newest first).
    // Never a hardcoded version path; an empty string means no HIP found.
    if let Ok(p) = std::env::var("HIP_PATH") {
        if std::path::Path::new(&p).is_dir() {
            return p;
        }
        println!("[GHOST] WARNING: HIP_PATH points to missing directory: {}", p);
    }
    let base = env::current_exe().ok()
        .and_then(|p| p.parent().map(|d| d.join(".ghost")))
        .map(|p| if p.is_dir() { p } else { discover_ghost_base() })
        .unwrap_or_else(discover_ghost_base);
    match ghost_caps::discover_hip_dirs(&base).first() {
        Some(p) => p.to_string_lossy().to_string(),
        None => String::new(),
    }
}

/* ================= UNIT TESTS: OptiX backend embed/compile wiring (M-A) ================= */
#[cfg(test)]
mod ghost_optix_wiring_tests {
    use super::*;

    #[test]
    fn embedded_sources_nonempty_and_marked() {
        // The seven sources Backend H/V/S + NVRTC tee depend on must be embedded in-binary,
        // so compilation works no matter which directory ghost_amd.exe launches from.
        assert!(!OPTIX_ALL_CPP.is_empty());
        assert!(OPTIX_ALL_CPP.contains("optixQueryFunctionTable"), "unified shim export missing");
        assert!(OPTIX_ALL_CPP.contains("ghost_optix_backend_h.h"), "backend H include missing");
        assert!(OPTIX_ALL_CPP.contains("ghost_optix_backend_v.h"), "backend V include missing");
        assert!(OPTIX_ALL_CPP.contains("ghost_optix_backend_s.h"), "backend S include missing");
        assert!(OPTIX_ABI_H.contains("OptixFunctionTable"), "ABI table missing");
        assert!(OPTIX_BACKEND_H_H.contains("ghost_backend_h_module_create"), "backend H entry missing");
        assert!(OPTIX_BACKEND_V_H.contains("ghost_backend_v_init_probe"), "backend V entry missing");
        assert!(OPTIX_BACKEND_S_H.contains("ghost_backend_s_selftest"), "backend S entry missing");
        assert!(GHOST_SOFT_LAUNCH_H.contains("GHOST_SOFT_LAUNCH_MAGIC"), "soft launch protocol missing");
        assert!(NVRTC_TEE_CPP.contains("nvrtcCreateProgram"), "nvrtc tee export missing");
    }

    #[test]
    fn bat_script_matches_stub_pattern() {
        let vcvars = Path::new("C:\\VS\\VC\\Auxiliary\\Build\\vcvars64.bat");
        let src = Path::new("D:\\x\\ghost_optix_all.cpp");
        let out = Path::new("D:\\x\\spoof\\nvoptix.dll");
        let inc = Path::new("D:\\x");
        let bat = ghost_cl_dll_bat(vcvars, src, out, inc, &["/EHa", "/O2"]);
        assert!(bat.starts_with("@echo off\r\n"), "bat must silence echo: {:?}", bat);
        assert!(bat.contains("call \"C:\\VS\\VC\\Auxiliary\\Build\\vcvars64.bat\""), "vcvars quoted call missing: {:?}", bat);
        assert!(bat.contains("/EHa /O2 /LD /MT"), "stub flag set missing: {:?}", bat);
        assert!(bat.contains("/I\"D:\\x\""), "include dir missing: {:?}", bat);
        assert!(bat.contains("\"D:\\x\\ghost_optix_all.cpp\""), "quoted src path missing: {:?}", bat);
        assert!(bat.contains("/Fe\"D:\\x\\spoof\\nvoptix.dll\""), "quoted output missing: {:?}", bat);
    }

    #[test]
    fn bat_script_no_flags_still_wellformed() {
        let bat = ghost_cl_dll_bat(Path::new("v"), Path::new("s"), Path::new("o"), Path::new("i"), &[]);
        assert!(bat.contains("cl.exe /std:c++17 /nologo /LD /MT"), "spacing broken: {:?}", bat);
    }

    #[test]
    fn staging_writes_all_seven_sources() {
        let dir = std::env::temp_dir().join(format!("ghost_stage_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        stage_optix_sources(&dir).expect("staging failed");
        for name in ["ghost_optix_all.cpp", "optix_abi.h", "ghost_optix_backend_h.h",
                     "ghost_optix_backend_v.h", "ghost_optix_backend_s.h",
                     "ghost_soft_launch.h", "ghost_nvrtc_tee.cpp"].iter() {
            let p = dir.join(name);
            assert!(p.exists(), "missing staged file {}", name);
            assert!(fs::metadata(&p).unwrap().len() > 0, "staged file empty: {}", name);
        }
        // Staged byte content must match the embedded payload byte-for-byte.
        assert_eq!(fs::read_to_string(dir.join("ghost_optix_all.cpp")).unwrap(), OPTIX_ALL_CPP);
        let _ = fs::remove_dir_all(&dir);
    }

    fn optix_mode_of(vars: &Vec<(&'static str, &'static str)>) -> &'static str {
        vars.iter().find(|(k, _)| *k == "GHOST_OPTIX_MODE").map(|(_, v)| *v).unwrap_or("")
    }

    #[test]
    fn backend_prompt_mapping() {
        // h + dry -> core-h dryrun on
        let v = optix_choice_to_env("h", "d");
        assert_eq!(optix_mode_of(&v), "core-h");
        assert!(v.contains(&("GHOST_CORE_H_DRYRUN", "1")));
        // h + full -> core-h dryrun off
        let v = optix_choice_to_env("h", "full");
        assert_eq!(optix_mode_of(&v), "core-h");
        assert!(v.contains(&("GHOST_CORE_H_DRYRUN", "0")));
        // v + dry -> core-v, translate off, selftest off
        let v = optix_choice_to_env("v", "");
        assert_eq!(optix_mode_of(&v), "core-v");
        assert!(v.contains(&("GHOST_CORE_V_TRANSLATE", "0")));
        assert!(v.contains(&("GHOST_CORE_V_SELFTEST", "0")));
        // v + full -> core-v + selftest on
        let v = optix_choice_to_env("V", "Full");
        assert_eq!(optix_mode_of(&v), "core-v");
        assert!(v.contains(&("GHOST_CORE_V_SELFTEST", "1")));
        // s -> Backend S (CPU software RT), regardless of run level
        let v = optix_choice_to_env("s", "");
        assert_eq!(optix_mode_of(&v), "soft");
        let v = optix_choice_to_env("S", "full");
        assert_eq!(optix_mode_of(&v), "soft");
        // capture overrides backend
        let v = optix_choice_to_env("v", "c");
        assert_eq!(optix_mode_of(&v), "capture");
        let v = optix_choice_to_env("h", "capture");
        assert_eq!(optix_mode_of(&v), "capture");
        let v = optix_choice_to_env("s", "capture");
        assert_eq!(optix_mode_of(&v), "capture");
        // empty/garbage defaults -> core-h dry
        let v = optix_choice_to_env("", "");
        assert_eq!(optix_mode_of(&v), "core-h");
        assert!(v.contains(&("GHOST_CORE_H_DRYRUN", "1")));
    }

    #[test]
    fn backend_sources_embed_v_api() {
        // Backend V's host API must be present in the embedded payload (it is compiled
        // into nvoptix.dll via ghost_optix_all.cpp's #include chain).
        for sym in ["ghost_backend_v_init_probe", "ghost_backend_v_accel_build",
                    "ghost_backend_v_pipeline_create", "ghost_backend_v_launch",
                    "ghost_backend_v_selftest", "ghost_backend_v_pg_ordinal",
                    "ghost_backend_v_pg_create", "ghost_backend_v_module_create"].iter() {
            assert!(OPTIX_BACKEND_V_H.contains(sym), "backend V API missing: {}", sym);
            assert!(OPTIX_ALL_CPP.contains(sym), "all.cpp not wired to {}", sym);
        }
    }

    fn test_paths(root: &Path) -> GhostPaths {
        GhostPaths {
            _base: root.to_path_buf(),
            zluda: root.join("zluda"),
            spoof: root.join("nv_spoof"),
            hipify: root.join("hipify"),
            perl: root.join("perl"),
            nvngx: root.join("nvngx"),
            slang: root.join("slang"),
            nvrtc: root.join("nvrtc"),
            amd_config: root.join("amd_config"),
            proof: root.join("ghostproof"),
        }
    }

    #[test]
    fn amd_rt_config_merges_and_forces_cps_flags_zero() {
        let root = std::env::temp_dir().join(format!("ghost_amd_cfg_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let user_cfg_dir = root.join("user_amd");
        fs::create_dir_all(&user_cfg_dir).unwrap();
        fs::write(
            user_cfg_dir.join("amdVulkanSettings.cfg"),
            "; user settings\nEnablePipelineDump, true\n#1376017734, 1\nCpsFlags, 1\n#1376017734, 0x1\n#2377951393, 2\nLlpcRaytracingMode, 3\n",
        )
        .unwrap();
        let paths = test_paths(&root);
        let prev = env::var_os("AMD_CONFIG_DIR");
        env::set_var("AMD_CONFIG_DIR", &user_cfg_dir);
        let out = prepare_amd_rt_config(&paths).unwrap();
        match prev {
            Some(v) => env::set_var("AMD_CONFIG_DIR", v),
            None => env::remove_var("AMD_CONFIG_DIR"),
        }
        let text = fs::read_to_string(out.join("amdVulkanSettings.cfg")).unwrap();
        assert!(text.contains("EnablePipelineDump, true"), "user setting dropped: {}", text);
        assert_eq!(text.matches("#1376017734").count(), 1, "duplicate CpsFlags lines: {}", text);
        assert!(text.contains("#1376017734, 0"), "CpsFlags override missing: {}", text);
        assert!(!text.contains("CpsFlags, 1"), "plain CpsFlags override not stripped: {}", text);
        assert_eq!(text.matches("#2377951393").count(), 1, "duplicate RT mode lines: {}", text);
        assert!(text.contains("#2377951393, 1"), "Legacy RT mode missing: {}", text);
        assert!(!text.contains("LlpcRaytracingMode, 3"), "plain RT mode not stripped: {}", text);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn bundled_slang_wins_over_legacy_locations() {
        // Backend C is the default OptiX mode; its compiler must resolve from the
        // packaged .ghost/slang folder, not from a dev-machine Isaac Sim install.
        let root = std::env::temp_dir().join(format!("ghost_slang_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let paths = test_paths(&root);
        fs::create_dir_all(&paths.slang).unwrap();
        let dll = paths.slang.join("slang-glslang.dll");
        fs::write(&dll, b"x").unwrap();
        // A stale flat copy in .ghost must not shadow the bundled one.
        fs::write(paths._base.join("slang-glslang.dll"), b"old").unwrap();
        assert_eq!(find_slang_glslang(&paths), Some(dll));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn log_purge_removes_logs_keeps_captures() {
        let root = std::env::temp_dir().join(format!("ghost_logs_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let capture = root.join("zluda").join("nvrtc_capture");
        fs::create_dir_all(&capture).unwrap();
        fs::write(root.join("ghost_system.log"), b"old").unwrap();
        fs::write(capture.join("capture_log.txt"), b"old").unwrap();
        fs::write(capture.join("prog_0000.ptx"), b"keep").unwrap();
        fs::write(capture.join("prog_0000_source.cu"), b"keep").unwrap();

        let mut removed = 0usize;
        sweep_logs(&root, 0, &mut removed);

        assert_eq!(removed, 2, "expected both log files removed");
        assert!(!root.join("ghost_system.log").exists());
        assert!(!capture.join("capture_log.txt").exists());
        assert!(capture.join("prog_0000.ptx").exists(), "PTX capture must survive");
        assert!(capture.join("prog_0000_source.cu").exists(), "source capture must survive");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn stub_cleanup_never_deletes_slang() {
        // clean-stubs owns Ghost stubs, never the bundled Shader-Slang compiler.
        for name in STUB_FILES.iter().chain(SYSTEM32_STUB_FILES.iter()) {
            assert_ne!(*name, "slang-glslang.dll", "clean-stubs would delete the bundled compiler");
        }
    }

    #[test]
    fn signed_ngx_reference_finds_app_shipped_dll() {
        let root = std::env::temp_dir().join(format!("ghost_ngx_ref_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let deps = root.join("extscache").join("omni.hydra.rtx-test").join("bin").join("deps");
        fs::create_dir_all(&deps).unwrap();
        let app = deps.join("nvngx_dlssd.dll");
        fs::write(&app, b"signed-reference-placeholder").unwrap();
        assert_eq!(signed_ngx_in_tree(&root), Some(app.clone()));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn signed_decoy_not_deployed_and_ngx_proxy_managed() {
        assert!(!STUB_FILES.iter().any(|s| s.eq_ignore_ascii_case("signed_decoy.dll")));
        assert!(!SYSTEM32_STUB_FILES.iter().any(|s| s.eq_ignore_ascii_case("signed_decoy.dll")));
        // NGX proxy is still deployed so Kit loads it normally after the
        // narrow WinVerifyTrust/CryptQueryObject redirect to an app-shipped
        // signed NGX DLL.
        for name in ["nvngx.dll", "_nvngx.dll"] {
            assert!(STUB_FILES.iter().any(|s| s.eq_ignore_ascii_case(name)), "{name} missing from STUB_FILES");
            assert!(SYSTEM32_STUB_FILES.iter().any(|s| s.eq_ignore_ascii_case(name)), "{name} missing from SYSTEM32_STUB_FILES");
            assert!(NGX_PROXY_NAMES.contains(&name));
        }
    }
}
