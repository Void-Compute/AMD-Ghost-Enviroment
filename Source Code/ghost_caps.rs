// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Christopher Maniut (Void-Compute)

//! Runtime hardware / API / component capability probing.
//!
//! Ghost targets any AMD GPU, not just the RX 7800 XT. Nothing in the launch
//! path should assume a specific adapter, driver, GFX family, Vulkan extension,
//! or installed component: `probe_capabilities` collects what is actually
//! available and feature gates read from the report.
//!
//! Probes are best-effort and isolated: each one has its own timeout and
//! failure path; a failing probe records an issue and degrades gracefully.

use serde::{Deserialize, Serialize};
use std::ffi::c_void;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GpuCapability {
    pub name: String,
    pub vram_bytes: u64,
    pub os_index: u64,
    pub driver_version: String,
    pub driver_date: String,
    pub pnp_id: String,
    pub gfx_target: Option<String>,
    pub gfx_family: Option<String>,
    pub gfx_short_family: Option<String>,
    pub gfx_source: String,
    pub wmma: bool,
    pub mfma: bool,
    pub matrix_cores: String,
    pub matrix_evidence: String,
    pub series: String,
    pub hsa_override_gfx: String,
    pub spoof_persona: String,
    pub sdma: String,
    pub hip_info_name: Option<String>,
    /// APU / integrated GPU flag (shares system RAM with the CPU).
    #[serde(default)]
    pub integrated: bool,
    /// Unified Memory Architecture (UMA) adapter (Strix Halo / Strix Point / APU).
    #[serde(default)]
    pub uma: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MemoryHeapInfo {
    pub size_bytes: u64,
    pub device_local: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MemoryCapability {
    pub total_ram_bytes: u64,
    pub available_ram_bytes: u64,
    pub total_page_file_bytes: u64,
    pub available_page_file_bytes: u64,
    pub dedicated_vram_bytes: u64,
    pub vulkan_device_local_heap_bytes: Option<u64>,
    pub vulkan_heaps: Vec<MemoryHeapInfo>,
    pub uma: bool,
    pub uma_reason: String,
    pub gpu_is_integrated: bool,
    /// Auto VRAM budget advertised to apps (derived from probe, never a fixed 16 GiB).
    pub auto_vram_bytes: u64,
    /// Auto RAM kept reserved for Windows/CPU when the adapter is UMA.
    pub auto_reserved_ram_bytes: u64,
    pub auto_source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct VulkanCapability {
    pub available: bool,
    pub loader: String,
    pub api_version: Option<String>,
    pub driver_version_hex: Option<String>,
    pub device_name: Option<String>,
    pub vendor_id: Option<u32>,
    pub device_id: Option<u32>,
    pub device_type: Option<String>,
    pub device_count: u32,
    pub ray_tracing: bool,
    pub ray_query: bool,
    pub cooperative_matrix: bool,
    pub descriptor_indexing: bool,
    pub cluster_as: bool,
    pub multi_level_as: bool,
    pub max_bound_descriptor_sets: Option<u32>,
    pub properties2_ok: bool,
    /// Largest update-after-bind descriptor limit reported by the driver.
    /// AMDVLK reports UINT32_MAX (unbounded sentinel); NVIDIA reports finite caps.
    pub uab_max: Option<u32>,
    pub uab_sentinel: bool,
    /// Runtime-derived replacement for the old hardcoded GHOST_VK_DESC_MAX=1048576.
    pub desc_max_recommended: Option<u32>,
    pub desc_max_source: String,
    /// Physical memory heap probe (for discrete vs UMA budget decisions).
    pub device_local_heap_bytes: Option<u64>,
    pub memory_heaps: Vec<MemoryHeapInfo>,
    pub extensions: Vec<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HipCapability {
    pub found: bool,
    pub hip_path: Option<String>,
    pub runtime_dll: Option<String>,
    pub hip_info: Option<String>,
    /// HIP runtime version reported by hipInfo (e.g. "7.17.26434").
    pub version: Option<String>,
    /// Active ROCm marketing version for the selected HIP root (e.g. "10.2.0").
    pub rocm_version: Option<String>,
    /// "system", "ghost-deps", or "override".
    pub rocm_source: Option<String>,
    /// Highest system-installed ROCm/HIP version found outside `.ghost/rocm`.
    pub system_rocm_version: Option<String>,
    pub system_hip_path: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct OsVersionInfo {
    pub family: String,
    pub name: String,
    pub version: String,
    pub build: u32,
    pub is_windows: bool,
    pub is_win11: bool,
    pub is_win10: bool,
    pub display: String,
}

/// Minimum ROCm/HIP user-space version Ghost supports.
pub const MIN_ROCM_VERSION: &str = "10.2.0";
/// Highest HIP SDK available for Windows 10 (legacy HIP SDK, Windows 10 & 11).
pub const WIN10_MAX_ROCM_VERSION: &str = "6.4.2";
/// ROCm 10.2.0 / TheRock Windows tarballs require Windows 11 (build 22000+).
pub const WIN11_MIN_BUILD: u32 = 22000;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RocmOsPolicy {
    pub os_name: String,
    pub os_build: u32,
    pub min_required: String,
    pub max_available: String,
    pub max_source: String,
    pub supports_10_2: bool,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ComponentCapability {
    pub name: String,
    pub status: String,
    pub required: bool,
    pub path: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FeatureCapability {
    pub name: String,
    pub enabled: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CapabilityReport {
    pub generated_at: String,
    pub os: String,
    pub os_info: OsVersionInfo,
    pub arch: String,
    pub platform: String,
    pub gpus: Vec<GpuCapability>,
    pub primary_gpu: Option<GpuCapability>,
    pub memory: MemoryCapability,
    pub vulkan: VulkanCapability,
    pub hip: HipCapability,
    pub components: Vec<ComponentCapability>,
    pub features: Vec<FeatureCapability>,
    pub issues: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ProbePaths {
    pub base: PathBuf,
    pub spoof: PathBuf,
    pub zluda: PathBuf,
    pub nvngx: PathBuf,
    pub slang: PathBuf,
    pub hipify: PathBuf,
    pub perl: PathBuf,
    pub nvrtc: PathBuf,
    pub nvrtc_build: PathBuf,
}

/// Compatibility profile derived from the detected adapter (keeps the proven
/// RX 7800 XT behaviour: HSA_OVERRIDE_GFX_VERSION=11.0.0, 2080 Ti persona).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CompatProfile {
    pub series: String,
    pub hsa_override_gfx: String,
    pub spoof_base: String,
    pub sdma: String,
}

pub fn compat_profile_for(gpu: Option<&GpuCapability>) -> CompatProfile {
    let series = gpu.map(|g| g.series.clone()).unwrap_or_else(|| "DEFAULT".to_string());
    let (hsa, spoof, sdma) = match series.as_str() {
        "9000" => ("11.0.0", "NVIDIA GeForce RTX 4080", "1"),
        "8000" => ("11.0.0", "NVIDIA GeForce RTX 4080", "1"),
        "7000" => ("11.0.0", "NVIDIA GeForce RTX 2080 Ti", "1"),
        "6000" => ("10.3.0", "NVIDIA GeForce RTX 3080", "1"),
        "5000" => ("10.1.0", "NVIDIA GeForce RTX 2080 Ti", "1"),
        _ => ("11.0.0", "NVIDIA GeForce RTX 2080 Ti", "1"),
    };
    CompatProfile {
        series,
        hsa_override_gfx: hsa.to_string(),
        spoof_base: spoof.to_string(),
        sdma: sdma.to_string(),
    }
}

// ---------------------------------------------------------------------------
// Process helpers (bounded probes)
// ---------------------------------------------------------------------------

struct BoundedOutput {
    status_ok: bool,
    stdout: String,
    stderr: String,
    timed_out: bool,
}

fn run_bounded(program: &str, args: &[&str], timeout: Duration) -> Result<BoundedOutput, String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn {program}: {e}"))?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Ok(BoundedOutput {
                        status_ok: false,
                        stdout: String::new(),
                        stderr: String::new(),
                        timed_out: true,
                    });
                }
                std::thread::sleep(Duration::from_millis(40));
            }
            Err(e) => return Err(format!("wait {program}: {e}")),
        }
    }
    let out = child.wait_with_output().map_err(|e| format!("collect {program}: {e}"))?;
    Ok(BoundedOutput {
        status_ok: out.status.success(),
        stdout: String::from_utf8_lossy(&out.stdout).to_string(),
        stderr: String::from_utf8_lossy(&out.stderr).to_string(),
        timed_out: false,
    })
}

fn powershell_available() -> Option<String> {
    for exe in ["powershell.exe", "pwsh.exe", "powershell", "pwsh"] {
        if Command::new(exe).arg("-NoProfile").arg("-Command").arg("exit 0").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status().map(|s| s.success()).unwrap_or(false) {
            return Some(exe.to_string());
        }
    }
    None
}

// ---------------------------------------------------------------------------
// GPU / driver detection (WMI / CIM)
// ---------------------------------------------------------------------------

const GPU_WMI_SCRIPT: &str = r#"
$ErrorActionPreference = 'SilentlyContinue'
$cls = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}'
$regGpus = @()
Get-ChildItem $cls | Where-Object { $_.PSChildName -match '^\d{4}$' } | ForEach-Object {
    $p = Get-ItemProperty $_.PSPath
    if ($p.DriverDesc) {
        $qw = $p.'HardwareInformation.qwMemorySize'
        $regGpus += [PSCustomObject]@{
            Name = "$($p.DriverDesc)"
            Match = "$($p.MatchingDeviceId)"
            VRAM = if ($qw) { [uint64]$qw } else { 0 }
            DriverVersion = "$($p.DriverVersion)"
        }
    }
}
$gpus = Get-CimInstance Win32_VideoController | Where-Object { $_.Name -match 'AMD|Radeon|Advanced Micro Devices|Instinct' }
$signed = @()
try { $signed = Get-CimInstance Win32_PnPSignedDriver } catch {}
$res = @()
$rawIndex = 0
foreach ($g in $gpus) {
    $vram = [uint64]$g.AdapterRAM
    $drv = ""
    $drvDate = ""
    $match = $regGpus | Where-Object { $_.Name -eq $g.Name } | Select-Object -First 1
    if ($match) {
        if ($match.VRAM -gt 0) { $vram = $match.VRAM }
        if ($match.DriverVersion) { $drv = $match.DriverVersion }
    }
    if (-not $drv -or -not $drvDate) {
        $sd = $signed | Where-Object { $_.DeviceID -eq $g.PNPDeviceID } | Select-Object -First 1
        if ($sd) {
            if (-not $drv) { $drv = "$($sd.DriverVersion)" }
            if ($sd.DriverDate) { $drvDate = "$($sd.DriverDate.ToString('yyyy-MM-dd'))" }
        }
    }
    # Include APU / integrated AMD adapters too (UMA systems such as Strix Halo
    # report little or no dedicated VRAM here); discrete vs UMA is classified
    # in Rust using names, Vulkan device type and heap properties.
    $res += [PSCustomObject]@{
        Name = $g.Name
        VRAM = [uint64]$vram
        OsIndex = $rawIndex
        DriverVersion = "$drv"
        DriverDate = "$drvDate"
        PnpId = "$($g.PNPDeviceID)"
    }
    $rawIndex++
}
$res | ConvertTo-Json -Compress -Depth 4
"#;

fn probe_gpus_ps(issues: &mut Vec<String>) -> Vec<GpuCapability> {
    let mut gpus = Vec::new();
    let Some(ps) = powershell_available() else {
        issues.push("PowerShell not available: GPU/driver probe skipped".into());
        return gpus;
    };
    match run_bounded(
        &ps,
        &["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", GPU_WMI_SCRIPT],
        Duration::from_secs(25),
    ) {
        Ok(out) if out.timed_out => issues.push("PowerShell GPU probe timed out".into()),
        Ok(out) if !out.status_ok => issues.push(format!("PowerShell GPU probe failed: {}", out.stderr.lines().next().unwrap_or("unknown").chars().take(160).collect::<String>())),
        Ok(out) => {
            let json = out.stdout.trim();
            if json.is_empty() {
                return gpus;
            }
            match serde_json::from_str::<serde_json::Value>(json) {
                Ok(v) => {
                    let arr: Vec<&serde_json::Value> = match &v {
                        serde_json::Value::Array(a) => a.iter().collect(),
                        serde_json::Value::Object(_) => vec![&v],
                        _ => Vec::new(),
                    };
                    for item in arr {
                        let name = item["Name"].as_str().unwrap_or("").to_string();
                        if name.is_empty() {
                            continue;
                        }
                        gpus.push(GpuCapability {
                            name,
                            vram_bytes: item["VRAM"].as_u64().unwrap_or(0),
                            os_index: item["OsIndex"].as_u64().unwrap_or(0),
                            driver_version: item["DriverVersion"].as_str().unwrap_or("").to_string(),
                            driver_date: item["DriverDate"].as_str().unwrap_or("").to_string(),
                            pnp_id: item["PnpId"].as_str().unwrap_or("").to_string(),
                            ..Default::default()
                        });
                    }
                }
                Err(e) => issues.push(format!("GPU probe JSON parse failed: {e}")),
            }
        }
        Err(e) => issues.push(format!("GPU probe error: {e}")),
    }
    gpus.sort_by(|a, b| b.vram_bytes.cmp(&a.vram_bytes));
    gpus
}

// ---------------------------------------------------------------------------
// GFX / series / WMMA mapping
// ---------------------------------------------------------------------------

/// Parse a 4-digit AMD model number out of the adapter name.
fn amd_model_number(name: &str) -> Option<u32> {
    let lower = name.to_ascii_lowercase();
    for tok in lower.split(|c: char| !c.is_ascii_alphanumeric()) {
        if tok.len() == 4 && tok.chars().all(|c| c.is_ascii_digit()) {
            if let Ok(n) = tok.parse::<u32>() {
                if (5000..=9999).contains(&n) {
                    return Some(n);
                }
            }
        }
        // "rx7900xtx" / "rx7800xt" without separators
        if let Some(pos) = tok.find("rx") {
            let rest = &tok[pos + 1..];
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if digits.len() == 4 {
                if let Ok(n) = digits.parse::<u32>() {
                    if (5000..=9999).contains(&n) {
                        return Some(n);
                    }
                }
            }
        }
    }
    None
}

pub fn series_from_name(name: &str) -> String {
    if let Some(n) = amd_model_number(name) {
        return match n {
            5000..=5999 => "5000",
            6000..=6999 => "6000",
            7000..=7999 => "7000",
            8000..=8999 => "8000",
            9000..=9999 => "9000",
            _ => "DEFAULT",
        }
        .to_string();
    }
    let l = name.to_ascii_lowercase();
    if l.contains("instinct") || l.contains("mi3") || l.contains("mi2") {
        "INSTINCT".to_string()
    } else {
        "DEFAULT".to_string()
    }
}

/// Map a marketing name to a best-effort GFX target when hipInfo is absent.
/// hipInfo/ROCm is always preferred; this table is only the fallback.
pub fn gfx_from_name(name: &str) -> Option<&'static str> {
    let l = name.to_ascii_lowercase();
    // Instinct / CDNA
    if l.contains("mi300") || l.contains("mi325") || l.contains("mi350") || l.contains("mi355") {
        return Some("gfx942");
    }
    if l.contains("mi250") || l.contains("mi210") || l.contains("mi200") {
        return Some("gfx90a");
    }
    if l.contains("mi100") {
        return Some("gfx908");
    }
    // APUs (UMA): Strix Halo / Ryzen AI Max (gfx1151), Strix Point / Krackan (gfx1150),
    // Phoenix / Hawk Point 780M/760M/740M handled below (gfx1103).
    if l.contains("8060s") || l.contains("8050s") || l.contains("ryzen ai max") || l.contains("strix halo") {
        return Some("gfx1151");
    }
    if l.contains("890m") || l.contains("880m") || l.contains("860m") || l.contains("840m") || l.contains("strix point") || l.contains("krackan") {
        return Some("gfx1150");
    }
    // RDNA4 (RX 9000 / AI PRO R9700)
    if l.contains("r9700") || (l.contains("9070") && (l.contains("xt") || l.contains("xtx"))) || l.contains("9080") {
        return Some("gfx1201");
    }
    if l.contains("9060") || l.contains("9070") || l.contains("9050") || l.contains("9040") {
        return Some("gfx1200");
    }
    // RDNA3 (RX 7000 / W7000 / 780M)
    if l.contains("7900") || l.contains("7800m") || l.contains("w7900") || l.contains("w7800") || l.contains("7700") {
        return Some("gfx1100");
    }
    if l.contains("7800") || l.contains("w7700") {
        // RX 7800 XT / 7700 XT: Navi 32
        return Some("gfx1101");
    }
    if l.contains("7600") || l.contains("7500") || l.contains("w7600") || l.contains("w7500") {
        return Some("gfx1102");
    }
    if l.contains("780m") || l.contains("760m") || l.contains("740m") || l.contains("730m") {
        return Some("gfx1103");
    }
    // RDNA2 (RX 6000 / W6000)
    if l.contains("6900") || l.contains("6950") || l.contains("6800") || l.contains("w6800") || l.contains("w6900") {
        return Some("gfx1030");
    }
    if l.contains("6700") || l.contains("6750") || l.contains("w6700") || l.contains("w6750") {
        return Some("gfx1031");
    }
    if l.contains("6600") || l.contains("6650") || l.contains("w6600") {
        return Some("gfx1032");
    }
    if l.contains("6500") || l.contains("6400") || l.contains("6300") || l.contains("w6400") || l.contains("w6300") {
        return Some("gfx1034");
    }
    // RDNA1 (RX 5000 / W5700)
    if l.contains("5700") || l.contains("5600") || l.contains("w5700") {
        return Some("gfx1010");
    }
    if l.contains("5500") || l.contains("5300") {
        return Some("gfx1012");
    }
    // Vega / older
    if l.contains("radeon vii") {
        return Some("gfx906");
    }
    if l.contains("vega") {
        return Some("gfx900");
    }
    None
}

pub fn gfx_family(gfx: &str) -> Option<String> {
    crate::ghost_deps::gfx_family(gfx)
}

pub fn gfx_short_family(gfx: &str) -> Option<String> {
    crate::ghost_deps::gfx_short_family(gfx)
}

/// RDNA2 (gfx10.3), RDNA3 (gfx11xx) and RDNA4 (gfx12xx) expose WMMA matrix
/// cores. RDNA1 (gfx10.1/10.2) and GCN/CDNA (gfx9xx) do not (CDNA has MFMA).
pub fn gfx_matrix_info(gfx: &str) -> (bool, bool, &'static str, &'static str) {
    let g = gfx.trim().to_ascii_lowercase();
    let rest = g.strip_prefix("gfx").unwrap_or(&g);
    if rest.starts_with("11") || rest.starts_with("12") {
        (true, false, "wmma", "gfx11/gfx12 RDNA3/RDNA4 expose WMMA matrix cores")
    } else if rest.starts_with("103") {
        (true, false, "wmma", "gfx10.3 RDNA2 exposes WMMA matrix cores")
    } else if rest.starts_with("101") || rest.starts_with("102") || rest.starts_with("1034") || rest.starts_with("1035") {
        (false, false, "none", "RDNA1 / gfx10.3 low-end lacks WMMA")
    } else if rest.starts_with("90") || rest.starts_with("94") || rest.starts_with("95") {
        (false, true, "mfma", "CDNA gfx9xx exposes MFMA, not WMMA")
    } else {
        (false, false, "none", "no WMMA evidence for this GFX target")
    }
}

// ---------------------------------------------------------------------------
// HIP discovery + hipInfo probe
// ---------------------------------------------------------------------------

pub fn discover_hip_dirs(base_dir: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut add = |p: PathBuf| {
        if p.is_dir() && !dirs.iter().any(|d| d == &p) {
            dirs.push(p);
        }
    };
    if let Ok(p) = std::env::var("HIP_PATH") {
        add(PathBuf::from(p));
    }
    if let Ok(p) = std::env::var("ROCM_PATH") {
        add(PathBuf::from(p));
    }
    // Dependency install target first-class candidate.
    add(base_dir.join("rocm"));
    // Program Files\AMD\ROCm\<version>, newest first.
    let rocm_base = PathBuf::from(std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into())).join("AMD").join("ROCm");
    if let Ok(rd) = fs::read_dir(&rocm_base) {
        let mut vers: Vec<(u64, u64, PathBuf)> = rd
            .flatten()
            .filter(|e| e.path().is_dir())
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().to_string();
                let mut it = name.split('.');
                let maj = it.next()?.parse::<u64>().ok()?;
                let min = it.next().and_then(|m| m.parse::<u64>().ok()).unwrap_or(0);
                Some((maj, min, e.path()))
            })
            .collect();
        vers.sort_by(|a, b| (b.0, b.1).cmp(&(a.0, a.1)));
        for (_, _, p) in vers {
            add(p);
        }
    }
    dirs
}

// ---------------------------------------------------------------------------
// OS version + ROCm policy helpers
// ---------------------------------------------------------------------------

#[repr(C)]
struct RtlOsVersionInfoW {
    dw_os_version_info_size: u32,
    dw_major_version: u32,
    dw_minor_version: u32,
    dw_build_number: u32,
    dw_platform_id: u32,
    sz_csd_version: [u16; 128],
}

pub fn classify_windows_build(build: u32) -> (&'static str, bool, bool) {
    if build >= WIN11_MIN_BUILD {
        ("Windows 11", true, false)
    } else if build > 0 {
        ("Windows 10", false, true)
    } else {
        ("Windows", false, false)
    }
}

pub fn detect_os_version() -> OsVersionInfo {
    if !cfg!(windows) {
        return OsVersionInfo {
            family: "linux".into(),
            name: "Linux".into(),
            version: String::new(),
            build: 0,
            is_windows: false,
            is_win11: false,
            is_win10: false,
            display: format!("Linux ({})", std::env::consts::ARCH),
        };
    }
    let mut build = 0u32;
    let mut major = 0u32;
    let mut minor = 0u32;
    let mut csd = String::new();
    unsafe {
        let wname = wide("ntdll.dll");
        let ntdll = LoadLibraryW(wname.as_ptr());
        if !ntdll.is_null() {
            let sym = GetProcAddress(ntdll, b"RtlGetVersion\0".as_ptr() as *const i8);
            if !sym.is_null() {
                let f: extern "system" fn(*mut RtlOsVersionInfoW) -> i32 = std::mem::transmute(sym);
                let mut info: RtlOsVersionInfoW = std::mem::zeroed();
                info.dw_os_version_info_size = std::mem::size_of::<RtlOsVersionInfoW>() as u32;
                if f(&mut info) == 0 {
                    major = info.dw_major_version;
                    minor = info.dw_minor_version;
                    build = info.dw_build_number;
                    let end = info.sz_csd_version.iter().position(|&c| c == 0).unwrap_or(info.sz_csd_version.len());
                    csd = String::from_utf16_lossy(&info.sz_csd_version[..end]);
                }
            }
            FreeLibrary(ntdll);
        }
    }
    let (name, is_win11, is_win10) = classify_windows_build(build);
    let version = if !csd.is_empty() {
        csd
    } else if major != 0 {
        format!("{}.{}", major, minor)
    } else {
        String::new()
    };
    OsVersionInfo {
        family: "windows".into(),
        name: name.into(),
        version,
        build,
        is_windows: true,
        is_win11,
        is_win10,
        display: if build > 0 { format!("{} (build {})", name, build) } else { name.into() },
    }
}

pub fn windows_build_number() -> u32 {
    if cfg!(windows) { detect_os_version().build } else { 0 }
}

pub fn rocm_os_policy(os: &OsVersionInfo) -> RocmOsPolicy {
    if os.is_windows && !os.is_win11 {
        RocmOsPolicy {
            os_name: os.name.clone(),
            os_build: os.build,
            min_required: MIN_ROCM_VERSION.into(),
            max_available: WIN10_MAX_ROCM_VERSION.into(),
            max_source: "legacy HIP SDK 6.4.2 (Windows 10 & 11, system-provided)".into(),
            supports_10_2: false,
            note: format!(
                "ROCm 10.2.0 requires Windows 11 (build {}+); Windows 10 max available is HIP SDK {}",
                WIN11_MIN_BUILD, WIN10_MAX_ROCM_VERSION
            ),
        }
    } else {
        RocmOsPolicy {
            os_name: os.name.clone(),
            os_build: os.build,
            min_required: MIN_ROCM_VERSION.into(),
            max_available: MIN_ROCM_VERSION.into(),
            max_source: if os.is_windows {
                "TheRock 10.2.0 tarball (ghost-deps, Windows 11 25H2)".into()
            } else {
                "TheRock 10.2.0 tarball (ghost-deps, Linux multiarch)".into()
            },
            supports_10_2: true,
            note: format!("minimum required ROCm/HIP version is {}", MIN_ROCM_VERSION),
        }
    }
}

pub fn parse_version_tuple(v: &str) -> Option<(u64, u64, u64)> {
    let mut nums: Vec<u64> = Vec::new();
    let mut cur = String::new();
    for c in v.chars() {
        if c.is_ascii_digit() {
            cur.push(c);
        } else if !cur.is_empty() {
            if let Ok(n) = cur.parse::<u64>() { nums.push(n); }
            cur.clear();
            if nums.len() >= 3 { break; }
        }
    }
    if !cur.is_empty() && nums.len() < 3 {
        if let Ok(n) = cur.parse::<u64>() { nums.push(n); }
    }
    if nums.is_empty() {
        return None;
    }
    Some((nums[0], nums.get(1).copied().unwrap_or(0), nums.get(2).copied().unwrap_or(0)))
}

pub fn format_version3(v: (u64, u64, u64)) -> String {
    format!("{}.{}.{}", v.0, v.1, v.2)
}

pub fn rocm_version_meets_min(v: Option<&str>) -> bool {
    let Some(t) = v.and_then(parse_version_tuple) else { return false; };
    let min = parse_version_tuple(MIN_ROCM_VERSION).unwrap_or((10, 2, 0));
    t >= min
}

/// Map a HIP runtime version (e.g. "7.17.26434") to the ROCm marketing
/// version it shipped in. ROCm 10.x keeps HIP 7.x numbering internally:
/// HIP 7.17 = ROCm 10.2.0, HIP 7.16 = 10.1.0, HIP 7.15 = 10.0.0.
pub fn rocm_version_from_hip_version(hip: &str) -> Option<String> {
    let (maj, min, _) = parse_version_tuple(hip)?;
    let v = match (maj, min) {
        (7, 17) => "10.2.0".to_string(),
        (7, 16) => "10.1.0".to_string(),
        (7, 15) => "10.0.0".to_string(),
        (7, 14) => "7.14.0".to_string(),
        (7, 2) => "7.2.0".to_string(),
        (7, 1) => "7.1.0".to_string(),
        (6, m) => format!("6.{}.0", m),
        (5, m) => format!("5.{}.0", m),
        _ => return None,
    };
    Some(v)
}

fn read_hip_version_header(path: &Path) -> Option<(u64, u64)> {
    let text = fs::read_to_string(path).ok()?;
    let mut maj: Option<u64> = None;
    let mut min: Option<u64> = None;
    for line in text.lines() {
        let l = line.trim();
        let l = l.strip_prefix("#define").map(|s| s.trim()).unwrap_or(l);
        let mut it = l.split(|c: char| c.is_whitespace() || c == '=').filter(|s| !s.is_empty());
        let key = it.next()?;
        let val = it.next();
        let parse = |s: &str| s.trim().trim_end_matches(',').parse::<u64>().ok();
        if key == "HIP_VERSION_MAJOR" {
            maj = val.and_then(parse);
        } else if key == "HIP_VERSION_MINOR" {
            min = val.and_then(parse);
        }
    }
    match (maj, min) {
        (Some(a), Some(b)) => Some((a, b)),
        _ => None,
    }
}

/// Best-effort marketing ROCm version for an install root. Reads `.info/version`
/// (official ROCm installs), then HIP version metadata (`share/hip/version` or
/// `include/hip/hip_version.h`), then a numeric directory name (e.g. `10.2`).
pub fn rocm_version_from_dir(dir: &Path) -> Option<String> {
    if let Ok(s) = fs::read_to_string(dir.join(".info").join("version")) {
        if let Some(t) = parse_version_tuple(&s) {
            if t.0 >= 3 {
                return Some(format_version3(t));
            }
        }
    }
    for rel in ["share/hip/version", "include/hip/hip_version.h"] {
        if let Some((maj, min)) = read_hip_version_header(&dir.join(rel)) {
            if let Some(v) = rocm_version_from_hip_version(&format!("{}.{}", maj, min)) {
                return Some(v);
            }
        }
    }
    if let Some(name) = dir.file_name().and_then(|n| n.to_str()) {
        if name.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
            if let Some(t) = parse_version_tuple(name) {
                if t.0 >= 3 {
                    return Some(format_version3(t));
                }
            }
        }
    }
    None
}

/// Explicit list of what is missing compared to ROCm 10.2 / HIP 7.17.
pub fn rocm_missing_features(version: Option<&str>) -> Vec<String> {
    if rocm_version_meets_min(version) {
        return Vec::new();
    }
    let mut out = Vec::new();
    if version.is_none() {
        out.push("No usable HIP runtime (ROCm 10.2.0 required; Windows 10 max available is HIP SDK 6.4.2)".to_string());
    }
    out.push("HIP 7.17 stream-ordered mempool family (hipMallocAsync / hipFreeAsync / hipMemPool*) for capture-safe CUDA graph allocations".to_string());
    out.push("amdhip64_7.dll runtime ABI expected by ZLUDA 7-preview.25 (ROCm 6.x ships amdhip64_6.dll)".to_string());
    out.push("ROCm 10.2 per-GFX runtime packs for RDNA3.5 (gfx1150/gfx1151/gfx1152/gfx1153) and RDNA4 (gfx1200/gfx1201)".to_string());
    out.push("ROCm 10.2 library versions (rocBLAS 5.8, hipBLASLt 1.5, rocFFT 1.0.41, hipRAND 3.4, MIOpen 3.6.2, HIP 7.17)".to_string());
    out
}

fn find_amdhip_dll(hip_root: &Path) -> Option<PathBuf> {
    let bin = hip_root.join("bin");
    let mut best: Option<PathBuf> = None;
    if let Ok(rd) = fs::read_dir(&bin) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().to_lowercase();
            if n.starts_with("amdhip64") && n.ends_with(".dll") {
                if best.is_none() {
                    best = Some(e.path());
                }
            }
        }
    }
    if best.is_none() {
        // TheRock layouts may place binaries in lib/ or bin/x64.
        for sub in ["lib", "bin/x64", "bin/amd64"] {
            let d = hip_root.join(sub);
            if let Ok(rd) = fs::read_dir(&d) {
                for e in rd.flatten() {
                    let n = e.file_name().to_string_lossy().to_lowercase();
                    if n.starts_with("amdhip64") && n.ends_with(".dll") {
                        return Some(e.path());
                    }
                }
            }
        }
    }
    best
}

fn find_hip_info(hip_root: &Path) -> Option<PathBuf> {
    for rel in ["bin/hipInfo.exe", "hipInfo.exe", "bin/hipInfo"] {
        let p = hip_root.join(rel);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

struct HipInfoResult {
    gfx: Option<String>,
    name: Option<String>,
    version: Option<String>,
}

fn run_hip_info(exe: &Path) -> Option<HipInfoResult> {
    let out = run_bounded(&exe.to_string_lossy(), &[], Duration::from_secs(8)).ok()?;
    if out.timed_out || !out.status_ok {
        return None;
    }
    let mut res = HipInfoResult { gfx: None, name: None, version: None };
    for line in out.stdout.lines() {
        let l = line.trim();
        if res.gfx.is_none() {
            if let Some(rest) = l.strip_prefix("gcnArchName:") {
                let v = rest.trim();
                let g = v.split(':').next().unwrap_or("").trim().to_ascii_lowercase();
                if g.starts_with("gfx") {
                    res.gfx = Some(g);
                }
            }
        }
        if res.name.is_none() {
            if let Some(rest) = l.strip_prefix("Name:") {
                let v = rest.trim();
                if !v.is_empty() {
                    res.name = Some(v.to_string());
                }
            }
        }
        if res.version.is_none() {
            if let Some(rest) = l.strip_prefix("HIP Version:") {
                let v = rest.trim();
                if !v.is_empty() {
                    res.version = Some(v.to_string());
                }
            }
        }
    }
    Some(res)
}

// ---------------------------------------------------------------------------
// Vulkan probe (dynamic vulkan-1.dll, no dependency on the Ghost layer)
// ---------------------------------------------------------------------------

#[repr(C)]
struct MemoryStatusEx {
    dw_length: u32,
    dw_memory_load: u32,
    ull_total_phys: u64,
    ull_avail_phys: u64,
    ull_total_page_file: u64,
    ull_avail_page_file: u64,
    ull_total_virtual: u64,
    ull_avail_virtual: u64,
    ull_avail_extended_virtual: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VkMemoryTypeRaw {
    property_flags: u32,
    heap_index: u32,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VkMemoryHeapRaw {
    size: u64,
    flags: u32,
}
#[repr(C)]
struct VkPhysicalDeviceMemoryPropertiesRaw {
    memory_type_count: u32,
    memory_types: [VkMemoryTypeRaw; 32],
    memory_heap_count: u32,
    memory_heaps: [VkMemoryHeapRaw; 16],
}

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryW(name: *const u16) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const i8) -> *mut c_void;
    fn FreeLibrary(module: *mut c_void) -> i32;
    fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
}

fn probe_system_memory() -> (u64, u64, u64, u64) {
    unsafe {
        let mut ms: MemoryStatusEx = std::mem::zeroed();
        ms.dw_length = std::mem::size_of::<MemoryStatusEx>() as u32;
        if GlobalMemoryStatusEx(&mut ms) != 0 {
            (ms.ull_total_phys, ms.ull_avail_phys, ms.ull_total_page_file, ms.ull_avail_page_file)
        } else {
            (0, 0, 0, 0)
        }
    }
}

/// Heuristic for APU / UMA adapters (Strix Halo, Strix Point, Phoenix, etc.).
pub fn name_is_integrated_apu(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    if l.contains("rx ") || l.contains("pro w") || l.contains("instinct") {
        return false;
    }
    const PATTERNS: &[&str] = &[
        "8050s", "8060s", "880m", "890m", "860m", "840m", "780m", "760m", "740m", "880s", "890s",
        "radeon(tm) graphics", "radeon graphics", "ryzen ai", "strix", "halo", "phoenix",
        "hawk point", "krackan", "fire range", "800m", "800s",
    ];
    PATTERNS.iter().any(|p| l.contains(p))
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[repr(C)]
struct VkApplicationInfo {
    s_type: u32,
    p_next: *const c_void,
    p_application_name: *const i8,
    application_version: u32,
    p_engine_name: *const i8,
    engine_version: u32,
    api_version: u32,
}
#[repr(C)]
struct VkInstanceCreateInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: u32,
    p_application_info: *const VkApplicationInfo,
    enabled_layer_count: u32,
    pp_enabled_layer_names: *const *const i8,
    enabled_extension_count: u32,
    pp_enabled_extension_names: *const *const i8,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct VkExtensionProperties {
    extension_name: [i8; 256],
    spec_version: u32,
}
#[repr(C, align(8))]
struct PropBuf([u8; 1024]);

#[repr(C)]
struct VkPhysicalDeviceProperties2Head {
    s_type: u32,
    pad: u32,
    p_next: *mut c_void,
    props: [u8; 1024],
}

/// VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DESCRIPTOR_INDEXING_PROPERTIES (core 1.2)
/// Same layout as the layer's static_assert'ed 112-byte struct.
#[repr(C)]
struct VkDescriptorIndexingProps {
    s_type: u32,
    pad: u32,
    p_next: *mut c_void,
    max_update_after_bind_descriptors_in_all_pools: u32,
    nonuniform_flags: [u32; 7],
    max_per_stage_uab_samplers: u32,
    max_per_stage_uab_uniform_buffers: u32,
    max_per_stage_uab_storage_buffers: u32,
    max_per_stage_uab_sampled_images: u32,
    max_per_stage_uab_storage_images: u32,
    max_per_stage_uab_input_attachments: u32,
    max_per_stage_uab_resources: u32,
    max_set_uab_samplers: u32,
    max_set_uab_uniform_buffers: u32,
    max_set_uab_uniform_buffers_dynamic: u32,
    max_set_uab_storage_buffers: u32,
    max_set_uab_storage_buffers_dynamic: u32,
    max_set_uab_sampled_images: u32,
    max_set_uab_storage_images: u32,
    max_set_uab_input_attachments: u32,
}

const VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2: u32 = 1000059001;
const VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DESCRIPTOR_INDEXING_PROPERTIES: u32 = 1000161002;
const UAB_SENTINEL_THRESHOLD: u32 = 0x1000_0000;

type FnCreateInstance = unsafe extern "system" fn(*const VkInstanceCreateInfo, *const c_void, *mut *mut c_void) -> i32;
type FnDestroyInstance = unsafe extern "system" fn(*mut c_void, *const c_void);
type FnEnumPhysicalDevices = unsafe extern "system" fn(*mut c_void, *mut u32, *mut *mut c_void) -> i32;
type FnGetProperties = unsafe extern "system" fn(*mut c_void, *mut c_void) -> ();
type FnGetProperties2 = unsafe extern "system" fn(*mut c_void, *mut c_void) -> ();
type FnGetMemoryProperties = unsafe extern "system" fn(*mut c_void, *mut VkPhysicalDeviceMemoryPropertiesRaw) -> ();
type FnEnumDeviceExtensions = unsafe extern "system" fn(*mut c_void, *const i8, *mut u32, *mut VkExtensionProperties) -> i32;

unsafe fn load_fn(module: *mut c_void, name: &str) -> Option<*mut c_void> {
    let c = std::ffi::CString::new(name).ok()?;
    let p = GetProcAddress(module, c.as_ptr());
    if p.is_null() { None } else { Some(p) }
}

fn cstr_to_string(buf: &[i8]) -> String {
    let bytes: Vec<u8> = buf.iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
    String::from_utf8_lossy(&bytes).trim().to_string()
}

fn decode_vk_version(v: u32) -> String {
    format!("{}.{}.{}", (v >> 22) & 0x7f, (v >> 12) & 0x3ff, v & 0xfff)
}

unsafe fn read_device_props2(
    dev: *mut c_void,
    props2: Option<FnGetProperties2>,
    props: FnGetProperties,
) -> (PropBuf, bool) {
    if let Some(f2) = props2 {
        let mut p2 = VkPhysicalDeviceProperties2Head {
            s_type: VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2,
            pad: 0,
            p_next: std::ptr::null_mut(),
            props: [0u8; 1024],
        };
        f2(dev, &mut p2 as *mut _ as *mut c_void);
        let vendor = u32::from_le_bytes([p2.props[8], p2.props[9], p2.props[10], p2.props[11]]);
        let api = u32::from_le_bytes([p2.props[0], p2.props[1], p2.props[2], p2.props[3]]);
        if vendor != 0 && api != 0 {
            return (PropBuf(p2.props), true);
        }
    }
    let mut buf = PropBuf([0u8; 1024]);
    props(dev, buf.0.as_mut_ptr() as *mut c_void);
    (buf, false)
}

/// Turn probed update-after-bind limits into the dynamic `GHOST_VK_DESC_MAX`
/// the layer should enforce. AMDVLK reports UINT32_MAX (sentinel) and nrend
/// overflows on it; NVIDIA reports finite caps. Instead of hardcoding 1048576
/// for every card, sentinel drivers get a bounded cap derived from VRAM
/// (VRAM / 16 KiB, clamped to [65536, 1048576]); the proven RX 7800 XT 16 GiB
/// card yields 1048576 exactly.
pub fn derive_desc_max(vram_bytes: u64, uab_max: Option<u32>, sentinel: bool, properties2_ok: bool) -> (Option<u32>, String) {
    if let Some(v) = uab_max {
        if sentinel {
            // 65536 descriptors per GiB of nominal VRAM, capped at the proven
            // 1048576 ceiling. A 16 GiB RX 7800 XT yields 1048576 exactly.
            let gib = (vram_bytes as f64 / 1073741824.0).round() as u64;
            let derived = if gib == 0 { 1_048_576 } else { gib.saturating_mul(65_536).clamp(65_536, 1_048_576) };
            let cap = derived as u32;
            return (
                Some(cap),
                format!("driver UAB limits are unbounded sentinel ({v:#x}); bounded dynamically to {cap} (round(VRAM GiB) x 65536, capped at 1048576)"),
            );
        }
        if v > 0 {
            return (Some(v), format!("driver-reported finite update-after-bind limit max={v}"));
        }
    }
    if properties2_ok {
        (None, "driver reports no unbounded update-after-bind limit; descriptor clamp not required".into())
    } else {
        (Some(1_048_576), "Vulkan properties2 unavailable; conservative fallback cap 1048576".into())
    }
}

pub fn probe_vulkan(issues: &mut Vec<String>) -> VulkanCapability {
    let mut cap = VulkanCapability { loader: "vulkan-1.dll".into(), ..Default::default() };
    unsafe {
        let exe_dir = std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.to_path_buf()));
        let mut candidates: Vec<String> = vec!["vulkan-1.dll".to_string()];
        if let Some(dir) = exe_dir {
            candidates.push(dir.join("vulkan-1.dll").to_string_lossy().to_string());
        }
        let mut module = std::ptr::null_mut();
        for cand in &candidates {
            let w = wide(cand);
            module = LoadLibraryW(w.as_ptr());
            if !module.is_null() {
                cap.loader = cand.clone();
                break;
            }
        }
        if module.is_null() {
            cap.error = Some("vulkan-1.dll not loadable".into());
            issues.push("Vulkan loader (vulkan-1.dll) not found".into());
            return cap;
        }
        let p_create = load_fn(module, "vkCreateInstance");
        let p_destroy = load_fn(module, "vkDestroyInstance");
        let p_enum = load_fn(module, "vkEnumeratePhysicalDevices");
        let p_props = load_fn(module, "vkGetPhysicalDeviceProperties");
        let p_props2 = load_fn(module, "vkGetPhysicalDeviceProperties2")
            .or_else(|| load_fn(module, "vkGetPhysicalDeviceProperties2KHR"));
        let p_exts = load_fn(module, "vkEnumerateDeviceExtensionProperties");
        let p_memprops = load_fn(module, "vkGetPhysicalDeviceMemoryProperties");
        let (Some(p_create), Some(p_destroy), Some(p_enum), Some(p_props), Some(p_exts)) = (p_create, p_destroy, p_enum, p_props, p_exts) else {
            cap.error = Some("Vulkan entry points missing".into());
            issues.push("Vulkan loader lacks required 1.0 entry points".into());
            FreeLibrary(module);
            return cap;
        };
        let f_create: FnCreateInstance = std::mem::transmute(p_create);
        let f_destroy: FnDestroyInstance = std::mem::transmute(p_destroy);
        let f_enum: FnEnumPhysicalDevices = std::mem::transmute(p_enum);
        let f_props: FnGetProperties = std::mem::transmute(p_props);
        let f_props2: Option<FnGetProperties2> = p_props2.map(|p| std::mem::transmute(p));
        let f_exts: FnEnumDeviceExtensions = std::mem::transmute(p_exts);
        let f_memprops: Option<FnGetMemoryProperties> = p_memprops.map(|p| std::mem::transmute(p));

        let app_name = b"Ghost\0";
        let engine_name = b"Ghost\0";
        let app = VkApplicationInfo {
            s_type: 0,
            p_next: std::ptr::null(),
            p_application_name: app_name.as_ptr() as *const i8,
            application_version: 1,
            p_engine_name: engine_name.as_ptr() as *const i8,
            engine_version: 1,
            api_version: (1 << 22) | (3 << 12),
        };
        let ici = VkInstanceCreateInfo {
            s_type: 1,
            p_next: std::ptr::null(),
            flags: 0,
            p_application_info: &app,
            enabled_layer_count: 0,
            pp_enabled_layer_names: std::ptr::null(),
            enabled_extension_count: 0,
            pp_enabled_extension_names: std::ptr::null(),
        };
        let mut instance: *mut c_void = std::ptr::null_mut();
        let rc = f_create(&ici, std::ptr::null(), &mut instance);
        if rc != 0 || instance.is_null() {
            cap.error = Some(format!("vkCreateInstance rc={rc}"));
            issues.push(format!("Vulkan instance creation failed (VK_RESULT {rc})"));
            FreeLibrary(module);
            return cap;
        }
        let mut count: u32 = 0;
        let rc = f_enum(instance, &mut count, std::ptr::null_mut());
        if rc != 0 || count == 0 {
            cap.error = Some(format!("vkEnumeratePhysicalDevices rc={rc} count={count}"));
            issues.push("Vulkan reported no physical devices".into());
            f_destroy(instance, std::ptr::null());
            FreeLibrary(module);
            return cap;
        }
        let mut devices: Vec<*mut c_void> = vec![std::ptr::null_mut(); count as usize];
        let rc = f_enum(instance, &mut count, devices.as_mut_ptr());
        if rc != 0 || count == 0 {
            cap.error = Some(format!("vkEnumeratePhysicalDevices(fill) rc={rc}"));
            f_destroy(instance, std::ptr::null());
            FreeLibrary(module);
            return cap;
        }
        devices.truncate(count as usize);
        cap.device_count = count;
        cap.available = true;

        // Pick the AMD adapter (vendor 0x1002) if present, else the first.
        let mut chosen: Option<*mut c_void> = None;
        for dev in &devices {
            let (buf, _p2) = read_device_props2(*dev, f_props2, f_props);
            let vendor = u32::from_le_bytes([buf.0[8], buf.0[9], buf.0[10], buf.0[11]]);
            if vendor == 0x1002 {
                chosen = Some(*dev);
                break;
            }
            if chosen.is_none() {
                chosen = Some(*dev);
            }
        }
        if let Some(dev) = chosen {
            let (buf, p2_ok) = read_device_props2(dev, f_props2, f_props);
            cap.properties2_ok = p2_ok;
            // maxBoundDescriptorSets is at offset 360 in the real AMDVLK answer
            // (verified against vulkaninfo: 32); offsets 344/352 are the two
            // VkDeviceSize limits (bufferImageGranularity, sparseAddressSpaceSize).
            let mut plain = PropBuf([0u8; 1024]);
            f_props(dev, plain.0.as_mut_ptr() as *mut c_void);
            let mb = u32::from_le_bytes([plain.0[360], plain.0[361], plain.0[362], plain.0[363]]);
            if mb > 0 {
                cap.max_bound_descriptor_sets = Some(mb);
            }
            // Query update-after-bind descriptor limits through a properties2 pNext chain.
            if let Some(f2) = f_props2 {
                let mut dip = VkDescriptorIndexingProps {
                    s_type: VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DESCRIPTOR_INDEXING_PROPERTIES,
                    pad: 0,
                    p_next: std::ptr::null_mut(),
                    max_update_after_bind_descriptors_in_all_pools: 0,
                    nonuniform_flags: [0; 7],
                    max_per_stage_uab_samplers: 0,
                    max_per_stage_uab_uniform_buffers: 0,
                    max_per_stage_uab_storage_buffers: 0,
                    max_per_stage_uab_sampled_images: 0,
                    max_per_stage_uab_storage_images: 0,
                    max_per_stage_uab_input_attachments: 0,
                    max_per_stage_uab_resources: 0,
                    max_set_uab_samplers: 0,
                    max_set_uab_uniform_buffers: 0,
                    max_set_uab_uniform_buffers_dynamic: 0,
                    max_set_uab_storage_buffers: 0,
                    max_set_uab_storage_buffers_dynamic: 0,
                    max_set_uab_sampled_images: 0,
                    max_set_uab_storage_images: 0,
                    max_set_uab_input_attachments: 0,
                };
                let mut p2 = VkPhysicalDeviceProperties2Head {
                    s_type: VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2,
                    pad: 0,
                    p_next: &mut dip as *mut VkDescriptorIndexingProps as *mut c_void,
                    props: [0u8; 1024],
                };
                f2(dev, &mut p2 as *mut _ as *mut c_void);
                let limits = [
                    dip.max_update_after_bind_descriptors_in_all_pools,
                    dip.max_per_stage_uab_samplers,
                    dip.max_per_stage_uab_uniform_buffers,
                    dip.max_per_stage_uab_storage_buffers,
                    dip.max_per_stage_uab_sampled_images,
                    dip.max_per_stage_uab_storage_images,
                    dip.max_per_stage_uab_input_attachments,
                    dip.max_per_stage_uab_resources,
                    dip.max_set_uab_samplers,
                    dip.max_set_uab_uniform_buffers,
                    dip.max_set_uab_uniform_buffers_dynamic,
                    dip.max_set_uab_storage_buffers,
                    dip.max_set_uab_storage_buffers_dynamic,
                    dip.max_set_uab_sampled_images,
                    dip.max_set_uab_storage_images,
                    dip.max_set_uab_input_attachments,
                ];
                let mx = limits.iter().copied().max().unwrap_or(0);
                if mx > 0 {
                    cap.uab_max = Some(mx);
                    cap.uab_sentinel = mx >= UAB_SENTINEL_THRESHOLD;
                }
            }
            let api = u32::from_le_bytes([buf.0[0], buf.0[1], buf.0[2], buf.0[3]]);
            let drv = u32::from_le_bytes([buf.0[4], buf.0[5], buf.0[6], buf.0[7]]);
            cap.api_version = Some(decode_vk_version(api));
            cap.driver_version_hex = Some(format!("0x{drv:08x}"));
            cap.vendor_id = Some(u32::from_le_bytes([buf.0[8], buf.0[9], buf.0[10], buf.0[11]]));
            cap.device_id = Some(u32::from_le_bytes([buf.0[12], buf.0[13], buf.0[14], buf.0[15]]));
            let dtype = u32::from_le_bytes([buf.0[16], buf.0[17], buf.0[18], buf.0[19]]);
            cap.device_type = Some(match dtype {
                1 => "integrated_gpu",
                2 => "discrete_gpu",
                3 => "virtual_gpu",
                4 => "cpu",
                _ => "other",
            }.to_string());
            let mut nb = [0i8; 256];
            for i in 0..256 { nb[i] = buf.0[20 + i] as i8; }
            cap.device_name = Some(cstr_to_string(&nb));

            // Physical memory heaps (UMA detection + auto VRAM budget).
            let mut heap_total_dl = 0u64;
            if let Some(fmp) = f_memprops {
                let mut mp: VkPhysicalDeviceMemoryPropertiesRaw = std::mem::zeroed();
                fmp(dev, &mut mp);
                let hc = (mp.memory_heap_count as usize).min(16);
                for i in 0..hc {
                    let h = mp.memory_heaps[i];
                    let dl = (h.flags & 1) != 0; // VK_MEMORY_HEAP_DEVICE_LOCAL_BIT
                    cap.memory_heaps.push(MemoryHeapInfo { size_bytes: h.size, device_local: dl });
                    if dl && h.size > heap_total_dl {
                        heap_total_dl = h.size;
                    }
                }
            }
            if heap_total_dl > 0 {
                cap.device_local_heap_bytes = Some(heap_total_dl);
            }

            // Device extensions
            let mut ecount: u32 = 0;
            let rc = f_exts(dev, std::ptr::null(), &mut ecount, std::ptr::null_mut());
            if rc == 0 && ecount > 0 {
                let mut exts: Vec<VkExtensionProperties> = vec![VkExtensionProperties { extension_name: [0; 256], spec_version: 0 }; ecount as usize];
                let rc = f_exts(dev, std::ptr::null(), &mut ecount, exts.as_mut_ptr());
                if rc == 0 {
                    exts.truncate(ecount as usize);
                    for e in &exts {
                        let name = cstr_to_string(&e.extension_name);
                        if !name.is_empty() {
                            cap.extensions.push(name);
                        }
                    }
                }
            }
            cap.extensions.sort();
            let has = |n: &str| cap.extensions.iter().any(|e| e == n);
            cap.ray_tracing = has("VK_KHR_acceleration_structure")
                && has("VK_KHR_ray_tracing_pipeline")
                && has("VK_KHR_deferred_host_operations");
            cap.ray_query = has("VK_KHR_acceleration_structure") && has("VK_KHR_ray_query");
            cap.cooperative_matrix = has("VK_KHR_cooperative_matrix") || has("VK_NV_cooperative_matrix");
            cap.descriptor_indexing = has("VK_EXT_descriptor_indexing");
            cap.cluster_as = has("VK_NV_cluster_acceleration_structure") || has("VK_NV_partitioned_acceleration_structure");
            cap.multi_level_as = has("VK_AMDX_multi_level_acceleration_structure");
        }
        f_destroy(instance, std::ptr::null());
        FreeLibrary(module);
    }
    cap
}

fn probe_hip(paths: &ProbePaths, issues: &mut Vec<String>) -> (HipCapability, Option<HipInfoResult>) {
    let mut cap = HipCapability { detail: "no HIP runtime found".into(), ..Default::default() };
    let dirs = discover_hip_dirs(&paths.base);
    let ghost_rocm = paths.base.join("rocm");
    let active_override = std::env::var("GHOST_ROCM_ACTIVE_VERSION").ok().filter(|s| !s.trim().is_empty());
    struct HipEntry {
        dir: PathBuf,
        dll: Option<PathBuf>,
        info: Option<PathBuf>,
        version: Option<String>,
        is_ghost: bool,
    }
    let mut entries: Vec<HipEntry> = Vec::new();
    for dir in &dirs {
        let dll = find_amdhip_dll(dir);
        let info = find_hip_info(dir);
        if dll.is_none() && info.is_none() {
            continue;
        }
        let norm = |p: &Path| p.to_string_lossy().trim_end_matches(|c| c == '\\' || c == '/').to_ascii_lowercase();
        let is_ghost = norm(dir) == norm(&ghost_rocm);
        let mut version = rocm_version_from_dir(dir);
        if is_ghost && version.is_none() {
            version = active_override.clone();
        }
        entries.push(HipEntry { dir: dir.clone(), dll, info, version, is_ghost });
    }

    // Active runtime selection: prefer a runtime meeting the ROCm 10.2 minimum.
    // 1. HIP_PATH/ROCM_PATH pointing at a >= 10.2 install (explicit override)
    // 2. highest system-installed ROCm >= 10.2 (Program Files scan, even when
    //    the user never added it to PATH)
    // 3. .ghost/rocm fetched runtime >= 10.2
    // 4. first discovered runtime (below minimum / unknown) so we can warn.
    let min_ok = |v: &Option<String>| v.as_deref().map(|s| rocm_version_meets_min(Some(s))).unwrap_or(false);
    let env_roots: Vec<String> = ["HIP_PATH", "ROCM_PATH"].iter().filter_map(|k| std::env::var(k).ok()).map(|s| s.trim_end_matches(|c| c == '\\' || c == '/').to_ascii_lowercase()).collect();
    let is_env_dir = |p: &Path| {
        let s = p.to_string_lossy().trim_end_matches(|c| c == '\\' || c == '/').to_ascii_lowercase();
        env_roots.iter().any(|r| r == &s)
    };
    let mut selected: Option<&HipEntry> = None;
    if let Some(e) = entries.iter().find(|e| e.dll.is_some() && min_ok(&e.version) && is_env_dir(&e.dir)) {
        selected = Some(e);
    }
    if selected.is_none() {
        let mut best: Option<((u64, u64, u64), &HipEntry)> = None;
        for e in entries.iter().filter(|e| !e.is_ghost && e.dll.is_some() && min_ok(&e.version)) {
            if let Some(t) = e.version.as_deref().and_then(parse_version_tuple) {
                if best.as_ref().map_or(true, |(bt, _)| t > *bt) {
                    best = Some((t, e));
                }
            }
        }
        selected = best.map(|(_, e)| e);
    }
    if selected.is_none() {
        if let Some(e) = entries.iter().find(|e| e.is_ghost && e.dll.is_some() && min_ok(&e.version)) {
            selected = Some(e);
        }
    }
    if selected.is_none() {
        selected = entries.iter().find(|e| e.dll.is_some());
    }

    let mut hip_info_exe: Option<PathBuf> = None;
    if let Some(e) = selected {
        cap.found = true;
        cap.hip_path = Some(e.dir.to_string_lossy().to_string());
        cap.runtime_dll = e.dll.as_ref().map(|d| d.to_string_lossy().to_string());
        cap.rocm_version = e.version.clone();
        cap.rocm_source = Some(if e.is_ghost { "ghost-deps".into() } else { "system".into() });
        cap.detail = if e.is_ghost {
            "HIP runtime present (.ghost/rocm fetched)".into()
        } else {
            "HIP runtime present (system)".into()
        };
        if let Some(exe) = e.info.clone() {
            cap.hip_info = Some(exe.to_string_lossy().to_string());
            hip_info_exe = Some(exe);
        }
    } else if let Some(e) = entries.iter().find(|e| e.info.is_some()) {
        cap.hip_path = Some(e.dir.to_string_lossy().to_string());
        cap.detail = "hipInfo present but amdhip64*.dll not found".into();
        if let Some(exe) = e.info.clone() {
            cap.hip_info = Some(exe.to_string_lossy().to_string());
            hip_info_exe = Some(exe);
        }
    }

    // Highest system-installed ROCm version (outside .ghost/rocm) drives the
    // dependency decision: below 10.2 => ghost-deps fetches ROCm 10.2.
    let mut best_sys: Option<((u64, u64, u64), String, PathBuf)> = None;
    for e in &entries {
        if e.is_ghost || e.dll.is_none() {
            continue;
        }
        if let Some(v) = &e.version {
            if let Some(t) = parse_version_tuple(v) {
                if best_sys.as_ref().map_or(true, |(bt, _, _)| t > *bt) {
                    best_sys = Some((t, v.clone(), e.dir.clone()));
                }
            }
        }
    }
    if let Some((_, v, p)) = best_sys {
        cap.system_rocm_version = Some(v);
        cap.system_hip_path = Some(p.to_string_lossy().to_string());
    }

    // Tiny bundled ghost-deps probe: runs standalone on consumer Adrenalin
    // drivers via System32 amdhip64_7.dll and is NOT a HIP runtime root, so
    // `cap.found` stays false and full rocm-core is still pulled when needed.
    if hip_info_exe.is_none() {
        let bundled_dir = paths.base.join("hipinfo");
        if let Some(exe) = find_hip_info(&bundled_dir) {
            cap.hip_info = Some(exe.to_string_lossy().to_string());
            if cap.hip_path.is_none() {
                cap.hip_path = Some(bundled_dir.to_string_lossy().to_string());
                cap.detail = "bundled hipInfo probe (driver amdhip64*.dll)".into();
            }
            hip_info_exe = Some(exe);
        }
    }
    if let Some(exe) = hip_info_exe {
        let hi = run_hip_info(&exe);
        if let Some(h) = &hi {
            cap.version = h.version.clone();
            if cap.rocm_version.is_none() {
                if let Some(hv) = &h.version {
                    cap.rocm_version = rocm_version_from_hip_version(hv);
                }
            }
        }
        return (cap, hi);
    }
    if !cap.found {
        issues.push("HIP runtime not detected (no amdhip64*.dll in HIP_PATH / ROCm install / .ghost/rocm)".into());
    }
    (cap, None)
}

// ---------------------------------------------------------------------------
// Component probing
// ---------------------------------------------------------------------------

fn file_present(p: &Path) -> bool {
    fs::metadata(p).map(|m| m.is_file() && m.len() > 0).unwrap_or(false)
}

fn dir_present(p: &Path) -> bool {
    p.is_dir()
}

/// Standard Windows install roots resolved from the environment (never a
/// developer workspace path). `ProgramFiles(x86)` is used only as the OS
/// default when the variable is absent.
pub fn program_files_x86() -> PathBuf {
    PathBuf::from(std::env::var("ProgramFiles(x86)").unwrap_or_else(|_| r"C:\Program Files (x86)".into()))
}

pub fn program_files() -> PathBuf {
    PathBuf::from(std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into()))
}

pub fn vswhere_path() -> PathBuf {
    program_files_x86().join("Microsoft Visual Studio").join("Installer").join("vswhere.exe")
}

/// Locate an existing Visual Studio installation root by scanning Program
/// Files editions (fallback when vswhere is unavailable or returns nothing).
pub fn fallback_vs_installation() -> Option<PathBuf> {
    for pf in [program_files(), program_files_x86()] {
        for year in ["2022", "2019", "2017"] {
            for edition in ["BuildTools", "Community", "Professional", "Enterprise", "Preview", "Express"] {
                let root = pf.join("Microsoft Visual Studio").join(year).join(edition);
                if root.join("VC").join("Auxiliary").join("Build").join("vcvars64.bat").is_file() {
                    return Some(root);
                }
            }
        }
    }
    None
}

/// `%ProgramFiles%\NVIDIA Corporation\NVSMI` resolved from the environment.
pub fn nvidia_nvsmi_dir() -> PathBuf {
    program_files().join("NVIDIA Corporation").join("NVSMI")
}

pub fn discover_vcvars() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("GHOST_VS_VCVARS") {
        let pb = PathBuf::from(p);
        if pb.is_file() { return Some(pb); }
    }
    if let Ok(vc) = std::env::var("VCINSTALLDIR") {
        let pb = PathBuf::from(vc).join("Auxiliary").join("Build").join("vcvars64.bat");
        if pb.is_file() { return Some(pb); }
    }
    // vswhere.exe is the supported dynamic discovery mechanism.
    let vswhere = vswhere_path();
    if vswhere.is_file() {
        if let Ok(out) = run_bounded(
            &vswhere.to_string_lossy(),
            &["-latest", "-products", "*", "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "installationPath"],
            Duration::from_secs(8),
        ) {
            if out.status_ok {
                let inst = out.stdout.trim();
                if !inst.is_empty() {
                    let mut cands = Vec::new();
                    for year in ["2022", "2019", "2017"] {
                        cands.push(PathBuf::from(inst).join("VC").join("Auxiliary").join("Build").join("vcvars64.bat"));
                        let _ = year;
                    }
                    for c in cands {
                        if c.is_file() { return Some(c); }
                    }
                }
            }
        }
    }
    // Well-known fallbacks across editions/years.
    fallback_vs_installation().map(|r| r.join("VC").join("Auxiliary").join("Build").join("vcvars64.bat"))
}

fn probe_components(paths: &ProbePaths, vulkan: &VulkanCapability, hip: &HipCapability) -> Vec<ComponentCapability> {
    let mut comps = Vec::new();
    let mut push = |name: &str, ok: bool, required: bool, path: Option<&Path>, detail: &str| {
        comps.push(ComponentCapability {
            name: name.to_string(),
            status: if ok { "ok".into() } else if required { "missing".into() } else { "optional".into() },
            required,
            path: path.map(|p| p.to_string_lossy().to_string()),
            detail: if ok { detail.to_string() } else if required { format!("missing: {detail}") } else { format!("not installed (optional): {detail}") },
        });
    };

    let nvcuda = paths.zluda.join("nvcuda.dll");
    let zexe = paths.zluda.join("zluda.exe");
    push("zluda", file_present(&nvcuda) && file_present(&zexe), true, Some(&paths.zluda), "CUDA translation runtime");
    push("hip", hip.found, true, hip.hip_path.as_deref().map(Path::new), "amdhip64 runtime");
    push("vulkan", vulkan.available, true, Some(Path::new(&vulkan.loader)), &format!("Vulkan {} / {}", vulkan.api_version.as_deref().unwrap_or("?"), vulkan.device_name.as_deref().unwrap_or("no device")));

    let opti = paths.nvngx.join("OptiScaler.dll");
    let rr = paths.nvngx.join("OpenNrRrRuntime.dll");
    push("optiscaler-opennr", file_present(&opti) && file_present(&rr), false, Some(&paths.nvngx), "OptiScaler/OpenNR NGX core");
    let opennr = paths.nvngx.join("opennr-rr");
    push("opennr-rr", opennr.is_dir() && (opennr.join("nvngx_dlssd.dll").is_file() || opennr.join("shaders").is_dir()), false, Some(&opennr), "OpenNR ray reconstruction runtime/kernels");
    let lmxxf = paths.nvngx.join("lmxxf-modules");
    let lmxxf12 = paths.nvngx.join("lmxxf-modules-gfx1200");
    push("lmxxf-modules", lmxxf.is_dir() || lmxxf12.is_dir(), false, Some(&paths.nvngx), "lmxxf neural-rendering modules");

    let oidn = paths.zluda.join("oidn").join("LibOpenImageDenoise.dll");
    push("oidn", file_present(&oidn), false, Some(&paths.zluda.join("oidn")), "GPU Open Image Denoise backend");
    let slang = paths.slang.join("slang-glslang.dll");
    push("slang-glslang", file_present(&slang), false, Some(&paths.slang), "GLSL -> SPIR-V compiler");
    let hipify = paths.hipify.join("hipify-perl");
    push("hipify", file_present(&hipify), false, Some(&paths.hipify), "HIPIFY converter");
    let perl = ["perl/bin/perl.exe", "bin/perl.exe", "perl.exe"].iter().map(|r| paths.perl.join(r)).find(|p| file_present(p));
    push("perl", perl.is_some(), false, perl.as_deref(), "portable Perl runtime");

    // NVRTC is never bundled in Ghost: it is fetched on demand from upstream
    // PyPI into .ghost/nvrtc by ghost-deps, or supplied by the app/user.
    let nvrtc_override = std::env::var("GHOST_NVRTC_REAL").ok().map(PathBuf::from).filter(|p| p.is_file());
    let nvrtc_fetched_path = paths.nvrtc.join("nvrtc64_112_0.real.dll");
    let nvrtc_fetched = file_present(&nvrtc_fetched_path);
    let nvrtc_tee_file = file_present(&paths.nvrtc_build.join("nvrtc64_112_0.dll"));
    let nvrtc_ok = nvrtc_override.is_some() || nvrtc_fetched || nvrtc_tee_file;
    let nvrtc_detail = if nvrtc_override.is_some() {
        "host NVRTC override present (GHOST_NVRTC_REAL)"
    } else if nvrtc_fetched && nvrtc_tee_file {
        "fetched on demand from upstream PyPI (.ghost/nvrtc); tee shim built, not bundled"
    } else if nvrtc_fetched {
        "fetched on demand from upstream PyPI (.ghost/nvrtc); tee build pending"
    } else if nvrtc_tee_file {
        "tee shim built; waits for host NVRTC or ghost-deps fetch"
    } else {
        "not bundled; fetched on demand from upstream PyPI when MSVC is available"
    };
    push("nvrtc", nvrtc_ok, false, nvrtc_override.as_deref().or(if nvrtc_fetched { Some(nvrtc_fetched_path.as_path()) } else { Some(&paths.nvrtc_build) }), nvrtc_detail);

    let vcvars = discover_vcvars();
    push("build-tools", vcvars.is_some(), true, vcvars.as_deref(), "MSVC Build Tools (vcvars64.bat) for embedded payloads");
    let python_ok = Command::new("python").arg("--version").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status().map(|s| s.success()).unwrap_or(false);
    push("python", python_ok, false, None, "system Python 3 (NVML helper build)");
    comps
}

// ---------------------------------------------------------------------------
// Feature gates
// ---------------------------------------------------------------------------

fn build_features(gpus: &[GpuCapability], vulkan: &VulkanCapability, components: &[ComponentCapability], hip: &HipCapability) -> Vec<FeatureCapability> {
    let primary = gpus.first();
    let comp_ok = |n: &str| components.iter().any(|c| c.name == n && c.status == "ok");
    let mut f = Vec::new();
    let vk_rt = vulkan.available && (vulkan.ray_tracing || vulkan.ray_query);
    let rocm_ver = hip.rocm_version.as_deref();
    let rocm_ok = rocm_version_meets_min(rocm_ver);
    let rocm_label = rocm_ver.unwrap_or("not detected");
    f.push(FeatureCapability {
        name: "rocm_10_2".into(),
        enabled: rocm_ok,
        reason: if rocm_ok {
            format!("active ROCm/HIP {} meets minimum {}", rocm_label, MIN_ROCM_VERSION)
        } else if hip.found || hip.rocm_version.is_some() {
            format!("disabled: active ROCm/HIP {} is below required minimum {}", rocm_label, MIN_ROCM_VERSION)
        } else {
            format!("disabled: no usable HIP runtime (ROCm {} required; Windows 10 max available is HIP SDK {})", MIN_ROCM_VERSION, WIN10_MAX_ROCM_VERSION)
        },
    });
    f.push(FeatureCapability {
        name: "hip_mempool_async".into(),
        enabled: rocm_ok,
        reason: if rocm_ok {
            "HIP 7.17 mempool family (hipMallocAsync/hipFreeAsync/hipMemPool*) available; capture-safe CUDA graph allocation".into()
        } else {
            format!("disabled: requires ROCm {} / HIP 7.17 (active: {})", MIN_ROCM_VERSION, rocm_label)
        },
    });
    f.push(FeatureCapability {
        name: "vulkan_rt".into(),
        enabled: vk_rt,
        reason: if vk_rt {
            format!("Vulkan {} on {} exposes {}", vulkan.api_version.as_deref().unwrap_or("?"), vulkan.device_name.as_deref().unwrap_or("?"), if vulkan.ray_tracing { "VK_KHR_ray_tracing_pipeline + VK_KHR_acceleration_structure" } else { "VK_KHR_ray_query + VK_KHR_acceleration_structure" })
        } else {
            format!("Vulkan RT extensions not exposed ({})", vulkan.error.as_deref().unwrap_or("device lacks VK_KHR_acceleration_structure / ray pipeline"))
        },
    });
    let wmma = primary.map(|g| g.wmma).unwrap_or(false);
    let matrix = primary.map(|g| g.matrix_cores.as_str()).unwrap_or("none");
    let rr = vk_rt && wmma && rocm_ok;
    f.push(FeatureCapability {
        name: "ray_reconstruction".into(),
        enabled: rr,
        reason: if rr {
            format!("DLSS-RR/OpenRR gate: Vulkan RT + WMMA + ROCm {} ({})", rocm_label, primary.map(|g| g.gfx_target.as_deref().unwrap_or("unknown")).unwrap_or("?"))
        } else if !rocm_ok {
            format!("disabled: ROCm/HIP {} is below required {} (OpenRR-RR needs the 10.2 runtime)", rocm_label, MIN_ROCM_VERSION)
        } else if !vk_rt {
            "disabled: Vulkan ray tracing extensions missing".into()
        } else {
            format!("disabled: no WMMA matrix cores detected (primary matrix cores: {matrix}; requires gfx10.3 / gfx11xx / gfx12xx)")
        },
    });
    let opti = comp_ok("optiscaler-opennr") && rocm_ok;
    f.push(FeatureCapability {
        name: "ngx_optiscaler".into(),
        enabled: opti,
        reason: if opti {
            "OptiScaler/OpenNR core present".into()
        } else if comp_ok("optiscaler-opennr") {
            format!("disabled: ROCm/HIP {} is below required {}", rocm_label, MIN_ROCM_VERSION)
        } else {
            "optional component not installed".into()
        },
    });
    let openrr_kernels = comp_ok("opennr-rr") && rocm_ok;
    f.push(FeatureCapability {
        name: "openrr_kernels".into(),
        enabled: openrr_kernels,
        reason: if openrr_kernels {
            "OpenNR-RR runtime/kernels present".into()
        } else if comp_ok("opennr-rr") {
            format!("disabled: ROCm/HIP {} is below required {}", rocm_label, MIN_ROCM_VERSION)
        } else {
            "optional kernels not installed; FSR-RR/spatial fallback remains".into()
        },
    });
    let nvrtc_host = std::env::var("GHOST_NVRTC_REAL").map(|p| Path::new(&p).is_file()).unwrap_or(false);
    let nvrtc_present = nvrtc_host || comp_ok("nvrtc");
    f.push(FeatureCapability {
        name: "nvrtc_tee".into(),
        enabled: nvrtc_present,
        reason: if nvrtc_present { "NVRTC resolved (override or upstream-PyPI fetch); tee wraps real compiler; never bundled".into() } else { "NVRTC not fetched yet and no host compiler; fetched on demand, never bundled".into() },
    });
    let cluster = vulkan.available && (vulkan.cluster_as || vulkan.multi_level_as);
    f.push(FeatureCapability {
        name: "rtx_mega_geometry".into(),
        enabled: cluster,
        reason: if cluster { "Vulkan cluster ASD extension present".into() } else { "disabled: adapter exposes neither VK_NV_cluster/partitioned acceleration structures nor VK_AMDX_multi_level_acceleration_structure".into() },
    });
    let hip_cuda = comp_ok("hip") && comp_ok("zluda") && rocm_ok;
    f.push(FeatureCapability {
        name: "hip_cuda".into(),
        enabled: hip_cuda,
        reason: if hip_cuda {
            format!("HIP {} runtime + ZLUDA payload present", rocm_label)
        } else if comp_ok("hip") && comp_ok("zluda") {
            format!("disabled: active ROCm/HIP {} is below required {} (legacy path unsupported and may break)", rocm_label, MIN_ROCM_VERSION)
        } else {
            "requires HIP runtime (ROCm 10.2.0) and ZLUDA payload".into()
        },
    });
    f.push(FeatureCapability {
        name: "oidn_denoise".into(),
        enabled: comp_ok("oidn"),
        reason: if comp_ok("oidn") { "OIDN payload present".into() } else { "OIDN missing; spatial fallback only".into() },
    });
    f
}

// ---------------------------------------------------------------------------
// Top-level probe
// ---------------------------------------------------------------------------

pub fn probe_capabilities(paths: &ProbePaths) -> CapabilityReport {
    let mut issues: Vec<String> = Vec::new();
    let mut vulkan = probe_vulkan(&mut issues);
    let (hip, hip_info) = probe_hip(paths, &mut issues);

    let mut gpus = probe_gpus_ps(&mut issues);
    if gpus.is_empty() {
        if let (Some(name), Some(dev_id), Some(vendor)) = (vulkan.device_name.clone(), vulkan.device_id, vulkan.vendor_id) {
            if vendor == 0x1002 {
                issues.push(format!("GPU probe fell back to Vulkan device {} (PCI 0x{dev_id:04x})", name));
                gpus.push(GpuCapability {
                    name,
                    driver_version: vulkan.driver_version_hex.clone().unwrap_or_default(),
                    gfx_source: "vulkan".into(),
                    ..Default::default()
                });
            }
        }
    }

    // GFX target + matrix info for every GPU. hipInfo is authoritative when it
    // reported a GFX target; we attribute it to the primary adapter.
    for (idx, gpu) in gpus.iter_mut().enumerate() {
        let mut gfx: Option<String> = None;
        let mut src = "unknown";
        if idx == 0 {
            if let Some(h) = &hip_info {
                if let Some(g) = &h.gfx {
                    gfx = Some(g.clone());
                    src = "hipInfo";
                }
                if gpu.name.is_empty() {
                    if let Some(n) = &h.name {
                        gpu.name = n.clone();
                    }
                }
            }
        }
        if gfx.is_none() {
            if let Some(g) = gfx_from_name(&gpu.name) {
                gfx = Some(g.to_string());
                src = "name-map";
            }
        }
        gpu.gfx_source = src.to_string();
        gpu.hip_info_name = if idx == 0 { hip_info.as_ref().and_then(|h| h.name.clone()) } else { None };
        if let Some(g) = gfx {
            let (wmma, mfma, cores, evidence) = gfx_matrix_info(&g);
            if src == "hipInfo" && vulkan.cooperative_matrix {
                gpu.matrix_evidence = format!("{evidence}; VK_KHR_cooperative_matrix also exposed");
            } else {
                gpu.matrix_evidence = evidence.to_string();
            }
            gpu.gfx_family = gfx_family(&g);
            gpu.gfx_short_family = gfx_short_family(&g);
            gpu.wmma = wmma;
            gpu.mfma = mfma;
            gpu.matrix_cores = cores.to_string();
            gpu.gfx_target = Some(g);
        } else {
            gpu.matrix_cores = "unknown".into();
            gpu.matrix_evidence = "GFX target unknown (no hipInfo, name not in fallback table)".into();
            if !gpu.name.is_empty() {
                issues.push(format!("GFX target not identified for '{}' (matrix/WMMA feature gates conservative)", gpu.name));
            }
        }
        gpu.integrated = name_is_integrated_apu(&gpu.name);
        gpu.series = series_from_name(&gpu.name);
        let prof = compat_profile_for(Some(gpu));
        gpu.hsa_override_gfx = prof.hsa_override_gfx;
        gpu.spoof_persona = prof.spoof_base;
        gpu.sdma = prof.sdma;
    }

    // UMA / integrated classification: name heuristics plus Vulkan device type.
    let vulkan_integrated = vulkan.device_type.as_deref() == Some("integrated_gpu");
    if gpus.len() == 1 && vulkan_integrated {
        gpus[0].integrated = true;
    }
    for g in gpus.iter_mut() {
        g.uma = g.integrated;
    }
    // Prefer a discrete adapter as primary when both a dGPU and an iGPU exist.
    gpus.sort_by(|a, b| (a.integrated, std::cmp::Reverse(a.vram_bytes)).cmp(&(b.integrated, std::cmp::Reverse(b.vram_bytes))));

    // System RAM + UMA/VRAM auto budgets (dynamic, no fixed 16 GiB assumption).
    let (total_ram, avail_ram, total_pf, avail_pf) = probe_system_memory();
    let primary_gpu_opt = gpus.first().cloned();
    let dedicated_vram = primary_gpu_opt.as_ref().map(|g| g.vram_bytes).unwrap_or(0);
    let vulkan_heap = vulkan.device_local_heap_bytes;
    let gib = 1_073_741_824u64;
    let gpu_uma = primary_gpu_opt.as_ref().map(|g| g.integrated).unwrap_or(false) || (gpus.is_empty() && vulkan_integrated);
    let uma_reason = if gpu_uma {
        if primary_gpu_opt.as_ref().map(|g| g.integrated).unwrap_or(false) && name_is_integrated_apu(primary_gpu_opt.as_ref().map(|g| g.name.as_str()).unwrap_or("")) {
            "adapter name classified as AMD APU/iGPU (UMA shares system RAM)".to_string()
        } else if vulkan_integrated {
            "Vulkan deviceType=integrated_gpu (UMA shares system RAM)".to_string()
        } else {
            "integrated/UMA adapter".to_string()
        }
    } else {
        "discrete adapter (own VRAM)".to_string()
    };
    let mut auto_vram: u64 = 0;
    let mut auto_reserved: u64 = 0;
    let auto_source;
    if gpu_uma {
        let total = if total_ram > 0 { total_ram } else { dedicated_vram };
        if total > 0 {
            let total_gib = total / gib;
            auto_vram = ((total_gib / 2).max(2)) * gib;
            auto_vram = auto_vram.min(total);
            auto_reserved = (std::cmp::max(4, total_gib / 4)) * gib;
            if auto_reserved > total.saturating_sub(auto_vram) {
                auto_reserved = total.saturating_sub(auto_vram);
            }
            auto_source = format!(
                "UMA auto: half of {:.1} GiB system RAM = {:.1} GiB VRAM budget, {:.1} GiB reserved for CPU/OS",
                total as f64 / gib as f64, auto_vram as f64 / gib as f64, auto_reserved as f64 / gib as f64
            );
        } else if let Some(h) = vulkan_heap {
            auto_vram = h;
            auto_source = "UMA detected but system RAM probe unavailable; using Vulkan device-local heap".to_string();
        } else {
            auto_source = "UMA detected but no RAM/heap size could be probed".to_string();
        }
    } else if dedicated_vram > 0 {
        auto_vram = dedicated_vram;
        auto_source = format!("dedicated VRAM from GPU probe ({:.1} GiB)", dedicated_vram as f64 / gib as f64);
    } else if let Some(h) = vulkan_heap {
        auto_vram = h;
        auto_source = format!("Vulkan device-local heap ({:.1} GiB)", h as f64 / gib as f64);
    } else {
        auto_source = "no dedicated VRAM or heap size probed (stubs will query HIP dynamically)".to_string();
    }
    let memory = MemoryCapability {
        total_ram_bytes: total_ram,
        available_ram_bytes: avail_ram,
        total_page_file_bytes: total_pf,
        available_page_file_bytes: avail_pf,
        dedicated_vram_bytes: dedicated_vram,
        vulkan_device_local_heap_bytes: vulkan_heap,
        vulkan_heaps: vulkan.memory_heaps.clone(),
        uma: gpu_uma,
        uma_reason,
        gpu_is_integrated: primary_gpu_opt.as_ref().map(|g| g.integrated).unwrap_or(false),
        auto_vram_bytes: auto_vram,
        auto_reserved_ram_bytes: auto_reserved,
        auto_source,
    };

    // Dynamic VK_DESC_MAX: replace the old hardcoded 1048576 with a value
    // derived from the probed Vulkan descriptor limits and adapter VRAM.
    let vram = gpus.first().map(|g| g.vram_bytes).unwrap_or(0);
    let (desc_max, desc_src) = derive_desc_max(vram, vulkan.uab_max, vulkan.uab_sentinel, vulkan.properties2_ok);
    vulkan.desc_max_recommended = desc_max;
    vulkan.desc_max_source = desc_src;

    let components = probe_components(paths, &vulkan, &hip);
    let features = build_features(&gpus, &vulkan, &components, &hip);
    let primary_gpu = gpus.first().cloned();
    if !components.iter().any(|c| c.name == "vulkan" && c.status == "ok") {
        issues.push("Vulkan device unavailable: RTX/Vulkan renderer cannot start until an AMD Vulkan driver is installed".into());
    }

    let os_info = detect_os_version();
    CapabilityReport {
        generated_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        os: if os_info.display.is_empty() { format!("{} {}", std::env::consts::OS, std::env::consts::ARCH) } else { format!("{} {}", os_info.display, std::env::consts::ARCH) },
        os_info,
        arch: std::env::consts::ARCH.to_string(),
        platform: if cfg!(windows) { "windows".into() } else { "linux".into() },
        gpus,
        primary_gpu,
        memory,
        vulkan,
        hip,
        components,
        features,
        issues,
    }
}

/// Write `<base>/cache/capabilities.json` only if the content changed.
pub fn persist_report(paths: &ProbePaths, report: &CapabilityReport) -> Option<PathBuf> {
    let cache = paths.base.join("cache");
    let _ = fs::create_dir_all(&cache);
    let path = cache.join("capabilities.json");
    let json = serde_json::to_string_pretty(report).ok()?;
    if let Ok(old) = fs::read_to_string(&path) {
        // generated_at changes every run; compare everything else.
        if let (Ok(a), Ok(b)) = (serde_json::from_str::<serde_json::Value>(&old), serde_json::from_str::<serde_json::Value>(&json)) {
            let mut a2 = a;
            let mut b2 = b;
            if let Some(o) = a2.as_object_mut() { o.remove("generated_at"); }
            if let Some(o) = b2.as_object_mut() { o.remove("generated_at"); }
            if a2 == b2 {
                return Some(path);
            }
        }
    }
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    fs::write(&tmp, json.as_bytes()).ok()?;
    if fs::rename(&tmp, &path).is_err() {
        let _ = fs::remove_file(&path);
        fs::rename(&tmp, &path).ok()?;
    }
    Some(path)
}

pub fn format_report(report: &CapabilityReport) -> String {
    let mut s = String::new();
    s.push_str(&format!("Ghost capability report ({})\n", report.generated_at));
    s.push_str(&format!("OS: {}   Platform: {}\n", report.os, report.platform));
    if report.os_info.is_windows {
        let policy = rocm_os_policy(&report.os_info);
        s.push_str(&format!(
            "ROCm policy: min {} | max available for {}: {} ({})\n",
            policy.min_required, policy.os_name, policy.max_available, policy.max_source
        ));
    }
    s.push_str("\n== GPU ==\n");
    if report.gpus.is_empty() {
        s.push_str("  (no AMD GPU detected)\n");
    }
    for g in &report.gpus {
        s.push_str(&format!(
            "  {}  VRAM {:.1} GB  driver {} ({})\n    GFX: {} (source: {})  family: {}  series: {}\n    matrix: {} (wmma={}, mfma={})  evidence: {}\n    HSA override: {}  persona: {}  SDMA: {}\n",
            if g.name.is_empty() { "(unnamed)" } else { &g.name },
            g.vram_bytes as f64 / 1073741824.0,
            if g.driver_version.is_empty() { "?" } else { &g.driver_version },
            if g.driver_date.is_empty() { "?" } else { &g.driver_date },
            g.gfx_target.as_deref().unwrap_or("unknown"),
            g.gfx_source,
            g.gfx_family.as_deref().unwrap_or("-"),
            g.series,
            g.matrix_cores,
            g.wmma,
            g.mfma,
            g.matrix_evidence,
            g.hsa_override_gfx,
            g.spoof_persona,
            g.sdma
        ));
    }
    s.push_str("\n== Vulkan ==\n");
    if report.vulkan.available {
        s.push_str(&format!(
            "  available on {} ({}), devices={}\n  device: {}  vendor=0x{:04x} device=0x{:04x} type={}\n  API {}  driver {}\n  ray_tracing={} ray_query={} cooperative_matrix={} descriptor_indexing={} cluster_as={} multi_level_as={}\n  maxBoundDescriptorSets={}  UAB max={} (sentinel={})\n  VK_DESC_MAX recommended: {:?}  [{}]\n  extensions ({}): {}\n",
            report.vulkan.loader,
            report.vulkan.api_version.as_deref().unwrap_or("?"),
            report.vulkan.device_count,
            report.vulkan.device_name.as_deref().unwrap_or("?"),
            report.vulkan.vendor_id.unwrap_or(0),
            report.vulkan.device_id.unwrap_or(0),
            report.vulkan.device_type.as_deref().unwrap_or("?"),
            report.vulkan.api_version.as_deref().unwrap_or("?"),
            report.vulkan.driver_version_hex.as_deref().unwrap_or("?"),
            report.vulkan.ray_tracing,
            report.vulkan.ray_query,
            report.vulkan.cooperative_matrix,
            report.vulkan.descriptor_indexing,
            report.vulkan.cluster_as,
            report.vulkan.multi_level_as,
            report.vulkan.max_bound_descriptor_sets.map(|v| v.to_string()).unwrap_or_else(|| "?".into()),
            report.vulkan.uab_max.map(|v| v.to_string()).unwrap_or_else(|| "?".into()),
            report.vulkan.uab_sentinel,
            report.vulkan.desc_max_recommended,
            report.vulkan.desc_max_source,
            report.vulkan.extensions.len(),
            report.vulkan.extensions.join(", ")
        ));
    } else {
        s.push_str(&format!("  unavailable: {}\n", report.vulkan.error.as_deref().unwrap_or("unknown")));
    }
    s.push_str("\n== Memory ==\n");
    s.push_str(&format!(
        "  system RAM: {:.1} GiB total, {:.1} GiB available\n  dedicated VRAM: {:.2} GiB   Vulkan device-local heap: {}\n  integrated GPU: {}   UMA: {} ({})\n  auto VRAM budget: {:.2} GiB   auto reserved RAM: {:.2} GiB\n  source: {}\n",
        report.memory.total_ram_bytes as f64 / 1073741824.0,
        report.memory.available_ram_bytes as f64 / 1073741824.0,
        report.memory.dedicated_vram_bytes as f64 / 1073741824.0,
        report.memory.vulkan_device_local_heap_bytes.map(|v| format!("{:.2} GiB", v as f64 / 1073741824.0)).unwrap_or_else(|| "-".into()),
        report.memory.gpu_is_integrated,
        report.memory.uma,
        report.memory.uma_reason,
        report.memory.auto_vram_bytes as f64 / 1073741824.0,
        report.memory.auto_reserved_ram_bytes as f64 / 1073741824.0,
        report.memory.auto_source
    ));
    s.push_str("\n== HIP ==\n");
    s.push_str(&format!(
        "  found={} path={} runtime={} version={}\n  {}\n",
        report.hip.found,
        report.hip.hip_path.as_deref().unwrap_or("-"),
        report.hip.runtime_dll.as_deref().unwrap_or("-"),
        report.hip.version.as_deref().unwrap_or("?"),
        report.hip.detail
    ));
    s.push_str("\n== Components ==\n");
    for c in &report.components {
        s.push_str(&format!("  [{:<8}] {:<20} {}/{}  {}\n", c.status, c.name, if c.required { "required" } else { "optional" }, "", c.detail));
    }
    s.push_str("\n== Features ==\n");
    for f in &report.features {
        s.push_str(&format!("  [{}] {}: {}\n", if f.enabled { " OK " } else { "OFF " }, f.name, f.reason));
    }
    if !report.issues.is_empty() {
        s.push_str("\n== Probe issues ==\n");
        for i in &report.issues {
            s.push_str(&format!("  - {}\n", i));
        }
    }
    s
}

pub fn report_to_json(report: &CapabilityReport) -> String {
    serde_json::to_string_pretty(report).unwrap_or_else(|_| "{}".to_string())
}

pub fn gfx_of(report: &CapabilityReport) -> Option<&str> {
    report.primary_gpu.as_ref().and_then(|g| g.gfx_target.as_deref())
}

pub fn feature_enabled(report: &CapabilityReport, name: &str) -> bool {
    report.features.iter().any(|f| f.name == name && f.enabled)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_number_and_series() {
        assert_eq!(amd_model_number("AMD Radeon RX 7800 XT"), Some(7800));
        assert_eq!(amd_model_number("AMD Radeon RX 7900 XTX"), Some(7900));
        assert_eq!(amd_model_number("AMD Radeon RX 6800 XT"), Some(6800));
        assert_eq!(amd_model_number("AMD Radeon RX 6500 XT"), Some(6500));
        assert_eq!(amd_model_number("AMD Radeon RX 5700 XT"), Some(5700));
        assert_eq!(amd_model_number("AMD Radeon RX 9060 XT"), Some(9060));
        assert_eq!(series_from_name("AMD Radeon RX 7800 XT"), "7000");
        assert_eq!(series_from_name("AMD Radeon RX 6800 XT"), "6000");
        assert_eq!(series_from_name("AMD Radeon RX 5700 XT"), "5000");
        assert_eq!(series_from_name("AMD Radeon RX 9070 XT"), "9000");
    }

    #[test]
    fn gfx_fallback_name_mapping() {
        assert_eq!(gfx_from_name("AMD Radeon RX 7800 XT"), Some("gfx1101"));
        assert_eq!(gfx_from_name("AMD Radeon RX 7900 XTX"), Some("gfx1100"));
        assert_eq!(gfx_from_name("AMD Radeon RX 7600"), Some("gfx1102"));
        assert_eq!(gfx_from_name("AMD Radeon RX 6800 XT"), Some("gfx1030"));
        assert_eq!(gfx_from_name("AMD Radeon RX 6700 XT"), Some("gfx1031"));
        assert_eq!(gfx_from_name("AMD Radeon RX 6600"), Some("gfx1032"));
        assert_eq!(gfx_from_name("AMD Radeon RX 6500 XT"), Some("gfx1034"));
        assert_eq!(gfx_from_name("AMD Radeon RX 5700 XT"), Some("gfx1010"));
        assert_eq!(gfx_from_name("AMD Radeon RX 9060 XT"), Some("gfx1200"));
        assert_eq!(gfx_from_name("AMD Radeon RX 9070 XT"), Some("gfx1201"));
        assert_eq!(gfx_from_name("AMD Radeon RX 9070"), Some("gfx1200"));
        assert_eq!(gfx_from_name("AMD Instinct MI210"), Some("gfx90a"));
    }

    #[test]
    fn wmma_matrix_gating() {
        let (w, m, c, _) = gfx_matrix_info("gfx1101");
        assert!(w && !m && c == "wmma");
        let (w, m, c, _) = gfx_matrix_info("gfx1201");
        assert!(w && !m && c == "wmma");
        let (w, m, c, _) = gfx_matrix_info("gfx1030");
        assert!(w && !m && c == "wmma");
        let (w, m, c, _) = gfx_matrix_info("gfx1010");
        assert!(!w && !m && c == "none");
        let (w, m, c, _) = gfx_matrix_info("gfx90a");
        assert!(!w && m && c == "mfma");
    }

    #[test]
    fn rocm_version_and_os_policy() {
        assert!(rocm_version_meets_min(Some("10.2.0")));
        assert!(rocm_version_meets_min(Some("10.2")));
        assert!(!rocm_version_meets_min(Some("10.1.0")));
        assert!(!rocm_version_meets_min(Some("7.2.0")));
        assert!(!rocm_version_meets_min(Some("6.4.2")));
        assert!(!rocm_version_meets_min(None));
        assert_eq!(rocm_version_from_hip_version("7.17.26434"), Some("10.2.0".into()));
        assert_eq!(rocm_version_from_hip_version("7.16.1"), Some("10.1.0".into()));
        assert_eq!(rocm_version_from_hip_version("6.4.43484"), Some("6.4.0".into()));
        assert_eq!(classify_windows_build(19045), ("Windows 10", false, true));
        assert_eq!(classify_windows_build(22631), ("Windows 11", true, false));
        let win10 = OsVersionInfo {
            name: "Windows 10".into(), build: 19045, is_windows: true, is_win10: true, ..Default::default()
        };
        let p10 = rocm_os_policy(&win10);
        assert!(!p10.supports_10_2);
        assert_eq!(p10.max_available, "6.4.2");
        assert_eq!(p10.min_required, "10.2.0");
        let win11 = OsVersionInfo {
            name: "Windows 11".into(), build: 26100, is_windows: true, is_win11: true, ..Default::default()
        };
        let p11 = rocm_os_policy(&win11);
        assert!(p11.supports_10_2);
        assert_eq!(p11.max_available, "10.2.0");
        assert!(rocm_missing_features(Some("6.4.2")).iter().any(|s| s.contains("mempool")));
        assert!(rocm_missing_features(Some("10.2.0")).is_empty());
    }

    #[test]
    fn rocm_version_from_dir_metadata() {
        let root = std::env::temp_dir().join(format!("ghost_rocm_ver_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join(".info")).unwrap();
        fs::write(root.join(".info").join("version"), "10.2.0\n").unwrap();
        assert_eq!(rocm_version_from_dir(&root).as_deref(), Some("10.2.0"));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("include").join("hip")).unwrap();
        fs::write(
            root.join("include").join("hip").join("hip_version.h"),
            "#define HIP_VERSION_MAJOR 7\n#define HIP_VERSION_MINOR 17\n#define HIP_VERSION_PATCH 26434\n",
        ).unwrap();
        assert_eq!(rocm_version_from_dir(&root).as_deref(), Some("10.2.0"));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("share").join("hip")).unwrap();
        fs::write(root.join("share").join("hip").join("version"), "HIP_VERSION_MAJOR=6\nHIP_VERSION_MINOR=4\n").unwrap();
        assert_eq!(rocm_version_from_dir(&root).as_deref(), Some("6.4.0"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn compat_profile_preserves_7800xt() {
        let g = GpuCapability { name: "AMD Radeon RX 7800 XT".into(), series: "7000".into(), ..Default::default() };
        let p = compat_profile_for(Some(&g));
        assert_eq!(p.hsa_override_gfx, "11.0.0");
        assert_eq!(p.sdma, "1");
        let g6 = GpuCapability { name: "AMD Radeon RX 6800 XT".into(), series: "6000".into(), ..Default::default() };
        assert_eq!(compat_profile_for(Some(&g6)).hsa_override_gfx, "10.3.0");
        assert_eq!(compat_profile_for(None).hsa_override_gfx, "11.0.0");
    }

    #[test]
    fn feature_gate_requires_rt_and_wmma_for_rr() {
        let gpu_w = GpuCapability { gfx_target: Some("gfx1101".into()), wmma: true, matrix_cores: "wmma".into(), ..Default::default() };
        let gpu_no = GpuCapability { gfx_target: Some("gfx1010".into()), wmma: false, matrix_cores: "none".into(), ..Default::default() };
        let vk_rt = VulkanCapability { available: true, ray_tracing: true, device_name: Some("AMD Radeon RX 7800 XT".into()), api_version: Some("1.4.0".into()), ..Default::default() };
        let comps = vec![ComponentCapability { name: "vulkan".into(), status: "ok".into(), required: true, ..Default::default() }];
        let hip_ok = HipCapability { found: true, rocm_version: Some("10.2.0".into()), ..Default::default() };
        let hip_old = HipCapability { found: true, rocm_version: Some("6.4.2".into()), ..Default::default() };
        let f = build_features(&[gpu_w.clone()], &vk_rt, &comps, &hip_ok);
        assert!(f.iter().any(|x| x.name == "ray_reconstruction" && x.enabled));
        let f = build_features(&[gpu_w.clone()], &vk_rt, &comps, &hip_old);
        assert!(f.iter().any(|x| x.name == "ray_reconstruction" && !x.enabled));
        assert!(f.iter().any(|x| x.name == "rocm_10_2" && !x.enabled));
        assert!(f.iter().any(|x| x.name == "hip_mempool_async" && !x.enabled));
        assert!(f.iter().any(|x| x.name == "hip_cuda" && !x.enabled));
        let f = build_features(&[gpu_no], &vk_rt, &comps, &hip_ok);
        assert!(f.iter().any(|x| x.name == "ray_reconstruction" && !x.enabled));
        let vk_no = VulkanCapability { available: true, ray_tracing: false, ray_query: false, ..Default::default() };
        let f = build_features(&[gpu_w], &vk_no, &comps, &hip_ok);
        assert!(f.iter().any(|x| x.name == "ray_reconstruction" && !x.enabled));
        assert!(f.iter().any(|x| x.name == "vulkan_rt" && !x.enabled));
    }

    #[test]
    fn dynamic_desc_max_derivation() {
        // AMDVLK-style sentinel on a 16 GiB RX 7800 XT yields the proven 1048576.
        let (v, src) = derive_desc_max(17_179_869_184, Some(u32::MAX), true, true);
        assert_eq!(v, Some(1_048_576));
        assert!(src.contains("sentinel"));
        // Smaller VRAM cards scale down but never below 65536.
        let (v, _) = derive_desc_max(8 * 1024 * 1024 * 1024, Some(u32::MAX), true, true);
        assert_eq!(v, Some(524_288));
        let (v, _) = derive_desc_max(0, Some(u32::MAX), true, true);
        assert_eq!(v, Some(1_048_576));
        // Finite driver-reported cap is used directly.
        let (v, _) = derive_desc_max(16 * 1024 * 1024 * 1024, Some(1_048_576), false, true);
        assert_eq!(v, Some(1_048_576));
        // No UAB limits on a properties2-capable driver: clamp not required.
        let (v, _) = derive_desc_max(16 * 1024 * 1024 * 1024, None, false, true);
        assert_eq!(v, None);
        // properties2 unavailable: conservative fallback.
        let (v, _) = derive_desc_max(16 * 1024 * 1024 * 1024, None, false, false);
        assert_eq!(v, Some(1_048_576));
        // Layout sanity for the probed descriptor-indexing struct.
        assert_eq!(std::mem::size_of::<VkDescriptorIndexingProps>(), 112);
    }

    #[test]
    #[ignore]
    fn probe_real_machine_smoke() {
        // Read-only probe against the local dev .ghost tree; run explicitly:
        // cargo test --release probe_real_machine_smoke -- --ignored --nocapture
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target").join("release").join(".ghost");
        let paths = ProbePaths {
            spoof: base.join("nv_spoof"),
            zluda: base.join("zluda"),
            nvngx: base.join("nvngx"),
            slang: base.join("slang"),
            hipify: base.join("hipify"),
            perl: base.join("perl"),
            nvrtc: base.join("nvrtc"),
            nvrtc_build: base.join("nvrtc_build"),
            base: base.clone(),
        };
        let r = probe_capabilities(&paths);
        println!("{}", format_report(&r));
        assert!(r.vulkan.available, "vulkan probe failed: {:?}", r.vulkan.error);
        assert!(r.primary_gpu.is_some(), "no GPU detected");
        assert!(r.primary_gpu.as_ref().and_then(|g| g.gfx_target.as_deref()).is_some(), "no GFX target identified");
        assert!(r.vulkan.uab_max.is_some(), "no UAB descriptor limits probed");
        assert!(r.vulkan.desc_max_recommended.is_some(), "no VK_DESC_MAX recommendation");
    }

    #[test]
    fn apu_name_detection() {
        assert!(name_is_integrated_apu("AMD Radeon(TM) 8060S Graphics"));
        assert!(name_is_integrated_apu("AMD Radeon(TM) 890M Graphics"));
        assert!(name_is_integrated_apu("AMD Radeon 780M Graphics"));
        assert!(name_is_integrated_apu("AMD Radeon(TM) Graphics"));
        assert!(!name_is_integrated_apu("AMD Radeon RX 7800 XT"));
        assert!(!name_is_integrated_apu("AMD Radeon PRO W7900"));
        assert!(!name_is_integrated_apu("AMD Instinct MI210"));
        assert_eq!(gfx_from_name("AMD Radeon(TM) 8060S Graphics"), Some("gfx1151"));
        assert_eq!(gfx_from_name("AMD Radeon(TM) 890M Graphics"), Some("gfx1150"));
        assert_eq!(gfx_from_name("AMD Radeon 780M Graphics"), Some("gfx1103"));
    }

    #[test]
    fn format_report_smoke() {
        let r = CapabilityReport {
            os: "windows x86_64".into(), platform: "windows".into(),
            primary_gpu: Some(GpuCapability { name: "AMD Radeon RX 7800 XT".into(), gfx_target: Some("gfx1101".into()), gfx_source: "name-map".into(), matrix_cores: "wmma".into(), wmma: true, ..Default::default() }),
            gpus: vec![GpuCapability { name: "AMD Radeon RX 7800 XT".into(), gfx_target: Some("gfx1101".into()), gfx_source: "name-map".into(), matrix_cores: "wmma".into(), wmma: true, ..Default::default() }],
            ..Default::default()
        };
        let t = format_report(&r);
        assert!(t.contains("RX 7800 XT"));
        assert!(t.contains("gfx1101"));
    }
}
