<div align="center">

# Project Ghost

**Beta v2 — v10.9.0 — Windows x64**

[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue.svg)](LICENSE)
[![CI](https://github.com/Void-Compute/AMD-Ghost-Enviroment/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Void-Compute/AMD-Ghost-Enviroment/actions/workflows/ci.yml)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0078D4.svg)]()
[![Language](https://img.shields.io/badge/Language-Rust-DEA584.svg)]()
[![Stars](https://img.shields.io/github/stars/Void-Compute/AMD-Ghost-Enviroment?style=flat&color=yellow)](https://github.com/Void-Compute/AMD-Ghost-Enviroment)
[![Discord](https://img.shields.io/badge/Discord-Join-5865F2.svg)](https://discord.gg/HvUPDhJQns)

**Interoperability middleware for NVIDIA-first AI and rendering software on AMD RDNA hardware — cross-vendor API/ABI translation across CUDA, OptiX, Vulkan RT, NGX/DLSS, and Win32 interop.**

**Windows 10/11 x64 only. There is no Linux or macOS build yet.**

[Join the Discord](https://discord.gg/HvUPDhJQns) ·
[Documentation](https://github.com/Void-Compute/Technical-Docs) ·
[Report an Issue](https://github.com/Void-Compute/AMD-Ghost-Enviroment/issues)

</div>

<div align="center">

![Isaac Sim 6.2.0 warehouse scene running with RTX Real-Time 2.0, MDL, DLSS-RR and PhysX GPU on an AMD Radeon RX 7800 XT](pics/isaac_warehouse_rtx.png)

*Isaac Sim 6.2.0 warehouse scene, RTX Real-Time 2.0, MDL materials, DLSS-RR, PhysX GPU physics, RX 7800 XT (RDNA 3), ~65 FPS at 1047×580, 4.5 GiB used / 10.6 GiB available.*

</div>

---

## Overview

Project Ghost runs NVIDIA-first AI, rendering, and simulation software on AMD RDNA hardware. It combines ZLUDA's CUDA-to-HIP translation with Ghost-generated compatibility stubs, capability probing, CUDA/Vulkan interop, and a managed Windows environment.

- **Windows 10/11 x64 only.** Registry, WMI, elevation, DLL deployment, and Win32 external-memory interop are Windows-specific. The official Linux port is planned for after the Windows beta stabilizes.
- **ZLUDA** translates CUDA driver and runtime calls to HIP.
- **Generated stubs and capability profiles** satisfy NVIDIA driver/library checks and expose a consistent RTX-class capability surface.
- **Ghost** manages HIP overrides, capability gates, dependencies, diagnostics, deployment, and the shell.
- **Source code for v10.9.0 is published** in the repository under AGPL-3.0.

### Current Status

**Verified on RX 7800 XT / Windows 11**

- CUDA driver/runtime surface: initialization, device enumeration, contexts, memory, streams, events, module loading, JIT, and kernel launch.
- NVIDIA **Warp 1.13** initializes and compiles kernels on RDNA hardware.
- **Blender 5.2.3 Cycles** renders with the OptiX device through Ghost's hybrid Vulkan ray-query backend.
- **OptiX Backend C** (PTX gather → Vulkan ray query → PTX commit) is byte-identical to the software reference on verified scenes; traversal-bound overkill scene improved from **438.2 s → 2.17 s (~202×)**.
- **Isaac Sim 6.2.0 RTX Real-Time 2.0** runs with MDL materials, DLSS Super Resolution / Ray Reconstruction, and GPU PhysX — **22,173 PhysX kernel launches, 0 failures** in a clean run.
- CUDA–Vulkan external-memory and semaphore interop, DCC/tiling mitigations, and signed-reference redirect (no `signed_decoy`).
- **SPIR-V constant-array merge fix**: procedural intersection stack reduced from 124,000 B to 14,288 B, eliminating the ~7.1 GiB AMDVLK/PAL scratch-ring reservation.
- Runtime capability probing, dynamic VRAM / `VK_DESC_MAX`, UMA memory configuration (implemented and unit-tested; physical APU validation pending).
- `ghost-deps` manifest/lockfile with SHA-256 pinned artifacts and promotion gate.
- 34 passing tests (31 `cargo test --release` + 3 independent release gates; 10 release gates green).

**Experimental / unverified hardware**

- RDNA2, RDNA4, and APU platforms (Strix Halo `gfx1151`, Strix Point `gfx1150`, UMA) — implemented and unit-tested, not physically verified.
- Windows 10 (max HIP SDK 6.4.2, untested; ROCm 10.2 features off).
- Newton physics backend on the warehouse scene (MuJoCo exporter scene-validation issue; use PhysX).
- Broader OptiX application coverage and any-hit/shadow semantics beyond verified paths.

**Known limitations**

- Compatibility profile reports **NVIDIA GeForce RTX 2080 Ti (Turing, SM 7.5, CUDA 12.8/13.0, driver 610.74)**. This is the minimal RTX baseline and intentionally excludes Ada/Blackwell-only paths: **SER, Opacity Micromaps, DLSS Frame Generation**.
- Four cosmetic `NVAPI_NO_IMPLEMENTATION` log lines remain (libneuray's own NVAPI resolver; root cause not fully proven).
- One earlier PhysX impact device-lost watch item was not reproduced in clean runs.
- `cudaDeviceProp` CUDA 12 ABI tail fields beyond the populated region are zeroed.
- DLSS Frame Generation is not supported.

---

## Blender OptiX Renders

Cycles, OptiX device, Blender 5.2.3 on an RX 7800 XT through Ghost Backend C.

| Test scene | Benchmark scene |
|:---:|:---:|
| ![Cycles OptiX test scene](pics/optix-test-scene.png) | ![Cycles OptiX benchmark scene](pics/optix-benchmark-scene.png) |
| Cube and sphere | 32 spp benchmark render |

Backend C uses the application's TLAS via Vulkan `VK_KHR_ray_query` while Cycles' PTX shading kernels continue through ZLUDA/HIP. Output is byte-identical to the software reference on verified scenes.

---

## API Coverage

[![Ghost API coverage map](pics/coverage-map.png)](pics/coverage-map.svg)

*One square = one known export. Hollow squares are unverified surface, not counts. Color = status. Red = no functional path; absent-library surfaces are estimated.*

| API / library | Module(s) | Status |
|:--- |:--- |:--- |
| CUDA Driver / Runtime redirector / NVRTC | ZLUDA 7-preview.25 (474 exports) + `nvcuda` master stub (474 forwards + dynamic NOPs), `cudart64_12` shim (104 exports), NVRTC 12.9.86 on demand | **Verified** |
| cuBLAS, cuSPARSE, cuDNN 8/9, cuFFT, cuBLASLt | ZLUDA bundles | **ZLUDA-backed** |
| OptiX | `nvoptix.dll` JIT backends H/C/V/S | **Verified for tested Cycles/Isaac paths**; broader coverage in progress |
| CUDA–Vulkan interop, Vulkan layer | Ghost DLLs | **Verified** |
| NGX / DLSS | `nvngx`/`_nvngx` proxy + OptiScaler/OpenRR-RR/FSR, signed-reference redirect | **Translated** (SR/RR; no Frame Generation) |
| NVML | Ghost stub | **ABI stub** |
| Video, CUPTI, Aftermath | Ghost stubs | **ABI only** |
| TensorRT, NCCL, cuRAND, cuSOLVER, nvJPEG | — | **Not bundled** |

This is a surface inventory, not a compatibility guarantee. Stubs preserve interfaces, not the underlying feature.

---

## Quick Start

> **Windows 10/11 x64.** Windows 11 x64 build 22000+ recommended. Windows 10 is capped at HIP SDK 6.4.2 (untested; ROCm 10.2 features off). You need an AMD RDNA GPU, Administrator rights, [Visual Studio Build Tools (C++)](https://visualstudio.microsoft.com/visual-cpp-build-tools/), and internet access on first run.

1. Download the latest Windows build from the [Releases](https://github.com/Void-Compute/AMD-Ghost-Enviroment/releases) page, or build from source.
2. Right-click `ghost_amd.exe` and select **Run as Administrator**.
3. On first launch, Ghost probes the hardware, resolves dependencies from `ghost-deps`, compiles embedded payloads with MSVC, and configures the environment.
4. ROCm/HIP 10.2.0 minimum: Ghost locates system ROCm even if it is off `PATH`, sets `HIP_PATH`/`ROCM_PATH`/`PATH`, and on Windows 11 auto-fetches TheRock 10.2 into `.ghost\rocm` if missing or older.

### Building from Source

Requirements: Windows 10/11 x64, Rust stable with the MSVC toolchain, and Visual Studio Build Tools (C++).

```powershell
cargo test --release --locked --manifest-path "Source Code/Cargo.toml"
cargo build --release --locked --manifest-path "Source Code/Cargo.toml"
```

The release binary is written to `Source Code/target/release/ghost_amd.exe`. All Cargo, manifest, and test paths are resolved relative to the package directory, so the `Source Code` folder can be renamed without changing the build.

The stable dependency manifest and lockfile are not duplicated in this repository. At compile time, `build.rs` loads them from the official [`Void-Compute/ghost-deps`](https://github.com/Void-Compute/ghost-deps) repository (or from a local checkout via `GHOST_DEPS_DIR`, `Source Code/ghost-deps/`, or `../ghost-deps/`). At runtime, Ghost queries the live `ghost-deps` repository first, then its cache, and uses the embedded copies only as an offline fallback.

CI runs the release tests and builds the binary on every push and pull request, then packages `ghost_amd.exe` with `README.md`, `LICENSE`, `CITATION.cff`, and `SHA256SUMS.txt` and uploads that package as a workflow artifact. Every push to `main` that changes `Source Code/` or `scripts/` automatically creates the next `v2.x` tag (for example `v2.2`, then `v2.3`), creates the same package with GitHub build provenance attestations, and publishes a GitHub pre-release. Manually pushed `v*` tags run the same release workflow. Verify a downloaded release archive with:

```powershell
gh attestation verify Ghost-v2.2-windows-x64.zip -R Void-Compute/AMD-Ghost-Enviroment
```

### The Ghost Shell

At the `(ghost-amd)>` prompt:

| Command | Description |
|---|---|
| `status` | Runtime summary (GPU, GFX, Vulkan, features, memory, deps, logging) |
| `caps [--json]` | Full capability report (hardware, APIs, components, feature gates) |
| `config [--json]` | Effective configuration and environment overrides |
| `memory [status\|setup\|vram <GiB>\|reserve <GiB>\|mode <auto\|uma\|discrete>\|auto]` | Configure advertised VRAM / UMA reserved RAM |
| `deps [status\|json\|sync\|prune]` | `ghost-deps` state, re-resolve, or prune cached archives |
| `log [on\|off\|status]` | Persistent `ghost_system.log` (off by default) |
| `trace [on\|off\|status]` | `GHOST_TRACE` layer/stub tracing (off by default) |
| `diag [--zip]` | Write opt-in diagnostics bundle to `.ghost/diag` |
| `run <script.py\|.bat\|.exe> [args...]` | Launch a target through Ghost (backend/level, `CUDA_LAUNCH_BLOCKING`, extra env prompts; legacy `--no-tui` accepted and ignored) |
| `doctor` | Capability-driven diagnostics |
| `install-deps` | Resolve/install dependencies from the `ghost-deps` manifest |
| `translate <folder> [--aggressive]` | HIPIFY CUDA sources into `<folder>_hip_out` |
| `benchmark` | Torch GEMM benchmark |
| `clean` | Interactive cleanup menu (registry profile / `.ghost` / all) |
| `clean-stubs` | Remove Ghost stubs from cwd tree, System32, and `nvidia-smi` |
| `cd <dir>` / `ls` / `dir` | Navigate the shell filesystem |
| `help` / `?` | Show command help |
| `exit` / `quit` | Leave the Ghost shell |

---

## Hardware Support

Ghost reports a single conservative compatibility profile: **NVIDIA GeForce RTX 2080 Ti (Turing, SM 7.5, CUDA 12.8/13.0, driver 610.74)**.

Turing is the minimal RTX baseline: hardware ray tracing, WMMA / cooperative matrix for DLSS-RR, CUDA, MDL, and GPU PhysX. It deliberately excludes Ada/Blackwell-only paths (SER, Opacity Micromaps, DLSS Frame Generation). Raising the profile is treated as an application-specific extension, not a default.

| AMD Host Family | GFX Target | Status |
|:--- |:--- |:--- |
| RX 7800 XT | `gfx1101` | **Verified** (Windows 11, AMDVLK 1.4.359) |
| RX 7000 Series | `gfx110X` | Implemented / unit-tested, physical validation pending |
| RX 6000 Series | `gfx103X` | Implemented / unit-tested, physical validation pending |
| RX 9000 Series | `gfx120X` | Implemented / unit-tested, physical validation pending |
| Strix Halo / Strix Point APUs | `gfx1151` / `gfx1150` | UMA path implemented and unit-tested; physical APU validation pending |
| Vega / CDNA | detected | Not physically validated |

For unsupported devices, open an issue with `status`, `caps --json`, `doctor`, and `diag --zip` output.

---

## Technical Architecture

- **Windows integration** — runtime path discovery, registry configuration, WMI queries, elevated System32 stub deployment, and process launch.
- **Capability probing (`ghost_caps.rs`)** — AMD adapter/VRAM via registry, GFX target via `hipInfo`, WMMA/cooperative-matrix detection, Vulkan RT/ray-query/cooperative-matrix extension probing, dynamic `VK_DESC_MAX`, feature gates (`vulkan_rt`, `ray_reconstruction`, `ngx_optiscaler`, `openrr_kernels`, `hip_cuda`, `oidn_denoise`, `rtx_mega_geometry`, `nvrtc_tee`).
- **Dependency provenance (`ghost-deps`)** — public manifest + lockfile with SHA-256 pinned artifacts, runtime selection by platform/GFX family, repo → cache → embedded manifest fallback, no automatic updates.
- **CUDA translation** — ZLUDA 7-preview.25 plus a `nvcuda` master stub (`cuGetProcAddress` router, loader hooks, no `signed_decoy`, scoped signed-reference redirect for proxy module paths), and a `cudart64_12` shim (104 exports, dynamic memory accounting, CUDA 12 ABI layout).
- **CUDA–Vulkan interop bridge** — Win32 external memory and semaphore translation to HIP, DCC-disable dedicated-allocation injection, LINEAR tiling override, external-buffer capability patching, and `hipStreamSynchronize` semaphore fallback.
- **Vulkan capability layer** — `VK_LAYER_GHOST_SPOOF` (GPU/extension/RT/cooperative-matrix/LUID/descriptor-limit abstraction), AMDVLK RT configuration, external-memory handling, early OptiScaler hook.
- **OptiX backend** — JIT `nvoptix.dll` with Backends H/C/V/S. Backend C splits Cycles' wavefront at the kernel boundary: PTX gather → Vulkan `VK_KHR_ray_query` on the application's TLAS → PTX commit, with candidate-list any-hit and byte-identical verification.
- **Compiler/driver fixes** — PTX call-ABI rewriting and state-pointer caching; SPIR-V 39→1 identical constant-table merge pass eliminating the 7.1 GiB AMDVLK/PAL scratch-ring reservation.
- **Memory/UMA model** — dynamic VRAM and `VK_DESC_MAX` derived from probes; UMA VRAM budget and reserved-RAM configuration with Vulkan heap clamping; first-run memory setup panel.
- **Concurrency** — proxy API dispatch without a global mutex; atomic publication / immutable tables and TLS state; sub-microsecond dispatch measured under multi-threaded PhysX/Warp load.
- **Diagnostics** — `status`, `caps --json`, `config`, `memory`, `deps`, `log`, `trace`, `diag --zip`, `doctor`; marker-gated traces off by default.

Architecture analysis, design notes, and reverse-engineering history live in **[Void-Compute/Technical-Docs](https://github.com/Void-Compute/Technical-Docs)**.

---

## Roadmap

| Status | Item |
|:---|:---|
| Completed | Windows shell, capability probing, dependency provenance |
| Completed | ZLUDA integration, CUDA driver/runtime surface, NVRTC on demand |
| Completed | CUDA–Vulkan external-memory and semaphore bridge |
| Completed | OptiX Backend C hybrid Vulkan ray-query wavefront in Blender Cycles |
| Completed | Isaac Sim RTX Real-Time 2.0, MDL, DLSS-RR, and PhysX GPU |
| Completed | SPIR-V constant-table merge fixing the 7.1 GiB AMDVLK/PAL scratch ring |
| Completed | Hardening pass, 34 tests, source publication for v10.9.0 |
| In progress | Official Linux port (planned mid-January) |
| In progress | Physical APU/UMA validation (Strix Halo / Strix Point) and RDNA2/RDNA4 validation |
| In progress | Broader OptiX application coverage and any-hit/shadow semantics |
| Next | Newton backend scene validation fixes |
| Next | Community beta hardware matrix expansion |
| Not planned | macOS build |

Development runs alongside full-time studies; stability comes before release speed.

---

## Community

- **[Discord](https://discord.gg/HvUPDhJQns)** — updates, support, and the community hardware-testing program
- **[Issues](https://github.com/Void-Compute/AMD-Ghost-Enviroment/issues)** — include GPU model, driver version, `status`, `caps --json`, `doctor`, and `diag --zip`
- **[Technical-Docs](https://github.com/Void-Compute/Technical-Docs)** — full history, architecture analysis, and planned work
- **Linux users (for now)** — use [`nekomario28/isaac-radeon-bridge`](https://github.com/nekomario28/isaac-radeon-bridge) for native RADV/Hydra + patched ZLUDA; Ghost's official Linux branch is planned for mid-January

**Contribution policy:** Ghost's Windows stack is ABI- and performance-tuned across driver call boundaries. Unsolicited automated/AI refactors and vibe-coded Linux ports will not be accepted. Performance/ABI changes require benchmarks, `static_assert`/ABI checks, `cargo test --release`, and a clean probe/bootstrap run.

---

## FAQ

**Does it run on Linux?**

Not yet. Ghost currently targets Windows 10/11 x64. The official Linux port is planned for mid-January; contributions will be welcome on the official branch once that foundation exists. For Linux + Isaac Sim today, use `nekomario28/isaac-radeon-bridge`.

**Does Isaac Sim run on AMD yet?**

Yes for RTX Real-Time 2.0 on verified hardware: MDL materials, DLSS-RR, and GPU PhysX work on an RX 7800 XT. Newton is experimental on the warehouse scene (MuJoCo exporter scene-validation issue); use PhysX. APU/UMA and other RDNA families are implemented but not physically validated.

**Does Blender OptiX work?**

Yes. Cycles renders with the OptiX device through Ghost's hybrid Vulkan ray-query backend (Backend C), byte-identical to the software reference on verified scenes.

**Why does it report an RTX 2080 Ti?**

Turing (SM 7.5) is the minimal RTX capability profile: ray tracing, WMMA/DLSS-RR, CUDA, MDL, and PhysX, without claiming Ada/Blackwell-only features (SER, OMM, DLSS Frame Generation). It is a compatibility profile; execution runs on AMD RDNA hardware.

**Why are Administrator rights required?**

Ghost configures registry entries and deploys system-level stubs during setup. All changes are reversible with `clean` / `clean-stubs`.

**Where did my registry changes go?**

`clean` removes Ghost-managed keys and purges `.ghost`. Ghost does not modify keys it did not create.

**Is DLSS Frame Generation supported?**

Not currently. The Turing profile does not claim it; it is a future/optional feature only if a concrete application requires it.

---

## Legal Notice and Trademarks

This is an independent research project. It is **not affiliated with, endorsed by, or sponsored by NVIDIA Corporation or Advanced Micro Devices, Inc.**

CUDA, NVIDIA, GeForce and Tesla are trademarks of NVIDIA Corporation. ROCm, HIP, Radeon, and Ryzen are trademarks of Advanced Micro Devices, Inc. All other names may be trademarks of their respective owners. Trademark references describe compatibility relationships only and imply no endorsement.

Ghost does not redistribute NVIDIA proprietary binaries. NVIDIA components are supplied by the user's own installation or fetched from official upstream sources where applicable. Signature verification is not globally bypassed; scoped verification redirects for proxy module paths reference an unmodified signed NVIDIA binary present in the user's installation.

This software is provided under the **GNU Affero General Public License v3.0**, without warranty of any kind. Ghost modifies system configuration (reversible via `clean`); users are responsible for creating appropriate system backups before use.

---

<div align="center">

*Developed to extend the usable capability and lifetime of AMD hardware.*

© 2026 Christopher Maniut (Void-Compute) · AGPL-3.0-or-later

</div>
