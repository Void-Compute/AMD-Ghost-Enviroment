# Contributing to Project Ghost

Thanks for your interest in Ghost. This project sits at the boundary between
graphics drivers, ABI layouts and performance-critical proxy paths, so the bar
for changes is **evidence**, not enthusiasm.

## Scope and branches

- **`main`** — the Windows 10/11 x64 stack (Beta v2 / v10.9.0). Bug fixes, test
  coverage, documentation and verified improvements are welcome.
- **`linux-experimental`** — open for Linux experiments and PRs. A Linux port is
  not a mechanical symbol or extension rename: Ghost's Windows layer is tied to
  Win32 specifics (loader hooks, OPAQUE_WIN32 external-memory handles,
  AMDVLK/PAL behaviour, registry configuration). Linux needs a different
  architecture (ELF/`.so` interposition, `dma-buf`, KFD/RADV). The official
  Linux foundation is being built on this branch; please coordinate before
  starting large changes.
- For Linux + Isaac Sim **today**, use
  [`nekomario28/isaac-radeon-bridge`](https://github.com/nekomario28/isaac-radeon-bridge).

## What we do not accept

- **Unsolicited automated/AI refactors.** The Windows stack is ABI- and
  performance-tuned across driver call boundaries (`static_assert`-pinned ABI,
  sub-microsecond dispatch paths). Mass rewrites, style-only churn or
  "modernisation" PRs generated without running the hardware gates will be
  closed. AI-assisted contributions are welcome when the submitter has
  reviewed, tested and can justify the change.
- Changes that fabricate backend capability, globally disable signature or
  integrity checks, bundle certificates/signed decoys, or redistribute NVIDIA
  proprietary binaries.
- PRs without test evidence (see below).

## Before you open an issue

1. Search existing issues and discussions.
2. Check the [README](README.md) and [Technical-Docs](https://github.com/Void-Compute/Technical-Docs).
3. Use the issue templates — they ask for the exact diagnostics needed.

For bugs and hardware reports attach the output of:

```text
status
caps --json
doctor
diag --zip
```

**Review diagnostic bundles before uploading** — they can contain local paths and
hardware details. Redact anything you do not want public.

## Development setup (Windows)

Requirements:

- Windows 10/11 x64 (Windows 11 recommended), AMD RDNA GPU
- Rust stable with the MSVC toolchain
- Visual Studio Build Tools (C++), for runtime shim compilation
- Administrator rights for first-run setup (deploying and cleaning stubs)

Build and test from the repository root:

```powershell
cargo test --release --locked --manifest-path "Source Code/Cargo.toml"
cargo build --release --locked --manifest-path "Source Code/Cargo.toml"
```

The binary is written to `Source Code/target/release/ghost_amd.exe`. The embedded
dependency manifest is loaded at build time from
[`Void-Compute/ghost-deps`](https://github.com/Void-Compute/ghost-deps) (or from
a local checkout via `GHOST_DEPS_DIR`).

Before submitting a PR affecting runtime behaviour, run the CI gates and a clean
probe/bootstrap pass on a supported GPU:

```powershell
.\scripts\package-release.ps1 -Label vX.Y-ci -SourceDir "Source Code"
```

## Pull request requirements

Every PR should:

- be focused and explain **what** and **why**;
- list the exact hardware (GPU, driver, Windows build) and Ghost version tested;
- include the commands and results for:
  - `cargo test --release --locked --manifest-path "Source Code/Cargo.toml"`
  - a clean probe/bootstrap run;
  - for performance or ABI changes: before/after benchmark numbers and the
    `static_assert`/ABI checks touched;
- update `README.md` / docs when user-visible behaviour changes;
- contain no secrets, personal paths, local logs or third-party binaries.

Use the PR template; incomplete PRs may be marked draft until evidence is
supplied.

## Commit and licensing

- Keep commits small and descriptive. Explain hardware-specific behaviour in the
  commit body.
- By contributing you agree your contribution is licensed under
  **AGPL-3.0-or-later**, matching the repository.
- Existing attribution is preserved in forks. Forks are permitted under the
  license, but official binaries and releases are published only through
  [Void-Compute](https://github.com/Void-Compute).
- Do not add dependencies without pinned checksums in
  [`Void-Compute/ghost-deps`](https://github.com/Void-Compute/ghost-deps).

## Security

Do **not** report security issues in public issues or PRs. See
[SECURITY.md](SECURITY.md).

## Code of Conduct

Participation is governed by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
