# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| Beta v2 (`v10.9.0`, `v2.x` pre-releases) | Yes — security fixes land on `main` |
| `ARCHIVED` / v1.0 (pre-Omniverse) | No |

## Reporting a vulnerability

**Please do not open a public issue, discussion or PR for security problems.**

Report privately through either channel:

1. **GitHub private vulnerability reporting** — go to the repository's
   **Security** tab → **Report a vulnerability** (preferred).
2. **E-mail** — `christopher.maniut@gmail.com` with `Ghost security` in the
   subject.

Please include:

- affected version/commit, Windows build, GPU and driver;
- a description of the issue and its impact;
- reproduction steps or a proof of concept (no live malware, no attacks against
  systems you do not own);
- any suggested mitigation.

This is a solo-maintained research project: reports are handled on a best-effort
basis, usually within a few days. Please allow time for a fix before public
disclosure.

## Scope

Ghost is an interoperability layer that intentionally deploys compatibility
stubs and modifies its runtime environment on the user's machine. Security-relevant
areas include, for example:

- unexpected privilege escalation or arbitrary code execution through Ghost's
  elevated deployment, loader/registry handling or cleanup paths;
- Ghost cleanup (`clean`, `clean-stubs`) leaving system files, registry values
  or NVIDIA driver components behind or removing unrelated user/NVIDIA files;
- leaks of local data in diagnostic bundles (`diag --zip`) or logs;
- supply-chain issues in the build, `ghost-deps` resolution or release pipeline;
- scope escapes in signature/validation handling.

## Known design properties (not vulnerabilities by themselves)

- **Compatibility profile.** Ghost presents an NVIDIA GeForce RTX 2080 Ti
  (Turing, SM 7.5) profile to applications on AMD RDNA hardware. Execution runs
  on the AMD GPU.
- **Scoped validation redirects.** Signature verification is **not** globally
  disabled. Ghost's `void_shim` redirects `WinVerifyTrust` /
  `CryptQueryObject` only for the Ghost proxy modules (`nvcuda*`,
  `nvngx.dll`, `_nvngx.dll`) to an unmodified, signed NVIDIA reference binary
  already present in the user's own installation (the same approach used by
  OptiScaler). No certificates or signed decoys are bundled or deployed.
- **Device identity.** `SetupDi` hardware-ID/device-description hooks present the
  compatibility profile so applications and drivers select supported paths.
- **Administrator rights.** Required for registry configuration and system-level
  stub deployment; all changes are designed to be reversible with `clean` /
  `clean-stubs`. Registry cleanup is value-scoped and guarded so it does not
  touch unrelated NVIDIA settings on mixed systems.
- **No NVIDIA binaries redistributed.** NVIDIA components are supplied by the
  user's installation or fetched from official upstream sources.

## Safe harbour

Good-faith security research on your own systems is welcome. Do not test against
third-party machines, do not exfiltrate data, and keep testing within a
reversible local environment. We will not pursue action for research conducted
under this policy.
