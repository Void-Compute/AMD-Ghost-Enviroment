## Summary

<!-- What does this PR change, and why? -->

## Type of change

- [ ] Bug fix
- [ ] Performance / ABI-sensitive change
- [ ] New compatibility coverage
- [ ] Hardware / capability profile
- [ ] Documentation
- [ ] CI / release tooling
- [ ] Linux (`linux-experimental`)

## Area

<!-- CUDA / ZLUDA / HIP, OptiX, Vulkan layer, interop, NGX, Isaac Sim, shell, docs, ... -->

## Validation (required)

- [ ] `cargo test --release --locked --manifest-path "Source Code/Cargo.toml"` passes
- [ ] Clean probe/bootstrap run on real hardware:
      <!-- Ghost version/commit: -->
- [ ] For ABI/performance changes: before/after numbers and `static_assert`/ABI checks touched (regression checks against the existing implementation):

```text
<!-- paste benchmark or gate output here -->
```

## Hardware tested

- GPU / GFX target:
- Driver / Adrenalin version:
- Windows build (or Linux distro/kernel for `linux-experimental`):

## Checklist

- [ ] The change is focused and contains no unrelated refactors or formatting churn.
- [ ] I have tested against the existing implementation and checked for ABI, calling-convention, synchronization and resource-lifetime regressions.
- [ ] No secrets, personal paths, local logs, certificates/decoy files or third-party binaries are included.
- [ ] Documentation (`README.md` / Technical-Docs) updated for user-visible changes.
- [ ] I agree my contribution is licensed under AGPL-3.0-or-later.
- [ ] I understand that AI-assisted contributions are welcome when reviewed, tested and justified; unsolicited automated refactors and unverified ABI/performance changes may be closed.
