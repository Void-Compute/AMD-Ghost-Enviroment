# Embedded ghost-deps snapshot

This directory contains the pinned stable dependency manifest and lockfile from
[Void-Compute/ghost-deps](https://github.com/Void-Compute/ghost-deps), embedded
into ghost_amd.exe at compile time as the offline fallback manifest.

The Cargo package reads these files relative to its own directory, so the source
folder may be renamed without breaking the build.

To update the snapshot, copy manifest/stable.toml and lock/stable.lock.json
from the ghost-deps repository into the matching subdirectories here.
