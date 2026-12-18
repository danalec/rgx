# packaging

## Overview

`packaging/` holds native installer and distro manifest sources that live outside the crate workspace and outside `scripts/` so helper `.ps1` scripts remain self-contained without triggering the repository `.sh`/`.ps1` twin table check.

## Subdirectories & Boundaries

- `aur`: optional Arch AUR compatibility manifests (`rgx-ripgrep-compat`).
- `msi`: [msi](./msi/EGM.md) — builds the per-machine Windows Installer (`.msi`) packages for `x64` (multi-tier portable + `avx2` + `znver4` via `cputier.dll`) and `arm64`.
- `setup`: [setup](./setup/EGM.md) — wraps each platform `.msi` inside a compact WiX Burn `.exe` setup bundle inspired by `moonlight-qt`.
