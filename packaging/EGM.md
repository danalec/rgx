# packaging

## Overview

`packaging/` holds native installer sources that live outside the crate workspace and outside `scripts/` so helper `.ps1` scripts remain self-contained without triggering the repository `.sh`/`.ps1` twin table check.

## Subdirectories & Boundaries

- `msi`: [msi](./msi/EGM.md) — builds the per-machine Windows Installer (`.msi`) packages for `x64` (multi-tier portable + `avx2` + `znver4` via `cputier.dll`) and `arm64`.
