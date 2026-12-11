# packaging/msi

## Overview

`packaging/msi/` contains the WiX Toolset 7 authoring (`Product.wxs`), build orchestrator (`build-msi.ps1`), version/GUID helpers (`msi-version.ps1`, `msi-product-code.ps1`), install smoke-checker (`check-the-build.ps1`), RTF license text (`license.rtf`), and the standalone custom-action crate (`cputier/`).

On `x64`, `build-msi.ps1` packages the portable baseline together with the `avx2` and `znver4` builds when both tuned archives are supplied (`-d Tiers=1`) and embeds `cputier.dll` linked with `+crt-static`. On `arm64` (`-d Tiers=0`), only the native single binary is packaged. Both packages write `rgx.exe`, legal/documentation texts, append the install folder to the system `PATH`, and embed branded WiX UI bitmaps/icons (`WixUI*`) plus `ARPPRODUCTICON` (`rgx.ico`) from `../../resources/`.

## Subdirectories & Boundaries

- `cputier`: [cputier](./cputier/EGM.md) — standalone `cdylib` crate implementing the `CpuTier` and `PutTheBuild` Windows Installer custom actions.
