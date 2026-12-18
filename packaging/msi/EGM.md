# packaging/msi

## Overview

`packaging/msi/` contains the WiX Toolset 7 authoring (`Product.wxs`), build orchestrator (`build-msi.ps1`), version/GUID helpers (`msi-version.ps1`, `msi-product-code.ps1`), install smoke-checker (`check-the-build.ps1`), RTF license text (`license.rtf`), and the standalone custom-action crate (`cputier/`).

On `x64`, `build-msi.ps1` packages the portable baseline together with the `avx2` and `znver4` builds when both tuned archives are supplied (`-d Tiers=1`) and embeds `cputier.dll` linked with `+crt-static`. On `arm64` (`-d Tiers=0`), only the native single binary is packaged. Both packages write `rgx.exe`, legal/documentation texts, optionally append the install folder to the system `PATH` (`ADDTOPATH`, defaulting to `1` or the prior `HKLM\Software\danalec\rgx\AddToPath` choice), persist `Choices` (`AddToPath`, `InstallFolder`), and embed branded WiX UI bitmaps/icons (`WixUI*`) plus `ARPPRODUCTICON` (`rgx.ico`) from `../../resources/`. For interactive users, [../setup/EGM.md](../setup/EGM.md) wraps each platform `.msi` inside a compact WiX Burn `.exe` setup bundle inspired by `moonlight-qt`.

## Subdirectories & Boundaries

- `cputier`: [cputier](./cputier/EGM.md) — standalone `cdylib` crate implementing the `CpuTier` and `PutTheBuild` Windows Installer custom actions.
