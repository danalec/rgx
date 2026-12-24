# packaging/setup

## Overview

The WiX 7 Burn setup bundle (`.exe`) for Windows, inspired by `moonlight-qt`'s
compact bootstrapper layout (`DarkTheme.xml` + `WixStandardBootstrapperApplication`).
There are two bundles, one per platform (`rgx-<version>-x86_64-setup.exe` and
`rgx-<version>-aarch64-setup.exe`), each embedding the corresponding per-machine
MSI built by `../msi/build-msi.ps1` (`../msi/EGM.md`).

The bundle adds the modern single-window UX (license + `Options` + `Install`,
one-screen `Progress`, completion guidance on `Success`, and `Repair`/`Uninstall`
on `Modify`) while leaving the standalone `.msi` intact for WinGet, enterprise
GPO/Intune installs, and `msiexec` automation.

## Subdirectories & Boundaries

- `assets/` — generated dark-mode PNG button sprites, divider, and summary card
  images (`btn-primary*.png`, `btn-secondary*.png`, `divider.png`, `card-bg.png`);
  contains no source files, so it owes no separate contract.
- The rest of this directory holds the Burn source (`Bundle.wxs`), the dark
  theme (`DarkTheme.xml`), the build script (`build-setup.ps1`), `README.md`,
  and this contract. It reads the icon and logo (`../../resources/`), and the
  built `.msi` from `.dist/`.

## Interface

- `[build-setup.ps1]` — `-Version`, `-Msi` (defaults to
  `.dist\rgx-$Version-$archName.msi`), `-Platform x64|arm64` (default `x64`),
  `-Out` (defaults to `.dist\rgx-$Version-$archName-setup.exe`),
  `-SkipToolInstall`, `-Force`; validates inputs, ensures `wix` 7.0.1 and
  `WixToolset.BootstrapperApplications.wixext`/`WixToolset.Util.wixext`, and
  writes the `.exe` bundle.
- `[Bundle.wxs]` — WiX 7 `<Bundle>` wrapping the platform MSI (`RgxMsi`,
  `Visible="no"`), forwarding `InstallFolder` and `AddToPathCheckbox` to
  `INSTALLFOLDER` and `ADDTOPATH`.
- `[DarkTheme.xml]` — custom dark-mode `thmutil` theme (`500×336`, `#13161B`
  background, Segoe UI) with `Install`, `Options`, `Progress`, `Modify`,
  `Success`, `Failure`, and `Help` pages using `hyperlinkLicense` and
  owner-drawn button sprites in `assets/`.
- `README.md` — layout summary, build usage, and Burn CLI switches.

## Invariants

- `[Bundle.wxs:UpgradeCode]` — fixed per platform and distinct from the MSI
  UpgradeCodes: `C4D8F2A1-6E39-4B74-9A52-1E7C3B9D4F60` for `x64` and
  `9B2E6C54-1F8A-4D37-B804-5C6A2E9F1D83` for `arm64`.
- `[Bundle.wxs:Variables]` — `InstallFolder` and `AddToPathCheckbox` carry
  `bal:Overridable="yes"` so both the `Options` UI and silent CLI overrides
  (`/quiet AddToPathCheckbox=0`) propagate into the embedded MSI's
  `MsiProperty` elements.
- `[Bundle.wxs:RegistrySearch]` — reads `HKLM\Software\danalec\rgx`
  (`Bitness="always64"`) for `InstallFolder` and `AddToPath` so upgrades
  reflect prior MSI choices in the `Options` screen.
- `[Bundle.wxs:MsiPackage]` — `Compressed="yes"`, `Vital="yes"`, `Visible="no"`,
  so the bundle is a single self-contained `.exe` and Programs and Features
  shows one `rgx` entry rather than duplicate bundle + MSI entries.

## Side Effects

- `[build-setup.ps1]` — optionally installs WiX 7 `dotnet tool`, accepts
  `wix7` EULA, ensures `WixToolset.BootstrapperApplications.wixext/7.0.1` and
  `WixToolset.Util.wixext/7.0.1`, and writes `.dist\rgx-<version>-<arch>-setup.exe`
  plus a `.wixpdb` beside it.
- Installing the resulting `.exe` delegates file installation, CPU-tier
  selection (`cputier.dll`), and optional machine `PATH` registration to the
  embedded per-machine MSI (`../msi/EGM.md`).

## Verification

- Run: `cargo test --release --locked --workspace`
- Build and inspect locally on Windows:
  `pwsh -File packaging/setup/build-setup.ps1 -Version <version> -Platform x64 -Msi <msi>`
  (and `-Platform arm64`), then verify payload extraction with `wix burn extract`.
