# The rgx Windows Setup Bundle (`.exe`)

A compact WiX 7 Burn bootstrapper (`rgx-<version>-x86_64-setup.exe` and
`rgx-<version>-aarch64-setup.exe`) inspired by the `moonlight-qt` Windows
installer.

## Layout & User Experience

Built with `WixToolset.BootstrapperApplications.wixext` (`WixStandardBootstrapperApplication` +
[DarkTheme.xml](./DarkTheme.xml)), the setup presents one compact `500×336`
dark-themed window (`#13161B` slate-charcoal background with `#58C7F3` cyan
accent and custom rounded buttons in `assets/`) with:

1. **Header**: `rgx` 64×64 icon (`resources/logo.png`), product title, and
   release version.
2. **Install**: dark summary card, AGPL-3.0-only / commercial license hyperlink (`hyperlinkLicense` -> `COPYING`),
   acceptance checkbox, and three direct buttons — **Options**, **Install**,
   and **Cancel**.
3. **Options** (optional):
   - Install folder (`InstallFolder`, default `C:\Program Files\rgx`) + **Browse**
   - Add `rgx` to the system `PATH` (`AddToPathCheckbox`, on by default)
4. **Progress**: single-screen progress bar.
5. **Success**: clear confirmation message (`rgx --help`) and **Close**.
6. **Modify** (when already installed): **Repair**, **Uninstall**, and **Cancel**.

## Relationship to the `.msi`

The bundle embeds the per-machine MSI (`packaging/msi/Product.wxs`) as its
sole chain package (`Visible="no"` so Programs and Features lists one `rgx`
entry from the bundle rather than duplicate rows) and forwards the two Burn
variables (`InstallFolder` and `AddToPathCheckbox`) into `INSTALLFOLDER` and
`ADDTOPATH`. On `x86_64`, the embedded MSI automatically selects the fastest
CPU tier (`znver4`, `avx2`, or `portable`) via `cputier.dll`. The standalone
`.msi` continues to be built and published for WinGet, `msiexec` scripting,
and enterprise deployment.

## Building Locally

Build the `.msi` first, then wrap it into the `.exe` setup bundle:

```powershell
pwsh -File packaging/msi/build-msi.ps1 -Version 0.7.0 -Platform x64 `
    -Archive .dist/rgx-v0.7.0-x86_64-windows.zip `
    -Avx2Archive .dist/rgx-v0.7.0-avx2-windows.zip `
    -Znver4Archive .dist/rgx-v0.7.0-znver4-windows.zip
pwsh -File packaging/setup/build-setup.ps1 -Version 0.7.0 -Platform x64
```

For Windows on ARM64:

```powershell
pwsh -File packaging/msi/build-msi.ps1 -Version 0.7.0 -Platform arm64 `
    -Archive .dist/rgx-v0.7.0-aarch64-windows.zip
pwsh -File packaging/setup/build-setup.ps1 -Version 0.7.0 -Platform arm64
```

## Command-Line Usage

```powershell
rgx-0.7.0-x86_64-setup.exe /install /quiet /norestart
rgx-0.7.0-x86_64-setup.exe /install /quiet /norestart AddToPathCheckbox=0
rgx-0.7.0-x86_64-setup.exe /install /passive InstallFolder="D:\Tools\rgx"
rgx-0.7.0-x86_64-setup.exe /uninstall /quiet /norestart
```
