# rgx Windows MSI Packaging

This directory builds the per-machine Windows Installer (`.msi`) packages for `rgx` using WiX Toolset 7 (`WixToolset.UI.wixext`):

- **`rgx-<version>-x86_64.msi`**: carries the portable x86-64 baseline together with the `avx2` (`x86-64-v3`) and `znver4` builds when supplied. An embedded static-CRT custom action (`cputier.dll`) probes CPUID/XGETBV during installation and places the matching tier at `Program Files\rgx\rgx.exe`.
- **`rgx-<version>-aarch64.msi`**: installs the native Windows ARM64 binary cleanly under `Program Files\rgx\rgx.exe`.

Both packages install `rgx.exe`, the AGPL-3.0-only and commercial licensing/documentation files (`README.md`, `COPYING`, `NOTICE`, `LICENSE-AGPL-3.0`, `LICENSE-COMMERCIAL.md`), and append the installation directory to the system `PATH`, with branded installer UI artwork and Add/Remove Programs icon (`rgx.ico`) sourced from `resources/`.
