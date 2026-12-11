# packaging/msi/cputier/src

## Overview

Implements `cputier.dll`, the Windows Installer custom-action library embedded in the `x64` `.msi` package.

## Interface

- `lib.rs:Tier` — enum (`Portable`, `Avx2`, `Znver4`) and `Tier::ALL`, `Tier::name`, `Tier::parse`.
- `lib.rs:Cpu` and `lib.rs:decide` — selects `Znver4` for `AuthenticAMD` family `>= 0x19` with Zen 4 AVX-512 + ZMM OS state, `Avx2` for x86-64-v3 + YMM OS state, and `Portable` otherwise.
- `lib.rs:probe` and `lib.rs:tier` — CPUID/XGETBV hardware probe on `x86_64` (returning `Cpu::default()` on other architectures).
- `lib.rs:CpuTier` — Windows-only `extern "system"` immediate custom action setting `RGX_CPU`.
- `lib.rs:PutTheBuild` and `lib.rs:put_the_build` — deferred custom action reading `CustomActionData` (`<INSTALLFOLDER>|<tier>`) and copying `<tier>\rgx.exe` over the root `rgx.exe`.
- `lib.rs:wide` — null-terminated UTF-16 encoder for short ASCII tier names.

## Invariants

- Built with `+crt-static` on `x86_64-pc-windows-msvc` so clean Windows systems without Visual C++ Redistributable can load `cputier.dll`.
- `PutTheBuild` returns `SUCCESS` when the tier directory does not exist (expected during uninstall).
- `put_the_build` skips copying when `rgx.exe` already matches byte-for-byte (idempotent repair).

## Side Effects

- On Windows MSI sessions, `CpuTier` mutates installer property `RGX_CPU` via `MsiSetPropertyW` (`raw-dylib` against `msi.dll`).
- `PutTheBuild` / `put_the_build` overwrites `<INSTALLFOLDER>\rgx.exe` from the selected tier subdirectory.

## Verification

- Run: `cargo test --release --locked --workspace`
