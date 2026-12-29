# packaging/msi/cputier

## Overview

`packaging/msi/cputier/` is a standalone Cargo package (`rgx-cputier`) with its own `[workspace]` table and zero external crate dependencies. It builds `cputier.dll`, which lives strictly inside the x64 MSI `Binary` table and is never published to crates.io or installed to disk.

## Subdirectories & Boundaries

- `src`: [src](./src/EGM.md) — implements the CPUID/XGETBV tier selection probe, `put_the_build` binary copy logic, Windows Installer `msi.dll` raw-dylib FFI entry points, and unit tests.
