# memchr

## Overview
In-house multi-tier SIMD byte and substring search, dispatched by this crate's own `#![no_std]` CPU probe (`crate::detect`). There is no external `memchr` crate dependency anywhere in the shipped binary, and no `feature = "std"` gate anywhere in the dispatch: `std` and `#![no_std]` builds execute the exact same kernel on the same CPU.

Single-, two-, and three-byte scans (`dispatch.rs`) and paired-byte substring searches (`memmem.rs`, backed by `crate::scan::pair_find` / `pair_rfind`) dispatch across:
- `x86_64` (with `sse2`): `AVX-512BW` (64 B/vec) -> `AVX2` (32 B/vec) -> `SSE2` (16 B/vec) -> 64-bit `SWAR` (< 16 B).
- `aarch64` (little-endian): `NEON` (16 B/vec) -> 64-bit `SWAR` (< 16 B).
- All other targets (including soft-float `x86_64-unknown-none`, `riscv64`, `s390x`, `wasm32`): portable endian-neutral 64-bit `SWAR` + byte tail.

## Interface
- `pub mod memmem` — in-house multi-tier SIMD substring search backed by `crate::scan::pair_find` / `pair_rfind` and `crate::frequency::rarest_pair`:
  - `pub fn find(haystack: &[u8], needle: &[u8]) -> Option<usize>`.
  - `pub fn rfind(haystack: &[u8], needle: &[u8]) -> Option<usize>`.
  - `pub fn find_iter<'h, 'n, N: ?Sized + AsRef<[u8]>>(haystack: &'h [u8], needle: &'n N) -> FindIter<'h, 'n>`.
  - `pub fn rfind_iter<'h, 'n, N: ?Sized + AsRef<[u8]>>(haystack: &'h [u8], needle: &'n N) -> FindRevIter<'h, 'n>`.
  - `pub struct Finder<'n>` — `new`, `find`, `rfind`, `find_iter`, `rfind_iter`, `needle`.
  - `pub struct FinderRev<'n>` — `new`, `rfind`, `rfind_iter`, `needle`.
  - `pub struct FinderBuilder` — `new`, `build`, `build_rev`, `matcher`.
  - `pub struct Matcher<'h, 'n>` — `find`, `rfind`, `find_iter`, `rfind_iter`.
  - `pub struct FindIter<'h, 'n>`, `pub struct FindRevIter<'h, 'n>`.
- `mod dispatch` (private) — the probe-driven multi-tier byte scanners, re-exported at the module root:
  - `pub fn memchr(needle: u8, haystack: &[u8]) -> Option<usize>`.
  - `pub fn memrchr(needle: u8, haystack: &[u8]) -> Option<usize>`.
  - `pub fn memchr2(needle1: u8, needle2: u8, haystack: &[u8]) -> Option<usize>`.
  - `pub fn memrchr2(needle1: u8, needle2: u8, haystack: &[u8]) -> Option<usize>`.
  - `pub fn memchr3(needle1: u8, needle2: u8, needle3: u8, haystack: &[u8]) -> Option<usize>`.
  - `pub fn memrchr3(needle1: u8, needle2: u8, needle3: u8, haystack: &[u8]) -> Option<usize>`.
  - `pub fn memchr_iter<'h>(needle: u8, haystack: &'h [u8]) -> Memchr<'h>`, `memchr2_iter` -> `Memchr2<'h>`, `memchr3_iter` -> `Memchr3<'h>`; the three reverse ones return `Rev<Memchr<'h>>`, `Rev<Memchr2<'h>>` and `Rev<Memchr3<'h>>`.
  - `pub struct Memchr<'h>`, `Memchr2<'h>`, `Memchr3<'h>` — the iterator types, wrapped in `Rev` for the reverse ones.

## Invariants
- Zero external `memchr` crate dependency: every byte and substring kernel lives in `rgx-core`.
- The SIMD tier is chosen at run time from `crate::detect`'s CPUID/XGETBV probe (no `feature = "std"` gate), so `std` and `#![no_std]` builds reach the same kernel on the same machine.
- The portable 64-bit `SWAR` path uses little-endian byte loads and a carry-free exact per-lane zero-byte mask, so forward search, reverse search, and popcount agree with the scalar oracle on every endianness and every byte value (`0x00..=0xFF`).
- `memmem::find_iter` and `memmem::rfind_iter` yield the *start* of each match and the matches do **not** overlap. A caller that wants overlapping matches steps one byte on, which is what `crate::regex`'s `sub_offsets` does.
- `memmem` routes single-byte needles through `memchr`/`memrchr` and multi-byte needles through `crate::scan::pair_find` / `pair_rfind` (`AVX-512BW` -> `AVX2` -> `SSE2` / `NEON` -> SWAR-accelerated portable pair scan), with `Finder`/`FinderRev`/`FindIter`/`FindRevIter` caching `RarePair` and `pair_tier()` once per construction.

## Side Effects
- None beyond the iterator's own state. Every function reads a byte slice and returns offsets.
- The CPU probe caches its answer in a process-global; after the first call it is a read-only lookup.

## Verification
- Run: `cargo test --release --locked --workspace`
