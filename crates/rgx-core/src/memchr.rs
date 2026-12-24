// SPDX-License-Identifier: AGPL-3.0-only

//! In-house multi-tier SIMD byte and substring search, dispatched by this
//! crate's own CPU probe.
//!
//! ## Architecture
//!
//! `rgx-core` is `#![no_std]` + `alloc` with zero external byte-scanning
//! dependencies. Every byte scan (`memchr`, `memrchr`, `memchr2`, `memrchr2`,
//! `memchr3`, `memrchr3`, iterators, and [`memmem`] substring search)
//! dispatches at runtime using [`crate::detect`] (CPUID and XGETBV, no `std`)
//! so `std` and `#![no_std]` builds always run the same kernel on the same CPU:
//!
//! - `x86_64` (with `sse2`): `AVX-512BW` (64 B) -> `AVX2` (32 B) -> `SSE2`
//!   (16 B) -> portable 64-bit `SWAR` (< 16 B).
//! - `aarch64` (little-endian): `NEON` (16 B) -> portable 64-bit `SWAR` (< 16 B).
//! - All other targets (including soft-float `x86_64-unknown-none`, `riscv64`,
//!   `s390x`, `wasm32`): portable endian-neutral 64-bit `SWAR`.
//!
//! `memmem::find_iter` yields the *start* of each match, and the matches
//! do not overlap. A caller that wants overlapping matches steps one byte on,
//! which is what `crate::regex`'s `sub_offsets` does.

pub mod memmem;

mod dispatch;

pub use dispatch::{
    Memchr, Memchr2, Memchr3, memchr, memchr_iter, memchr2, memchr2_iter, memchr3, memchr3_iter,
    memrchr, memrchr_iter, memrchr2, memrchr2_iter, memrchr3, memrchr3_iter,
};
