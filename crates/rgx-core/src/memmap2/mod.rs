// SPDX-License-Identifier: AGPL-3.0-only

//! Memory-mapped file I/O — independent reimplementation of `memmap2-rs` v0.9.0
//! (`RazrFalcon/memmap2-rs` commit `f16835d`, Copyright 2015 Dan Burkert and
//! 2020 Yevhenii Reizner, Apache-2.0).

#![allow(clippy::all)]
#![allow(clippy::missing_safety_doc)]
#![allow(clippy::len_without_is_empty)]
#![allow(dead_code)]
#![allow(unexpected_cfgs)]

mod advice;
mod error;
mod mmap;
mod mmap_mut;
mod options;
mod platform;

#[cfg(unix)]
pub use self::advice::{Advice, UncheckedAdvice};
pub use self::mmap::Mmap;
pub use self::mmap_mut::MmapMut;
pub use self::options::MmapOptions;
pub use self::platform::{MmapAsRawDesc, MmapRawDescriptor};
