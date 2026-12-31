// SPDX-License-Identifier: AGPL-3.0-only

//! Pure-Rust `#![no_std]` RAR 4.x / 5.0 container codec (`#![forbid(unsafe_code)]`).
//!
//! Independent reimplementation from RARLAB's published RAR 5.0 specification
//! (`https://www.rarlab.com/technote.htm`) and RAR 2.9/3.x/5.0 decompression
//! algorithms (LZ77/Huffman, solid groups, VM/standard filters, PPMd var.H).
//! Supports decoding RAR4/RAR5 archives (including multivolume sets) and
//! writing store-only RAR5 archives via [`ArchiveBuilder`].
//!
//! ```
//! use rar_codec::ArchiveBuilder;
//!
//! let mut w = ArchiveBuilder::new();
//! w.add_stored("hello.txt", b"hi there").unwrap();
//! let bytes = w.finish();
//!
//! let arc = rar_codec::Archive::open(&bytes).unwrap();
//! assert_eq!(arc.entries().len(), 1);
//! assert_eq!(arc.entries()[0].name, "hello.txt");
//! assert_eq!(arc.extract(&arc.entries()[0]).unwrap(), b"hi there");
//! ```

#![no_std]
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate std;

extern crate alloc;

mod bitreader;
mod crc32;
mod error;
mod huffman;
mod ppmd7;
mod read;
mod unpack;
mod unpack3;
pub mod vint;
mod write;

pub use crc32::{crc32, update};
pub use error::{Error, Result};
pub use read::{Archive, Entry, EntryKind, Format, METHOD_STORE};
pub use write::ArchiveBuilder;
