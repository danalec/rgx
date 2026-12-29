// SPDX-License-Identifier: AGPL-3.0-only

//! In-process 7z container support — independent reimplementation of the 7z
//! archive format (`7zFormat.txt` from the 7-Zip specification) over
//! `rgx_core::compress`'s clean-room `#![no_std]` decoders (LZMA1, LZMA2,
//! DEFLATE, BZip2, CRC-32).
//!
//! Decoder semantics are format-faithful: signature header CRC, raw and
//! encoded headers, bind-pair coder chains (Copy, LZMA1, LZMA2, Deflate,
//! BZip2, Delta, x86 BCJ), UTF-16LE file table, sub-streams, and per-entry
//! CRC verification. AES/PPMd/BCJ2 report an honest `Unsupported`.

// `sevenz::sevenz` keeps the container parser under its module name.
#[allow(clippy::module_inception)]
pub mod sevenz;

#[cfg(test)]
pub(crate) use sevenz::take_folder_decodes;
pub use sevenz::{SevenzArchive, SevenzFile};
