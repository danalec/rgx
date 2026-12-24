// SPDX-License-Identifier: AGPL-3.0-only

//! # LZ4 container decoder (frame + legacy)
//!
//! Reads the LZ4 frame format (magic `0x184D2204`) and the deprecated legacy
//! container (magic `0x184C2102`), delegating raw block decompression to
//! [`rgx_core::compress::lz4::Lz4Decoder`].

#![allow(clippy::module_inception)]

pub use rgx_core::compress::error;
pub mod lz4;

pub use lz4::Lz4Decoder;
