// SPDX-License-Identifier: AGPL-3.0-only

//! RAR container and decompression error types.

use core::fmt;

/// Errors returned while parsing or extracting a RAR archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The buffer ended before a complete structure could be read.
    Truncated,
    /// Missing or wrong `Rar!` signature.
    BadMagic,
    /// Structurally invalid header or compressed stream.
    Malformed(&'static str),
    /// A CRC32 check failed. The payload names which one.
    BadCrc(&'static str),
    /// Unimplemented RAR feature (encryption, arbitrary VM filters, RAR 7.x codec).
    Unsupported(&'static str),
}

pub type Result<T> = core::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Truncated => write!(f, "truncated RAR archive"),
            Error::BadMagic => write!(f, "not a RAR archive"),
            Error::Malformed(what) => write!(f, "malformed RAR structure: {what}"),
            Error::BadCrc(what) => write!(f, "CRC mismatch: {what}"),
            Error::Unsupported(what) => write!(f, "unsupported RAR feature: {what}"),
        }
    }
}

impl core::error::Error for Error {}
