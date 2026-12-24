// SPDX-License-Identifier: AGPL-3.0-only

//! Compression error types.

use alloc::string::String;
use core::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CompressError {
    InvalidFormat(&'static str),
    CorruptedData(&'static str),
    UnexpectedEof,
    BufferTooSmall,
    InvalidLevel(u8),
    CrcMismatch { expected: u32, actual: u32 },
    Unsupported(&'static str),
    UnsupportedFormat(String),
    DecompressionFailed(String),
    InternalError(&'static str),
}

impl fmt::Display for CompressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFormat(msg) => write!(f, "invalid format: {msg}"),
            Self::CorruptedData(msg) => write!(f, "corrupted data: {msg}"),
            Self::UnexpectedEof => write!(f, "unexpected end of input"),
            Self::BufferTooSmall => write!(f, "output buffer too small"),
            Self::InvalidLevel(level) => write!(f, "invalid compression level: {level}"),
            Self::CrcMismatch { expected, actual } => {
                write!(
                    f,
                    "CRC mismatch: expected {expected:#08x}, got {actual:#08x}"
                )
            }
            Self::Unsupported(msg) => write!(f, "unsupported: {msg}"),
            Self::UnsupportedFormat(msg) => write!(f, "unsupported format: {msg}"),
            Self::DecompressionFailed(msg) => write!(f, "decompression failed: {msg}"),
            Self::InternalError(msg) => write!(f, "internal error: {msg}"),
        }
    }
}

impl core::error::Error for CompressError {}

pub type CompressResult<T> = core::result::Result<T, CompressError>;
