// SPDX-License-Identifier: AGPL-3.0-only

//! Cryptographic primitives required by the PDF standard security handler
//! (ISO 32000-1 §7.6.3, ISO 32000-2 §7.6.4): AES-128/256 CBC, MD5, RC4, and SHA-384/512.

pub mod aes;
pub mod md5;
pub mod rc4;
pub mod sha512;
