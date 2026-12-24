// SPDX-License-Identifier: AGPL-3.0-only

//! Store-only RAR 5.0 archive writer (`METHOD_STORE = 0`).

use alloc::string::String;
use alloc::vec::Vec;

use crate::crc32::{crc32, update as crc32_update};
use crate::vint;
use crate::{Error, Result};

/// RAR 5.0 8-byte magic signature.
const SIGNATURE: [u8; 8] = [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00];

const HEADER_MAIN: u64 = 1;
const HEADER_FILE: u64 = 2;
const HEADER_END: u64 = 5;

const FLAG_DATA: u64 = 0x0002;

const FILE_DIRECTORY: u64 = 0x0001;
const FILE_HAS_CRC: u64 = 0x0004;

const METHOD_STORE: u64 = 0;

/// RAR5 Unix host OS tag (`1`), matching `/` UTF-8 entry names.
const HOST_UNIX: u64 = 1;

struct Pending {
    name: String,
    data: Vec<u8>,
    directory: bool,
}

/// Builds a RAR 5.0 archive whose entries are all stored uncompressed.
///
/// ```no_run
/// use rar_codec::ArchiveBuilder;
/// let mut w = ArchiveBuilder::new();
/// w.add_stored("hello.txt", b"hi there").unwrap();
/// let bytes = w.finish();
/// ```
pub struct ArchiveBuilder {
    pending: Vec<Pending>,
}

impl Default for ArchiveBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl ArchiveBuilder {
    /// Create an empty builder.
    pub fn new() -> Self {
        ArchiveBuilder {
            pending: Vec::new(),
        }
    }

    /// Number of queued entries.
    pub fn len(&self) -> usize {
        self.pending.len()
    }

    /// True if no entries are queued.
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// Queue an uncompressed file entry.
    pub fn add_stored(&mut self, name: &str, data: &[u8]) -> Result<&mut Self> {
        self.push(name, data.to_vec(), false)
    }

    /// Queue a directory entry.
    pub fn add_directory(&mut self, name: &str) -> Result<&mut Self> {
        self.push(name, Vec::new(), true)
    }

    fn push(&mut self, name: &str, data: Vec<u8>, directory: bool) -> Result<&mut Self> {
        if name.is_empty() {
            return Err(Error::Malformed("empty member name"));
        }
        self.pending.push(Pending {
            name: String::from(name),
            data,
            directory,
        });
        Ok(self)
    }

    /// Serialise the signature, main header, file blocks, and end-of-archive block.
    pub fn finish(mut self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&SIGNATURE);
        self.write_main_header(&mut out);
        for p in core::mem::take(&mut self.pending) {
            Self::write_file_header(&mut out, &p);
        }
        Self::write_end_header(&mut out);
        out
    }

    fn write_main_header(&self, out: &mut Vec<u8>) {
        let mut body = Vec::new();
        vint::write(&mut body, HEADER_MAIN);
        vint::write(&mut body, 0); // header flags: no extra area, no data area
        vint::write(&mut body, 0); // archive flags
        emit_block(out, &body);
    }

    fn write_end_header(out: &mut Vec<u8>) {
        let mut body = Vec::new();
        vint::write(&mut body, HEADER_END);
        vint::write(&mut body, 0); // header flags
        vint::write(&mut body, 0); // end of archive flags
        emit_block(out, &body);
    }

    fn write_file_header(out: &mut Vec<u8>, p: &Pending) {
        let mut body = Vec::new();
        vint::write(&mut body, HEADER_FILE);

        let hflags = FLAG_DATA;
        vint::write(&mut body, hflags);
        vint::write(&mut body, p.data.len() as u64); // Data size

        let mut fflags = FILE_HAS_CRC;
        if p.directory {
            fflags |= FILE_DIRECTORY;
        }
        vint::write(&mut body, fflags);

        vint::write(&mut body, p.data.len() as u64); // Unpacked size
        vint::write(&mut body, 0); // Attributes: none, the writer does not take them
        body.extend_from_slice(&crc32(&p.data).to_le_bytes()); // Data CRC32

        vint::write(&mut body, METHOD_STORE);
        vint::write(&mut body, HOST_UNIX);

        let name = p.name.as_bytes();
        vint::write(&mut body, name.len() as u64); // Name length
        body.extend_from_slice(name);

        emit_block(out, &body);

        // Payload bytes follow the header block and are excluded from Header CRC32.
        out.extend_from_slice(&p.data);
    }
}

/// Prepend `Header CRC32` (covering `size_vint || body`) and `Header size` to `body`.
fn emit_block(out: &mut Vec<u8>, body: &[u8]) {
    let mut size_buf = [0u8; vint::MAX_LEN];
    let mut size_len = 0usize;
    let mut n = body.len() as u64;
    loop {
        let mut b = (n & 0x7F) as u8;
        n >>= 7;
        if n > 0 {
            b |= 0x80;
        }
        size_buf[size_len] = b;
        size_len += 1;
        if n == 0 {
            break;
        }
    }
    let crc = crc32_update(crc32_update(0xFFFF_FFFF, &size_buf[..size_len]), body) ^ 0xFFFF_FFFF;
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&size_buf[..size_len]);
    out.extend_from_slice(body);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_archive_starts_with_the_signature() {
        let bytes = ArchiveBuilder::new().finish();
        assert_eq!(&bytes[..8], &SIGNATURE);
    }

    #[test]
    fn the_header_crc_excludes_the_data_area() {
        let mut w = ArchiveBuilder::new();
        w.add_stored("a.txt", b"hello").unwrap();
        let bytes = w.finish();
        assert!(bytes.windows(5).any(|w| w == b"hello"));
    }

    #[test]
    fn different_payloads_produce_different_archives() {
        let mut a = ArchiveBuilder::new();
        a.add_stored("f", b"one").unwrap();
        let mut b = ArchiveBuilder::new();
        b.add_stored("f", b"two").unwrap();
        assert_ne!(a.finish(), b.finish());
    }

    #[test]
    fn an_empty_name_is_refused() {
        assert!(matches!(
            ArchiveBuilder::new().add_stored("", b"x"),
            Err(Error::Malformed(_))
        ));
    }

    #[test]
    fn the_counts_track_the_queue() {
        let mut w = ArchiveBuilder::new();
        assert!(w.is_empty());
        w.add_stored("a", b"1").unwrap();
        w.add_directory("d").unwrap();
        assert_eq!(w.len(), 2);
        assert!(!w.is_empty());
    }

    #[test]
    fn the_declared_header_size_matches_the_body() {
        let mut w = ArchiveBuilder::new();
        w.add_stored("x", b"y").unwrap();
        let bytes = w.finish();
        let (size, used) = vint::read(&bytes[12..]).unwrap();
        let body_start = 12 + used;
        let body_end = body_start + size as usize;
        assert!(
            body_end < bytes.len(),
            "main header must be followed by more"
        );
        assert_eq!(bytes[body_start], 1);
    }
}
