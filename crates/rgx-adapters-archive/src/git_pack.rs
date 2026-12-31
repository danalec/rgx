// SPDX-License-Identifier: AGPL-3.0-only

//! Git packfile (.pack) adapter.
//!
//! Indexes and extracts Git objects (blobs, commits, tags) from Git packfiles.
//! Git pack format specification:
//! - 4-byte signature: 'PACK' (0x5041434B)
//! - 4-byte version: 2 (0x00000002)
//! - 4-byte number of objects (big-endian)
//! - Object entries:
//!   - Variable-length type and size header
//!   - Compressed zlib deflate stream
//! - 20-byte SHA-1 checksum at the end

use crate::budget::MemberSink;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rgx_core::compress::zlib::ZlibDecoder;
use rgx_core::{Adapter, Outcome, Result, bail, decline};

pub struct GitPack;

impl Adapter for GitPack {
    fn name(&self) -> &'static str {
        "git-pack"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["pack"]
    }

    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        let mut sink = MemberSink::new();
        git_pack_for_each(data, &mut sink, |s, name, bytes| s.push(name, bytes))?;
        Ok(Outcome::Members(sink.finish()))
    }

    fn extract_stream(
        &self,
        data: &[u8],
        _path: &str,
        on_outcome: &mut dyn FnMut(Outcome) -> bool,
    ) -> Result<()> {
        let mut sink = MemberSink::new();
        let mut emitted = false;
        let mut stopped_early = false;
        git_pack_for_each(data, &mut sink, |s, name, bytes| {
            if !s.account(bytes.len()) {
                return false;
            }
            emitted = true;
            if !on_outcome(Outcome::Members(alloc::vec![(name, bytes)])) {
                stopped_early = true;
                return false;
            }
            true
        })?;
        if !stopped_early {
            let trailing = sink.finish();
            if !trailing.is_empty() || !emitted {
                let _ = on_outcome(Outcome::Members(trailing));
            }
        }
        Ok(())
    }
}

fn git_pack_for_each(
    data: &[u8],
    sink: &mut MemberSink,
    mut on_object: impl FnMut(&mut MemberSink, String, Vec<u8>) -> bool,
) -> Result<()> {
    if data.len() < 12 || &data[..4] != b"PACK" {
        decline!("not a Git packfile (bad magic)");
    }

    let version = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    if version != 2 && version != 3 {
        bail!("unsupported Git pack version: {version}");
    }

    let num_objects = u32::from_be_bytes([data[8], data[9], data[10], data[11]]) as usize;
    let mut pos = 12usize;
    let zlib = ZlibDecoder::new();
    let mut skip_left = sink.remaining_bytes();

    for i in 0..num_objects {
        let pack_body_end = data.len().saturating_sub(20);
        if pos >= pack_body_end {
            break;
        }

        let b = data[pos];
        pos += 1;
        let obj_type = (b >> 4) & 0x07;
        let mut size = (b & 0x0F) as u64;
        let mut shift = 4u32;
        let mut more = (b & 0x80) != 0;
        let mut var_bytes = 1usize;

        while more && var_bytes < 10 && pos < pack_body_end {
            let next = data[pos];
            pos += 1;
            var_bytes += 1;
            if shift < 64 {
                size |= ((next & 0x7F) as u64) << shift;
            }
            shift += 7;
            more = (next & 0x80) != 0;
        }
        if more {
            break;
        }

        match obj_type {
            1 | 3 | 4 => {
                if !sink.reserve(size) {
                    break;
                }
                let cap = (1u64 << 24).min(sink.remaining_bytes());
                match zlib.decode_bounded_with_consumed(&data[pos..], cap) {
                    Ok((decompressed, consumed)) => {
                        pos += consumed;
                        if !decompressed.bytes.is_empty() {
                            let prefix = match obj_type {
                                1 => "commit",
                                3 => "blob",
                                4 => "tag",
                                _ => "obj",
                            };
                            let name = format!("{prefix}_{i:05}");
                            if !on_object(sink, name, decompressed.bytes) {
                                break;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
            2 | 6 | 7 => {
                if obj_type == 6 {
                    if pos >= data.len() {
                        break;
                    }
                    let mut b = data[pos];
                    pos += 1;
                    let mut obytes = 1usize;
                    while (b & 0x80) != 0 && obytes < 10 && pos < data.len() {
                        b = data[pos];
                        pos += 1;
                        obytes += 1;
                    }
                    if (b & 0x80) != 0 {
                        break;
                    }
                } else if obj_type == 7 {
                    let Some(next) = pos.checked_add(20) else {
                        break;
                    };
                    if next > data.len() {
                        break;
                    }
                    pos = next;
                }
                let cap = (1u64 << 24).min(skip_left);
                match zlib.decode_stream(&data[pos..], cap, |chunk| {
                    let n = chunk.len() as u64;
                    if n > skip_left {
                        skip_left = 0;
                        false
                    } else {
                        skip_left -= n;
                        true
                    }
                }) {
                    Ok((stopped, consumed)) => {
                        pos += consumed;
                        if stopped {
                            sink.stop(crate::budget::Stopped::Bytes);
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            _ => break,
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;
    use rgx_core::compress::zlib::ZlibEncoder;

    #[test]
    fn extracts_blob_from_pack() {
        crate::budget::testing::locked(|| {
            let content = b"hello git blob content\n";
            let compressed = ZlibEncoder::new().encode(content);

            let mut pack = Vec::new();
            pack.extend_from_slice(b"PACK");
            pack.extend_from_slice(&2u32.to_be_bytes()); // version 2
            pack.extend_from_slice(&1u32.to_be_bytes()); // 1 object

            // OBJ_BLOB = 3
            let size = content.len();
            let hdr_byte = (3 << 4) | ((size as u8) & 0x0F);
            if size > 15 {
                pack.push(hdr_byte | 0x80);
                pack.push((size >> 4) as u8);
            } else {
                pack.push(hdr_byte);
            }
            pack.extend_from_slice(&compressed);
            // 20-byte dummy trailer
            pack.extend_from_slice(&[0u8; 20]);

            let outcome = GitPack.extract(&pack, "test.pack").unwrap();
            match outcome {
                Outcome::Members(m) => {
                    assert_eq!(m.len(), 1);
                    assert_eq!(m[0].0, "blob_00000");
                    assert_eq!(m[0].1, content);
                }
                _ => panic!("expected Members outcome"),
            }
        })
    }

    #[test]
    fn rejects_non_pack() {
        crate::budget::testing::locked(|| {
            assert!(GitPack.extract(b"not a pack", "test.pack").is_err());
        })
    }

    #[test]
    fn extract_stream_halts_after_first_object() {
        crate::budget::testing::locked(|| {
            let content1 = b"first blob payload\n";
            let content2 = b"second blob payload\n";
            let c1 = ZlibEncoder::new().encode(content1);
            let c2 = ZlibEncoder::new().encode(content2);
            let mut pack = Vec::new();
            pack.extend_from_slice(b"PACK");
            pack.extend_from_slice(&2u32.to_be_bytes());
            pack.extend_from_slice(&2u32.to_be_bytes());
            for (content, comp) in [(content1.as_slice(), &c1), (content2.as_slice(), &c2)] {
                let size = content.len();
                let hdr_byte = (3 << 4) | ((size as u8) & 0x0F);
                if size > 15 {
                    pack.push(hdr_byte | 0x80);
                    pack.push((size >> 4) as u8);
                } else {
                    pack.push(hdr_byte);
                }
                pack.extend_from_slice(comp);
            }
            pack.extend_from_slice(&[0u8; 20]);

            let mut seen = Vec::new();
            GitPack
                .extract_stream(&pack, "test.pack", &mut |outcome| {
                    if let Outcome::Members(m) = outcome {
                        seen.extend(m.into_iter().map(|(n, _)| n));
                    }
                    false
                })
                .expect("git pack stream");
            assert_eq!(seen, vec!["blob_00000"]);
        })
    }
}
