// SPDX-License-Identifier: AGPL-3.0-only

//! Minimal 8-bit greyscale PNG encoder using stored (uncompressed) zlib IDAT blocks.

use alloc::vec::Vec;

use crate::compress::crc32;

const SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

/// Encodes a row-major 8-bit greyscale image (`pixels.len() == width * height`) as a PNG.
pub fn encode_gray8(width: u32, height: u32, pixels: &[u8]) -> Option<Vec<u8>> {
    let w = width as usize;
    let h = height as usize;
    if w == 0 || h == 0 || w.checked_mul(h)? != pixels.len() {
        return None;
    }

    // Prefix each scanline with filter type 0 (None).
    let mut raw = Vec::with_capacity(h * (w + 1));
    for row in pixels.chunks_exact(w) {
        raw.push(0);
        raw.extend_from_slice(row);
    }

    let mut out = Vec::new();
    out.extend_from_slice(&SIGNATURE);

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 0, 0, 0, 0]); // depth 8, greyscale, no interlace
    chunk(&mut out, b"IHDR", &ihdr);
    chunk(&mut out, b"IDAT", &zlib_stored(&raw));
    chunk(&mut out, b"IEND", &[]);

    Some(out)
}

/// Wraps `data` in an RFC 1950 zlib stream of uncompressed DEFLATE stored blocks (`<= 65535` B each).
fn zlib_stored(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + data.len() / 65535 * 5 + 16);
    out.push(0x78);
    out.push(0x01);
    if data.is_empty() {
        out.extend_from_slice(&[0x01, 0x00, 0x00, 0xFF, 0xFF]);
    } else {
        let mut rest = data;
        while !rest.is_empty() {
            let take = rest.len().min(0xFFFF);
            let last = take == rest.len();
            out.push(u8::from(last));
            out.extend_from_slice(&(take as u16).to_le_bytes());
            out.extend_from_slice(&(!(take as u16)).to_le_bytes());
            out.extend_from_slice(&rest[..take]);
            rest = &rest[take..];
        }
    }
    out.extend_from_slice(&adler32(data).to_be_bytes());
    out
}

fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], body: &[u8]) {
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    let start = out.len();
    out.extend_from_slice(kind);
    out.extend_from_slice(body);
    // Chunk CRC32 covers `kind || body`, excluding the 4-byte length prefix.
    out.extend_from_slice(&crc32::crc32(&out[start..]).to_be_bytes());
}

#[cfg(feature = "zlib")]
#[inline]
fn adler32(data: &[u8]) -> u32 {
    crate::compress::zlib::adler32(data)
}

#[cfg(not(feature = "zlib"))]
fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let (mut a, mut b) = (1u32, 0u32);
    // Defer modulo up to NMAX = 5552 bytes without overflowing u32.
    for chunk in data.chunks(5552) {
        for byte in chunk {
            a += *byte as u32;
            b += a;
        }
        a %= MOD;
        b %= MOD;
    }
    (b << 16) | a
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn chunks(png: &[u8]) -> Vec<(alloc::string::String, Vec<u8>)> {
        assert_eq!(&png[..8], &SIGNATURE, "signature");
        let mut out = vec![];
        let mut i = 8;
        while i + 8 <= png.len() {
            let len = u32::from_be_bytes(png[i..i + 4].try_into().unwrap()) as usize;
            let kind = alloc::string::String::from_utf8_lossy(&png[i + 4..i + 8]).into_owned();
            let body = png[i + 8..i + 8 + len].to_vec();
            out.push((kind, body));
            i += 12 + len;
        }
        out
    }

    fn inflate_stored(z: &[u8]) -> Vec<u8> {
        assert_eq!(&z[..2], &[0x78, 0x01], "zlib header");
        let mut out = vec![];
        let mut i = 2;
        while i < z.len() - 4 {
            assert_eq!(z[i] & 0x06, 0, "stored blocks only");
            let n = u16::from_le_bytes([z[i + 1], z[i + 2]]) as usize;
            out.extend_from_slice(&z[i + 5..i + 5 + n]);
            i += 5 + n;
        }
        assert_eq!(
            adler32(&out),
            u32::from_be_bytes(z[z.len() - 4..].try_into().unwrap())
        );
        out
    }

    #[test]
    fn a_one_pixel_image_round_trips_through_the_chunk_structure() {
        let png = encode_gray8(1, 1, &[0x5A]).expect("encoded");
        let cs = chunks(&png);
        assert_eq!(cs.len(), 3, "IHDR, IDAT, IEND");
        assert_eq!(cs[0].0, "IHDR");
        assert_eq!(cs[2].0, "IEND");
        assert_eq!(cs[1].1, zlib_stored(&[0x00, 0x5A]));
    }

    #[test]
    fn the_header_declares_the_size_and_depth_the_pixels_have() {
        let pixels = vec![7u8; 4 * 3];
        let png = encode_gray8(4, 3, &pixels).expect("encoded");
        let cs = chunks(&png);
        let ihdr = &cs[0].1;
        assert_eq!(&ihdr[0..4], &4u32.to_be_bytes(), "width");
        assert_eq!(&ihdr[4..8], &3u32.to_be_bytes(), "height");
        assert_eq!(ihdr[8], 8, "bit depth");
        assert_eq!(ihdr[9], 0, "colour type 0 is greyscale");
        assert_eq!(ihdr[12], 0, "interlace 0 is none");
    }

    #[test]
    fn every_row_is_filtered_and_the_pixels_survive_in_order() {
        let pixels = vec![1u8, 2, 3, 200, 201, 202];
        let png = encode_gray8(3, 2, &pixels).expect("encoded");
        let raw = inflate_stored(&chunks(&png)[1].1);
        assert_eq!(raw, vec![0, 1, 2, 3, 0, 200, 201, 202]);
    }

    #[test]
    fn a_payload_larger_than_one_stored_block_comes_back_whole() {
        let w = 70_000u32;
        let pixels: Vec<u8> = (0..w).map(|i| (i % 251) as u8).collect();
        let png = encode_gray8(w, 1, &pixels).expect("encoded");
        let raw = inflate_stored(&chunks(&png)[1].1);
        let mut expect = vec![0u8];
        expect.extend_from_slice(&pixels);
        assert_eq!(raw, expect);
    }

    #[test]
    fn a_pixel_count_that_disagrees_with_the_dimensions_is_refused() {
        assert!(encode_gray8(4, 4, &[0u8; 15]).is_none(), "one byte short");
        assert!(encode_gray8(4, 4, &[0u8; 17]).is_none(), "one byte long");
        assert!(encode_gray8(0, 4, &[]).is_none(), "zero width");
        assert!(encode_gray8(4, 0, &[]).is_none(), "zero height");
    }

    #[test]
    fn the_adler_of_the_empty_input_is_its_defined_starting_value() {
        assert_eq!(adler32(b""), 1, "RFC 1950: A(0) = 1, B(0) = 0");
    }
}
