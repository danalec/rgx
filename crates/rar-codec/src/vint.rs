// SPDX-License-Identifier: AGPL-3.0-only

//! RAR 5.0 base-128 little-endian variable-length integers (up to 10 bytes for `u64`).

use alloc::vec::Vec;

use crate::{Error, Result};

/// Maximum encoded byte length of a 64-bit RAR vint (`ceil(64 / 7)`).
pub const MAX_LEN: usize = 10;

/// Decode a vint from `data`, returning `(value, bytes_consumed)`.
#[inline]
pub fn read(data: &[u8]) -> Result<(u64, usize)> {
    let first = *data.first().ok_or(Error::Truncated)?;
    if first & 0x80 == 0 {
        return Ok((u64::from(first), 1));
    }
    read_multibyte(data, 0, first)
}

/// Decode a vint at `data[*cursor..]` and advance `*cursor`.
#[inline]
pub fn read_r(data: &[u8], cursor: &mut usize) -> Result<u64> {
    let start = *cursor;
    let first = *data.get(start).ok_or(Error::Truncated)?;
    let (v, used) = if first & 0x80 == 0 {
        (u64::from(first), 1)
    } else {
        read_multibyte(data, start, first)?
    };
    *cursor = start + used;
    Ok(v)
}

fn read_multibyte(data: &[u8], start: usize, first: u8) -> Result<(u64, usize)> {
    let mut value = u64::from(first & 0x7f);
    let mut shift = 7u32;
    for i in 1..MAX_LEN {
        let b = *data.get(start + i).ok_or(Error::Truncated)?;
        // Reject overflow past 64 bits on the 10th byte.
        let payload = u64::from(b & 0x7f);
        if shift == 63 && payload > 1 {
            return Err(Error::Malformed("vint exceeds 64 bits"));
        }
        value |= payload << shift;
        if b & 0x80 == 0 {
            return Ok((value, i + 1));
        }
        shift += 7;
    }
    Err(Error::Malformed("vint longer than 10 bytes"))
}

/// Encoded byte length of `v` (`1..=10`).
#[inline]
pub fn len(v: u64) -> usize {
    match v {
        0..=0x7f => 1,
        0x80..=0x3fff => 2,
        0x4000..=0x1f_ffff => 3,
        0x20_0000..=0xfff_ffff => 4,
        0x1000_0000..=0x7_ffff_ffff => 5,
        0x8_0000_0000..=0x3ff_ffff_ffff => 6,
        0x400_0000_0000..=0x1_ffff_ffff_ffff => 7,
        0x2_0000_0000_0000..=0xff_ffff_ffff_ffff => 8,
        0x100_0000_0000_0000..=0x7fff_ffff_ffff_ffff => 9,
        _ => 10,
    }
}

/// Append `v` to `out` in minimal RAR vint encoding.
#[inline]
pub fn write(out: &mut Vec<u8>, v: u64) {
    out.reserve(len(v));
    if v < 0x80 {
        out.push(v as u8);
        return;
    }
    let mut rest = v;
    while rest >= 0x80 {
        out.push(((rest & 0x7f) as u8) | 0x80);
        rest >>= 7;
    }
    out.push(rest as u8);
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    #[test]
    fn round_trips_at_every_byte_width() {
        for width in 1..=10u32 {
            let v = if width == 10 {
                u64::MAX
            } else {
                (1u64 << (7 * width)) - 1
            };
            assert_eq!(len(v), width as usize, "len disagrees at width {width}");
            let mut buf = Vec::new();
            write(&mut buf, v);
            assert_eq!(
                buf.len(),
                width as usize,
                "encode disagrees at width {width}"
            );
            let (got, used) = read(&buf).unwrap();
            assert_eq!(got, v);
            assert_eq!(used, width as usize);
        }
    }

    #[test]
    fn continuation_flag_is_set_except_on_the_last_byte() {
        let mut buf = Vec::new();
        write(&mut buf, 0x3fff); // two bytes
        assert_eq!(buf.len(), 2);
        assert_ne!(buf[0] & 0x80, 0);
        assert_eq!(buf[1] & 0x80, 0);
    }

    #[test]
    fn a_padded_zero_decodes_to_zero() {
        let (v, used) = read(&[0x80, 0x80, 0x00]).unwrap();
        assert_eq!((v, used), (0, 3));
    }

    #[test]
    fn a_buffer_ending_mid_sequence_is_truncated() {
        assert_eq!(read(&[0x80]), Err(Error::Truncated));
        assert_eq!(read(&[0x80, 0x80]), Err(Error::Truncated));
        assert_eq!(read(&[]), Err(Error::Truncated));
    }

    #[test]
    fn eleven_bytes_is_malformed() {
        let mut buf = vec![0x80u8; 11];
        buf.push(0x00);
        assert!(matches!(read(&buf), Err(Error::Malformed(_))));
    }

    #[test]
    fn a_tenth_byte_carrying_bits_past_63_is_malformed() {
        let mut buf = vec![0x80u8; 9];
        buf.push(0x02);
        assert!(matches!(read(&buf), Err(Error::Malformed(_))));
    }

    #[test]
    fn len_matches_the_encoded_form_at_boundaries() {
        for v in [
            0,
            1,
            0x7f,
            0x80,
            0x3fff,
            0x4000,
            0x1f_ffff,
            0x20_0000,
            u64::MAX,
        ] {
            let mut buf = Vec::new();
            write(&mut buf, v);
            assert_eq!(len(v), buf.len(), "len disagrees for {v:#x}");
        }
    }

    #[test]
    fn read_r_agrees_with_read_at_every_width() {
        for v in [0u64, 1, 0x7f, 0x80, 0x3fff, 0x1f_ffff, u64::MAX] {
            let mut buf = Vec::new();
            write(&mut buf, v);
            let mut framed = vec![0x11u8; 4];
            framed.extend_from_slice(&buf);
            framed.extend_from_slice(&[0x22; 4]);
            let mut cursor = 4;
            let got = read_r(&framed, &mut cursor).unwrap();
            assert_eq!(got, v);
            assert_eq!(cursor, 4 + buf.len());
        }
    }

    #[test]
    fn read_r_past_the_end_is_truncated() {
        let mut cursor = 3;
        assert_eq!(read_r(&[0x01, 0x02], &mut cursor), Err(Error::Truncated));
        assert_eq!(cursor, 3);
    }
}
