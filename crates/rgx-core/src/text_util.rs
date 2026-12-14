// SPDX-License-Identifier: Apache-2.0

//! Shared, `#![no_std]` + `alloc` formatting, scanning, and checksum helpers.
//!
//! Consolidates small routines previously duplicated across adapter crates:
//! zero-allocation decimal integer appending ([`push_u64`], [`push_i64`]),
//! single-pass lossy UTF-8 decoding ([`push_lossy_utf8`]), slicing-by-8
//! Castagnoli CRC-32C ([`crc32c`], [`crc32c_update`], [`crc32c_parts`]), and
//! printable ASCII run scanning ([`scan_printable_runs_each`]).

use alloc::string::String;

/// Reflected CRC-32C (Castagnoli) polynomial `0x82F63B78`.
const CRC32C_POLY: u32 = 0x82F6_3B78;

const CRC32C_TABLES: [[u32; 256]; 8] = {
    let mut tables = [[0u32; 256]; 8];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut b = 0;
        while b < 8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ CRC32C_POLY
            } else {
                crc >> 1
            };
            b += 1;
        }
        tables[0][i] = crc;
        i += 1;
    }
    let mut t = 1usize;
    while t < 8 {
        let mut i = 0usize;
        while i < 256 {
            let prev = tables[t - 1][i];
            tables[t][i] = (prev >> 8) ^ tables[0][(prev & 0xFF) as usize];
            i += 1;
        }
        t += 1;
    }
    tables
};

/// Incrementally update a Castagnoli CRC-32C checksum with `data`.
///
/// Pass `0` initially; `crc32c(data) == crc32c_update(0, data)`.
#[inline]
pub fn crc32c_update(prev: u32, data: &[u8]) -> u32 {
    let mut crc = !prev;
    let mut rest = data;
    while rest.len() >= 8 {
        let lo = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]) ^ crc;
        let hi = u32::from_le_bytes([rest[4], rest[5], rest[6], rest[7]]);
        crc = CRC32C_TABLES[7][(lo & 0xFF) as usize]
            ^ CRC32C_TABLES[6][((lo >> 8) & 0xFF) as usize]
            ^ CRC32C_TABLES[5][((lo >> 16) & 0xFF) as usize]
            ^ CRC32C_TABLES[4][(lo >> 24) as usize]
            ^ CRC32C_TABLES[3][(hi & 0xFF) as usize]
            ^ CRC32C_TABLES[2][((hi >> 8) & 0xFF) as usize]
            ^ CRC32C_TABLES[1][((hi >> 16) & 0xFF) as usize]
            ^ CRC32C_TABLES[0][(hi >> 24) as usize];
        rest = &rest[8..];
    }
    for &b in rest {
        crc = (crc >> 8) ^ CRC32C_TABLES[0][((crc ^ u32::from(b)) & 0xFF) as usize];
    }
    !crc
}

/// Compute Castagnoli CRC-32C over a single byte slice.
#[inline]
pub fn crc32c(data: &[u8]) -> u32 {
    crc32c_update(0, data)
}

/// Compute Castagnoli CRC-32C across multiple scattered slices without copying.
#[inline]
pub fn crc32c_parts(parts: &[&[u8]]) -> u32 {
    let mut crc = 0u32;
    for part in parts {
        crc = crc32c_update(crc, part);
    }
    crc
}

/// Append unsigned decimal `n` to `out` without `core::fmt` overhead.
#[inline]
pub fn push_u64(out: &mut String, mut n: u64) {
    if n == 0 {
        out.push('0');
        return;
    }
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    while n > 0 {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    // SAFETY: every byte pushed in `buf[i..]` is ASCII `'0'..='9'`.
    let s = unsafe { core::str::from_utf8_unchecked(&buf[i..]) };
    out.push_str(s);
}

/// Append signed decimal `n` to `out` without `core::fmt` overhead.
#[inline]
pub fn push_i64(out: &mut String, n: i64) {
    if n < 0 {
        out.push('-');
        push_u64(out, n.wrapping_neg() as u64);
    } else {
        push_u64(out, n as u64);
    }
}

/// Append `bytes` to `out` as valid UTF-8, substituting U+FFFD for invalid runs.
#[inline]
pub fn push_lossy_utf8(out: &mut String, mut bytes: &[u8]) {
    while !bytes.is_empty() {
        match core::str::from_utf8(bytes) {
            Ok(valid) => {
                out.push_str(valid);
                break;
            }
            Err(err) => {
                let valid_len = err.valid_up_to();
                if valid_len > 0 {
                    // SAFETY: `valid_up_to()` guarantees `bytes[..valid_len]` is valid UTF-8.
                    let valid = unsafe { core::str::from_utf8_unchecked(&bytes[..valid_len]) };
                    out.push_str(valid);
                }
                out.push('\u{FFFD}');
                let step = valid_len + err.error_len().unwrap_or(bytes.len() - valid_len);
                bytes = &bytes[step..];
            }
        }
    }
}

/// Scan maximal printable ASCII runs (`0x20..=0x7E` or `\t`) of length `>= min_len`,
/// including any trailing run at EOF. Returns `false` immediately if `on_run` returns `false`.
pub fn scan_printable_runs_each(
    data: &[u8],
    min_len: usize,
    mut on_run: impl FnMut(&[u8]) -> bool,
) -> bool {
    let min_len = min_len.max(1);
    let mut start: Option<usize> = None;
    for (i, &b) in data.iter().enumerate() {
        let is_ok = (0x20..=0x7E).contains(&b) || b == b'\t';
        if is_ok {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take()
            && i - s >= min_len
            && !on_run(&data[s..i])
        {
            return false;
        }
    }
    if let Some(s) = start
        && data.len() - s >= min_len
        && !on_run(&data[s..])
    {
        return false;
    }
    true
}

/// Read a little-endian `u16` at `off`, returning `None` if out of bounds.
#[inline]
pub fn le16(data: &[u8], off: usize) -> Option<u16> {
    let bytes: [u8; 2] = data.get(off..off.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

/// Read a little-endian `u32` at `off`, returning `None` if out of bounds.
#[inline]
pub fn le32(data: &[u8], off: usize) -> Option<u32> {
    let bytes: [u8; 4] = data.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

/// Read a little-endian `u64` at `off`, returning `None` if out of bounds.
#[inline]
pub fn le64(data: &[u8], off: usize) -> Option<u64> {
    let bytes: [u8; 8] = data.get(off..off.checked_add(8)?)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

/// Read a big-endian `u16` at `off`, returning `None` if out of bounds.
#[inline]
pub fn be16(data: &[u8], off: usize) -> Option<u16> {
    let bytes: [u8; 2] = data.get(off..off.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_be_bytes(bytes))
}

/// Read a big-endian `u32` at `off`, returning `None` if out of bounds.
#[inline]
pub fn be32(data: &[u8], off: usize) -> Option<u32> {
    let bytes: [u8; 4] = data.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_be_bytes(bytes))
}

/// Read a big-endian `u64` at `off`, returning `None` if out of bounds.
#[inline]
pub fn be64(data: &[u8], off: usize) -> Option<u64> {
    let bytes: [u8; 8] = data.get(off..off.checked_add(8)?)?.try_into().ok()?;
    Some(u64::from_be_bytes(bytes))
}

/// Search `hay[start..]` for exact byte slice `needle` using `memmem`, returning an
/// offset relative to the start of `hay`.
#[inline]
pub fn find_from(hay: &[u8], start: usize, needle: &[u8]) -> Option<usize> {
    let tail = hay.get(start..)?;
    if needle.is_empty() {
        return Some(start);
    }
    crate::memchr::memmem::find(tail, needle).map(|rel| start + rel)
}

/// Search `hay[start..]` case-insensitively for `needle` (ASCII), returning an
/// offset relative to the start of `hay`.
#[inline]
pub fn find_ascii_ci(hay: &[u8], start: usize, needle: &[u8]) -> Option<usize> {
    let tail = hay.get(start..)?;
    if needle.is_empty() {
        return Some(start);
    }
    let first_lo = needle[0].to_ascii_lowercase();
    let first_hi = needle[0].to_ascii_uppercase();
    let mut pos = 0usize;
    while pos + needle.len() <= tail.len() {
        let limit = tail.len() - needle.len() + 1;
        let rel = if first_lo == first_hi {
            crate::memchr::memchr(first_lo, &tail[pos..limit])
        } else {
            crate::memchr::memchr2(first_lo, first_hi, &tail[pos..limit])
        };
        let r = rel?;
        let hit = pos + r;
        if tail[hit..hit + needle.len()].eq_ignore_ascii_case(needle) {
            return Some(start + hit);
        }
        pos = hit + 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn crc32c_known_vectors() {
        assert_eq!(crc32c(b""), 0);
        assert_eq!(crc32c(b"a"), 0xc1d0_4330);
        assert_eq!(crc32c(b"123456789"), 0xe306_9283);
        assert_eq!(crc32c_parts(&[b"123", b"45", b"6789"]), 0xe306_9283);
    }

    #[test]
    fn push_ints_and_lossy_utf8_match_std_fmt() {
        let mut s = String::new();
        for &v in &[0u64, 1, 9, 42, u64::MAX] {
            push_u64(&mut s, v);
            s.push(',');
        }
        assert_eq!(s, "0,1,9,42,18446744073709551615,");

        let mut si = String::new();
        for &v in &[i64::MIN, -12345, -1, 0, 7, i64::MAX] {
            push_i64(&mut si, v);
            si.push(',');
        }
        assert_eq!(
            si,
            "-9223372036854775808,-12345,-1,0,7,9223372036854775807,"
        );

        let mut u = String::new();
        push_lossy_utf8(&mut u, b"hi\xffthere\xf0\x9f");
        assert_eq!(u, "hi\u{FFFD}there\u{FFFD}");
    }

    #[test]
    fn scan_printable_runs_emits_trailing_and_stops_early() {
        let mut runs = Vec::new();
        let finished = scan_printable_runs_each(b"\x00abcd\x01efgh", 4, |r| {
            runs.push(r.to_vec());
            true
        });
        assert!(finished);
        assert_eq!(runs, alloc::vec![b"abcd".to_vec(), b"efgh".to_vec()]);

        let mut first_only = Vec::new();
        let finished2 = scan_printable_runs_each(b"abcd\x00efgh", 4, |r| {
            first_only.push(r.to_vec());
            false
        });
        assert!(!finished2);
        assert_eq!(first_only.len(), 1);
    }
}
