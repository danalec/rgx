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
#[cfg(any(test, not(all(target_arch = "aarch64", target_feature = "crc"))))]
const CRC32C_POLY: u32 = 0x82F6_3B78;

#[cfg(any(test, not(all(target_arch = "aarch64", target_feature = "crc"))))]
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
/// Uses hardware `SSE4.2` (`_mm_crc32_u64`/`_mm_crc32_u8`) on x86_64 and ARMv8
/// `crc` (`__crc32cd`/`__crc32cb`) on aarch64 when available, falling back to
/// slicing-by-8. Pass `0` initially; `crc32c(data) == crc32c_update(0, data)`.
#[inline]
pub fn crc32c_update(prev: u32, data: &[u8]) -> u32 {
    #[cfg(target_arch = "x86_64")]
    {
        if crate::detect::sse4_2() {
            // SAFETY: guarded by `crate::detect::sse4_2()`.
            return unsafe { crc32c_sse42(prev, data) };
        }
    }
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    {
        // SAFETY: `target_feature = "crc"` is enabled at compile time.
        unsafe { crc32c_aarch64(prev, data) }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
    {
        crc32c_scalar(prev, data)
    }
}

#[cfg(any(test, not(all(target_arch = "aarch64", target_feature = "crc"))))]
#[inline]
fn crc32c_scalar(prev: u32, data: &[u8]) -> u32 {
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

#[cfg(target_arch = "x86_64")]
#[inline(never)]
#[target_feature(enable = "sse4.2")]
unsafe fn crc32c_sse42(prev: u32, data: &[u8]) -> u32 {
    use core::arch::x86_64::{_mm_crc32_u8, _mm_crc32_u32, _mm_crc32_u64};
    unsafe {
        let mut crc = u64::from(!prev);
        let mut p = data.as_ptr();
        let mut rem = data.len();
        while rem >= 32 {
            crc = _mm_crc32_u64(crc, p.cast::<u64>().read_unaligned().to_le());
            crc = _mm_crc32_u64(crc, p.add(8).cast::<u64>().read_unaligned().to_le());
            crc = _mm_crc32_u64(crc, p.add(16).cast::<u64>().read_unaligned().to_le());
            crc = _mm_crc32_u64(crc, p.add(24).cast::<u64>().read_unaligned().to_le());
            p = p.add(32);
            rem -= 32;
        }
        while rem >= 8 {
            crc = _mm_crc32_u64(crc, p.cast::<u64>().read_unaligned().to_le());
            p = p.add(8);
            rem -= 8;
        }
        let mut c32 = crc as u32;
        if rem >= 4 {
            c32 = _mm_crc32_u32(c32, p.cast::<u32>().read_unaligned().to_le());
            p = p.add(4);
            rem -= 4;
        }
        while rem > 0 {
            c32 = _mm_crc32_u8(c32, *p);
            p = p.add(1);
            rem -= 1;
        }
        !c32
    }
}

#[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
#[inline(never)]
unsafe fn crc32c_aarch64(prev: u32, data: &[u8]) -> u32 {
    use core::arch::aarch64::{__crc32cb, __crc32cd, __crc32ch, __crc32cw};
    unsafe {
        let mut crc = !prev;
        let mut p = data.as_ptr();
        let mut rem = data.len();
        while rem >= 8 {
            crc = __crc32cd(crc, p.cast::<u64>().read_unaligned().to_le());
            p = p.add(8);
            rem -= 8;
        }
        if rem >= 4 {
            crc = __crc32cw(crc, p.cast::<u32>().read_unaligned().to_le());
            p = p.add(4);
            rem -= 4;
        }
        if rem >= 2 {
            crc = __crc32ch(crc, p.cast::<u16>().read_unaligned().to_le());
            p = p.add(2);
            rem -= 2;
        }
        if rem == 1 {
            crc = __crc32cb(crc, *p);
        }
        !crc
    }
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
///
/// Uses AVX-512BW (64 B/iter), AVX2 (32 B/iter), or NEON (16 B/iter) to skip all-binary and
/// all-printable chunks in a single bitmask test.
pub fn scan_printable_runs_each(
    data: &[u8],
    min_len: usize,
    mut on_run: impl FnMut(&[u8]) -> bool,
) -> bool {
    let min_len = min_len.max(1);
    let mut start: Option<usize> = None;
    let mut i = 0usize;

    #[cfg(target_arch = "x86_64")]
    {
        if data.len() >= 64 && crate::detect::avx512bw() {
            while i + 64 <= data.len() {
                // SAFETY: guarded by `crate::detect::avx512bw()` and `i + 64 <= data.len()`.
                let m = unsafe { printable_mask_avx512(data.as_ptr().add(i)) };
                if m == 0 {
                    if let Some(s) = start.take()
                        && i - s >= min_len
                        && !on_run(&data[s..i])
                    {
                        return false;
                    }
                } else if m == u64::MAX {
                    if start.is_none() {
                        start = Some(i);
                    }
                } else if !step_printable_mask(data, i, m, 64, min_len, &mut start, &mut on_run) {
                    return false;
                }
                i += 64;
            }
        }
        if i + 32 <= data.len() && crate::detect::avx2() {
            while i + 32 <= data.len() {
                // SAFETY: guarded by `crate::detect::avx2()` and `i + 32 <= data.len()`.
                let m = unsafe { printable_mask_avx2(data.as_ptr().add(i)) };
                if m == 0 {
                    if let Some(s) = start.take()
                        && i - s >= min_len
                        && !on_run(&data[s..i])
                    {
                        return false;
                    }
                } else if m == u32::MAX {
                    if start.is_none() {
                        start = Some(i);
                    }
                } else if !step_printable_mask(
                    data,
                    i,
                    u64::from(m),
                    32,
                    min_len,
                    &mut start,
                    &mut on_run,
                ) {
                    return false;
                }
                i += 32;
            }
        }
    }

    #[cfg(target_arch = "aarch64")]
    {
        while i + 16 <= data.len() {
            // SAFETY: NEON is baseline on aarch64 and `i + 16 <= data.len()`.
            let m = unsafe { printable_mask_neon(data.as_ptr().add(i)) };
            if m == 0 {
                if let Some(s) = start.take()
                    && i - s >= min_len
                    && !on_run(&data[s..i])
                {
                    return false;
                }
            } else if m == u16::MAX {
                if start.is_none() {
                    start = Some(i);
                }
            } else if !step_printable_mask(
                data,
                i,
                u64::from(m),
                16,
                min_len,
                &mut start,
                &mut on_run,
            ) {
                return false;
            }
            i += 16;
        }
    }

    while i < data.len() {
        let b = data[i];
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
        i += 1;
    }
    if let Some(s) = start
        && data.len() - s >= min_len
        && !on_run(&data[s..])
    {
        return false;
    }
    true
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline]
fn step_printable_mask(
    data: &[u8],
    base: usize,
    mask: u64,
    width: usize,
    min_len: usize,
    start: &mut Option<usize>,
    on_run: &mut impl FnMut(&[u8]) -> bool,
) -> bool {
    let mut bit = 0usize;
    while bit < width {
        if let Some(s) = *start {
            // Find the next 0 bit (end of printable run) in `bit..width`.
            let inv = (!mask) >> bit;
            let zeros = (inv.trailing_zeros() as usize).min(width - bit);
            if bit + zeros < width {
                let end = base + bit + zeros;
                *start = None;
                if end - s >= min_len && !on_run(&data[s..end]) {
                    return false;
                }
                bit += zeros + 1;
            } else {
                break;
            }
        } else {
            // Find the next 1 bit (start of printable run) in `bit..width`.
            let rem = mask >> bit;
            if rem == 0 {
                break;
            }
            let skip = rem.trailing_zeros() as usize;
            if bit + skip >= width {
                break;
            }
            *start = Some(base + bit + skip);
            bit += skip + 1;
        }
    }
    true
}

/// Bit `j` is 1 iff `p[j] in 0x20..=0x7E || p[j] == b'\t'`.
/// Uses the signed-bias identity `(b.wrapping_add(0x60) as i8) < -33 <=> b in 0x20..=0x7E`.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw")]
unsafe fn printable_mask_avx512(p: *const u8) -> u64 {
    use core::arch::x86_64::*;
    unsafe {
        let v = _mm512_loadu_si512(p.cast());
        let biased = _mm512_add_epi8(v, _mm512_set1_epi8(0x60u8 as i8));
        let in_range = _mm512_cmplt_epi8_mask(biased, _mm512_set1_epi8(-33i8));
        let is_tab = _mm512_cmpeq_epi8_mask(v, _mm512_set1_epi8(b'\t' as i8));
        in_range | is_tab
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn printable_mask_avx2(p: *const u8) -> u32 {
    use core::arch::x86_64::*;
    unsafe {
        let v = _mm256_loadu_si256(p.cast::<__m256i>());
        let biased = _mm256_add_epi8(v, _mm256_set1_epi8(0x60u8 as i8));
        let in_range = _mm256_cmpgt_epi8(_mm256_set1_epi8(-33i8), biased);
        let is_tab = _mm256_cmpeq_epi8(v, _mm256_set1_epi8(b'\t' as i8));
        _mm256_movemask_epi8(_mm256_or_si256(in_range, is_tab)) as u32
    }
}

#[cfg(target_arch = "aarch64")]
unsafe fn printable_mask_neon(p: *const u8) -> u16 {
    use core::arch::aarch64::*;
    const WEIGHTS: [u8; 16] = [1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128];
    unsafe {
        let v = vld1q_u8(p);
        let biased = vreinterpretq_s8_u8(vaddq_u8(v, vdupq_n_u8(0x60)));
        let in_range = vcltq_s8(biased, vdupq_n_s8(-33));
        let is_tab = vceqq_u8(v, vdupq_n_u8(b'\t'));
        let ok = vorrq_u8(in_range, is_tab);
        let weighted = vandq_u8(ok, vld1q_u8(WEIGHTS.as_ptr()));
        let p0 = vpaddq_u8(weighted, weighted);
        let p1 = vpaddq_u8(p0, p0);
        let p2 = vpaddq_u8(p1, p1);
        vgetq_lane_u16(vreinterpretq_u16_u8(p2), 0)
    }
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
        if crate::bpath_prim::swar_eq_ignore_ascii_case(&tail[hit..hit + needle.len()], needle) {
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

    #[test]
    fn crc32c_simd_tiers_match_scalar_oracle() {
        let data: Vec<u8> = (0..300usize)
            .map(|i| (i.wrapping_mul(73) ^ (i >> 2) ^ 0x5A) as u8)
            .collect();
        for &seed in &[0u32, 1, 0xDEAD_BEEF, u32::MAX] {
            for len in [
                0usize, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 31, 32, 33, 63, 64, 65, 127, 128, 255, 300,
            ] {
                let slice = &data[..len];
                let want = crc32c_scalar(seed, slice);
                assert_eq!(
                    crc32c_update(seed, slice),
                    want,
                    "dispatch seed={seed:#x} len={len}"
                );
                #[cfg(target_arch = "x86_64")]
                if crate::detect::sse4_2() {
                    let got = unsafe { crc32c_sse42(seed, slice) };
                    assert_eq!(got, want, "sse42 seed={seed:#x} len={len}");
                }
            }
        }
    }

    #[test]
    fn scan_printable_runs_simd_matches_scalar_oracle() {
        fn scalar_oracle(
            data: &[u8],
            min_len: usize,
            mut on_run: impl FnMut(&[u8]) -> bool,
        ) -> bool {
            let min_len = min_len.max(1);
            let mut start: Option<usize> = None;
            for (i, &b) in data.iter().enumerate() {
                let ok = (0x20..=0x7E).contains(&b) || b == b'\t';
                if ok {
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

        // Exhaustive check of all 256 byte values against SIMD masks directly.
        let all_bytes: Vec<u8> = (0..=255u8).collect();
        #[cfg(target_arch = "x86_64")]
        {
            if crate::detect::avx512bw() {
                for chunk in 0..4 {
                    let base = chunk * 64;
                    let mask = unsafe { printable_mask_avx512(all_bytes.as_ptr().add(base)) };
                    for j in 0..64 {
                        let b = all_bytes[base + j];
                        let want = (0x20..=0x7E).contains(&b) || b == b'\t';
                        assert_eq!((mask >> j) & 1 == 1, want, "avx512 byte {b:#04x}");
                    }
                }
            }
            if crate::detect::avx2() {
                for chunk in 0..8 {
                    let base = chunk * 32;
                    let mask = unsafe { printable_mask_avx2(all_bytes.as_ptr().add(base)) };
                    for j in 0..32 {
                        let b = all_bytes[base + j];
                        let want = (0x20..=0x7E).contains(&b) || b == b'\t';
                        assert_eq!((mask >> j) & 1 == 1, want, "avx2 byte {b:#04x}");
                    }
                }
            }
        }

        let cases: Vec<Vec<u8>> = alloc::vec![
            Vec::new(),
            all_bytes.clone(),
            alloc::vec![0x00; 195],
            alloc::vec![b'A'; 195],
            alloc::vec![b'\t'; 195],
            (0..260usize)
                .map(|i| if i % 9 < 5 {
                    b'a' + (i % 26) as u8
                } else {
                    0x01
                })
                .collect(),
            // Printable runs crossing 16, 32, and 64-byte chunk boundaries with tabs and 0x1F/0x7F edges.
            {
                let mut v = alloc::vec![0x1F; 200];
                v[14..22].fill(b'x');
                v[30..66].fill(b'~');
                v[40] = b'\t';
                v[66] = 0x7F;
                v[126..135].fill(b' ');
                v[190..200].fill(b'Z');
                v
            },
        ];

        for (ci, data) in cases.iter().enumerate() {
            for min_len in [1usize, 4, 8] {
                let mut want = Vec::new();
                let mut got = Vec::new();
                let wf = scalar_oracle(data, min_len, |r| {
                    want.push(r.to_vec());
                    true
                });
                let gf = scan_printable_runs_each(data, min_len, |r| {
                    got.push(r.to_vec());
                    true
                });
                assert_eq!(gf, wf, "case {ci} min_len={min_len}");
                assert_eq!(got, want, "runs mismatch case {ci} min_len={min_len}");

                // Early-stop parity at first emitted run.
                if !want.is_empty() {
                    let mut want_early = Vec::new();
                    let mut got_early = Vec::new();
                    let wf2 = scalar_oracle(data, min_len, |r| {
                        want_early.push(r.to_vec());
                        false
                    });
                    let gf2 = scan_printable_runs_each(data, min_len, |r| {
                        got_early.push(r.to_vec());
                        false
                    });
                    assert_eq!(gf2, wf2, "early-stop flag case {ci} min_len={min_len}");
                    assert_eq!(
                        got_early, want_early,
                        "early-stop runs case {ci} min_len={min_len}"
                    );
                }
            }
        }
    }
}
