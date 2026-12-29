// SPDX-License-Identifier: AGPL-3.0-only

//! Benchmarks `rgx_core::memchr` against a reference AVX2 + SWAR byte/substring
//! scan over 64 KiB and 8 MiB text and binary buffers.
//!
//! ```text
//! cargo run --release -p rgx-core --example memchr_bench
//! ```

use std::hint::black_box;
use std::time::Instant;

const ROUNDS: usize = 7;
const WARMUP: usize = 2;
const TARGET_MS: f64 = 40.0;

const KI: usize = 1024;
const MIB: usize = 1024 * 1024;

const LO: u64 = 0x0101_0101_0101_0101;
const HI: u64 = 0x8080_8080_8080_8080;

fn ih_memchr(needle: u8, hay: &[u8]) -> Option<usize> {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: the branch is taken only where AVX2 is present, and
            // the callee carries `#[target_feature(enable = "avx2")]`.
            return unsafe { avx2::memchr(needle, hay) };
        }
    }
    ih_memchr_swar(needle, hay)
}

fn ih_memrchr(needle: u8, hay: &[u8]) -> Option<usize> {
    let rep = LO.wrapping_mul(needle as u64);
    let n = hay.len();
    let mut end = n;
    while end >= 8 {
        let start = end - 8;
        let chunk = u64::from_le_bytes(hay[start..end].try_into().unwrap());
        let x = chunk ^ rep;
        let hit = x.wrapping_sub(LO) & !x & HI;
        if hit != 0 {
            // The subtraction borrows, so the byte above a real match can be
            // marked without being equal. Verify each marker.
            let mut rest = hit;
            loop {
                let k = 7 - (rest.leading_zeros() / 8) as usize;
                if hay[start + k] == needle {
                    return Some(start + k);
                }
                rest &= !(1u64 << (8 * k + 7));
                if rest == 0 {
                    break;
                }
            }
        }
        end = start;
    }
    while end > 0 {
        end -= 1;
        if hay[end] == needle {
            return Some(end);
        }
    }
    None
}

fn ih_memchr_swar(needle: u8, hay: &[u8]) -> Option<usize> {
    let rep = LO.wrapping_mul(needle as u64);
    let n = hay.len();
    let mut i = 0;
    while i + 8 <= n {
        let chunk = u64::from_le_bytes(hay[i..i + 8].try_into().unwrap());
        // Set the high bit of every byte that is zero in `x`, then mask
        // out positions whose borrow could have set a false positive.
        let x = chunk ^ rep;
        let hit = x.wrapping_sub(LO) & !x & HI;
        if hit != 0 {
            return Some(i + (hit.trailing_zeros() / 8) as usize);
        }
        i += 8;
    }
    while i < n {
        if hay[i] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[cfg(target_arch = "x86_64")]
mod avx2 {
    use core::arch::x86_64::*;

    #[target_feature(enable = "avx2")]
    pub unsafe fn memchr(needle: u8, hay: &[u8]) -> Option<usize> {
        unsafe {
            let n = hay.len();
            let vneedle = _mm256_set1_epi8(needle as i8);
            let base = hay.as_ptr();
            let mut i = 0usize;

            while i + 128 <= n {
                let a = _mm256_loadu_si256(base.add(i) as *const __m256i);
                let b = _mm256_loadu_si256(base.add(i + 32) as *const __m256i);
                let c = _mm256_loadu_si256(base.add(i + 64) as *const __m256i);
                let d = _mm256_loadu_si256(base.add(i + 96) as *const __m256i);
                // Test window masks in order rather than OR-ing them, which would alias lane offsets across windows.
                let ma = _mm256_movemask_epi8(_mm256_cmpeq_epi8(a, vneedle)) as u32;
                let mb = _mm256_movemask_epi8(_mm256_cmpeq_epi8(b, vneedle)) as u32;
                let mc = _mm256_movemask_epi8(_mm256_cmpeq_epi8(c, vneedle)) as u32;
                let md = _mm256_movemask_epi8(_mm256_cmpeq_epi8(d, vneedle)) as u32;
                if ma != 0 {
                    return Some(i + ma.trailing_zeros() as usize);
                }
                if mb != 0 {
                    return Some(i + 32 + mb.trailing_zeros() as usize);
                }
                if mc != 0 {
                    return Some(i + 64 + mc.trailing_zeros() as usize);
                }
                if md != 0 {
                    return Some(i + 96 + md.trailing_zeros() as usize);
                }
                i += 128;
            }
            while i + 32 <= n {
                let a = _mm256_loadu_si256(base.add(i) as *const __m256i);
                let mask = _mm256_movemask_epi8(_mm256_cmpeq_epi8(a, vneedle)) as u32;
                if mask != 0 {
                    return Some(i + mask.trailing_zeros() as usize);
                }
                i += 32;
            }
            while i < n {
                if *base.add(i) == needle {
                    return Some(i);
                }
                i += 1;
            }
            None
        }
    }
}

struct IhMemchrIter<'a> {
    needle: u8,
    hay: &'a [u8],
    pos: usize,
}

impl Iterator for IhMemchrIter<'_> {
    type Item = usize;

    fn next(&mut self) -> Option<usize> {
        let found = ih_memchr(self.needle, &self.hay[self.pos..])?;
        let at = self.pos + found;
        self.pos = at + 1;
        Some(at)
    }
}

fn ih_memchr_iter(needle: u8, hay: &[u8]) -> IhMemchrIter<'_> {
    IhMemchrIter {
        needle,
        hay,
        pos: 0,
    }
}

fn ih_memmem_find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if needle.len() == 1 {
        return ih_memchr(needle[0], hay);
    }
    let anchor = needle[needle.len() - 1];
    let prefix = &needle[..needle.len() - 1];
    let mut from = 0usize;
    while from < hay.len() {
        let rel = ih_memchr(anchor, &hay[from..])?;
        let at = from + rel;
        if at >= prefix.len() && hay[at - prefix.len()..at] == *prefix {
            return Some(at + 1 - needle.len());
        }
        from = at + 1;
    }
    None
}

fn text_line(len: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(len + 64);
    let mut x: u64 = 0x243f_6a88_85a3_08d3;
    while v.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        if x.is_multiple_of(5) {
            v.push(b'\n');
        } else {
            v.extend_from_slice(b"<div class=\"row\"><span>text</span></div>\n");
        }
    }
    v.truncate(len);
    v
}

fn text_line_dense_tail(len: usize) -> Vec<u8> {
    let mut v = text_line(len);
    let n = v.len();
    v[n - 2] = b'x';
    v[n - 1] = b'\n';
    v
}

/// Pseudo-random bytes in `1..=254` (0x00 and 0xFF are guaranteed absent).
fn blob(len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    for b in v.iter_mut() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *b = 1 + (x % 254) as u8;
    }
    v
}

fn time_us(f: impl Fn() -> usize) -> f64 {
    for _ in 0..WARMUP {
        black_box(f());
    }

    let t = Instant::now();
    black_box(f());
    let one = t.elapsed().as_secs_f64().max(1e-9);
    let iters = (TARGET_MS / 1e3 / one).clamp(1.0, 100_000.0) as usize;

    let mut best = f64::INFINITY;
    for _ in 0..ROUNDS {
        let t = Instant::now();
        let mut sink = 0usize;
        for _ in 0..iters {
            sink = sink.wrapping_add(black_box(f()));
        }
        black_box(sink);
        best = best.min(t.elapsed().as_secs_f64() * 1e6 / iters as f64);
    }
    best
}

struct Row {
    case: &'static str,
    in_house: f64,
    crate_: f64,
}

impl Row {
    fn new(case: &'static str, in_house: f64, crate_: f64) -> Self {
        Row {
            case,
            in_house,
            crate_,
        }
    }

    fn ratio(&self) -> f64 {
        self.in_house / self.crate_
    }

    fn verdict(&self) -> &'static str {
        match self.ratio() {
            r if r > 1.02 => "crate",
            r if r < 0.98 => "in-house",
            _ => "tie",
        }
    }
}

fn main() {
    println!("rgx-core memchr: in-house (deleted) vs crate");
    println!(
        "buf64 = {} KiB text, buf64d = {} KiB text w/ newline at end, \
         buf8m = {} MiB text, blob8m = {} MiB blob",
        64 * KI / KI,
        64 * KI / KI,
        8 * MIB / MIB,
        8 * MIB / MIB
    );
    println!("min of {ROUNDS} timed rounds after {WARMUP} discarded warmup rounds\n");

    let buf64 = text_line(64 * KI);
    let buf64d = text_line_dense_tail(64 * KI);
    let buf8m = text_line(8 * MIB);
    let blob8m = blob(8 * MIB);

    fn assert_absent(hay: &[u8], needle: &[u8]) {
        assert!(
            ih_memmem_find(hay, needle).is_none()
                && rgx_core::memchr::memmem::find(hay, needle).is_none(),
            "row labelled `absent` actually finds {needle:?}"
        );
    }

    assert_absent(&buf64, b"\x0f\xa0");
    assert_absent(&buf64, b"\x0f\xa0\x01");
    assert_absent(&blob8m, b"\x00\xff");
    assert_absent(&blob8m, b"\x00\xff\x00");
    assert_absent(&blob8m, b"needle12345");
    assert!(
        ih_memmem_find(&buf64, b"div").is_some(),
        "markup needle `div` must be present"
    );
    assert_eq!(
        ih_memmem_find(&buf64, b"div"),
        rgx_core::memchr::memmem::find(&buf64, b"div")
    );

    let rows: Vec<Row> = vec![
        Row::new(
            "memchr 1B absent (NUL sniff), 64 KiB buf",
            time_us(|| ih_memchr(0, &buf64).unwrap_or(0)),
            time_us(|| rgx_core::memchr::memchr(0, &buf64).unwrap_or(0)),
        ),
        Row::new(
            "memchr 1B absent (NUL sniff), 8 MiB file",
            time_us(|| ih_memchr(0, &buf8m).unwrap_or(0)),
            time_us(|| rgx_core::memchr::memchr(0, &buf8m).unwrap_or(0)),
        ),
        Row::new(
            "memchr 1B present at end (line scan), 64 KiB buf",
            time_us(|| ih_memchr(b'\n', &buf64).unwrap_or(0)),
            time_us(|| rgx_core::memchr::memchr(b'\n', &buf64).unwrap_or(0)),
        ),
        Row::new(
            "memchr 1B present at start, 64 KiB buf",
            time_us(|| ih_memchr(b'<', &buf64).unwrap_or(0)),
            time_us(|| rgx_core::memchr::memchr(b'<', &buf64).unwrap_or(0)),
        ),
        Row::new(
            "memchr 1B absent, 8 MiB blob",
            time_us(|| ih_memchr(0, &blob8m).unwrap_or(0)),
            time_us(|| rgx_core::memchr::memchr(0, &blob8m).unwrap_or(0)),
        ),
        Row::new(
            "2-byte needle absent, 64 KiB buf",
            time_us(|| ih_memmem_find(&buf64, b"\x0f\xa0").unwrap_or(0)),
            time_us(|| rgx_core::memchr::memmem::find(&buf64, b"\x0f\xa0").unwrap_or(0)),
        ),
        Row::new(
            "2-byte needle absent, 8 MiB blob (inspector)",
            time_us(|| ih_memmem_find(&blob8m, b"\x00\xff").unwrap_or(0)),
            time_us(|| rgx_core::memchr::memmem::find(&blob8m, b"\x00\xff").unwrap_or(0)),
        ),
        Row::new(
            "3-byte needle absent, 64 KiB buf",
            time_us(|| ih_memmem_find(&buf64, b"\x0f\xa0\x01").unwrap_or(0)),
            time_us(|| rgx_core::memchr::memmem::find(&buf64, b"\x0f\xa0\x01").unwrap_or(0)),
        ),
        Row::new(
            "3-byte needle absent, 8 MiB blob (inspector)",
            time_us(|| ih_memmem_find(&blob8m, b"\x00\xff\x00").unwrap_or(0)),
            time_us(|| rgx_core::memchr::memmem::find(&blob8m, b"\x00\xff\x00").unwrap_or(0)),
        ),
        Row::new(
            "2-byte needle present (markup), 64 KiB buf",
            time_us(|| ih_memmem_find(&buf64, b"di").unwrap_or(0)),
            time_us(|| rgx_core::memchr::memmem::find(&buf64, b"di").unwrap_or(0)),
        ),
        Row::new(
            "3-byte needle present (markup), 64 KiB buf",
            time_us(|| ih_memmem_find(&buf64, b"div").unwrap_or(0)),
            time_us(|| rgx_core::memchr::memmem::find(&buf64, b"div").unwrap_or(0)),
        ),
        Row::new(
            "5-byte needle absent, 8 MiB blob",
            time_us(|| ih_memmem_find(&blob8m, b"needle12345").unwrap_or(0)),
            time_us(|| rgx_core::memchr::memmem::find(&blob8m, b"needle12345").unwrap_or(0)),
        ),
        Row::new(
            "6-byte needle present (markup), 8 MiB file",
            time_us(|| ih_memmem_find(&buf8m, b"</div>").unwrap_or(0)),
            time_us(|| rgx_core::memchr::memmem::find(&buf8m, b"</div>").unwrap_or(0)),
        ),
        Row::new(
            "memrchr hit at end (terminator), 64 KiB buf",
            time_us(|| ih_memrchr(b'\n', &buf64d).unwrap_or(0)),
            time_us(|| rgx_core::memchr::memrchr(b'\n', &buf64d).unwrap_or(0)),
        ),
        Row::new(
            "memrchr hit mid-buffer, 64 KiB buf",
            time_us(|| ih_memrchr(b'\n', &buf64).unwrap_or(0)),
            time_us(|| rgx_core::memchr::memrchr(b'\n', &buf64).unwrap_or(0)),
        ),
        Row::new(
            "memrchr absent byte, 8 MiB file",
            time_us(|| ih_memrchr(0, &buf8m).unwrap_or(0)),
            time_us(|| rgx_core::memchr::memrchr(0, &buf8m).unwrap_or(0)),
        ),
        Row::new(
            "memchr_iter newline-dense, 64 KiB buf",
            time_us(|| ih_memchr_iter(b'\n', &buf64).count()),
            time_us(|| rgx_core::memchr::memchr_iter(b'\n', &buf64).count()),
        ),
        Row::new(
            "memchr_iter newline-dense, 8 MiB file",
            time_us(|| ih_memchr_iter(b'\n', &buf8m).count()),
            time_us(|| rgx_core::memchr::memchr_iter(b'\n', &buf8m).count()),
        ),
    ];

    println!(
        "{:<46} {:>10} {:>10} {:>8}  winner",
        "case", "in-house", "memchr", "ratio"
    );
    let mut in_house_wins = 0usize;
    let mut crate_wins = 0usize;
    let mut ties = 0usize;
    for r in &rows {
        match r.verdict() {
            "in-house" => in_house_wins += 1,
            "crate" => crate_wins += 1,
            _ => ties += 1,
        }
        println!(
            "{:<46} {:>7.3} us {:>7.3} us {:>7.2}x  {}",
            r.case,
            r.in_house,
            r.crate_,
            r.ratio(),
            r.verdict()
        );
    }

    println!();
    println!("in-house {in_house_wins} / crate {crate_wins} / tie {ties}");
    let win_us: f64 = rows
        .iter()
        .filter(|r| r.ratio() <= 1.0)
        .map(|r| r.crate_ - r.in_house)
        .sum();
    let lose_us: f64 = rows
        .iter()
        .filter(|r| r.ratio() > 1.0)
        .map(|r| r.in_house - r.crate_)
        .sum();
    println!("total time the in-house side saves across all rows: {win_us:.3} us");
    println!("total time the in-house side loses across all rows:  {lose_us:.3} us");
}
