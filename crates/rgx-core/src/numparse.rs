// SPDX-License-Identifier: AGPL-3.0-only

//! `#![no_std]` correctly-rounded decimal-to-`f64` conversion using Clinger's fast path
//! (`mant <= 2^53`, `|scale| <= 22`) and exact base-$2^{32}$ rational arithmetic with single
//! round-to-nearest-even at the end.

use alloc::vec::Vec;

/// Quotient guard bits (`>= 53 + 1074` to cover the minimum subnormal exponent $-1074$).
const SHIFT: usize = 1200;

/// Exponent clamp bound past which any finite non-zero mantissa overflows to `inf` or underflows to `0.0`.
const MAX_SCALE: i32 = 400;

fn trim(v: &mut Vec<u32>) {
    while v.len() > 1 && *v.last().unwrap() == 0 {
        v.pop();
    }
    if v.is_empty() {
        v.push(0);
    }
}

fn bit_len(v: &[u32]) -> usize {
    for (i, limb) in v.iter().enumerate().rev() {
        if *limb != 0 {
            return i * 32 + (32 - limb.leading_zeros() as usize);
        }
    }
    0
}

fn from_u128(mut v: u128) -> Vec<u32> {
    let mut out = Vec::with_capacity(4);
    while v > 0 {
        out.push((v & 0xFFFF_FFFF) as u32);
        v >>= 32;
    }
    if out.is_empty() {
        out.push(0);
    }
    out
}

/// `a * m`, with `m` a single limb. Returns a fresh vector.
fn mul_small(a: &[u32], m: u32) -> Vec<u32> {
    let mut out = Vec::with_capacity(a.len() + 1);
    let mut carry: u64 = 0;
    for limb in a {
        let p = *limb as u64 * m as u64 + carry;
        out.push((p & 0xFFFF_FFFF) as u32);
        carry = p >> 32;
    }
    if carry != 0 {
        out.push(carry as u32);
    }
    out
}

fn mul(a: &[u32], b: &[u32]) -> Vec<u32> {
    let mut out = vec![0u32; a.len() + b.len()];
    for (i, &ai) in a.iter().enumerate() {
        if ai == 0 {
            continue;
        }
        let mut carry: u64 = 0;
        for (j, &bj) in b.iter().enumerate() {
            let p = out[i + j] as u64 + ai as u64 * bj as u64 + carry;
            out[i + j] = (p & 0xFFFF_FFFF) as u32;
            carry = p >> 32;
        }
        let mut k = i + b.len();
        while carry != 0 {
            let p = out[k] as u64 + carry;
            out[k] = (p & 0xFFFF_FFFF) as u32;
            carry = p >> 32;
            k += 1;
        }
    }
    trim(&mut out);
    out
}

/// `a << bits`.
fn shl(a: &[u32], bits: usize) -> Vec<u32> {
    let limbs = bits / 32;
    let rem = bits % 32;
    let mut out = vec![0u32; limbs];
    if rem == 0 {
        out.extend_from_slice(a);
    } else {
        let mut carry = 0u32;
        for &limb in a {
            out.push((limb << rem) | carry);
            carry = limb >> (32 - rem);
        }
        if carry != 0 {
            out.push(carry);
        }
    }
    trim(&mut out);
    out
}

/// `10^k`, exact, for `k <= MAX_SCALE`.
fn pow10(k: u32) -> Vec<u32> {
    let mut v = vec![1u32];
    for _ in 0..k {
        v = mul_small(&v, 10);
    }
    v
}

fn cmp(a: &[u32], b: &[u32]) -> core::cmp::Ordering {
    use core::cmp::Ordering;
    let la = {
        let mut n = a.len();
        while n > 0 && a[n - 1] == 0 {
            n -= 1;
        }
        n
    };
    let lb = {
        let mut n = b.len();
        while n > 0 && b[n - 1] == 0 {
            n -= 1;
        }
        n
    };
    if la != lb {
        return la.cmp(&lb);
    }
    for i in (0..la).rev() {
        if a[i] != b[i] {
            return a[i].cmp(&b[i]);
        }
    }
    Ordering::Equal
}

/// `a - b`, assuming `a >= b`.
fn sub_in_place(a: &mut Vec<u32>, b: &[u32]) {
    let mut borrow: i64 = 0;
    for i in 0..a.len() {
        let bi = if i < b.len() { b[i] as i64 } else { 0 };
        let d = a[i] as i64 - bi - borrow;
        if d < 0 {
            a[i] = (d + (1i64 << 32)) as u32;
            borrow = 1;
        } else {
            a[i] = d as u32;
            borrow = 0;
        }
    }
    trim(a);
}

fn shl32_add(rem: &mut Vec<u32>, limb: u32) {
    rem.insert(0, limb);
}

/// Limb-at-a-time long division via per-limb binary search (`divisor` <= ~44 limbs).
fn divmod(dividend: &[u32], divisor: &[u32]) -> (Vec<u32>, Vec<u32>) {
    let mut quotient = vec![0u32; dividend.len()];
    let mut rem: Vec<u32> = vec![0];
    for i in (0..dividend.len()).rev() {
        shl32_add(&mut rem, dividend[i]);
        let (mut lo, mut hi): (u64, u64) = (0, 0xFFFF_FFFF);
        // Invariant: lo*b <= rem < (hi+1)*b. Start hi at the max digit.
        let mut trial = Vec::with_capacity(divisor.len() + 1);
        while lo < hi {
            let mid = lo + (hi - lo).div_ceil(2);
            trial.clear();
            trial.extend_from_slice(&mul_small(divisor, mid as u32));
            if cmp(&trial, &rem) != core::cmp::Ordering::Greater {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        quotient[i] = lo as u32;
        sub_in_place(&mut rem, &mul_small(divisor, lo as u32));
    }
    trim(&mut quotient);
    trim(&mut rem);
    (quotient, rem)
}

/// Round `n * 2^shift` to the nearest IEEE-754 `f64` (ties to even), accounting for `sticky` dropped bits.
fn round_to_f64(n: &[u32], shift: i32, sticky: bool) -> f64 {
    let bits = bit_len(n);
    if bits == 0 {
        return 0.0;
    }
    let exp = bits as i64 - 1 + shift as i64;
    if exp > 1023 {
        return f64::INFINITY;
    }

    let subnormal = exp < -1022;
    let keep: usize = if subnormal {
        // Subnormal grid is 2^-1074 with a 52-bit fraction; allow 0 kept bits below 2^-1074.
        (exp + 1075).clamp(0, 52) as usize
    } else {
        53
    };

    // Below 2^-1074: round up to 5e-324 only strictly above the midpoint 2^-1075 (zero is even).
    if keep == 0 {
        let up = exp + 1074 == -1 && (any_below(n, bits - 1) || sticky);
        return f64::from_bits(up as u64);
    }

    let drop = bits.saturating_sub(keep);
    let mut m = top_bits(n, bits, keep);

    if drop > 0 {
        let half = bit_at(n, drop - 1);
        let low_set = any_below(n, drop - 1) || sticky;
        if half && (low_set || (m & 1 == 1)) {
            m += 1;
        }
    }

    if subnormal {
        // Carry into bit 52 naturally encodes the smallest normal (exp_bits = 1, frac = 0).
        return f64::from_bits(m);
    }

    if m >= (1u64 << 53) {
        // Rounding 1.111... up carried into the next binade.
        m >>= 1;
        if exp + 1 > 1023 {
            return f64::INFINITY;
        }
        return f64::from_bits((((exp + 1 + 1023) as u64) << 52) | (m & 0x000F_FFFF_FFFF_FFFF));
    }
    f64::from_bits((((exp + 1023) as u64) << 52) | (m & 0x000F_FFFF_FFFF_FFFF))
}

/// The `keep` most significant bits of a `bits`-bit integer, as a u64.
fn top_bits(n: &[u32], bits: usize, keep: usize) -> u64 {
    let mut m = 0u64;
    for i in (bits - keep..bits).rev() {
        m = (m << 1) | bit_at(n, i) as u64;
    }
    m
}

/// Bit `i`, counting from the least significant.
fn bit_at(n: &[u32], i: usize) -> bool {
    let limb = n.get(i / 32).copied().unwrap_or(0);
    (limb >> (i % 32)) & 1 == 1
}

/// Whether any bit strictly below index `below` is set.
fn any_below(n: &[u32], below: usize) -> bool {
    let full = below / 32;
    if n[..full.min(n.len())].iter().any(|l| *l != 0) {
        return true;
    }
    let rem = below % 32;
    rem > 0 && full < n.len() && n[full] & ((1u32 << rem) - 1) != 0
}

/// Two-tier decimal digit accumulator (`u64` up to 19 digits, `u128` up to 39 digits)
/// with a sticky `dropped_nonzero` bit for digits past `u128::MAX`.
pub(crate) struct Mantissa {
    narrow: u64,
    wide: u128,
    digits: u32,
    dropped_nonzero: bool,
}

impl Mantissa {
    pub(crate) fn new() -> Self {
        Self {
            narrow: 0,
            wide: 0,
            digits: 0,
            dropped_nonzero: false,
        }
    }

    /// Append one decimal digit (`0..=9`), returning `false` once `u128` capacity is full.
    pub(crate) fn push(&mut self, d: u8) -> bool {
        if self.digits < 19 {
            self.narrow = self.narrow * 10 + u64::from(d);
            self.digits += 1;
            true
        } else if self.digits == 19 {
            self.wide = u128::from(self.narrow) * 10 + u128::from(d);
            self.digits += 1;
            true
        } else if self.digits < 38 || self.wide <= (u128::MAX - u128::from(d)) / 10 {
            self.wide = self.wide * 10 + u128::from(d);
            self.digits += 1;
            true
        } else {
            if d != 0 {
                self.dropped_nonzero = true;
            }
            false
        }
    }

    pub(crate) fn value(&self) -> u128 {
        if self.digits <= 19 {
            u128::from(self.narrow)
        } else {
            self.wide
        }
    }

    /// Whether any refused trailing digit was nonzero (breaks exact ties upward).
    pub(crate) fn dropped_nonzero(&self) -> bool {
        self.dropped_nonzero
    }
}

/// Compute `mant * 10^scale` rounded to nearest `f64` (ties to even), using `sticky` for refused digits.
pub fn scale_decimal(mant: u128, scale: i32, sticky: bool) -> f64 {
    let scale = scale.clamp(-MAX_SCALE, MAX_SCALE);

    // Clinger's fast path: both operands exact in f64 means the single
    // operation rounds once, which is all a correctly-rounded result needs.
    if mant != 0 && mant <= (1u128 << 53) && scale.unsigned_abs() <= 22 {
        let m = mant as f64;
        return if scale >= 0 {
            m * exact_pow10(scale as u32)
        } else {
            m / exact_pow10((-scale) as u32)
        };
    }

    let base = from_u128(mant);
    if scale >= 0 {
        round_to_f64(&mul(&base, &pow10(scale as u32)), 0, sticky)
    } else {
        let k = (-scale) as u32;
        let (q, r) = divmod(&shl(&base, SHIFT), &pow10(k));
        round_to_f64(&q, -(SHIFT as i32), r != [0] || sticky)
    }
}

/// `10^n` for `n <= 22`, which is exact in `f64`.
fn exact_pow10(n: u32) -> f64 {
    const T: [f64; 23] = [
        1e0, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6, 1e7, 1e8, 1e9, 1e10, 1e11, 1e12, 1e13, 1e14, 1e15, 1e16,
        1e17, 1e18, 1e19, 1e20, 1e21, 1e22,
    ];
    T[n as usize]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alloc::string::{String, ToString};
    use std::println;

    #[test]
    fn pow10_is_exact_to_22() {
        for n in 0..=22u32 {
            // 10^n is exact in f64 iff 10^n == (10^n as integer) exactly;
            // check by dividing back and comparing with the integer value.
            let v = exact_pow10(n);
            let mut expect = 1u128;
            for _ in 0..n {
                expect *= 10;
            }
            assert_eq!(v, expect as f64, "10^{n} must be exact");
        }
    }

    #[test]
    fn bignum_multiply_agrees_with_u128() {
        for a in [0u128, 1, 7, u64::MAX as u128] {
            for b in [1u128, 3, 10, 1_000_000_007] {
                let got = mul(&from_u128(a), &from_u128(b));
                let mut expect: Vec<u32> = Vec::new();
                let mut v = a * b;
                while v > 0 {
                    expect.push((v & 0xFFFF_FFFF) as u32);
                    v >>= 32;
                }
                if expect.is_empty() {
                    expect.push(0);
                }
                assert_eq!(got, expect, "{a} * {b}");
            }
        }
    }

    #[test]
    fn division_is_exact_on_whole_quotients() {
        for (a, b) in [(10u128, 5u128), (1000, 8), (7, 7), (1, 3)] {
            let (q, r) = divmod(&from_u128(a), &from_u128(b));
            let qt = q.iter().fold(0u128, |acc, l| (acc << 32) | *l as u128);
            let rt = r.iter().fold(0u128, |acc, l| (acc << 32) | *l as u128);
            assert_eq!(qt * b + rt, a, "{a} / {b}");
            assert!(rt < b, "remainder must be below the divisor");
        }
    }

    #[test]
    fn scaling_matches_the_standard_parser() {
        // Values chosen to cross the fast path, the subnormal edge, and the
        // point where 10^k stops being exactly representable.
        let cases = [
            "1",
            "0",
            "-0",
            "3.14159",
            "1e23",
            "1e22",
            "1e-22",
            "1e-23",
            "1.5e300",
            "1e-300",
            "2.2250738585072014e-308",
            "5e-324",
            "9.999999999999999e22",
            "1.7976931348623157e308",
            "4.9e-324",
        ];
        for s in cases {
            let want: f64 = s.parse().expect("std parses");
            // Reuse the crate's parser via the public entry point.
            let got = crate::parse_decimal(s).unwrap();
            assert_eq!(got.to_bits(), want.to_bits(), "{s}");
        }
    }

    #[test]
    fn extremes_are_finite_and_right() {
        assert_eq!(scale_decimal(1, 308, false), 1e308);
        assert!(scale_decimal(1, 309, false).is_infinite());
        assert_eq!(scale_decimal(1, -324, false), 0.0);
        assert_eq!(scale_decimal(5, -324, false), 5e-324);
    }

    #[test]
    fn a_truncated_tie_rounds_up_when_the_dropped_digit_is_nonzero() {
        // Construct a 40-digit midpoint ending in `00` so `midpoint + 1` truncates onto the tie.
        let mut odd = (1u128 << 53) + 1;
        while !odd.is_multiple_of(25) {
            odd += 2;
        }
        let mut p = odd.to_string();
        for _ in 0..77 {
            p = double_the_digits(&p);
        }
        assert_eq!(p.len(), 40, "a 40-digit midpoint, got {p}");
        assert!(p.ends_with("00"), "the truncation drops onto the tie: {p}");

        let want: f64 = p.parse().unwrap();
        assert_eq!(
            crate::parse_decimal(&p).unwrap().to_bits(),
            want.to_bits(),
            "the tie itself still rounds to even"
        );

        let up = plus_one_digit(&p);
        let want: f64 = up.parse().unwrap();
        assert_eq!(
            crate::parse_decimal(&up).unwrap().to_bits(),
            want.to_bits(),
            "the dropped `01` is strictly past the tie: {up}"
        );
    }

    fn double_the_digits(s: &str) -> String {
        let mut digits: Vec<u8> = s.bytes().map(|b| b - b'0').collect();
        let mut carry = 0u8;
        for d in digits.iter_mut().rev() {
            let v = *d * 2 + carry;
            *d = v % 10;
            carry = v / 10;
        }
        let mut out = String::new();
        if carry > 0 {
            out.push((b'0' + carry) as char);
        }
        out.extend(digits.iter().map(|d| (b'0' + d) as char));
        out
    }

    fn plus_one_digit(s: &str) -> String {
        let mut digits: Vec<u8> = s.bytes().map(|b| b - b'0').collect();
        let mut i = digits.len();
        loop {
            i -= 1;
            if digits[i] < 9 {
                digits[i] += 1;
                break;
            }
            digits[i] = 0;
        }
        digits.iter().map(|d| (b'0' + d) as char).collect()
    }
    #[test]
    fn dbg_below_grid() {
        let base = from_u128(1);
        let num = shl(&base, SHIFT);
        let den = pow10(324);
        let (q, r) = divmod(&num, &den);
        println!(
            "q limbs {} bitlen {} r_nonzero {}",
            q.len(),
            bit_len(&q),
            r != [0]
        );
        let bits = bit_len(&q);
        let exp = bits as i64 - 1 - SHIFT as i64;
        println!("bits={bits} exp={exp} keep={}", (exp + 1075).clamp(0, 52));
        println!("value = {:?}", round_to_f64(&q, -(SHIFT as i32), r != [0]));
        println!("std 1e-324 = {:?}", "1e-324".parse::<f64>().unwrap());
    }

    #[test]
    fn agrees_with_std_over_a_wide_sweep() {
        let mut state: u64 = 0x243F_6A88_85A3_08D3;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };

        let mut checked = 0u64;
        for _ in 0..6_000 {
            let digits = 1 + (next() % 25) as usize;
            // First digit nonzero: a leading zero is not a JSON number, and
            // neither parser should be asked about one here.
            let mut mant: u128 = u128::from(1 + (next() % 9) as u8);
            for _ in 1..digits {
                mant = mant * 10 + u128::from((next() % 10) as u8);
            }
            // `exp` already carries its own sign.
            let mut exp = (next() % 640) as i64 - 320;
            if next() % 2 == 0 {
                exp = -exp;
            }
            let text = format!("{mant}e{exp}");
            let want: f64 = text.parse().expect("std parses what we generate");
            let got = crate::parse_decimal(&text).unwrap_or_else(|_| panic!("rejected {text}"));
            assert_eq!(
                got.to_bits(),
                want.to_bits(),
                "{text}: no_std {got:?} vs std {want:?}"
            );
            checked += 1;

            let neg = format!("-{text}");
            let want: f64 = neg.parse().expect("std parses");
            let got = crate::parse_decimal(&neg).unwrap();
            assert_eq!(got.to_bits(), want.to_bits(), "{neg}");
            checked += 1;
        }

        // Fractions, where the scale is implied rather than written.
        for _ in 0..3_000 {
            let digits = 1 + (next() % 25) as usize;
            let mut mant: u128 = u128::from(1 + (next() % 9) as u8);
            for _ in 1..digits {
                mant = mant * 10 + u128::from((next() % 10) as u8);
            }
            let frac = 1 + (next() % 25) as usize;
            let mut pow = 1u128;
            for _ in 0..frac {
                pow *= 10;
            }
            let text = format!("{}.{}", mant, pow);
            let want: f64 = text.parse().expect("std parses");
            let got = crate::parse_decimal(&text).unwrap();
            assert_eq!(got.to_bits(), want.to_bits(), "{text}");
            checked += 1;
        }
        assert!(
            checked >= 15_000,
            "the sweep should be large, got {checked}"
        );
    }
}
