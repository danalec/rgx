// SPDX-License-Identifier: AGPL-3.0-only

//! AES-128/256 block cipher and CBC modes (FIPS 197, NIST SP 800-38A) for PDF
//! decryption, using `x86_64` AES-NI when available and T-table fallback otherwise.
//! Note: the T-table fallback is not constant-time.

extern crate alloc;

use alloc::vec::Vec;
use core::fmt;

const BLOCK: usize = 16;
const MAX_ROUND_KEYS: usize = 15 * BLOCK;

/// Multiplies in GF(2^8) modulo `x^8 + x^4 + x^3 + x + 1`.
const fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    let mut i = 0;
    while i < 8 {
        if b & 1 != 0 {
            p ^= a;
        }
        let carry = a & 0x80;
        a <<= 1;
        if carry != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
        i += 1;
    }
    p
}

/// Multiplicative inverse in GF(2^8) (`0` maps to `0`, FIPS 197 §5.1.1).
const fn ginv(a: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    let mut i = 1u16;
    while i < 256 {
        if gmul(a, i as u8) == 1 {
            return i as u8;
        }
        i += 1;
    }
    0
}

/// FIPS 197 §5.1.1 affine transform.
const fn affine(b: u8) -> u8 {
    b ^ b.rotate_left(1) ^ b.rotate_left(2) ^ b.rotate_left(3) ^ b.rotate_left(4) ^ 0x63
}

const fn build_sbox() -> [u8; 256] {
    let mut s = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        s[i] = affine(ginv(i as u8));
        i += 1;
    }
    s
}

const fn build_inv_sbox() -> [u8; 256] {
    let mut inv = [0u8; 256];
    let mut x = 0usize;
    while x < 256 {
        let mut y = 0usize;
        while y < 256 {
            if SBOX[x] == y as u8 {
                inv[y] = x as u8;
            }
            y += 1;
        }
        x += 1;
    }
    inv
}

/// `RCON[j] = x^(j-1)` in GF(2^8) for `j in 1..=10` (FIPS 197 §5.2).
const fn build_rcon() -> [u8; 11] {
    let mut r = [0u8; 11];
    r[1] = 1;
    let mut i = 2usize;
    while i < 11 {
        let prev = r[i - 1];
        r[i] = if prev & 0x80 != 0 {
            (prev << 1) ^ 0x1b
        } else {
            prev << 1
        };
        i += 1;
    }
    r
}

const SBOX: [u8; 256] = build_sbox();
const INV_SBOX: [u8; 256] = build_inv_sbox();
const RCON: [u8; 11] = build_rcon();

const fn build_te0() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let s = SBOX[i];
        let s2 = gmul(s, 2);
        let s3 = s2 ^ s;
        t[i] = u32::from_le_bytes([s2, s, s, s3]);
        i += 1;
    }
    t
}

const fn rot_table(base: &[u32; 256], bits: u32) -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        t[i] = base[i].rotate_left(bits);
        i += 1;
    }
    t
}

const fn build_td0() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let s = INV_SBOX[i];
        t[i] = u32::from_le_bytes([gmul(s, 14), gmul(s, 9), gmul(s, 13), gmul(s, 11)]);
        i += 1;
    }
    t
}

const TE0: [u32; 256] = build_te0();
const TE1: [u32; 256] = rot_table(&TE0, 8);
const TE2: [u32; 256] = rot_table(&TE0, 16);
const TE3: [u32; 256] = rot_table(&TE0, 24);

const TD0: [u32; 256] = build_td0();
const TD1: [u32; 256] = rot_table(&TD0, 8);
const TD2: [u32; 256] = rot_table(&TD0, 16);
const TD3: [u32; 256] = rot_table(&TD0, 24);

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[inline]
fn aesni_supported() -> bool {
    use core::arch::x86_64::__cpuid;
    use core::sync::atomic::{AtomicU8, Ordering};
    static CACHE: AtomicU8 = AtomicU8::new(0);
    match CACHE.load(Ordering::Relaxed) {
        1 => true,
        2 => false,
        _ => {
            // SAFETY: `__cpuid(1)` is always supported on x86_64; ECX[25] is AES-NI.
            #[allow(unused_unsafe)]
            let yes = unsafe { __cpuid(1) }.ecx & (1 << 25) != 0;
            CACHE.store(if yes { 1 } else { 2 }, Ordering::Relaxed);
            yes
        }
    }
}

/// AES key, length, or PKCS#7 padding error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AesError {
    /// Key length was neither 16 nor 32 bytes.
    KeyLength(usize),
    /// Ciphertext body (excluding IV) was empty or not a multiple of 16 bytes.
    CiphertextLength(usize),
    /// Invalid PKCS#7 padding run.
    Padding,
}

impl fmt::Display for AesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AesError::KeyLength(n) => {
                write!(f, "aes: key must be 16 or 32 bytes, got {n}")
            }
            AesError::CiphertextLength(n) => write!(
                f,
                "aes: ciphertext must be a positive multiple of {BLOCK} bytes, got {n}"
            ),
            AesError::Padding => write!(
                f,
                "aes: pkcs#7 padding run is 0, longer than {BLOCK}, or not uniform"
            ),
        }
    }
}

impl core::error::Error for AesError {}

pub type Result<T> = core::result::Result<T, AesError>;

fn key_schedule(key: &[u8]) -> Result<([u8; MAX_ROUND_KEYS], usize)> {
    let words = match key.len() {
        16 => 4,
        32 => 8,
        other => return Err(AesError::KeyLength(other)),
    };
    let rounds = words + 6;
    let mut rk = [0u8; MAX_ROUND_KEYS];
    rk[..key.len()].copy_from_slice(key);
    let total_words = 4 * (rounds + 1);
    for i in words..total_words {
        let prev = 4 * (i - 1);
        let mut t = [rk[prev], rk[prev + 1], rk[prev + 2], rk[prev + 3]];
        if i % words == 0 {
            t = [t[1], t[2], t[3], t[0]];
            t = sub_word(t);
            t[0] ^= RCON[i / words];
        } else if words > 6 && i % words == 4 {
            // Extra SubWord step for AES-256 (`Nk = 8`, FIPS 197 §5.2).
            t = sub_word(t);
        }
        let base = 4 * (i - words);
        for (j, byte) in t.into_iter().enumerate() {
            rk[4 * i + j] = rk[base + j] ^ byte;
        }
    }
    Ok((rk, rounds))
}

fn sub_word(w: [u8; 4]) -> [u8; 4] {
    [
        SBOX[w[0] as usize],
        SBOX[w[1] as usize],
        SBOX[w[2] as usize],
        SBOX[w[3] as usize],
    ]
}

#[inline]
fn inv_mix_word(w: u32) -> u32 {
    let [a0, a1, a2, a3] = w.to_le_bytes();
    u32::from_le_bytes([
        gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9),
        gmul(a0, 9) ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13),
        gmul(a0, 13) ^ gmul(a1, 9) ^ gmul(a2, 14) ^ gmul(a3, 11),
        gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9) ^ gmul(a3, 14),
    ])
}

/// Expanded AES-128 or AES-256 key schedule.
pub struct Aes {
    enc_keys: [[u32; 4]; 15],
    dec_keys: [[u32; 4]; 15],
    rounds: usize,
}

impl Aes {
    fn from_schedule(rk: [u8; MAX_ROUND_KEYS], rounds: usize) -> Self {
        let mut enc_keys = [[0u32; 4]; 15];
        for (r, slot) in enc_keys.iter_mut().enumerate().take(rounds + 1) {
            let b = r * BLOCK;
            for (c, word) in slot.iter_mut().enumerate() {
                let off = b + c * 4;
                *word = u32::from_le_bytes([rk[off], rk[off + 1], rk[off + 2], rk[off + 3]]);
            }
        }
        let mut dec_keys = [[0u32; 4]; 15];
        dec_keys[0] = enc_keys[rounds];
        for r in 1..rounds {
            let k = enc_keys[r];
            dec_keys[rounds - r] = [
                inv_mix_word(k[0]),
                inv_mix_word(k[1]),
                inv_mix_word(k[2]),
                inv_mix_word(k[3]),
            ];
        }
        dec_keys[rounds] = enc_keys[0];
        Self {
            enc_keys,
            dec_keys,
            rounds,
        }
    }

    /// AES-128: `Nk = 4`, `Nr = 10`.
    pub fn new(key: &[u8; 16]) -> Self {
        let (rk, rounds) = key_schedule(key).expect("a 16-byte key is a valid AES-128 key");
        Self::from_schedule(rk, rounds)
    }

    /// AES-256: `Nk = 8`, `Nr = 14`.
    pub fn new256(key: &[u8; 32]) -> Self {
        let (rk, rounds) = key_schedule(key).expect("a 32-byte key is a valid AES-256 key");
        Self::from_schedule(rk, rounds)
    }

    /// Encrypt one block in place (FIPS 197 §5.1).
    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if aesni_supported() {
            // SAFETY: CPUID verified AES-NI.
            unsafe {
                self.encrypt_block_aesni(block);
            }
            return;
        }
        self.encrypt_block_table(block);
    }

    /// Decrypt one block in place (FIPS 197 §5.3).
    pub fn decrypt_block(&self, block: &mut [u8; 16]) {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if aesni_supported() {
            // SAFETY: CPUID verified AES-NI.
            unsafe {
                self.decrypt_block_aesni(block);
            }
            return;
        }
        self.decrypt_block_table(block);
    }

    fn encrypt_block_table(&self, block: &mut [u8; 16]) {
        let rk = &self.enc_keys;
        let mut s0 = u32::from_le_bytes([block[0], block[1], block[2], block[3]]) ^ rk[0][0];
        let mut s1 = u32::from_le_bytes([block[4], block[5], block[6], block[7]]) ^ rk[0][1];
        let mut s2 = u32::from_le_bytes([block[8], block[9], block[10], block[11]]) ^ rk[0][2];
        let mut s3 = u32::from_le_bytes([block[12], block[13], block[14], block[15]]) ^ rk[0][3];

        for k in rk.iter().take(self.rounds).skip(1) {
            let t0 = TE0[(s0 & 0xFF) as usize]
                ^ TE1[((s1 >> 8) & 0xFF) as usize]
                ^ TE2[((s2 >> 16) & 0xFF) as usize]
                ^ TE3[(s3 >> 24) as usize]
                ^ k[0];
            let t1 = TE0[(s1 & 0xFF) as usize]
                ^ TE1[((s2 >> 8) & 0xFF) as usize]
                ^ TE2[((s3 >> 16) & 0xFF) as usize]
                ^ TE3[(s0 >> 24) as usize]
                ^ k[1];
            let t2 = TE0[(s2 & 0xFF) as usize]
                ^ TE1[((s3 >> 8) & 0xFF) as usize]
                ^ TE2[((s0 >> 16) & 0xFF) as usize]
                ^ TE3[(s1 >> 24) as usize]
                ^ k[2];
            let t3 = TE0[(s3 & 0xFF) as usize]
                ^ TE1[((s0 >> 8) & 0xFF) as usize]
                ^ TE2[((s1 >> 16) & 0xFF) as usize]
                ^ TE3[(s2 >> 24) as usize]
                ^ k[3];
            s0 = t0;
            s1 = t1;
            s2 = t2;
            s3 = t3;
        }

        let last = rk[self.rounds];
        let o0 = u32::from_le_bytes([
            SBOX[(s0 & 0xFF) as usize],
            SBOX[((s1 >> 8) & 0xFF) as usize],
            SBOX[((s2 >> 16) & 0xFF) as usize],
            SBOX[(s3 >> 24) as usize],
        ]) ^ last[0];
        let o1 = u32::from_le_bytes([
            SBOX[(s1 & 0xFF) as usize],
            SBOX[((s2 >> 8) & 0xFF) as usize],
            SBOX[((s3 >> 16) & 0xFF) as usize],
            SBOX[(s0 >> 24) as usize],
        ]) ^ last[1];
        let o2 = u32::from_le_bytes([
            SBOX[(s2 & 0xFF) as usize],
            SBOX[((s3 >> 8) & 0xFF) as usize],
            SBOX[((s0 >> 16) & 0xFF) as usize],
            SBOX[(s1 >> 24) as usize],
        ]) ^ last[2];
        let o3 = u32::from_le_bytes([
            SBOX[(s3 & 0xFF) as usize],
            SBOX[((s0 >> 8) & 0xFF) as usize],
            SBOX[((s1 >> 16) & 0xFF) as usize],
            SBOX[(s2 >> 24) as usize],
        ]) ^ last[3];

        block[0..4].copy_from_slice(&o0.to_le_bytes());
        block[4..8].copy_from_slice(&o1.to_le_bytes());
        block[8..12].copy_from_slice(&o2.to_le_bytes());
        block[12..16].copy_from_slice(&o3.to_le_bytes());
    }

    fn decrypt_block_table(&self, block: &mut [u8; 16]) {
        let dk = &self.dec_keys;
        let mut s0 = u32::from_le_bytes([block[0], block[1], block[2], block[3]]) ^ dk[0][0];
        let mut s1 = u32::from_le_bytes([block[4], block[5], block[6], block[7]]) ^ dk[0][1];
        let mut s2 = u32::from_le_bytes([block[8], block[9], block[10], block[11]]) ^ dk[0][2];
        let mut s3 = u32::from_le_bytes([block[12], block[13], block[14], block[15]]) ^ dk[0][3];

        for k in dk.iter().take(self.rounds).skip(1) {
            let t0 = TD0[(s0 & 0xFF) as usize]
                ^ TD1[((s3 >> 8) & 0xFF) as usize]
                ^ TD2[((s2 >> 16) & 0xFF) as usize]
                ^ TD3[(s1 >> 24) as usize]
                ^ k[0];
            let t1 = TD0[(s1 & 0xFF) as usize]
                ^ TD1[((s0 >> 8) & 0xFF) as usize]
                ^ TD2[((s3 >> 16) & 0xFF) as usize]
                ^ TD3[(s2 >> 24) as usize]
                ^ k[1];
            let t2 = TD0[(s2 & 0xFF) as usize]
                ^ TD1[((s1 >> 8) & 0xFF) as usize]
                ^ TD2[((s0 >> 16) & 0xFF) as usize]
                ^ TD3[(s3 >> 24) as usize]
                ^ k[2];
            let t3 = TD0[(s3 & 0xFF) as usize]
                ^ TD1[((s2 >> 8) & 0xFF) as usize]
                ^ TD2[((s1 >> 16) & 0xFF) as usize]
                ^ TD3[(s0 >> 24) as usize]
                ^ k[3];
            s0 = t0;
            s1 = t1;
            s2 = t2;
            s3 = t3;
        }

        let last = dk[self.rounds];
        let o0 = u32::from_le_bytes([
            INV_SBOX[(s0 & 0xFF) as usize],
            INV_SBOX[((s3 >> 8) & 0xFF) as usize],
            INV_SBOX[((s2 >> 16) & 0xFF) as usize],
            INV_SBOX[(s1 >> 24) as usize],
        ]) ^ last[0];
        let o1 = u32::from_le_bytes([
            INV_SBOX[(s1 & 0xFF) as usize],
            INV_SBOX[((s0 >> 8) & 0xFF) as usize],
            INV_SBOX[((s3 >> 16) & 0xFF) as usize],
            INV_SBOX[(s2 >> 24) as usize],
        ]) ^ last[1];
        let o2 = u32::from_le_bytes([
            INV_SBOX[(s2 & 0xFF) as usize],
            INV_SBOX[((s1 >> 8) & 0xFF) as usize],
            INV_SBOX[((s0 >> 16) & 0xFF) as usize],
            INV_SBOX[(s3 >> 24) as usize],
        ]) ^ last[2];
        let o3 = u32::from_le_bytes([
            INV_SBOX[(s3 & 0xFF) as usize],
            INV_SBOX[((s2 >> 8) & 0xFF) as usize],
            INV_SBOX[((s1 >> 16) & 0xFF) as usize],
            INV_SBOX[(s0 >> 24) as usize],
        ]) ^ last[3];

        block[0..4].copy_from_slice(&o0.to_le_bytes());
        block[4..8].copy_from_slice(&o1.to_le_bytes());
        block[8..12].copy_from_slice(&o2.to_le_bytes());
        block[12..16].copy_from_slice(&o3.to_le_bytes());
    }

    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[target_feature(enable = "aes")]
    unsafe fn encrypt_block_aesni(&self, block: &mut [u8; 16]) {
        use core::arch::x86_64::*;
        // SAFETY: `block` and `self.enc_keys` are valid 16-byte slices.
        unsafe {
            let mut s = _mm_loadu_si128(block.as_ptr().cast::<__m128i>());
            let rk0 = _mm_loadu_si128(self.enc_keys[0].as_ptr().cast::<__m128i>());
            s = _mm_xor_si128(s, rk0);
            for rk in &self.enc_keys[1..self.rounds] {
                let rki = _mm_loadu_si128(rk.as_ptr().cast::<__m128i>());
                s = _mm_aesenc_si128(s, rki);
            }
            let rkl = _mm_loadu_si128(self.enc_keys[self.rounds].as_ptr().cast::<__m128i>());
            s = _mm_aesenclast_si128(s, rkl);
            _mm_storeu_si128(block.as_mut_ptr().cast::<__m128i>(), s);
        }
    }

    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[target_feature(enable = "aes")]
    unsafe fn decrypt_block_aesni(&self, block: &mut [u8; 16]) {
        use core::arch::x86_64::*;
        // SAFETY: `block` and `self.dec_keys` are valid 16-byte slices.
        unsafe {
            let mut s = _mm_loadu_si128(block.as_ptr().cast::<__m128i>());
            let rk0 = _mm_loadu_si128(self.dec_keys[0].as_ptr().cast::<__m128i>());
            s = _mm_xor_si128(s, rk0);
            for rk in &self.dec_keys[1..self.rounds] {
                let rki = _mm_loadu_si128(rk.as_ptr().cast::<__m128i>());
                s = _mm_aesdec_si128(s, rki);
            }
            let rkl = _mm_loadu_si128(self.dec_keys[self.rounds].as_ptr().cast::<__m128i>());
            s = _mm_aesdeclast_si128(s, rkl);
            _mm_storeu_si128(block.as_mut_ptr().cast::<__m128i>(), s);
        }
    }
}

/// Redacts expanded round keys from `Debug` output (`Nk = Nr - 6`, FIPS 197 §5.3).
impl fmt::Debug for Aes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Aes {{ key_bits: {}, rounds: {} }}",
            (self.rounds - 6) * 32,
            self.rounds
        )
    }
}

fn cipher(key: &[u8]) -> Result<Aes> {
    match key.len() {
        16 => Ok(Aes::new(
            key.try_into().map_err(|_| AesError::KeyLength(key.len()))?,
        )),
        32 => Ok(Aes::new256(
            key.try_into().map_err(|_| AesError::KeyLength(key.len()))?,
        )),
        other => Err(AesError::KeyLength(other)),
    }
}

/// Encrypts `pt` with AES-CBC and PKCS#7 padding, returning `iv || ciphertext`.
pub fn cbc_encrypt_padded(key: &[u8], iv: &[u8; 16], pt: &[u8]) -> Result<Vec<u8>> {
    let aes = cipher(key)?;
    let pad = BLOCK - (pt.len() % BLOCK);
    let mut out = Vec::with_capacity(BLOCK + pt.len() + pad);
    out.extend_from_slice(iv);
    out.extend_from_slice(pt);
    out.resize(out.len() + pad, pad as u8);
    cbc_encrypt_blocks(&aes, iv, &mut out[BLOCK..])?;
    Ok(out)
}

/// Encrypts block-aligned `pt` with unpadded AES-CBC, returning `iv || ciphertext`.
pub fn cbc_encrypt_nopad(key: &[u8], iv: &[u8; 16], pt: &[u8]) -> Result<Vec<u8>> {
    let aes = cipher(key)?;
    check_block_multiple(pt.len())?;
    let mut out = Vec::with_capacity(BLOCK + pt.len());
    out.extend_from_slice(iv);
    out.extend_from_slice(pt);
    cbc_encrypt_blocks(&aes, iv, &mut out[BLOCK..])?;
    Ok(out)
}

/// Decrypts `iv || ciphertext` with AES-CBC and strips PKCS#7 padding.
pub fn cbc_decrypt_padded(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let mut out = cbc_decrypt_body(key, data)?;
    unpad(&mut out)?;
    Ok(out)
}

/// Decrypts `iv || ciphertext` with unpadded AES-CBC.
pub fn cbc_decrypt_nopad(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    cbc_decrypt_body(key, data)
}

fn check_block_multiple(len: usize) -> Result<()> {
    if len == 0 || !len.is_multiple_of(BLOCK) {
        return Err(AesError::CiphertextLength(len));
    }
    Ok(())
}

fn cbc_decrypt_body(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let aes = cipher(key)?;
    if data.len() < BLOCK * 2 {
        return Err(AesError::CiphertextLength(data.len().saturating_sub(BLOCK)));
    }
    let (iv, body) = data.split_at(BLOCK);
    check_block_multiple(body.len())?;
    let mut out = body.to_vec();
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if aesni_supported() {
        // SAFETY: CPUID verified AES-NI; `iv` is 16 bytes and `out` is a multiple of 16 bytes.
        unsafe {
            cbc_decrypt_aesni(&aes, iv, &mut out);
        }
        return Ok(out);
    }
    let mut prev = [0u8; BLOCK];
    prev.copy_from_slice(iv);
    for chunk in out.as_chunks_mut::<BLOCK>().0 {
        let cipher_block = *chunk;
        let mut plain = cipher_block;
        aes.decrypt_block_table(&mut plain);
        for (d, p) in plain.iter_mut().zip(prev.iter()) {
            *d ^= *p;
        }
        *chunk = plain;
        prev = cipher_block;
    }
    Ok(out)
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "aes")]
unsafe fn cbc_decrypt_aesni(aes: &Aes, iv: &[u8], out: &mut [u8]) {
    use core::arch::x86_64::*;

    // SAFETY: `iv` is 16 bytes, `out` is a positive multiple of 16 bytes, and `dec_keys` has `rounds + 1` keys.
    unsafe {
        let rk0 = _mm_loadu_si128(aes.dec_keys[0].as_ptr().cast::<__m128i>());
        let rkl = _mm_loadu_si128(aes.dec_keys[aes.rounds].as_ptr().cast::<__m128i>());
        let mut prev = _mm_loadu_si128(iv.as_ptr().cast::<__m128i>());

        let (chunks, _) = out.as_chunks_mut::<BLOCK>();
        let mut i = 0usize;
        while i + 4 <= chunks.len() {
            let p0 = chunks[i].as_mut_ptr().cast::<__m128i>();
            let p1 = chunks[i + 1].as_mut_ptr().cast::<__m128i>();
            let p2 = chunks[i + 2].as_mut_ptr().cast::<__m128i>();
            let p3 = chunks[i + 3].as_mut_ptr().cast::<__m128i>();

            let c0 = _mm_loadu_si128(p0);
            let c1 = _mm_loadu_si128(p1);
            let c2 = _mm_loadu_si128(p2);
            let c3 = _mm_loadu_si128(p3);

            let mut s0 = _mm_xor_si128(c0, rk0);
            let mut s1 = _mm_xor_si128(c1, rk0);
            let mut s2 = _mm_xor_si128(c2, rk0);
            let mut s3 = _mm_xor_si128(c3, rk0);

            for rk in &aes.dec_keys[1..aes.rounds] {
                let rki = _mm_loadu_si128(rk.as_ptr().cast::<__m128i>());
                s0 = _mm_aesdec_si128(s0, rki);
                s1 = _mm_aesdec_si128(s1, rki);
                s2 = _mm_aesdec_si128(s2, rki);
                s3 = _mm_aesdec_si128(s3, rki);
            }

            s0 = _mm_aesdeclast_si128(s0, rkl);
            s1 = _mm_aesdeclast_si128(s1, rkl);
            s2 = _mm_aesdeclast_si128(s2, rkl);
            s3 = _mm_aesdeclast_si128(s3, rkl);

            _mm_storeu_si128(p0, _mm_xor_si128(s0, prev));
            _mm_storeu_si128(p1, _mm_xor_si128(s1, c0));
            _mm_storeu_si128(p2, _mm_xor_si128(s2, c1));
            _mm_storeu_si128(p3, _mm_xor_si128(s3, c2));

            prev = c3;
            i += 4;
        }

        while i < chunks.len() {
            let p = chunks[i].as_mut_ptr().cast::<__m128i>();
            let c = _mm_loadu_si128(p);
            let mut s = _mm_xor_si128(c, rk0);
            for rk in &aes.dec_keys[1..aes.rounds] {
                let rki = _mm_loadu_si128(rk.as_ptr().cast::<__m128i>());
                s = _mm_aesdec_si128(s, rki);
            }
            s = _mm_aesdeclast_si128(s, rkl);
            _mm_storeu_si128(p, _mm_xor_si128(s, prev));
            prev = c;
            i += 1;
        }
    }
}

fn cbc_encrypt_blocks(aes: &Aes, iv: &[u8; BLOCK], body: &mut [u8]) -> Result<()> {
    check_block_multiple(body.len())?;
    let mut prev = *iv;
    for chunk in body.as_chunks_mut::<BLOCK>().0 {
        for (b, p) in chunk.iter_mut().zip(prev.iter()) {
            *b ^= *p;
        }
        let mut block = *chunk;
        aes.encrypt_block(&mut block);
        *chunk = block;
        prev = block;
    }
    Ok(())
}

/// Validates and strips a uniform `1..=16` PKCS#7 padding tail.
fn unpad(buf: &mut Vec<u8>) -> Result<()> {
    let Some(last) = buf.last().copied() else {
        return Err(AesError::Padding);
    };
    let run = last as usize;
    if run == 0 || run > BLOCK {
        return Err(AesError::Padding);
    }
    let start = buf.len() - run;
    if !buf[start..].iter().all(|b| *b == last) {
        return Err(AesError::Padding);
    }
    buf.truncate(start);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let bytes = s.as_bytes();
        let mut out = Vec::with_capacity(bytes.len() / 2);
        let mut i = 0;
        while i + 1 < bytes.len() {
            out.push(nibble(bytes[i]) << 4 | nibble(bytes[i + 1]));
            i += 2;
        }
        out
    }

    fn nibble(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            other => panic!("not a hex digit: {:?}", other as char),
        }
    }

    fn arr<const N: usize>(s: &str) -> [u8; N] {
        let v = hex(s);
        assert_eq!(v.len(), N, "hex literal is not {N} bytes");
        let mut out = [0u8; N];
        out.copy_from_slice(&v);
        out
    }

    fn edit_final_plaintext(aes: &Aes, stream: &mut [u8], edit: impl FnOnce(&mut [u8; BLOCK])) {
        let n = stream.len();
        let mut block = [0u8; BLOCK];
        block.copy_from_slice(&stream[n - BLOCK..]);
        aes.decrypt_block(&mut block);
        edit(&mut block);
        aes.encrypt_block(&mut block);
        stream[n - BLOCK..].copy_from_slice(&block);
    }

    mod fips_197_block_vectors {
        //! FIPS 197 Appendix B (AES-128) and Appendix C (AES-256) single-block test vectors.

        use super::*;

        const K128: &str = "2b7e151628aed2a6abf7158809cf4f3c";
        const K256: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
        const PT256: &str = "00112233445566778899aabbccddeeff";

        #[test]
        fn aes_128_key_and_plaintext_from_fips_197_appendix_b_give_the_published_ciphertext() {
            let mut block = arr::<16>("3243f6a8885a308d313198a2e0370734");
            Aes::new(&arr::<16>(K128)).encrypt_block(&mut block);
            assert_eq!(block, arr::<16>("3925841d02dc09fbdc118597196a0b32"));
        }

        #[test]
        fn aes_256_key_and_plaintext_from_fips_197_appendix_c_give_the_published_ciphertext() {
            let mut block = arr::<16>(PT256);
            Aes::new256(&arr::<32>(K256)).encrypt_block(&mut block);
            assert_eq!(block, arr::<16>("8ea2b7ca516745bfeafc49904b496089"));
        }

        #[test]
        fn decrypting_the_fips_197_ciphertexts_returns_the_published_plaintext() {
            let mut c128 = arr::<16>("3925841d02dc09fbdc118597196a0b32");
            Aes::new(&arr::<16>(K128)).decrypt_block(&mut c128);
            assert_eq!(c128, arr::<16>("3243f6a8885a308d313198a2e0370734"));

            let mut c256 = arr::<16>("8ea2b7ca516745bfeafc49904b496089");
            Aes::new256(&arr::<32>(K256)).decrypt_block(&mut c256);
            assert_eq!(c256, arr::<16>(PT256));
        }

        #[test]
        fn the_debug_form_names_the_key_size_and_never_prints_the_key() {
            let a = alloc::format!("{:?}", Aes::new(&[0u8; 16]));
            assert_eq!(a, "Aes { key_bits: 128, rounds: 10 }");
            let b = alloc::format!("{:?}", Aes::new256(&[0u8; 32]));
            assert_eq!(b, "Aes { key_bits: 256, rounds: 14 }");
        }

        #[test]
        fn aes_192_is_refused_because_no_entry_point_accepts_a_24_byte_key() {
            for len in [0usize, 8, 15, 17, 24, 31, 33, 64] {
                assert_eq!(
                    cbc_decrypt_nopad(&vec![0u8; len], &[0u8; 64]),
                    Err(AesError::KeyLength(len)),
                    "a {len}-byte key must be refused"
                );
            }
        }

        #[test]
        fn flipping_any_key_bit_changes_the_ciphertext() {
            let pt256 = arr::<16>(PT256);
            let mut base = pt256;
            Aes::new(&arr::<16>(K128)).encrypt_block(&mut base);
            for byte in 0..16usize {
                for bit in 0..8u8 {
                    let mut key = arr::<16>(K128);
                    key[byte] ^= 1 << bit;
                    let mut block = pt256;
                    Aes::new(&key).encrypt_block(&mut block);
                    assert_ne!(block, base, "key byte {byte} bit {bit} had no effect");
                }
            }
        }

        #[test]
        fn encrypt_and_decrypt_are_inverses_over_a_spread_of_keys() {
            for seed in 0u8..=255 {
                let key: [u8; 16] =
                    core::array::from_fn(|i| seed.wrapping_mul(i as u8).wrapping_add(7));
                let aes = Aes::new(&key);
                let mut block: [u8; 16] = core::array::from_fn(|i| seed.wrapping_add(i as u8));
                let original = block;
                aes.encrypt_block(&mut block);
                assert_ne!(block, original, "seed {seed} did not change the block");
                aes.decrypt_block(&mut block);
                assert_eq!(block, original, "seed {seed} did not round-trip");
            }
        }
    }

    mod sp_800_38a_cbc_vectors {
        //! NIST SP 800-38A Appendix F.1.1/F.1.2 (CBC-AES128) and F.2.1/F.2.2 (CBC-AES256) vectors.

        use super::*;

        const IV: &str = "000102030405060708090a0b0c0d0e0f";
        const K128: &str = "2b7e151628aed2a6abf7158809cf4f3c";
        const K256: &str = "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4";

        const PT: &str = "6bc1bee22e409f96e93d7e117393172a\
                          ae2d8a571e03ac9c9eb76fac45af8e51\
                          30c81c46a35ce411e5fbc1191a0a52ef\
                          f69f2445df4f9b17ad2b417be66c3710";

        const CT128: &str = "7649abac8119b246cee98e9b12e9197d\
                             5086cb9b507219ee95db113a917678b2\
                             73bed6b8e3c1743b7116e69e22229516\
                             3ff1caa1681fac09120eca307586e1a7";

        const CT256: &str = "f58c4c04d6e5f1ba779eabfb5f7bfbd6\
                             9cfc4e967edb808d679f777bc6702c7d\
                             39f23369a9d9bacfa530e26304231461\
                             b2eb05e2c39be9fcda6c19078c6a9d1b";

        #[test]
        fn cbc_aes128_encryption_matches_sp_800_38a_f_1_1() {
            let out = cbc_encrypt_nopad(hex(K128).as_slice(), &arr::<16>(IV), &hex(PT)).unwrap();
            assert_eq!(
                out,
                hex(IV).into_iter().chain(hex(CT128)).collect::<Vec<u8>>()
            );
        }

        #[test]
        fn cbc_aes256_encryption_matches_sp_800_38a_f_2_1() {
            let out = cbc_encrypt_nopad(hex(K256).as_slice(), &arr::<16>(IV), &hex(PT)).unwrap();
            assert_eq!(
                out,
                hex(IV).into_iter().chain(hex(CT256)).collect::<Vec<u8>>()
            );
        }

        #[test]
        fn cbc_aes128_decryption_matches_sp_800_38a_f_1_2() {
            let stream: Vec<u8> = hex(IV).into_iter().chain(hex(CT128)).collect();
            assert_eq!(
                cbc_decrypt_nopad(hex(K128).as_slice(), &stream).unwrap(),
                hex(PT)
            );
        }

        #[test]
        fn cbc_aes256_decryption_matches_sp_800_38a_f_2_2() {
            let stream: Vec<u8> = hex(IV).into_iter().chain(hex(CT256)).collect();
            assert_eq!(
                cbc_decrypt_nopad(hex(K256).as_slice(), &stream).unwrap(),
                hex(PT)
            );
        }

        #[test]
        fn the_encrypted_stream_begins_with_the_iv_unchanged() {
            let iv = arr::<16>(IV);
            let out = cbc_encrypt_nopad(hex(K128).as_slice(), &iv, &hex(PT)).unwrap();
            assert_eq!(&out[..BLOCK], &iv[..]);
        }
    }

    mod openssl_streams {
        //! PKCS#7-padded CBC reference vectors generated with OpenSSL 3.5.9 `enc`.

        use super::*;

        const IV: &str = "000102030405060708090a0b0c0d0e0f";
        const K128: &str = "2b7e151628aed2a6abf7158809cf4f3c";
        const K256: &str = "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4";

        fn with_iv(iv: &str, ct: &str) -> Vec<u8> {
            hex(iv).into_iter().chain(hex(ct)).collect()
        }

        #[test]
        fn a_three_byte_plaintext_padded_by_openssl_encrypts_to_the_same_stream() {
            let expected = with_iv(IV, "f327e7290b9b923d29d949db2c9f75cc");
            let out = cbc_encrypt_padded(hex(K128).as_slice(), &arr::<16>(IV), b"abc").unwrap();
            assert_eq!(out, expected);
        }

        #[test]
        fn a_twenty_byte_plaintext_padded_by_openssl_encrypts_to_the_same_stream() {
            let pt = hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac");
            let expected = with_iv(
                IV,
                "f58c4c04d6e5f1ba779eabfb5f7bfbd68d99fefe25debc6c0b1eedaac5e98e7e",
            );
            let out = cbc_encrypt_padded(hex(K256).as_slice(), &arr::<16>(IV), &pt).unwrap();
            assert_eq!(out, expected);
        }

        #[test]
        fn an_exact_block_multiple_gains_a_whole_extra_padding_block() {
            let pt = hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
            let expected = with_iv(
                IV,
                "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b255e21d7100b988ffec32feeafaf23538",
            );
            let out = cbc_encrypt_padded(hex(K128).as_slice(), &arr::<16>(IV), &pt).unwrap();
            assert_eq!(out, expected);
            let nopad = cbc_encrypt_nopad(hex(K128).as_slice(), &arr::<16>(IV), &pt).unwrap();
            assert_eq!(&out[..nopad.len()], &nopad[..]);
            let recovered = cbc_decrypt_padded(hex(K128).as_slice(), &out).unwrap();
            assert_eq!(recovered, pt);
            let tail =
                cbc_decrypt_nopad(hex(K128).as_slice(), &out[..nopad.len() + BLOCK]).unwrap();
            assert!(tail[nopad.len() - BLOCK..].iter().all(|b| *b == 16));
        }

        #[test]
        fn an_empty_plaintext_still_produces_one_padding_block() {
            let out = cbc_encrypt_padded(hex(K128).as_slice(), &arr::<16>(IV), b"").unwrap();
            assert_eq!(out.len(), 32);
            assert_eq!(
                cbc_decrypt_padded(hex(K128).as_slice(), &out).unwrap(),
                Vec::<u8>::new()
            );
        }

        #[test]
        fn the_openssl_padded_streams_decrypt_back_to_their_plaintexts() {
            for (key, iv, ct, pt) in [
                (K128, IV, "f327e7290b9b923d29d949db2c9f75cc", "616263"),
                (
                    K256,
                    IV,
                    "f58c4c04d6e5f1ba779eabfb5f7bfbd68d99fefe25debc6c0b1eedaac5e98e7e",
                    "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac",
                ),
            ] {
                let stream = with_iv(iv, ct);
                assert_eq!(
                    cbc_decrypt_padded(hex(key).as_slice(), &stream).unwrap(),
                    hex(pt)
                );
            }
        }
    }

    mod padding_and_length_rules {
        use super::*;

        const IV: &str = "000102030405060708090a0b0c0d0e0f";
        const K128: &str = "2b7e151628aed2a6abf7158809cf4f3c";

        fn padded_abc() -> (Aes, Vec<u8>) {
            let key = arr::<16>(K128);
            let aes = Aes::new(&key);
            let stream = cbc_encrypt_padded(&key, &arr::<16>(IV), b"abc").unwrap();
            (aes, stream)
        }

        #[test]
        fn a_corrupted_final_block_is_rejected_rather_than_returned() {
            let (aes, mut stream) = padded_abc();
            edit_final_plaintext(&aes, &mut stream, |block| block[15] ^= 1);
            assert_eq!(
                cbc_decrypt_padded(&arr::<16>(K128), &stream),
                Err(AesError::Padding)
            );
        }

        #[test]
        fn a_padding_run_longer_than_the_block_size_is_rejected() {
            let (aes, mut stream) = padded_abc();
            let target = 17u8;
            edit_final_plaintext(&aes, &mut stream, |block| {
                block[15] = target;
            });
            assert_eq!(
                cbc_decrypt_padded(&arr::<16>(K128), &stream),
                Err(AesError::Padding)
            );
        }

        #[test]
        fn a_zero_padding_run_is_rejected() {
            let (aes, mut stream) = padded_abc();
            edit_final_plaintext(&aes, &mut stream, |block| block[15] = 0);
            assert_eq!(
                cbc_decrypt_padded(&arr::<16>(K128), &stream),
                Err(AesError::Padding)
            );
        }

        #[test]
        fn a_run_whose_bytes_are_not_all_the_run_length_is_rejected() {
            let (aes, mut stream) = padded_abc();
            edit_final_plaintext(&aes, &mut stream, |block| {
                block[12] = 2;
                block[13] = 2;
                block[14] = 2;
                block[15] = 3;
            });
            assert_eq!(
                cbc_decrypt_padded(&arr::<16>(K128), &stream),
                Err(AesError::Padding)
            );
        }

        #[test]
        fn every_single_bit_flip_of_the_final_block_never_reads_back_as_the_original_plaintext() {
            let stream = cbc_encrypt_padded(&arr::<16>(K128), &arr::<16>(IV), b"abc").unwrap();
            let n = stream.len();
            for byte in 0..BLOCK {
                for bit in 0..8u8 {
                    let mut corrupt = stream.clone();
                    corrupt[n - BLOCK + byte] ^= 1 << bit;
                    assert_ne!(
                        cbc_decrypt_padded(&arr::<16>(K128), &corrupt)
                            .ok()
                            .as_deref(),
                        Some(&b"abc"[..]),
                        "flip of byte {byte} bit {bit} still read back as the original plaintext"
                    );
                }
            }
        }

        #[test]
        fn the_padding_check_refuses_overwhelmingly_most_of_those_flips() {
            let stream = cbc_encrypt_padded(&arr::<16>(K128), &arr::<16>(IV), b"abc").unwrap();
            let n = stream.len();
            let mut accepted = 0;
            for byte in 0..BLOCK {
                for bit in 0..8u8 {
                    let mut corrupt = stream.clone();
                    corrupt[n - BLOCK + byte] ^= 1 << bit;
                    if cbc_decrypt_padded(&arr::<16>(K128), &corrupt).is_ok() {
                        accepted += 1;
                    }
                }
            }
            assert!(
                accepted <= 2,
                "{accepted} of 128 flipped blocks were accepted"
            );
        }

        #[test]
        fn no_single_bit_key_error_ever_reads_back_as_the_original_plaintext() {
            let stream = cbc_encrypt_padded(&arr::<16>(K128), &arr::<16>(IV), b"abc").unwrap();
            for byte in 0..BLOCK {
                for bit in 0..8u8 {
                    let mut wrong = arr::<16>(K128);
                    wrong[byte] ^= 1 << bit;
                    assert_ne!(
                        cbc_decrypt_padded(&wrong, &stream).ok().as_deref(),
                        Some(&b"abc"[..]),
                        "key byte {byte} bit {bit} read back as the original plaintext"
                    );
                }
            }
        }

        #[test]
        fn an_empty_stream_is_refused_by_both_decrypt_entry_points() {
            let key = hex(K128);
            assert!(cbc_decrypt_padded(&key, b"").is_err());
            assert!(cbc_decrypt_nopad(&key, b"").is_err());
            // IV present, no ciphertext behind it.
            assert_eq!(
                cbc_decrypt_nopad(&key, &hex(IV)),
                Err(AesError::CiphertextLength(0))
            );
        }

        #[test]
        fn a_stream_whose_length_is_not_a_whole_number_of_blocks_is_refused() {
            let key = hex(K128);
            for extra in [1usize, 5, 15, 17] {
                let mut data = cbc_encrypt_padded(&key, &arr::<16>(IV), b"abc").unwrap();
                data.extend(core::iter::repeat_n(0u8, extra));
                let body = data.len() - BLOCK;
                assert_eq!(
                    cbc_decrypt_nopad(&key, &data),
                    Err(AesError::CiphertextLength(body))
                );
                assert!(cbc_decrypt_padded(&key, &data).is_err());
            }
        }

        #[test]
        fn nopad_encrypt_refuses_a_plaintext_that_is_not_a_positive_whole_number_of_blocks() {
            let key = hex(K128);
            assert_eq!(
                cbc_encrypt_nopad(&key, &arr::<16>(IV), b""),
                Err(AesError::CiphertextLength(0))
            );
            assert_eq!(
                cbc_encrypt_nopad(&key, &arr::<16>(IV), b"abc"),
                Err(AesError::CiphertextLength(3))
            );
            assert!(cbc_encrypt_nopad(&key, &arr::<16>(IV), &[0u8; 48]).is_ok());
        }

        #[test]
        fn a_key_that_is_neither_16_nor_32_bytes_is_refused_by_every_entry_point() {
            let iv = arr::<16>(IV);
            for len in [0usize, 1, 8, 15, 17, 24, 31, 33, 64] {
                let key = vec![0u8; len];
                let err = Err(AesError::KeyLength(len));
                assert_eq!(cbc_encrypt_padded(&key, &iv, b"abc"), err);
                assert_eq!(cbc_encrypt_nopad(&key, &iv, &[0u8; 32]), err);
                assert_eq!(cbc_decrypt_padded(&key, &[0u8; 64]), err);
                assert_eq!(cbc_decrypt_nopad(&key, &[0u8; 64]), err);
            }
        }

        #[test]
        fn table_and_hardware_paths_agree_across_block_counts() {
            let k128 = [
                0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
                0x4f, 0x3c,
            ];
            let k256 = [
                0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d,
                0x77, 0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3,
                0x09, 0x14, 0xdf, 0xf4,
            ];
            let iv = [
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
                0x0e, 0x0f,
            ];
            let sample = [
                0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37,
                0x07, 0x34,
            ];
            for key in [k128.to_vec(), k256.to_vec()] {
                let aes = if key.len() == 16 {
                    Aes::new(key.as_slice().try_into().unwrap())
                } else {
                    Aes::new256(key.as_slice().try_into().unwrap())
                };
                for blocks in [1usize, 2, 3, 4, 5, 7, 8, 9] {
                    let pt: Vec<u8> = (0..blocks * 16)
                        .map(|i| (i.wrapping_mul(29) ^ (i >> 2)) as u8)
                        .collect();
                    let ct = cbc_encrypt_nopad(&key, &iv, &pt).unwrap();
                    let dec = cbc_decrypt_nopad(&key, &ct).unwrap();
                    assert_eq!(dec, pt, "key={} blocks={blocks}", key.len());

                    let mut b_hw = sample;
                    let mut b_sw = b_hw;
                    aes.encrypt_block(&mut b_hw);
                    aes.encrypt_block_table(&mut b_sw);
                    assert_eq!(b_hw, b_sw);
                    aes.decrypt_block(&mut b_hw);
                    aes.decrypt_block_table(&mut b_sw);
                    assert_eq!(b_hw, b_sw);
                }
            }
        }
    }
}
