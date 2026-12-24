// SPDX-License-Identifier: AGPL-3.0-only

//! Intel SHA-NI (`x86_64`) SHA-256 block compression with runtime CPUID dispatch
//! and scalar fallback.

/// Returns true when the host CPU supports hardware SHA-256 block compression.
#[cfg(feature = "sha256-hw")]
pub fn hardware_available() -> bool {
    use core::sync::atomic::{AtomicU8, Ordering};
    static CACHE: AtomicU8 = AtomicU8::new(0);
    match CACHE.load(Ordering::Relaxed) {
        1 => return false,
        2 => return true,
        _ => {}
    }
    let detected = detect();
    CACHE.store(if detected { 2 } else { 1 }, Ordering::Relaxed);
    detected
}

#[cfg(feature = "sha256-hw")]
fn detect() -> bool {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        crate::detect::sha() && crate::detect::sse4_1()
    }
    #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
    {
        false
    }
}

/// Compresses one 64-byte SHA-256 block via Intel SHA-NI (`ssse3` is required
/// explicitly for `_mm_shuffle_epi8` and `_mm_alignr_epi8`).
#[cfg(all(feature = "sha256-hw", target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "sha,sse4.1,ssse3")]
unsafe fn compress_block_x86_shani(state: &mut [u32; 8], block: &[u8; 64]) {
    unsafe {
        use super::sha256::K;
        use core::arch::x86_64::*;

        let mask = _mm_set_epi64x(0x0c0d0e0f08090a0b_u64 as i64, 0x0405060700010203_u64 as i64);

        let mut msg0 = _mm_shuffle_epi8(_mm_loadu_si128(block.as_ptr().cast::<__m128i>()), mask);
        let mut msg1 = _mm_shuffle_epi8(
            _mm_loadu_si128(block.as_ptr().add(16).cast::<__m128i>()),
            mask,
        );
        let mut msg2 = _mm_shuffle_epi8(
            _mm_loadu_si128(block.as_ptr().add(32).cast::<__m128i>()),
            mask,
        );
        let mut msg3 = _mm_shuffle_epi8(
            _mm_loadu_si128(block.as_ptr().add(48).cast::<__m128i>()),
            mask,
        );

        // Initial state setup:
        // Intel SHA-NI state0 holds [A, B, E, F] and state1 holds [C, D, G, H] (lane 3..0).
        let mut abef = _mm_set_epi32(
            state[0] as i32,
            state[1] as i32,
            state[4] as i32,
            state[5] as i32,
        );
        let mut cdgh = _mm_set_epi32(
            state[2] as i32,
            state[3] as i32,
            state[6] as i32,
            state[7] as i32,
        );

        let abef_orig = abef;
        let cdgh_orig = cdgh;

        macro_rules! rounds_4 {
            ($msg:expr, $k_idx:expr) => {{
                let ab_k = _mm_add_epi32(
                    $msg,
                    _mm_loadu_si128(K.as_ptr().add($k_idx).cast::<__m128i>()),
                );
                cdgh = _mm_sha256rnds2_epu32(cdgh, abef, ab_k);
                let ab_k_shuf = _mm_shuffle_epi32(ab_k, 0x0e);
                abef = _mm_sha256rnds2_epu32(abef, cdgh, ab_k_shuf);
            }};
        }

        macro_rules! schedule {
            ($m0:expr, $m1:expr, $m2:expr, $m3:expr) => {{
                $m0 = _mm_sha256msg1_epu32($m0, $m1);
                let align = _mm_alignr_epi8($m3, $m2, 4);
                $m0 = _mm_add_epi32($m0, align);
                $m0 = _mm_sha256msg2_epu32($m0, $m3);
            }};
        }

        rounds_4!(msg0, 0);
        schedule!(msg0, msg1, msg2, msg3);
        rounds_4!(msg1, 4);
        schedule!(msg1, msg2, msg3, msg0);
        rounds_4!(msg2, 8);
        schedule!(msg2, msg3, msg0, msg1);
        rounds_4!(msg3, 12);
        schedule!(msg3, msg0, msg1, msg2);

        rounds_4!(msg0, 16);
        schedule!(msg0, msg1, msg2, msg3);
        rounds_4!(msg1, 20);
        schedule!(msg1, msg2, msg3, msg0);
        rounds_4!(msg2, 24);
        schedule!(msg2, msg3, msg0, msg1);
        rounds_4!(msg3, 28);
        schedule!(msg3, msg0, msg1, msg2);

        rounds_4!(msg0, 32);
        schedule!(msg0, msg1, msg2, msg3);
        rounds_4!(msg1, 36);
        schedule!(msg1, msg2, msg3, msg0);
        rounds_4!(msg2, 40);
        schedule!(msg2, msg3, msg0, msg1);
        rounds_4!(msg3, 44);
        schedule!(msg3, msg0, msg1, msg2);

        rounds_4!(msg0, 48);
        rounds_4!(msg1, 52);
        rounds_4!(msg2, 56);
        rounds_4!(msg3, 60);

        abef = _mm_add_epi32(abef, abef_orig);
        cdgh = _mm_add_epi32(cdgh, cdgh_orig);

        let mut out_abef = [0u32; 4];
        let mut out_cdgh = [0u32; 4];
        _mm_storeu_si128(out_abef.as_mut_ptr().cast::<__m128i>(), abef);
        _mm_storeu_si128(out_cdgh.as_mut_ptr().cast::<__m128i>(), cdgh);

        state[0] = out_abef[3];
        state[1] = out_abef[2];
        state[2] = out_cdgh[3];
        state[3] = out_cdgh[2];
        state[4] = out_abef[1];
        state[5] = out_abef[0];
        state[6] = out_cdgh[1];
        state[7] = out_cdgh[0];
    }
}

/// Compresses one 64-byte block via SHA-NI when available, or scalar fallback otherwise.
#[cfg(feature = "sha256-hw")]
pub(crate) fn compress_block(state: &mut [u32; 8], block: &[u8; 64]) {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        if hardware_available() {
            // SAFETY: `hardware_available()` verified `sha` + `sse4.1` (implying `ssse3`).
            unsafe { compress_block_x86_shani(state, block) };
            return;
        }
    }
    super::sha256::process_block_scalar(state, block);
}

#[cfg(test)]
mod tests {
    use super::super::sha256::Sha256;
    use super::super::sha256_ref::reference_hash;
    use alloc::string::String;

    fn hex(bytes: &[u8]) -> String {
        use core::fmt::Write as _;
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            let _ = write!(s, "{b:02x}");
        }
        s
    }

    #[test]
    fn report_backend() {
        #[cfg(feature = "sha256-hw")]
        std::println!(
            "sha256 backend: {}",
            if super::hardware_available() {
                "hardware (Intel SHA-NI)"
            } else {
                "scalar"
            }
        );
    }

    #[test]
    fn known_answer_test_fips_180_4() {
        let cases: &[(&[u8], &str)] = &[
            (
                b"",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                b"abc",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
            (
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
                "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
            ),
        ];
        for (input, want) in cases {
            assert_eq!(&hex(&Sha256::hash(input)), want, "len {}", input.len());
        }
        let million = alloc::vec![b'a'; 1_000_000];
        assert_eq!(
            hex(&Sha256::hash(&million)),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    #[cfg(feature = "sha256-hw")]
    fn shani_kernel_matches_scalar_block_by_block() {
        use super::super::sha256::{H0, process_block_scalar};

        let mut data = [0u8; 64 * 9];
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i.wrapping_mul(2654435761) >> 16) as u8;
        }
        let mut hw = H0;
        let mut scalar = H0;
        let (blocks, _tail) = data.as_chunks::<64>();
        for (n, block) in blocks.iter().enumerate() {
            super::compress_block(&mut hw, block);
            process_block_scalar(&mut scalar, block);
            assert_eq!(hw, scalar, "state diverged after block {n}");
        }
    }

    #[test]
    fn hardware_matches_split_inputs() {
        let data: alloc::vec::Vec<u8> = (0..4096u32)
            .map(|i| (i.wrapping_mul(2654435761) >> 16) as u8)
            .collect();
        for split in [
            1usize, 7, 31, 63, 64, 65, 127, 128, 129, 255, 1023, 2048, 4095,
        ] {
            let mut h = Sha256::new();
            h.update(&data[..split]);
            h.update(&data[split..]);
            assert_eq!(h.finalize(), reference_hash(&data), "split at {split}");
        }
    }
}
