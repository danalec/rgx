// SPDX-License-Identifier: AGPL-3.0-only

//! IEEE 802.3 CRC-32 (`0xEDB88320` reflected, slice-by-8) for RAR headers and payloads.

const POLY: u32 = 0xEDB8_8320;

const fn t0() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { POLY ^ (c >> 1) } else { c >> 1 };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}

const T0: [u32; 256] = t0();

const fn advance(base: &[u32; 256], n: usize) -> [u32; 256] {
    let mut t = *base;
    let mut round = 0;
    while round < n {
        let mut i = 0;
        while i < 256 {
            t[i] = T0[(t[i] & 0xff) as usize] ^ (t[i] >> 8);
            i += 1;
        }
        round += 1;
    }
    t
}

/// Slice-by-8 lookup tables (`T[k][i]` = byte `i` followed by `k` zero bytes).
static T: [[u32; 256]; 8] = [
    t0(),
    advance(&T0, 1),
    advance(&T0, 2),
    advance(&T0, 3),
    advance(&T0, 4),
    advance(&T0, 5),
    advance(&T0, 6),
    advance(&T0, 7),
];

/// Compute the CRC-32 of `data`.
#[inline]
pub fn crc32(data: &[u8]) -> u32 {
    update(0xFFFF_FFFF, data) ^ 0xFFFF_FFFF
}

#[inline]
fn fold8(lo_mix: u32, hi: u32) -> u32 {
    T[7][(lo_mix & 0xff) as usize]
        ^ T[6][((lo_mix >> 8) & 0xff) as usize]
        ^ T[5][((lo_mix >> 16) & 0xff) as usize]
        ^ T[4][((lo_mix >> 24) & 0xff) as usize]
        ^ T[3][(hi & 0xff) as usize]
        ^ T[2][((hi >> 8) & 0xff) as usize]
        ^ T[1][((hi >> 16) & 0xff) as usize]
        ^ T[0][((hi >> 24) & 0xff) as usize]
}

/// Update a running uninverted CRC-32 state (`0xFFFF_FFFF` initial; invert on finalize).
#[inline]
pub fn update(mut state: u32, data: &[u8]) -> u32 {
    let mut buf = data;
    while buf.len() >= 16 {
        let a = u32::from_le_bytes(buf[0..4].try_into().unwrap());
        let b = u32::from_le_bytes(buf[4..8].try_into().unwrap());
        let c = u32::from_le_bytes(buf[8..12].try_into().unwrap());
        let d = u32::from_le_bytes(buf[12..16].try_into().unwrap());
        buf = &buf[16..];
        let first = fold8(state ^ a, b);
        state = fold8(first ^ c, d);
    }
    while buf.len() >= 8 {
        let a = u32::from_le_bytes(buf[0..4].try_into().unwrap());
        let b = u32::from_le_bytes(buf[4..8].try_into().unwrap());
        buf = &buf[8..];
        state = fold8(state ^ a, b);
    }
    for &b in buf {
        state = T[0][((state ^ u32::from(b)) & 0xff) as usize] ^ (state >> 8);
    }
    state
}

/// Reference byte-at-a-time CRC-32 oracle for tests.
#[cfg(test)]
fn crc32_slow(data: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c = T0[((c ^ u32::from(b)) & 0xff) as usize] ^ (c >> 8);
    }
    c ^ 0xFFFF_FFFF
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn matches_the_widely_known_check_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn empty_input_is_the_post_inversion_of_all_ones() {
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn slice_by_eight_agrees_with_the_byte_at_a_time_definition() {
        let mut data = Vec::with_capacity(700);
        let mut x: u32 = 0x1234_5678;
        for _ in 0..700 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            data.push(x as u8);
        }
        for n in 0..=data.len() {
            assert_eq!(
                crc32(&data[..n]),
                crc32_slow(&data[..n]),
                "slice-by-8 disagrees at length {n}"
            );
        }
    }

    #[test]
    fn incremental_update_agrees_with_one_shot() {
        let data = b"Rar!\x1a\x07\x01\x00 header bytes and then a payload";
        let oneshot = crc32(data);
        for split in 0..=data.len() {
            let state = update(0xFFFF_FFFF, &data[..split]);
            let state = update(state, &data[split..]);
            assert_eq!(state ^ 0xFFFF_FFFF, oneshot, "split at {split}");
        }
    }

    #[test]
    fn tails_of_every_length_take_the_byte_path_and_agree() {
        let base = b"payload bytes that are deliberately not a multiple of eight";
        for n in 0..=base.len() {
            assert_eq!(crc32(&base[..n]), crc32_slow(&base[..n]));
        }
    }

    #[test]
    fn a_single_bit_flip_changes_the_checksum() {
        let mut data = b"header-size-and-extra-area".to_vec();
        let base = crc32(&data);
        for i in 0..data.len() {
            for bit in 0..8 {
                data[i] ^= 1 << bit;
                assert_ne!(crc32(&data), base, "byte {i} bit {bit} went unnoticed");
                data[i] ^= 1 << bit;
            }
        }
    }

    #[test]
    fn a_large_payload_agrees_at_every_eight_byte_boundary() {
        let mut data = Vec::with_capacity(4096);
        for i in 0..4096u32 {
            data.push((i.wrapping_mul(2654435761) >> 13) as u8);
        }
        assert_eq!(crc32(&data), crc32_slow(&data));
        for n in (0..=4096).step_by(8) {
            assert_eq!(crc32(&data[..n]), crc32_slow(&data[..n]));
        }
    }
}
