// SPDX-License-Identifier: AGPL-3.0-only

//! RFC 7932 §7.1 literal context ID calculation (`0..64`) from the two preceding bytes.

use super::tables::{LUT0, LUT1, LUT2};

pub fn literal_context(mode: u8, p1: u8, p2: u8) -> u8 {
    match mode & 3 {
        // LSB6: the six least significant bits of the last byte.
        0 => p1 & 0x3F,
        // MSB6: the six most significant bits of the last byte.
        1 => p1 >> 2,
        // UTF8 context mode.
        2 => LUT0[p1 as usize] | LUT1[p2 as usize],
        // Signed context mode.
        _ => (LUT2[p1 as usize] << 3) | LUT2[p2 as usize],
    }
}
