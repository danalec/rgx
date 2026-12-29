// SPDX-License-Identifier: AGPL-3.0-only

//! MSB-first bit reader over a byte slice for RAR Huffman streams.

use crate::{Error, Result};

/// Reads bits most-significant-first out of `data` via a 64-bit register cache.
pub struct BitReader<'a> {
    data: &'a [u8],
    /// Byte index in `data` of the next byte to load into `bitbuf`.
    next_byte: usize,
    /// Up to 64 unread bits, left-aligned at bit 63.
    bitbuf: u64,
    /// Count of valid unread bits currently in `bitbuf` (`0..=64`).
    avail: u32,
}

impl<'a> BitReader<'a> {
    #[inline]
    pub fn new(data: &'a [u8]) -> Self {
        let mut r = BitReader {
            data,
            next_byte: 0,
            bitbuf: 0,
            avail: 0,
        };
        r.refill();
        r
    }

    #[inline(always)]
    fn refill(&mut self) {
        if self.avail <= 32 && self.next_byte + 4 <= self.data.len() {
            let w = u32::from_be_bytes(
                self.data[self.next_byte..self.next_byte + 4]
                    .try_into()
                    .unwrap(),
            ) as u64;
            self.bitbuf |= w << (32 - self.avail);
            self.avail += 32;
            self.next_byte += 4;
        }
        while self.avail <= 56 && self.next_byte < self.data.len() {
            let b = u64::from(self.data[self.next_byte]);
            self.bitbuf |= b << (56 - self.avail);
            self.avail += 8;
            self.next_byte += 1;
        }
    }

    /// Absolute bit offset from the start of `data`.
    #[inline]
    pub fn bit_pos(&self) -> usize {
        self.next_byte * 8 - self.avail as usize
    }

    /// Current byte index and bit offset within that byte (`0..8`).
    #[cfg(test)]
    pub(crate) fn byte_and_bit(&self) -> (usize, u8) {
        let total = self.bit_pos();
        (total / 8, (total % 8) as u8)
    }

    /// The next 16 bits without consuming them.
    #[inline]
    pub fn peek16(&self) -> Result<u16> {
        Ok((self.peek32()? >> 16) as u16)
    }

    /// The next 32 bits without consuming them, zero-padded past EOF when at
    /// least one byte remains before the current cursor.
    #[inline]
    pub fn peek32(&self) -> Result<u32> {
        if self.avail >= 32 {
            return Ok((self.bitbuf >> 32) as u32);
        }
        if self.avail == 0 && self.next_byte >= self.data.len() {
            return Err(Error::Truncated);
        }
        let mut buf = self.bitbuf;
        let mut avail = self.avail;
        let mut idx = self.next_byte;
        while avail <= 56 && idx < self.data.len() {
            buf |= u64::from(self.data[idx]) << (56 - avail);
            avail += 8;
            idx += 1;
        }
        Ok((buf >> 32) as u32)
    }

    /// Consume `n` bits.
    #[inline]
    pub fn skip(&mut self, n: u32) {
        if n <= self.avail {
            self.bitbuf = if n == 64 { 0 } else { self.bitbuf << n };
            self.avail -= n;
            if self.avail < 32 {
                self.refill();
            }
            return;
        }
        let total = self.bit_pos() + n as usize;
        self.seek_byte_bit(total / 8, (total % 8) as u8);
    }

    /// Read `n` bits (0..=32) and advance past them.
    #[inline]
    pub fn take(&mut self, n: u32) -> Result<u32> {
        debug_assert!(n <= 32);
        if n == 0 {
            return Ok(0);
        }
        if self.avail < n {
            self.refill();
        }
        let window = self.peek32()?;
        let got = window >> (32 - n);
        self.skip(n);
        Ok(got)
    }

    /// Raw byte at `idx` from the start of the buffer.
    #[inline]
    pub fn data_byte(&self, idx: usize) -> Option<&u8> {
        self.data.get(idx)
    }

    /// Re-synchronise the cursor to byte `pos`, `bit` bits consumed within it.
    #[inline]
    pub fn seek_byte_bit(&mut self, pos: usize, bit: u8) {
        let bit = bit & 7;
        self.next_byte = pos;
        self.bitbuf = 0;
        self.avail = 0;
        if pos < self.data.len() {
            let b = u64::from(self.data[pos]);
            let rem = 8 - u32::from(bit);
            self.bitbuf = (b << bit) << 56;
            self.avail = rem;
            self.next_byte = pos + 1;
            self.refill();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_most_significant_bit_first() {
        // 0b1011_0010: bits in stream order 1,0,1,1,0,0,1,0.
        let mut br = BitReader::new(&[0b1011_0010]);
        assert_eq!(br.take(1).unwrap(), 0b1);
        assert_eq!(br.take(1).unwrap(), 0b0);
        assert_eq!(br.take(2).unwrap(), 0b11);
        assert_eq!(br.take(4).unwrap(), 0b0010);
    }

    #[test]
    fn a_multi_bit_take_is_a_number_not_a_stream() {
        let mut br = BitReader::new(&[0b1010_0000]);
        assert_eq!(br.take(3).unwrap(), 0b101);
        assert_eq!(br.bit_pos(), 3);
    }

    #[test]
    fn peek_does_not_consume() {
        let mut br = BitReader::new(&[0b1100_1100, 0b0101_0101]);
        let first = br.peek16().unwrap();
        assert_eq!(br.bit_pos(), 0);
        assert_eq!(br.take(16).unwrap(), u32::from(first));
    }

    #[test]
    fn peek_past_the_end_is_truncated() {
        let mut br = BitReader::new(&[0xff]);
        br.skip(16);
        assert_eq!(br.peek16(), Err(Error::Truncated));
        assert_eq!(br.peek32(), Err(Error::Truncated));
    }

    #[test]
    fn skip_advances_the_cursor() {
        let mut br = BitReader::new(&[0xff, 0x00]);
        br.skip(9);
        assert_eq!(br.bit_pos(), 9);
        assert_eq!(br.take(7).unwrap(), 0);
    }

    #[test]
    fn take_zero_is_a_no_op() {
        let mut br = BitReader::new(&[0xff]);
        assert_eq!(br.take(0).unwrap(), 0);
        assert_eq!(br.bit_pos(), 0);
    }

    #[test]
    fn a_code_spanning_a_byte_boundary_is_read_intact() {
        // bytes 0x0F 0xF0 → bits 0000 1111 1111 0000
        let mut br = BitReader::new(&[0x0F, 0xF0]);
        br.skip(2);
        // next 8 bits are 00 1111 11 = 0b0011_1111
        assert_eq!(br.take(8).unwrap(), 0b0011_1111);
    }

    #[test]
    fn peek_is_zero_padded_on_a_short_tail() {
        let br = BitReader::new(&[0b1000_0000]);
        let v = br.peek16().unwrap();
        assert_eq!(v, 0x8000);
    }

    #[test]
    fn the_position_fields_mean_what_a_nibble_parser_expects() {
        let mut br = BitReader::new(&[0xff, 0x0f]);
        br.skip(4);
        assert_eq!(br.byte_and_bit(), (0, 4));
        br.skip(4);
        assert_eq!(br.byte_and_bit(), (1, 0));
    }

    #[test]
    fn a_window_starting_at_bit_seven_reads_across_five_bytes() {
        let mut br = BitReader::new(&[0xff, 0xff, 0xff, 0xff, 0xff]);
        br.skip(7);
        assert_eq!(br.take(32).unwrap(), u32::MAX);
    }
}
