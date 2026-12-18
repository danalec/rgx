// SPDX-License-Identifier: Apache-2.0

//! Bit-level reader over a byte slice.
//!
//! Independent reimplementation, written from the bit-serial shape the RAR
//! compression streams require: codes are packed most-significant-bit first
//! into the byte stream, which is what a canonical Huffman decoder needs to
//! peek a fixed-width window and then consume exactly as many bits as the
//! matched code occupies.
//!
//! # Shape
//!
//! Position is two fields, not one offset: `pos` is the byte index and `bit`
//! is how many bits of that byte have already been consumed. That is the
//! layout a nibble-oriented table parser wants, because it can re-synchronise
//! the reader to "start of this nibble" without dividing a bit count back
//! out into (byte, bit). [`bit_pos`] folds them into one absolute count for
//! callers that compare against a limit.
//!
//! # Throughput
//!
//! Huffman decoding is one peek and one skip per symbol, tens of thousands
//! of times per member. The peek is a shift-and-mask over at most five
//! bytes and does not advance; the skip is an add on `bit` with a carry
//! into `pos`. Bounds are checked on every byte read: a compressed stream
//! that runs off the end is `Error::Truncated`, never a panic.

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
    /// A reader positioned at bit 0.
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

    /// MSB-first: the top bit of the first byte is the first bit read.
    #[test]
    fn reads_most_significant_bit_first() {
        // 0b1011_0010: bits in stream order 1,0,1,1,0,0,1,0.
        let mut br = BitReader::new(&[0b1011_0010]);
        assert_eq!(br.take(1).unwrap(), 0b1);
        assert_eq!(br.take(1).unwrap(), 0b0);
        assert_eq!(br.take(2).unwrap(), 0b11);
        assert_eq!(br.take(4).unwrap(), 0b0010);
    }

    /// `take` returns the bits as a number, so a 3-bit code reads 0b101.
    #[test]
    fn a_multi_bit_take_is_a_number_not_a_stream() {
        let mut br = BitReader::new(&[0b1010_0000]);
        assert_eq!(br.take(3).unwrap(), 0b101);
        assert_eq!(br.bit_pos(), 3);
    }

    /// `peek` must not advance; `take` after a peek must see the same bits.
    #[test]
    fn peek_does_not_consume() {
        let mut br = BitReader::new(&[0b1100_1100, 0b0101_0101]);
        let first = br.peek16().unwrap();
        assert_eq!(br.bit_pos(), 0);
        assert_eq!(br.take(16).unwrap(), u32::from(first));
    }

    /// A peek from past the end truncates rather than wrapping or panicking.
    #[test]
    fn peek_past_the_end_is_truncated() {
        let mut br = BitReader::new(&[0xff]);
        br.skip(16);
        assert_eq!(br.peek16(), Err(Error::Truncated));
        assert_eq!(br.peek32(), Err(Error::Truncated));
    }

    /// `skip` moves the cursor without touching memory.
    #[test]
    fn skip_advances_the_cursor() {
        let mut br = BitReader::new(&[0xff, 0x00]);
        br.skip(9);
        assert_eq!(br.bit_pos(), 9);
        assert_eq!(br.take(7).unwrap(), 0);
    }

    /// Taking zero bits is a no-op, not an error — a zero-length field
    /// appears in variable-length formats.
    #[test]
    fn take_zero_is_a_no_op() {
        let mut br = BitReader::new(&[0xff]);
        assert_eq!(br.take(0).unwrap(), 0);
        assert_eq!(br.bit_pos(), 0);
    }

    /// Codes that straddle a byte boundary must reassemble correctly.
    #[test]
    fn a_code_spanning_a_byte_boundary_is_read_intact() {
        // bytes 0x0F 0xF0 → bits 0000 1111 1111 0000
        let mut br = BitReader::new(&[0x0F, 0xF0]);
        br.skip(2);
        // next 8 bits are 00 1111 11 = 0b0011_1111
        assert_eq!(br.take(8).unwrap(), 0b0011_1111);
    }

    /// A window larger than the remaining bits is zero-padded on a peek that
    /// still has its first bytes.
    #[test]
    fn peek_is_zero_padded_on_a_short_tail() {
        let br = BitReader::new(&[0b1000_0000]);
        let v = br.peek16().unwrap();
        assert_eq!(v, 0x8000);
    }

    /// The (byte, bit) fields are what a table parser re-synchronises
    /// against, so `bit` must mean "bits already consumed in `pos`".
    #[test]
    fn the_position_fields_mean_what_a_nibble_parser_expects() {
        let mut br = BitReader::new(&[0xff, 0x0f]);
        br.skip(4);
        assert_eq!(br.byte_and_bit(), (0, 4));
        br.skip(4);
        assert_eq!(br.byte_and_bit(), (1, 0));
    }

    /// Reading at an offset of 7 bits exercises the 5-byte window path.
    #[test]
    fn a_window_starting_at_bit_seven_reads_across_five_bytes() {
        // 5 bytes of 0xFF: whatever the alignment, 32 bits of 1 must come back.
        let mut br = BitReader::new(&[0xff, 0xff, 0xff, 0xff, 0xff]);
        br.skip(7);
        assert_eq!(br.take(32).unwrap(), u32::MAX);
    }
}
