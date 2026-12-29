// SPDX-License-Identifier: AGPL-3.0-only

//! MSB-first canonical Huffman decode tables (12-bit primary table + overflow list).

use alloc::vec;
use alloc::vec::Vec;

use crate::bitreader::BitReader;
use crate::{Error, Result};

/// Maximum RAR Huffman code length (4-bit length fields).
const MAX_BITS: u8 = 15;

/// Primary flat-table width cap (4096 entries).
const TABLE_BITS: u8 = 12;

#[derive(Debug, Clone, Copy)]
struct Entry {
    symbol: u16,
    bits: u8,
}

/// Overflow entry for codes longer than `TABLE_BITS`.
#[derive(Debug, Clone, Copy)]
struct LongCode {
    /// Left-aligned 16-bit code prefix.
    pattern: u16,
    bits: u8,
    symbol: u16,
}

/// Minimal bit-source interface shared by RAR5 (`BitReader`) and RAR4 (`BitReader3`).
pub(crate) trait BitSource {
    fn peek16_bits(&mut self) -> Result<u16>;
    fn skip_bits(&mut self, n: u32);
}

impl BitSource for BitReader<'_> {
    #[inline(always)]
    fn peek16_bits(&mut self) -> Result<u16> {
        self.peek16()
    }

    #[inline(always)]
    fn skip_bits(&mut self, n: u32) {
        self.skip(n);
    }
}

/// Canonical Huffman lookup table with a short-code flat index.
#[derive(Debug, Clone)]
pub struct DecodeTable {
    entries: Vec<Entry>,
    long: Vec<LongCode>,
    table_bits: u8,
}

impl DecodeTable {
    /// Build a canonical decode table from `size` symbol bit lengths (`0` = unused).
    pub fn build(bit_length: &[u8], size: usize) -> Result<DecodeTable> {
        let size = size.min(bit_length.len());
        if size == 0 {
            return Err(Error::Malformed("huffman table with no symbols"));
        }

        let mut counts = [0u16; MAX_BITS as usize + 1];
        let mut max_bits = 0u8;
        for &len in &bit_length[..size] {
            if len > MAX_BITS {
                return Err(Error::Malformed("huffman code longer than 15 bits"));
            }
            if len > 0 {
                counts[len as usize] += 1;
                if len > max_bits {
                    max_bits = len;
                }
            }
        }
        if max_bits == 0 {
            // RAR5 sends unused sub-tables as all-zero length arrays; build an empty
            // table that errors only if queried.
            return Ok(DecodeTable {
                entries: Vec::new(),
                long: Vec::new(),
                table_bits: 0,
            });
        }

        // Reject over-subscribed code spaces (Kraft sum > 1).
        let mut left: i32 = 1;
        for &count in counts.iter().take(max_bits as usize + 1).skip(1) {
            left <<= 1;
            left -= i32::from(count);
            if left < 0 {
                return Err(Error::Malformed("huffman code space over-subscribed"));
            }
        }

        #[allow(clippy::needless_range_loop)]
        let mut next_code = [0u16; MAX_BITS as usize + 1];
        let mut code = 0u16;
        for len in 1..=max_bits as usize {
            code = (code + counts[len - 1]) << 1;
            next_code[len] = code;
        }

        let table_bits = max_bits.min(TABLE_BITS);
        let table_size = 1usize << table_bits;
        let mut entries = vec![Entry { symbol: 0, bits: 0 }; table_size];
        let mut long: Vec<LongCode> = Vec::new();

        for (sym, &len) in bit_length[..size].iter().enumerate() {
            if len == 0 {
                continue;
            }
            let len = len as usize;
            let c = next_code[len];
            next_code[len] = c + 1;

            if len <= table_bits as usize {
                let base = (c as usize) << (table_bits as usize - len);
                let span = 1usize << (table_bits as usize - len);
                for slot in &mut entries[base..base + span] {
                    if slot.bits == 0 {
                        *slot = Entry {
                            symbol: sym as u16,
                            bits: len as u8,
                        };
                    }
                }
            } else {
                let shift = 16 - len as u32;
                long.push(LongCode {
                    pattern: c << shift,
                    bits: len as u8,
                    symbol: sym as u16,
                });
            }
        }

        Ok(DecodeTable {
            entries,
            long,
            table_bits,
        })
    }

    /// Decode one symbol from any [`BitSource`] and consume its code length.
    #[inline]
    pub(crate) fn decode_from<B: BitSource + ?Sized>(&self, br: &mut B) -> Result<u16> {
        if self.entries.is_empty() {
            return Err(Error::Malformed("huffman code is not defined"));
        }
        let window = br.peek16_bits()?;
        let e = self.entries[(window >> (16 - self.table_bits)) as usize];
        if e.bits != 0 {
            br.skip_bits(u32::from(e.bits));
            return Ok(e.symbol);
        }
        for lc in &self.long {
            let mask = if lc.bits == 16 {
                u16::MAX
            } else {
                u16::MAX << (16 - lc.bits)
            };
            if window & mask == lc.pattern {
                br.skip_bits(u32::from(lc.bits));
                return Ok(lc.symbol);
            }
        }
        Err(Error::Malformed("huffman code is not defined"))
    }

    /// Decode one symbol from `br`, returning `Malformed` on undefined prefixes.
    #[inline]
    pub fn decode(&self, br: &mut BitReader) -> Result<u16> {
        self.decode_from(br)
    }

    #[cfg(test)]
    fn table_bits(&self) -> u8 {
        self.table_bits
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn bits_of(code: u16, len: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for i in (0..len).rev() {
            out.push(((code >> i) & 1) as u8);
        }
        out
    }

    fn reader_from_bits(bits: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        let mut acc = 0u8;
        let mut n = 0;
        for &b in bits {
            acc = (acc << 1) | b;
            n += 1;
            if n == 8 {
                bytes.push(acc);
                acc = 0;
                n = 0;
            }
        }
        if n > 0 {
            bytes.push(acc << (8 - n));
        }
        bytes
    }

    #[test]
    fn a_single_symbol_table_decodes_that_symbol() {
        let t = DecodeTable::build(&[1], 1).unwrap();
        let bytes = reader_from_bits(&[0]);
        let mut br = BitReader::new(&bytes);
        assert_eq!(t.decode(&mut br).unwrap(), 0);
    }

    #[test]
    fn two_symbols_of_length_one_build() {
        let t = DecodeTable::build(&[1, 1], 2).unwrap();
        let bytes = reader_from_bits(&[0, 1, 1, 0]);
        let mut br = BitReader::new(&bytes);
        assert_eq!(t.decode(&mut br).unwrap(), 0);
        assert_eq!(t.decode(&mut br).unwrap(), 1);
    }

    #[test]
    fn mixed_code_lengths_round_trip() {
        let lengths = [2u8, 1, 3, 3];
        let t = DecodeTable::build(&lengths, 4).unwrap();
        let expected: &[(u16, &[u8])] =
            &[(1, &[0]), (0, &[1, 0]), (2, &[1, 1, 0]), (3, &[1, 1, 1])];
        let mut bits = Vec::new();
        for (_, b) in expected {
            bits.extend_from_slice(b);
        }
        let bytes = reader_from_bits(&bits);
        let mut br = BitReader::new(&bytes);
        for (sym, _) in expected {
            assert_eq!(t.decode(&mut br).unwrap(), *sym);
        }
    }

    #[test]
    fn a_zero_length_symbol_is_skipped() {
        let t = DecodeTable::build(&[0, 1, 1], 3).unwrap();
        let bytes = reader_from_bits(&[0, 1]);
        let mut br = BitReader::new(&bytes);
        assert_eq!(t.decode(&mut br).unwrap(), 1);
        assert_eq!(t.decode(&mut br).unwrap(), 2);
    }

    #[test]
    fn an_over_subscribed_table_is_refused() {
        assert!(matches!(
            DecodeTable::build(&[1, 1, 1], 3),
            Err(Error::Malformed(_))
        ));
    }

    #[test]
    fn a_code_longer_than_fifteen_bits_is_refused() {
        let mut lengths = vec![0u8; 20];
        lengths[0] = 16;
        assert!(matches!(
            DecodeTable::build(&lengths, 20),
            Err(Error::Malformed(_))
        ));
    }

    #[test]
    fn an_all_zero_table_builds_and_refuses_every_decode() {
        let t = DecodeTable::build(&[0, 0, 0], 3).unwrap();
        let bytes = reader_from_bits(&[0, 0, 0, 0]);
        let mut br = BitReader::new(&bytes);
        assert!(matches!(t.decode(&mut br), Err(Error::Malformed(_))));
    }

    #[test]
    fn a_code_longer_than_the_table_cap_still_decodes() {
        let mut lengths = vec![0u8; 4];
        lengths[0] = 1;
        lengths[1] = 15;
        let t = DecodeTable::build(&lengths, 4).unwrap();
        assert_eq!(t.table_bits(), 12);

        let mut bits = bits_of(0x4000, 15);
        let bytes = reader_from_bits(&bits);
        let mut br = BitReader::new(&bytes);
        assert_eq!(t.decode(&mut br).unwrap(), 1);

        bits = vec![0];
        let bytes = reader_from_bits(&bits);
        let mut br = BitReader::new(&bytes);
        assert_eq!(t.decode(&mut br).unwrap(), 0);
    }

    #[test]
    fn the_table_width_tracks_the_longest_code_below_the_cap() {
        let t = DecodeTable::build(&[1, 2, 2], 3).unwrap();
        assert_eq!(t.table_bits(), 2);
        assert_eq!(t.entries.len(), 4);
    }

    #[test]
    fn an_undefined_bit_pattern_is_malformed_not_a_lie() {
        let t = DecodeTable::build(&[2, 2, 0], 3).unwrap();
        let bytes = reader_from_bits(&[1, 1, 0, 0]);
        let mut br = BitReader::new(&bytes);
        assert!(matches!(t.decode(&mut br), Err(Error::Malformed(_))));
    }

    #[test]
    fn the_test_helpers_emit_the_bits_they_claim() {
        assert_eq!(bits_of(0b101, 3), vec![1, 0, 1]);
        assert_eq!(
            reader_from_bits(&[1, 0, 1, 0, 0, 0, 0, 0]),
            vec![0b1010_0000]
        );
    }
}
