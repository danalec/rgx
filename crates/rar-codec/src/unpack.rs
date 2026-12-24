// SPDX-License-Identifier: AGPL-3.0-only

//! RAR 5.0 LZ77/Huffman decompressor and post-decode filters (delta, E8, E8E9, ARM).
//!
//! | Symbol | Meaning |
//! |---|---|
//! | `0..=255` | literal byte |
//! | `256` | filter declaration |
//! | `257` | repeat last match |
//! | `258..=261` | distance cache slot `n - 258` |
//! | `262..` | new match with length code `n - 262` |

use alloc::vec;
use alloc::vec::Vec;

use crate::bitreader::BitReader;
use crate::huffman::DecodeTable;
use crate::{Error, Result};

const HUFF_BC: usize = 20;
const HUFF_NC: usize = 306;
const HUFF_DC: usize = 64;
const HUFF_LDC: usize = 16;
const HUFF_RC: usize = 44;
const HUFF_TABLE_SIZE: usize = HUFF_NC + HUFF_DC + HUFF_RC + HUFF_LDC;

const FILTER_DELTA: u8 = 0;
const FILTER_E8: u8 = 1;
const FILTER_E8E9: u8 = 2;
const FILTER_ARM: u8 = 3;

#[derive(Debug, Clone, Copy)]
struct FilterInfo {
    ftype: u8,
    /// Absolute window offset where the region starts.
    block_start: usize,
    block_length: usize,
    /// Delta filter only: the interleave factor, 1..=32.
    channels: usize,
}

struct Tables {
    /// Literals and commands, 306 symbols.
    ld: DecodeTable,
    /// Distance slots, 64 symbols.
    dd: DecodeTable,
    /// Low distance bits, 16 symbols.
    ldd: DecodeTable,
    /// Repeat-distance lengths, 44 symbols.
    rd: DecodeTable,
}

/// Decompress one standalone RAR 5.0 packed stream.
pub fn unpack(data: &[u8], unpacked_size: Option<u64>, dict_size: u64) -> Result<Vec<u8>> {
    let mut u = Unpacker::new(dict_size);
    u.begin_member(unpacked_size);
    u.run(data)?;
    u.finish()
}

/// Stateful RAR 5.0 unpacker preserving dictionary and tables across solid members.
pub struct Unpacker {
    window: Vec<u8>,
    window_mask: usize,
    dict_limit: usize,
    len: usize,
    member_start: usize,
    out: Vec<u8>,
    unpacked_target: Option<u64>,
    tables: Option<Tables>,
    dist_cache: [usize; 4],
    last_len: usize,
    filters: Vec<FilterInfo>,
    last_filter_start: usize,
    last_filter_len: usize,
}

impl Unpacker {
    pub fn new(dict_size: u64) -> Unpacker {
        let dict_limit = (dict_size.max(64 * 1024)) as usize;
        let mut cap = 1usize;
        while cap < dict_limit {
            cap <<= 1;
        }
        Unpacker {
            window: vec![0u8; cap],
            window_mask: cap - 1,
            dict_limit,
            len: 0,
            member_start: 0,
            out: Vec::new(),
            unpacked_target: None,
            tables: None,
            dist_cache: [0; 4],
            last_len: 0,
            filters: Vec::new(),
            last_filter_start: 0,
            last_filter_len: 0,
        }
    }

    /// Reset per-member output state while preserving solid dictionary and tables.
    pub fn begin_member(&mut self, unpacked_size: Option<u64>) {
        self.member_start = self.len;
        self.out.clear();
        self.unpacked_target = unpacked_size;
    }

    /// Insert stored-member bytes into the sliding window for subsequent solid members.
    pub fn write_stored(&mut self, data: &[u8]) {
        let mask = self.window_mask;
        for &b in data {
            self.window[self.len & mask] = b;
            self.len += 1;
        }
    }

    /// Decode one packed member stream into the sliding window.
    pub fn run(&mut self, data: &[u8]) -> Result<()> {
        let mut offset = 0usize;
        let mut last_block = false;
        let mut blocks = 0usize;
        while !last_block {
            if data.len() - offset < 3 {
                return Err(Error::Truncated);
            }
            let flags = data[offset];
            let cksum = data[offset + 1];
            let byte_count = ((flags >> 3) & 7) as usize;
            if byte_count > 2 {
                return Err(Error::Malformed("block header size field too big"));
            }
            let size_bytes = byte_count + 1;
            if data.len() - offset < 2 + size_bytes {
                return Err(Error::Truncated);
            }
            let mut block_size: usize = 0;
            for i in 0..size_bytes {
                block_size |= (data[offset + 2 + i] as usize) << (8 * i);
            }
            // Block header check byte: `0x5A ^ flags ^ size_bytes`.
            let calc = 0x5Au8
                ^ flags
                ^ (block_size as u8)
                ^ ((block_size >> 8) as u8)
                ^ ((block_size >> 16) as u8);
            if calc != cksum {
                return Err(Error::BadCrc("rar5 block header"));
            }
            offset += 2 + size_bytes;
            if data.len() - offset < block_size {
                return Err(Error::Truncated);
            }
            let block = &data[offset..offset + block_size];
            offset += block_size;

            let bit_size = 1 + (flags & 7) as usize;
            let valid_bits = (block_size.saturating_sub(1)) * 8 + bit_size;

            let mut br = BitReader::new(block);
            if flags & 0x80 != 0 {
                self.parse_tables(&mut br)?;
            }
            if self.tables.is_none() {
                return Err(Error::Malformed("compressed data without huffman tables"));
            }

            self.decode_block(&mut br, valid_bits)?;

            last_block = flags & 0x40 != 0;
            blocks += 1;
            if blocks > data.len() {
                return Err(Error::Malformed("too many blocks"));
            }
        }
        self.apply_ready_filters()
    }

    /// Verify output size and take the current member's decoded bytes.
    pub fn finish(&mut self) -> Result<Vec<u8>> {
        let produced = self.len - self.member_start;
        if let Some(t) = self.unpacked_target
            && produced as u64 != t
        {
            return Err(Error::Malformed("unpacked size mismatch"));
        }
        if !self.filters.is_empty() {
            return Err(Error::Malformed(
                "filter range out of order or out of bounds",
            ));
        }
        Ok(core::mem::take(&mut self.out))
    }

    /// Parse 20 nibble-packed precode lengths, then RLE-decode `HUFF_TABLE_SIZE` symbol lengths.
    fn parse_tables(&mut self, br: &mut BitReader) -> Result<()> {
        // Precode nibble RLE: 15 + count -> zero run; 15 + 15 -> literal 15.
        let mut bit_length = [0u8; HUFF_BC];
        let mut i = 0usize;
        let mut mask = 0xF0u8;
        let mut shift = 4u8;
        let mut w = 0usize;
        while w < HUFF_BC {
            let byte = *br.data_byte(i).ok_or(Error::Truncated)?;
            let value = (byte & mask) >> shift;
            if mask == 0x0F {
                i += 1;
            }
            mask ^= 0xFF;
            shift ^= 4;

            const ESCAPE: u8 = 15;
            if value == ESCAPE {
                let byte = *br.data_byte(i).ok_or(Error::Truncated)?;
                let value2 = (byte & mask) >> shift;
                if mask == 0x0F {
                    i += 1;
                }
                mask ^= 0xFF;
                shift ^= 4;
                if value2 == 0 {
                    bit_length[w] = ESCAPE;
                    w += 1;
                } else {
                    for _ in 0..(value2 + 2) {
                        if w >= HUFF_BC {
                            break;
                        }
                        bit_length[w] = 0;
                        w += 1;
                    }
                }
            } else {
                bit_length[w] = value;
                w += 1;
            }
        }
        br.seek_byte_bit(i, shift ^ 4);

        let bd = DecodeTable::build(&bit_length, HUFF_BC)?;

        // Symbol lengths: 0..=15 literal, 16/17 repeat previous, 18/19 zero run.
        let mut table = [0u8; HUFF_TABLE_SIZE];
        let mut idx = 0usize;
        while idx < HUFF_TABLE_SIZE {
            let num = bd.decode(br)?;
            if num < 16 {
                table[idx] = num as u8;
                idx += 1;
            } else if num < 18 {
                let n = if num == 16 {
                    br.take(3)? as usize + 3
                } else {
                    br.take(7)? as usize + 11
                };
                if idx == 0 {
                    return Err(Error::Malformed("repeat with no previous length"));
                }
                let prev = table[idx - 1];
                for _ in 0..n {
                    if idx >= HUFF_TABLE_SIZE {
                        break;
                    }
                    table[idx] = prev;
                    idx += 1;
                }
            } else if num < 20 {
                let n = if num == 18 {
                    br.take(3)? as usize + 3
                } else {
                    br.take(7)? as usize + 11
                };
                for _ in 0..n {
                    if idx >= HUFF_TABLE_SIZE {
                        break;
                    }
                    table[idx] = 0;
                    idx += 1;
                }
            } else {
                return Err(Error::Malformed("unknown table code"));
            }
        }

        let ld = DecodeTable::build(&table[0..HUFF_NC], HUFF_NC)?;
        let dd = DecodeTable::build(&table[HUFF_NC..HUFF_NC + HUFF_DC], HUFF_DC)?;
        let ldd = DecodeTable::build(
            &table[HUFF_NC + HUFF_DC..HUFF_NC + HUFF_DC + HUFF_LDC],
            HUFF_LDC,
        )?;
        let rd = DecodeTable::build(
            &table[HUFF_NC + HUFF_DC + HUFF_LDC..HUFF_TABLE_SIZE],
            HUFF_RC,
        )?;
        self.tables = Some(Tables { ld, dd, ldd, rd });
        Ok(())
    }

    fn decode_block(&mut self, br: &mut BitReader, valid_bits: usize) -> Result<()> {
        loop {
            if br.bit_pos() >= valid_bits {
                break;
            }
            let num = {
                let t = self.tables.as_ref().ok_or(Error::Malformed("no tables"))?;
                t.ld.decode(br)?
            };

            if num < 256 {
                self.push_byte(num as u8)?;
            } else if num >= 262 {
                let len_code = decode_code_length(br, num - 262)?;
                let dist_slot = {
                    let t = self.tables.as_ref().ok_or(Error::Malformed("no tables"))?;
                    t.dd.decode(br)?
                } as usize;
                let (dbits, mut dist) = if dist_slot < 4 {
                    (0usize, 1usize + dist_slot)
                } else {
                    let dbits = dist_slot / 2 - 1;
                    (dbits, 1 + ((2 | (dist_slot & 1)) << dbits))
                };

                if dbits > 0 {
                    if dbits >= 4 {
                        if dbits > 4 {
                            let add32 = br.peek32()?;
                            br.skip((dbits - 4) as u32);
                            dist += ((add32 >> (36 - dbits)) << 4) as usize;
                        }
                        let low_dist = {
                            let t = self.tables.as_ref().ok_or(Error::Malformed("no tables"))?;
                            t.ldd.decode(br)?
                        } as usize;
                        dist = dist
                            .checked_add(low_dist)
                            .ok_or(Error::Malformed("distance overflow"))?;
                    } else {
                        dist += br.take(dbits as u32)? as usize;
                    }
                }

                let mut len = len_code;
                if dist > 0x100 {
                    len += 1;
                    if dist > 0x2000 {
                        len += 1;
                        if dist > 0x40000 {
                            len += 1;
                        }
                    }
                }

                self.dist_cache_push(dist);
                self.last_len = len;
                self.copy_string(len, dist)?;
            } else if num == 256 {
                self.parse_filter(br)?;
            } else if num == 257 {
                if self.last_len != 0 {
                    let d = self.dist_cache[0];
                    self.copy_string(self.last_len, d)?;
                }
            } else {
                let idx = (num - 258) as usize;
                let dist = self.dist_cache_touch(idx);
                let len_slot = {
                    let t = self.tables.as_ref().ok_or(Error::Malformed("no tables"))?;
                    t.rd.decode(br)?
                };
                let len = decode_code_length(br, len_slot)?;
                self.last_len = len;
                self.copy_string(len, dist)?;
            }
        }
        Ok(())
    }

    #[inline]
    fn push_byte(&mut self, b: u8) -> Result<()> {
        const MAX_UNKNOWN_OUT: u64 = 512 << 20;
        let limit = self.unpacked_target.unwrap_or(MAX_UNKNOWN_OUT);
        if (self.len - self.member_start) as u64 >= limit {
            return Err(Error::Malformed("output exceeds declared size"));
        }
        self.window[self.len & self.window_mask] = b;
        self.len += 1;
        self.out.push(b);
        if !self.filters.is_empty() {
            self.apply_ready_filters()?;
        }
        Ok(())
    }

    fn copy_string(&mut self, len: usize, dist: usize) -> Result<()> {
        const MAX_UNKNOWN_OUT: u64 = 512 << 20;
        if dist == 0 {
            return Err(Error::Malformed("zero match distance"));
        }
        if dist > self.len {
            return Err(Error::Malformed("match distance beyond output"));
        }
        let limit = self.unpacked_target.unwrap_or(MAX_UNKNOWN_OUT);
        let produced = (self.len - self.member_start) as u64;
        if produced.saturating_add(len as u64) > limit {
            return Err(Error::Malformed("output exceeds declared size"));
        }
        self.out.reserve(len);
        for _ in 0..len {
            let b = self.window[(self.len - dist) & self.window_mask];
            self.window[self.len & self.window_mask] = b;
            self.len += 1;
            self.out.push(b);
        }
        if !self.filters.is_empty() {
            self.apply_ready_filters()?;
        }
        Ok(())
    }

    #[inline]
    fn dist_cache_push(&mut self, value: usize) {
        self.dist_cache[3] = self.dist_cache[2];
        self.dist_cache[2] = self.dist_cache[1];
        self.dist_cache[1] = self.dist_cache[0];
        self.dist_cache[0] = value;
    }

    #[inline]
    fn dist_cache_touch(&mut self, idx: usize) -> usize {
        let dist = self.dist_cache[idx];
        for i in (1..=idx).rev() {
            self.dist_cache[i] = self.dist_cache[i - 1];
        }
        self.dist_cache[0] = dist;
        dist
    }

    fn parse_filter(&mut self, br: &mut BitReader) -> Result<()> {
        let block_start = parse_filter_data(br)? as usize;
        let block_length = parse_filter_data(br)? as usize;
        let ftype = br.take(3)? as u8;

        let prev_end = self
            .last_filter_start
            .checked_add(self.last_filter_len)
            .ok_or(Error::Malformed("filter range overflow"))?;
        let start = self
            .len
            .checked_add(block_start)
            .ok_or(Error::Malformed("filter start overflow"))?;
        let valid_start = self.last_filter_start == 0 || start >= prev_end;
        if !(4..=0x400000).contains(&block_length)
            || !valid_start
            || block_length > self.dict_limit / 2
        {
            return Err(Error::Malformed("invalid filter parameters"));
        }

        let mut channels = 0usize;
        if ftype == FILTER_DELTA {
            channels = br.take(5)? as usize + 1;
        }

        self.filters.push(FilterInfo {
            ftype,
            block_start: start,
            block_length,
            channels,
        });
        self.last_filter_start = start;
        self.last_filter_len = block_length;
        Ok(())
    }

    fn apply_ready_filters(&mut self) -> Result<()> {
        while let Some(f) = self.filters.first() {
            let end = f
                .block_start
                .checked_add(f.block_length)
                .ok_or(Error::Malformed("filter range overflow"))?;
            if end > self.len {
                break;
            }
            let f = self.filters.remove(0);
            let start = f
                .block_start
                .checked_sub(self.member_start)
                .ok_or(Error::Malformed("filter before member start"))?;
            let out_end = start
                .checked_add(f.block_length)
                .ok_or(Error::Malformed("size overflow"))?;
            if out_end > self.out.len() {
                return Err(Error::Malformed("filter range out of bounds"));
            }
            run_filter_in_place(&f, &mut self.out[start..out_end])?;
        }
        Ok(())
    }
}

/// Decode RAR5 match length from length code and extra bits.
fn decode_code_length(br: &mut BitReader, code: u16) -> Result<usize> {
    let mut length: usize = 2;
    if code < 8 {
        length += code as usize;
    } else {
        let lbits = (code as usize) / 4 - 1;
        length += (4 | (code as usize & 3)) << lbits;
        if lbits > 0 {
            length += br.take(lbits as u32)? as usize;
        }
    }
    Ok(length)
}

/// Read a 1..=4 byte little-endian filter field prefixed by its byte count.
fn parse_filter_data(br: &mut BitReader) -> Result<u32> {
    let bytes = br.take(2)? + 1;
    let mut data = 0u32;
    for i in 0..bytes {
        data |= br.take(8)? << (i * 8);
    }
    Ok(data)
}

fn run_filter_in_place(f: &FilterInfo, buf: &mut [u8]) -> Result<()> {
    let len = buf.len();
    match f.ftype {
        FILTER_DELTA => {
            let channels = f.channels.max(1);
            let src = buf.to_vec();
            let mut src_pos = 0usize;
            for i in 0..channels {
                let mut prev: u8 = 0;
                let mut dest = i;
                while dest < len {
                    prev = prev.wrapping_sub(src[src_pos]);
                    buf[dest] = prev;
                    src_pos += 1;
                    dest += channels;
                }
            }
            Ok(())
        }
        FILTER_E8 | FILTER_E8E9 => {
            const FILE_SIZE: u32 = 0x1000000;
            let extended = f.ftype == FILTER_E8E9;
            let mut i = 0usize;
            while (i as i64) < (len as i64) - 4 {
                let b = buf[i];
                i += 1;
                if b == 0xE8 || (extended && b == 0xE9) {
                    let offset = ((i + f.block_start) as u32) % FILE_SIZE;
                    let addr = u32::from_le_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]);
                    if addr & 0x8000_0000 != 0 {
                        if (addr.wrapping_add(offset)) & 0x8000_0000 == 0 {
                            buf[i..i + 4]
                                .copy_from_slice(&addr.wrapping_add(FILE_SIZE).to_le_bytes());
                        }
                    } else if addr.wrapping_sub(FILE_SIZE) & 0x8000_0000 != 0 {
                        buf[i..i + 4].copy_from_slice(&addr.wrapping_sub(offset).to_le_bytes());
                    }
                    i += 4;
                }
            }
            Ok(())
        }
        FILTER_ARM => {
            let mut i = 0usize;
            while (i as i64) < (len as i64) - 3 {
                if buf[i + 3] == 0xEB {
                    let offset = (i + f.block_start) as u32 / 4;
                    let addr = u32::from_le_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]);
                    let off = (addr & 0x00FF_FFFF).wrapping_sub(offset);
                    buf[i] = (off & 0xFF) as u8;
                    buf[i + 1] = ((off >> 8) & 0xFF) as u8;
                    buf[i + 2] = ((off >> 16) & 0xFF) as u8;
                }
                i += 4;
            }
            Ok(())
        }
        _ => Err(Error::Unsupported("unknown filter type")),
    }
}
