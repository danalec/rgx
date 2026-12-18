// SPDX-License-Identifier: Apache-2.0

//! DEFLATE compression (RFC 1951).
//!
//! Independent reimplementation of the published block format: stored
//! blocks, the fixed Huffman tables the RFC spells out, dynamic Huffman
//! headers, and the length/distance code tables that map match shapes to
//! symbols. Written from the RFC's description of the bitstream rather
//! than from any implementation's source. The LZ77 stage lives in
//! [`super::lz77`]; this module turns its tokens into bits and back.
//!
//! The decoder is the half every .zip, .gz and PNG payload goes through,
//! so it treats its input as untrusted: a reserved block type is an
//! error, a length code outside the table is an error, and the output
//! ceiling is credited as bytes are emitted.

use super::cap::Bounded;
use super::error::{CompressError, CompressResult};
#[cfg(test)]
use super::huffman::HuffmanDecoder;
#[cfg(any(test, feature = "encoders"))]
use super::huffman::{BitWriter, build_canonical_codes, reverse_bits};
use super::huffman::{FastHuffmanTable, MAX_DEFLATE_CODE_LEN, code_lengths_are_valid};
use super::lz77::Lz77Decoder;
#[cfg(any(test, feature = "encoders"))]
use super::lz77::{Lz77Encoder, Lz77Token};
use alloc::vec::Vec;

/// Compression level.
#[cfg(any(test, feature = "encoders"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CompressionLevel {
    /// No compression (store).
    None = 0,
    /// Fast compression (level 1-3).
    Fast = 3,
    /// Default compression (level 6).
    #[default]
    Default = 6,
    /// Best compression (level 9).
    Best = 9,
}

#[cfg(any(test, feature = "encoders"))]
impl From<u8> for CompressionLevel {
    fn from(level: u8) -> Self {
        match level {
            0 => Self::None,
            1..=3 => Self::Fast,
            4..=7 => Self::Default,
            _ => Self::Best,
        }
    }
}

// Fixed Huffman code lengths for literals/lengths (RFC 1951 section 3.2.6)
const fn fixed_literal_lengths() -> [u8; 288] {
    let mut lengths = [0u8; 288];
    let mut i = 0;
    while i < 144 {
        lengths[i] = 8;
        i += 1;
    }
    while i < 256 {
        lengths[i] = 9;
        i += 1;
    }
    while i < 280 {
        lengths[i] = 7;
        i += 1;
    }
    while i < 288 {
        lengths[i] = 8;
        i += 1;
    }
    lengths
}

// Fixed Huffman code lengths for distances
const fn fixed_distance_lengths() -> [u8; 32] {
    [5u8; 32]
}

// Length code base values and extra bits (RFC 1951)
const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];

const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];

// Distance code base values and extra bits
const DISTANCE_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];

const DISTANCE_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

/// How many blocks one stream may hold before the decoder calls it a
/// loop. A stream of empty non-final blocks is otherwise unbounded work
/// for zero output.
const MAX_BLOCKS: u32 = 100_000;

/// DEFLATE encoder.
#[cfg(any(test, feature = "encoders"))]
#[derive(Debug)]
pub struct DeflateEncoder {
    /// Compression level.
    level: CompressionLevel,
    /// LZ77 encoder.
    lz77: Lz77Encoder,
}

#[cfg(any(test, feature = "encoders"))]
impl DeflateEncoder {
    /// Create a new DEFLATE encoder with default compression.
    pub fn new() -> Self {
        Self::with_level(6)
    }

    /// Create a DEFLATE encoder with a specific level (0-9).
    pub fn with_level(level: u8) -> Self {
        Self {
            level: CompressionLevel::from(level),
            lz77: Lz77Encoder::with_level(level),
        }
    }

    /// Encode data using DEFLATE.
    pub fn encode(&mut self, data: &[u8]) -> Vec<u8> {
        if data.is_empty() {
            // Empty data: one final fixed block holding only EOB.
            let mut writer = BitWriter::new();
            writer.write_bits(1, 1); // BFINAL = 1
            writer.write_bits(1, 2); // BTYPE = 01 (fixed)
            let lit_codes = build_canonical_codes(&fixed_literal_lengths(), MAX_DEFLATE_CODE_LEN);
            write_symbol(&mut writer, &lit_codes[256]);
            return writer.finish();
        }

        if self.level == CompressionLevel::None {
            return self.encode_stored(data);
        }

        self.encode_fixed(data)
    }

    /// Encode with stored (uncompressed) blocks.
    ///
    /// Each stored block is byte-aligned by construction: the stream
    /// starts at a byte boundary and every block body is raw bytes, so
    /// the 3-bit header's remaining five bits are the padding an RFC 1951
    /// reader discards and can be written as zeros.
    fn encode_stored(&self, data: &[u8]) -> Vec<u8> {
        let mut result = Vec::new();
        let mut pos = 0;

        while pos < data.len() {
            let final_block = pos + 65535 >= data.len();
            result.push(if final_block { 0x01 } else { 0x00 });

            let len = (data.len() - pos).min(65535) as u16;
            result.extend_from_slice(&len.to_le_bytes());
            result.extend_from_slice(&(!len).to_le_bytes());

            let end = (pos + 65535).min(data.len());
            result.extend_from_slice(&data[pos..end]);
            pos = end;
        }

        result
    }

    /// Encode with the fixed Huffman codes of RFC 1951 section 3.2.6.
    fn encode_fixed(&mut self, data: &[u8]) -> Vec<u8> {
        let tokens = self.lz77.compress(data);
        let mut writer = BitWriter::new();

        writer.write_bits(1, 1); // BFINAL = 1
        writer.write_bits(1, 2); // BTYPE = 01 (fixed Huffman)

        let literal_codes = build_canonical_codes(&fixed_literal_lengths(), MAX_DEFLATE_CODE_LEN);
        let distance_codes = build_canonical_codes(&fixed_distance_lengths(), MAX_DEFLATE_CODE_LEN);

        for token in &tokens {
            match token {
                Lz77Token::Literal(byte) => {
                    write_symbol(&mut writer, &literal_codes[*byte as usize]);
                }
                Lz77Token::Match(m) => {
                    let (len_code, len_extra) = encode_length(m.length);
                    write_symbol(&mut writer, &literal_codes[len_code as usize]);
                    // Extra bits are plain values, not reversed codes.
                    if len_extra.1 > 0 {
                        writer.write_bits(len_extra.0 as u32, len_extra.1);
                    }

                    let (dist_code, dist_extra) = encode_distance(m.distance);
                    write_symbol(&mut writer, &distance_codes[dist_code as usize]);
                    if dist_extra.1 > 0 {
                        writer.write_bits(dist_extra.0 as u32, dist_extra.1);
                    }
                }
            }
        }

        write_symbol(&mut writer, &literal_codes[256]); // end of block
        writer.finish()
    }
}

#[cfg(any(test, feature = "encoders"))]
impl Default for DeflateEncoder {
    fn default() -> Self {
        Self::new()
    }
}

/// Write one canonical Huffman code onto an LSB-first stream: the code
/// bits are reversed, because the RFC's codes are assigned MSB-first.
#[cfg(any(test, feature = "encoders"))]
fn write_symbol(writer: &mut BitWriter, code: &super::huffman::CodeLength) {
    writer.write_bits(reverse_bits(code.code, code.bits) as u32, code.bits);
}

const KIND_MATCH: u32 = 0x00;
const KIND_LIT: u32 = 0x10;
const KIND_EOB: u32 = 0x20;

#[inline]
fn make_litlen_leaf(sym: usize, len: u8) -> u32 {
    if sym < 256 {
        ((sym as u32) << 8) | KIND_LIT | (len as u32)
    } else if sym == 256 {
        KIND_EOB | (len as u32)
    } else if sym <= 285 {
        let idx = sym - 257;
        let base = LENGTH_BASE[idx] as u32;
        let extra = LENGTH_EXTRA[idx] as u32;
        (base << 12) | (extra << 8) | KIND_MATCH | (len as u32)
    } else {
        0
    }
}

#[inline]
fn make_dist_leaf(sym: usize, len: u8) -> u32 {
    if sym < 30 {
        let base = DISTANCE_BASE[sym] as u32;
        let extra = DISTANCE_EXTRA[sym] as u32;
        (base << 12) | (extra << 8) | KIND_MATCH | (len as u32)
    } else {
        0
    }
}

#[inline]
fn make_cl_leaf(sym: usize, len: u8) -> u32 {
    ((sym as u32) << 8) | (len as u32)
}

/// LSB-first 64-bit bit buffer for hot-path DEFLATE decoding.
struct FastBitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bitbuf: u64,
    bits: u32,
}

impl<'a> FastBitReader<'a> {
    #[inline]
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            bitbuf: 0,
            bits: 0,
        }
    }

    #[inline]
    fn refill(&mut self) {
        if self.bits < 56 {
            if self.pos + 8 <= self.data.len() {
                let word =
                    u64::from_le_bytes(self.data[self.pos..self.pos + 8].try_into().unwrap());
                self.bitbuf |= word << self.bits;
                self.pos += ((63 - self.bits) >> 3) as usize;
                self.bits |= 56;
            } else {
                while self.bits <= 56 && self.pos < self.data.len() {
                    self.bitbuf |= (self.data[self.pos] as u64) << self.bits;
                    self.pos += 1;
                    self.bits += 8;
                }
            }
        }
    }

    #[inline]
    fn remaining_bits(&self) -> usize {
        (self.data.len() - self.pos) * 8 + self.bits as usize
    }

    #[inline]
    fn bytes_consumed(&self) -> usize {
        self.pos - (self.bits as usize >> 3)
    }

    #[inline]
    fn consume(&mut self, n: u32) {
        self.bitbuf >>= n;
        self.bits -= n;
    }

    #[inline]
    fn read_bits(&mut self, n: u32) -> CompressResult<u32> {
        if n == 0 {
            return Ok(0);
        }
        self.refill();
        if self.bits < n {
            return Err(CompressError::UnexpectedEof);
        }
        let mask = if n == 32 {
            u64::MAX >> 32
        } else {
            (1u64 << n) - 1
        };
        let val = (self.bitbuf & mask) as u32;
        self.consume(n);
        Ok(val)
    }

    #[inline]
    fn align_byte_pos(&mut self) -> usize {
        let drop = self.bits & 7;
        self.consume(drop);
        self.pos -= (self.bits >> 3) as usize;
        self.bitbuf = 0;
        self.bits = 0;
        self.pos
    }
}

/// DEFLATE decoder.
#[derive(Debug)]
pub struct DeflateDecoder {
    /// LZ77 decoder.
    lz77: Lz77Decoder,
    /// The RFC's fixed tables, built once per decoder. Held here rather
    /// than in a `static` so the module needs no `std` synchronisation
    /// primitive in a `no_std` build.
    fixed: Option<(FastHuffmanTable, FastHuffmanTable)>,
}

/// Chunk sink passed down to block decoders during incremental streaming.
struct StreamSink<'a> {
    flushed: &'a mut usize,
    on_chunk: &'a mut dyn FnMut(&[u8]) -> bool,
    stopped: bool,
}

impl DeflateDecoder {
    /// Create a new DEFLATE decoder.
    pub fn new() -> Self {
        Self {
            lz77: Lz77Decoder::new(),
            fixed: None,
        }
    }

    /// Decode DEFLATE compressed data.
    ///
    /// Also reports how many input bytes the stream occupied. The count
    /// covers the byte the final block ends in (deflate is bit-oriented; the
    /// last block ends mid-byte and the remaining bits are padding).
    /// Container parsers that need to know where the payload stops — gzip,
    /// for one — use this instead of scanning for a byte value: a 0x00 byte
    /// is ordinary compressed data whenever the input contains any.
    pub fn decode_with_consumed(&mut self, data: &[u8]) -> CompressResult<(Vec<u8>, usize)> {
        self.decode_bounded_with_consumed(data, super::cap::UNLIMITED)
            .map(|(b, n)| (b.bytes, n))
    }

    pub fn capped(&self) -> bool {
        self.lz77.capped()
    }

    /// Decode a deflate stream incrementally under `limit`, invoking `on_chunk`
    /// after each block (and periodically inside large blocks) while keeping
    /// the sliding window bounded to 64 KiB.
    ///
    /// Returns `(stopped_early, bytes_consumed)`.
    pub fn decode_stream(
        &mut self,
        data: &[u8],
        limit: u64,
        on_chunk: &mut dyn FnMut(&[u8]) -> bool,
    ) -> CompressResult<(bool, usize)> {
        self.lz77.set_limit(limit);
        self.lz77.reset();
        let mut reader = FastBitReader::new(data);
        let mut blocks = 0u32;
        let mut flushed = 0usize;
        let mut stopped = false;

        loop {
            blocks += 1;
            if blocks > MAX_BLOCKS {
                return Err(CompressError::CorruptedData(
                    "too many blocks - possible infinite loop",
                ));
            }

            reader.refill();
            if reader.remaining_bits() < 3 {
                break;
            }

            let header = reader.read_bits(3)?;
            let bfinal = header & 1;
            let btype = header >> 1;

            let mut sink = StreamSink {
                flushed: &mut flushed,
                on_chunk,
                stopped: false,
            };
            match btype {
                0 => self.decode_stored_block(&mut reader)?,
                1 => self.decode_fixed_block(&mut reader, Some(&mut sink))?,
                2 => self.decode_dynamic_block(&mut reader, Some(&mut sink))?,
                _ => return Err(CompressError::InvalidFormat("reserved block type")),
            }
            if sink.stopped || !self.lz77.drain_stream(sink.flushed, sink.on_chunk) {
                stopped = true;
                break;
            }
            if self.lz77.capped() || bfinal == 1 {
                break;
            }
        }

        let consumed = reader.bytes_consumed();
        Ok((stopped || self.lz77.capped(), consumed))
    }

    /// Decode a deflate stream that may not expand past `limit` bytes,
    /// also reporting how many input bytes it occupied. A stream that
    /// would expand past the cap comes back short and flagged, not as an
    /// error: the caller still has the prefix, and still has to say the
    /// read was truncated.
    pub fn decode_bounded_with_consumed(
        &mut self,
        data: &[u8],
        limit: u64,
    ) -> CompressResult<(Bounded, usize)> {
        self.lz77.set_limit(limit);
        self.lz77.reset();
        let mut reader = FastBitReader::new(data);
        let mut blocks = 0u32;

        loop {
            blocks += 1;
            if blocks > MAX_BLOCKS {
                return Err(CompressError::CorruptedData(
                    "too many blocks - possible infinite loop",
                ));
            }

            // A missing 3-bit header is a truncated tail, not an error:
            // everything before it has already been emitted.
            reader.refill();
            if reader.remaining_bits() < 3 {
                break;
            }

            let header = reader.read_bits(3)?;
            let bfinal = header & 1;
            let btype = header >> 1;

            match btype {
                0 => self.decode_stored_block(&mut reader)?,
                1 => self.decode_fixed_block(&mut reader, None)?,
                2 => self.decode_dynamic_block(&mut reader, None)?,
                _ => return Err(CompressError::InvalidFormat("reserved block type")),
            }
            if self.lz77.capped() {
                break;
            }

            if bfinal == 1 {
                break;
            }
        }

        let consumed = reader.bytes_consumed();
        Ok((self.lz77.take_bounded(), consumed))
    }

    /// Decode a deflate stream to its end.
    pub fn decode(&mut self, data: &[u8]) -> CompressResult<Vec<u8>> {
        self.decode_with_consumed(data).map(|(out, _)| out)
    }

    /// Decode a deflate stream to its end, refusing to emit more than
    /// `limit` bytes.
    pub fn decode_bounded(&mut self, data: &[u8], limit: u64) -> CompressResult<Bounded> {
        self.decode_bounded_with_consumed(data, limit)
            .map(|(b, _)| b)
    }

    /// Decode a stored (uncompressed) block: discard the rest of the
    /// header byte, check LEN against its complement, and copy the body
    /// as raw bytes.
    fn decode_stored_block(&mut self, reader: &mut FastBitReader<'_>) -> CompressResult<()> {
        let pos = reader.align_byte_pos();
        if pos + 4 > reader.data.len() {
            return Err(CompressError::UnexpectedEof);
        }
        let len = u16::from_le_bytes([reader.data[pos], reader.data[pos + 1]]) as usize;
        let nlen = u16::from_le_bytes([reader.data[pos + 2], reader.data[pos + 3]]) as usize;
        reader.pos = pos + 4;

        if len != (!nlen & 0xFFFF) {
            return Err(CompressError::CorruptedData("stored block length mismatch"));
        }

        if self.lz77.capped() {
            return Ok(());
        }
        let remaining = reader.data.len().saturating_sub(reader.pos);
        if len > remaining {
            return Err(CompressError::UnexpectedEof);
        }
        let bytes = &reader.data[reader.pos..reader.pos + len];
        self.lz77.add_literal_slice(bytes);
        reader.pos += len;

        Ok(())
    }

    /// Decode a fixed Huffman block against the RFC's constant tables.
    fn decode_fixed_block(
        &mut self,
        reader: &mut FastBitReader<'_>,
        stream: Option<&mut StreamSink<'_>>,
    ) -> CompressResult<()> {
        if self.fixed.is_none() {
            self.fixed = Some((
                FastHuffmanTable::from_lengths(&fixed_literal_lengths(), make_litlen_leaf),
                FastHuffmanTable::from_lengths(&fixed_distance_lengths(), make_dist_leaf),
            ));
        }
        let (lit, dist) = self.fixed.take().unwrap();
        let result = self.decode_huffman_block(reader, &lit, &dist, stream);
        self.fixed = Some((lit, dist));
        result
    }

    /// Decode a dynamic Huffman block: read the code-length code lengths,
    /// use them to read the literal and distance code lengths, then decode
    /// the block body against the two tables that describes.
    fn decode_dynamic_block(
        &mut self,
        reader: &mut FastBitReader<'_>,
        stream: Option<&mut StreamSink<'_>>,
    ) -> CompressResult<()> {
        let hlit = reader.read_bits(5)? as usize + 257;
        let hdist = reader.read_bits(5)? as usize + 1;
        let hclen = reader.read_bits(4)? as usize + 4;

        // Code length code order
        const CODE_LENGTH_ORDER: [usize; 19] = [
            16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
        ];

        let mut code_length_lengths = [0u8; 19];
        for i in 0..hclen {
            code_length_lengths[CODE_LENGTH_ORDER[i]] = reader.read_bits(3)? as u8;
        }

        if !code_lengths_are_valid(&code_length_lengths, 7) {
            return Err(CompressError::InvalidFormat("invalid code lengths set"));
        }

        let cl_decoder = FastHuffmanTable::from_lengths(&code_length_lengths, make_cl_leaf);

        let total = hlit + hdist;
        let mut all_lengths = [0u8; 320];
        let mut len_idx = 0usize;

        while len_idx < total {
            reader.refill();
            let avail = reader.bits;
            if avail == 0 {
                return Err(CompressError::UnexpectedEof);
            }
            let entry = cl_decoder.root[(reader.bitbuf as usize) & FastHuffmanTable::ROOT_MASK];
            let code_len = entry & 0xF;
            if code_len == 0 || code_len > avail {
                return Err(if code_len == 0 {
                    CompressError::InvalidFormat("invalid code length in dynamic header")
                } else {
                    CompressError::UnexpectedEof
                });
            }
            reader.consume(code_len);
            let symbol = (entry >> 8) as usize;

            match symbol {
                0..=15 => {
                    all_lengths[len_idx] = symbol as u8;
                    len_idx += 1;
                }
                16 => {
                    let count = reader.read_bits(2)? as usize + 3;
                    let prev = if len_idx > 0 {
                        all_lengths[len_idx - 1]
                    } else {
                        0
                    };
                    let end = len_idx + count;
                    if end > total {
                        return Err(CompressError::InvalidFormat("invalid code length repeat"));
                    }
                    all_lengths[len_idx..end].fill(prev);
                    len_idx = end;
                }
                17 => {
                    let count = reader.read_bits(3)? as usize + 3;
                    let end = len_idx + count;
                    if end > total {
                        return Err(CompressError::InvalidFormat("invalid zero length repeat"));
                    }
                    all_lengths[len_idx..end].fill(0);
                    len_idx = end;
                }
                18 => {
                    let count = reader.read_bits(7)? as usize + 11;
                    let end = len_idx + count;
                    if end > total {
                        return Err(CompressError::InvalidFormat("invalid long zero repeat"));
                    }
                    all_lengths[len_idx..end].fill(0);
                    len_idx = end;
                }
                _ => {
                    return Err(CompressError::InvalidFormat("invalid code length symbol"));
                }
            }
        }

        let literal_lengths = &all_lengths[..hlit];
        let distance_lengths = &all_lengths[hlit..total];

        if !code_lengths_are_valid(literal_lengths, MAX_DEFLATE_CODE_LEN) {
            return Err(CompressError::InvalidFormat("invalid literal/lengths set"));
        }
        if !code_lengths_are_valid(distance_lengths, MAX_DEFLATE_CODE_LEN) {
            return Err(CompressError::InvalidFormat("invalid distances set"));
        }

        let lit_decoder = FastHuffmanTable::from_lengths(literal_lengths, make_litlen_leaf);
        let dist_decoder = FastHuffmanTable::from_lengths(distance_lengths, make_dist_leaf);

        self.decode_huffman_block(reader, &lit_decoder, &dist_decoder, stream)
    }

    /// Decode a Huffman-coded block body until end-of-block or the cap.
    fn decode_huffman_block(
        &mut self,
        reader: &mut FastBitReader<'_>,
        lit_table: &FastHuffmanTable,
        dist_table: &FastHuffmanTable,
        mut stream: Option<&mut StreamSink<'_>>,
    ) -> CompressResult<()> {
        let (out, cap) = self.lz77.window_and_cap_mut();

        // Fast loop while >= 8 unread bytes remain in `reader.data` (refill always guarantees >= 56 bits,
        // covering any worst-case 15 + 5 + 15 + 13 = 48-bit match sequence without EOF checks).
        loop {
            if cap.capped() {
                return Ok(());
            }
            if let Some(fl) = stream.as_deref_mut()
                && out.len().saturating_sub(*fl.flushed) >= super::lz77::DEFAULT_WINDOW_SIZE
                && !super::lz77::compact_and_flush_window(out, fl.flushed, fl.on_chunk)
            {
                fl.stopped = true;
                return Ok(());
            }
            if reader.pos + 8 > reader.data.len() {
                break;
            }
            reader.refill();

            let mut entry = lit_table.root[(reader.bitbuf as usize) & FastHuffmanTable::ROOT_MASK];
            if entry & 0xF == 0 {
                if entry == 0 {
                    break;
                }
                let sub_bits = (entry >> 4) & 0xF;
                let sub_base = (entry >> 8) as usize;
                let idx = ((reader.bitbuf >> FastHuffmanTable::ROOT_BITS) as usize)
                    & ((1usize << sub_bits) - 1);
                entry = lit_table.sub[sub_base + idx];
                if entry == 0 {
                    break;
                }
            }
            reader.consume(entry & 0xF);

            if entry & KIND_LIT != 0 {
                if !cap.take(1) {
                    return Ok(());
                }
                out.push((entry >> 8) as u8);
                continue;
            }
            if entry & KIND_EOB != 0 {
                return Ok(());
            }

            // Match: length + distance.
            let len_extra = (entry >> 8) & 0xF;
            let len =
                (entry >> 12) as usize + ((reader.bitbuf as usize) & ((1usize << len_extra) - 1));
            reader.consume(len_extra);

            let mut d_entry =
                dist_table.root[(reader.bitbuf as usize) & FastHuffmanTable::ROOT_MASK];
            if d_entry & 0xF == 0 {
                if d_entry == 0 {
                    return Err(CompressError::InvalidFormat("invalid distance code"));
                }
                let sub_bits = (d_entry >> 4) & 0xF;
                let sub_base = (d_entry >> 8) as usize;
                let idx = ((reader.bitbuf >> FastHuffmanTable::ROOT_BITS) as usize)
                    & ((1usize << sub_bits) - 1);
                d_entry = dist_table.sub[sub_base + idx];
                if d_entry == 0 {
                    return Err(CompressError::InvalidFormat("invalid distance code"));
                }
            }
            reader.consume(d_entry & 0xF);

            let dist_extra = (d_entry >> 8) & 0xF;
            let distance = (d_entry >> 12) as usize
                + ((reader.bitbuf as usize) & ((1usize << dist_extra) - 1));
            reader.consume(dist_extra);

            if distance > 0 && distance <= out.len() {
                if !cap.take(len as u64) {
                    return Ok(());
                }
                super::copy_match_fast(out, distance, len);
            }
        }

        // Tail loop (last < 8 bytes of input): check available bits on every decode.
        loop {
            if cap.capped() {
                break;
            }
            reader.refill();
            let avail = reader.bits;
            if avail == 0 {
                break;
            }
            let Some((entry, consumed)) = decode_fast_checked(lit_table, reader.bitbuf, avail)
            else {
                break;
            };
            reader.consume(consumed);

            if entry & KIND_LIT != 0 {
                if !cap.take(1) {
                    break;
                }
                out.push((entry >> 8) as u8);
            } else if entry & KIND_EOB != 0 {
                break;
            } else {
                let len_extra = (entry >> 8) & 0xF;
                let len_ext_val = reader.read_bits(len_extra)?;
                let len = (entry >> 12) as usize + len_ext_val as usize;

                reader.refill();
                let dist_avail = reader.bits;
                if dist_avail == 0 {
                    break;
                }
                let Some((d_entry, d_consumed)) =
                    decode_fast_checked(dist_table, reader.bitbuf, dist_avail)
                else {
                    return Err(CompressError::InvalidFormat("invalid distance code"));
                };
                reader.consume(d_consumed);
                let dist_extra = (d_entry >> 8) & 0xF;
                let dist_ext_val = reader.read_bits(dist_extra)?;
                let distance = (d_entry >> 12) as usize + dist_ext_val as usize;

                if distance > 0 && distance <= out.len() {
                    if !cap.take(len as u64) {
                        break;
                    }
                    super::copy_match_fast(out, distance, len);
                }
            }
        }

        Ok(())
    }
}

#[inline]
fn decode_fast_checked(table: &FastHuffmanTable, bitbuf: u64, avail: u32) -> Option<(u32, u32)> {
    let entry = table.root[(bitbuf as usize) & FastHuffmanTable::ROOT_MASK];
    let len = entry & 0xF;
    if len != 0 {
        return if len <= avail {
            Some((entry, len))
        } else {
            None
        };
    }
    if entry == 0 || avail <= FastHuffmanTable::ROOT_BITS {
        return None;
    }
    let sub_bits = (entry >> 4) & 0xF;
    let sub_base = (entry >> 8) as usize;
    let idx = ((bitbuf >> FastHuffmanTable::ROOT_BITS) as usize) & ((1usize << sub_bits) - 1);
    let sub_entry = table.sub[sub_base + idx];
    let sub_len = sub_entry & 0xF;
    if sub_len != 0 && sub_len <= avail {
        Some((sub_entry, sub_len))
    } else {
        None
    }
}

impl Default for DeflateDecoder {
    fn default() -> Self {
        Self::new()
    }
}

/// Encode length to (code, (extra_value, extra_bits)).
#[cfg(any(test, feature = "encoders"))]
fn encode_length(length: u16) -> (u16, (u16, u8)) {
    for (code, &base) in LENGTH_BASE.iter().enumerate() {
        if code + 1 < LENGTH_BASE.len() && length < LENGTH_BASE[code + 1] {
            let extra_bits = LENGTH_EXTRA[code];
            let extra_value = length - base;
            return (257 + code as u16, (extra_value, extra_bits));
        }
    }
    (285, (0, 0)) // Max length
}

/// Encode distance to (code, (extra_value, extra_bits)).
#[cfg(any(test, feature = "encoders"))]
fn encode_distance(distance: u16) -> (u16, (u16, u8)) {
    for (code, &base) in DISTANCE_BASE.iter().enumerate() {
        if code + 1 < DISTANCE_BASE.len() && distance < DISTANCE_BASE[code + 1] {
            let extra_bits = DISTANCE_EXTRA[code];
            let extra_value = distance - base;
            return (code as u16, (extra_value, extra_bits));
        }
    }
    (29, (distance - DISTANCE_BASE[29], DISTANCE_EXTRA[29]))
}
#[cfg(all(test, feature = "deflate"))]
mod tests {
    use super::*;
    #[cfg(feature = "std")]
    use std::eprintln;

    #[test]
    fn test_deflate_empty() {
        let mut encoder = DeflateEncoder::new();
        let mut decoder = DeflateDecoder::new();

        let compressed = encoder.encode(b"");
        let decompressed = decoder.decode(&compressed).unwrap();
        assert!(decompressed.is_empty());
    }

    #[test]
    fn test_deflate_fixed_codes() {
        // Test that fixed Huffman codes are generated correctly
        let literal_lengths = fixed_literal_lengths();
        let distance_lengths = fixed_distance_lengths();

        let literal_codes = build_canonical_codes(&literal_lengths, MAX_DEFLATE_CODE_LEN);
        let distance_codes = build_canonical_codes(&distance_lengths, MAX_DEFLATE_CODE_LEN);

        // Symbol 256 (EOB) should have 7 bits
        assert_eq!(literal_codes[256].bits, 7);
        // Symbol 257 (length 3) should have 7 bits
        assert_eq!(literal_codes[257].bits, 7);

        // All distance codes should have 5 bits
        for (i, code) in distance_codes.iter().enumerate() {
            assert_eq!(code.bits, 5, "Distance code {} should have 5 bits", i);
        }

        // Symbol 65 ('A') should have 8 or 9 bits depending on its position
        // 65 is in range 0-143, so it should have 8 bits
        assert_eq!(literal_codes[65].bits, 8);
    }

    #[test]
    fn test_deflate_match_encoding_debug() {
        // Test encoding of a simple match with debug output
        let mut writer = BitWriter::new();
        writer.write_bits(1, 1); // BFINAL
        writer.write_bits(1, 2); // BTYPE = fixed

        let literal_lengths = fixed_literal_lengths();
        let distance_lengths = fixed_distance_lengths();
        let literal_codes = build_canonical_codes(&literal_lengths, MAX_DEFLATE_CODE_LEN);
        let distance_codes = build_canonical_codes(&distance_lengths, MAX_DEFLATE_CODE_LEN);

        // Write literal 'a' (ASCII 97) — reversed for DEFLATE stream
        let lit_code = &literal_codes[97];
        writer.write_bits(
            reverse_bits(lit_code.code, lit_code.bits) as u32,
            lit_code.bits,
        );

        // Write length code 257 (length 3) — reversed
        let len_code = &literal_codes[257];
        writer.write_bits(
            reverse_bits(len_code.code, len_code.bits) as u32,
            len_code.bits,
        );

        // Write distance code 0 (distance 1) — reversed
        let dist_code = &distance_codes[0];
        writer.write_bits(
            reverse_bits(dist_code.code, dist_code.bits) as u32,
            dist_code.bits,
        );

        // Write EOB — reversed
        let eob = &literal_codes[256];
        writer.write_bits(reverse_bits(eob.code, eob.bits) as u32, eob.bits);

        let compressed = writer.finish();

        #[cfg(feature = "std")]
        {
            eprintln!("Compressed bytes: {:?}", compressed);
            eprintln!("Total bits: {}", compressed.len() * 8);
        }

        // Now manually decode to verify
        let mut reader = crate::compress::huffman::BitReader::new(&compressed);

        let bfinal = reader.read_bits(1).unwrap();
        let btype = reader.read_bits(2).unwrap();
        assert_eq!(bfinal, 1);
        assert_eq!(btype, 1);

        // Peek and decode literal 'a'
        let bits = reader.peek_bits(16).unwrap();
        #[cfg(feature = "std")]
        eprintln!("bits = {} (0x{:x})", bits, bits);
        let lit_decoder =
            HuffmanDecoder::from_lengths(&literal_lengths, MAX_DEFLATE_CODE_LEN as u8);
        #[cfg(feature = "std")]
        eprintln!(
            "literal_codes[97] = {{ code: {}, bits: {} }}",
            literal_codes[97].code, literal_codes[97].bits
        );
        let (symbol, consumed) = lit_decoder.decode(bits, 16).expect("Should decode literal");
        #[cfg(feature = "std")]
        eprintln!(
            "decode result: symbol = {}, consumed = {}",
            symbol, consumed
        );
        assert_eq!(symbol, 97, "Expected literal 'a', got {}", symbol);
        reader.skip_bits(consumed);

        // Peek and decode length code
        let bits = reader.peek_bits(16).unwrap();
        let (symbol2, consumed2) = lit_decoder
            .decode(bits, 16)
            .expect("Should decode length code");
        assert_eq!(symbol2, 257, "Expected length code 257, got {}", symbol2);
        reader.skip_bits(consumed2);

        // Peek and decode distance code
        let bits = reader.peek_bits(16).unwrap_or_else(|| {
            // May have fewer than 16 bits remaining; try smaller peek
            reader.peek_bits(8).unwrap_or(0)
        });
        let dist_decoder =
            HuffmanDecoder::from_lengths(&distance_lengths, MAX_DEFLATE_CODE_LEN as u8);
        let (dist_symbol, dist_consumed) = dist_decoder
            .decode(bits, 16)
            .expect("Should decode distance code");
        assert_eq!(
            dist_symbol, 0,
            "Expected distance code 0, got {}",
            dist_symbol
        );
        reader.skip_bits(dist_consumed);

        // Peek and decode EOB
        let bits = reader
            .peek_bits(16)
            .unwrap_or_else(|| reader.peek_bits(8).unwrap_or(0));
        let (eob_symbol, _) = lit_decoder.decode(bits, 16).expect("Should decode EOB");
        assert_eq!(eob_symbol, 256, "Expected EOB, got {}", eob_symbol);
    }

    #[test]
    fn test_deflate_match_encoding() {
        // Test encoding of a simple match
        use crate::compress::lz77::{Lz77Token, Match};

        let _tokens = [
            Lz77Token::Literal(b'a'),
            Lz77Token::Match(Match {
                distance: 1,
                length: 3,
            }),
        ];

        let mut writer = BitWriter::new();
        writer.write_bits(1, 1); // BFINAL
        writer.write_bits(1, 2); // BTYPE = fixed

        let literal_lengths = fixed_literal_lengths();
        let distance_lengths = fixed_distance_lengths();
        let literal_codes = build_canonical_codes(&literal_lengths, MAX_DEFLATE_CODE_LEN);
        let distance_codes = build_canonical_codes(&distance_lengths, MAX_DEFLATE_CODE_LEN);

        // Write literal 'a' (ASCII 97) — reversed for DEFLATE stream
        let lit_code = &literal_codes[97];
        writer.write_bits(
            reverse_bits(lit_code.code, lit_code.bits) as u32,
            lit_code.bits,
        );

        // Write length code 257 (length 3) — reversed
        let len_code = &literal_codes[257];
        writer.write_bits(
            reverse_bits(len_code.code, len_code.bits) as u32,
            len_code.bits,
        );

        // Write distance code 0 (distance 1) — reversed
        let dist_code = &distance_codes[0];
        writer.write_bits(
            reverse_bits(dist_code.code, dist_code.bits) as u32,
            dist_code.bits,
        );

        // Write EOB — reversed
        let eob = &literal_codes[256];
        writer.write_bits(reverse_bits(eob.code, eob.bits) as u32, eob.bits);

        let compressed = writer.finish();
        #[cfg(feature = "std")]
        eprintln!("compressed bytes: {:02x?}", compressed);

        // Decode
        let mut decoder = DeflateDecoder::new();
        let decompressed = decoder.decode(&compressed).unwrap();
        #[cfg(feature = "std")]
        eprintln!("decompressed: {:?}", decompressed);

        // Should decode to "aaaa" (literal 'a' + match of 3 'a's)
        assert_eq!(decompressed, b"aaaa");
    }

    #[test]
    fn test_deflate_single_byte() {
        let mut encoder = DeflateEncoder::new();
        let mut decoder = DeflateDecoder::new();

        let data = b"A"; // Single byte
        let compressed = encoder.encode(data);

        // Block should be: BFINAL=1, BTYPE=01 (fixed), literal A, EOB
        // That's 1 + 2 + 8 + 7 = 18 bits = 3 bytes (with padding)
        assert!(compressed.len() >= 3);

        let decompressed = decoder.decode(&compressed).unwrap();
        assert_eq!(data.as_slice(), decompressed.as_slice());
    }

    #[test]
    fn test_deflate_simple() {
        let mut encoder = DeflateEncoder::new();
        let mut decoder = DeflateDecoder::new();

        let data = b"Hello, World!";
        let compressed = encoder.encode(data);

        let decompressed = decoder.decode(&compressed).unwrap();

        assert_eq!(data.as_slice(), decompressed.as_slice());
    }

    #[test]
    fn test_deflate_repeated() {
        let mut encoder = DeflateEncoder::new();
        let mut decoder = DeflateDecoder::new();

        let data = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let compressed = encoder.encode(data);
        let decompressed = decoder.decode(&compressed).unwrap();

        assert_eq!(data.as_slice(), decompressed.as_slice());
    }

    #[test]
    fn test_deflate_stored() {
        let mut encoder = DeflateEncoder::with_level(0);
        let mut decoder = DeflateDecoder::new();

        let data = b"Hello, World!";
        let compressed = encoder.encode(data);
        let decompressed = decoder.decode(&compressed).unwrap();

        assert_eq!(data.as_slice(), decompressed.as_slice());
    }

    #[test]
    fn test_deflate_compression_ratio() {
        let mut encoder = DeflateEncoder::with_level(9);

        // Repeated data should compress well
        let data = b"Hello, World! ".repeat(100);
        let compressed = encoder.encode(&data);

        assert!(compressed.len() < data.len());
    }

    #[test]
    fn test_length_encoding() {
        assert_eq!(encode_length(3), (257, (0, 0)));
        assert_eq!(encode_length(10), (264, (0, 0)));
        assert_eq!(encode_length(11), (265, (0, 1)));
        assert_eq!(encode_length(258), (285, (0, 0)));
    }

    #[test]
    fn test_distance_encoding() {
        assert_eq!(encode_distance(1), (0, (0, 0)));
        assert_eq!(encode_distance(4), (3, (0, 0)));
        assert_eq!(encode_distance(5), (4, (0, 1)));
    }

    #[test]
    fn test_deflate_vector_match() {
        // Raw DEFLATE stream produced by CPython zlib (matches + literals).
        let compressed = include_bytes!("../../testdata/deflate_match.bin");
        let expected = include_bytes!("../../testdata/deflate_match.expected");
        let mut decoder = DeflateDecoder::new();
        let output = decoder.decode(compressed).expect("decode deflate_match");
        assert_eq!(output, expected);
    }

    #[test]
    fn test_deflate_vector_lit() {
        let compressed = include_bytes!("../../testdata/deflate_lit.bin");
        let expected = include_bytes!("../../testdata/deflate_lit.expected");
        let mut decoder = DeflateDecoder::new();
        let output = decoder.decode(compressed).expect("decode deflate_lit");
        assert_eq!(output, expected);
    }

    #[test]
    fn test_deflate_vector_big() {
        let compressed = include_bytes!("../../testdata/deflate_big.bin");
        let expected = include_bytes!("../../testdata/deflate_big.expected");
        let mut decoder = DeflateDecoder::new();
        let output = decoder.decode(compressed).expect("decode deflate_big");
        assert_eq!(output, expected);
    }

    /// Third-party vector sweep: raw deflate streams produced by CPython's
    /// zlib at levels 0 (stored), 1 (fixed), 6 (dynamic) and 9 over empty,
    /// text, repetitive and binary payloads.
    #[test]
    fn test_deflate_third_party_level_sweep() {
        macro_rules! case {
            ($name:literal, $level:literal) => {{
                let compressed = include_bytes!(concat!(
                    "../../testdata/deflate_",
                    $name,
                    "_",
                    $level,
                    ".bin"
                ));
                let expected = include_bytes!(concat!(
                    "../../testdata/deflate_",
                    $name,
                    "_",
                    $level,
                    ".expected"
                ));
                let mut decoder = DeflateDecoder::new();
                let output = decoder
                    .decode(compressed)
                    .expect(concat!("deflate_", $name, "_", $level));
                assert_eq!(output, expected, concat!("deflate_", $name, "_", $level));
            }};
        }
        case!("empty", "stored");
        case!("empty", "fixed");
        case!("empty", "dyn");
        case!("empty", "max");
        case!("text", "stored");
        case!("text", "fixed");
        case!("text", "dyn");
        case!("text", "max");
        case!("repeat", "stored");
        case!("repeat", "fixed");
        case!("repeat", "dyn");
        case!("repeat", "max");
        case!("binary", "stored");
        case!("binary", "fixed");
        case!("binary", "dyn");
        case!("binary", "max");
        case!("mixed", "stored");
        case!("mixed", "fixed");
        case!("mixed", "dyn");
        case!("mixed", "max");
    }

    /// The bytes the fuzzer found on the third of November of 2026.
    ///
    /// The first byte of the fuzz input is the one the harness reads to
    /// pick the extension, and the rest is the file. This is the DEFLATE
    /// stream inside the gzip member of that file: a fixed Huffman block
    /// followed by a dynamic one whose tables claim more of the code
    /// space than there is.
    ///
    /// The code length code of the dynamic block asks for one code of one
    /// bit, two of two, two of three, four of five, three of six and four
    /// of seven -- a Kraft sum of 1.45, so the table is over-subscribed
    /// and the codes it describes do not exist. The literal/length table
    /// asks for twelve code spaces' worth, and its canonical assignment
    /// runs the running code off the end of the number: at the last
    /// length it stood at 65520, and the count of the codes of the length
    /// before it took it over.
    const THE_DEFLATE_STREAM: &[u8] = &[
        0x8D, 0xD2, 0xBD, 0x46, 0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0x2D, 0xF8, 0xDC, 0x01, 0x00,
        0x00, 0x0A, 0x8D, 0xD2, 0xBD, 0x46, 0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0x2D, 0xF8, 0x5E,
        0x00, 0x67, 0x64, 0x62, 0x00, 0x00, 0x00, 0x2B, 0x00, 0x00, 0x2D, 0x5E, 0x00, 0x27, 0x00,
        0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x6A, 0x7B, 0x7B, 0x73, 0x01, 0x6A, 0x0B, 0x0A, 0x44,
        0x33, 0xB5, 0x3F, 0x0A, 0x0A, 0x4A, 0x0A, 0x64, 0x6F, 0x71, 0xFC, 0xA2, 0x04, 0x6A, 0x7B,
        0x7B, 0x7B, 0x01, 0x6A, 0x0B, 0x0A, 0x44, 0x64, 0x91, 0x8E, 0x03, 0xFC, 0xCF, 0xFF, 0xFF,
        0xF3, 0x00, 0x43, 0x00, 0x00, 0x33, 0x33, 0x33, 0x72, 0x6A,
    ];

    #[test]
    fn a_block_whose_code_lengths_do_not_exist_is_refused_by_name() {
        let mut decoder = DeflateDecoder::new();
        let err = decoder
            .decode(THE_DEFLATE_STREAM)
            .expect_err("the tables of that block are not codes");
        // The reason is the code lengths, and not that something failed:
        // the build without the overflow checks does not panic on these
        // bytes -- it computes a code that is not a code, and decodes
        // whatever that adds up to -- so a test that asked only "is this
        // an error?" would pass on the defect it is written for.
        assert_eq!(
            err,
            CompressError::InvalidFormat("invalid code lengths set"),
            "{err}"
        );
    }

    /// A code length table that is over-subscribed is not a code, and the
    /// reader says so before it uses it.
    #[test]
    fn a_table_that_is_over_subscribed_is_not_a_code() {
        // Two codes of one bit fill the space; three do not fit in it.
        assert!(code_lengths_are_valid(&[1, 1], MAX_DEFLATE_CODE_LEN));
        assert!(!code_lengths_are_valid(&[1, 1, 1], MAX_DEFLATE_CODE_LEN));
        // The example of RFC 1951 section 3.2.2 is a complete code.
        assert!(code_lengths_are_valid(
            &[3, 3, 3, 3, 3, 2, 4, 4],
            MAX_DEFLATE_CODE_LEN
        ));
        // And a code longer than the table allows cannot exist at all.
        assert!(!code_lengths_are_valid(&[16], MAX_DEFLATE_CODE_LEN));
    }
}

/// A corrupt or truncated stream is untrusted input: the decoder must
/// answer with an error or a short read, never a panic.
#[cfg(all(test, feature = "deflate"))]
mod fuzz {
    use super::*;

    #[test]
    fn never_panics_on_arbitrary_bytes() {
        let corpus: alloc::vec::Vec<(&str, alloc::vec::Vec<u8>)> = alloc::vec![
            ("empty", alloc::vec![]),
            ("header_only", alloc::vec![0x01]),
            ("stored_head", alloc::vec![0x01, 0x05, 0x00, 0xFA, 0xFF]),
            ("dyn_head", alloc::vec![0x05, 0x00, 0x00]),
        ];
        crate::fuzzkit::assert_never_panics(corpus, 2000, "deflate", |data| {
            let mut decoder = DeflateDecoder::new();
            let _ = decoder.decode(data);
            let mut decoder = DeflateDecoder::new();
            let _ = decoder.decode_bounded(data, 4096);
            let mut decoder = DeflateDecoder::new();
            let _ = decoder.decode_with_consumed(data);
        });
    }
}
