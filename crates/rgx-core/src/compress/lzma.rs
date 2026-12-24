// SPDX-License-Identifier: AGPL-3.0-only

//! Bounded LZMA1 and LZMA2 decoders (range coder over 11-bit Markov probabilities,
//! 12-state literal/match/repeat machine, FORMAT_ALONE `.lzma` header, and LZMA2 chunks).

use crate::compress::cap::Bounded;
use crate::compress::error::{CompressError, CompressResult};
use alloc::vec;
use alloc::vec::Vec;

/// LZMA properties
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LzmaProps {
    pub lc: u8,
    pub lp: u8,
    pub pb: u8,
}

impl Default for LzmaProps {
    fn default() -> Self {
        Self {
            lc: 3,
            lp: 0,
            pb: 2,
        }
    }
}

impl LzmaProps {
    /// Decode the one-byte properties field: `(pb * 5 + lp) * 9 + lc`.
    pub fn from_byte(byte: u8) -> Result<Self, CompressError> {
        if byte >= 225 {
            return Err(CompressError::InvalidFormat("invalid LZMA properties"));
        }
        let lc = byte % 9;
        let rest = byte / 9;
        let lp = rest % 5;
        let pb = rest / 5;
        Ok(Self { lc, lp, pb })
    }

    pub fn to_byte(self) -> u8 {
        (self.pb * 5 + self.lp) * 9 + self.lc
    }
}

/// Smallest dictionary the format allows (4 KiB).
pub const LZMA_DICT_MIN: u32 = 1 << 12;
/// Largest dictionary the format allows (128 MiB).
pub const LZMA_DICT_MAX: u32 = 1 << 27;

/// Compression level preset (retained for API compatibility; this crate only decodes LZMA).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LzmaLevel(pub u8);

impl LzmaLevel {
    pub const FASTEST: Self = Self(0);
    pub const FAST: Self = Self(1);
    pub const NORMAL: Self = Self(3);
    pub const MAX: Self = Self(6);
    pub const ULTRA: Self = Self(9);
}

const PROB_TOTAL: u16 = 2048;
const PROB_INIT: u16 = PROB_TOTAL / 2;
const NUM_STATES: usize = 12;
const NUM_POS_BITS_MAX: usize = 4;
const NUM_LEN_TO_POS_STATES: usize = 4;
const NUM_POS_SLOTS: usize = 64;
const NUM_FULL_DISTANCES: usize = 1 << (END_POS_MODEL_INDEX >> 1);
const NUM_POS_SPECIAL: usize = NUM_FULL_DISTANCES - END_POS_MODEL_INDEX + 1;
const END_POS_MODEL_INDEX: usize = 14;
const ALIGN_BITS: u32 = 4;
const ALIGN_TABLE_SIZE: usize = 1 << ALIGN_BITS;
const MATCH_MIN_LEN: usize = 2;
const LEN_LOW_BITS: u32 = 3;
const LEN_MID_BITS: u32 = 3;
const LEN_HIGH_BITS: u32 = 8;
const LEN_LOW_SIZE: usize = 1 << LEN_LOW_BITS;
const LEN_MID_SIZE: usize = 1 << LEN_MID_BITS;
const LEN_HIGH_SIZE: usize = 1 << LEN_HIGH_BITS;

struct RangeReader<'a> {
    input: &'a [u8],
    pos: usize,
    code: u32,
    range: u32,
}

impl<'a> RangeReader<'a> {
    fn new(input: &'a [u8]) -> CompressResult<Self> {
        if input.is_empty() {
            return Err(CompressError::UnexpectedEof);
        }
        // First byte is a required zero marker; the next five fill `code`.
        if input[0] != 0 {
            return Err(CompressError::InvalidFormat("bad LZMA range coder init"));
        }
        let mut code = 0u32;
        for i in 1..5 {
            code = (code << 8) | *input.get(i).ok_or(CompressError::UnexpectedEof)? as u32;
        }
        Ok(Self {
            input,
            pos: 5,
            code,
            range: 0xFFFF_FFFF,
        })
    }

    fn next_byte(&mut self) -> CompressResult<u32> {
        let b = *self
            .input
            .get(self.pos)
            .ok_or(CompressError::UnexpectedEof)?;
        self.pos += 1;
        Ok(b as u32)
    }

    /// Keep `range` in its top byte by pulling in a fresh one.
    fn normalize(&mut self) -> CompressResult<()> {
        if self.range < 1 << 24 {
            self.range <<= 8;
            self.code = (self.code << 8) | self.next_byte()?;
        }
        Ok(())
    }

    /// Decode one bit against `prob`, updating it toward the bit seen.
    fn bit(&mut self, prob: &mut u16) -> CompressResult<u32> {
        let bound = (self.range >> 11) * (*prob as u32);
        let bit = if self.code < bound {
            self.range = bound;
            *prob += (PROB_TOTAL - *prob) >> 5;
            0
        } else {
            self.range -= bound;
            self.code -= bound;
            *prob -= *prob >> 5;
            1
        };
        self.normalize()?;
        Ok(bit)
    }

    /// A fixed-width field of direct bits, most significant first.
    fn direct(&mut self, bits: u32) -> CompressResult<u32> {
        let mut value = 0u32;
        for _ in 0..bits {
            self.range >>= 1;
            let bit = u32::from(self.code >= self.range);
            self.code -= self.range & (0u32.wrapping_sub(bit));
            value = (value << 1) | bit;
            self.normalize()?;
        }
        Ok(value)
    }

    /// Bit-tree code read most-significant bit first.
    fn tree(&mut self, probs: &mut [u16], bits: u32) -> CompressResult<u32> {
        let mut index = 1usize;
        for _ in 0..bits {
            let b = self.bit(&mut probs[index])? as usize;
            index = (index << 1) | b;
        }
        Ok((index - (1usize << bits)) as u32)
    }

    /// Bit-tree code read least-significant bit first (the distance
    /// align tree and the tail of wide distances).
    fn tree_reverse(&mut self, probs: &mut [u16], bits: u32) -> CompressResult<u32> {
        let mut index = 1usize;
        let mut value = 0u32;
        for i in 0..bits {
            let b = self.bit(&mut probs[index])? as usize;
            index = (index << 1) | b;
            value |= (b as u32) << i;
        }
        Ok(value)
    }
}

/// Match-length coder: two single-bit switches pick low/mid/high trees.
struct LengthCoder {
    choice: u16,
    choice2: u16,
    low: [[u16; LEN_LOW_SIZE]; 1 << NUM_POS_BITS_MAX],
    mid: [[u16; LEN_MID_SIZE]; 1 << NUM_POS_BITS_MAX],
    high: [u16; LEN_HIGH_SIZE],
}

impl LengthCoder {
    fn new() -> Self {
        Self {
            choice: PROB_INIT,
            choice2: PROB_INIT,
            low: [[PROB_INIT; LEN_LOW_SIZE]; 1 << NUM_POS_BITS_MAX],
            mid: [[PROB_INIT; LEN_MID_SIZE]; 1 << NUM_POS_BITS_MAX],
            high: [PROB_INIT; LEN_HIGH_SIZE],
        }
    }

    /// A match length in `0..=271`; the caller adds the minimum length.
    fn decode(&mut self, rc: &mut RangeReader, pos_state: usize) -> CompressResult<usize> {
        if rc.bit(&mut self.choice)? == 0 {
            Ok(rc.tree(&mut self.low[pos_state], LEN_LOW_BITS)? as usize)
        } else if rc.bit(&mut self.choice2)? == 0 {
            Ok(8 + rc.tree(&mut self.mid[pos_state], LEN_MID_BITS)? as usize)
        } else {
            Ok(16 + rc.tree(&mut self.high, LEN_HIGH_BITS)? as usize)
        }
    }
}

/// The four most-recent match distances and the 12-state machine.
struct Machine {
    state: usize,
    rep0: u32,
    rep1: u32,
    rep2: u32,
    rep3: u32,
}

impl Machine {
    fn new() -> Self {
        Self {
            state: 0,
            rep0: 0,
            rep1: 0,
            rep2: 0,
            rep3: 0,
        }
    }

    fn after_literal(&mut self) {
        self.state = if self.state < 4 {
            0
        } else if self.state < 10 {
            self.state - 3
        } else {
            self.state - 6
        };
    }

    fn after_match(&mut self) {
        self.state = if self.state < 7 { 7 } else { 10 };
    }

    fn after_rep(&mut self) {
        self.state = if self.state < 7 { 8 } else { 11 };
    }

    fn after_short_rep(&mut self) {
        self.state = if self.state < 7 { 9 } else { 11 };
    }

    /// True when the previous symbol was a literal (the matched-literal
    /// path is only for states where a match just preceded).
    fn after_literal_context(&self) -> bool {
        self.state < 7
    }

    fn push_rep(&mut self, dist: u32) {
        self.rep3 = self.rep2;
        self.rep2 = self.rep1;
        self.rep1 = self.rep0;
        self.rep0 = dist;
    }
}

/// The full probability model and the symbol loop.
struct LzmaEngine {
    machine: Machine,
    is_match: [[u16; 1 << NUM_POS_BITS_MAX]; NUM_STATES],
    is_rep: [u16; NUM_STATES],
    is_rep_g0: [u16; NUM_STATES],
    is_rep_g1: [u16; NUM_STATES],
    is_rep_g2: [u16; NUM_STATES],
    is_rep0_long: [[u16; 1 << NUM_POS_BITS_MAX]; NUM_STATES],
    match_len: LengthCoder,
    rep_len: LengthCoder,
    literal: Vec<[u16; 0x300]>,
    pos_slot: [[u16; NUM_POS_SLOTS]; NUM_LEN_TO_POS_STATES],
    pos_special: [u16; NUM_POS_SPECIAL],
    align: [u16; ALIGN_TABLE_SIZE],
}

impl LzmaEngine {
    // `lc <= 8, lp <= 4, pb <= 4`; one `[u16; 0x300]` row per `1 << (lc + lp)` literal contexts.
    fn new(props: LzmaProps) -> CompressResult<Self> {
        if props.lc > 8 || props.lp > 4 || props.pb > 4 {
            return Err(CompressError::InvalidFormat("LZMA properties out of range"));
        }
        let lit_len = 1usize << (props.lc + props.lp);
        Ok(Self {
            machine: Machine::new(),
            is_match: [[PROB_INIT; 1 << NUM_POS_BITS_MAX]; NUM_STATES],
            is_rep: [PROB_INIT; NUM_STATES],
            is_rep_g0: [PROB_INIT; NUM_STATES],
            is_rep_g1: [PROB_INIT; NUM_STATES],
            is_rep_g2: [PROB_INIT; NUM_STATES],
            is_rep0_long: [[PROB_INIT; 1 << NUM_POS_BITS_MAX]; NUM_STATES],
            match_len: LengthCoder::new(),
            rep_len: LengthCoder::new(),
            literal: vec![[PROB_INIT; 0x300]; lit_len],
            pos_slot: [[PROB_INIT; NUM_POS_SLOTS]; NUM_LEN_TO_POS_STATES],
            pos_special: [PROB_INIT; NUM_POS_SPECIAL],
            align: [PROB_INIT; ALIGN_TABLE_SIZE],
        })
    }

    fn reset_state(&mut self) {
        // Sizes come from the properties the engine was built with; a
        // state reset refills probabilities, it does not resize the model.
        self.machine = Machine::new();
        for row in self.is_match.iter_mut() {
            row.fill(PROB_INIT);
        }
        self.is_rep.fill(PROB_INIT);
        self.is_rep_g0.fill(PROB_INIT);
        self.is_rep_g1.fill(PROB_INIT);
        self.is_rep_g2.fill(PROB_INIT);
        for row in self.is_rep0_long.iter_mut() {
            row.fill(PROB_INIT);
        }
        self.match_len = LengthCoder::new();
        self.rep_len = LengthCoder::new();
        for entry in self.literal.iter_mut() {
            entry.fill(PROB_INIT);
        }
        for row in self.pos_slot.iter_mut() {
            row.fill(PROB_INIT);
        }
        self.pos_special.fill(PROB_INIT);
        self.align.fill(PROB_INIT);
    }

    fn pos_mask(props: &LzmaProps) -> usize {
        (1 << props.pb) - 1
    }

    /// Which literal probability set a byte at `pos_abs` uses: the
    /// low `lp` bits of the position (relative to the dictionary start)
    /// and the top `lc` bits of the previous byte.
    fn lit_state(
        props: &LzmaProps,
        out: &[u8],
        pos_abs: usize,
        dict_base: usize,
        base_abs: usize,
    ) -> usize {
        let lc = props.lc as usize;
        let lp = props.lp as usize;
        let pos_rel = base_abs + (pos_abs.saturating_sub(dict_base));
        ((pos_rel & ((1 << lp) - 1)) << lc)
            + (if pos_abs > dict_base {
                out[pos_abs - 1] as usize >> (8 - lc)
            } else {
                0
            })
    }

    #[inline]
    fn copy_match(out: &mut Vec<u8>, dist: usize, count: usize) {
        if count == 0 {
            return;
        }
        super::copy_match_fast(out, dist + 1, count);
    }

    // Decode up to `unpack` bytes (or `hard_cap` for bounded stops); returns `true` on EOS marker.
    #[allow(clippy::too_many_arguments)]
    fn decode_chunk(
        &mut self,
        rc: &mut RangeReader,
        props: &LzmaProps,
        out: &mut Vec<u8>,
        unpack: usize,
        dict_base: usize,
        base_abs: usize,
        hard_cap: usize,
    ) -> CompressResult<bool> {
        self.decode_chunk_with(rc, props, out, unpack, dict_base, base_abs, hard_cap, None)
    }

    #[allow(clippy::too_many_arguments)]
    fn decode_chunk_with(
        &mut self,
        rc: &mut RangeReader,
        props: &LzmaProps,
        out: &mut Vec<u8>,
        unpack: usize,
        dict_base: usize,
        mut base_abs: usize,
        mut hard_cap: usize,
        mut stream: Option<LzmaStreamEmit<'_>>,
    ) -> CompressResult<bool> {
        let pos_mask = Self::pos_mask(props);

        let mut target = out.len().saturating_add(unpack).min(hard_cap);
        while out.len() < target {
            if let Some(st) = stream.as_mut()
                && out.len() - *st.flushed >= 64 * 1024
            {
                let cont = (st.on_chunk)(&out[*st.flushed..]);
                *st.flushed = out.len();
                if !cont {
                    return Ok(true);
                }
                if out.len() >= st.dict_cap + 256 * 1024 {
                    let keep_from = (out.len() - st.dict_cap).min(*st.flushed) & !15;
                    if keep_from > 0 {
                        out.copy_within(keep_from.., 0);
                        out.truncate(out.len() - keep_from);
                        *st.flushed -= keep_from;
                        base_abs = base_abs.wrapping_add(keep_from);
                        *st.out_base_abs = base_abs;
                        if target != usize::MAX {
                            target = target.saturating_sub(keep_from);
                        }
                        if hard_cap != usize::MAX {
                            hard_cap = hard_cap.saturating_sub(keep_from);
                        }
                    }
                }
            }
            // LZMA2's position counter resets with the dictionary, so the
            // state index is the offset since `dict_base`, not the absolute
            // output length.
            let pos_state = (base_abs + (out.len() - dict_base)) & pos_mask;

            if rc.bit(&mut self.is_match[self.machine.state][pos_state])? == 0 {
                // Literal
                let probs =
                    &mut self.literal[Self::lit_state(props, out, out.len(), dict_base, base_abs)];
                let mut symbol = 1usize;
                if self.machine.after_literal_context() {
                    while symbol < 0x100 {
                        let b = rc.bit(&mut probs[symbol])? as usize;
                        symbol = (symbol << 1) | b;
                    }
                } else {
                    let dist = self.machine.rep0 as usize;
                    let mb_pos =
                        out.len()
                            .checked_sub(dist + 1)
                            .ok_or(CompressError::InvalidFormat(
                                "LZMA rep distance out of range",
                            ))?;
                    if mb_pos < dict_base {
                        return Err(CompressError::InvalidFormat(
                            "LZMA rep distance before dictionary start",
                        ));
                    }
                    let mut match_byte = out[mb_pos] as usize;
                    let mut offset: usize = 0x100;
                    while symbol < 0x100 {
                        match_byte <<= 1;
                        let match_bit = match_byte & offset;
                        let b = rc.bit(&mut probs[offset + match_bit + symbol])? as usize;
                        symbol = (symbol << 1) | b;
                        offset &= !(match_bit ^ (b * 0x100));
                    }
                }
                out.push((symbol - 0x100) as u8);
                self.machine.after_literal();
                continue;
            }

            // Match or rep
            let len;
            if rc.bit(&mut self.is_rep[self.machine.state])? != 0 {
                // Rep match
                if rc.bit(&mut self.is_rep_g0[self.machine.state])? == 0 {
                    if rc.bit(&mut self.is_rep0_long[self.machine.state][pos_state])? == 0 {
                        // Short rep: copy 1 byte
                        self.machine.after_short_rep();
                        let dist = self.machine.rep0 as usize;
                        let src = out
                            .len()
                            .checked_sub(dist + 1)
                            .ok_or(CompressError::InvalidFormat("LZMA rep0 out of range"))?;
                        if src < dict_base {
                            return Err(CompressError::InvalidFormat(
                                "LZMA rep0 before dictionary start",
                            ));
                        }
                        let b = out[src];
                        out.push(b);
                        continue;
                    }
                } else {
                    let dist;
                    if rc.bit(&mut self.is_rep_g1[self.machine.state])? == 0 {
                        dist = self.machine.rep1;
                    } else if rc.bit(&mut self.is_rep_g2[self.machine.state])? == 0 {
                        dist = self.machine.rep2;
                        self.machine.rep2 = self.machine.rep1;
                    } else {
                        dist = self.machine.rep3;
                        self.machine.rep3 = self.machine.rep2;
                        self.machine.rep2 = self.machine.rep1;
                    }
                    self.machine.rep1 = self.machine.rep0;
                    self.machine.rep0 = dist;
                }
                len = self.rep_len.decode(rc, pos_state)? + MATCH_MIN_LEN;
                self.machine.after_rep();
            } else {
                // Simple match
                self.machine.push_rep(0);
                len = self.match_len.decode(rc, pos_state)? + MATCH_MIN_LEN;
                self.machine.after_match();

                let len_state = (len - MATCH_MIN_LEN).min(NUM_LEN_TO_POS_STATES - 1);
                let slot = rc.tree(&mut self.pos_slot[len_state][..], 6)? as usize;

                let mut dist;
                if slot < 4 {
                    dist = slot as u32;
                } else {
                    let num_direct = ((slot >> 1) - 1) as u32;
                    dist = (2 | (slot & 1) as u32) << num_direct;
                    if slot < END_POS_MODEL_INDEX {
                        let start = (dist - slot as u32) as usize;
                        dist += rc.tree_reverse(&mut self.pos_special[start..], num_direct)?;
                    } else {
                        dist += rc.direct(num_direct - ALIGN_BITS)? << ALIGN_BITS;
                        dist += rc.tree_reverse(&mut self.align[..], ALIGN_BITS)?;
                    }
                }

                if dist == u32::MAX {
                    // End-of-stream marker
                    return Ok(true);
                }
                self.machine.rep0 = dist;
            }

            // Copy match. LZMA distances are zero-based: the source is
            // `dist + 1` bytes back.
            let dist = self.machine.rep0 as usize;
            if dist + 1 > out.len() - dict_base {
                return Err(CompressError::InvalidFormat(
                    "LZMA match distance out of range",
                ));
            }
            if out.len() + len > target {
                if target != hard_cap {
                    return Err(CompressError::InvalidFormat("LZMA chunk size mismatch"));
                }
                let room = target - out.len();
                Self::copy_match(out, dist, room);
                return Ok(false);
            }
            Self::copy_match(out, dist, len);
        }
        Ok(false)
    }
}

struct LzmaStreamEmit<'a> {
    flushed: &'a mut usize,
    dict_cap: usize,
    out_base_abs: &'a mut usize,
    on_chunk: &'a mut dyn FnMut(&[u8]) -> bool,
}

pub struct LzmaDecoder;

impl LzmaDecoder {
    pub fn new() -> Self {
        Self
    }

    /// Decode a legacy `.lzma` (FORMAT_ALONE) stream: 1-byte props, 4-byte LE
    /// dictionary size, and 8-byte LE uncompressed size (`u64::MAX` = unknown).
    pub fn decode(&self, input: &[u8]) -> CompressResult<Vec<u8>> {
        self.decode_bounded(input, super::cap::UNLIMITED)
            .map(|b| b.bytes)
    }

    /// Decode a legacy `.lzma` stream bounded to `limit` emitted bytes.
    pub fn decode_bounded(&self, input: &[u8], limit: u64) -> CompressResult<Bounded> {
        if input.len() < 13 {
            return Err(CompressError::UnexpectedEof);
        }

        let props = LzmaProps::from_byte(input[0])?;
        let dict_size = u32::from_le_bytes([input[1], input[2], input[3], input[4]]);
        let size_raw = u64::from_le_bytes([
            input[5], input[6], input[7], input[8], input[9], input[10], input[11], input[12],
        ]);
        let unpack_size = if size_raw == u64::MAX {
            None
        } else {
            Some(size_raw)
        };

        // Empty payload is valid when the uncompressed size is zero.
        if unpack_size == Some(0) && input.len() == 13 {
            return Ok(Bounded::complete(Vec::new(), Some(0), limit));
        }
        if let Some(n) = unpack_size
            && n > limit
        {
            return Ok(Bounded::stopped(Vec::new(), Some(n), limit));
        }

        self.decode_raw_bounded(&input[13..], props, dict_size, unpack_size, limit)
    }

    /// Decode a raw LZMA1 stream (no header), as stored inside 7z archives.
    pub fn decode_raw(
        &self,
        input: &[u8],
        props: LzmaProps,
        dict_size: u32,
        unpack_size: Option<u64>,
    ) -> CompressResult<Vec<u8>> {
        self.decode_raw_bounded(input, props, dict_size, unpack_size, super::cap::UNLIMITED)
            .map(|b| b.bytes)
    }

    /// [`Self::decode_raw`] under a ceiling on the output.
    pub fn decode_raw_bounded(
        &self,
        input: &[u8],
        props: LzmaProps,
        dict_size: u32,
        unpack_size: Option<u64>,
        limit: u64,
    ) -> CompressResult<Bounded> {
        let mut rc = RangeReader::new(input)?;
        let mut core = LzmaEngine::new(props)?;
        let mut out: Vec<u8> =
            Vec::with_capacity(unpack_size.unwrap_or(0).min(limit).min(1 << 26) as usize);
        let mut cap = super::cap::OutputCap::new(limit);
        let mut counted = 0u64;

        let unpack = match unpack_size {
            Some(n) => n as usize,
            None => usize::MAX,
        };
        loop {
            let remaining = unpack.saturating_sub(out.len());
            if remaining == 0 {
                break;
            }
            // Known size targets `remaining` (7-Zip LZMA1 omits EOS markers); unknown size
            // targets `usize::MAX` until EOS so matches never straddle an artificial chunk boundary.
            let chunk = match unpack_size {
                Some(_) => remaining,
                None => usize::MAX,
            };
            let hard_cap = out
                .len()
                .saturating_add(cap.remaining().min(usize::MAX as u64) as usize);
            let ended = core.decode_chunk(&mut rc, &props, &mut out, chunk, 0, 0, hard_cap)?;
            let emitted = out.len() as u64;
            if emitted > counted {
                cap.take(emitted - counted);
                counted = emitted;
            }
            if ended || out.len() >= unpack {
                break;
            }
            if cap.capped() || emitted >= limit {
                return Ok(Bounded::stopped(out, unpack_size, limit));
            }
            if chunk == 0 {
                break;
            }
        }
        if let Some(n) = unpack_size
            && out.len() != n as usize
        {
            return Err(CompressError::UnexpectedEof);
        }
        let _ = dict_size;
        Ok(Bounded::complete(out, unpack_size, limit))
    }

    /// Decode a raw LZMA2 chunk stream (as used by xz and 7z).
    pub fn decode_lzma2(&self, input: &[u8], dict_size: u32) -> CompressResult<Vec<u8>> {
        self.decode_lzma2_bounded(input, dict_size, super::cap::UNLIMITED)
            .map(|b| b.bytes)
    }

    /// Decode a raw LZMA2 chunk stream bounded to `limit` emitted bytes.
    pub fn decode_lzma2_bounded(
        &self,
        mut input: &[u8],
        dict_size: u32,
        limit: u64,
    ) -> CompressResult<Bounded> {
        let mut out: Vec<u8> = Vec::new();
        let mut cap = super::cap::OutputCap::new(limit);
        let mut props: Option<LzmaProps> = None;
        let mut core: Option<LzmaEngine> = None;
        let mut need_dict_reset = true;
        let mut state_valid = false;
        // Dictionary reset (`0x01` or `>= 0xE0`) requires new properties (`>= 0xC0`) on the next LZMA chunk.
        let mut need_props = false;
        let mut dict_base = 0usize;

        loop {
            let Some(&control) = input.first() else {
                return Err(CompressError::UnexpectedEof);
            };
            input = &input[1..];

            if control == 0x00 {
                break;
            }

            if control >= 0xE0 || control == 0x01 {
                // Dictionary reset
                need_dict_reset = false;
                need_props = true;
                dict_base = out.len();
            } else if need_dict_reset {
                return Err(CompressError::InvalidFormat(
                    "LZMA2 stream missing dictionary reset",
                ));
            }

            if control >= 0x80 {
                // LZMA chunk: [control][uncompressed size (5 bits in the
                // control byte + 2 BE bytes)][packed size u16 BE], then the
                // payload, then the new properties byte when control >= 0xC0.
                if input.len() < 4 {
                    return Err(CompressError::UnexpectedEof);
                }
                let unpack = ((((control & 0x1F) as usize) << 16)
                    | u16::from_be_bytes([input[0], input[1]]) as usize)
                    + 1;
                let packed = u16::from_be_bytes([input[2], input[3]]) as usize + 1;
                input = &input[4..];

                if !cap.fits(unpack as u64) {
                    return Ok(Bounded::stopped(out, None, limit));
                }

                if need_props && control < 0xC0 {
                    return Err(CompressError::InvalidFormat(
                        "LZMA2 chunk after a dictionary reset must set new properties",
                    ));
                }
                if control >= 0xC0 {
                    // New properties byte follows the size fields
                    let Some(&b) = input.first() else {
                        return Err(CompressError::UnexpectedEof);
                    };
                    input = &input[1..];
                    let p = LzmaProps::from_byte(b)?;
                    props = Some(p);
                    core = Some(LzmaEngine::new(p)?);
                    state_valid = true;
                    need_props = false;
                } else if !state_valid {
                    // State must be reset after uncompressed chunks.
                    if control < 0xA0 {
                        return Err(CompressError::InvalidFormat(
                            "LZMA2 chunk missing state reset",
                        ));
                    }
                    let p = props.ok_or(CompressError::InvalidFormat(
                        "LZMA2 chunk without properties",
                    ))?;
                    core = Some(LzmaEngine::new(p)?);
                    state_valid = true;
                } else if control >= 0xA0 {
                    // State reset (keeps props)
                    if let Some(c) = core.as_mut() {
                        c.reset_state();
                    }
                }
                let c = core.as_mut().unwrap();

                if input.len() < packed {
                    return Err(CompressError::UnexpectedEof);
                }
                let chunk = &input[..packed];
                input = &input[packed..];

                let mut rc = RangeReader::new(chunk)?;
                let before = out.len() as u64;
                let hard_cap = out
                    .len()
                    .saturating_add(cap.remaining().min(usize::MAX as u64) as usize);
                c.decode_chunk(
                    &mut rc,
                    &props.unwrap(),
                    &mut out,
                    unpack,
                    dict_base,
                    0,
                    hard_cap,
                )?;
                let emitted = out.len() as u64;
                if emitted > before && !cap.take(emitted - before) {
                    return Ok(Bounded::stopped(out, None, limit));
                }
            } else if control <= 0x02 {
                // Uncompressed chunk (0x01 also resets the dictionary)
                if input.len() < 2 {
                    return Err(CompressError::UnexpectedEof);
                }
                let size = u16::from_be_bytes([input[0], input[1]]) as usize + 1;
                input = &input[2..];
                if input.len() < size {
                    return Err(CompressError::UnexpectedEof);
                }
                if !cap.take(size as u64) {
                    return Ok(Bounded::stopped(out, None, limit));
                }
                out.extend_from_slice(&input[..size]);
                input = &input[size..];
                state_valid = false;
            } else {
                return Err(CompressError::InvalidFormat("invalid LZMA2 control byte"));
            }
        }

        let _ = dict_size;
        Ok(Bounded::complete(out, None, limit))
    }

    /// Stream a legacy `.lzma` (FORMAT_ALONE) file through `on_chunk` using a
    /// sliding dictionary window capped near `dict_size`. Returns `true` when
    /// stopped early by `limit` or `on_chunk`.
    pub fn decode_stream<F: FnMut(&[u8]) -> bool>(
        &self,
        input: &[u8],
        limit: u64,
        mut on_chunk: F,
    ) -> CompressResult<bool> {
        if input.len() < 13 {
            return Err(CompressError::UnexpectedEof);
        }
        let props = LzmaProps::from_byte(input[0])?;
        let dict_size = u32::from_le_bytes([input[1], input[2], input[3], input[4]]);
        let size_raw = u64::from_le_bytes([
            input[5], input[6], input[7], input[8], input[9], input[10], input[11], input[12],
        ]);
        let unpack_size = if size_raw == u64::MAX {
            None
        } else {
            Some(size_raw)
        };
        if unpack_size == Some(0) && input.len() == 13 {
            return Ok(false);
        }
        if let Some(n) = unpack_size
            && n > limit
        {
            return Ok(true);
        }
        self.decode_raw_stream(
            &input[13..],
            props,
            dict_size,
            unpack_size,
            limit,
            &mut on_chunk,
        )
    }

    /// Stream a raw LZMA1 stream through `on_chunk` using a sliding window
    /// bounded by `dict_size`. Returns `true` when stopped early by `limit` or
    /// `on_chunk`.
    pub fn decode_raw_stream<F: FnMut(&[u8]) -> bool>(
        &self,
        input: &[u8],
        props: LzmaProps,
        dict_size: u32,
        unpack_size: Option<u64>,
        limit: u64,
        mut on_chunk: F,
    ) -> CompressResult<bool> {
        let mut rc = RangeReader::new(input)?;
        let mut core = LzmaEngine::new(props)?;
        let dict_cap = (dict_size as usize).clamp(4096, 128 << 20);
        let mut out: Vec<u8> = Vec::with_capacity(
            unpack_size
                .unwrap_or(0)
                .min(limit)
                .min((dict_cap + 65_536) as u64) as usize,
        );
        let mut cap = super::cap::OutputCap::new(limit);
        let mut flushed = 0usize;
        let mut base_abs = 0usize;
        let mut callback_stopped = false;
        let unpack = match unpack_size {
            Some(n) => n as usize,
            None => usize::MAX,
        };
        let chunk = match unpack_size {
            Some(_) => unpack,
            None => usize::MAX,
        };
        let hard_cap = cap.remaining().min(usize::MAX as u64) as usize;
        let mut stream_emit = |slice: &[u8]| {
            if !on_chunk(slice) {
                callback_stopped = true;
                return false;
            }
            true
        };
        let ended = core.decode_chunk_with(
            &mut rc,
            &props,
            &mut out,
            chunk,
            0,
            0,
            hard_cap,
            Some(LzmaStreamEmit {
                flushed: &mut flushed,
                dict_cap,
                out_base_abs: &mut base_abs,
                on_chunk: &mut stream_emit,
            }),
        )?;
        let total_emitted = (base_abs + out.len()) as u64;
        if callback_stopped {
            return Ok(true);
        }
        if out.len() > flushed && !on_chunk(&out[flushed..]) {
            return Ok(true);
        }
        let delta_total = total_emitted;
        cap.take(delta_total);
        if ended || total_emitted >= unpack as u64 {
            if let Some(n) = unpack_size
                && total_emitted != n
            {
                return Err(CompressError::UnexpectedEof);
            }
            return Ok(false);
        }
        if cap.capped() || total_emitted >= limit {
            return Ok(true);
        }
        if let Some(n) = unpack_size
            && total_emitted != n
        {
            return Err(CompressError::UnexpectedEof);
        }
        Ok(false)
    }

    /// Stream an LZMA2 chunk stream through `on_chunk` using a sliding
    /// dictionary window bounded by `dict_size`. Returns `true` when stopped
    /// early by `limit` or `on_chunk`.
    pub fn decode_lzma2_stream<F: FnMut(&[u8]) -> bool>(
        &self,
        mut input: &[u8],
        dict_size: u32,
        limit: u64,
        mut on_chunk: F,
    ) -> CompressResult<bool> {
        let dict_cap = (dict_size as usize).clamp(4096, 128 << 20);
        let mut out: Vec<u8> = Vec::new();
        let mut cap = super::cap::OutputCap::new(limit);
        let mut props: Option<LzmaProps> = None;
        let mut core: Option<LzmaEngine> = None;
        let mut need_dict_reset = true;
        let mut state_valid = false;
        let mut need_props = false;
        let mut base_abs = 0usize;

        loop {
            let Some(&control) = input.first() else {
                return Err(CompressError::UnexpectedEof);
            };
            input = &input[1..];

            if control == 0x00 {
                break;
            }

            if control >= 0xE0 || control == 0x01 {
                need_dict_reset = false;
                need_props = true;
                out.clear();
                base_abs = 0;
            } else if need_dict_reset {
                return Err(CompressError::InvalidFormat(
                    "LZMA2 stream missing dictionary reset",
                ));
            }

            let before = out.len();
            if control >= 0x80 {
                if input.len() < 4 {
                    return Err(CompressError::UnexpectedEof);
                }
                let unpack = ((((control & 0x1F) as usize) << 16)
                    | u16::from_be_bytes([input[0], input[1]]) as usize)
                    + 1;
                let packed = u16::from_be_bytes([input[2], input[3]]) as usize + 1;
                input = &input[4..];

                if !cap.fits(unpack as u64) {
                    return Ok(true);
                }
                if need_props && control < 0xC0 {
                    return Err(CompressError::InvalidFormat(
                        "LZMA2 chunk after a dictionary reset must set new properties",
                    ));
                }
                if control >= 0xC0 {
                    let Some(&b) = input.first() else {
                        return Err(CompressError::UnexpectedEof);
                    };
                    input = &input[1..];
                    let p = LzmaProps::from_byte(b)?;
                    props = Some(p);
                    core = Some(LzmaEngine::new(p)?);
                    state_valid = true;
                    need_props = false;
                } else if !state_valid {
                    if control < 0xA0 {
                        return Err(CompressError::InvalidFormat(
                            "LZMA2 chunk missing state reset",
                        ));
                    }
                    let p = props.ok_or(CompressError::InvalidFormat(
                        "LZMA2 chunk without properties",
                    ))?;
                    core = Some(LzmaEngine::new(p)?);
                    state_valid = true;
                } else if control >= 0xA0
                    && let Some(c) = core.as_mut()
                {
                    c.reset_state();
                }
                let c = core.as_mut().unwrap();
                if input.len() < packed {
                    return Err(CompressError::UnexpectedEof);
                }
                let chunk = &input[..packed];
                input = &input[packed..];

                let mut rc = RangeReader::new(chunk)?;
                let hard_cap = out
                    .len()
                    .saturating_add(cap.remaining().min(usize::MAX as u64) as usize);
                c.decode_chunk(
                    &mut rc,
                    &props.unwrap(),
                    &mut out,
                    unpack,
                    0,
                    base_abs,
                    hard_cap,
                )?;
                let delta = out.len() - before;
                if delta > 0 && !cap.take(delta as u64) {
                    if !on_chunk(&out[before..]) {
                        return Ok(true);
                    }
                    return Ok(true);
                }
            } else if control <= 0x02 {
                if input.len() < 2 {
                    return Err(CompressError::UnexpectedEof);
                }
                let size = u16::from_be_bytes([input[0], input[1]]) as usize + 1;
                input = &input[2..];
                if input.len() < size {
                    return Err(CompressError::UnexpectedEof);
                }
                if !cap.take(size as u64) {
                    return Ok(true);
                }
                out.extend_from_slice(&input[..size]);
                input = &input[size..];
                state_valid = false;
            } else {
                return Err(CompressError::InvalidFormat("invalid LZMA2 control byte"));
            }

            if out.len() > before && !on_chunk(&out[before..]) {
                return Ok(true);
            }
            if out.len() >= dict_cap + 256 * 1024 {
                let keep_from = (out.len() - dict_cap) & !15;
                if keep_from > 0 {
                    out.copy_within(keep_from.., 0);
                    out.truncate(out.len() - keep_from);
                    base_abs = base_abs.wrapping_add(keep_from);
                }
            }
        }

        Ok(false)
    }
}

impl Default for LzmaDecoder {
    fn default() -> Self {
        Self::new()
    }
}
#[cfg(all(test, feature = "lzma"))]
mod tests {
    use super::*;

    #[test]
    fn test_props_roundtrip() {
        let props = LzmaProps::default();
        assert_eq!(props, LzmaProps::from_byte(props.to_byte()).unwrap());
    }

    #[test]
    fn the_literal_table_is_one_row_per_context() {
        for props in [
            LzmaProps::default(),
            LzmaProps {
                lc: 0,
                lp: 0,
                pb: 0,
            },
            LzmaProps {
                lc: 8,
                lp: 4,
                pb: 0,
            },
        ] {
            let engine = LzmaEngine::new(props).expect("the properties are in range");
            assert_eq!(engine.literal.len(), 1usize << (props.lc + props.lp));
        }
    }

    #[test]
    fn a_header_with_the_worst_properties_byte_is_an_error_and_not_a_bomb() {
        let mut input = alloc::vec![44u8];
        input.extend_from_slice(&(1u32 << 16).to_le_bytes()); // the dictionary size
        input.extend_from_slice(&u64::MAX.to_le_bytes()); // the size: unknown
        input.extend_from_slice(&[0u8; 8]); // a truncated payload
        let err = LzmaDecoder::new()
            .decode(&input)
            .expect_err("the payload is truncated");
        assert!(
            matches!(
                err,
                CompressError::UnexpectedEof
                    | CompressError::CorruptedData(_)
                    | CompressError::InvalidFormat(_)
            ),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn properties_outside_the_specification_are_refused() {
        for props in [
            LzmaProps {
                lc: 9,
                lp: 0,
                pb: 0,
            },
            LzmaProps {
                lc: 0,
                lp: 5,
                pb: 0,
            },
            LzmaProps {
                lc: 0,
                lp: 0,
                pb: 5,
            },
        ] {
            assert!(
                matches!(LzmaEngine::new(props), Err(CompressError::InvalidFormat(_))),
                "the properties out of range were not refused"
            );
        }
    }

    /// Vectors produced by CPython's lzma module (liblzma), FORMAT_ALONE.
    #[test]
    fn test_liblzma_vectors_alone() {
        let decoder = LzmaDecoder::new();
        let cases: &[(&str, &[u8], &[u8])] = &[
            (
                "empty",
                include_bytes!("../../testdata/lzma_alone_empty.bin"),
                include_bytes!("../../testdata/lzma_alone_empty.expected"),
            ),
            (
                "rep_a",
                include_bytes!("../../testdata/lzma_alone_rep_a.bin"),
                include_bytes!("../../testdata/lzma_alone_rep_a.expected"),
            ),
            (
                "text",
                include_bytes!("../../testdata/lzma_alone_text.bin"),
                include_bytes!("../../testdata/lzma_alone_text.expected"),
            ),
            (
                "random",
                include_bytes!("../../testdata/lzma_alone_random.bin"),
                include_bytes!("../../testdata/lzma_alone_random.expected"),
            ),
            (
                "longrange",
                include_bytes!("../../testdata/lzma_alone_longrange.bin"),
                include_bytes!("../../testdata/lzma_alone_longrange.expected"),
            ),
            (
                "shortdist",
                include_bytes!("../../testdata/lzma_alone_shortdist.bin"),
                include_bytes!("../../testdata/lzma_alone_shortdist.expected"),
            ),
        ];
        for (name, compressed, expected) in cases {
            let out = decoder
                .decode(compressed)
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(&out, expected, "liblzma ALONE vector: {name}");
        }
    }

    #[test]
    fn test_liblzma_vectors_lzma2() {
        let decoder = LzmaDecoder::new();
        let cases: &[(&str, &[u8], &[u8])] = &[
            (
                "empty",
                include_bytes!("../../testdata/lzma2_empty.bin"),
                include_bytes!("../../testdata/lzma2_empty.expected"),
            ),
            (
                "rep_a",
                include_bytes!("../../testdata/lzma2_rep_a.bin"),
                include_bytes!("../../testdata/lzma2_rep_a.expected"),
            ),
            (
                "text",
                include_bytes!("../../testdata/lzma2_text.bin"),
                include_bytes!("../../testdata/lzma2_text.expected"),
            ),
            (
                "random",
                include_bytes!("../../testdata/lzma2_random.bin"),
                include_bytes!("../../testdata/lzma2_random.expected"),
            ),
            (
                "longrange",
                include_bytes!("../../testdata/lzma2_longrange.bin"),
                include_bytes!("../../testdata/lzma2_longrange.expected"),
            ),
            (
                "shortdist",
                include_bytes!("../../testdata/lzma2_shortdist.bin"),
                include_bytes!("../../testdata/lzma2_shortdist.expected"),
            ),
        ];
        for (name, compressed, expected) in cases {
            let out = decoder
                .decode_lzma2(compressed, 1 << 26)
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(&out, expected, "liblzma LZMA2 vector: {name}");
        }
    }

    #[test]
    fn lzma2_chunked_stream_vector() {
        const PHRASES: [&[u8]; 5] = [
            b"the quick brown fox jumps over the lazy dog. ",
            b"pack my box with five dozen liquor jugs. ",
            b"how vexingly quick daft zebras jump! ",
            b"sphinx of black quartz, judge my vow. ",
            b"the five boxing wizards jump quickly. ",
        ];
        let mut expected: Vec<u8> = Vec::with_capacity(3_000_000);
        let mut x: u32 = 12345;
        while expected.len() < 3_000_000 {
            x = x.wrapping_mul(1103515245).wrapping_add(12345);
            expected.extend_from_slice(PHRASES[(x >> 16) as usize % PHRASES.len()]);
        }
        expected.truncate(3_000_000);

        let out = LzmaDecoder::new()
            .decode_lzma2(include_bytes!("../../testdata/lzma2_chunked.bin"), 1 << 26)
            .expect("liblzma chunked LZMA2 stream");
        assert_eq!(out.len(), expected.len());
        assert_eq!(&out[..], &expected[..]);
    }

    #[test]
    fn alone_stream_over_sixteen_mib() {
        const PHRASES: [&[u8]; 5] = [
            b"the quick brown fox jumps over the lazy dog. ",
            b"pack my box with five dozen liquor jugs. ",
            b"how vexingly quick daft zebras jump! ",
            b"sphinx of black quartz, judge my vow. ",
            b"the five boxing wizards jump quickly. ",
        ];
        let mut expected: Vec<u8> = Vec::with_capacity(17_000_000);
        let mut x: u32 = 12345;
        while expected.len() < 17_000_000 {
            x = x.wrapping_mul(1103515245).wrapping_add(12345);
            expected.extend_from_slice(PHRASES[(x >> 16) as usize % PHRASES.len()]);
        }
        expected.truncate(17_000_000);

        let out = LzmaDecoder::new()
            .decode(include_bytes!("../../testdata/lzma_alone_over16m.lzma"))
            .expect("ALONE stream over 16 MiB");
        assert_eq!(out.len(), expected.len());
        assert_eq!(&out[..], &expected[..]);
    }

    #[test]
    fn decode_bounded_refuses_from_the_declared_size() {
        let mut compressed = include_bytes!("../../testdata/lzma_alone_rep_a.bin").to_vec();
        let expected = include_bytes!("../../testdata/lzma_alone_rep_a.expected");
        compressed[5..13].copy_from_slice(&(expected.len() as u64).to_le_bytes());

        let b = LzmaDecoder::new()
            .decode_bounded(&compressed, 1000)
            .expect("bounded");
        assert!(b.capped);
        assert_eq!(b.declared, Some(expected.len() as u64));
        assert!(
            b.bytes.is_empty(),
            "refused early means nothing was decoded"
        );

        let whole = LzmaDecoder::new()
            .decode_bounded(&compressed, expected.len() as u64)
            .expect("exact");
        assert!(!whole.capped);
        assert_eq!(whole.bytes, expected);
    }

    #[test]
    fn decode_bounded_stops_a_stream_that_declares_no_size() {
        let compressed = include_bytes!("../../testdata/lzma_alone_rep_a.bin");
        let expected = include_bytes!("../../testdata/lzma_alone_rep_a.expected");
        assert_eq!(
            u64::from_le_bytes(compressed[5..13].try_into().unwrap()),
            u64::MAX,
            "this vector is only the unknown-size case if liblzma left it unset"
        );
        let b = LzmaDecoder::new()
            .decode_bounded(compressed, 1000)
            .expect("bounded");
        assert!(
            b.capped,
            "a {} byte stream under a 1000 byte cap",
            expected.len()
        );
        assert_eq!(b.declared, None, "nothing was declared");
        assert_eq!(b.bytes, &expected[..1000], "not the real prefix");
    }

    #[test]
    fn decode_stream_and_lzma2_stream_match_buffered() {
        let compressed = include_bytes!("../../testdata/lzma_alone_longrange.bin");
        let expected = include_bytes!("../../testdata/lzma_alone_longrange.expected");
        let mut got = alloc::vec::Vec::new();
        let stopped = LzmaDecoder::new()
            .decode_stream(compressed, super::super::cap::UNLIMITED, |c| {
                got.extend_from_slice(c);
                true
            })
            .expect("lzma stream");
        assert!(!stopped);
        assert_eq!(got, expected);

        let c2 = include_bytes!("../../testdata/lzma2_longrange.bin");
        let e2 = include_bytes!("../../testdata/lzma2_longrange.expected");
        let mut got2 = alloc::vec::Vec::new();
        let s2 = LzmaDecoder::new()
            .decode_lzma2_stream(c2, 1 << 26, super::super::cap::UNLIMITED, |c| {
                got2.extend_from_slice(c);
                true
            })
            .expect("lzma2 stream");
        assert!(!s2);
        assert_eq!(got2, e2);
    }
}

#[cfg(all(test, feature = "lzma"))]
mod fuzz {
    use super::*;

    #[test]
    fn never_panics_on_arbitrary_bytes() {
        let corpus: alloc::vec::Vec<(&str, alloc::vec::Vec<u8>)> = alloc::vec![
            ("empty", alloc::vec![]),
            (
                "header_only",
                alloc::vec![
                    0x5D, 0, 0, 0, 1, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
                ]
            ),
            ("lzma2_end", alloc::vec![0x00]),
            ("lzma2_reset", alloc::vec![0x01, 0x00, 0x00, 0x41]),
        ];
        crate::fuzzkit::assert_never_panics(corpus, 2000, "lzma", |data| {
            let _ = LzmaDecoder::new().decode(data);
            let _ = LzmaDecoder::new().decode_bounded(data, 1 << 16);
            let props = LzmaProps::default();
            let _ = LzmaDecoder::new().decode_raw(data, props, 1 << 16, None);
            let _ = LzmaDecoder::new().decode_lzma2(data, 1 << 16);
            let _ = LzmaDecoder::new().decode_lzma2_bounded(data, 1 << 16, 1 << 12);
        });
    }
}
