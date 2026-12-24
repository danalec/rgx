// SPDX-License-Identifier: AGPL-3.0-only

//! CRAM 3.1 adaptive arithmetic range decoder (hts-specs CRAM codec spec §4: order-0/1, RLE, bit-pack, stripe, bzip2).

use alloc::vec;
use alloc::vec::Vec;

#[cfg(feature = "cram")]
use rgx_core::compress::bzip2::Bzip2Decoder;

/// Decompression output cap (32 MiB).
#[cfg(feature = "cram")]
const MAX_OUTPUT: usize = 32 << 20;

#[cfg(feature = "cram")]
mod flag {
    /// Order-1 entropy coding. Unset means order-0.
    pub const ORDER: u8 = 0x01;
    /// Reserved for a possible order-2 or order-3 codec.
    pub const RESERVED: u8 = 0x02;
    /// The data is compressed by an external codec, which is bzip2.
    pub const EXT: u8 = 0x04;
    /// The data is an interleaving of sub-streams.
    pub const STRIPE: u8 = 0x08;
    /// The frame does not carry the length of the uncompressed data.
    pub const NOSIZE: u8 = 0x10;
    /// The data is stored as it is.
    pub const CAT: u8 = 0x20;
    /// The literals are run-length coded.
    pub const RLE: u8 = 0x40;
    /// The data is bit-packed.
    pub const PACK: u8 = 0x80;
}

#[cfg(feature = "cram")]
const TOP: u32 = 1 << 24;

/// Model frequency ceiling (`2^16 - 17`) before halving.
#[cfg(feature = "cram")]
const MAX_FREQ: u32 = (1 << 16) - 17;

#[cfg(feature = "cram")]
const STEP: u16 = 16;

/// Run-length continuation symbol (`3`).
#[cfg(feature = "cram")]
const RUN_CONTINUE: u8 = 3;

#[cfg(feature = "cram")]
const RUN_MODELS: usize = 258;

#[cfg(feature = "cram")]
const RUN_CTX_FIRST: usize = 256;

#[cfg(feature = "cram")]
const RUN_CTX_NEXT: usize = 257;

/// Byte and `uint7` cursor shared with `cram_fqz`.
#[cfg(feature = "cram")]
pub(crate) struct Reader<'a> {
    data: &'a [u8],
    at: usize,
}

#[cfg(feature = "cram")]
impl<'a> Reader<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data, at: 0 }
    }

    pub(crate) fn byte(&mut self) -> Option<u8> {
        let b = *self.data.get(self.at)?;
        self.at += 1;
        Some(b)
    }

    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(n)?;
        let s = self.data.get(self.at..end)?;
        self.at = end;
        Some(s)
    }

    fn rest(&self) -> &'a [u8] {
        &self.data[self.at..]
    }

    /// Reads a big-endian base-128 `uint7` (MSB continuation bit, up to 5 bytes).
    pub(crate) fn uint7(&mut self) -> Option<u32> {
        let mut value = 0u64;
        for i in 0..5 {
            let b = self.byte()?;
            value = (value << 7) | u64::from(b & 0x7f);
            if b & 0x80 == 0 {
                return u32::try_from(value).ok();
            }
            if i == 4 {
                return None;
            }
        }
        None
    }
}

/// 32-bit wrapping range decoder shared with `cram_fqz`.
#[cfg(feature = "cram")]
pub(crate) struct RangeCoder<'a, 'b> {
    reader: &'b mut Reader<'a>,
    range: u32,
    code: u32,
}

#[cfg(feature = "cram")]
impl<'a, 'b> RangeCoder<'a, 'b> {
    pub(crate) fn new(reader: &'b mut Reader<'a>) -> Option<Self> {
        let mut code = 0u32;
        for _ in 0..5 {
            code = (code << 8) | u32::from(reader.byte()?);
        }
        Some(Self {
            reader,
            range: u32::MAX,
            code,
        })
    }

    pub(crate) fn get_freq(&mut self, total: u32) -> Option<u32> {
        if total == 0 || self.range < total {
            return None;
        }
        self.range /= total;
        Some(self.code / self.range)
    }

    pub(crate) fn decode(&mut self, cum: u32, freq: u32) -> Option<()> {
        self.code = self.code.wrapping_sub(cum.wrapping_mul(self.range));
        self.range = self.range.wrapping_mul(freq);
        while self.range < TOP {
            self.code = (self.code << 8) | u32::from(self.reader.byte()?);
            self.range <<= 8;
        }
        Some(())
    }
}

/// Adaptive symbol frequency model shared with `cram_fqz`.
#[cfg(feature = "cram")]
#[derive(Clone)]
pub(crate) struct Model {
    sym: Vec<u8>,
    freq: Vec<u16>,
    total: u32,
}

#[cfg(feature = "cram")]
impl Model {
    pub(crate) fn new(num_sym: usize) -> Self {
        let sym = (0..num_sym).map(|i| i as u8).collect();
        Self {
            sym,
            freq: vec![1u16; num_sym],
            total: num_sym as u32,
        }
    }

    pub(crate) fn decode(&mut self, rc: &mut RangeCoder<'_, '_>) -> Option<u8> {
        let freq = rc.get_freq(self.total)?;
        let mut x = 0usize;
        let mut acc = 0u32;
        while x < self.freq.len() {
            let f = u32::from(self.freq[x]);
            if acc + f > freq {
                break;
            }
            acc += f;
            x += 1;
        }
        if x >= self.freq.len() {
            return None;
        }
        rc.decode(acc, u32::from(self.freq[x]))?;
        self.freq[x] += STEP;
        self.total += u32::from(STEP);
        if self.total > MAX_FREQ {
            self.renormalise();
        }
        let sym = self.sym[x];
        if x > 0 && self.freq[x] > self.freq[x - 1] {
            self.freq.swap(x, x - 1);
            self.sym.swap(x, x - 1);
        }
        Some(sym)
    }

    fn renormalise(&mut self) {
        self.total = 0;
        for f in self.freq.iter_mut() {
            *f -= *f / 2;
            self.total += u32::from(*f);
        }
    }
}

/// Reads alphabet symbol count (0 encodes 256).
#[cfg(feature = "cram")]
fn read_num_sym(reader: &mut Reader<'_>) -> Option<usize> {
    let n = reader.byte()?;
    Some(if n == 0 { 256 } else { usize::from(n) })
}

#[cfg(feature = "cram")]
fn decode_order(reader: &mut Reader<'_>, len: usize, order1: bool) -> Option<Vec<u8>> {
    let num_sym = read_num_sym(reader)?;
    let mut lit = Model::new(num_sym);
    let mut contexts = if order1 {
        Some(vec![Model::new(num_sym); num_sym])
    } else {
        None
    };
    let mut rc = RangeCoder::new(reader)?;
    let mut out = vec![0u8; len];
    let mut last = 0u8;
    for byte in out.iter_mut() {
        let sym = match contexts.as_mut() {
            Some(models) => models[usize::from(last)].decode(&mut rc)?,
            None => lit.decode(&mut rc)?,
        };
        *byte = sym;
        last = sym;
    }
    Some(out)
}

/// Decodes an RLE arithmetic stream (§4.3; literal run contexts 0..255, continuations 256 and 257).
#[cfg(feature = "cram")]
fn decode_rle(reader: &mut Reader<'_>, len: usize, order1: bool) -> Option<Vec<u8>> {
    let num_sym = read_num_sym(reader)?;
    let mut lit = Model::new(num_sym);
    let mut contexts = if order1 {
        Some(vec![Model::new(num_sym); num_sym])
    } else {
        None
    };
    let mut runs: Vec<Model> = (0..RUN_MODELS).map(|_| Model::new(4)).collect();
    let mut rc = RangeCoder::new(reader)?;
    let mut out = vec![0u8; len];
    let mut i = 0usize;
    let mut last = 0u8;
    while i < len {
        let sym = match contexts.as_mut() {
            Some(models) => models[usize::from(last)].decode(&mut rc)?,
            None => lit.decode(&mut rc)?,
        };
        out[i] = sym;
        let mut ctx = usize::from(sym);
        let mut part = runs[ctx].decode(&mut rc)?;
        let mut run = usize::from(part);
        while part == RUN_CONTINUE {
            let next = if ctx == usize::from(sym) {
                RUN_CTX_FIRST
            } else {
                RUN_CTX_NEXT
            };
            part = runs[next].decode(&mut rc)?;
            ctx = next;
            run = run.saturating_add(usize::from(part));
        }
        if run.saturating_add(1) > len - i {
            return None;
        }
        out[i + 1..i + 1 + run].fill(sym);
        i += run + 1;
        last = sym;
    }
    Some(out)
}

/// Bit-packing symbol map (§3.5).
#[cfg(feature = "cram")]
struct PackMeta {
    map: Vec<u8>,
    bits: u8,
}

#[cfg(feature = "cram")]
impl PackMeta {
    fn read(reader: &mut Reader<'_>) -> Option<Self> {
        let nsym = reader.byte()?;
        if nsym == 0 || nsym > 16 {
            return None;
        }
        let mut map = Vec::with_capacity(usize::from(nsym));
        for _ in 0..nsym {
            map.push(reader.byte()?);
        }
        let bits = match nsym {
            1 => 0,
            2 => 1,
            3..=4 => 2,
            _ => 4,
        };
        Some(Self { map, bits })
    }
}

#[cfg(feature = "cram")]
fn unpack(data: &[u8], len: usize, meta: &PackMeta) -> Option<Vec<u8>> {
    let mut out = vec![0u8; len];
    if meta.bits == 0 {
        out.fill(*meta.map.first()?);
        return Some(out);
    }
    let mask = (1u8 << meta.bits) - 1;
    let per_byte = 8 / usize::from(meta.bits);
    let mut value = 0u8;
    for (at, byte) in out.iter_mut().enumerate() {
        if at.is_multiple_of(per_byte) {
            value = *data.get(at / per_byte)?;
        }
        *byte = *meta.map.get(usize::from(value & mask))?;
        value >>= meta.bits;
    }
    Some(out)
}

#[cfg(feature = "cram")]
fn decode_ext(data: &[u8], len: usize) -> Option<Vec<u8>> {
    let mut decoder = Bzip2Decoder::new();
    let bounded = decoder.decode_bounded(data, len as u64).ok()?;
    if bounded.capped || bounded.bytes.len() != len {
        return None;
    }
    Some(bounded.bytes)
}

/// Decodes an interleaved striped frame (§4.4).
#[cfg(feature = "cram")]
fn decode_stripe(
    reader: &mut Reader<'_>,
    known_len: Option<usize>,
    depth: usize,
) -> Option<Vec<u8>> {
    // Bound stripe nesting depth against crafted recursive frames.
    if depth > 8 {
        return None;
    }
    let len = reader.uint7()? as usize;
    if let Some(want) = known_len
        && want != len
    {
        return None;
    }
    if len > MAX_OUTPUT {
        return None;
    }
    let n = reader.byte()? as usize;
    if n == 0 {
        return None;
    }
    let mut clens = Vec::with_capacity(n);
    for _ in 0..n {
        let c = reader.uint7()? as usize;
        if c == 0 {
            return None;
        }
        clens.push(c);
    }
    let mut streams = Vec::with_capacity(n);
    for &clen in &clens {
        let bytes = reader.bytes(clen)?;
        let ulen = len / n + usize::from(len % n > streams.len());
        let mut sub = Reader::new(bytes);
        streams.push(decode_frame(&mut sub, Some(ulen), depth + 1)?);
    }
    let mut out = vec![0u8; len];
    for (j, stream) in streams.iter().enumerate() {
        for (i, byte) in stream.iter().enumerate() {
            let slot = out.get_mut(i * n + j)?;
            *slot = *byte;
        }
    }
    Some(out)
}

#[cfg(feature = "cram")]
fn decode_frame(
    reader: &mut Reader<'_>,
    known_len: Option<usize>,
    depth: usize,
) -> Option<Vec<u8>> {
    let flags = reader.byte()?;
    if flags & flag::RESERVED != 0 {
        return None;
    }
    if flags & flag::STRIPE != 0 {
        return decode_stripe(reader, known_len, depth);
    }
    let len = if flags & flag::NOSIZE != 0 {
        known_len?
    } else {
        let len = reader.uint7()? as usize;
        if let Some(want) = known_len
            && want != len
        {
            return None;
        }
        len
    };
    if len > MAX_OUTPUT {
        return None;
    }
    let pack = if flags & flag::PACK != 0 {
        let meta = PackMeta::read(reader)?;
        let packed = reader.uint7()? as usize;
        if packed > MAX_OUTPUT {
            return None;
        }
        Some((meta, packed))
    } else {
        None
    };
    let data_len = match &pack {
        Some((_, packed)) => *packed,
        None => len,
    };
    let data = if flags & flag::CAT != 0 {
        reader.bytes(data_len)?.to_vec()
    } else if flags & flag::EXT != 0 {
        decode_ext(reader.rest(), data_len)?
    } else if flags & flag::RLE != 0 {
        decode_rle(reader, data_len, flags & flag::ORDER != 0)?
    } else {
        decode_order(reader, data_len, flags & flag::ORDER != 0)?
    };
    match pack {
        Some((meta, _)) => unpack(&data, len, &meta),
        None => Some(data),
    }
}

/// Decodes a CRAM 3.1 adaptive arithmetic block.
#[cfg(feature = "cram")]
pub(crate) fn decode(block: &[u8]) -> Option<Vec<u8>> {
    let mut reader = Reader::new(block);
    decode_frame(&mut reader, None, 0)
}

#[cfg(all(test, feature = "cram"))]
pub(crate) const ORDER0: &[u8] = &[
    0x00, 0x2d, 0x73, 0x00, 0xd9, 0xe2, 0x74, 0x43, 0x14, 0xfb, 0x9a, 0x2f, 0xa5, 0x1e, 0x10, 0x8c,
    0xeb, 0xd8, 0x9c, 0xfa, 0x3b, 0xed, 0x5f, 0xbe, 0x3a,
];

#[cfg(all(test, feature = "cram"))]
mod tests {
    use super::*;

    #[cfg(all(test, feature = "cram"))]
    const ORDER1: &[u8] = &[
        0x01, 0x2d, 0x73, 0x00, 0xd9, 0xd8, 0xc6, 0x3b, 0x98, 0x81, 0xbe, 0xd6, 0x63, 0x9c, 0x4d,
        0x42, 0x11, 0xa9, 0x73, 0x5e, 0x4d, 0x1e, 0x51, 0xe1, 0x6f, 0x00,
    ];

    #[cfg(all(test, feature = "cram"))]
    const CAT: &[u8] = &[
        0x20, 0x0b, 0x61, 0x62, 0x72, 0x61, 0x63, 0x61, 0x64, 0x61, 0x62, 0x72, 0x61,
    ];

    #[cfg(all(test, feature = "cram"))]
    const RLE0: &[u8] = &[
        0x40, 0x2d, 0x73, 0x00, 0xd8, 0x6a, 0x71, 0x16, 0x4e, 0x17, 0xd8, 0xa4, 0x7b, 0x2e, 0xb7,
        0xfb, 0x6d, 0xc5, 0x24, 0xef, 0xe8, 0x03, 0x52, 0xa4, 0xfa, 0x55, 0x22, 0xb0,
    ];

    #[cfg(all(test, feature = "cram"))]
    const RLE1: &[u8] = &[
        0x41, 0x2d, 0x73, 0x00, 0xd8, 0x67, 0xe8, 0x1d, 0x0e, 0x19, 0x2a, 0x5f, 0xbb, 0xc3, 0x42,
        0x10, 0xd1, 0xa4, 0x78, 0x9b, 0xd2, 0x2d, 0x89, 0x86, 0xfb, 0x13, 0xf2,
    ];

    #[cfg(all(test, feature = "cram"))]
    const RLE_SPEC: &[u8] = &[
        0x40, 0x0c, 0x45, 0x00, 0xf2, 0x0f, 0x44, 0x9c, 0x5d, 0x10, 0x5b, 0x6c, 0x00,
    ];

    #[cfg(all(test, feature = "cram"))]
    const RLE_RUNS: &[u8] = &[
        0x40, 0x82, 0x4c, 0x7b, 0x00, 0x89, 0x59, 0xab, 0x3c, 0xe1, 0x9d, 0xbb, 0x2d, 0xc7, 0x7a,
        0x11, 0xf4, 0x70, 0x68, 0xb3, 0x0f, 0x00,
    ];

    #[cfg(all(test, feature = "cram"))]
    const STRIPE4: &[u8] = &[
        0x08, 0x2d, 0x04, 0x0d, 0x0c, 0x0e, 0x0e, 0x70, 0x61, 0x63, 0x62, 0x62, 0x61, 0x72, 0x72,
        0x64, 0x61, 0x61, 0x61, 0x64, 0x30, 0x62, 0x61, 0x72, 0x72, 0x64, 0x61, 0x61, 0x61, 0x61,
        0x63, 0x62, 0xb0, 0x05, 0x61, 0x62, 0x63, 0x64, 0x72, 0x06, 0x34, 0x00, 0x00, 0x12, 0x01,
        0x04, 0xb0, 0x05, 0x61, 0x62, 0x63, 0x64, 0x72, 0x06, 0x00, 0x20, 0x11, 0x40, 0x34, 0x00,
    ];

    #[cfg(all(test, feature = "cram"))]
    const STRIPE3: &[u8] = &[
        0x08, 0x2d, 0x03, 0x0f, 0x0f, 0x10, 0x10, 0x73, 0x00, 0xd9, 0xd2, 0xb8, 0x26, 0xec, 0x2a,
        0xd5, 0x76, 0x8b, 0x6f, 0xe3, 0x00, 0x10, 0x73, 0x00, 0xdc, 0x20, 0x3e, 0xdf, 0x5e, 0x92,
        0x9d, 0xb7, 0xc7, 0xe4, 0xb9, 0x00, 0xb0, 0x05, 0x61, 0x62, 0x63, 0x64, 0x72, 0x08, 0x04,
        0x01, 0x30, 0x14, 0x02, 0x40, 0x10, 0x03,
    ];

    #[cfg(all(test, feature = "cram"))]
    const PACK: &[u8] = &[
        0x80, 0x81, 0x20, 0x04, 0x00, 0x01, 0x02, 0x03, 0x28, 0xe5, 0x00, 0xff, 0xfe, 0xa3, 0xfb,
        0x25, 0xdd, 0xf9, 0x8d, 0x39, 0x59,
    ];

    #[cfg(all(test, feature = "cram"))]
    const PACK_CAT: &[u8] = &[
        0xa0, 0x0b, 0x05, 0x61, 0x62, 0x63, 0x64, 0x72, 0x06, 0x10, 0x04, 0x02, 0x03, 0x41, 0x00,
    ];

    fn abracadabra45() -> Vec<u8> {
        b"abracadabraabracadabraabracadabraabracadabrad".to_vec()
    }

    fn long_runs() -> Vec<u8> {
        let mut out = vec![b'A'; 300];
        out.extend_from_slice(&[b'B'; 17]);
        out.extend_from_slice(b"CCCC");
        out.extend_from_slice(&[b'z'; 5]);
        out.extend_from_slice(b"ABABAB");
        out
    }

    #[test]
    fn the_order0_frame_of_the_reference_implementation_decodes() {
        assert_eq!(
            decode(ORDER0).as_deref(),
            Some(abracadabra45().as_slice()),
            "the order-0 frame is not decoded"
        );
    }

    #[test]
    fn the_order1_frame_of_the_reference_implementation_decodes() {
        assert_eq!(
            decode(ORDER1).as_deref(),
            Some(abracadabra45().as_slice()),
            "the order-1 frame is not decoded"
        );
    }

    #[test]
    fn the_stored_frame_of_the_reference_implementation_decodes() {
        assert_eq!(
            decode(CAT).as_deref(),
            Some(&b"abracadabra"[..]),
            "the stored frame is not decoded"
        );
    }

    #[test]
    fn the_run_length_frames_of_the_reference_implementation_decode() {
        assert_eq!(
            decode(RLE0).as_deref(),
            Some(abracadabra45().as_slice()),
            "the order-0 run-length frame is not decoded"
        );
        assert_eq!(
            decode(RLE1).as_deref(),
            Some(abracadabra45().as_slice()),
            "the order-1 run-length frame is not decoded"
        );
    }

    #[test]
    fn the_run_length_frame_of_the_specification_example_decodes() {
        assert_eq!(
            decode(RLE_SPEC).as_deref(),
            Some(&b"ABBCCCCDDDDD"[..]),
            "the run-length frame of the example is not decoded"
        );
    }

    #[test]
    fn the_run_length_frame_of_a_long_run_decodes() {
        assert_eq!(
            decode(RLE_RUNS).as_deref(),
            Some(long_runs().as_slice()),
            "the run-length frame of the long run is not decoded"
        );
    }

    #[test]
    fn the_interleaved_frames_of_the_reference_implementation_decode() {
        assert_eq!(
            decode(STRIPE4).as_deref(),
            Some(abracadabra45().as_slice()),
            "the frame of four sub-streams is not decoded"
        );
        assert_eq!(
            decode(STRIPE3).as_deref(),
            Some(abracadabra45().as_slice()),
            "the frame of three sub-streams is not decoded"
        );
    }

    #[test]
    fn the_bit_packed_frames_of_the_reference_implementation_decode() {
        let mut want = Vec::new();
        for _ in 0..40 {
            want.extend_from_slice(&[0, 1, 2, 3]);
        }
        assert_eq!(
            decode(PACK).as_deref(),
            Some(want.as_slice()),
            "the bit-packed frame is not decoded"
        );
        assert_eq!(
            decode(PACK_CAT).as_deref(),
            Some(&b"abracadabra"[..]),
            "the bit-packed frame that is stored is not decoded"
        );
    }

    #[test]
    fn a_frame_that_is_not_one_this_reader_can_decode_is_refused() {
        let mut frame = ORDER0.to_vec();
        frame[0] = 0x02;
        assert!(decode(&frame).is_none(), "the reserved bit was not refused");

        let mut frame = ORDER0.to_vec();
        frame[0] = 0x10;
        assert!(
            decode(&frame).is_none(),
            "the frame without a length was not refused"
        );

        let frame = &ORDER0[..ORDER0.len() - 4];
        assert!(decode(frame).is_none(), "the short frame was not refused");

        let mut frame = ORDER0.to_vec();
        frame[1] = 0x2e;
        assert!(decode(&frame).is_none(), "the wrong length was not refused");

        let mut frame = ORDER0.to_vec();
        frame[2] = 0x00;
        assert!(
            decode(&frame).is_none(),
            "the wrong alphabet was not refused"
        );

        assert!(decode(&[]).is_none(), "the empty frame was not refused");
        assert!(decode(&[0x00]).is_none(), "the stub was not refused");
    }

    #[test]
    fn a_bit_packed_frame_that_cannot_be_packed_is_refused() {
        let mut frame = PACK.to_vec();
        frame[3] = 0x00;
        assert!(
            decode(&frame).is_none(),
            "the frame with no distinct symbol was not refused"
        );

        let mut frame = PACK.to_vec();
        frame[3] = 0x11;
        assert!(
            decode(&frame).is_none(),
            "the frame with seventeen symbols was not refused"
        );
    }

    #[test]
    fn an_interleaved_frame_that_does_not_hold_its_streams_is_refused() {
        let mut frame = STRIPE4.to_vec();
        frame[2] = 0x00;
        assert!(
            decode(&frame).is_none(),
            "the frame with no sub-streams was not refused"
        );

        let mut frame = STRIPE4.to_vec();
        frame[3] = 0x00;
        assert!(
            decode(&frame).is_none(),
            "the frame with an empty sub-stream was not refused"
        );
    }

    #[test]
    fn a_frame_that_cannot_be_decoded_does_not_make_the_reader_panic() {
        for len in 0..64usize {
            let bytes = pseudo_random(len);
            let _ = decode(&bytes);
        }
        let frames: [&[u8]; 11] = [
            ORDER0, ORDER1, CAT, RLE0, RLE1, RLE_SPEC, RLE_RUNS, STRIPE4, STRIPE3, PACK, PACK_CAT,
        ];
        for frame in frames {
            for at in 0..frame.len() {
                for value in [0x00u8, 0x01, 0x7f, 0x80, 0xff] {
                    let mut mutated = frame.to_vec();
                    mutated[at] = value;
                    let _ = decode(&mutated);
                }
            }
        }
    }

    fn pseudo_random(count: usize) -> Vec<u8> {
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            out.push((state & 0xff) as u8);
        }
        out
    }
}
