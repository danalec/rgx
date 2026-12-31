// SPDX-License-Identifier: AGPL-3.0-only

//! CRAM 3.1 FQZComp v5 quality-score decoder (hts-specs CRAM codec spec §6).

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use crate::cram_arith::{Model, RangeCoder, Reader};

const VERSION: u8 = 5;

const CTX_SIZE: usize = 1 << 16;

/// Decompression output cap (32 MiB).
const MAX_OUTPUT: usize = 32 << 20;

#[cfg(feature = "cram")]
mod gflag {
    /// The frame carries more than one parameter block.
    pub const MULTI_PARAM: u8 = 0x01;
    /// The frame carries the table that maps a selector to a parameter block.
    pub const HAVE_STAB: u8 = 0x02;
    /// The frame says, per record, whether the qualities are stored reversed.
    pub const DO_REV: u8 = 0x04;
}

#[cfg(feature = "cram")]
mod pflag {
    /// The record may be a copy of the one before it.
    pub const DO_DEDUP: u8 = 0x02;
    /// Every record of this block has the same length.
    pub const DO_LEN: u8 = 0x04;
    /// The record is chosen by the selector.
    pub const DO_SEL: u8 = 0x08;
    /// The block carries the map from the model's symbols to the qualities.
    pub const HAVE_QMAP: u8 = 0x10;
    /// The block carries the table of the position context.
    pub const HAVE_PTAB: u8 = 0x20;
    /// The block carries the table of the delta context.
    pub const HAVE_DTAB: u8 = 0x40;
    /// The block carries the table of the quality context.
    pub const HAVE_QTAB: u8 = 0x80;
}

/// Per-subblock FQZComp context parameters and lookup tables.
#[cfg(feature = "cram")]
struct Param {
    context: u16,
    pflags: u8,
    max_sym: u8,
    qmask: u32,
    qshift: u8,
    qloc: u8,
    sloc: u8,
    ploc: u8,
    dloc: u8,
    qmap: [u8; 256],
    qtab: [u8; 256],
    ptab: [u16; 1024],
    dtab: [u16; 256],
}

#[cfg(feature = "cram")]
type Bucket = Box<[Option<Box<Model>>; 256]>;

/// Two-level sparse table of 65,536 16-bit quality context models.
#[cfg(feature = "cram")]
struct Quality {
    buckets: Vec<Option<Bucket>>,
    num_sym: usize,
}

#[cfg(feature = "cram")]
impl Quality {
    fn new(num_sym: usize) -> Self {
        Self {
            buckets: Vec::new(),
            num_sym,
        }
    }

    fn model(&mut self, ctx: usize) -> &mut Model {
        let num_sym = self.num_sym;
        let high = ctx >> 8;
        let low = ctx & 0xff;
        if self.buckets.len() <= high {
            self.buckets.resize_with(high + 1, || None);
        }
        let bucket =
            self.buckets[high].get_or_insert_with(|| Box::new(core::array::from_fn(|_| None)));
        bucket[low]
            .get_or_insert_with(|| Box::new(Model::new(num_sym)))
            .as_mut()
    }
}

#[cfg(feature = "cram")]
fn read_param(reader: &mut Reader<'_>) -> Option<Param> {
    let context = u16::from(reader.byte()?) | (u16::from(reader.byte()?) << 8);
    let pflags = reader.byte()?;
    let max_sym = reader.byte()?;

    let q = reader.byte()?;
    let qbits = q >> 4;
    let qshift = q & 0x0f;
    let q = reader.byte()?;
    let qloc = q >> 4;
    let sloc = q & 0x0f;
    let q = reader.byte()?;
    let ploc = q >> 4;
    let dloc = q & 0x0f;

    let mut qmap = [0u8; 256];
    let mut qtab = [0u8; 256];
    let mut ptab = [0u16; 1024];
    let mut dtab = [0u16; 256];

    if pflags & pflag::HAVE_QMAP != 0 {
        for map in qmap.iter_mut().take(usize::from(max_sym)) {
            *map = reader.byte()?;
        }
    } else {
        for (value, map) in qmap.iter_mut().enumerate() {
            *map = value as u8;
        }
    }

    if qbits != 0 {
        if pflags & pflag::HAVE_QTAB != 0 {
            let table = read_array(reader, 256)?;
            for (value, tab) in qtab.iter_mut().enumerate() {
                *tab = table[value] as u8;
            }
        } else {
            for (value, tab) in qtab.iter_mut().enumerate() {
                *tab = value as u8;
            }
        }
    } else {
        for (value, tab) in qtab.iter_mut().enumerate() {
            *tab = value as u8;
        }
    }

    if pflags & pflag::HAVE_PTAB != 0 {
        let table = read_array(reader, 1024)?;
        ptab.copy_from_slice(&table);
    }

    if pflags & pflag::HAVE_DTAB != 0 {
        let table = read_array(reader, 256)?;
        dtab.copy_from_slice(&table);
    }

    Some(Param {
        context,
        pflags,
        max_sym,
        qmask: (1u32 << qbits) - 1,
        qshift,
        qloc,
        sloc,
        ploc,
        dloc,
        qmap,
        qtab,
        ptab,
        dtab,
    })
}

/// Decodes a two-level RLE sub-context lookup table.
#[cfg(feature = "cram")]
fn read_array(reader: &mut Reader<'_>, size: usize) -> Option<Vec<u16>> {
    let size = size.min(1024);

    let mut runs = [0u8; 1024];
    let mut count = 0usize;
    let mut total = 0usize;
    let mut last: i32 = -1;
    loop {
        if total >= size {
            break;
        }
        let run = i32::from(reader.byte()?);
        runs[count] = run as u8;
        count += 1;
        total += run as usize;
        if run == last {
            let copies = usize::from(reader.byte()?);
            total += run as usize * copies;
            let mut copies = copies;
            while copies > 0 && total <= size && count < 1024 {
                runs[count] = run as u8;
                count += 1;
                copies -= 1;
            }
        }
        if count >= 1024 {
            return None;
        }
        last = run;
    }

    let mut table = vec![0u16; size];
    let mut at = 0usize;
    let mut part = 0usize;
    let mut value = 0usize;
    while at < size {
        if part >= count {
            return None;
        }
        let mut run = 0usize;
        loop {
            let piece = usize::from(runs[part]);
            part += 1;
            run += piece;
            if piece != 255 || part >= count {
                break;
            }
        }
        if runs[part - 1] == 255 {
            return None;
        }
        while run > 0 && at < size {
            table[at] = value as u16;
            at += 1;
            run -= 1;
        }
        value += 1;
    }

    Some(table)
}

/// Decodes a CRAM 3.1 FQZComp quality block.
#[cfg(feature = "cram")]
pub(crate) fn decode(block: &[u8]) -> Option<Vec<u8>> {
    let mut reader = Reader::new(block);

    let total = usize::try_from(reader.uint7()?).ok()?;
    if total > MAX_OUTPUT {
        return None;
    }

    let version = reader.byte()?;
    if version != VERSION {
        return None;
    }
    let gflags = reader.byte()?;
    let nparam = if gflags & gflag::MULTI_PARAM != 0 {
        usize::from(reader.byte()?)
    } else {
        1
    };
    if nparam == 0 {
        return None;
    }
    let mut max_sel = if nparam > 1 { nparam } else { 0 };
    let mut stab = [0u16; 256];
    if gflags & gflag::HAVE_STAB != 0 {
        max_sel = usize::from(reader.byte()?);
        let table = read_array(&mut reader, 256)?;
        stab.copy_from_slice(&table);
    }

    let mut params = Vec::with_capacity(nparam);
    let mut max_sym = 0usize;
    for _ in 0..nparam {
        let param = read_param(&mut reader)?;
        if param.pflags & pflag::DO_SEL != 0 && max_sel == 0 {
            return None;
        }
        max_sym = max_sym.max(usize::from(param.max_sym));
        params.push(param);
    }

    let mut quality = Quality::new(max_sym + 1);
    let mut lengths = [
        Model::new(256),
        Model::new(256),
        Model::new(256),
        Model::new(256),
    ];
    let mut dup = Model::new(2);
    let mut rev = Model::new(2);
    let mut selectors = if max_sel > 0 {
        Some(Model::new(max_sel + 1))
    } else {
        None
    };

    let mut coder = RangeCoder::new(&mut reader)?;
    let mut out = vec![0u8; total];
    let mut at = 0usize;

    let mut first = true;
    let mut last_len = 0u32;
    let mut param = 0usize;
    let mut selector = 0u8;

    let mut remaining = 0u32;
    let mut delta = 0u32;
    let mut previous = 0u8;
    let mut qctx = 0u32;
    let mut ctx = 0usize;

    let mut reversed: Vec<bool> = Vec::new();
    let mut record_len: Vec<u32> = Vec::new();

    while at < total {
        if remaining == 0 {
            let before = &params[param];
            let sel = if before.pflags & pflag::DO_SEL != 0 {
                selectors.as_mut()?.decode(&mut coder)?
            } else {
                0
            };
            selector = sel;

            let index = if gflags & gflag::HAVE_STAB != 0 {
                usize::from(stab[usize::from(sel).min(255)])
            } else {
                usize::from(sel)
            };
            if index >= nparam {
                return None;
            }
            param = index;
            let block = &params[param];

            let len = if block.pflags & pflag::DO_LEN == 0 || first {
                let len = u32::from(lengths[0].decode(&mut coder)?)
                    | (u32::from(lengths[1].decode(&mut coder)?) << 8)
                    | (u32::from(lengths[2].decode(&mut coder)?) << 16)
                    | (u32::from(lengths[3].decode(&mut coder)?) << 24);
                first = false;
                last_len = len;
                len
            } else {
                last_len
            };
            if len == 0 || len as usize > total - at {
                return None;
            }

            if gflags & gflag::DO_REV != 0 {
                reversed.push(rev.decode(&mut coder)? != 0);
                record_len.push(len);
            }

            if block.pflags & pflag::DO_DEDUP != 0 && dup.decode(&mut coder)? != 0 {
                let len = len as usize;
                if len > at {
                    return None;
                }
                out.copy_within(at - len..at, at);
                at += len;
                continue;
            }

            remaining = len;
            delta = 0;
            previous = 0;
            qctx = 0;
            ctx = usize::from(block.context);
        }

        let block = &params[param];
        let q = quality.model(ctx).decode(&mut coder)?;

        let mut next = u32::from(block.context);
        qctx = qctx
            .wrapping_shl(u32::from(block.qshift))
            .wrapping_add(u32::from(block.qtab[usize::from(q)]));
        next = next.wrapping_add((qctx & block.qmask).wrapping_shl(u32::from(block.qloc)));
        next = next.wrapping_add(u32::from(block.ptab[remaining.min(1023) as usize]) << block.ploc);
        next = next.wrapping_add(u32::from(block.dtab[delta.min(255) as usize]) << block.dloc);
        next = next.wrapping_add(u32::from(selector) << block.sloc);
        delta += u32::from(previous != q);
        previous = q;
        remaining -= 1;
        ctx = (next & (CTX_SIZE as u32 - 1)) as usize;

        let value = if block.pflags & pflag::HAVE_QMAP != 0 {
            let symbol = usize::from(q);
            if symbol >= usize::from(block.max_sym) {
                return None;
            }
            block.qmap[symbol]
        } else {
            q
        };
        out[at] = value;
        at += 1;
    }

    if gflags & gflag::DO_REV != 0 {
        let mut start = 0usize;
        for (rec, flag) in reversed.iter().enumerate() {
            let len = record_len[rec] as usize;
            if *flag {
                out[start..start + len].reverse();
            }
            start += len;
        }
    }

    Some(out)
}

#[cfg(all(test, feature = "cram"))]
pub(crate) const SPECIFICATION: &[u8] = &[
    0x14, 0x05, 0x02, 0x03, 0xff, 0x01, 0x00, 0x00, 0x7e, 0x01, 0x22, 0x0d, 0xaf, 0x49, 0x20, 0x20,
    0x01, 0xff, 0xff, 0x01, 0xa3, 0x02, 0x06, 0x0a, 0xee, 0x00, 0xc4, 0xff, 0xff, 0xe9, 0x00, 0x00,
    0x00, 0x00,
];

#[cfg(all(test, feature = "cram"))]
pub(crate) const READS: &[u8] = &[
    0x5f, 0x05, 0x02, 0x03, 0xff, 0x01, 0x00, 0x00, 0x6a, 0x79, 0x55, 0x0d, 0xaf, 0x04, 0x04, 0x05,
    0xff, 0xff, 0x01, 0xe7, 0x02, 0x06, 0x0a, 0xee, 0x00, 0xc7, 0x7f, 0xff, 0xdf, 0x13, 0x1a, 0xb3,
    0xc1, 0xca, 0xf8, 0xce, 0xee, 0x8d, 0x8f, 0x15, 0x68, 0xbf, 0x3f, 0x0f, 0xcd, 0xd3, 0x91, 0xf9,
    0x07, 0xf7, 0xbd, 0x7e, 0x89, 0xf8, 0xa6, 0x85, 0x86, 0xea, 0xea, 0x0a, 0xa7, 0xb5, 0xed, 0x54,
    0x65, 0x2b, 0xbe, 0xb9, 0x62, 0x9c, 0x01, 0xce, 0xbf, 0x3b, 0x27, 0x46, 0xfb, 0x50, 0xc8, 0x7b,
    0xa0, 0xa6, 0xe8, 0xb2, 0x41, 0x35, 0x22, 0x4c, 0x45, 0x2a, 0x7a, 0x09, 0xe5, 0x1c, 0x74, 0x0c,
    0x9c, 0x29, 0x29, 0xa9, 0x65, 0x44, 0x7c, 0x02, 0x5c, 0xe3, 0x1f, 0x62, 0xe6, 0x4c, 0x47, 0xbc,
    0xa2, 0x00,
];

#[cfg(all(test, feature = "cram"))]
pub(crate) const MANY_VALUES: &[u8] = &[
    0x81, 0x3c, 0x05, 0x00, 0x00, 0x00, 0x66, 0x7e, 0x55, 0x0d, 0xaf, 0x20, 0x20, 0x05, 0xff, 0xff,
    0x01, 0x23, 0x02, 0x06, 0x0a, 0xee, 0x00, 0xbb, 0xff, 0xff, 0x44, 0x21, 0x88, 0x28, 0x97, 0xb9,
    0xf9, 0x4e, 0xb3, 0xa7, 0xd9, 0x21, 0xf5, 0xdf, 0x18, 0xa9, 0x89, 0xcc, 0xf8, 0xdf, 0xba, 0xbc,
    0xaa, 0xd3, 0xfe, 0x28, 0xbb, 0xbb, 0xca, 0xfa, 0x92, 0x48, 0xec, 0x0e, 0xdb, 0xd9, 0x5a, 0xa5,
    0xe3, 0x63, 0x22, 0x06, 0x8a, 0x7a, 0xf9, 0x59, 0x07, 0x23, 0x7e, 0xe0, 0xba, 0x76, 0x72, 0x77,
    0xc5, 0xa8, 0x88, 0x00, 0x97, 0xf9, 0x7d, 0xd4, 0x91, 0x07, 0xa6, 0x8a, 0x18, 0x82, 0x86, 0x1a,
    0x04, 0x4a, 0xd8, 0x05, 0x5d, 0x5d, 0xbf, 0x4f, 0x0c, 0x8f, 0xeb, 0x99, 0x22, 0xa7, 0x9f, 0x4c,
    0x71, 0x72, 0xea, 0x55, 0x65, 0x38, 0x32, 0xf6, 0xfc, 0x14, 0x05, 0x2b, 0x00, 0xed, 0x2c, 0x14,
    0xe8, 0x7a, 0xc4, 0x6e, 0xd6, 0xba, 0x59, 0x93, 0xdf, 0xc9, 0xa2, 0x83, 0x00, 0xfa, 0x64, 0x19,
    0xe9, 0xd7, 0x49, 0x82, 0x09, 0xcb, 0x36, 0xfe, 0xac, 0xed, 0xd3, 0x82, 0xd4, 0x00, 0x38, 0xc7,
    0x0c, 0x89, 0x1e, 0xdc, 0x98, 0x6d, 0x58, 0xba, 0xd5, 0x8d, 0xfa, 0x7a, 0x9c, 0x33, 0x0a, 0xb5,
    0x38, 0x3b, 0xa9, 0xde, 0x96, 0x16, 0x10, 0xd5, 0xce, 0x46, 0x49, 0x32, 0xdc, 0xb0, 0x1b, 0x31,
    0x28, 0x40, 0x00,
];

#[cfg(all(test, feature = "cram"))]
pub(crate) const REVERSED: &[u8] = &[
    0x14, 0x05, 0x06, 0x03, 0xff, 0x01, 0x00, 0x00, 0x6e, 0x54, 0x55, 0x0d, 0xaf, 0x02, 0x02, 0x05,
    0xff, 0xff, 0x01, 0xf5, 0x02, 0x06, 0x0a, 0xee, 0x00, 0xc4, 0xff, 0xff, 0xe9, 0x2f, 0xff, 0x6a,
    0x7f, 0x37, 0x2b, 0xe1, 0xce, 0xdf, 0x24, 0xb1, 0xb3, 0xa7, 0x46, 0xa7, 0x5c, 0xa4, 0x9d, 0x76,
    0x00,
];

#[cfg(all(test, feature = "cram"))]
pub(crate) const TWO_BLOCKS: &[u8] = &[
    0x28, 0x05, 0x03, 0x02, 0x04, 0x02, 0xfe, 0x00, 0x00, 0x08, 0xff, 0x42, 0x08, 0xce, 0x00, 0x10,
    0x08, 0xff, 0x42, 0x08, 0xce, 0x00, 0x03, 0xff, 0xff, 0xfc, 0x0d, 0x0d, 0x0c, 0xff, 0xc8, 0xf1,
    0x4b, 0x9a, 0x73, 0xfe, 0xdd, 0x04, 0x30, 0x24, 0x42, 0x50, 0x35, 0xd7, 0x48, 0x84,
];

#[cfg(all(test, feature = "cram"))]
pub(crate) const TWO_BLOCKS_NO_TABLE: &[u8] = &[
    0x28, 0x05, 0x01, 0x02, 0x00, 0x00, 0x08, 0xff, 0x42, 0x08, 0xce, 0x00, 0x10, 0x08, 0xff, 0x42,
    0x08, 0xce, 0x00, 0x06, 0xaa, 0xaa, 0xa4, 0x15, 0xc0, 0x6a, 0xff, 0xa4, 0x3d, 0x02, 0x7b, 0x58,
    0x3b, 0xe6, 0xf6, 0x66, 0x50, 0x6c, 0xf4, 0x5e, 0x51, 0x83, 0x36,
];

#[cfg(all(test, feature = "cram"))]
pub(crate) const DUPLICATED: &[u8] = &[
    0x28, 0x05, 0x00, 0x00, 0x00, 0x02, 0xff, 0x42, 0x08, 0xce, 0x00, 0x13, 0xff, 0xff, 0xec, 0x2c,
    0x2c, 0x2b, 0x4a, 0x2e, 0xf3, 0xc4, 0xd3, 0x5d, 0x34, 0xc8, 0x00,
];

#[cfg(all(test, feature = "cram"))]
pub(crate) const LONG_READ: &[u8] = &[
    0x82, 0x2c, 0x05, 0x02, 0x03, 0xff, 0x01, 0x00, 0x00, 0x7e, 0x01, 0x22, 0x0d, 0xaf, 0x5a, 0x20,
    0x20, 0x01, 0xff, 0xff, 0x01, 0xa3, 0x02, 0x06, 0x0a, 0xee, 0x00, 0xcb, 0x00, 0x3f, 0xd0, 0xff,
    0x00, 0x00, 0x00, 0x00,
];

#[cfg(all(test, feature = "cram"))]
mod tests {
    use super::*;

    #[test]
    fn the_frame_of_the_specification_decodes() {
        assert_eq!(
            decode(SPECIFICATION).as_deref(),
            Some(&b"IIIIIIIIIIIIIIIIIIII"[..]),
            "the frame of the specification is not decoded"
        );
    }

    #[test]
    fn a_frame_of_reads_of_different_lengths_decodes() {
        let mut want =
            b"Hello, world! This is a quality string with some variety in it. ".repeat(2);
        want.truncate(95);
        assert_eq!(
            decode(READS).as_deref(),
            Some(&want[..]),
            "the frame of reads of different lengths is not decoded"
        );
    }

    #[test]
    fn a_frame_of_many_distinct_values_decodes() {
        let want: Vec<u8> = (0x21u8..=0x7e).chain(0x21u8..=0x7e).collect();
        assert_eq!(
            decode(MANY_VALUES).as_deref(),
            Some(&want[..]),
            "the frame of many distinct values is not decoded"
        );
    }

    #[test]
    fn a_frame_of_reversed_qualities_decodes() {
        assert_eq!(
            decode(REVERSED).as_deref(),
            Some(&b"ABCDEFGHIJKLMNOPQRST"[..]),
            "the frame of reversed qualities is not decoded"
        );
    }

    #[test]
    fn a_frame_of_two_parameter_blocks_decodes() {
        let want = b"AAAAAAAAAAAAAAAAAAAABBBBBBBBBBBBBBBBBBBB";
        assert_eq!(
            decode(TWO_BLOCKS).as_deref(),
            Some(&want[..]),
            "the frame of two parameter blocks is not decoded"
        );
    }

    #[test]
    fn a_frame_of_two_parameter_blocks_without_a_table_decodes() {
        let want = b"AAAAAAAAAAAAAAAAAAAABBBBBBBBBBBBBBBBBBBB";
        assert_eq!(
            decode(TWO_BLOCKS_NO_TABLE).as_deref(),
            Some(&want[..]),
            "the frame of two parameter blocks without a table is not decoded"
        );
    }

    #[test]
    fn a_frame_of_a_duplicated_record_decodes() {
        let want = b"XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX";
        assert_eq!(
            decode(DUPLICATED).as_deref(),
            Some(&want[..]),
            "the frame of a duplicated record is not decoded"
        );
    }

    #[test]
    fn a_frame_of_a_long_read_decodes() {
        let want = vec![b'Z'; 300];
        assert_eq!(
            decode(LONG_READ).as_deref(),
            Some(&want[..]),
            "the frame of a long read is not decoded"
        );
    }

    #[test]
    fn a_frame_that_is_not_one_this_reader_can_decode_is_refused() {
        let mut frame = SPECIFICATION.to_vec();
        frame[1] = 0x04;
        assert!(decode(&frame).is_none(), "the version of 4 was not refused");

        assert!(
            decode(&SPECIFICATION[..10]).is_none(),
            "the frame that ends early was not refused"
        );

        let frame = [0x01, 0x05, 0x01, 0x00];
        assert!(
            decode(&frame).is_none(),
            "the frame without a parameter block was not refused"
        );

        let frame = [0x01, 0x05, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00];
        assert!(
            decode(&frame).is_none(),
            "the block that asks for a selector was not refused"
        );
    }
}
