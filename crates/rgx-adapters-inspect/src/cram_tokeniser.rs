// SPDX-License-Identifier: AGPL-3.0-only

//! CRAM 3.1 read-name tokeniser (`tok3`) decoder (hts-specs CRAM codec spec §5).

use alloc::vec;
use alloc::vec::Vec;

/// Decompression output cap (32 MiB).
#[cfg(feature = "cram")]
const MAX_OUTPUT: usize = 32 << 20;

#[cfg(feature = "cram")]
const MAX_TOKENS: usize = 128;

#[cfg(feature = "cram")]
const MAX_NAMES: usize = 1_000_000;

/// Token stream type IDs (low 6 bits of stream header byte).
#[cfg(feature = "cram")]
mod ty {
    pub const TYPE: u8 = 0;
    pub const STRING: u8 = 1;
    pub const CHAR: u8 = 2;
    pub const DIGITS0: u8 = 3;
    pub const DZLEN: u8 = 4;
    pub const DUP: u8 = 5;
    pub const DIFF: u8 = 6;
    pub const DIGITS: u8 = 7;
    pub const DELTA: u8 = 8;
    pub const DELTA0: u8 = 9;
    pub const MATCH: u8 = 10;
    pub const NOP: u8 = 11;
    pub const END: u8 = 12;
}

#[cfg(feature = "cram")]
#[derive(Clone)]
enum Stream {
    Bytes {
        data: Vec<u8>,
        at: usize,
    },
    /// Implicit `TYPE` stream (first read emits `kind`, subsequent reads emit `MATCH`).
    Types {
        kind: u8,
        at: usize,
    },
}

#[cfg(feature = "cram")]
#[derive(Clone, Copy)]
enum Token {
    Empty,
    Char(u8),
    Str { at: usize, len: usize },
    Digits(u32),
    Digits0 { value: u32, len: u8 },
}

#[cfg(feature = "cram")]
struct Name {
    at: usize,
    len: usize,
    first: usize,
    tokens: usize,
}

#[cfg(feature = "cram")]
pub(crate) type Entropy<'a> = dyn Fn(bool, &[u8]) -> Option<Vec<u8>> + 'a;

/// Decodes a CRAM 3.1 `tok3` read-name block into NUL-terminated read names using `entropy(use_arith, stream_bytes)`.
#[cfg(feature = "cram")]
pub(crate) fn decode(block: &[u8], entropy: &Entropy<'_>) -> Option<Vec<u8>> {
    let (num_reads, limit, mut streams) = read_streams(block, entropy)?;
    decode_names(num_reads, limit, &mut streams)
}

#[cfg(feature = "cram")]
fn read_streams(
    block: &[u8],
    entropy: &Entropy<'_>,
) -> Option<(usize, usize, Vec<Option<Stream>>)> {
    let mut at = 0usize;
    let limit = read_u32(block, &mut at)? as usize;
    let num_reads = read_u32(block, &mut at)? as usize;
    let use_arith = *block.get(at)?;
    at += 1;

    if limit > MAX_OUTPUT {
        return None;
    }
    if num_reads > MAX_NAMES {
        return None;
    }

    let mut streams: Vec<Option<Stream>> = vec![None; MAX_TOKENS * 16];
    let mut position: i32 = -1;
    while at < block.len() {
        let ttype = block[at];
        at += 1;
        let new_position = ttype & 128 != 0;
        let duplicate = ttype & 64 != 0;
        let kind = ttype & 63;
        if kind > ty::END {
            return None;
        }
        if new_position {
            position += 1;
            if position as usize >= MAX_TOKENS {
                return None;
            }
        }
        if position < 0 {
            return None;
        }
        let position = position as usize;
        if duplicate {
            let from_position = *block.get(at)? as usize;
            let from_kind = *block.get(at + 1)? as usize;
            at += 2;
            if from_kind > ty::END as usize {
                return None;
            }
            let from = from_position * 16 + from_kind;
            let to = position * 16 + kind as usize;
            if from >= to {
                return None;
            }
            let data = match streams.get(from)?.as_ref()? {
                Stream::Bytes { data, .. } => data.clone(),
                Stream::Types { .. } => return None,
            };
            streams[to] = Some(Stream::Bytes { data, at: 0 });
        } else {
            let len = read_uint7(block, &mut at)? as usize;
            let end = at.checked_add(len)?;
            if end > block.len() {
                return None;
            }
            let data = entropy(use_arith != 0, &block[at..end])?;
            at = end;
            streams[position * 16 + kind as usize] = Some(Stream::Bytes { data, at: 0 });
        }
        if new_position && kind != ty::TYPE {
            streams[position * 16 + ty::TYPE as usize] = Some(Stream::Types { kind, at: 0 });
        }
    }
    Some((num_reads, limit, streams))
}

#[cfg(feature = "cram")]
fn decode_names(num_reads: usize, limit: usize, streams: &mut [Option<Stream>]) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::with_capacity(limit);
    let mut tokens: Vec<Token> = Vec::new();
    let mut names: Vec<Name> = Vec::with_capacity(num_reads);

    for n in 0..num_reads {
        let kind = take_type(streams, 0)?;
        if kind != ty::DUP && kind != ty::DIFF {
            return None;
        }
        let dist = take_u32(streams, 0, kind)? as usize;
        if dist > n {
            return None;
        }
        // `dist == 0` builds the name solely from its own tokens.
        let m = n - dist;
        if kind == ty::DUP {
            if dist == 0 {
                return None;
            }
            let previous = names.get(m)?;
            let len = previous.len;
            let start = previous.at;
            if out.len() + len > limit {
                return None;
            }
            let at = out.len();
            out.resize(at + len, 0);
            let (head, tail) = out.split_at_mut(at);
            let bytes = head.get(start..start + len)?;
            tail[..len].copy_from_slice(bytes);
            names.push(Name {
                at,
                len: previous.len,
                first: previous.first,
                tokens: previous.tokens,
            });
            continue;
        }
        let at = out.len();
        let first = tokens.len();
        let mut position = 1usize;
        loop {
            if position >= MAX_TOKENS {
                return None;
            }
            let kind = take_type(streams, position)?;
            match kind {
                ty::CHAR => {
                    let byte = take_byte(streams, position, ty::CHAR)?;
                    append(&mut out, limit, &[byte])?;
                    tokens.push(Token::Char(byte));
                }
                ty::STRING => {
                    let (start, len) = take_string(streams, position, ty::STRING, &mut out, limit)?;
                    tokens.push(Token::Str { at: start, len });
                }
                ty::DIGITS => {
                    let value = take_u32(streams, position, ty::DIGITS)?;
                    let mut digits = [0u8; 10];
                    let len = write_decimal(&mut digits, value);
                    append(&mut out, limit, &digits[..len])?;
                    tokens.push(Token::Digits(value));
                }
                ty::DIGITS0 => {
                    let value = take_u32(streams, position, ty::DIGITS0)?;
                    let len = take_byte(streams, position, ty::DZLEN)?;
                    let mut text = [0u8; 255];
                    let len = write_padded(&mut text, value, len)?;
                    append(&mut out, limit, &text[..len])?;
                    tokens.push(Token::Digits0 {
                        value,
                        len: len as u8,
                    });
                }
                ty::DELTA => {
                    let delta = take_byte(streams, position, ty::DELTA)?;
                    let previous = token_of(&names, &tokens, m, position)?;
                    let value = match previous {
                        Token::Digits(value) => value,
                        _ => return None,
                    };
                    let value = value.checked_add(u32::from(delta))?;
                    let mut digits = [0u8; 10];
                    let len = write_decimal(&mut digits, value);
                    append(&mut out, limit, &digits[..len])?;
                    tokens.push(Token::Digits(value));
                }
                ty::DELTA0 => {
                    let delta = take_byte(streams, position, ty::DELTA0)?;
                    let previous = token_of(&names, &tokens, m, position)?;
                    let (value, len) = match previous {
                        Token::Digits0 { value, len } => (value, len),
                        _ => return None,
                    };
                    let value = value.checked_add(u32::from(delta))?;
                    let mut text = [0u8; 255];
                    let width = write_padded(&mut text, value, len)?;
                    append(&mut out, limit, &text[..width])?;
                    tokens.push(Token::Digits0 { value, len });
                }
                ty::MATCH => {
                    // Copy token from reference read `m` (htscodecs resolves `DELTA` to `DIGITS`).
                    let previous = token_of(&names, &tokens, m, position)?;
                    match previous {
                        Token::Char(byte) => {
                            append(&mut out, limit, &[byte])?;
                            tokens.push(Token::Char(byte));
                        }
                        Token::Str { at: start, len } => {
                            if out.len() + len > limit {
                                return None;
                            }
                            let at = out.len();
                            out.resize(at + len, 0);
                            let (head, tail) = out.split_at_mut(at);
                            let bytes = head.get(start..start + len)?;
                            tail[..len].copy_from_slice(bytes);
                            tokens.push(Token::Str { at, len });
                        }
                        Token::Digits(value) => {
                            let mut digits = [0u8; 10];
                            let len = write_decimal(&mut digits, value);
                            append(&mut out, limit, &digits[..len])?;
                            tokens.push(Token::Digits(value));
                        }
                        Token::Digits0 { value, len } => {
                            let mut text = [0u8; 255];
                            let width = write_padded(&mut text, value, len)?;
                            append(&mut out, limit, &text[..width])?;
                            tokens.push(Token::Digits0 { value, len });
                        }
                        Token::Empty => return None,
                    }
                }
                ty::NOP => {
                    tokens.push(Token::Empty);
                }
                ty::END => {
                    append(&mut out, limit, &[0])?;
                    break;
                }
                _ => return None,
            }
            position += 1;
        }
        names.push(Name {
            at,
            len: out.len() - at,
            first,
            tokens: tokens.len() - first,
        });
    }
    Some(out)
}

#[cfg(feature = "cram")]
fn token_of(names: &[Name], tokens: &[Token], n: usize, position: usize) -> Option<Token> {
    let name = names.get(n)?;
    if position == 0 || position > name.tokens {
        return None;
    }
    tokens.get(name.first + position - 1).copied()
}

#[cfg(feature = "cram")]
fn take_type(streams: &mut [Option<Stream>], position: usize) -> Option<u8> {
    let stream = streams
        .get_mut(position * 16 + ty::TYPE as usize)?
        .as_mut()?;
    match stream {
        Stream::Bytes { data, at } => {
            let kind = *data.get(*at)?;
            *at += 1;
            if kind > ty::END {
                return None;
            }
            Some(kind)
        }
        Stream::Types { kind, at } => {
            let value = if *at == 0 { *kind } else { ty::MATCH };
            *at += 1;
            Some(value)
        }
    }
}

#[cfg(feature = "cram")]
fn take_byte(streams: &mut [Option<Stream>], position: usize, kind: u8) -> Option<u8> {
    let stream = streams.get_mut(position * 16 + kind as usize)?.as_mut()?;
    match stream {
        Stream::Bytes { data, at } => {
            let byte = *data.get(*at)?;
            *at += 1;
            Some(byte)
        }
        Stream::Types { .. } => None,
    }
}

#[cfg(feature = "cram")]
fn take_u32(streams: &mut [Option<Stream>], position: usize, kind: u8) -> Option<u32> {
    let stream = streams.get_mut(position * 16 + kind as usize)?.as_mut()?;
    match stream {
        Stream::Bytes { data, at } => {
            let bytes = data.get(*at..*at + 4)?;
            *at += 4;
            Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
        }
        Stream::Types { .. } => None,
    }
}

#[cfg(feature = "cram")]
fn take_string(
    streams: &mut [Option<Stream>],
    position: usize,
    kind: u8,
    out: &mut Vec<u8>,
    limit: usize,
) -> Option<(usize, usize)> {
    let stream = streams.get_mut(position * 16 + kind as usize)?.as_mut()?;
    let Stream::Bytes { data, at: cursor } = stream else {
        return None;
    };
    let start = *cursor;
    let mut end = start;
    while end < data.len() && data[end] != 0 {
        end += 1;
    }
    if end == data.len() {
        return None;
    }
    let len = end - start;
    if out.len() + len > limit {
        return None;
    }
    let at = out.len();
    out.extend_from_slice(&data[start..end]);
    *cursor = end + 1;
    Some((at, len))
}

#[cfg(feature = "cram")]
fn append(out: &mut Vec<u8>, limit: usize, bytes: &[u8]) -> Option<()> {
    if out.len() + bytes.len() > limit {
        return None;
    }
    out.extend_from_slice(bytes);
    Some(())
}

#[cfg(feature = "cram")]
fn write_decimal(out: &mut [u8; 10], value: u32) -> usize {
    let mut digits = [0u8; 10];
    let mut at = 10;
    let mut value = value;
    loop {
        at -= 1;
        digits[at] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    let len = 10 - at;
    out[..len].copy_from_slice(&digits[at..]);
    len
}

#[cfg(feature = "cram")]
fn write_padded(out: &mut [u8; 255], value: u32, len: u8) -> Option<usize> {
    let mut digits = [0u8; 10];
    let mut at = 10;
    let mut value = value;
    loop {
        at -= 1;
        digits[at] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    let count = 10 - at;
    let len = len as usize;
    if len == 0 || len < count {
        return None;
    }
    for byte in out.iter_mut().take(len - count) {
        *byte = b'0';
    }
    out[len - count..len].copy_from_slice(&digits[at..]);
    Some(len)
}

#[cfg(feature = "cram")]
fn read_u32(block: &[u8], at: &mut usize) -> Option<u32> {
    let bytes = block.get(*at..*at + 4)?;
    *at += 4;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

#[cfg(feature = "cram")]
fn read_uint7(block: &[u8], at: &mut usize) -> Option<u32> {
    let mut value: u32 = 0;
    for _ in 0..5 {
        let byte = *block.get(*at)?;
        *at += 1;
        value = value
            .checked_mul(128)?
            .checked_add(u32::from(byte & 0x7f))?;
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

#[cfg(all(test, feature = "cram"))]
pub(crate) const SPEC_FRAME: &[u8] = &[
    0x59, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x80, 0x05, 0xa0, 0x03, 0x01, 0x06, 0x00,
    0x06, 0x0e, 0x20, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
    0x81, 0x14, 0xa0, 0x0b, 0x0a, 0x00, 0x30, 0x31, 0x35, 0x36, 0x37, 0x38, 0x3a, 0x49, 0x5f, 0x06,
    0x28, 0x95, 0x61, 0x45, 0x73, 0x00, 0x87, 0x06, 0x20, 0x04, 0x02, 0x00, 0x00, 0x00, 0x82, 0x03,
    0x20, 0x01, 0x3a, 0x80, 0x08, 0xa0, 0x03, 0x03, 0x07, 0x08, 0x0a, 0x01, 0x18, 0x07, 0x06, 0x20,
    0x04, 0x7b, 0x00, 0x00, 0x00, 0x08, 0x03, 0x20, 0x01, 0x01, 0x82, 0x03, 0x20, 0x01, 0x3a, 0x80,
    0x05, 0xa0, 0x03, 0x01, 0x07, 0x00, 0x07, 0x0e, 0x20, 0x0c, 0x65, 0xf0, 0x00, 0x00, 0x64, 0x06,
    0x00, 0x00, 0x2d, 0xb2, 0x00, 0x00, 0x82, 0x03, 0x20, 0x01, 0x3a, 0x80, 0x05, 0xa0, 0x03, 0x01,
    0x03, 0x00, 0x03, 0x0e, 0x20, 0x0c, 0xe3, 0x06, 0x00, 0x00, 0xa3, 0x21, 0x00, 0x00, 0x21, 0x3f,
    0x00, 0x00, 0x04, 0x05, 0x20, 0x03, 0x05, 0x05, 0x05, 0x82, 0x03, 0x20, 0x01, 0x23, 0x87, 0x06,
    0x20, 0x04, 0x09, 0x00, 0x00, 0x00, 0x80, 0x05, 0xa0, 0x03, 0x01, 0x0c, 0x00,
];

#[cfg(all(test, feature = "cram"))]
pub(crate) const SPEC_NAMES: &[u8] = &[
    0x49, 0x31, 0x37, 0x5f, 0x30, 0x38, 0x37, 0x36, 0x35, 0x3a, 0x32, 0x3a, 0x31, 0x32, 0x33, 0x3a,
    0x36, 0x31, 0x35, 0x34, 0x31, 0x3a, 0x30, 0x31, 0x37, 0x36, 0x33, 0x23, 0x39, 0x00, 0x49, 0x31,
    0x37, 0x5f, 0x30, 0x38, 0x37, 0x36, 0x35, 0x3a, 0x32, 0x3a, 0x31, 0x32, 0x33, 0x3a, 0x31, 0x36,
    0x33, 0x36, 0x3a, 0x30, 0x38, 0x36, 0x31, 0x31, 0x23, 0x39, 0x00, 0x49, 0x31, 0x37, 0x5f, 0x30,
    0x38, 0x37, 0x36, 0x35, 0x3a, 0x32, 0x3a, 0x31, 0x32, 0x34, 0x3a, 0x34, 0x35, 0x36, 0x31, 0x33,
    0x3a, 0x31, 0x36, 0x31, 0x36, 0x31, 0x23, 0x39, 0x00,
];

#[cfg(all(test, feature = "cram"))]
mod tests {
    use super::*;
    use core::cell::{Cell, RefCell};

    const SPEC_STREAMS: &[(&[u8], &[u8])] = &[
        (&[0xa0, 0x03, 0x01, 0x06, 0x00], &[0x06, 0x06, 0x06]),
        (
            &[
                0x20, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
            ],
            &[
                0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
            ],
        ),
        (
            &[
                0xa0, 0x0b, 0x0a, 0x00, 0x30, 0x31, 0x35, 0x36, 0x37, 0x38, 0x3a, 0x49, 0x5f, 0x06,
                0x28, 0x95, 0x61, 0x45, 0x73, 0x00,
            ],
            &[
                0x49, 0x31, 0x37, 0x5f, 0x30, 0x38, 0x37, 0x36, 0x35, 0x3a, 0x00,
            ],
        ),
        (
            &[0x20, 0x04, 0x02, 0x00, 0x00, 0x00],
            &[0x02, 0x00, 0x00, 0x00],
        ),
        (&[0x20, 0x01, 0x3a], &[0x3a]),
        (
            &[0xa0, 0x03, 0x03, 0x07, 0x08, 0x0a, 0x01, 0x18],
            &[0x07, 0x0a, 0x08],
        ),
        (
            &[0x20, 0x04, 0x7b, 0x00, 0x00, 0x00],
            &[0x7b, 0x00, 0x00, 0x00],
        ),
        (&[0x20, 0x01, 0x01], &[0x01]),
        (&[0x20, 0x01, 0x3a], &[0x3a]),
        (&[0xa0, 0x03, 0x01, 0x07, 0x00], &[0x07, 0x07, 0x07]),
        (
            &[
                0x20, 0x0c, 0x65, 0xf0, 0x00, 0x00, 0x64, 0x06, 0x00, 0x00, 0x2d, 0xb2, 0x00, 0x00,
            ],
            &[
                0x65, 0xf0, 0x00, 0x00, 0x64, 0x06, 0x00, 0x00, 0x2d, 0xb2, 0x00, 0x00,
            ],
        ),
        (&[0x20, 0x01, 0x3a], &[0x3a]),
        (&[0xa0, 0x03, 0x01, 0x03, 0x00], &[0x03, 0x03, 0x03]),
        (
            &[
                0x20, 0x0c, 0xe3, 0x06, 0x00, 0x00, 0xa3, 0x21, 0x00, 0x00, 0x21, 0x3f, 0x00, 0x00,
            ],
            &[
                0xe3, 0x06, 0x00, 0x00, 0xa3, 0x21, 0x00, 0x00, 0x21, 0x3f, 0x00, 0x00,
            ],
        ),
        (&[0x20, 0x03, 0x05, 0x05, 0x05], &[0x05, 0x05, 0x05]),
        (&[0x20, 0x01, 0x23], &[0x23]),
        (
            &[0x20, 0x04, 0x09, 0x00, 0x00, 0x00],
            &[0x09, 0x00, 0x00, 0x00],
        ),
        (&[0xa0, 0x03, 0x01, 0x0c, 0x00], &[0x0c, 0x0c, 0x0c]),
    ];

    const DUP_FRAME: &[u8] = &[
        0x77, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x80, 0x07, 0xa0, 0x04, 0x02, 0x05,
        0x06, 0x01, 0x07, 0x05, 0x06, 0x20, 0x04, 0x03, 0x00, 0x00, 0x00, 0x06, 0x0e, 0x20, 0x0c,
        0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x81, 0x14, 0xa0,
        0x0b, 0x0a, 0x00, 0x30, 0x31, 0x35, 0x36, 0x37, 0x38, 0x3a, 0x49, 0x5f, 0x06, 0x28, 0x95,
        0x61, 0x45, 0x73, 0x00, 0x87, 0x06, 0x20, 0x04, 0x02, 0x00, 0x00, 0x00, 0x82, 0x03, 0x20,
        0x01, 0x3a, 0x80, 0x08, 0xa0, 0x03, 0x03, 0x07, 0x08, 0x0a, 0x01, 0x18, 0x07, 0x06, 0x20,
        0x04, 0x7b, 0x00, 0x00, 0x00, 0x08, 0x03, 0x20, 0x01, 0x01, 0x82, 0x03, 0x20, 0x01, 0x3a,
        0x80, 0x05, 0xa0, 0x03, 0x01, 0x07, 0x00, 0x07, 0x0e, 0x20, 0x0c, 0x65, 0xf0, 0x00, 0x00,
        0x64, 0x06, 0x00, 0x00, 0x2d, 0xb2, 0x00, 0x00, 0x82, 0x03, 0x20, 0x01, 0x3a, 0x80, 0x05,
        0xa0, 0x03, 0x01, 0x03, 0x00, 0x03, 0x0e, 0x20, 0x0c, 0xe3, 0x06, 0x00, 0x00, 0xa3, 0x21,
        0x00, 0x00, 0x21, 0x3f, 0x00, 0x00, 0x04, 0x05, 0x20, 0x03, 0x05, 0x05, 0x05, 0x82, 0x03,
        0x20, 0x01, 0x23, 0x87, 0x06, 0x20, 0x04, 0x09, 0x00, 0x00, 0x00, 0x80, 0x05, 0xa0, 0x03,
        0x01, 0x0c, 0x00,
    ];

    const DUP_STREAMS: &[(&[u8], &[u8])] = &[
        (
            &[0xa0, 0x04, 0x02, 0x05, 0x06, 0x01, 0x07],
            &[0x06, 0x06, 0x06, 0x05],
        ),
        (
            &[0x20, 0x04, 0x03, 0x00, 0x00, 0x00],
            &[0x03, 0x00, 0x00, 0x00],
        ),
        (
            &[
                0x20, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
            ],
            &[
                0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
            ],
        ),
        (
            &[
                0xa0, 0x0b, 0x0a, 0x00, 0x30, 0x31, 0x35, 0x36, 0x37, 0x38, 0x3a, 0x49, 0x5f, 0x06,
                0x28, 0x95, 0x61, 0x45, 0x73, 0x00,
            ],
            &[
                0x49, 0x31, 0x37, 0x5f, 0x30, 0x38, 0x37, 0x36, 0x35, 0x3a, 0x00,
            ],
        ),
        (
            &[0x20, 0x04, 0x02, 0x00, 0x00, 0x00],
            &[0x02, 0x00, 0x00, 0x00],
        ),
        (&[0x20, 0x01, 0x3a], &[0x3a]),
        (
            &[0xa0, 0x03, 0x03, 0x07, 0x08, 0x0a, 0x01, 0x18],
            &[0x07, 0x0a, 0x08],
        ),
        (
            &[0x20, 0x04, 0x7b, 0x00, 0x00, 0x00],
            &[0x7b, 0x00, 0x00, 0x00],
        ),
        (&[0x20, 0x01, 0x01], &[0x01]),
        (&[0x20, 0x01, 0x3a], &[0x3a]),
        (&[0xa0, 0x03, 0x01, 0x07, 0x00], &[0x07, 0x07, 0x07]),
        (
            &[
                0x20, 0x0c, 0x65, 0xf0, 0x00, 0x00, 0x64, 0x06, 0x00, 0x00, 0x2d, 0xb2, 0x00, 0x00,
            ],
            &[
                0x65, 0xf0, 0x00, 0x00, 0x64, 0x06, 0x00, 0x00, 0x2d, 0xb2, 0x00, 0x00,
            ],
        ),
        (&[0x20, 0x01, 0x3a], &[0x3a]),
        (&[0xa0, 0x03, 0x01, 0x03, 0x00], &[0x03, 0x03, 0x03]),
        (
            &[
                0x20, 0x0c, 0xe3, 0x06, 0x00, 0x00, 0xa3, 0x21, 0x00, 0x00, 0x21, 0x3f, 0x00, 0x00,
            ],
            &[
                0xe3, 0x06, 0x00, 0x00, 0xa3, 0x21, 0x00, 0x00, 0x21, 0x3f, 0x00, 0x00,
            ],
        ),
        (&[0x20, 0x03, 0x05, 0x05, 0x05], &[0x05, 0x05, 0x05]),
        (&[0x20, 0x01, 0x23], &[0x23]),
        (
            &[0x20, 0x04, 0x09, 0x00, 0x00, 0x00],
            &[0x09, 0x00, 0x00, 0x00],
        ),
        (&[0xa0, 0x03, 0x01, 0x0c, 0x00], &[0x0c, 0x0c, 0x0c]),
    ];

    const DUP_NAMES: &[u8] = &[
        0x49, 0x31, 0x37, 0x5f, 0x30, 0x38, 0x37, 0x36, 0x35, 0x3a, 0x32, 0x3a, 0x31, 0x32, 0x33,
        0x3a, 0x36, 0x31, 0x35, 0x34, 0x31, 0x3a, 0x30, 0x31, 0x37, 0x36, 0x33, 0x23, 0x39, 0x00,
        0x49, 0x31, 0x37, 0x5f, 0x30, 0x38, 0x37, 0x36, 0x35, 0x3a, 0x32, 0x3a, 0x31, 0x32, 0x33,
        0x3a, 0x31, 0x36, 0x33, 0x36, 0x3a, 0x30, 0x38, 0x36, 0x31, 0x31, 0x23, 0x39, 0x00, 0x49,
        0x31, 0x37, 0x5f, 0x30, 0x38, 0x37, 0x36, 0x35, 0x3a, 0x32, 0x3a, 0x31, 0x32, 0x34, 0x3a,
        0x34, 0x35, 0x36, 0x31, 0x33, 0x3a, 0x31, 0x36, 0x31, 0x36, 0x31, 0x23, 0x39, 0x00, 0x49,
        0x31, 0x37, 0x5f, 0x30, 0x38, 0x37, 0x36, 0x35, 0x3a, 0x32, 0x3a, 0x31, 0x32, 0x33, 0x3a,
        0x36, 0x31, 0x35, 0x34, 0x31, 0x3a, 0x30, 0x31, 0x37, 0x36, 0x33, 0x23, 0x39, 0x00,
    ];

    const ARITH_FRAME: &[u8] = &[
        0x59, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x01, 0x80, 0x05, 0xa0, 0x03, 0x01, 0x06,
        0x00, 0x06, 0x09, 0x00, 0x0c, 0x02, 0x00, 0x72, 0x16, 0xb3, 0x22, 0x06, 0x81, 0x14, 0xa0,
        0x0b, 0x0a, 0x00, 0x30, 0x31, 0x35, 0x36, 0x37, 0x38, 0x3a, 0x49, 0x5f, 0x06, 0x28, 0x95,
        0x61, 0x45, 0x73, 0x00, 0x87, 0x06, 0x20, 0x04, 0x02, 0x00, 0x00, 0x00, 0x82, 0x03, 0x20,
        0x01, 0x3a, 0x80, 0x08, 0xa0, 0x03, 0x03, 0x07, 0x08, 0x0a, 0x01, 0x18, 0x07, 0x06, 0x20,
        0x04, 0x7b, 0x00, 0x00, 0x00, 0x08, 0x03, 0x20, 0x01, 0x01, 0x82, 0x03, 0x20, 0x01, 0x3a,
        0x80, 0x05, 0xa0, 0x03, 0x01, 0x07, 0x00, 0x07, 0x0e, 0x20, 0x0c, 0x65, 0xf0, 0x00, 0x00,
        0x64, 0x06, 0x00, 0x00, 0x2d, 0xb2, 0x00, 0x00, 0x82, 0x03, 0x20, 0x01, 0x3a, 0x80, 0x05,
        0xa0, 0x03, 0x01, 0x03, 0x00, 0x03, 0x0e, 0x20, 0x0c, 0xe3, 0x06, 0x00, 0x00, 0xa3, 0x21,
        0x00, 0x00, 0x21, 0x3f, 0x00, 0x00, 0x04, 0x05, 0x20, 0x03, 0x05, 0x05, 0x05, 0x82, 0x03,
        0x20, 0x01, 0x23, 0x87, 0x06, 0x20, 0x04, 0x09, 0x00, 0x00, 0x00, 0x80, 0x05, 0xa0, 0x03,
        0x01, 0x0c, 0x00,
    ];

    const ARITH_STREAMS: &[(&[u8], &[u8])] = &[
        (&[0xa0, 0x03, 0x01, 0x06, 0x00], &[0x06, 0x06, 0x06]),
        (
            &[0x00, 0x0c, 0x02, 0x00, 0x72, 0x16, 0xb3, 0x22, 0x06],
            &[
                0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
            ],
        ),
        (
            &[
                0xa0, 0x0b, 0x0a, 0x00, 0x30, 0x31, 0x35, 0x36, 0x37, 0x38, 0x3a, 0x49, 0x5f, 0x06,
                0x28, 0x95, 0x61, 0x45, 0x73, 0x00,
            ],
            &[
                0x49, 0x31, 0x37, 0x5f, 0x30, 0x38, 0x37, 0x36, 0x35, 0x3a, 0x00,
            ],
        ),
        (
            &[0x20, 0x04, 0x02, 0x00, 0x00, 0x00],
            &[0x02, 0x00, 0x00, 0x00],
        ),
        (&[0x20, 0x01, 0x3a], &[0x3a]),
        (
            &[0xa0, 0x03, 0x03, 0x07, 0x08, 0x0a, 0x01, 0x18],
            &[0x07, 0x0a, 0x08],
        ),
        (
            &[0x20, 0x04, 0x7b, 0x00, 0x00, 0x00],
            &[0x7b, 0x00, 0x00, 0x00],
        ),
        (&[0x20, 0x01, 0x01], &[0x01]),
        (&[0x20, 0x01, 0x3a], &[0x3a]),
        (&[0xa0, 0x03, 0x01, 0x07, 0x00], &[0x07, 0x07, 0x07]),
        (
            &[
                0x20, 0x0c, 0x65, 0xf0, 0x00, 0x00, 0x64, 0x06, 0x00, 0x00, 0x2d, 0xb2, 0x00, 0x00,
            ],
            &[
                0x65, 0xf0, 0x00, 0x00, 0x64, 0x06, 0x00, 0x00, 0x2d, 0xb2, 0x00, 0x00,
            ],
        ),
        (&[0x20, 0x01, 0x3a], &[0x3a]),
        (&[0xa0, 0x03, 0x01, 0x03, 0x00], &[0x03, 0x03, 0x03]),
        (
            &[
                0x20, 0x0c, 0xe3, 0x06, 0x00, 0x00, 0xa3, 0x21, 0x00, 0x00, 0x21, 0x3f, 0x00, 0x00,
            ],
            &[
                0xe3, 0x06, 0x00, 0x00, 0xa3, 0x21, 0x00, 0x00, 0x21, 0x3f, 0x00, 0x00,
            ],
        ),
        (&[0x20, 0x03, 0x05, 0x05, 0x05], &[0x05, 0x05, 0x05]),
        (&[0x20, 0x01, 0x23], &[0x23]),
        (
            &[0x20, 0x04, 0x09, 0x00, 0x00, 0x00],
            &[0x09, 0x00, 0x00, 0x00],
        ),
        (&[0xa0, 0x03, 0x01, 0x0c, 0x00], &[0x0c, 0x0c, 0x0c]),
    ];

    const DELTA0_FRAME: &[u8] = &[
        0x1c, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x80, 0x05, 0xa0, 0x04, 0x01, 0x06,
        0x00, 0x06, 0x12, 0x20, 0x10, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x81, 0x08, 0xa0, 0x03, 0x03, 0x00, 0x3a, 0x41, 0x01,
        0x06, 0x80, 0x08, 0xa0, 0x04, 0x03, 0x03, 0x09, 0x0a, 0x01, 0x64, 0x03, 0x06, 0x20, 0x04,
        0x01, 0x00, 0x00, 0x00, 0x04, 0x03, 0x20, 0x01, 0x04, 0x09, 0x05, 0xa0, 0x02, 0x01, 0x01,
        0x00, 0x80, 0x05, 0xa0, 0x04, 0x01, 0x0c, 0x00,
    ];

    const DELTA0_STREAMS: &[(&[u8], &[u8])] = &[
        (&[0xa0, 0x04, 0x01, 0x06, 0x00], &[0x06, 0x06, 0x06, 0x06]),
        (
            &[
                0x20, 0x10, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
                0x01, 0x00, 0x00, 0x00,
            ],
            &[
                0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00,
                0x00, 0x00,
            ],
        ),
        (
            &[0xa0, 0x03, 0x03, 0x00, 0x3a, 0x41, 0x01, 0x06],
            &[0x41, 0x3a, 0x00],
        ),
        (
            &[0xa0, 0x04, 0x03, 0x03, 0x09, 0x0a, 0x01, 0x64],
            &[0x03, 0x09, 0x0a, 0x09],
        ),
        (
            &[0x20, 0x04, 0x01, 0x00, 0x00, 0x00],
            &[0x01, 0x00, 0x00, 0x00],
        ),
        (&[0x20, 0x01, 0x04], &[0x04]),
        (&[0xa0, 0x02, 0x01, 0x01, 0x00], &[0x01, 0x01]),
        (&[0xa0, 0x04, 0x01, 0x0c, 0x00], &[0x0c, 0x0c, 0x0c, 0x0c]),
    ];

    const DELTA0_NAMES: &[u8] = &[
        0x41, 0x3a, 0x30, 0x30, 0x30, 0x31, 0x00, 0x41, 0x3a, 0x30, 0x30, 0x30, 0x32, 0x00, 0x41,
        0x3a, 0x30, 0x30, 0x30, 0x32, 0x00, 0x41, 0x3a, 0x30, 0x30, 0x30, 0x33, 0x00,
    ];

    const DUPSTREAM_FRAME: &[u8] = &[
        0x18, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x80, 0x05, 0xa0, 0x02, 0x01, 0x06,
        0x00, 0x06, 0x0a, 0x20, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x05,
        0xa0, 0x02, 0x01, 0x01, 0x00, 0x01, 0x0e, 0xa0, 0x0a, 0x05, 0x00, 0x31, 0x33, 0x3a, 0x58,
        0x05, 0x34, 0x31, 0x40, 0x23, 0x03, 0x80, 0x05, 0xa0, 0x02, 0x01, 0x07, 0x00, 0x07, 0x0a,
        0x20, 0x08, 0x02, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x80, 0x05, 0xa0, 0x02, 0x01,
        0x02, 0x00, 0x02, 0x04, 0x20, 0x02, 0x3a, 0x3a, 0xc0, 0x02, 0x00, 0x07, 0x0a, 0x20, 0x08,
        0x09, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0xc0, 0x03, 0x00, 0x42, 0x03, 0x02, 0xc0,
        0x02, 0x00, 0x07, 0x0a, 0x20, 0x08, 0x01, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0xc0,
        0x03, 0x00, 0x42, 0x03, 0x02, 0xc0, 0x02, 0x00, 0x47, 0x02, 0x07, 0x80, 0x05, 0xa0, 0x02,
        0x01, 0x0c, 0x00,
    ];

    const DUPSTREAM_STREAMS: &[(&[u8], &[u8])] = &[
        (&[0xa0, 0x02, 0x01, 0x06, 0x00], &[0x06, 0x06]),
        (
            &[0x20, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            &[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        ),
        (&[0xa0, 0x02, 0x01, 0x01, 0x00], &[0x01, 0x01]),
        (
            &[
                0xa0, 0x0a, 0x05, 0x00, 0x31, 0x33, 0x3a, 0x58, 0x05, 0x34, 0x31, 0x40, 0x23, 0x03,
            ],
            &[0x58, 0x3a, 0x31, 0x3a, 0x00, 0x58, 0x3a, 0x33, 0x3a, 0x00],
        ),
        (&[0xa0, 0x02, 0x01, 0x07, 0x00], &[0x07, 0x07]),
        (
            &[0x20, 0x08, 0x02, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00],
            &[0x02, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00],
        ),
        (&[0xa0, 0x02, 0x01, 0x02, 0x00], &[0x02, 0x02]),
        (&[0x20, 0x02, 0x3a, 0x3a], &[0x3a, 0x3a]),
        (
            &[0x20, 0x08, 0x09, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00],
            &[0x09, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00],
        ),
        (
            &[0x20, 0x08, 0x01, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00],
            &[0x01, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00],
        ),
        (&[0xa0, 0x02, 0x01, 0x0c, 0x00], &[0x0c, 0x0c]),
    ];

    const DUPSTREAM_NAMES: &[u8] = &[
        0x58, 0x3a, 0x31, 0x3a, 0x32, 0x3a, 0x39, 0x3a, 0x31, 0x3a, 0x32, 0x00, 0x58, 0x3a, 0x33,
        0x3a, 0x34, 0x3a, 0x38, 0x3a, 0x33, 0x3a, 0x34, 0x00,
    ];

    fn streams<'a>(
        frame: &'a [(&'static [u8], &'static [u8])],
    ) -> impl Fn(bool, &[u8]) -> Option<Vec<u8>> + 'a {
        let at = RefCell::new(0usize);
        move |_use_arith: bool, data: &[u8]| {
            let index = *at.borrow();
            let (compressed, decoded) = frame.get(index)?;
            *at.borrow_mut() += 1;
            assert_eq!(*compressed, data, "the frame walk took the wrong bytes");
            let mut out = Vec::new();
            out.extend_from_slice(decoded);
            Some(out)
        }
    }

    fn loose<'a>(
        frame: &'a [(&'static [u8], &'static [u8])],
    ) -> impl Fn(bool, &[u8]) -> Option<Vec<u8>> + 'a {
        let at = RefCell::new(0usize);
        move |_use_arith: bool, _data: &[u8]| {
            let index = *at.borrow();
            let (_, decoded) = frame.get(index)?;
            *at.borrow_mut() += 1;
            let mut out = Vec::new();
            out.extend_from_slice(decoded);
            Some(out)
        }
    }

    fn frame_of(streams: &[(usize, u8, &[u8])], names: usize, limit: usize) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&(limit as u32).to_le_bytes());
        frame.extend_from_slice(&(names as u32).to_le_bytes());
        frame.push(0);
        let mut position = usize::MAX;
        for (at, kind, bytes) in streams {
            let mut ttype = *kind;
            if *at != position {
                ttype |= 128;
                position = *at;
            }
            frame.push(ttype);
            frame.push(bytes.len() as u8);
            frame.push(0);
        }
        frame
    }

    #[test]
    fn the_names_of_the_example_of_the_specification_are_decoded() {
        let names = decode(SPEC_FRAME, &streams(SPEC_STREAMS));
        assert_eq!(names.as_deref(), Some(SPEC_NAMES));
    }

    #[test]
    fn the_duplicate_name_is_decoded() {
        let names = decode(DUP_FRAME, &streams(DUP_STREAMS));
        assert_eq!(names.as_deref(), Some(DUP_NAMES));
    }

    #[test]
    fn the_frame_of_the_arithmetic_coder_is_decoded() {
        let names = decode(ARITH_FRAME, &streams(ARITH_STREAMS));
        assert_eq!(names.as_deref(), Some(SPEC_NAMES));
    }

    #[test]
    fn the_arithmetic_coder_is_the_one_the_frame_asks_for() {
        let flags = RefCell::new(Vec::new());
        let index = Cell::new(0usize);
        let entropy = |use_arith: bool, _data: &[u8]| {
            flags.borrow_mut().push(use_arith);
            let at = index.get();
            index.set(at + 1);
            let (_, decoded) = ARITH_STREAMS.get(at)?;
            let mut out = Vec::new();
            out.extend_from_slice(decoded);
            Some(out)
        };
        assert!(decode(ARITH_FRAME, &entropy).is_some());
        assert!(!flags.borrow().is_empty());
        assert!(
            flags.borrow().iter().all(|flag| *flag),
            "the frame asks for the arithmetic coder"
        );
    }

    #[test]
    fn the_numbers_with_leading_zeros_are_decoded() {
        let names = decode(DELTA0_FRAME, &streams(DELTA0_STREAMS));
        assert_eq!(names.as_deref(), Some(DELTA0_NAMES));
    }

    #[test]
    fn the_duplicate_streams_are_decoded() {
        let names = decode(DUPSTREAM_FRAME, &streams(DUPSTREAM_STREAMS));
        assert_eq!(names.as_deref(), Some(DUPSTREAM_NAMES));
    }

    #[test]
    fn the_frame_that_is_too_short_is_refused() {
        assert!(decode(&[0x00, 0x00], &streams(SPEC_STREAMS)).is_none());
    }

    #[test]
    fn the_size_that_asks_for_too_much_is_refused() {
        let mut frame = SPEC_FRAME.to_vec();
        frame[0..4].copy_from_slice(&(MAX_OUTPUT as u32 + 1).to_le_bytes());
        assert!(decode(&frame, &loose(SPEC_STREAMS)).is_none());
    }

    #[test]
    fn the_number_of_names_that_asks_for_too_much_is_refused() {
        let mut frame = SPEC_FRAME.to_vec();
        frame[4..8].copy_from_slice(&(MAX_NAMES as u32 + 1).to_le_bytes());
        assert!(decode(&frame, &loose(SPEC_STREAMS)).is_none());
    }

    #[test]
    fn the_token_type_that_is_not_one_of_the_thirteen_is_refused() {
        let mut frame = SPEC_FRAME.to_vec();
        frame[9] = 0x8d;
        assert!(decode(&frame, &loose(SPEC_STREAMS)).is_none());
    }

    #[test]
    fn the_stream_that_runs_past_the_end_of_the_frame_is_refused() {
        assert!(decode(&SPEC_FRAME[..20], &loose(SPEC_STREAMS)).is_none());
    }

    #[test]
    fn the_distance_that_points_outside_the_names_is_refused() {
        let mut streams = SPEC_STREAMS.to_vec();
        streams[1].1 = &[
            0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        ];
        assert!(decode(SPEC_FRAME, &loose(&streams)).is_none());
    }

    #[test]
    fn the_match_of_a_name_with_no_name_before_is_refused() {
        let mut streams = SPEC_STREAMS.to_vec();
        streams[1].1 = &[
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        ];
        assert!(decode(SPEC_FRAME, &loose(&streams)).is_none());
    }

    #[test]
    fn the_duplicate_of_a_name_that_is_not_there_is_refused() {
        let mut streams = DUP_STREAMS.to_vec();
        streams[1].1 = &[0x09, 0x00, 0x00, 0x00];
        assert!(decode(DUP_FRAME, &loose(&streams)).is_none());
    }

    #[test]
    fn the_name_that_does_not_end_is_refused() {
        let mut streams = SPEC_STREAMS.to_vec();
        streams[17].1 = &[0x0b, 0x0b, 0x0b];
        assert!(decode(SPEC_FRAME, &loose(&streams)).is_none());
    }

    #[test]
    fn the_length_of_zero_of_a_number_is_refused() {
        let mut streams = SPEC_STREAMS.to_vec();
        streams[14].1 = &[0x00, 0x00, 0x00];
        assert!(decode(SPEC_FRAME, &loose(&streams)).is_none());
    }

    #[test]
    fn the_length_shorter_than_the_number_is_refused() {
        let mut streams = SPEC_STREAMS.to_vec();
        streams[14].1 = &[0x01, 0x01, 0x01];
        assert!(decode(SPEC_FRAME, &loose(&streams)).is_none());
    }

    #[test]
    fn the_delta_of_a_token_that_is_not_a_number_is_refused() {
        let frame = frame_of(
            &[
                (0, ty::TYPE, &[ty::DIFF, ty::DIFF]),
                (0, ty::DIFF, &[0, 0, 0, 0, 1, 0, 0, 0]),
                (1, ty::TYPE, &[ty::CHAR, ty::DELTA]),
                (1, ty::CHAR, b"a"),
                (1, ty::DELTA, &[1]),
                (2, ty::TYPE, &[ty::END, ty::END]),
            ],
            2,
            64,
        );
        let streams: &[(&[u8], &[u8])] = &[
            (&[0], &[ty::DIFF, ty::DIFF]),
            (&[0], &[0, 0, 0, 0, 1, 0, 0, 0]),
            (&[0], &[ty::CHAR, ty::DELTA]),
            (&[0], b"a"),
            (&[0], &[1]),
            (&[0], &[ty::END, ty::END]),
        ];
        assert!(decode(&frame, &loose(streams)).is_none());
    }

    #[test]
    fn the_match_of_a_token_that_holds_nothing_is_refused() {
        let frame = frame_of(
            &[
                (0, ty::TYPE, &[ty::DIFF, ty::DIFF]),
                (0, ty::DIFF, &[0, 0, 0, 0, 1, 0, 0, 0]),
                (1, ty::TYPE, &[ty::NOP, ty::MATCH]),
                (2, ty::TYPE, &[ty::END, ty::END]),
            ],
            2,
            64,
        );
        let streams: &[(&[u8], &[u8])] = &[
            (&[0], &[ty::DIFF, ty::DIFF]),
            (&[0], &[0, 0, 0, 0, 1, 0, 0, 0]),
            (&[0], &[ty::NOP, ty::MATCH]),
            (&[0], &[ty::END, ty::END]),
        ];
        assert!(decode(&frame, &loose(streams)).is_none());
    }
}
