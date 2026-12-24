// SPDX-License-Identifier: AGPL-3.0-only

//! Minimal `#![no_std]` protobuf v3 wire-format primitives shared by the
//! ONNX, CoreML and SentencePiece adapters.

use alloc::borrow::Cow;
use alloc::string::String;

/// Decode an unsigned LEB128 varint with strict slice bounds.
#[inline]
pub(crate) fn read_varint(data: &[u8], p: &mut usize) -> Option<u64> {
    let b0 = *data.get(*p)?;
    if b0 < 0x80 {
        *p += 1;
        return Some(b0 as u64);
    }
    read_varint_slow(data, p, b0)
}

#[cold]
#[inline(never)]
fn read_varint_slow(data: &[u8], p: &mut usize, b0: u8) -> Option<u64> {
    let mut val = (b0 & 0x7f) as u64;
    let mut pos = *p + 1;
    let mut shift = 7u32;
    while pos < data.len() && shift < 64 {
        let b = data[pos];
        pos += 1;
        val |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            *p = pos;
            return Some(val);
        }
        shift += 7;
    }
    None
}

/// Decode a `(field_number, wire_type)` tag, rejecting field 0 and non-proto3
/// group/reserved wire types.
#[inline]
pub(crate) fn read_tag(data: &[u8], p: &mut usize) -> Option<(u32, u8)> {
    let key = read_varint(data, p)?;
    let field = u32::try_from(key >> 3).ok()?;
    let wire = (key & 7) as u8;
    if field == 0 || !matches!(wire, 0 | 1 | 2 | 5) {
        return None;
    }
    Some((field, wire))
}

/// Read a length-delimited byte slice (`wire == 2`) using overflow-safe math.
#[inline]
pub(crate) fn read_len_bytes<'a>(data: &'a [u8], p: &mut usize) -> Option<&'a [u8]> {
    let raw_len = read_varint(data, p)?;
    let len = usize::try_from(raw_len).ok()?;
    let end = p.checked_add(len)?;
    if end > data.len() {
        return None;
    }
    let slice = &data[*p..end];
    *p = end;
    Some(slice)
}

/// Skip any proto3 field in O(1) without materialising payload bytes.
#[inline]
pub(crate) fn skip_field(data: &[u8], p: &mut usize, wire: u8) -> Option<()> {
    match wire {
        0 => {
            read_varint(data, p)?;
            Some(())
        }
        1 => {
            let end = p.checked_add(8)?;
            if end > data.len() {
                return None;
            }
            *p = end;
            Some(())
        }
        2 => {
            read_len_bytes(data, p)?;
            Some(())
        }
        5 => {
            let end = p.checked_add(4)?;
            if end > data.len() {
                return None;
            }
            *p = end;
            Some(())
        }
        _ => None,
    }
}

/// Borrow valid UTF-8 directly or allocate only on invalid UTF-8 sequences.
#[inline]
pub(crate) fn decode_utf8_cow(bytes: &[u8]) -> Cow<'_, str> {
    String::from_utf8_lossy(bytes)
}

/// Lossy UTF-8 string decoding in `#![no_std]`.
#[allow(dead_code)]
pub(crate) fn decode_utf8(bytes: &[u8]) -> String {
    decode_utf8_cow(bytes).into_owned()
}

/// Test-only protobuf encoding helpers for unit tests across LLM adapters.
#[cfg(test)]
pub(crate) mod testkit {
    use alloc::vec::Vec;

    pub(crate) fn push_varint(buf: &mut Vec<u8>, mut v: u64) {
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                buf.push(b);
                break;
            }
            buf.push(b | 0x80);
        }
    }

    pub(crate) fn push_tag(buf: &mut Vec<u8>, field: u32, wire: u8) {
        push_varint(buf, ((field as u64) << 3) | (wire as u64));
    }

    pub(crate) fn push_bytes_field(buf: &mut Vec<u8>, field: u32, payload: &[u8]) {
        push_tag(buf, field, 2);
        push_varint(buf, payload.len() as u64);
        buf.extend_from_slice(payload);
    }

    pub(crate) fn push_varint_field(buf: &mut Vec<u8>, field: u32, v: u64) {
        push_tag(buf, field, 0);
        push_varint(buf, v);
    }
}
