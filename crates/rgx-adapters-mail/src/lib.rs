// SPDX-License-Identifier: AGPL-3.0-only

//! E-mail adapters: mbox archives and single .eml messages.
//!
//! Message bodies become searchable text; MIME attachments become
//! [`Outcome::Members`] so the pipeline recurses into them with the full
//! adapter chain (a PDF attachment is still a PDF).

#![no_std]

#[macro_use]
extern crate alloc;

#[cfg(any(test, feature = "std"))]
extern crate std;

use alloc::borrow::Cow;
use alloc::boxed::Box;
#[cfg(any(feature = "mbox", feature = "eml"))]
use alloc::string::String;
#[cfg(any(feature = "mbox", feature = "eml"))]
use alloc::string::ToString;
use alloc::vec::Vec;
#[cfg(feature = "mbox")]
use core::fmt::Write as _;
use rgx_core::Adapter;
#[cfg(feature = "mbox")]
use rgx_core::decline;
#[cfg(any(feature = "mbox", feature = "eml"))]
use rgx_core::{Field, Outcome};
#[cfg(any(feature = "mbox", feature = "eml"))]
use rgx_core::{Result, bail};

#[cfg(any(feature = "msg", feature = "emlx"))]
mod extra;
#[cfg(feature = "pst")]
mod pst;
#[cfg(any(feature = "mmdf", feature = "thunderbird", feature = "apple-mailbox"))]
mod variants;
#[cfg(feature = "wab")]
pub mod wab;

pub fn adapters() -> Vec<Box<dyn Adapter>> {
    vec![
        #[cfg(feature = "mbox")]
        Box::new(Mbox),
        #[cfg(feature = "eml")]
        Box::new(Eml),
        #[cfg(feature = "msg")]
        Box::new(extra::Msg),
        #[cfg(feature = "emlx")]
        Box::new(extra::Emlx),
        #[cfg(feature = "pst")]
        Box::new(pst::PstAdapter),
        #[cfg(feature = "wab")]
        Box::new(wab::Wab),
        #[cfg(feature = "mmdf")]
        Box::new(variants::Mmdf),
        #[cfg(feature = "thunderbird")]
        Box::new(variants::ThunderbirdMsf),
        #[cfg(feature = "apple-mailbox")]
        Box::new(variants::AppleMailboxIndex),
    ]
}

/// Parse one MIME message into `(headers_and_body_text, attachments)` directly over `&[u8]`.
#[cfg(any(feature = "mbox", feature = "eml"))]
fn parse_message(raw: &[u8]) -> (String, Vec<(String, Vec<u8>)>) {
    let mut text = String::new();
    let mut attachments = Vec::new();
    stream_message_parts(raw, true, &mut |part| match part {
        MessagePart::Text(t) => {
            text = t;
            true
        }
        MessagePart::Attachment(name, bytes) => {
            attachments.push((name, bytes));
            true
        }
    });
    (text, attachments)
}

#[cfg(any(feature = "mbox", feature = "eml"))]
enum MessagePart {
    Text(String),
    Attachment(String, Vec<u8>),
}

#[cfg(any(feature = "mbox", feature = "eml"))]
fn decode_body_cow<'a>(raw: &'a [u8], transfer: &str) -> Cow<'a, [u8]> {
    let is_base64 = transfer.as_bytes().contains_ascii_ci("base64");
    let is_qp = !is_base64 && transfer.as_bytes().contains_ascii_ci("quoted-printable");
    if is_base64 {
        Cow::Owned(
            rgx_core::base64::base64_decode_skipping_ws(raw, rgx_core::base64::STANDARD)
                .unwrap_or_default(),
        )
    } else if is_qp {
        Cow::Owned(decode_qp(raw))
    } else {
        Cow::Borrowed(raw)
    }
}

#[cfg(any(feature = "mbox", feature = "eml"))]
fn stream_message_parts(
    raw: &[u8],
    keep_attachments: bool,
    on_part: &mut dyn FnMut(MessagePart) -> bool,
) {
    let mut headers = String::new();
    let mut body_out = String::new();
    let Some((h_end, sep_len)) = header_end(raw) else {
        let _ = on_part(MessagePart::Text(String::from_utf8_lossy(raw).into_owned()));
        return;
    };
    let hdr_bytes = &raw[..h_end];
    append_lines_to_string(hdr_bytes, &mut headers);
    if headers.contains("=?") {
        headers = decode_encoded_words(&headers);
    }
    let body = &raw[h_end + sep_len..];
    let content_type = header_value(hdr_bytes, "content-type").unwrap_or_default();
    let boundary = boundary_of(&content_type);
    if let Some(boundary) = boundary {
        let mut delim = Vec::with_capacity(boundary.len() + 2);
        delim.extend_from_slice(b"--");
        delim.extend_from_slice(boundary.as_bytes());
        let mut deferred_attachments: Vec<(String, &[u8], &str)> = Vec::new();
        let mut deferred_transfers: Vec<(bool, bool)> = Vec::new();
        for part in split_on(body, &delim).skip(1) {
            let part = if part.starts_with(b"\r\n") {
                &part[2..]
            } else if part.starts_with(b"\n") {
                &part[1..]
            } else {
                part
            };
            if part.starts_with(b"--") {
                break;
            }
            let Some((ph_end, ph_sep_len)) = header_end(part) else {
                continue;
            };
            let ph = &part[..ph_end];
            let pb = &part[ph_end + ph_sep_len..];
            let p_ct = header_value(ph, "content-type").unwrap_or_default();
            let cd = header_value(ph, "content-disposition").unwrap_or_default();
            let filename = filename_of(&cd);
            let is_attachment = cd.starts_with("attachment") || filename.is_some();
            let is_text = !is_attachment && (p_ct.starts_with("text/") || p_ct.is_empty());
            if (is_attachment && !keep_attachments) || (!is_attachment && !is_text) {
                continue;
            }
            let transfer_lower = header_value(ph, "content-transfer-encoding").unwrap_or_default();
            if is_attachment {
                let name = filename
                    .map(str::to_string)
                    .unwrap_or_else(|| "attachment.bin".into());
                let is_b64 = transfer_lower.as_bytes().contains_ascii_ci("base64");
                let is_qp = !is_b64
                    && transfer_lower
                        .as_bytes()
                        .contains_ascii_ci("quoted-printable");
                deferred_attachments.push((name, pb, ""));
                deferred_transfers.push((is_b64, is_qp));
            } else {
                let decoded = decode_body_cow(pb, &transfer_lower);
                body_out.push_str(&decode_text(&decoded, charset_of(&p_ct)));
                body_out.push('\n');
            }
        }
        headers.push_str(&body_out);
        if !on_part(MessagePart::Text(headers)) {
            return;
        }
        for ((name, pb, _), (is_b64, is_qp)) in
            deferred_attachments.into_iter().zip(deferred_transfers)
        {
            let bytes = if is_b64 {
                rgx_core::base64::base64_decode_skipping_ws(pb, rgx_core::base64::STANDARD)
                    .unwrap_or_default()
            } else if is_qp {
                decode_qp(pb)
            } else {
                pb.to_vec()
            };
            if !on_part(MessagePart::Attachment(name, bytes)) {
                return;
            }
        }
    } else {
        let transfer_lower =
            header_value(hdr_bytes, "content-transfer-encoding").unwrap_or_default();
        let decoded = decode_body_cow(body, &transfer_lower);
        body_out.push_str(&decode_text(&decoded, charset_of(&content_type)));
        headers.push_str(&body_out);
        let _ = on_part(MessagePart::Text(headers));
    }
}

#[cfg(any(feature = "mbox", feature = "eml"))]
fn append_lines_to_string(bytes: &[u8], out: &mut String) {
    let mut start = 0usize;
    while let Some(rel) = rgx_core::memchr::memchr(b'\n', &bytes[start..]) {
        let i = start + rel;
        let end = if i > start && bytes[i - 1] == b'\r' {
            i - 1
        } else {
            i
        };
        push_utf8_line(&bytes[start..end], out);
        out.push('\n');
        start = i + 1;
    }
    if start < bytes.len() {
        push_utf8_line(&bytes[start..], out);
        out.push('\n');
    }
}

#[cfg(any(feature = "mbox", feature = "eml"))]
fn push_utf8_line(line: &[u8], out: &mut String) {
    if let Ok(s) = core::str::from_utf8(line) {
        out.push_str(s);
    } else {
        // Preserve raw 8-bit header bytes via Latin-1 lenient decoding.
        out.push_str(
            &String::from_utf8(rgx_core::charset::decode_lenient(line)).unwrap_or_default(),
        );
    }
}

#[cfg(any(feature = "mbox", feature = "eml"))]
fn split_on<'a>(hay: &'a [u8], delim: &'a [u8]) -> Split<'a> {
    Split { hay, delim }
}

#[cfg(any(feature = "mbox", feature = "eml"))]
struct Split<'a> {
    hay: &'a [u8],
    delim: &'a [u8],
}

#[cfg(any(feature = "mbox", feature = "eml"))]
impl<'a> Iterator for Split<'a> {
    type Item = &'a [u8];
    fn next(&mut self) -> Option<&'a [u8]> {
        if self.hay.is_empty() {
            return None;
        }
        match find_subslice(self.hay, self.delim) {
            Some(i) => {
                let head = &self.hay[..i];
                self.hay = &self.hay[i + self.delim.len()..];
                Some(head)
            }
            None => {
                let tail = self.hay;
                self.hay = &[];
                Some(tail)
            }
        }
    }
}

#[cfg(any(feature = "mbox", feature = "eml"))]
fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    rgx_core::memchr::memmem::find(hay, needle)
}

/// Extract unfolded bytes for the first matching header name.
#[cfg(any(feature = "mbox", feature = "eml"))]
fn header_value_bytes(headers: &[u8], name: &str) -> Option<Vec<u8>> {
    let mut value: Vec<u8> = Vec::new();
    let mut in_header = false;
    let mut start = 0usize;
    while start < headers.len() {
        let end = memchr2(b'\n', headers, start).unwrap_or(headers.len());
        let line = &headers[start..end];
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line
            .first()
            .map(|b| b.is_ascii_whitespace())
            .unwrap_or(false)
            && in_header
        {
            value.push(b' ');
            let trimmed = line
                .iter()
                .position(|b| !b.is_ascii_whitespace())
                .map(|o| &line[o..])
                .unwrap_or(&[]);
            value.extend_from_slice(trimmed);
        } else {
            in_header = false;
            if let Some(colon) = line.iter().position(|&b| b == b':') {
                let (k, v) = line.split_at(colon);
                let v = &v[1..];
                if ascii_eq_ignore_case(k, name.as_bytes()) {
                    value.clear();
                    let trimmed = v
                        .iter()
                        .position(|b| !b.is_ascii_whitespace())
                        .map(|o| &v[o..])
                        .unwrap_or(&[]);
                    let trimmed_end = trimmed
                        .iter()
                        .rposition(|b| !b.is_ascii_whitespace())
                        .map(|i| i + 1)
                        .unwrap_or(0);
                    value.extend_from_slice(&trimmed[..trimmed_end]);
                    in_header = true;
                }
            }
        }
        start = end + 1;
    }
    if value.is_empty() { None } else { Some(value) }
}

#[cfg(any(feature = "mbox", feature = "eml"))]
fn header_value(headers: &[u8], name: &str) -> Option<String> {
    header_value_bytes(headers, name).and_then(|v| String::from_utf8(v).ok())
}

#[cfg(any(feature = "mbox", feature = "eml"))]
fn header_value_lossy(headers: &[u8], name: &str) -> Option<String> {
    header_value_bytes(headers, name).map(|v| String::from_utf8_lossy(&v).into_owned())
}

#[cfg(any(feature = "mbox", feature = "eml"))]
fn ascii_eq_ignore_case(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b.iter())
            .all(|(x, y)| x.eq_ignore_ascii_case(y))
}

#[cfg(any(feature = "mbox", feature = "eml"))]
trait AsciiCi {
    fn contains_ascii_ci(&self, needle: &str) -> bool;
}
#[cfg(any(feature = "mbox", feature = "eml"))]
impl AsciiCi for [u8] {
    fn contains_ascii_ci(&self, needle: &str) -> bool {
        let n = needle.as_bytes();
        if n.is_empty() || n.len() > self.len() {
            return n.is_empty();
        }
        let mut i = 0;
        while i + n.len() <= self.len() {
            if ascii_eq_ignore_case(&self[i..i + n.len()], n) {
                return true;
            }
            i += 1;
        }
        false
    }
}

#[cfg(any(feature = "mbox", feature = "eml"))]
fn memchr2(needle: u8, hay: &[u8], from: usize) -> Option<usize> {
    rgx_core::memchr::memchr(needle, &hay[from..]).map(|p| p + from)
}

/// minimal quoted-printable decoder (enough for e-mail bodies)
#[cfg(any(feature = "mbox", feature = "eml"))]
fn decode_qp(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let Some(rel) = rgx_core::memchr::memchr(b'=', &input[i..]) else {
            out.extend_from_slice(&input[i..]);
            break;
        };
        if rel > 0 {
            out.extend_from_slice(&input[i..i + rel]);
        }
        i += rel;
        if i + 2 < input.len() && input[i + 1] == b'\r' && input[i + 2] == b'\n' {
            i += 3;
        } else if i + 1 < input.len() && input[i + 1] == b'\n' {
            i += 2;
        } else if i + 2 < input.len() {
            let h = |c: u8| (c as char).to_digit(16);
            match (h(input[i + 1]), h(input[i + 2])) {
                (Some(a), Some(b)) => {
                    out.push((a * 16 + b) as u8);
                    i += 3;
                }
                _ => {
                    out.push(b'=');
                    i += 1;
                }
            }
        } else {
            out.push(b'=');
            i += 1;
        }
    }
    out
}

/// Find the `(offset, len)` of the blank line terminating the header block.
#[cfg(any(feature = "mbox", feature = "eml"))]
fn header_end(raw: &[u8]) -> Option<(usize, usize)> {
    let mut line_start = 0usize;
    while line_start < raw.len() {
        let eol = line_start + rgx_core::memchr::memchr(b'\n', &raw[line_start..])?;
        let line = &raw[line_start..eol];
        if line.is_empty() || line == b"\r" {
            if line_start == 0 {
                return Some((0, eol + 1));
            }
            let h_end = if line_start >= 2 && &raw[line_start - 2..line_start] == b"\r\n" {
                line_start - 2
            } else {
                line_start - 1
            };
            return Some((h_end, (eol + 1) - h_end));
        }
        line_start = eol + 1;
    }
    None
}

#[cfg(any(feature = "mbox", feature = "eml"))]
fn header_block(raw: &[u8]) -> &[u8] {
    match header_end(raw) {
        Some((end, _)) => &raw[..end],
        None => raw,
    }
}

#[cfg(any(feature = "mbox", feature = "eml"))]
fn boundary_of(content_type: &str) -> Option<String> {
    content_type
        .split(';')
        .skip(1)
        .filter_map(|p| p.trim().strip_prefix("boundary="))
        .map(|b| b.trim_matches('"').to_string())
        .next()
}

#[cfg(any(feature = "mbox", feature = "eml"))]
fn filename_of(disposition: &str) -> Option<&str> {
    disposition
        .split(';')
        .skip(1)
        .filter_map(|p| p.trim().strip_prefix("filename="))
        .map(|f| f.trim_matches('"'))
        .next()
}

/// Extract `addr-spec` inside `<...>`, or return the trimmed header value.
#[cfg(any(feature = "mbox", feature = "eml"))]
fn addr_spec(value: &str) -> &str {
    let v = value.trim();
    if let Some(open) = v.find('<')
        && let Some(close) = v[open..].find('>')
    {
        return v[open + 1..open + close].trim();
    }
    v
}

/// Count MIME attachments without base64-decoding their payloads.
#[cfg(any(feature = "mbox", feature = "eml"))]
fn attachment_count(raw: &[u8]) -> usize {
    let Some((h_end, sep_len)) = header_end(raw) else {
        return 0;
    };
    let hdr = &raw[..h_end];
    let body = &raw[h_end + sep_len..];
    let content_type = header_value(hdr, "content-type").unwrap_or_default();
    let Some(boundary) = boundary_of(&content_type) else {
        return 0;
    };
    let mut delim = Vec::with_capacity(boundary.len() + 2);
    delim.extend_from_slice(b"--");
    delim.extend_from_slice(boundary.as_bytes());
    let mut count = 0usize;
    for part in split_on(body, &delim).skip(1) {
        let part = if part.starts_with(b"\r\n") {
            &part[2..]
        } else if part.starts_with(b"\n") {
            &part[1..]
        } else {
            part
        };
        if part.starts_with(b"--") {
            break;
        }
        let Some((ph_end, _)) = header_end(part) else {
            continue;
        };
        let cd = header_value(&part[..ph_end], "content-disposition").unwrap_or_default();
        if cd.starts_with("attachment") || filename_of(&cd).is_some() {
            count += 1;
        }
    }
    count
}

/// Extract `mail.*` filter facts from one message's header block.
#[cfg(any(feature = "mbox", feature = "eml"))]
fn header_facts(raw: &[u8], out: &mut Vec<Field>) {
    let hdr = header_block(raw);
    if let Some(from) = header_value_lossy(hdr, "from") {
        let addr = addr_spec(&from);
        if !addr.is_empty() {
            out.push(Field::new("mail.from", addr));
        }
    }
    if let Some(to) = header_value_lossy(hdr, "to") {
        out.push(Field::new("mail.to", &to));
    }
    if let Some(subject) = header_value_lossy(hdr, "subject") {
        out.push(Field::new("mail.subject", &subject));
    }
    if let Some(date) = header_value_lossy(hdr, "date") {
        out.push(Field::new("mail.date", &date));
    }
}

/// Byte ranges of messages inside an mbox split on `^From ` envelope lines.
#[cfg(feature = "mbox")]
fn mbox_messages(data: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut start = 0usize;
    for pos in rgx_core::memchr::memmem::find_iter(data, b"\nFrom ") {
        let next = pos + 1;
        out.push(&data[start..next]);
        start = next;
    }
    if start < data.len() {
        out.push(&data[start..]);
    }
    out
}

#[cfg(feature = "mbox")]
fn looks_like_mbox(data: &[u8]) -> bool {
    let end = memchr2(b'\n', data, 0).unwrap_or(data.len());
    data[..end].starts_with(b"From ")
}

#[cfg(any(feature = "mbox", feature = "eml"))]
fn charset_of(content_type: &str) -> Option<&str> {
    content_type
        .split(';')
        .skip(1)
        .filter_map(|p| p.trim().strip_prefix("charset="))
        .map(|c| c.trim().trim_matches('"'))
        .find(|c| !c.is_empty())
}

/// Decode body bytes using the declared `Content-Type` charset (Latin-1 fallback).
#[cfg(any(feature = "mbox", feature = "eml"))]
fn decode_text(bytes: &[u8], charset: Option<&str>) -> String {
    let decoded = match charset.and_then(|name| rgx_core::charset::decode_named(name, bytes)) {
        Some(text) => text,
        None => rgx_core::charset::decode_lenient(bytes),
    };
    String::from_utf8(decoded)
        .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

/// Decode RFC 2047 `=?charset?B|Q?text?=` encoded-words, leaving malformed tokens intact.
#[cfg(any(feature = "mbox", feature = "eml"))]
fn decode_encoded_words(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    let mut last_end = 0usize;
    let mut prev_encoded = false;
    while let Some(rel) = rgx_core::memchr::memmem::find(&b[i..], b"=?") {
        let at = i + rel;
        if let Some((text, end)) = parse_encoded_word(b, at) {
            let gap = &s[last_end..at];
            // RFC 2047 §6.2: the whitespace between two adjacent
            // encoded-words is not part of the text.
            if !(prev_encoded && gap.trim().is_empty()) {
                out.push_str(gap);
            }
            out.push_str(&text);
            i = end;
            last_end = end;
            prev_encoded = true;
        } else {
            i = at + 2;
        }
    }
    out.push_str(&s[last_end..]);
    out
}

#[cfg(any(feature = "mbox", feature = "eml"))]
fn parse_encoded_word(b: &[u8], start: usize) -> Option<(String, usize)> {
    let rest = b.get(start + 2..)?;
    let charset_end = rest.iter().position(|&c| c == b'?')?;
    let charset = core::str::from_utf8(&rest[..charset_end]).ok()?;
    if charset.is_empty() || charset.contains(' ') {
        return None;
    }
    let enc = *rest.get(charset_end + 1)?;
    if !matches!(enc, b'B' | b'b' | b'Q' | b'q') {
        return None;
    }
    let after = rest.get(charset_end + 3..)?;
    let text_end = find_subslice(after, b"?=")?;
    let raw = &after[..text_end];
    let bytes = match enc {
        b'B' | b'b' => {
            rgx_core::base64::base64_decode_skipping_ws(raw, rgx_core::base64::STANDARD).ok()?
        }
        _ => decode_q_word(raw),
    };
    let text = match rgx_core::charset::decode_named(charset, &bytes) {
        Some(v) => String::from_utf8(v).unwrap_or_default(),
        None => String::from_utf8(rgx_core::charset::decode_lenient(&bytes)).unwrap_or_default(),
    };
    Some((text, start + 2 + charset_end + 3 + text_end + 2))
}

/// Decode RFC 2047 `Q` payload (`=XX` hex escapes and `_` as space).
#[cfg(any(feature = "mbox", feature = "eml"))]
fn decode_q_word(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        match input[i] {
            b'_' => {
                out.push(b' ');
                i += 1;
            }
            b'=' if i + 2 < input.len() => {
                let h = |c: u8| (c as char).to_digit(16);
                match (h(input[i + 1]), h(input[i + 2])) {
                    (Some(a), Some(b)) => {
                        out.push((a * 16 + b) as u8);
                        i += 3;
                    }
                    _ => {
                        out.push(b'=');
                        i += 1;
                    }
                }
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

/// mbox: split on `^From ` lines; each message is its own searchable unit
/// plus its attachments as members.
#[cfg(feature = "mbox")]
pub struct Mbox;
#[cfg(feature = "mbox")]
impl Adapter for Mbox {
    fn name(&self) -> &'static str {
        "mbox"
    }
    fn extensions(&self) -> &'static [&'static str] {
        &["mbox", "mbx"]
    }
    /// Report first-message headers, `mail.messages` count, and box-wide `has.attachments`.
    fn facts(&self, data: &[u8], _path: &str) -> Vec<Field> {
        if !looks_like_mbox(data) {
            return Vec::new();
        }
        let messages = mbox_messages(data);
        let Some(first) = messages.first() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        header_facts(first, &mut out);
        out.push(Field::new("mail.messages", &messages.len().to_string()));
        let attachments: usize = messages.iter().map(|m| attachment_count(m)).sum();
        if attachments > 0 {
            out.push(Field::new("has.attachments", &attachments.to_string()));
        }
        out
    }
    fn extract(&self, data: &[u8], path: &str) -> Result<Outcome> {
        let mut out = String::new();
        let mut count = 0usize;
        self.for_each_message(data, |msg| {
            let mut msg_text = String::new();
            stream_message_parts(msg, false, &mut |part| {
                if let MessagePart::Text(t) = part {
                    msg_text = t;
                }
                true
            });
            let _ = writeln!(out, "--- message-{count}.eml ---\n{msg_text}");
            count += 1;
            true
        })?;
        let header = format!("mbox: {count} messages in {path}\n");
        let mut full = header;
        full.push_str(&out);
        Ok(Outcome::Text(full.into_bytes()))
    }

    fn extract_stream(
        &self,
        data: &[u8],
        path: &str,
        on_outcome: &mut dyn FnMut(Outcome) -> bool,
    ) -> Result<()> {
        let mut idx = 0usize;
        self.for_each_message(data, |msg| {
            let mut msg_text = String::new();
            stream_message_parts(msg, false, &mut |part| {
                if let MessagePart::Text(t) = part {
                    msg_text = t;
                }
                true
            });
            let mut chunk = String::new();
            if idx == 0 {
                let _ = writeln!(chunk, "mbox: streaming messages in {path}");
            }
            let _ = writeln!(chunk, "--- message-{idx}.eml ---\n{msg_text}");
            idx += 1;
            on_outcome(Outcome::Text(chunk.into_bytes()))
        })
    }
}

#[cfg(feature = "mbox")]
impl Mbox {
    fn for_each_message<'a>(
        &self,
        data: &'a [u8],
        mut on_msg: impl FnMut(&'a [u8]) -> bool,
    ) -> Result<()> {
        if !looks_like_mbox(data) {
            decline!("not an mbox (no 'From ' first line)");
        }
        let spans = mbox_messages(data);
        if spans.is_empty() {
            bail!("mbox contains no messages");
        }
        for msg in spans {
            if !on_msg(msg) {
                break;
            }
        }
        Ok(())
    }
}

/// Single .eml message: text + attachments as members.
#[cfg(feature = "eml")]
pub struct Eml;
#[cfg(feature = "eml")]
impl Adapter for Eml {
    fn name(&self) -> &'static str {
        "eml"
    }
    fn extensions(&self) -> &'static [&'static str] {
        &["eml"]
    }
    /// Report message header facts and `has.attachments` (when non-zero).
    fn facts(&self, data: &[u8], _path: &str) -> Vec<Field> {
        let mut out = Vec::new();
        header_facts(data, &mut out);
        let attachments = attachment_count(data);
        if attachments > 0 {
            out.push(Field::new("has.attachments", &attachments.to_string()));
        }
        out
    }
    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        let (text, attachments) = parse_message(data);
        if text.trim().is_empty() && attachments.is_empty() {
            bail!("empty message");
        }
        if attachments.is_empty() {
            return Ok(Outcome::Text(text.into_bytes()));
        }
        let mut members: Vec<(String, Vec<u8>)> = vec![("message.txt".into(), text.into_bytes())];
        for (i, (name, bytes)) in attachments.into_iter().enumerate() {
            members.push((format!("{i}-{name}"), bytes));
        }
        Ok(Outcome::Members(members))
    }

    fn extract_stream(
        &self,
        data: &[u8],
        _path: &str,
        on_outcome: &mut dyn FnMut(Outcome) -> bool,
    ) -> Result<()> {
        let mut attach_idx = 0usize;
        let mut any_text = false;
        let mut empty = true;
        // Scan headers and body without decoding attachments yet; if there
        // are attachments, emit message.txt first, then lazily decode each
        // attachment only if the callback asks for more.
        stream_message_parts(data, true, &mut |part| match part {
            MessagePart::Text(text) => {
                any_text = !text.trim().is_empty();
                empty = !any_text;
                on_outcome(Outcome::Members(vec![(
                    "message.txt".into(),
                    text.into_bytes(),
                )]))
            }
            MessagePart::Attachment(name, bytes) => {
                empty = false;
                let idx = attach_idx;
                attach_idx += 1;
                on_outcome(Outcome::Members(vec![(format!("{idx}-{name}"), bytes)]))
            }
        });
        if empty {
            bail!("empty message");
        }
        Ok(())
    }
}

#[cfg(all(test, any(feature = "mbox", feature = "eml")))]
mod tests {
    use super::*;

    #[cfg(any(feature = "mbox", feature = "eml"))]
    fn fact_of<'a>(facts: &'a [Field], name: &str) -> Option<&'a str> {
        rgx_core::filter::fact(facts, name)
    }

    #[cfg(feature = "eml")]
    #[test]
    fn eml_plain() {
        let raw = b"From: a@b.c\r\nSubject: ZIRCALOY test\r\n\r\nhello body\r\n";
        let e = Eml;
        match e.extract(raw, "x.eml").unwrap() {
            Outcome::Text(t) => {
                let s = String::from_utf8(t).unwrap();
                assert!(s.contains("ZIRCALOY"), "{s}");
                assert!(s.contains("hello body"), "{s}");
            }
            _ => panic!("expected text"),
        }
    }

    #[cfg(feature = "eml")]
    #[test]
    fn eml_attachment_recurse() {
        let b64 = rgx_core::base64::base64_encode(b"PDFDATA");
        let raw = format!(
            "From: a@b.c\r\nSubject: x\r\nMIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=BB\r\n\r\n\
             --BB\r\nContent-Type: text/plain\r\n\r\nbody here\r\n\
             --BB\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=\"r.pdf\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{b64}\r\n--BB--\r\n"
        );
        let e = Eml;
        match e.extract(raw.as_bytes(), "x.eml").unwrap() {
            Outcome::Members(m) => {
                assert_eq!(m.len(), 2);
                let att = m.iter().find(|(n, _)| n.contains("r.pdf")).unwrap();
                assert_eq!(att.1, b"PDFDATA");
            }
            _ => panic!("expected members"),
        }
    }

    #[cfg(feature = "eml")]
    #[test]
    fn eml_extract_stream_halts_after_message_body() {
        let b64 = rgx_core::base64::base64_encode(b"PDFDATA");
        let raw = format!(
            "From: a@b.c\r\nSubject: x\r\nMIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=BB\r\n\r\n\
             --BB\r\nContent-Type: text/plain\r\n\r\nbody here\r\n\
             --BB\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=\"r.pdf\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{b64}\r\n--BB--\r\n"
        );
        let mut seen = Vec::new();
        Eml.extract_stream(raw.as_bytes(), "x.eml", &mut |outcome| {
            if let Outcome::Members(m) = outcome {
                seen.extend(m.into_iter().map(|(n, _)| n));
            }
            false
        })
        .expect("eml stream");
        assert_eq!(seen, vec!["message.txt"]);
    }

    #[cfg(feature = "mbox")]
    #[test]
    fn mbox_split() {
        let raw = b"From alice@x Tue Jan  1 00:00:00 2024\nSubject: one\n\nbody1\nFrom bob@x Tue Jan  2 00:00:00 2024\nSubject: two\n\nbody2\n";
        let m = Mbox;
        match m.extract(raw, "a.mbox").unwrap() {
            Outcome::Text(t) => {
                let s = String::from_utf8(t).unwrap();
                assert!(s.contains("mbox: 2 messages"), "{s}");
                assert!(s.contains("body1"), "{s}");
                assert!(s.contains("body2"), "{s}");
            }
            _ => panic!("expected text"),
        }
    }

    #[cfg(feature = "eml")]
    #[test]
    fn eml_facts_report_the_headers() {
        let raw = b"From: admin@example.com\r\nTo: team@example.com\r\n\
                    Subject: calibration run\r\nDate: Tue, 1 Jan 2024 00:00:00 +0000\r\n\
                    \r\nbody\r\n";
        let facts = Eml.facts(raw, "x.eml");
        let from = fact_of(&facts, "mail.from");
        assert!(from == Some("admin@example.com"), "mail.from = {from:?}");
        let to = fact_of(&facts, "mail.to");
        assert!(to == Some("team@example.com"), "mail.to = {to:?}");
        let subject = fact_of(&facts, "mail.subject");
        assert!(
            subject == Some("calibration run"),
            "mail.subject = {subject:?}"
        );
        let date = fact_of(&facts, "mail.date");
        assert!(
            date == Some("Tue, 1 Jan 2024 00:00:00 +0000"),
            "mail.date = {date:?}"
        );
    }

    #[cfg(feature = "eml")]
    #[test]
    fn eml_facts_report_the_whole_address() {
        let raw = b"From: Jane Doe <admin@example.com>\r\nSubject: x\r\n\r\nbody\r\n";
        let facts = Eml.facts(raw, "x.eml");
        let from = fact_of(&facts, "mail.from");
        assert!(from == Some("admin@example.com"), "mail.from = {from:?}");
    }

    #[cfg(feature = "eml")]
    #[test]
    fn eml_facts_report_attachments_only_when_there_are_them() {
        let plain = b"From: admin@example.com\r\nSubject: x\r\n\r\nbody\r\n";
        let facts = Eml.facts(plain, "x.eml");
        let att = fact_of(&facts, "has.attachments");
        assert!(att.is_none(), "has.attachments = {att:?}");
        let ask = |text: &str| {
            rgx_core::filter::Filter::parse(text)
                .expect("the filter parses")
                .matches(&facts)
        };
        assert!(
            !ask("has:attachments"),
            "has:attachments on a plain message"
        );

        let b64 = rgx_core::base64::base64_encode(b"PDFDATA");
        let raw = format!(
            "From: admin@example.com\r\nSubject: x\r\nMIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=BB\r\n\r\n\
             --BB\r\nContent-Type: text/plain\r\n\r\nbody here\r\n\
             --BB\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=\"r.pdf\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{b64}\r\n--BB--\r\n"
        );
        let facts = Eml.facts(raw.as_bytes(), "x.eml");
        let att = fact_of(&facts, "has.attachments");
        assert!(att == Some("1"), "has.attachments = {att:?}");
    }

    #[cfg(feature = "eml")]
    #[test]
    fn the_facts_answer_the_filters_that_ask_for_them() {
        let b64 = rgx_core::base64::base64_encode(b"PDFDATA");
        let raw = format!(
            "From: Jane Doe <admin@example.com>\r\nTo: team@example.com\r\n\
             Subject: calibration run\r\nDate: Tue, 1 Jan 2024 00:00:00 +0000\r\n\
             MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=BB\r\n\r\n\
             --BB\r\nContent-Type: text/plain\r\n\r\nbody here\r\n\
             --BB\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=\"r.pdf\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{b64}\r\n--BB--\r\n"
        );
        let facts = Eml.facts(raw.as_bytes(), "x.eml");
        let ask = |text: &str| {
            rgx_core::filter::Filter::parse(text)
                .expect("the filter parses")
                .matches(&facts)
        };
        assert!(ask("mail:from:\"admin@example.com\""), "mail:from");
        assert!(ask("mail:from:\"example.com\""), "mail:from by domain");
        assert!(ask("mail:to:\"team@example.com\""), "mail:to");
        assert!(ask("mail:subject:\"calibration\""), "mail:subject");
        assert!(ask("has:attachments"), "has:attachments");
    }

    #[cfg(feature = "mbox")]
    #[test]
    fn mbox_facts_report_the_first_message_and_the_count() {
        let raw = b"From alice@x Tue Jan  1 00:00:00 2024\n\
                    From: alice@example.com\r\nTo: team@example.com\r\nSubject: one\r\n\
                    Date: Tue, 1 Jan 2024 00:00:00 +0000\r\n\r\nbody1\n\
                    From bob@x Tue Jan  2 00:00:00 2024\n\
                    From: bob@example.com\r\nSubject: two\r\n\r\nbody2\n";
        let facts = Mbox.facts(raw, "a.mbox");
        let from = fact_of(&facts, "mail.from");
        assert!(from == Some("alice@example.com"), "mail.from = {from:?}");
        let subject = fact_of(&facts, "mail.subject");
        assert!(subject == Some("one"), "mail.subject = {subject:?}");
        let count = fact_of(&facts, "mail.messages");
        assert!(count == Some("2"), "mail.messages = {count:?}");
    }

    #[cfg(any(feature = "mbox", feature = "eml"))]
    #[test]
    fn a_declared_charset_is_honoured() {
        let mut raw =
            b"From: a@b.c\r\nContent-Type: text/plain; charset=ISO-8859-1\r\n\r\n".to_vec();
        raw.extend_from_slice(b"caf\xe9\r\n");
        let (text, _) = parse_message(&raw);
        assert!(text.contains("café"), "{text}");
        assert!(!text.contains('\u{FFFD}'), "a byte became U+FFFD: {text}");
    }

    #[cfg(any(feature = "mbox", feature = "eml"))]
    #[test]
    fn an_undeclared_charset_keeps_every_byte() {
        let mut raw = b"From: a@b.c\r\n\r\n".to_vec();
        raw.extend_from_slice(b"caf\xe9\r\n");
        let (text, _) = parse_message(&raw);
        assert!(text.contains("café"), "{text}");
        assert!(!text.contains('\u{FFFD}'), "a byte became U+FFFD: {text}");
    }

    #[cfg(feature = "mbox")]
    #[test]
    fn an_mbox_keeps_the_bytes_of_every_message() {
        let mut raw = b"From alice@x Tue Jan  1 00:00:00 2024\nSubject: one\n\nbody1\n".to_vec();
        raw.extend_from_slice(b"From bob@x Tue Jan  2 00:00:00 2024\nSubject: two\n");
        raw.extend_from_slice(b"Content-Type: text/plain; charset=ISO-8859-1\r\n\r\ncaf\xe9\n");
        let out = match Mbox.extract(&raw, "a.mbox").unwrap() {
            Outcome::Text(t) => String::from_utf8(t).unwrap(),
            _ => panic!("expected text"),
        };
        assert!(out.contains("café"), "{out}");
        assert!(!out.contains('\u{FFFD}'), "a byte became U+FFFD: {out}");
    }

    #[cfg(any(feature = "mbox", feature = "eml"))]
    #[test]
    fn an_rfc2047_header_is_decoded() {
        // "=?UTF-8?B?...?=" over "Relatório Final"
        let raw = b"From: a@b.c\r\nSubject: =?UTF-8?B?UmVsYXTDs3JpbyBGaW5hbA==?=\r\n\r\nbody\r\n";
        let (text, _) = parse_message(raw);
        assert!(text.contains("Relatório Final"), "{text}");
        assert!(
            !text.contains("=?UTF-8?"),
            "the encoded-word survived: {text}"
        );
    }

    #[cfg(any(feature = "mbox", feature = "eml"))]
    #[test]
    fn an_rfc2047_q_header_is_decoded() {
        let raw = b"From: a@b.c\r\nSubject: =?ISO-8859-1?Q?caf=E9?=\r\n\r\nbody\r\n";
        let (text, _) = parse_message(raw);
        assert!(text.contains("café"), "{text}");
    }

    #[cfg(any(feature = "mbox", feature = "eml"))]
    #[test]
    fn whitespace_between_adjacent_encoded_words_is_dropped() {
        let raw = b"From: a@b.c\r\nSubject: =?UTF-8?B?UmVsYXTDs3JpbyA=?= =?UTF-8?B?RmluYWw=?=\r\n\r\nbody\r\n";
        let (text, _) = parse_message(raw);
        assert!(text.contains("Relatório Final"), "{text}");
    }

    #[cfg(any(feature = "mbox", feature = "eml"))]
    #[test]
    fn an_unreadable_encoded_word_is_left_alone() {
        let raw = b"From: a@b.c\r\nSubject: =?UTF-8?X?not-a-thing?=\r\n\r\nbody\r\n";
        let (text, _) = parse_message(raw);
        assert!(text.contains("=?UTF-8?X?not-a-thing?="), "{text}");
    }

    #[cfg(feature = "mbox")]
    #[test]
    fn mbox_extract_stream_halts_after_first_message() {
        let raw = b"From a@x Mon Jan 1 00:00:00 2024\nSubject: one\n\nfirst-hit\n\
                    From b@x Mon Jan 1 00:01:00 2024\nSubject: two\n\nsecond-skipped\n";
        let mut chunks = Vec::new();
        Mbox.extract_stream(raw, "box.mbox", &mut |outcome| {
            if let Outcome::Text(b) = outcome {
                chunks.push(String::from_utf8(b).unwrap());
            }
            false
        })
        .expect("mbox stream");
        assert_eq!(chunks.len(), 1);
        assert!(chunks[0].contains("first-hit"), "{}", chunks[0]);
        assert!(!chunks[0].contains("second-skipped"), "{}", chunks[0]);
    }

    #[cfg(any(feature = "mbox", feature = "eml"))]
    mod fuzz {
        use super::*;

        #[cfg(feature = "eml")]
        #[test]
        fn eml_never_panics_on_mutation() {
            let raw = b"From: a@b.c\r\nSubject: ZIRCALOY test\r\nMIME-Version: 1.0\r\n\
                        Content-Type: multipart/mixed; boundary=BB\r\n\r\n\
                        --BB\r\nContent-Type: text/plain\r\n\r\nbody\r\n--BB--\r\n"
                .to_vec();
            rgx_core::fuzzkit::assert_never_panics(
                vec![("multipart", raw), ("empty", vec![])],
                1000,
                "eml",
                |data| {
                    let _ = Eml.extract(data, "fuzz.eml");
                },
            );
        }

        #[cfg(feature = "mbox")]
        #[test]
        fn mbox_never_panics_on_mutation() {
            let raw = b"From alice@x Tue Jan  1 00:00:00 2024\nSubject: one\n\nbody1\n".to_vec();
            rgx_core::fuzzkit::assert_never_panics(
                vec![("mbox", raw), ("empty", vec![])],
                800,
                "mbox",
                |data| {
                    let _ = Mbox.extract(data, "fuzz.mbox");
                },
            );
        }

        #[cfg(all(feature = "mbox", feature = "eml"))]
        #[test]
        fn the_facts_never_panic_on_mutation() {
            let eml = b"From: a@b.c\r\nSubject: ZIRCALOY test\r\nMIME-Version: 1.0\r\n\
                        Content-Type: multipart/mixed; boundary=BB\r\n\r\n\
                        --BB\r\nContent-Type: text/plain\r\n\r\nbody\r\n--BB--\r\n"
                .to_vec();
            let mbox =
                b"From alice@x Tue Jan  1 00:00:00 2024\nFrom: a@b.c\nSubject: one\n\nbody1\n"
                    .to_vec();
            rgx_core::fuzzkit::assert_never_panics(
                vec![("eml", eml), ("mbox", mbox), ("empty", vec![])],
                1000,
                "mail-facts",
                |data| {
                    let _ = Eml.facts(data, "fuzz.eml");
                    let _ = Mbox.facts(data, "fuzz.mbox");
                },
            );
        }
    }
}
