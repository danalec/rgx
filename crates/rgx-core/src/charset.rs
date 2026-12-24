// SPDX-License-Identifier: AGPL-3.0-only

//! Charset lookup and UTF-8 decoding for declared single-byte (ISO-8859, Windows-125x, KOI8,
//! EBCDIC), multi-byte CJK (Shift_JIS, EUC-JP, Big5, EUC-KR, GB18030), UTF-16, ISO-2022-JP,
//! and UTF-7 streams, plus lossless UTF-8/Latin-1 fallback via [`decode_lenient`].

use alloc::vec::Vec;

use crate::charset_mb_table;
use crate::charset_state_table;
use crate::charset_table;

/// Zero-copy little-endian `u32` lookup table backed by an embedded `.bin` blob.
#[derive(Clone, Copy)]
pub struct LeU32Table(pub &'static [u8]);

impl LeU32Table {
    #[inline]
    pub const fn get(self, idx: usize) -> u32 {
        let o = idx * 4;
        u32::from_le_bytes([self.0[o], self.0[o + 1], self.0[o + 2], self.0[o + 3]])
    }
}

/// Zero-copy little-endian `u16` lookup table backed by an embedded `.bin` blob.
#[derive(Clone, Copy)]
pub struct LeU16Table(pub &'static [u8]);

impl LeU16Table {
    #[inline]
    pub const fn get(self, idx: usize) -> u16 {
        let o = idx * 2;
        u16::from_le_bytes([self.0[o], self.0[o + 1]])
    }
}

/// Packed multi-byte Unicode lookup table: BMP codepoints (`0..=0xFFFF`) live
/// inline in `entries`, while supplementary codepoints (`> 0xFFFF`) are stored in
/// `overflow` indexed by surrogate sentinel `0xD800 + idx`.
#[derive(Clone, Copy)]
pub struct MbTable {
    pub entries: LeU16Table,
    pub overflow: LeU32Table,
}

impl MbTable {
    #[inline]
    pub const fn get(self, idx: usize) -> u32 {
        let v = self.entries.get(idx);
        if v >= 0xD800 && v <= 0xDFFF {
            self.overflow.get((v - 0xD800) as usize)
        } else {
            v as u32
        }
    }
}

/// Legacy multi-byte CJK encoding descriptor (`scripts/gen_charset_mb_tables.py`).
pub struct MultiByte {
    pub name: &'static str,
    /// Standalone single-byte high-half mappings (`0x80..=0xFF`), such as half-width katakana.
    pub single: MbTable,
    pub lead_min: u8,
    pub lead_max: u8,
    pub trail_min: u8,
    pub trail_max: u8,
    pub leads: &'static [(u8, u8)],
    pub trails: &'static [(u8, u8)],
    /// Two-byte lookup table indexed by `(lead - lead_min) * stride + (trail - trail_min)`; `0` = unmapped.
    pub table: MbTable,
    pub prefix3: Option<Prefix3>,
    /// Four-byte pointer runs `(start_pointer, len, first_codepoint)` (GB18030).
    pub quad: &'static [(u32, u32, u32)],
}

/// Three-byte multi-byte form (`prefix` + two trail bytes, e.g. EUC-JP JIS X 0212).
pub struct Prefix3 {
    pub prefix: u8,
    pub trail_min: u8,
    pub trail_max: u8,
    pub table: MbTable,
}

impl PartialEq for MultiByte {
    fn eq(&self, other: &Self) -> bool {
        core::ptr::eq(self, other)
    }
}

impl Eq for MultiByte {}

impl core::fmt::Debug for MultiByte {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name)
    }
}

/// Supported character encodings.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Charset {
    Utf8,
    /// US-ASCII, decoded as Windows-1252 per the WHATWG Encoding Standard.
    Ascii,
    /// ISO-8859-1 (identity map `0x00..=0xFF` -> `U+0000..=U+00FF`).
    Latin1,
    /// Single-byte encoding with ASCII low half and 128-entry table for `0x80..=0xFF`.
    SingleByte(&'static [u16; 128]),
    /// Full 256-entry single-byte encoding whose low half is non-ASCII (EBCDIC).
    SingleByteFull(&'static [u16; 256]),
    /// Legacy multi-byte CJK encoding.
    MultiByte(&'static MultiByte),
    /// UTF-16 with optional BOM, defaulting to big-endian (RFC 2781 §4.3).
    Utf16,
    /// UTF-16 little-endian (optional BOM stripped).
    Utf16Le,
    /// UTF-16 big-endian (optional BOM stripped).
    Utf16Be,
    /// Stateful ISO-2022-JP (RFC 1468 + WHATWG katakana / JIS X 0212 extensions).
    Iso2022Jp,
    /// Stateful UTF-7 `+<base64>-` encoding (RFC 2152).
    Utf7,
}

/// Lowercased alphanumeric-only charset aliases (matching `ISO-8859-1`, `iso_8859-1`, `iso88591`).
const ALIASES: &[(&str, Charset)] = &[
    ("utf8", Charset::Utf8),
    ("unicode11utf8", Charset::Utf8),
    ("usascii", Charset::Ascii),
    ("ascii", Charset::Ascii),
    ("us", Charset::Ascii),
    ("iso88591", Charset::Latin1),
    ("latin1", Charset::Latin1),
    ("l1", Charset::Latin1),
    ("cp819", Charset::Latin1),
    ("ibm819", Charset::Latin1),
    ("iso88592", Charset::SingleByte(&charset_table::ISO_8859_2)),
    ("latin2", Charset::SingleByte(&charset_table::ISO_8859_2)),
    ("l2", Charset::SingleByte(&charset_table::ISO_8859_2)),
    ("iso88595", Charset::SingleByte(&charset_table::ISO_8859_5)),
    ("cyrillic", Charset::SingleByte(&charset_table::ISO_8859_5)),
    ("iso88597", Charset::SingleByte(&charset_table::ISO_8859_7)),
    ("greek", Charset::SingleByte(&charset_table::ISO_8859_7)),
    ("greek8", Charset::SingleByte(&charset_table::ISO_8859_7)),
    (
        "iso885915",
        Charset::SingleByte(&charset_table::ISO_8859_15),
    ),
    ("latin9", Charset::SingleByte(&charset_table::ISO_8859_15)),
    (
        "windows1250",
        Charset::SingleByte(&charset_table::WINDOWS_1250),
    ),
    ("cp1250", Charset::SingleByte(&charset_table::WINDOWS_1250)),
    (
        "windows1251",
        Charset::SingleByte(&charset_table::WINDOWS_1251),
    ),
    ("cp1251", Charset::SingleByte(&charset_table::WINDOWS_1251)),
    (
        "windows1252",
        Charset::SingleByte(&charset_table::WINDOWS_1252),
    ),
    ("cp1252", Charset::SingleByte(&charset_table::WINDOWS_1252)),
    ("xcp1252", Charset::SingleByte(&charset_table::WINDOWS_1252)),
    ("msansi", Charset::SingleByte(&charset_table::WINDOWS_1252)),
    (
        "windows1253",
        Charset::SingleByte(&charset_table::WINDOWS_1253),
    ),
    ("cp1253", Charset::SingleByte(&charset_table::WINDOWS_1253)),
    (
        "windows1254",
        Charset::SingleByte(&charset_table::WINDOWS_1254),
    ),
    ("cp1254", Charset::SingleByte(&charset_table::WINDOWS_1254)),
    (
        "windows1255",
        Charset::SingleByte(&charset_table::WINDOWS_1255),
    ),
    ("cp1255", Charset::SingleByte(&charset_table::WINDOWS_1255)),
    (
        "windows1257",
        Charset::SingleByte(&charset_table::WINDOWS_1257),
    ),
    ("cp1257", Charset::SingleByte(&charset_table::WINDOWS_1257)),
    (
        "windows1258",
        Charset::SingleByte(&charset_table::WINDOWS_1258),
    ),
    ("cp1258", Charset::SingleByte(&charset_table::WINDOWS_1258)),
    ("koi8r", Charset::SingleByte(&charset_table::KOI8_R)),
    ("koi8u", Charset::SingleByte(&charset_table::KOI8_U)),
    // IANA EBCDIC code page 037 aliases.
    (
        "ebcdiccpus",
        Charset::SingleByteFull(&charset_table::EBCDIC_CP_US),
    ),
    (
        "ebcdiccpca",
        Charset::SingleByteFull(&charset_table::EBCDIC_CP_US),
    ),
    (
        "ebcdiccpnl",
        Charset::SingleByteFull(&charset_table::EBCDIC_CP_US),
    ),
    (
        "ebcdiccpuk",
        Charset::SingleByteFull(&charset_table::EBCDIC_CP_US),
    ),
    (
        "ebcdiccpwt",
        Charset::SingleByteFull(&charset_table::EBCDIC_CP_US),
    ),
    (
        "cp037",
        Charset::SingleByteFull(&charset_table::EBCDIC_CP_US),
    ),
    (
        "ibm037",
        Charset::SingleByteFull(&charset_table::EBCDIC_CP_US),
    ),
    // Additional IANA EBCDIC code pages + PC Cyrillic IBM866 (ASCII low half).
    (
        "cp500",
        Charset::SingleByteFull(&charset_table::EBCDIC_CP_500),
    ),
    (
        "ibm500",
        Charset::SingleByteFull(&charset_table::EBCDIC_CP_500),
    ),
    (
        "csibm500",
        Charset::SingleByteFull(&charset_table::EBCDIC_CP_500),
    ),
    (
        "ebcdiccpbe",
        Charset::SingleByteFull(&charset_table::EBCDIC_CP_500),
    ),
    (
        "ebcdiccpch",
        Charset::SingleByteFull(&charset_table::EBCDIC_CP_500),
    ),
    (
        "ibm1047",
        Charset::SingleByteFull(&charset_table::EBCDIC_CP_1047),
    ),
    (
        "csibm1047",
        Charset::SingleByteFull(&charset_table::EBCDIC_CP_1047),
    ),
    (
        "cp1140",
        Charset::SingleByteFull(&charset_table::EBCDIC_CP_1140),
    ),
    (
        "ibm1140",
        Charset::SingleByteFull(&charset_table::EBCDIC_CP_1140),
    ),
    (
        "ibm01140",
        Charset::SingleByteFull(&charset_table::EBCDIC_CP_1140),
    ),
    (
        "cp01140",
        Charset::SingleByteFull(&charset_table::EBCDIC_CP_1140),
    ),
    (
        "ccsid01140",
        Charset::SingleByteFull(&charset_table::EBCDIC_CP_1140),
    ),
    (
        "csibm01140",
        Charset::SingleByteFull(&charset_table::EBCDIC_CP_1140),
    ),
    (
        "ebcdicus37euro",
        Charset::SingleByteFull(&charset_table::EBCDIC_CP_1140),
    ),
    (
        "cp875",
        Charset::SingleByteFull(&charset_table::EBCDIC_CP_875),
    ),
    (
        "ibm875",
        Charset::SingleByteFull(&charset_table::EBCDIC_CP_875),
    ),
    (
        "cp1026",
        Charset::SingleByteFull(&charset_table::EBCDIC_CP_1026),
    ),
    (
        "ibm1026",
        Charset::SingleByteFull(&charset_table::EBCDIC_CP_1026),
    ),
    (
        "csibm1026",
        Charset::SingleByteFull(&charset_table::EBCDIC_CP_1026),
    ),
    (
        "cp273",
        Charset::SingleByteFull(&charset_table::EBCDIC_CP_273),
    ),
    (
        "ibm273",
        Charset::SingleByteFull(&charset_table::EBCDIC_CP_273),
    ),
    (
        "csibm273",
        Charset::SingleByteFull(&charset_table::EBCDIC_CP_273),
    ),
    ("ibm866", Charset::SingleByte(&charset_table::CP_866)),
    ("cp866", Charset::SingleByte(&charset_table::CP_866)),
    ("866", Charset::SingleByte(&charset_table::CP_866)),
    ("csibm866", Charset::SingleByte(&charset_table::CP_866)),
    // Stateful encodings: ISO-2022-JP (RFC 1468) and UTF-7 (RFC 2152 / RFC 3501 §5.1.3).
    ("iso2022jp", Charset::Iso2022Jp),
    ("csiso2022jp", Charset::Iso2022Jp),
    ("utf7", Charset::Utf7),
    ("csutf7", Charset::Utf7),
    ("utf7imap", Charset::Utf7),
    ("utf16", Charset::Utf16),
    ("utf16le", Charset::Utf16Le),
    ("utf16be", Charset::Utf16Be),
    // Multi-byte CJK labels per the WHATWG Encoding Standard.
    ("shiftjis", Charset::MultiByte(&charset_mb_table::SHIFT_JIS)),
    ("sjis", Charset::MultiByte(&charset_mb_table::SHIFT_JIS)),
    ("mskanji", Charset::MultiByte(&charset_mb_table::SHIFT_JIS)),
    (
        "csshiftjis",
        Charset::MultiByte(&charset_mb_table::SHIFT_JIS),
    ),
    ("xsjis", Charset::MultiByte(&charset_mb_table::SHIFT_JIS)),
    ("cp932", Charset::MultiByte(&charset_mb_table::SHIFT_JIS)),
    (
        "windows31j",
        Charset::MultiByte(&charset_mb_table::SHIFT_JIS),
    ),
    ("eucjp", Charset::MultiByte(&charset_mb_table::EUC_JP)),
    (
        "cseucpkdfmtjapanese",
        Charset::MultiByte(&charset_mb_table::EUC_JP),
    ),
    ("xeucjp", Charset::MultiByte(&charset_mb_table::EUC_JP)),
    ("big5", Charset::MultiByte(&charset_mb_table::BIG5)),
    ("big5hkscs", Charset::MultiByte(&charset_mb_table::BIG5)),
    ("cnbig5", Charset::MultiByte(&charset_mb_table::BIG5)),
    ("csbig5", Charset::MultiByte(&charset_mb_table::BIG5)),
    ("xxbig5", Charset::MultiByte(&charset_mb_table::BIG5)),
    ("euckr", Charset::MultiByte(&charset_mb_table::EUC_KR)),
    ("cseuckr", Charset::MultiByte(&charset_mb_table::EUC_KR)),
    ("ksc5601", Charset::MultiByte(&charset_mb_table::EUC_KR)),
    ("ksc56011987", Charset::MultiByte(&charset_mb_table::EUC_KR)),
    ("ksc56011989", Charset::MultiByte(&charset_mb_table::EUC_KR)),
    ("gb18030", Charset::MultiByte(&charset_mb_table::GB18030)),
    (
        "gb180302000",
        Charset::MultiByte(&charset_mb_table::GB18030),
    ),
    (
        "gb180302005",
        Charset::MultiByte(&charset_mb_table::GB18030),
    ),
];

fn normalize(name: &str) -> alloc::string::String {
    let mut out = alloc::string::String::with_capacity(name.len());
    for b in name.bytes() {
        if b.is_ascii_alphanumeric() {
            out.push(b.to_ascii_lowercase() as char);
        }
    }
    out
}

pub const WINDOWS_1252: Charset = Charset::SingleByte(&charset_table::WINDOWS_1252);
pub const LATIN1: Charset = Charset::Latin1;
pub const SHIFT_JIS: Charset = Charset::MultiByte(&charset_mb_table::SHIFT_JIS);
pub const EUC_JP: Charset = Charset::MultiByte(&charset_mb_table::EUC_JP);
pub const BIG5: Charset = Charset::MultiByte(&charset_mb_table::BIG5);
pub const EUC_KR: Charset = Charset::MultiByte(&charset_mb_table::EUC_KR);
pub const GB18030: Charset = Charset::MultiByte(&charset_mb_table::GB18030);

/// Map a single Windows-1252 byte to its Unicode `char`.
pub fn windows_1252_char(b: u8) -> char {
    if b < 0x80 {
        return b as char;
    }
    let cp = charset_table::WINDOWS_1252[(b - 0x80) as usize] as u32;
    char::from_u32(cp).unwrap_or('\u{FFFD}')
}

/// Resolve a charset label (ignoring case, quotes, and non-alphanumeric separators).
pub fn lookup(name: &str) -> Option<Charset> {
    let key = normalize(name);
    if key.is_empty() {
        return None;
    }
    ALIASES
        .iter()
        .find(|(alias, _)| *alias == key)
        .map(|(_, cs)| *cs)
}

/// Decode `bytes` from `charset` into UTF-8.
pub fn decode(charset: Charset, bytes: &[u8]) -> Vec<u8> {
    match charset {
        Charset::Utf8 => bytes.to_vec(),
        Charset::Ascii => decode_single(&charset_table::WINDOWS_1252, bytes),
        Charset::Latin1 => decode_single(&LATIN1_TABLE, bytes),
        Charset::SingleByte(table) => decode_single(table, bytes),
        Charset::SingleByteFull(table) => decode_full(table, bytes),
        Charset::MultiByte(mb) => decode_multi(mb, bytes),
        Charset::Utf16 => decode_utf16(utf16_order(bytes), bytes),
        Charset::Utf16Le => decode_utf16(false, bytes),
        Charset::Utf16Be => decode_utf16(true, bytes),
        Charset::Iso2022Jp => decode_iso2022_jp(bytes),
        Charset::Utf7 => decode_utf7(bytes),
    }
}

/// Decode `bytes` using the charset named by `name`, or return `None` if unrecognized.
pub fn decode_named(name: &str, bytes: &[u8]) -> Option<Vec<u8>> {
    let cs = lookup(name)?;
    Some(decode(cs, bytes))
}

/// Return `bytes` unchanged if valid UTF-8, otherwise decode losslessly as Latin-1.
pub fn decode_lenient(bytes: &[u8]) -> Vec<u8> {
    if core::str::from_utf8(bytes).is_ok() {
        return bytes.to_vec();
    }
    decode_single(&LATIN1_TABLE, bytes)
}

static LATIN1_TABLE: [u16; 128] = {
    let mut t = [0u16; 128];
    let mut i = 0;
    while i < 128 {
        t[i] = 0x80 + i as u16;
        i += 1;
    }
    t
};

fn decode_single(table: &[u16; 128], bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() + bytes.len() / 4);
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b < 0x80 {
            out.push(b);
            i += 1;
            continue;
        }
        let cp = table[(b - 0x80) as usize];
        push_utf8(cp as u32, &mut out);
        i += 1;
    }
    out
}

fn decode_full(table: &[u16; 256], bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() + bytes.len() / 4);
    for &b in bytes {
        push_utf8(table[b as usize] as u32, &mut out);
    }
    out
}

/// Decode a multi-byte CJK stream, trying 4-, 3-, 2-, then 1-byte forms longest-first
/// and emitting `U+FFFD` + advancing by 1 byte on unmapped bytes (WHATWG error recovery).
fn decode_multi(mb: &MultiByte, bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() + bytes.len() / 4);
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b < 0x80 {
            out.push(b);
            i += 1;
            continue;
        }
        // The four-byte form: GB18030's extension to the Unicode planes.
        if !mb.quad.is_empty()
            && i + 3 < bytes.len()
            && let Some(cp) = quad_lookup(mb, &bytes[i..i + 4])
        {
            push_utf8(cp, &mut out);
            i += 4;
            continue;
        }
        // The three-byte form: EUC-JP's JIS X 0212.
        if let Some(p3) = mb.prefix3.as_ref()
            && b == p3.prefix
            && i + 2 < bytes.len()
        {
            let t1 = bytes[i + 1];
            let t2 = bytes[i + 2];
            if t1 >= p3.trail_min && t1 <= p3.trail_max && t2 >= p3.trail_min && t2 <= p3.trail_max
            {
                let stride = (p3.trail_max - p3.trail_min + 1) as usize;
                let cp = p3
                    .table
                    .get((t1 - p3.trail_min) as usize * stride + (t2 - p3.trail_min) as usize);
                if cp != 0 {
                    push_utf8(cp, &mut out);
                    i += 3;
                    continue;
                }
            }
        }
        // The two-byte form.
        if in_ranges(mb.leads, b) && i + 1 < bytes.len() {
            let t = bytes[i + 1];
            if in_ranges(mb.trails, t) && t >= mb.trail_min && t <= mb.trail_max {
                let stride = (mb.trail_max - mb.trail_min + 1) as usize;
                let cp = mb
                    .table
                    .get((b - mb.lead_min) as usize * stride + (t - mb.trail_min) as usize);
                if cp != 0 {
                    push_utf8(cp, &mut out);
                    i += 2;
                    continue;
                }
            }
        }
        // A single high byte: the half-width katakana, or nothing.
        let cp = mb.single.get((b - 0x80) as usize);
        push_utf8(if cp == 0 { 0xFFFD } else { cp }, &mut out);
        i += 1;
    }
    out
}

fn in_ranges(ranges: &[(u8, u8)], byte: u8) -> bool {
    ranges.iter().any(|(lo, hi)| byte >= *lo && byte <= *hi)
}

/// Binary-search GB18030's 4-byte pointer space `(start, len, base_cp)`.
fn quad_lookup(mb: &MultiByte, q: &[u8]) -> Option<u32> {
    if !(0x81..=0xFE).contains(&q[0])
        || !(0x30..=0x39).contains(&q[1])
        || !(0x81..=0xFE).contains(&q[2])
        || !(0x30..=0x39).contains(&q[3])
    {
        return None;
    }
    let pointer = (q[0] as u32 - 0x81) * 12600
        + (q[1] as u32 - 0x30) * 1260
        + (q[2] as u32 - 0x81) * 10
        + (q[3] as u32 - 0x30);
    let mut lo = 0usize;
    let mut hi = mb.quad.len();
    while lo < hi {
        let mid = (lo + hi) / 2;
        let (start, len, base) = mb.quad[mid];
        if pointer < start {
            hi = mid;
        } else if pointer >= start + len {
            lo = mid + 1;
        } else {
            return Some(base + (pointer - start));
        }
    }
    None
}

/// Detect UTF-16 byte order from BOM, defaulting to big-endian (RFC 2781 §4.3).
fn utf16_order(bytes: &[u8]) -> bool {
    match bytes {
        [0xFF, 0xFE, ..] => false,
        [0xFE, 0xFF, ..] => true,
        _ => true,
    }
}

fn decode_utf16(be: bool, bytes: &[u8]) -> Vec<u8> {
    let body = match bytes {
        [0xFF, 0xFE, rest @ ..] if !be => rest,
        [0xFE, 0xFF, rest @ ..] if be => rest,
        _ => bytes,
    };
    crate::encoding::decode_utf16(be, body)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Iso2022Jp {
    /// `ESC ( B`: ASCII.
    Ascii,
    /// `ESC ( J`: JIS X 0201 Roman (`\` -> yen, `~` -> overline; RFC 1468 §2).
    Roman,
    /// `ESC ( I` or `SO`: JIS X 0201 half-width katakana.
    Katakana,
    /// `ESC $ @` / `ESC $ B`: JIS X 0208 (2-byte).
    JisX0208,
    /// `ESC $ ( D`: JIS X 0212 (2-byte).
    JisX0212,
}

/// Parse an ISO-2022-JP designation escape (RFC 1468 §2 + WHATWG `ESC ( I` and `ESC $ ( D`).
fn iso2022_designation(bytes: &[u8], at: usize) -> Option<(Iso2022Jp, usize)> {
    let rest = &bytes[at..];
    if rest.starts_with(b"\x1b$(D") {
        Some((Iso2022Jp::JisX0212, 4))
    } else if rest.starts_with(b"\x1b(B") {
        Some((Iso2022Jp::Ascii, 3))
    } else if rest.starts_with(b"\x1b(J") {
        Some((Iso2022Jp::Roman, 3))
    } else if rest.starts_with(b"\x1b(I") {
        Some((Iso2022Jp::Katakana, 3))
    } else if rest.starts_with(b"\x1b$@") || rest.starts_with(b"\x1b$B") {
        Some((Iso2022Jp::JisX0208, 3))
    } else {
        None
    }
}

/// Number of bytes consumed by a malformed ISO-2022-JP escape prefix before resuming.
fn iso2022_malformed_len(bytes: &[u8], at: usize) -> usize {
    let rest = &bytes[at..];
    match rest.get(1) {
        None => 1,
        Some(b'(') => rest.len().min(3),
        Some(b'$') => match rest.get(2) {
            Some(b'(') => rest.len().min(4),
            _ => rest.len().min(3),
        },
        Some(_) => 2,
    }
}

/// Decode an ISO-2022-JP stream (RFC 1468), including legacy `SO`/`SI` (`0x0E`/`0x0F`)
/// katakana shifts and WHATWG replacement recovery on malformed escapes or invalid lead/trail bytes.
fn decode_iso2022_jp(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() + bytes.len() / 4);
    let mut state = Iso2022Jp::Ascii;
    let mut g0 = Iso2022Jp::Ascii;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == 0x1B {
            match iso2022_designation(bytes, i) {
                Some((next, len)) => {
                    state = next;
                    i += len;
                }
                None => {
                    push_utf8(0xFFFD, &mut out);
                    i += iso2022_malformed_len(bytes, i);
                }
            }
            continue;
        }
        match state {
            Iso2022Jp::Ascii => {
                if b == 0x0E {
                    g0 = state;
                    state = Iso2022Jp::Katakana;
                } else if b == 0x0F {
                    state = g0;
                } else if b < 0x80 {
                    out.push(b);
                } else {
                    push_utf8(0xFFFD, &mut out);
                }
                i += 1;
            }
            Iso2022Jp::Roman => {
                if b == 0x0E {
                    g0 = state;
                    state = Iso2022Jp::Katakana;
                } else if b == 0x0F {
                    state = g0;
                } else if b < 0x80 {
                    let cp = charset_state_table::JIS_X_0201_ROMAN[b as usize];
                    push_utf8(if cp == 0 { 0xFFFD } else { cp as u32 }, &mut out);
                } else {
                    push_utf8(0xFFFD, &mut out);
                }
                i += 1;
            }
            Iso2022Jp::Katakana => {
                if b == 0x0E {
                    g0 = state;
                    state = Iso2022Jp::Katakana;
                } else if b == 0x0F {
                    state = g0;
                } else if (0x21..=0x5F).contains(&b) {
                    let cp = charset_state_table::JIS_X_0201_KATAKANA[b as usize];
                    push_utf8(if cp == 0 { 0xFFFD } else { cp as u32 }, &mut out);
                } else {
                    push_utf8(0xFFFD, &mut out);
                }
                i += 1;
            }
            Iso2022Jp::JisX0208 | Iso2022Jp::JisX0212 => {
                if !(0x21..=0x7E).contains(&b) {
                    push_utf8(0xFFFD, &mut out);
                    i += 1;
                    continue;
                }
                let trail = match bytes.get(i + 1) {
                    Some(&trail) => trail,
                    None => {
                        push_utf8(0xFFFD, &mut out);
                        i += 1;
                        continue;
                    }
                };
                if !(0x21..=0x7E).contains(&trail) {
                    // Emit U+FFFD for the invalid lead and re-examine `trail` next iteration.
                    push_utf8(0xFFFD, &mut out);
                    i += 1;
                    continue;
                }
                let table = match state {
                    Iso2022Jp::JisX0212 => charset_state_table::JIS_X_0212,
                    _ => charset_state_table::JIS_X_0208,
                };
                let cp = table.get((b - 0x21) as usize * 94 + (trail - 0x21) as usize);
                if cp == 0 {
                    push_utf8(0xFFFD, &mut out);
                } else {
                    push_utf8(cp as u32, &mut out);
                }
                i += 2;
            }
        }
    }
    out
}

fn utf7_base64_value(b: u8) -> Option<u32> {
    if b >= 0x80 {
        return None;
    }
    let value = charset_state_table::UTF7_BASE64[b as usize];
    if value == 0xFF {
        None
    } else {
        Some(value as u32)
    }
}

/// Decode a UTF-7 stream (RFC 2152): `+-` decodes to `+`, `+<base64>-` decodes UTF-16BE
/// code units (absorbing a trailing `-` per RFC 2152 rule 2), and malformed shifts or
/// non-zero padding bits emit `U+FFFD` without consuming the terminating non-base64 byte.
fn decode_utf7(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() + bytes.len() / 4);
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b != b'+' {
            if b < 0x80 {
                out.push(b);
            } else {
                push_utf8(0xFFFD, &mut out);
            }
            i += 1;
            continue;
        }
        i += 1;
        match bytes.get(i) {
            None => {
                push_utf8(0xFFFD, &mut out);
                continue;
            }
            Some(&b'-') => {
                out.push(b'+');
                i += 1;
                continue;
            }
            Some(&c) => {
                if utf7_base64_value(c).is_none() {
                    push_utf8(0xFFFD, &mut out);
                    continue;
                }
            }
        }
        let start = i;
        let mut acc: u32 = 0;
        let mut nbits: u32 = 0;
        while i < bytes.len() {
            match utf7_base64_value(bytes[i]) {
                Some(value) => {
                    acc = (acc << 6) | value;
                    nbits += 6;
                    if nbits >= 16 {
                        nbits -= 16;
                        acc &= (1 << nbits) - 1;
                    }
                    i += 1;
                }
                None => break,
            }
        }
        let count = i - start;
        if bytes.get(i) == Some(&b'-') {
            i += 1;
        }
        let bits = (count * 6) as u32;
        let octets = bits / 8;
        // RFC 2152 rule 2: must contain whole 16-bit units with zero trailing padding bits.
        if octets < 2 || octets % 2 == 1 || acc != 0 {
            push_utf8(0xFFFD, &mut out);
            continue;
        }
        let mut high: Option<u16> = None;
        let mut acc: u32 = 0;
        let mut nbits: u32 = 0;
        for &c in &bytes[start..start + count] {
            let value = match utf7_base64_value(c) {
                Some(value) => value,
                None => break,
            };
            acc = (acc << 6) | value;
            nbits += 6;
            if nbits < 16 {
                continue;
            }
            nbits -= 16;
            let unit = ((acc >> nbits) & 0xFFFF) as u16;
            acc &= (1 << nbits) - 1;
            if let Some(h) = high.take() {
                if (0xDC00..=0xDFFF).contains(&unit) {
                    let cp = 0x10000 + (((h as u32) - 0xD800) << 10) + ((unit as u32) - 0xDC00);
                    push_utf8(cp, &mut out);
                    continue;
                }
                push_utf8(0xFFFD, &mut out);
            }
            if (0xD800..=0xDBFF).contains(&unit) {
                high = Some(unit);
            } else if (0xDC00..=0xDFFF).contains(&unit) {
                push_utf8(0xFFFD, &mut out);
            } else {
                push_utf8(unit as u32, &mut out);
            }
        }
        if high.is_some() {
            push_utf8(0xFFFD, &mut out);
        }
    }
    out
}

fn push_utf8(cp: u32, out: &mut Vec<u8>) {
    if cp < 0x80 {
        out.push(cp as u8);
    } else if cp < 0x800 {
        out.push(0xC0 | (cp >> 6) as u8);
        out.push(0x80 | (cp & 0x3F) as u8);
    } else if cp < 0x10000 {
        out.push(0xE0 | (cp >> 12) as u8);
        out.push(0x80 | ((cp >> 6) & 0x3F) as u8);
        out.push(0x80 | (cp & 0x3F) as u8);
    } else {
        out.push(0xF0 | (cp >> 18) as u8);
        out.push(0x80 | ((cp >> 12) & 0x3F) as u8);
        out.push(0x80 | ((cp >> 6) & 0x3F) as u8);
        out.push(0x80 | (cp & 0x3F) as u8);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;

    fn utf8(bytes: &[u8]) -> String {
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    #[test]
    fn latin1_high_byte_becomes_its_codepoint() {
        let out = decode(Charset::Latin1, b"caf\xe9");
        assert_eq!(utf8(&out), "café");
    }

    #[test]
    fn cp1252_maps_the_high_half_and_keeps_the_c1_controls() {
        // WHATWG maps undefined CP1252 slots (e.g. 0x81) to C1 controls rather than U+FFFD.
        let out = decode(
            Charset::SingleByte(&charset_table::WINDOWS_1252),
            b"\x93q\x81",
        );
        assert_eq!(utf8(&out), "\u{201C}q\u{0081}");
    }

    #[test]
    fn iso8859_5_reads_cyrillic() {
        let out = decode(Charset::SingleByte(&charset_table::ISO_8859_5), b"\xb0\xd0");
        assert_eq!(utf8(&out), "\u{0410}\u{0430}");
    }

    #[test]
    fn names_are_matched_case_insensitively_and_without_separators() {
        assert_eq!(lookup("ISO-8859-1"), Some(Charset::Latin1));
        assert_eq!(lookup("iso_8859-1"), Some(Charset::Latin1));
        assert_eq!(lookup("UTF-8"), Some(Charset::Utf8));
        assert_eq!(lookup("\"windows-1252\""), lookup("windows-1252"));
        assert_eq!(lookup("charset=ISO-8859-2"), None);
    }

    #[test]
    fn an_unknown_name_is_none_and_not_a_guess() {
        assert_eq!(lookup("ebcdic"), None);
        assert_eq!(lookup(""), None);
        assert!(decode_named("ebcdic", b"x").is_none());
    }

    #[test]
    fn lenient_keeps_valid_utf8_and_never_loses_a_byte() {
        let utf = "café — naïve";
        assert_eq!(utf8(&decode_lenient(utf.as_bytes())), utf);

        let out = decode_lenient(b"caf\xe9");
        assert_eq!(utf8(&out), "café");
        assert!(!utf8(&out).contains('\u{FFFD}'));
    }

    #[test]
    fn utf16_is_decoded_in_both_orders() {
        let mut le = vec![0xFF, 0xFE];
        for u in "café".encode_utf16() {
            le.extend_from_slice(&u.to_le_bytes());
        }
        assert_eq!(utf8(&decode(Charset::Utf16, &le)), "café");

        let mut be = vec![0xFE, 0xFF];
        for u in "café".encode_utf16() {
            be.extend_from_slice(&u.to_be_bytes());
        }
        assert_eq!(utf8(&decode(Charset::Utf16, &be)), "café");
    }

    #[test]
    fn utf16_without_a_mark_is_big_endian() {
        let mut be = Vec::new();
        for u in "hi".encode_utf16() {
            be.extend_from_slice(&u.to_be_bytes());
        }
        assert_eq!(utf8(&decode(Charset::Utf16Be, &be)), "hi");
    }

    fn charset_for(name: &str) -> Charset {
        match name {
            "SHIFT_JIS" => Charset::MultiByte(&charset_mb_table::SHIFT_JIS),
            "EUC_JP" => Charset::MultiByte(&charset_mb_table::EUC_JP),
            "BIG5" => Charset::MultiByte(&charset_mb_table::BIG5),
            "EUC_KR" => Charset::MultiByte(&charset_mb_table::EUC_KR),
            "GB18030" => Charset::MultiByte(&charset_mb_table::GB18030),
            other => panic!("no such encoding: {other}"),
        }
    }

    #[test]
    fn the_multi_byte_fixtures_round_trip() {
        let fixtures: &[(&str, Charset, &[u8], &[u8])] = &[
            (
                "shift_jis",
                Charset::MultiByte(&charset_mb_table::SHIFT_JIS),
                include_bytes!("../testdata/charset/shift_jis.bin"),
                include_bytes!("../testdata/charset/shift_jis.expected"),
            ),
            (
                "euc_jp",
                Charset::MultiByte(&charset_mb_table::EUC_JP),
                include_bytes!("../testdata/charset/euc_jp.bin"),
                include_bytes!("../testdata/charset/euc_jp.expected"),
            ),
            (
                "big5",
                Charset::MultiByte(&charset_mb_table::BIG5),
                include_bytes!("../testdata/charset/big5.bin"),
                include_bytes!("../testdata/charset/big5.expected"),
            ),
            (
                "euc_kr",
                Charset::MultiByte(&charset_mb_table::EUC_KR),
                include_bytes!("../testdata/charset/euc_kr.bin"),
                include_bytes!("../testdata/charset/euc_kr.expected"),
            ),
            (
                "gb18030",
                Charset::MultiByte(&charset_mb_table::GB18030),
                include_bytes!("../testdata/charset/gb18030.bin"),
                include_bytes!("../testdata/charset/gb18030.expected"),
            ),
            (
                "euc_jp_three",
                Charset::MultiByte(&charset_mb_table::EUC_JP),
                include_bytes!("../testdata/charset/euc_jp_three.bin"),
                include_bytes!("../testdata/charset/euc_jp_three.expected"),
            ),
            (
                "gb18030_quad",
                Charset::MultiByte(&charset_mb_table::GB18030),
                include_bytes!("../testdata/charset/gb18030_quad.bin"),
                include_bytes!("../testdata/charset/gb18030_quad.expected"),
            ),
        ];
        for (name, cs, encoded, expected) in fixtures {
            let out = utf8(&decode(*cs, encoded));
            assert_eq!(out, utf8(expected), "{name}");
        }
    }

    #[test]
    fn the_sampled_table_decodes_to_what_the_reference_says() {
        let vectors = include_str!("../testdata/charset/vectors.txt");
        let mut checked = 0usize;
        for line in vectors.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.split_whitespace();
            let name = parts.next().expect("a name");
            let hex = parts.next().expect("the bytes");
            let cp = u32::from_str_radix(parts.next().expect("a codepoint"), 16).expect("hex");
            let bytes: Vec<u8> = (0..hex.len() / 2)
                .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).expect("hex"))
                .collect();
            let text = utf8(&decode(charset_for(name), &bytes));
            let mut chars = text.chars();
            let got = chars.next().expect("a character");
            assert_eq!(chars.next(), None, "{name} {hex} decoded to more than one");
            assert_eq!(got as u32, cp, "{name} {hex}");
            checked += 1;
        }
        assert!(checked > 1000, "the sample must be a sample: {checked}");
    }

    #[test]
    fn a_byte_that_fits_no_form_is_a_replacement_and_the_stream_goes_on() {
        let out = utf8(&decode(
            Charset::MultiByte(&charset_mb_table::SHIFT_JIS),
            b"\x80ok",
        ));
        assert_eq!(out, "\u{FFFD}ok");
    }

    fn declared_charset<'a>(document: &'a [u8], key: &[u8]) -> Option<&'a str> {
        let at = document.windows(key.len()).position(|w| w == key)? + key.len();
        let rest = &document[at..];
        let end = rest
            .iter()
            .position(|b| matches!(*b, b'"' | b';' | b'>' | b'\r' | b'\n'))
            .unwrap_or(rest.len());
        core::str::from_utf8(&rest[..end]).ok().map(str::trim)
    }

    fn decode_declared(document: &[u8], body: &[u8], key: &[u8]) -> String {
        let name = declared_charset(document, key).expect("the document declares a charset");
        let cs = lookup(name).unwrap_or_else(|| panic!("no such charset: {name}"));
        utf8(&decode(cs, body))
    }

    #[test]
    fn a_cp1258_part_is_read_in_the_charset_it_declares() {
        let document = b"Content-Type: text/plain; charset=windows-1258\r\n\r\n";
        let body = b"\xD0\xF4\x6E\x67\x20\xC1"; // "Đông Á" in CP1258
        let text = decode_declared(document, body, b"charset=");
        assert!(text.contains("Đông Á"), "{text}");
        assert!(!text.contains('\u{FFFD}'), "a byte became U+FFFD: {text}");
    }

    #[test]
    fn a_koi8u_page_is_read_in_the_charset_it_declares() {
        let document = b"<html><head><meta charset=\"koi8-u\"></head><body>";
        let body = b"\xEB\xC9\xA7\xD7"; // "Київ" in KOI8-U
        let text = decode_declared(document, body, b"charset=\"");
        assert!(text.contains("Київ"), "{text}");
        assert!(!text.contains('\u{FFFD}'), "a byte became U+FFFD: {text}");
    }

    #[test]
    fn an_ebcdic_prolog_is_read_in_the_charset_it_declares() {
        let document = b"<?xml version=\"1.0\" encoding=\"cp037\"?>";
        let body = b"\xC9\xC2\xD4\x40\xF3\xF2\xF7\xF0"; // "IBM 3270" in EBCDIC CP037
        let text = decode_declared(document, body, b"encoding=\"");
        assert!(text.contains("IBM 3270"), "{text}");
        assert!(!text.contains('\u{FFFD}'), "a byte became U+FFFD: {text}");
    }

    #[test]
    fn the_new_encodings_answer_to_their_names() {
        let cp1258 = Charset::SingleByte(&charset_table::WINDOWS_1258);
        assert_eq!(lookup("windows-1258"), Some(cp1258));
        assert_eq!(lookup("cp1258"), Some(cp1258));

        let koi8u = Charset::SingleByte(&charset_table::KOI8_U);
        assert_eq!(lookup("koi8-u"), Some(koi8u));
        assert_eq!(lookup("koi8u"), Some(koi8u));

        let ebcdic = Charset::SingleByteFull(&charset_table::EBCDIC_CP_US);
        assert_eq!(lookup("ebcdic-cp-us"), Some(ebcdic));
        assert_eq!(lookup("cp037"), Some(ebcdic));
        assert_eq!(lookup("ibm037"), Some(ebcdic));
    }

    #[test]
    fn iso2022_jp_reads_the_plain_text_it_starts_in() {
        let out = utf8(&decode(Charset::Iso2022Jp, b"Hello, world!"));
        assert_eq!(out, "Hello, world!");
    }

    #[test]
    fn iso2022_jp_reads_each_designation() {
        assert_eq!(utf8(&decode(Charset::Iso2022Jp, b"\x1b(BABC")), "ABC");
        assert_eq!(
            utf8(&decode(Charset::Iso2022Jp, b"\x1b(J\x5c\x7e")),
            "\u{00A5}\u{203E}"
        );
        assert_eq!(
            utf8(&decode(Charset::Iso2022Jp, b"\x1b(I\x21\x22\x5f")),
            "\u{FF61}\u{FF62}\u{FF9F}"
        );
        assert_eq!(utf8(&decode(Charset::Iso2022Jp, b"\x1b$B$\x33")), "こ");
        assert_eq!(utf8(&decode(Charset::Iso2022Jp, b"\x1b$@$\x33")), "こ");
        assert_eq!(
            utf8(&decode(Charset::Iso2022Jp, b"\x1b$(D\"\x2f")),
            "\u{02D8}"
        );
    }

    #[test]
    fn iso2022_jp_switches_set_in_the_middle_of_the_stream() {
        let out = utf8(&decode(
            Charset::Iso2022Jp,
            b"\x1b$B\x46\x7c\x4b\x5c\x1b(Bok",
        ));
        assert_eq!(out, "日本ok");
    }

    #[test]
    fn iso2022_jp_shifts_to_the_katakana_set_and_back() {
        let out = utf8(&decode(Charset::Iso2022Jp, b"\x1b(J\x0e\x21\x22\x0f!"));
        assert_eq!(out, "\u{FF61}\u{FF62}!");
    }

    #[test]
    fn iso2022_jp_a_broken_stream_is_a_replacement_and_the_stream_goes_on() {
        assert_eq!(utf8(&decode(Charset::Iso2022Jp, b"a\x1b(Zb")), "a\u{FFFD}b");
        assert_eq!(utf8(&decode(Charset::Iso2022Jp, b"a\x80b")), "a\u{FFFD}b");
        assert_eq!(utf8(&decode(Charset::Iso2022Jp, b"\x1b$B$")), "\u{FFFD}");
        assert_eq!(
            utf8(&decode(Charset::Iso2022Jp, b"\x1b$B$\x20")),
            "\u{FFFD}\u{FFFD}"
        );
        assert_eq!(
            utf8(&decode(Charset::Iso2022Jp, b"\x1b$B$\x7c")),
            "\u{FFFD}"
        );
    }

    #[test]
    fn utf7_reads_a_shifted_section() {
        assert_eq!(
            utf8(&decode(Charset::Utf7, b"A+ImIDkQ.")),
            "A\u{2262}\u{0391}."
        );
        assert_eq!(
            utf8(&decode(Charset::Utf7, b"Hi Mom -+Jjo--!")),
            "Hi Mom -\u{263A}-!"
        );
        assert_eq!(utf8(&decode(Charset::Utf7, b"+ZeVnLIqe-")), "日本語");
        assert_eq!(
            utf8(&decode(Charset::Utf7, b"Item 3 is +AKM-1.")),
            "Item 3 is \u{00A3}1."
        );
    }

    #[test]
    fn utf7_reads_the_literal_plus() {
        assert_eq!(utf8(&decode(Charset::Utf7, b"+-")), "+");
    }

    #[test]
    fn utf7_reads_a_character_outside_the_basic_plane() {
        assert_eq!(utf8(&decode(Charset::Utf7, b"+2D3eAA-")), "\u{1F600}");
    }

    #[test]
    fn utf7_a_broken_stream_is_a_replacement_and_the_stream_goes_on() {
        assert_eq!(utf8(&decode(Charset::Utf7, b"a+*b")), "a\u{FFFD}*b");
        assert_eq!(utf8(&decode(Charset::Utf7, b"a+b")), "a\u{FFFD}");
        assert_eq!(utf8(&decode(Charset::Utf7, b"+ab*c-")), "\u{FFFD}*c-");
        assert_eq!(utf8(&decode(Charset::Utf7, b"abc+def")), "abc\u{FFFD}");
        assert_eq!(utf8(&decode(Charset::Utf7, b"a\x80b")), "a\u{FFFD}b");
        assert_eq!(utf8(&decode(Charset::Utf7, b"abc+")), "abc\u{FFFD}");
    }

    #[test]
    fn the_other_ibm_code_pages_read_their_own_bytes() {
        let cases: &[(&str, Charset, &str, &[u8])] = &[
            (
                "cp500",
                Charset::SingleByteFull(&charset_table::EBCDIC_CP_500),
                "IBM 500: naive",
                b"\xC9\xC2\xD4\x40\xF5\xF0\xF0\x7A\x40\x95\x81\x89\xA5\x85",
            ),
            (
                "cp1047",
                Charset::SingleByteFull(&charset_table::EBCDIC_CP_1047),
                "IBM 1047: open systems",
                b"\xC9\xC2\xD4\x40\xF1\xF0\xF4\xF7\x7A\x40\x96\x97\x85\x95\x40\xA2\xA8\xA2\xA3\x85\x94\xA2",
            ),
            (
                "cp1140",
                Charset::SingleByteFull(&charset_table::EBCDIC_CP_1140),
                "IBM 1140: euro \u{20AC}",
                b"\xC9\xC2\xD4\x40\xF1\xF1\xF4\xF0\x7A\x40\x85\xA4\x99\x96\x40\x9F",
            ),
            (
                "cp875",
                Charset::SingleByteFull(&charset_table::EBCDIC_CP_875),
                "IBM 875: greek \u{03B1}\u{03B2}\u{03B3}",
                b"\xC9\xC2\xD4\x40\xF8\xF7\xF5\x7A\x40\x87\x99\x85\x85\x92\x40\x8A\x8B\x8C",
            ),
            (
                "cp1026",
                Charset::SingleByteFull(&charset_table::EBCDIC_CP_1026),
                "IBM 1026: turkish \u{0131}\u{0130}\u{015F}\u{011F}",
                b"\xC9\xC2\xD4\x40\xF1\xF0\xF2\xF6\x7A\x40\xA3\xA4\x99\x92\x89\xA2\x88\x40\x79\x5B\x6A\xD0",
            ),
            (
                "cp273",
                Charset::SingleByteFull(&charset_table::EBCDIC_CP_273),
                "IBM 273: german \u{00E4}\u{00F6}\u{00FC}\u{00DF}",
                b"\xC9\xC2\xD4\x40\xF2\xF7\xF3\x7A\x40\x87\x85\x99\x94\x81\x95\x40\xC0\x6A\xD0\xA1",
            ),
            (
                "ibm866",
                Charset::SingleByte(&charset_table::CP_866),
                "IBM 866: cyrillic \u{043F}\u{0440}\u{0438}\u{0432}\u{0435}\u{0442}",
                b"IBM 866: cyrillic \xAF\xE0\xA8\xA2\xA5\xE2",
            ),
        ];
        for (name, cs, text, bytes) in cases {
            let out = utf8(&decode(*cs, bytes));
            assert_eq!(out, *text, "{name}");
            assert!(!out.contains('\u{FFFD}'), "{name}: a byte became U+FFFD");
        }
    }

    #[test]
    fn the_stateful_encodings_answer_to_their_names() {
        assert_eq!(lookup("iso-2022-jp"), Some(Charset::Iso2022Jp));
        assert_eq!(lookup("ISO2022JP"), Some(Charset::Iso2022Jp));
        assert_eq!(lookup("csISO2022JP"), Some(Charset::Iso2022Jp));
        assert_eq!(lookup("utf-7"), Some(Charset::Utf7));
        assert_eq!(lookup("UTF7"), Some(Charset::Utf7));
        assert_eq!(lookup("csUTF7"), Some(Charset::Utf7));
        assert_eq!(lookup("utf-7-imap"), Some(Charset::Utf7));
    }

    #[test]
    fn the_other_ibm_code_pages_answer_to_their_names() {
        let cp500 = Charset::SingleByteFull(&charset_table::EBCDIC_CP_500);
        assert_eq!(lookup("cp500"), Some(cp500));
        assert_eq!(lookup("ibm500"), Some(cp500));
        assert_eq!(lookup("csIBM500"), Some(cp500));
        assert_eq!(lookup("ebcdic-cp-be"), Some(cp500));

        let cp1047 = Charset::SingleByteFull(&charset_table::EBCDIC_CP_1047);
        assert_eq!(lookup("ibm1047"), Some(cp1047));
        assert_eq!(lookup("IBM-1047"), Some(cp1047));
        assert_eq!(lookup("csIBM1047"), Some(cp1047));

        let cp1140 = Charset::SingleByteFull(&charset_table::EBCDIC_CP_1140);
        assert_eq!(lookup("cp1140"), Some(cp1140));
        assert_eq!(lookup("ibm01140"), Some(cp1140));
        assert_eq!(lookup("cp01140"), Some(cp1140));
        assert_eq!(lookup("csIBM01140"), Some(cp1140));
        assert_eq!(lookup("ebcdic-us-37+euro"), Some(cp1140));

        let cp875 = Charset::SingleByteFull(&charset_table::EBCDIC_CP_875);
        assert_eq!(lookup("cp875"), Some(cp875));
        assert_eq!(lookup("ibm875"), Some(cp875));

        let cp1026 = Charset::SingleByteFull(&charset_table::EBCDIC_CP_1026);
        assert_eq!(lookup("cp1026"), Some(cp1026));
        assert_eq!(lookup("ibm1026"), Some(cp1026));
        assert_eq!(lookup("csIBM1026"), Some(cp1026));

        let cp273 = Charset::SingleByteFull(&charset_table::EBCDIC_CP_273);
        assert_eq!(lookup("cp273"), Some(cp273));
        assert_eq!(lookup("ibm273"), Some(cp273));
        assert_eq!(lookup("csIBM273"), Some(cp273));

        let cp866 = Charset::SingleByte(&charset_table::CP_866);
        assert_eq!(lookup("ibm866"), Some(cp866));
        assert_eq!(lookup("cp866"), Some(cp866));
        assert_eq!(lookup("866"), Some(cp866));
        assert_eq!(lookup("csIBM866"), Some(cp866));
    }
}
