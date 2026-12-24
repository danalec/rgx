// SPDX-License-Identifier: AGPL-3.0-only

//! End-to-end routing and extraction tests for `rgx-adapters-inspect` and colliding extensions.

use std::path::{Path, PathBuf};
use std::process::Command;

mod common;

fn rgx() -> Command {
    Command::new(env!("CARGO_BIN_EXE_rgx"))
}

fn scratch(name: &str) -> PathBuf {
    common::scratch(&format!("inspect-test-{name}"))
}

fn hits(dir: &Path, pattern: &str) -> Vec<(String, String)> {
    let out = rgx()
        .args(["--json", pattern])
        .arg(dir)
        .output()
        .expect("rgx runs");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let mut found = Vec::new();
    for line in text.lines().filter(|l| l.contains("\"type\":\"match\"")) {
        let take = |key: &str| -> Option<String> {
            let at = line.find(key)?;
            let rest = &line[at + key.len()..];
            let end = rest.find('"')?;
            Some(rest[..end].to_string())
        };
        if let Some(p) = take("\"path\":{\"text\":\"") {
            let a = take("\"adapter\":\"").unwrap_or_else(|| "raw".to_string());
            found.push((p, a));
        }
    }
    found
}

fn hits_in(dir: &Path, pattern: &str, file: &str) -> (Vec<String>, bool) {
    let mut adapters = Vec::new();
    let mut member = false;
    for (path, adapter) in hits(dir, pattern) {
        let inside = path.ends_with(file)
            || path
                .split_once('!')
                .is_some_and(|(container, _)| container.ends_with(file));
        if !inside {
            continue;
        }
        if path.contains('!') {
            member = true;
        }
        if !adapters.contains(&adapter) {
            adapters.push(adapter);
        }
    }
    (adapters, member)
}

fn le16(v: u16) -> Vec<u8> {
    v.to_le_bytes().to_vec()
}

fn le32(v: u32) -> Vec<u8> {
    v.to_le_bytes().to_vec()
}

fn be32(v: u32) -> Vec<u8> {
    v.to_be_bytes().to_vec()
}

fn ifd(entries: &[(u16, u16, u32, u32)], next: u32) -> Vec<u8> {
    let mut v = le16(entries.len() as u16);
    for (tag, ty, count, val) in entries {
        v.extend_from_slice(&le16(*tag));
        v.extend_from_slice(&le16(*ty));
        v.extend_from_slice(&le32(*count));
        v.extend_from_slice(&le32(*val));
    }
    v.extend_from_slice(&le32(next));
    v
}

/// A one-page TIFF whose ImageDescription carries `text` out of line.
fn tiff(text: &[u8]) -> Vec<u8> {
    let mut out = b"II\x2a\x00".to_vec();
    out.extend_from_slice(&le32(8));
    let ifd0 = ifd(
        &[
            (256, 4, 1, 800),
            (257, 4, 1, 600),
            (270, 2, text.len() as u32, 0),
        ],
        0,
    );
    out.extend_from_slice(&ifd0);
    let at = out.len() as u32;
    out.extend_from_slice(text);
    // Patch the ImageDescription value slot now that the string has a home.
    let slot = 8 + 2 + 2 * 12 + 8;
    out[slot..slot + 4].copy_from_slice(&le32(at));
    out
}

const CRC32_CHECK: u32 = 0xCBF4_3926;

fn zip_with(member: &str, body: &[u8]) -> Vec<u8> {
    assert_eq!(
        crc32(b"123456789"),
        CRC32_CHECK,
        "the fixture CRC is wrong, and the zip reader would reject every entry"
    );
    let crc = crc32(body);
    let mut out = Vec::new();
    let local = 0u32;
    out.extend_from_slice(&le32(0x0403_4b50));
    out.extend_from_slice(&le16(20)); // version needed
    out.extend_from_slice(&le16(0)); // flags
    out.extend_from_slice(&le16(0)); // stored
    out.extend_from_slice(&le16(0)); // time
    out.extend_from_slice(&le16(0)); // date
    out.extend_from_slice(&le32(crc));
    out.extend_from_slice(&le32(body.len() as u32));
    out.extend_from_slice(&le32(body.len() as u32));
    out.extend_from_slice(&(member.len() as u16).to_le_bytes());
    out.extend_from_slice(&le16(0));
    out.extend_from_slice(member.as_bytes());
    out.extend_from_slice(body);
    let dir_at = out.len() as u32;
    out.extend_from_slice(&le32(0x0201_4b50));
    out.extend_from_slice(&le16(20)); // version made by
    out.extend_from_slice(&le16(20)); // version needed
    out.extend_from_slice(&le16(0)); // flags
    out.extend_from_slice(&le16(0)); // stored
    out.extend_from_slice(&le16(0)); // time
    out.extend_from_slice(&le16(0)); // date
    out.extend_from_slice(&le32(crc));
    out.extend_from_slice(&le32(body.len() as u32));
    out.extend_from_slice(&le32(body.len() as u32));
    out.extend_from_slice(&(member.len() as u16).to_le_bytes());
    out.extend_from_slice(&le16(0)); // extra
    out.extend_from_slice(&le16(0)); // comment
    out.extend_from_slice(&le16(0)); // disk
    out.extend_from_slice(&le16(0)); // internal attrs
    out.extend_from_slice(&le32(0)); // external attrs
    out.extend_from_slice(&le32(local));
    out.extend_from_slice(member.as_bytes());
    let cd_at = out.len() as u32;
    let cd_len = out.len() as u32 - dir_at;
    out.extend_from_slice(&le32(0x0605_4b50));
    out.extend_from_slice(&le16(0)); // disk
    out.extend_from_slice(&le16(0)); // cd start disk
    out.extend_from_slice(&le16(1)); // entries on this disk
    out.extend_from_slice(&le16(1)); // total entries
    out.extend_from_slice(&le32(cd_len));
    out.extend_from_slice(&le32(dir_at));
    out.extend_from_slice(&le16(0)); // comment length
    let _ = cd_at;
    out
}

fn crc32(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (i, slot) in table.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
        *slot = c;
    }
    let mut crc = 0xFFFF_FFFFu32;
    for b in data {
        crc = table[((crc ^ u32::from(*b)) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

/// The smallest compound file that is still a compound file: a header, one
/// FAT sector and a directory sector holding only the root entry.
fn compound() -> Vec<u8> {
    const SEC: usize = 512;
    const FREESECT: u32 = 0xFFFF_FFFF;
    const ENDOFCHAIN: u32 = 0xFFFF_FFFE;
    const FATSECT: u32 = 0xFFFF_FFFD;

    // Four sectors: the header, directory sector 0, unused sector 1, and FAT sector 2.
    let mut f = vec![0u8; SEC * 4];
    f[0..8].copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
    f[24..26].copy_from_slice(&le16(0x003E)); // minor version
    f[26..28].copy_from_slice(&le16(0x0003)); // major version 3
    f[28..30].copy_from_slice(&le16(0xFFFE)); // little endian
    f[30..32].copy_from_slice(&le16(9)); // 512-byte sectors
    f[32..34].copy_from_slice(&le16(6)); // 64-byte mini sectors
    f[44..48].copy_from_slice(&le32(1)); // one FAT sector
    f[48..52].copy_from_slice(&le32(0)); // first directory sector (sector 0)
    f[56..60].copy_from_slice(&le32(4096)); // mini stream cutoff
    f[60..64].copy_from_slice(&le32(ENDOFCHAIN)); // first mini FAT
    f[64..68].copy_from_slice(&le32(0)); // no mini FAT sectors
    f[68..72].copy_from_slice(&le32(ENDOFCHAIN)); // no DIFAT chain
    f[72..76].copy_from_slice(&le32(0)); // no extra DIFAT sectors
    f[76..80].copy_from_slice(&le32(2)); // DIFAT[0]: sector 2 holds the FAT
    for i in 1..109 {
        let o = 76 + i * 4;
        f[o..o + 4].copy_from_slice(&FREESECT.to_le_bytes());
    }

    // Sector 0 (offset 512): directory entry 0 ("Root Entry", type 5).
    let dir = SEC;
    for (k, ch) in "Root Entry"
        .encode_utf16()
        .chain(core::iter::once(0))
        .enumerate()
    {
        let o = dir + k * 2;
        f[o..o + 2].copy_from_slice(&ch.to_le_bytes());
    }
    f[dir + 64..dir + 66].copy_from_slice(&le16(22)); // UTF-16 byte len including NUL
    f[dir + 66] = 5; // OBJ_ROOT
    f[dir + 68..dir + 72].copy_from_slice(&FREESECT.to_le_bytes()); // left
    f[dir + 72..dir + 76].copy_from_slice(&FREESECT.to_le_bytes()); // right
    f[dir + 76..dir + 80].copy_from_slice(&FREESECT.to_le_bytes()); // child
    f[dir + 116..dir + 120].copy_from_slice(&ENDOFCHAIN.to_le_bytes());

    // Sector 2 (offset 1536): the FAT. Sector 0 is the directory chain,
    // sector 1 is free, sector 2 is the FAT itself.
    let fat = SEC * 3;
    for i in 0..(SEC / 4) {
        let v = match i {
            0 => ENDOFCHAIN,
            2 => FATSECT,
            _ => FREESECT,
        };
        f[fat + i * 4..fat + i * 4 + 4].copy_from_slice(&v.to_le_bytes());
    }
    f
}

fn bmff(typ: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut v = be32((body.len() + 8) as u32);
    v.extend_from_slice(typ);
    v.extend_from_slice(body);
    v
}

/// An MP4 whose title lives in `moov/udta/meta/ilst/cnam/data`. Every level
/// of that path is a box; a missing wrapper shifts the level below it.
fn mp4(title: &str) -> Vec<u8> {
    let mut data = be32(1); // type-set: UTF-8
    data.extend_from_slice(&be32(0)); // locale
    data.extend_from_slice(title.as_bytes());
    let ilst = bmff(b"ilst", &bmff(b"\xa9nam", &bmff(b"data", &data)));
    let mut meta = vec![0u8; 4]; // FullBox version/flags
    meta.extend_from_slice(&ilst);
    let udta = bmff(b"udta", &bmff(b"meta", &meta));
    let mut ftyp = b"isom".to_vec();
    ftyp.extend_from_slice(&be32(0x200));
    ftyp.extend_from_slice(b"isomiso2mp41");
    let mut out = bmff(b"ftyp", &ftyp);
    out.extend_from_slice(&bmff(b"moov", &udta));
    out
}

fn be16(v: u16) -> Vec<u8> {
    v.to_be_bytes().to_vec()
}

fn section(n: u8, body: &[u8]) -> Vec<u8> {
    let mut v = be32((body.len() + 5) as u32);
    v.push(n);
    v.extend_from_slice(body);
    v
}

/// GRIB2 edition 2 fixture encoding parameter 0/6 ("Dew Point Temperature").
fn grib2() -> Vec<u8> {
    let mut s1 = Vec::new();
    s1.extend_from_slice(&be16(7)); // octets 6-7 centre
    s1.extend_from_slice(&be16(0)); // octets 8-9 subcentre
    s1.push(2); // octet 10 master tables version
    s1.push(1); // octet 11 local tables version
    s1.push(1); // octet 12 significance of reference time
    s1.extend_from_slice(&be16(2026)); // octets 13-14 year
    s1.extend_from_slice(&[10, 18, 12, 30, 0]); // octets 15-19
    s1.push(0); // octet 20 production status
    s1.push(2); // octet 21 type of processed data

    let mut s3 = Vec::new();
    s3.push(0); // octet 6 source of grid definition
    s3.extend_from_slice(&be32(4)); // octets 7-10 data points
    s3.push(0); // octet 11 optional list length
    s3.push(0); // octet 12 interpretation
    s3.extend_from_slice(&be16(0)); // octets 13-14 grid template 3.0

    let mut s4 = Vec::new();
    s4.extend_from_slice(&be16(0)); // octets 6-7 coordinate values
    s4.extend_from_slice(&be16(0)); // octets 8-9 product template 4.0
    s4.push(0); // octet 10 parameter category
    s4.push(6); // octet 11 parameter number
    s4.push(2); // octet 12 type of generating process
    s4.push(0); // octet 13 background process
    s4.push(255); // octet 14 generating process id
    s4.extend_from_slice(&[0, 0, 0, 1]); // octets 15-18 cutoff and time unit
    s4.extend_from_slice(&be32(6)); // octets 19-22 forecast time
    s4.push(100); // octet 23 type of first fixed surface
    s4.push(0); // octet 24 scale factor
    s4.extend_from_slice(&be32(2)); // octets 25-28 scaled value
    s4.push(255); // octet 29 second surface
    s4.push(0); // octet 30 scale factor
    s4.extend_from_slice(&be32(0)); // octets 31-34

    let mut s5 = Vec::new();
    s5.extend_from_slice(&be32(4)); // octets 6-9 data points
    s5.extend_from_slice(&be16(0)); // octets 10-11 template 5.0
    s5.extend_from_slice(&0.0f32.to_be_bytes()); // octets 12-15 reference
    s5.extend_from_slice(&be16(0)); // octets 16-17 binary scale
    s5.extend_from_slice(&be16(0)); // octets 18-19 decimal scale
    s5.push(16); // octet 20 bits per value
    s5.push(0); // octet 21 type of original values

    let mut s7 = Vec::new();
    for v in [0u16, 1, 2, 3] {
        s7.extend_from_slice(&v.to_be_bytes());
    }

    let mut body = Vec::new();
    for s in [
        section(1, &s1),
        section(3, &s3),
        section(4, &s4),
        section(5, &s5),
        section(6, &[255]),
        section(7, &s7),
    ] {
        body.extend_from_slice(&s);
    }
    body.extend_from_slice(b"7777");

    let mut out = b"GRIB".to_vec();
    out.extend_from_slice(&[0, 0]); // reserved
    out.push(0); // discipline: meteorological products
    out.push(2); // edition
    out.extend_from_slice(&((16 + body.len()) as u64).to_be_bytes());
    out.extend_from_slice(&body);
    out
}

fn bufr() -> Vec<u8> {
    let total = 8 + 12 + 4;
    let mut v = b"BUFR".to_vec();
    v.push((total >> 16) as u8);
    v.push((total >> 8) as u8);
    v.push(total as u8);
    v.push(4); // edition
    v.extend_from_slice(&[0u8; 12]);
    v.extend_from_slice(b"7777");
    v
}

fn segy(line: &str) -> Vec<u8> {
    fn ebcdic(s: &str) -> Vec<u8> {
        s.bytes()
            .map(|b| match b {
                b'0'..=b'9' => b - b'0' + 0xF0,
                b' ' => 0x40,
                b'A'..=b'I' => b - b'A' + 0x41,
                b'J'..=b'R' => b - b'J' + 0x51,
                b'S'..=b'Z' => b - b'S' + 0x62,
                b'a'..=b'i' => b - b'a' + 0x81,
                b'j'..=b'r' => b - b'j' + 0x91,
                b's'..=b'z' => b - b's' + 0xA2,
                other => other,
            })
            .collect()
    }
    let mut card = vec![b' '; 80];
    let bytes = ebcdic(line);
    card[..bytes.len()].copy_from_slice(&bytes);
    let mut v = Vec::new();
    v.extend_from_slice(&card);
    v.extend_from_slice(&card);
    v.resize(3200, b' ');
    v.extend_from_slice(&[0u8; 400]);
    let mut trace = vec![0u8; 400];
    trace[0..4].copy_from_slice(&1i32.to_be_bytes());
    trace[4..8].copy_from_slice(&1i32.to_be_bytes());
    trace[12..16].copy_from_slice(&100i32.to_be_bytes());
    trace[16..20].copy_from_slice(&500i32.to_be_bytes());
    v.extend_from_slice(&trace);
    v
}

fn bcf() -> Vec<u8> {
    let text = "##fileformat=VCFv4.2\n#CHROM\tPOS\tID\tREF\tALT\n";
    let mut p = b"BCF\x02\x02".to_vec();
    p.extend_from_slice(&((text.len() as i32 + 1).to_le_bytes()));
    p.extend_from_slice(text.as_bytes());
    p.push(0);
    bgzf(&p)
}

fn cram() -> Vec<u8> {
    let mut v = b"CRAM".to_vec();
    v.push(3);
    v.push(0);
    v.extend_from_slice(b"RGXFIXTUREID00000000000");
    let body = [0u8; 8];
    let mut container = be32((4 + body.len() + 4) as u32);
    container.extend_from_slice(&body);
    container.extend_from_slice(&crc32(&body).to_be_bytes());
    v.extend_from_slice(&container);
    v
}

const SAM_TEXT: &str = "@HD\tVN:1.6\tSO:coordinate\n\
@SQ\tSN:chr7\tLN:159345973\n\
r1\t0\tchr7\t55271500\t255\t5S90M\t*\t0\t0\tTTTTACCTA\tRGXSAMREAD\n";

fn bgzf(payload: &[u8]) -> Vec<u8> {
    let gz = rgx_core::compress::GzipWriter::new().encode(payload);
    let body = &gz[10..];
    let total = 18 + body.len();
    let mut out = vec![0x1f, 0x8b, 0x08, 0x04]; // FEXTRA
    out.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // mtime
    out.extend_from_slice(&[0x00, 0xff]); // xfl, os unknown
    out.extend_from_slice(&6u16.to_le_bytes()); // xlen
    out.extend_from_slice(b"BC");
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&((total - 1) as u16).to_le_bytes());
    out.extend_from_slice(body);
    assert!(total <= 1 << 16, "the payload does not fit one BGZF block");

    const EOF: [u8; 28] = [
        0x1f, 0x8b, 0x08, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0x06, 0x00, 0x42, 0x43, 0x02,
        0x00, 0x1b, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    out.extend_from_slice(&EOF);
    out
}

fn bam(text: &[u8]) -> Vec<u8> {
    let mut payload = b"BAM\x01".to_vec();
    payload.extend_from_slice(&le32(text.len() as u32));
    payload.extend_from_slice(text);
    payload.extend_from_slice(&le32(1));
    payload.extend_from_slice(&le32(5));
    payload.extend_from_slice(b"chr1\x00");
    payload.extend_from_slice(&le32(1_000_000));
    bgzf(&payload)
}

fn bplist(value: &str) -> Vec<u8> {
    let mut out = b"bplist00".to_vec();
    // object 0: the key, object 1: the value, object 2: the dictionary.
    let key_at = out.len();
    out.push(0x50 | value.len() as u8);
    out.extend_from_slice(value.as_bytes());
    let val_at = out.len();
    out.push(0x50 | value.len() as u8);
    out.extend_from_slice(value.as_bytes());
    let dict_at = out.len();
    out.push(0xD1); // dictionary, one key
    out.push(0); // key index
    out.push(1); // value index
    let table_at = out.len();
    for at in [key_at, val_at, dict_at] {
        out.push(at as u8);
    }

    // 5 unused, sortVersion, offsetSize, refSize, then three big-endian
    // counts: 8 + 24 = the 32 bytes the parser slices off the end.
    let mut trailer = [0u8; 32];
    trailer[6] = 1; // offsetSize
    trailer[7] = 1; // refSize
    trailer[8..16].copy_from_slice(&3u64.to_be_bytes()); // three objects
    trailer[16..24].copy_from_slice(&2u64.to_be_bytes()); // top: the dict
    trailer[24..32].copy_from_slice(&(table_at as u64).to_be_bytes());
    out.extend_from_slice(&trailer);
    out
}

fn dwg() -> Vec<u8> {
    let mut v = b"AC1032".to_vec();
    v.resize(64, 0);
    v
}

fn x_t() -> Vec<u8> {
    let mut v = b"**ABCDEFGHIJKLMNOPQRSTUVWXYZ".to_vec();
    // `**END_OF_HEADER` is what closes the transmit header; without it the
    // adapter cannot tell where the ASCII header stops and the body starts,
    // and declines rather than guessing.
    v.extend_from_slice(
        b"PART1;\nFILE;\nMC=x86_64_win;\nOS=WINDOWS;\nFORMAT=BINARY;\n**END_OF_HEADER;\nEND;\n",
    );
    v
}

fn acis() -> Vec<u8> {
    let mut v = b"ACIS".to_vec();
    v.extend_from_slice(b" 1000\n");
    v.resize(64, 0);
    v
}

fn elf() -> Vec<u8> {
    let shstr = b"\0.shstrtab\0.comment\0".to_vec();
    let comment_name = shstr
        .windows(8)
        .position(|w| w == b".comment")
        .expect("the string table holds .comment") as u32;
    let comment = b"RGX FIXTURE TOOLCHAIN\0";
    let mut v = vec![0u8; 64];
    v[0..4].copy_from_slice(b"\x7fELF");
    v[4] = 2; // 64-bit
    v[5] = 1; // little endian
    v[6] = 1; // version
    let shoff = 64u64;
    let shentsize = 64usize;
    let shnum = 3usize;
    v[40..48].copy_from_slice(&shoff.to_le_bytes());
    v[58..60].copy_from_slice(&(shentsize as u16).to_le_bytes());
    v[60..62].copy_from_slice(&(shnum as u16).to_le_bytes());
    v[62..64].copy_from_slice(&1u16.to_le_bytes()); // shstrndx: the .shstrtab entry
    let sec = |name: u32, typ: u32, off: u64, size: u64, out: &mut Vec<u8>| {
        let mut h = vec![0u8; shentsize];
        h[0..4].copy_from_slice(&name.to_le_bytes());
        h[4..8].copy_from_slice(&typ.to_le_bytes());
        h[24..32].copy_from_slice(&off.to_le_bytes());
        h[32..40].copy_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&h);
    };
    let headers_end = 64 + shnum * shentsize;
    let shstr_off = headers_end as u64;
    let comment_off = shstr_off + shstr.len() as u64;
    sec(0, 0, 0, 0, &mut v);
    sec(1, 3, shstr_off, shstr.len() as u64, &mut v);
    sec(comment_name, 1, comment_off, comment.len() as u64, &mut v);
    v.extend_from_slice(&shstr);
    v.extend_from_slice(comment);
    v
}

fn fdb() -> Vec<u8> {
    let mut p = vec![0u8; 4096];
    p[0] = 1;
    p[2..4].copy_from_slice(&12345u16.to_le_bytes());
    p[16..18].copy_from_slice(&4096u16.to_le_bytes());
    p[18..20].copy_from_slice(&(0x8000u16 | 11).to_le_bytes());
    p[20..24].copy_from_slice(&3u32.to_le_bytes());
    p[42..44].copy_from_slice(&0x0100u16.to_le_bytes());
    p[60..62].copy_from_slice(&1u16.to_le_bytes());
    p[62..64].copy_from_slice(&2u16.to_le_bytes());
    p
}

fn lmdb_env(payload: &[u8]) -> Vec<u8> {
    const PAGE: usize = 4096;
    let mut v = vec![0u8; PAGE];
    v[0..4].copy_from_slice(&0xBEEF_C0DEu32.to_le_bytes());
    v[4..8].copy_from_slice(&1u32.to_le_bytes());
    v[16..24].copy_from_slice(&(PAGE as u64).to_le_bytes()); // mm_mapsize
    v[24..28].copy_from_slice(&(PAGE as u32).to_le_bytes()); // mm_psize
    v[70..72].copy_from_slice(&2u16.to_le_bytes()); // main db depth
    v[96..104].copy_from_slice(&7u64.to_le_bytes()); // main db entries
    v[104..112].copy_from_slice(&4u64.to_le_bytes()); // mm_last_pg
    v[112..120].copy_from_slice(&99u64.to_le_bytes()); // mm_txnid
    v[120..120 + payload.len()].copy_from_slice(payload);
    v
}

/// Visual FoxPro `.dbc` database container (dBase table with `0x04` container bit at byte 28).
fn dbc_container() -> Vec<u8> {
    const NAMES: [&str; 2] = ["TYPE", "NAME"];
    const LENS: [usize; 2] = [10, 24];
    let rows: [(&str, &str); 2] = [("Table", "RGXDBCTABLE"), ("View", "RGXDBVIEW")];
    let record_len = 1 + LENS.iter().sum::<usize>();
    let header_size = 32 + 32 * NAMES.len() + 1 + 263;

    let mut v = vec![0u8; header_size];
    v[0] = 0x30; // the Visual FoxPro signature byte
    v[1..4].copy_from_slice(&[26, 10, 18]);
    v[4..8].copy_from_slice(&(rows.len() as u32).to_le_bytes());
    v[8..10].copy_from_slice(&(header_size as u16).to_le_bytes());
    v[10..12].copy_from_slice(&(record_len as u16).to_le_bytes());
    v[28] = 0x04; // bit 3: this file is a database container
    for (i, name) in NAMES.iter().enumerate() {
        let p = 32 + 32 * i;
        v[p..p + name.len()].copy_from_slice(name.as_bytes());
        v[p + 11] = b'C';
        v[p + 16] = LENS[i] as u8;
    }
    v[32 + 32 * NAMES.len()] = 0x0d; // header terminator

    for (kind, name) in rows {
        let mut rec = vec![b' '];
        for (i, value) in [kind, name].iter().enumerate() {
            let bytes = value.as_bytes();
            let mut f = vec![b' '; LENS[i]];
            let n = bytes.len().min(LENS[i]);
            f[..n].copy_from_slice(&bytes[..n]);
            rec.extend_from_slice(&f);
        }
        v.extend_from_slice(&rec);
    }
    v.push(0x1a); // EOF marker
    v
}

fn resp(args: &[&[u8]]) -> Vec<u8> {
    let mut v = format!("*{}\r\n", args.len()).into_bytes();
    for a in args {
        v.extend_from_slice(format!("${}\r\n", a.len()).as_bytes());
        v.extend_from_slice(a);
        v.extend_from_slice(b"\r\n");
    }
    v
}

/// Redis 7 AOF with RDB snapshot preamble followed by RESP commands.
fn aof_with_preamble(log: &[u8]) -> Vec<u8> {
    const KEY: &[u8] = b"RGXSNAPKEY1";
    const VAL: &[u8] = b"RGXSNAPVAL";
    let mut v = b"REDIS0011".to_vec();
    v.extend_from_slice(&[254, 0]);
    v.push(0);
    v.push(KEY.len() as u8);
    v.extend_from_slice(KEY);
    v.push(VAL.len() as u8);
    v.extend_from_slice(VAL);
    v.push(255);
    v.extend_from_slice(&[0u8; 8]);
    v.extend_from_slice(log);
    v
}

fn leveldb_table() -> Vec<u8> {
    fn varint(out: &mut Vec<u8>, mut v: u64) {
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            out.push(b | if v != 0 { 0x80 } else { 0 });
            if v == 0 {
                return;
            }
        }
    }
    // One restart per entry, so the entry bodies share no prefix and the
    // fixture carries no prefix-compression arithmetic.
    fn block(rows: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut body = Vec::new();
        for (k, v) in rows {
            varint(&mut body, 0); // no shared prefix
            varint(&mut body, k.len() as u64);
            varint(&mut body, v.len() as u64);
            body.extend_from_slice(k);
            body.extend_from_slice(v);
        }
        for i in 0..rows.len() {
            // Restart offsets are not consulted by this reader, but the
            // count at the end is: without it the block has no length.
            body.extend_from_slice(&0u32.to_le_bytes());
            let _ = i;
        }
        body.extend_from_slice(&(rows.len() as u32).to_le_bytes());
        body.push(0); // not compressed
        // The five-byte trailer: the compression type and a masked
        // CRC-32C of the type and the data, the way the store writes it.
        let split = body.len() - 1;
        let crc = crc32c(&[&body[..split], &body[split..]])
            .rotate_right(15)
            .wrapping_add(0xa282_ead8);
        body.extend_from_slice(&crc.to_le_bytes());
        body
    }

    /// CRC-32C (Castagnoli), the polynomial LevelDB and RocksDB use.
    fn crc32c(parts: &[&[u8]]) -> u32 {
        let mut crc = !0u32;
        for chunk in parts.iter().copied() {
            for &b in chunk {
                crc ^= u32::from(b);
                for _ in 0..8 {
                    let mask = 0u32.wrapping_sub(crc & 1);
                    crc = (crc >> 1) ^ (0x82f6_3b78 & mask);
                }
            }
        }
        !crc
    }

    let rows: Vec<(&[u8], &[u8])> = vec![
        (b"user:1", b"RGX-LEVELDB-ALADDIN"),
        (b"user:2", b"senha-do-usuario"),
    ];
    let data = block(&rows);
    let mut file = data.clone();
    let mut handle = Vec::new();
    varint(&mut handle, 0);
    varint(&mut handle, (data.len() - 5) as u64);
    let index_off = file.len();
    file.extend(block(&[(b"user:2", &handle)]));
    let index_size = (file.len() - 5) - index_off;

    let mut footer = Vec::new();
    varint(&mut footer, 0); // metaindex offset
    varint(&mut footer, 0); // metaindex size
    varint(&mut footer, index_off as u64);
    varint(&mut footer, index_size as u64);
    while footer.len() < 40 {
        footer.push(0);
    }
    footer.extend_from_slice(&0xdb47_7524_8b80_fb57u64.to_le_bytes());
    file.extend_from_slice(&footer);
    file
}

fn claims() -> Vec<(&'static str, Vec<u8>, &'static str, &'static str, bool)> {
    vec![
        (
            "page.tif",
            tiff(b"RGX FIXTURE CAPTION"),
            "CAPTION",
            "tiff",
            false,
        ),
        ("a.djvu", djvu(), "single-page", "djvu", false),
        ("a.hwp", compound(), "compound", "ole2-compound", false),
        (
            "a.bplist",
            bplist("RGXPLISTVALUE"),
            "RGXPLISTVALUE",
            "bplist",
            false,
        ),
        (
            "a.mp4",
            mp4("RGXMP4TITLE"),
            "RGXMP4TITLE",
            "videotags",
            false,
        ),
        ("a.grb2", grib2(), "Temperature", "grib", false),
        ("a.bufr", bufr(), "edition 4", "bufr", false),
        ("a.sgy", segy("C 1 LINE"), "C 1 LINE", "segy", false),
        ("a.bcf", bcf(), "VCFv4.2", "bcf", false),
        ("a.cram", cram(), "CRAM", "cram", false),
        (
            "a.bam",
            bam(b"@HD\tVN:1.6\tSO:fixture\n"),
            "fixture",
            "bam",
            false,
        ),
        ("a.dwg", dwg(), "AC1032", "dwg", false),
        ("a.x_t", x_t(), "PART1", "parasolid-xt", false),
        ("a.sab", acis(), "ACIS", "acis-sab", false),
        ("a.so", elf(), "TOOLCHAIN", "elf-provenance", false),
        (
            "a.gem",
            zip_with("metadata", b"RGXGEMMARKER"),
            "RGXGEMMARKER",
            "raw",
            true,
        ),
        (
            "a.nupkg",
            zip_with("a.nuspec", b"RGXNUPKGMARKER"),
            "RGXNUPKGMARKER",
            "raw",
            true,
        ),
        (
            "a.crate",
            zip_with("vcs.json", b"RGXCRATEMARKER"),
            "RGXCRATEMARKER",
            "raw",
            true,
        ),
        (
            "a.e57",
            zip_with(
                "header.xml",
                b"<e57><scanName>RGXE57MARKER</scanName></e57>",
            ),
            "RGXE57MARKER",
            "raw",
            true,
        ),
        ("a.fdb", fdb(), "ods: 11.2", "firebird", false),
        ("a.sxw", compound(), "compound", "ole2-compound", false),
        (
            "a.uof",
            zip_with("contents.xml", b"<uof><body>RGXUOFMARKER</body></uof>"),
            "RGXUOFMARKER",
            "raw",
            true,
        ),
        (
            "lmdb.mdb",
            lmdb_env(b"RGXLMDBKEY"),
            "RGXLMDBKEY",
            "lmdb",
            false,
        ),
        (
            "aln.sam",
            bgzf(SAM_TEXT.as_bytes()),
            "RGXSAMREAD",
            "sam",
            false,
        ),
        ("sales.dbc", dbc_container(), "RGXDBCTABLE", "dbf", false),
        (
            "appendonly.aof",
            aof_with_preamble(&resp(&[b"SET", b"rgx:aof:live", b"RGXAOFCOMMAND"])),
            "RGXAOFCOMMAND",
            "redis-aof",
            false,
        ),
        (
            "appendonly.aof",
            aof_with_preamble(&resp(&[b"SET", b"rgx:aof:live", b"RGXAOFCOMMAND"])),
            "RGXSNAPKEY1",
            "redis-aof",
            false,
        ),
        (
            "legacy.aof",
            resp(&[b"SET", b"rgx:aof:plain", b"RGXAOFPLAIN"]),
            "RGXAOFPLAIN",
            "redis-aof",
            false,
        ),
        (
            "store.ldb",
            leveldb_table(),
            "RGX-LEVELDB-ALADDIN",
            "leveldb",
            false,
        ),
    ]
}

fn djvu() -> Vec<u8> {
    let info = {
        let mut body = vec![0u8; 8];
        body[0..2].copy_from_slice(&1000u16.to_le_bytes());
        body[2..4].copy_from_slice(&1400u16.to_le_bytes());
        let mut c = b"INFO".to_vec();
        c.push(body.len() as u8);
        c.extend_from_slice(&[0, 0]);
        c.extend_from_slice(&body);
        c
    };
    let mut page = b"DJVU".to_vec();
    page.push(8);
    page.extend_from_slice(&[0, 0]);
    page.extend_from_slice(&[0u8; 8]);
    let mut f = b"AT&TFORM".to_vec();
    f.extend_from_slice(&1000u32.to_be_bytes());
    f.extend_from_slice(&page);
    f.extend_from_slice(&info);
    f
}

#[test]
fn every_new_extension_reaches_the_adapter_that_claims_it() {
    let dir = scratch("claims");
    for (name, bytes, _, _, _) in claims() {
        std::fs::write(dir.join(name), bytes).unwrap();
    }

    let mut wrong = Vec::new();
    for (name, _, token, want, from_member) in claims() {
        let (got, member) = hits_in(&dir, token, name);
        assert!(
            !got.is_empty(),
            "{name}: nothing matched {token:?} — the adapter never surfaced its text"
        );
        if !got.iter().all(|a| a == want) {
            wrong.push(format!(
                "{name}: wanted {want}, --json said {}",
                got.join("+")
            ));
        }
        if from_member && !member {
            wrong.push(format!(
                "{name}: the hit came from the container, not from a member inside it"
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "claim routing is wrong:\n{}",
        wrong.join("\n")
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_multipage_tiff_reports_a_page_the_single_page_reader_never_opens() {
    let dir = scratch("tifpages");
    let mut out = b"II\x2a\x00".to_vec();
    out.extend_from_slice(&le32(8));
    let text = b"RGXSECONDPAGECAPTION";
    // IFD0 has geometry only; its link points at the IFD holding the caption.
    let first = ifd(&[(256, 4, 1, 800), (257, 4, 1, 600)], 0);
    let first_len = first.len();
    out.extend_from_slice(&first);
    let second_at = out.len() as u32;
    let second = ifd(
        &[
            (256, 4, 1, 400),
            (257, 4, 1, 300),
            (270, 2, text.len() as u32, 0),
        ],
        0,
    );
    // Patch IFD0's next pointer now that page 2's position is known.
    out[8 + 2 + 2 * 12..8 + 2 + 2 * 12 + 4].copy_from_slice(&second_at.to_le_bytes());
    out.extend_from_slice(&second);
    let str_at = out.len() as u32;
    out.extend_from_slice(text);
    // The value slot is only addressable once the IFD is in the buffer.
    let slot = (second_at as usize) + 2 + 2 * 12 + 8;
    out[slot..slot + 4].copy_from_slice(&str_at.to_le_bytes());
    assert_eq!(first_len, 2 + 2 * 12 + 4);

    std::fs::write(dir.join("scan.tif"), out).unwrap();
    let (named, _) = hits_in(&dir, "SECONDPAGECAPTION", "scan.tif");
    assert_eq!(named, vec!["tiff-pages".to_string()]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_multipage_tiff_lists_both_pages() {
    let dir = scratch("tifpages2");
    let mut out = b"II\x2a\x00".to_vec();
    out.extend_from_slice(&le32(8));
    out.extend_from_slice(&ifd(&[(256, 4, 1, 800), (257, 4, 1, 600)], 0));
    let second_at = out.len() as u32;
    let second = ifd(&[(256, 4, 1, 400), (257, 4, 1, 300)], 0);
    out[8 + 2 + 2 * 12..8 + 2 + 2 * 12 + 4].copy_from_slice(&second_at.to_le_bytes());
    out.extend_from_slice(&second);
    std::fs::write(dir.join("scan.tif"), out).unwrap();

    let stdout = rgx()
        .args(["--no-heading", "pages:"])
        .arg(&dir)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&stdout.stdout).into_owned();
    assert!(text.contains("pages: 2"), "{text}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Disambiguates `.mdb` files between Jet/Access (`00 01 00 00`) and LMDB (`0xBEEFC0DE`) by magic bytes.
#[test]
fn an_mdb_extension_is_answered_by_whichever_magic_the_file_carries() {
    let dir = scratch("mdbcollision");

    let mut jet = vec![0u8; 8192];
    jet[0] = 0x00;
    jet[1] = 0x01;
    jet[4..8].copy_from_slice(&1u32.to_le_bytes()); // Jet 4.x
    jet[0x14..0x16].copy_from_slice(&2048u16.to_le_bytes());
    let row = b"RGXJETROWVALUE\x00\x00\x00";
    jet[3000..3000 + row.len()].copy_from_slice(row);
    std::fs::write(dir.join("access.mdb"), &jet).unwrap();

    // LMDB: `BEEFC0DE` and a page size in the DATA file, which is the claim
    // that made this readable at all.
    std::fs::write(dir.join("env.mdb"), lmdb_env(b"\x00RGXLMDBROWVALUE\x00")).unwrap();

    let adapter_for = |file: &str, token: &str| -> String {
        let out = rgx()
            .args(["-F", "--json", token])
            .arg(dir.join(file))
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let mut matched = false;
        for line in text.lines().filter(|l| l.contains("\"type\":\"match\"")) {
            matched = true;
            if let Some(rest) = line.split("\"adapter\":\"").nth(1) {
                return rest.split('"').next().unwrap_or_default().to_string();
            }
        }
        if matched {
            // A raw record carries no adapter field: rg's record exactly.
            return "raw".to_string();
        }
        panic!("{file}: nothing matched {token:?}; --json said:\n{text}");
    };

    assert_eq!(adapter_for("access.mdb", "RGXJETROWVALUE"), "mdb");
    assert_eq!(adapter_for("env.mdb", "RGXLMDBROWVALUE"), "lmdb");

    // And the LMDB header itself is reported, not merely accepted. Each
    // pattern is searched separately: grep prints only the lines that
    // match, so one pattern cannot show what another line said.
    let report_has = |token: &str| -> String {
        let out = rgx()
            .args(["-F", token])
            .arg(dir.join("env.mdb"))
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    assert!(report_has("page size:").contains("4096"), "mm_psize");
    let entries = report_has("entries");
    assert!(entries.contains("7 entries"), "main db record: {entries}");

    let _ = std::fs::remove_dir_all(&dir);
}

/// Plain-text `.sam` stays raw while BGZF-compressed `.sam` is inflated by the `sam` adapter.
#[test]
fn a_plain_sam_stays_raw_and_a_bgzf_sam_is_inflated() {
    let dir = scratch("samtextvsbgzf");

    std::fs::write(dir.join("plain.sam"), SAM_TEXT).unwrap();
    std::fs::write(dir.join("aln.sam"), bgzf(SAM_TEXT.as_bytes())).unwrap();

    let adapter_for = |file: &str| -> String {
        let out = rgx()
            .args(["-F", "--json", "RGXSAMREAD"])
            .arg(dir.join(file))
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(
            text.contains("RGXSAMREAD"),
            "{file}: the record must be findable at all:\n{text}"
        );
        let mut matched = false;
        for line in text.lines().filter(|l| l.contains("\"type\":\"match\"")) {
            matched = true;
            if let Some(rest) = line.split("\"adapter\":\"").nth(1) {
                return rest.split('"').next().unwrap_or_default().to_string();
            }
        }
        if matched {
            // A raw record carries no adapter field: rg's record exactly.
            return "raw".to_string();
        }
        panic!("{file}: no adapter reported:\n{text}");
    };

    // The control: ripgrep reads the plain file, and so must rgx.
    let out = rgx()
        .args(["-F"])
        .arg("RGXSAMREAD")
        .arg(dir.join("plain.sam"))
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("RGXSAMREAD"),
        "the plain file's own line must still be reported"
    );
    assert_eq!(
        adapter_for("plain.sam"),
        "raw",
        "text is not the adapter's job"
    );
    assert_eq!(
        adapter_for("aln.sam"),
        "sam",
        "compressed records are invisible to rg and are the adapter's job"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
