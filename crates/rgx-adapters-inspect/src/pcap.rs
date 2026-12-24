// SPDX-License-Identifier: AGPL-3.0-only

//! PCAP / PCAPNG packet capture metadata adapter.
//!
//! Decodes classic PCAP (BE/LE microsecond & nanosecond) and PCAPNG (Section
//! Header, Interface Description, Name Resolution, Enhanced/Simple Packet
//! blocks + options), then inspects Ethernet (incl. 802.1Q VLAN), BSD Null /
//! Loopback, Linux SLL/SLL2, and Raw IP -> IPv4/IPv6 endpoints -> TCP/UDP
//! payloads to extract DNS queries + RFC 1035 compressed answers (`A`, `AAAA`,
//! `CNAME`, `PTR`, `NS`, `MX`, `TXT`, `SRV`), TLS ClientHello SNI hostnames,
//! and HTTP request/response lines + `Host` / `User-Agent` / `Server` /
//! `Location` headers in `#![no_std]` + `alloc`.

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use rgx_core::{Adapter, Field, Outcome, Result, decline};

const MAX_PACKETS: usize = 50_000;
const MAX_OUT: usize = 2 * 1024 * 1024;
const MAX_DNS_JUMPS: usize = 16;

#[inline]
fn push_u64(out: &mut String, mut n: u64) {
    let mut buf = [0u8; 20];
    let mut pos = buf.len();
    loop {
        pos -= 1;
        buf[pos] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    if let Ok(s) = core::str::from_utf8(&buf[pos..]) {
        out.push_str(s);
    }
}

#[inline]
fn push_u8_dec(out: &mut String, v: u8) {
    if v >= 100 {
        out.push((b'0' + v / 100) as char);
        out.push((b'0' + (v / 10) % 10) as char);
        out.push((b'0' + v % 10) as char);
    } else if v >= 10 {
        out.push((b'0' + v / 10) as char);
        out.push((b'0' + v % 10) as char);
    } else {
        out.push((b'0' + v) as char);
    }
}

#[inline]
fn push_u16_hex(out: &mut String, v: u16) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut started = false;
    for shift in [12u32, 8, 4, 0] {
        let nib = ((v >> shift) & 0xf) as usize;
        if nib != 0 || started || shift == 0 {
            out.push(HEX[nib] as char);
            started = true;
        }
    }
}

#[inline]
fn write_ipv4(b: &[u8], out: &mut String) {
    push_u8_dec(out, b[0]);
    out.push('.');
    push_u8_dec(out, b[1]);
    out.push('.');
    push_u8_dec(out, b[2]);
    out.push('.');
    push_u8_dec(out, b[3]);
}

#[inline]
fn write_ipv6(b: &[u8], out: &mut String) {
    for i in 0..8 {
        if i > 0 {
            out.push(':');
        }
        let seg = u16::from_be_bytes([b[i * 2], b[i * 2 + 1]]);
        push_u16_hex(out, seg);
    }
}

#[inline]
fn insert_unique(set: &mut BTreeSet<String>, val: &str) {
    if !set.contains(val) {
        set.insert(String::from(val));
    }
}

struct Scratch {
    name: String,
    target: String,
    rr: String,
}

impl Scratch {
    fn new() -> Self {
        Self {
            name: String::with_capacity(128),
            target: String::with_capacity(128),
            rr: String::with_capacity(192),
        }
    }
}

/// Dedicated PCAP & PCAPNG packet capture reader.
pub struct Pcap;

impl Adapter for Pcap {
    fn name(&self) -> &'static str {
        "pcap"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["pcap", "pcapng", "cap"]
    }

    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        let Some(p) = parse_capture(data, true) else {
            decline!("not a PCAP or PCAPNG capture");
        };
        Ok(Outcome::Text(render_capture(&p).into_bytes()))
    }
    fn extract_stream(
        &self,
        data: &[u8],
        path: &str,
        on_outcome: &mut dyn FnMut(Outcome) -> bool,
    ) -> Result<()> {
        crate::emit_outcome_chunks(self.extract(data, path)?, on_outcome);
        Ok(())
    }

    fn facts(&self, data: &[u8], _path: &str) -> Vec<Field> {
        let Some(p) = parse_capture(data, false) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(
            2 + p.dns_queries.len().min(256)
                + p.tls_snis.len().min(256)
                + p.http_hosts.len().min(256)
                + p.endpoints.len().min(256),
        );
        out.push(Field::new("pcap.format", p.format));
        let mut cnt = String::with_capacity(20);
        push_u64(&mut cnt, p.packet_count as u64);
        out.push(Field::new("pcap.packets", &cnt));
        for h in p.dns_queries.iter().take(256) {
            out.push(Field::new("pcap.dns", h));
        }
        for s in p.tls_snis.iter().take(256) {
            out.push(Field::new("pcap.sni", s));
        }
        for h in p.http_hosts.iter().take(256) {
            out.push(Field::new("pcap.http_host", h));
        }
        for ep in p.endpoints.iter().take(256) {
            out.push(Field::new("pcap.endpoint", ep));
        }
        out
    }
}

#[derive(Clone, Copy)]
enum Endian {
    Little,
    Big,
}

impl Endian {
    #[inline]
    fn u16(self, b: &[u8], o: usize) -> Option<u16> {
        let pair = *b.get(o..)?.first_chunk::<2>()?;
        Some(match self {
            Self::Little => u16::from_le_bytes(pair),
            Self::Big => u16::from_be_bytes(pair),
        })
    }

    #[inline]
    fn u32(self, b: &[u8], o: usize) -> Option<u32> {
        let quad = *b.get(o..)?.first_chunk::<4>()?;
        Some(match self {
            Self::Little => u32::from_le_bytes(quad),
            Self::Big => u32::from_be_bytes(quad),
        })
    }
}

#[inline]
fn rd_u16_be(b: &[u8], o: usize) -> Option<u16> {
    b.get(o..)?
        .first_chunk::<2>()
        .copied()
        .map(u16::from_be_bytes)
}

#[derive(Default)]
struct CaptureSummary {
    format: &'static str,
    packet_count: usize,
    notes: Vec<String>,
    seen_v4: BTreeSet<[u8; 4]>,
    seen_v6: BTreeSet<[u8; 16]>,
    endpoints: BTreeSet<String>,
    dns_queries: BTreeSet<String>,
    dns_records: BTreeSet<String>,
    tls_snis: BTreeSet<String>,
    http_hosts: BTreeSet<String>,
    http_requests: Vec<String>,
    http_headers: BTreeSet<String>,
}

#[inline]
fn record_ipv4(b: &[u8], sum: &mut CaptureSummary, tmp: &mut String) {
    if sum.endpoints.len() >= 2048 {
        return;
    }
    let key: [u8; 4] = [b[0], b[1], b[2], b[3]];
    if sum.seen_v4.insert(key) {
        tmp.clear();
        write_ipv4(&key, tmp);
        sum.endpoints.insert(tmp.clone());
    }
}

#[inline]
fn record_ipv6(b: &[u8], sum: &mut CaptureSummary, tmp: &mut String) {
    if sum.endpoints.len() >= 2048 {
        return;
    }
    let Some(&key) = b.first_chunk::<16>() else {
        return;
    };
    if sum.seen_v6.insert(key) {
        tmp.clear();
        write_ipv6(&key, tmp);
        sum.endpoints.insert(tmp.clone());
    }
}

fn parse_capture(data: &[u8], collect_details: bool) -> Option<CaptureSummary> {
    if data.len() < 24 {
        return None;
    }
    let m_bytes: [u8; 4] = [data[0], data[1], data[2], data[3]];
    if m_bytes == [0x0a, 0x0d, 0x0d, 0x0a] {
        return parse_pcapng(data, collect_details);
    }
    let (format, end) = match m_bytes {
        [0xd4, 0xc3, 0xb2, 0xa1] => ("pcap-le", Endian::Little),
        [0xa1, 0xb2, 0xc3, 0xd4] => ("pcap-be", Endian::Big),
        [0x4d, 0x3c, 0xb2, 0xa1] => ("pcap-ns-le", Endian::Little),
        [0xa1, 0xb2, 0x3c, 0x4d] => ("pcap-ns-be", Endian::Big),
        _ => return None,
    };

    let linktype = end.u32(data, 20)?;
    let mut sum = CaptureSummary {
        format,
        ..CaptureSummary::default()
    };
    let mut scratch = Scratch::new();
    let mut p = 24usize;
    while p + 16 <= data.len() && sum.packet_count < MAX_PACKETS {
        let Some(incl_len) = end.u32(data, p + 8).map(|v| v as usize) else {
            break;
        };
        p += 16;
        let Some(end_pkt) = p.checked_add(incl_len) else {
            break;
        };
        if end_pkt > data.len() {
            break;
        }
        inspect_packet(
            &data[p..end_pkt],
            linktype,
            collect_details,
            &mut sum,
            &mut scratch,
        );
        sum.packet_count += 1;
        p = end_pkt;
    }
    Some(sum)
}

fn parse_pcapng_options(opts: &[u8], end: Endian, notes: &mut Vec<String>, prefix: &str) {
    let mut p = 0usize;
    while p + 4 <= opts.len() {
        let Some(code) = end.u16(opts, p) else {
            break;
        };
        let Some(len) = end.u16(opts, p + 2).map(|v| v as usize) else {
            break;
        };
        p += 4;
        if code == 0 {
            break;
        }
        let Some(vend) = p.checked_add(len) else {
            break;
        };
        if vend > opts.len() {
            break;
        }
        if matches!(code, 1..=4)
            && notes.len() < 512
            && let Ok(txt) = core::str::from_utf8(&opts[p..vend])
        {
            let trimmed = txt.trim();
            if !trimmed.is_empty() {
                let mut line = String::with_capacity(prefix.len() + 2 + trimmed.len());
                line.push_str(prefix);
                line.push_str(": ");
                line.push_str(trimmed);
                notes.push(line);
            }
        }
        let padded = (len + 3) & !3;
        let Some(next) = p.checked_add(padded) else {
            break;
        };
        p = next;
    }
}

fn parse_pcapng_nrb(
    body: &[u8],
    end: Endian,
    collect_details: bool,
    sum: &mut CaptureSummary,
    scratch: &mut Scratch,
) {
    let mut p = 0usize;
    while p + 4 <= body.len() {
        let Some(rtype) = end.u16(body, p) else {
            break;
        };
        let Some(rlen) = end.u16(body, p + 2).map(|v| v as usize) else {
            break;
        };
        p += 4;
        if rtype == 0 {
            break;
        }
        let Some(vend) = p.checked_add(rlen) else {
            break;
        };
        if vend > body.len() {
            break;
        }
        let rec = &body[p..vend];
        scratch.name.clear();
        let names_raw = match rtype {
            1 if rec.len() >= 5 => {
                record_ipv4(&rec[..4], sum, &mut scratch.target);
                write_ipv4(&rec[..4], &mut scratch.name);
                &rec[4..]
            }
            2 if rec.len() >= 17 => {
                record_ipv6(&rec[..16], sum, &mut scratch.target);
                write_ipv6(&rec[..16], &mut scratch.name);
                &rec[16..]
            }
            _ => &[][..],
        };
        if !scratch.name.is_empty() {
            for raw_name in names_raw.split(|&b| b == 0) {
                if raw_name.is_empty() {
                    continue;
                }
                if let Ok(name) = core::str::from_utf8(raw_name)
                    && !name.is_empty()
                {
                    if collect_details && sum.notes.len() < 512 {
                        let mut line = String::with_capacity(9 + scratch.name.len() + name.len());
                        line.push_str("nrb: ");
                        line.push_str(&scratch.name);
                        line.push_str(" -> ");
                        line.push_str(name);
                        sum.notes.push(line);
                    }
                    if sum.dns_queries.len() < 4096 {
                        insert_unique(&mut sum.dns_queries, name);
                    }
                }
            }
        }
        let Some(next) = p.checked_add((rlen + 3) & !3) else {
            break;
        };
        p = next;
    }
}

fn parse_pcapng(data: &[u8], collect_details: bool) -> Option<CaptureSummary> {
    if data.len() < 28 || data[0..4] != [0x0a, 0x0d, 0x0d, 0x0a] {
        return None;
    }
    let end = match [data[8], data[9], data[10], data[11]] {
        [0x4d, 0x3c, 0x2b, 0x1a] => Endian::Little,
        [0x1a, 0x2b, 0x3c, 0x4d] => Endian::Big,
        _ => return None,
    };

    let mut sum = CaptureSummary {
        format: "pcapng",
        ..CaptureSummary::default()
    };
    let mut scratch = Scratch::new();

    let mut linktypes: Vec<u32> = Vec::new();
    let mut p = 0usize;
    while p + 12 <= data.len() && sum.packet_count < MAX_PACKETS {
        let Some(btype) = end.u32(data, p) else {
            break;
        };
        let Some(blen) = end.u32(data, p + 4).map(|v| v as usize) else {
            break;
        };
        if blen < 12 {
            break;
        }
        let Some(bend) = p.checked_add(blen) else {
            break;
        };
        if bend > data.len() {
            break;
        }
        let body = &data[p + 8..bend - 4];
        match btype {
            0x0a0d_0d0a if body.len() >= 16 => {
                if collect_details {
                    parse_pcapng_options(&body[16..], end, &mut sum.notes, "shb");
                }
            }
            1 if body.len() >= 8 => {
                if let Some(lt) = end.u16(body, 0) {
                    linktypes.push(lt as u32);
                }
                if collect_details {
                    parse_pcapng_options(&body[8..], end, &mut sum.notes, "iface");
                }
            }
            4 => parse_pcapng_nrb(body, end, collect_details, &mut sum, &mut scratch),
            6 if body.len() >= 20 => {
                let if_id = end.u32(body, 0).unwrap_or(0) as usize;
                let cap_len = end.u32(body, 12).unwrap_or(0) as usize;
                let pkt_end = 20usize.saturating_add(cap_len).min(body.len());
                let lt = linktypes.get(if_id).copied().unwrap_or(1);
                inspect_packet(
                    &body[20..pkt_end],
                    lt,
                    collect_details,
                    &mut sum,
                    &mut scratch,
                );
                sum.packet_count += 1;
                if collect_details {
                    let opt_off = 20usize.saturating_add(cap_len.saturating_add(3) & !3);
                    if opt_off < body.len() {
                        parse_pcapng_options(&body[opt_off..], end, &mut sum.notes, "pkt");
                    }
                }
            }
            3 if body.len() >= 4 => {
                let lt = linktypes.first().copied().unwrap_or(1);
                inspect_packet(&body[4..], lt, collect_details, &mut sum, &mut scratch);
                sum.packet_count += 1;
            }
            _ => {}
        }
        p = bend;
    }
    Some(sum)
}

fn inspect_packet(
    pkt: &[u8],
    linktype: u32,
    collect_details: bool,
    sum: &mut CaptureSummary,
    scratch: &mut Scratch,
) {
    let (ethertype, l3) = match linktype {
        0 if pkt.len() >= 4 => {
            let af_le = u32::from_le_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
            let af_be = u32::from_be_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
            let af = if af_le <= 64 { af_le } else { af_be };
            match af {
                2 => (0x0800, &pkt[4..]),
                24 | 28 | 30 => (0x86dd, &pkt[4..]),
                _ => return,
            }
        }
        1 if pkt.len() >= 14 => {
            let et = u16::from_be_bytes([pkt[12], pkt[13]]);
            if et == 0x8100 && pkt.len() >= 18 {
                (u16::from_be_bytes([pkt[16], pkt[17]]), &pkt[18..])
            } else {
                (et, &pkt[14..])
            }
        }
        101 if !pkt.is_empty() => match pkt[0] >> 4 {
            4 => (0x0800, pkt),
            6 => (0x86dd, pkt),
            _ => return,
        },
        113 if pkt.len() >= 16 => (u16::from_be_bytes([pkt[14], pkt[15]]), &pkt[16..]),
        276 if pkt.len() >= 20 => (u16::from_be_bytes([pkt[0], pkt[1]]), &pkt[20..]),
        _ => return,
    };

    let (proto, l4) = match ethertype {
        0x0800 if l3.len() >= 20 => {
            let ihl = ((l3[0] & 0x0f) as usize) * 4;
            if ihl < 20 || ihl > l3.len() {
                return;
            }
            record_ipv4(&l3[12..16], sum, &mut scratch.name);
            record_ipv4(&l3[16..20], sum, &mut scratch.name);
            (l3[9], &l3[ihl..])
        }
        0x86dd if l3.len() >= 40 => {
            record_ipv6(&l3[8..24], sum, &mut scratch.name);
            record_ipv6(&l3[24..40], sum, &mut scratch.name);
            (l3[6], &l3[40..])
        }
        _ => return,
    };

    match proto {
        17 if l4.len() >= 8 => {
            let sport = rd_u16_be(l4, 0).unwrap_or(0);
            let dport = rd_u16_be(l4, 2).unwrap_or(0);
            let payload = &l4[8..];
            if matches!(sport, 53 | 5353) || matches!(dport, 53 | 5353) {
                extract_dns_message(payload, collect_details, sum, scratch);
            }
        }
        6 if l4.len() >= 20 => {
            let doff = ((l4[12] >> 4) as usize) * 4;
            if doff < 20 || doff > l4.len() {
                return;
            }
            let payload = &l4[doff..];
            if !payload.is_empty() {
                extract_tls_sni(payload, &mut sum.tls_snis);
                extract_http(payload, collect_details, sum, scratch);
            }
        }
        _ => {}
    }
}

/// Decodes a RFC 1035 domain name starting at `start`, following up to
/// `MAX_DNS_JUMPS` compression pointers, and appends it to `out`.
fn read_dns_name_into(dns: &[u8], start: usize, out: &mut String) -> Option<usize> {
    out.clear();
    let mut cur = start;
    let mut wire_next = None;
    let mut jumps = 0usize;

    while cur < dns.len() {
        let len = dns[cur];
        if len == 0 {
            return Some(wire_next.unwrap_or(cur + 1));
        }
        match len & 0xc0 {
            0x00 => {
                let l = len as usize;
                let end = cur.checked_add(1 + l)?;
                if end > dns.len() {
                    return None;
                }
                if !out.is_empty() {
                    out.push('.');
                }
                let label = &dns[cur + 1..end];
                match core::str::from_utf8(label) {
                    Ok(s) => out.push_str(s),
                    Err(_) => out.push_str(&String::from_utf8_lossy(label)),
                }
                cur = end;
            }
            0xc0 => {
                let lo = *dns.get(cur + 1)?;
                let target = (((len & 0x3f) as usize) << 8) | (lo as usize);
                if wire_next.is_none() {
                    wire_next = Some(cur + 2);
                }
                if target >= dns.len() || jumps >= MAX_DNS_JUMPS {
                    return None;
                }
                jumps += 1;
                cur = target;
            }
            _ => return None,
        }
    }
    None
}

fn extract_dns_message(
    dns: &[u8],
    collect_details: bool,
    sum: &mut CaptureSummary,
    scratch: &mut Scratch,
) {
    if dns.len() < 12 {
        return;
    }
    let qd = rd_u16_be(dns, 4).unwrap_or(0).min(16);
    let an = rd_u16_be(dns, 6).unwrap_or(0).min(32);
    let ns = rd_u16_be(dns, 8).unwrap_or(0).min(16);
    let ar = rd_u16_be(dns, 10).unwrap_or(0).min(16);

    let mut p = 12usize;
    for _ in 0..qd {
        let Some(next) = read_dns_name_into(dns, p, &mut scratch.name) else {
            return;
        };
        if next + 4 > dns.len() {
            return;
        }
        p = next + 4;
        if !scratch.name.is_empty() && sum.dns_queries.len() < 4096 {
            insert_unique(&mut sum.dns_queries, &scratch.name);
        }
    }

    if !collect_details || sum.dns_records.len() >= 4096 {
        return;
    }

    let total_rr = (an as usize) + (ns as usize) + (ar as usize);
    for _ in 0..total_rr {
        if sum.dns_records.len() >= 4096 {
            return;
        }
        let Some(next) = read_dns_name_into(dns, p, &mut scratch.name) else {
            return;
        };
        if next + 10 > dns.len() {
            return;
        }
        let rtype = rd_u16_be(dns, next).unwrap_or(0);
        let rdlen = rd_u16_be(dns, next + 8).unwrap_or(0) as usize;
        let rstart = next + 10;
        let Some(rend) = rstart.checked_add(rdlen) else {
            return;
        };
        if rend > dns.len() {
            return;
        }
        let rdata = &dns[rstart..rend];
        p = rend;

        if scratch.name.is_empty() {
            continue;
        }
        scratch.rr.clear();
        scratch.rr.push_str(&scratch.name);
        match rtype {
            1 if rdata.len() == 4 => {
                scratch.rr.push_str(" A ");
                write_ipv4(rdata, &mut scratch.rr);
                insert_unique(&mut sum.dns_records, &scratch.rr);
            }
            28 if rdata.len() == 16 => {
                scratch.rr.push_str(" AAAA ");
                write_ipv6(rdata, &mut scratch.rr);
                insert_unique(&mut sum.dns_records, &scratch.rr);
            }
            2 | 5 | 12 => {
                if read_dns_name_into(dns, rstart, &mut scratch.target).is_some()
                    && !scratch.target.is_empty()
                {
                    let kind = match rtype {
                        2 => " NS ",
                        5 => " CNAME ",
                        _ => " PTR ",
                    };
                    scratch.rr.push_str(kind);
                    scratch.rr.push_str(&scratch.target);
                    insert_unique(&mut sum.dns_records, &scratch.rr);
                }
            }
            15 if rdata.len() >= 3 => {
                let pref = u16::from_be_bytes([rdata[0], rdata[1]]);
                if read_dns_name_into(dns, rstart + 2, &mut scratch.target).is_some()
                    && !scratch.target.is_empty()
                {
                    scratch.rr.push_str(" MX ");
                    push_u64(&mut scratch.rr, pref as u64);
                    scratch.rr.push(' ');
                    scratch.rr.push_str(&scratch.target);
                    insert_unique(&mut sum.dns_records, &scratch.rr);
                }
            }
            16 => {
                scratch.rr.push_str(" TXT ");
                let base_len = scratch.rr.len();
                let mut tp = 0usize;
                while tp < rdata.len() {
                    let tlen = rdata[tp] as usize;
                    tp += 1;
                    if tp + tlen > rdata.len() {
                        break;
                    }
                    let slice = &rdata[tp..tp + tlen];
                    match core::str::from_utf8(slice) {
                        Ok(s) => scratch.rr.push_str(s),
                        Err(_) => scratch.rr.push_str(&String::from_utf8_lossy(slice)),
                    }
                    tp += tlen;
                }
                if scratch.rr.len() > base_len {
                    insert_unique(&mut sum.dns_records, &scratch.rr);
                }
            }
            33 if rdata.len() >= 7 => {
                let port = u16::from_be_bytes([rdata[4], rdata[5]]);
                if read_dns_name_into(dns, rstart + 6, &mut scratch.target).is_some()
                    && !scratch.target.is_empty()
                {
                    scratch.rr.push_str(" SRV ");
                    push_u64(&mut scratch.rr, port as u64);
                    scratch.rr.push(' ');
                    scratch.rr.push_str(&scratch.target);
                    insert_unique(&mut sum.dns_records, &scratch.rr);
                }
            }
            _ => {}
        }
    }
}

fn extract_tls_sni(data: &[u8], out: &mut BTreeSet<String>) {
    if data.len() < 44 || data[0] != 0x16 || data[5] != 0x01 || out.len() >= 4096 {
        return;
    }
    let mut p = 5usize + 4 + 2 + 32; // record(5) + hs(4) + ver(2) + random(32)
    let Some(&sid_len) = data.get(p) else {
        return;
    };
    p += 1 + (sid_len as usize);
    let Some(cs_len) = rd_u16_be(data, p).map(|v| v as usize) else {
        return;
    };
    p += 2 + cs_len;
    let Some(&cm_len) = data.get(p) else {
        return;
    };
    p += 1 + (cm_len as usize);
    let Some(ext_len) = rd_u16_be(data, p).map(|v| v as usize) else {
        return;
    };
    p += 2;
    let ext_end = p.saturating_add(ext_len).min(data.len());
    while p + 4 <= ext_end {
        let etype = rd_u16_be(data, p).unwrap_or(0xffff);
        let elen = rd_u16_be(data, p + 2).unwrap_or(0) as usize;
        p += 4;
        let vend = p.saturating_add(elen).min(ext_end);
        if etype == 0 && p + 5 <= vend {
            let mut q = p + 2; // list_len
            while q + 3 <= vend {
                let ntype = data[q];
                let nlen = rd_u16_be(data, q + 1).unwrap_or(0) as usize;
                q += 3;
                if q + nlen <= vend && ntype == 0 {
                    if let Ok(host) = core::str::from_utf8(&data[q..q + nlen])
                        && !host.is_empty()
                    {
                        insert_unique(out, host);
                    }
                    return;
                }
                q += nlen;
            }
        }
        p = vend;
    }
}

fn extract_http(
    payload: &[u8],
    collect_details: bool,
    sum: &mut CaptureSummary,
    scratch: &mut Scratch,
) {
    if !matches!(payload[0], b'G' | b'P' | b'H' | b'D' | b'O') {
        return;
    }
    const PREFIXES: [&[u8]; 9] = [
        b"GET ",
        b"POST ",
        b"PUT ",
        b"HEAD ",
        b"DELETE ",
        b"PATCH ",
        b"OPTIONS ",
        b"HTTP/1.0 ",
        b"HTTP/1.1 ",
    ];
    if !PREFIXES.iter().any(|m| payload.starts_with(m)) {
        return;
    }
    let window = &payload[..payload.len().min(2048)];
    let mut header_end = window.len();
    let mut i = 0usize;
    while i + 1 < window.len() {
        if window[i] == b'\r'
            && i + 3 < window.len()
            && window[i + 1] == b'\n'
            && window[i + 2] == b'\r'
            && window[i + 3] == b'\n'
        {
            header_end = i;
            break;
        }
        if window[i] == b'\n' && window[i + 1] == b'\n' {
            header_end = i;
            break;
        }
        i += 1;
    }
    let txt_cow = String::from_utf8_lossy(&window[..header_end]);
    let mut lines = txt_cow.lines();
    if let Some(req_line) = lines.next()
        && collect_details
        && sum.http_requests.len() < 4096
    {
        sum.http_requests.push(String::from(req_line.trim()));
    }
    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let val = v.trim();
        if val.is_empty() {
            continue;
        }
        if k.eq_ignore_ascii_case("host") {
            if sum.http_hosts.len() < 4096 {
                insert_unique(&mut sum.http_hosts, val);
            }
            if !collect_details {
                break;
            }
        } else if collect_details && sum.http_headers.len() < 4096 {
            let hdr_key = if k.eq_ignore_ascii_case("user-agent") {
                "user-agent: "
            } else if k.eq_ignore_ascii_case("server") {
                "server: "
            } else if k.eq_ignore_ascii_case("location") {
                "location: "
            } else {
                continue;
            };
            scratch.rr.clear();
            scratch.rr.push_str(hdr_key);
            scratch.rr.push_str(val);
            insert_unique(&mut sum.http_headers, &scratch.rr);
        }
    }
}

fn render_capture(s: &CaptureSummary) -> String {
    let mut out = String::with_capacity(4096);
    out.push_str("pcap format: ");
    out.push_str(s.format);
    out.push_str("\npackets: ");
    push_u64(&mut out, s.packet_count as u64);
    out.push('\n');
    for n in &s.notes {
        if out.len() >= MAX_OUT {
            break;
        }
        out.push_str(n);
        out.push('\n');
    }
    for ep in &s.endpoints {
        if out.len() >= MAX_OUT {
            break;
        }
        out.push_str("endpoint: ");
        out.push_str(ep);
        out.push('\n');
    }
    for d in &s.dns_queries {
        if out.len() >= MAX_OUT {
            break;
        }
        out.push_str("dns: ");
        out.push_str(d);
        out.push('\n');
    }
    for rr in &s.dns_records {
        if out.len() >= MAX_OUT {
            break;
        }
        out.push_str("dns rr: ");
        out.push_str(rr);
        out.push('\n');
    }
    for h in &s.tls_snis {
        if out.len() >= MAX_OUT {
            break;
        }
        out.push_str("tls sni: ");
        out.push_str(h);
        out.push('\n');
    }
    for h in &s.http_hosts {
        if out.len() >= MAX_OUT {
            break;
        }
        out.push_str("http host: ");
        out.push_str(h);
        out.push('\n');
    }
    for h in &s.http_headers {
        if out.len() >= MAX_OUT {
            break;
        }
        out.push_str("http ");
        out.push_str(h);
        out.push('\n');
    }
    for r in &s.http_requests {
        if out.len() >= MAX_OUT {
            break;
        }
        out.push_str("http: ");
        out.push_str(r);
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wrap_eth_ipv4(proto: u8, l4: &[u8]) -> Vec<u8> {
        let mut frame = vec![0u8; 12];
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        let total = (20 + l4.len()) as u16;
        frame.extend_from_slice(&[0x45, 0x00]);
        frame.extend_from_slice(&total.to_be_bytes());
        frame.extend_from_slice(&[0, 1, 0, 0, 64, proto, 0, 0]);
        frame.extend_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
        frame.extend_from_slice(l4);
        frame
    }

    fn sample_pcap() -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]);
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&4u16.to_le_bytes());
        out.extend_from_slice(&0i32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&65535u32.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes()); // Ethernet

        // Pkt 1: DNS query for api.internal.test
        let mut dns = vec![0u8; 12];
        dns[5] = 1;
        dns.extend_from_slice(b"\x03api\x08internal\x04test\x00\x00\x01\x00\x01");
        let mut udp = Vec::new();
        udp.extend_from_slice(&12345u16.to_be_bytes());
        udp.extend_from_slice(&53u16.to_be_bytes());
        udp.extend_from_slice(&((8 + dns.len()) as u16).to_be_bytes());
        udp.extend_from_slice(&0u16.to_be_bytes());
        udp.extend_from_slice(&dns);
        let eth_dns = wrap_eth_ipv4(17, &udp);
        out.extend_from_slice(&[0u8; 8]);
        out.extend_from_slice(&(eth_dns.len() as u32).to_le_bytes());
        out.extend_from_slice(&(eth_dns.len() as u32).to_le_bytes());
        out.extend_from_slice(&eth_dns);

        // Pkt 2: HTTP GET with User-Agent
        let http =
            b"GET /health HTTP/1.1\r\nHost: svc.cluster.local\r\nUser-Agent: rgx-probe/1\r\n\r\n";
        let mut tcp = vec![0u8; 20];
        tcp[12] = 0x50;
        tcp.extend_from_slice(http);
        let eth_http = wrap_eth_ipv4(6, &tcp);
        out.extend_from_slice(&[0u8; 8]);
        out.extend_from_slice(&(eth_http.len() as u32).to_le_bytes());
        out.extend_from_slice(&(eth_http.len() as u32).to_le_bytes());
        out.extend_from_slice(&eth_http);
        out
    }

    #[test]
    fn extracts_pcap_dns_http_and_facts() {
        let data = sample_pcap();
        let Outcome::Text(bytes) = Pcap.extract(&data, "trace.pcap").unwrap() else {
            panic!("expected Outcome::Text");
        };
        let text = core::str::from_utf8(&bytes).unwrap();
        assert!(
            text.contains("pcap format: pcap-le\npackets: 2\n"),
            "{text}"
        );
        assert!(text.contains("endpoint: 10.0.0.1\n"), "{text}");
        assert!(text.contains("dns: api.internal.test\n"), "{text}");
        assert!(text.contains("http host: svc.cluster.local\n"), "{text}");
        assert!(text.contains("http user-agent: rgx-probe/1\n"), "{text}");
        assert!(text.contains("http: GET /health HTTP/1.1\n"), "{text}");

        let facts = Pcap.facts(&data, "trace.pcap");
        assert!(
            facts
                .iter()
                .any(|f| f.name == "pcap.dns" && f.value == "api.internal.test")
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "pcap.http_host" && f.value == "svc.cluster.local")
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "pcap.endpoint" && f.value == "10.0.0.2")
        );
    }

    #[test]
    fn decodes_dns_compression_answers_sll2_and_pcapng_nrb() {
        // SLL2 (linktype 276) PCAP carrying a DNS response with a compression pointer and A RR.
        let mut pcap = Vec::new();
        pcap.extend_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]);
        pcap.extend_from_slice(&2u16.to_le_bytes());
        pcap.extend_from_slice(&4u16.to_le_bytes());
        pcap.extend_from_slice(&0i32.to_le_bytes());
        pcap.extend_from_slice(&0u32.to_le_bytes());
        pcap.extend_from_slice(&65535u32.to_le_bytes());
        pcap.extend_from_slice(&276u32.to_le_bytes()); // Linux SLL2

        let mut dns = vec![0u8; 12];
        dns[5] = 1; // QD = 1
        dns[7] = 1; // AN = 1
        let qoff = dns.len() as u16; // 12
        dns.extend_from_slice(b"\x04edge\x04corp\x00\x00\x01\x00\x01");
        // Answer: compressed pointer to offset 12, type A (1), class IN (1), TTL 60, rdlen 4, 192.0.2.55
        dns.extend_from_slice(&(0xc000u16 | qoff).to_be_bytes());
        dns.extend_from_slice(&1u16.to_be_bytes());
        dns.extend_from_slice(&1u16.to_be_bytes());
        dns.extend_from_slice(&60u32.to_be_bytes());
        dns.extend_from_slice(&4u16.to_be_bytes());
        dns.extend_from_slice(&[192, 0, 2, 55]);

        let mut udp = Vec::new();
        udp.extend_from_slice(&53u16.to_be_bytes());
        udp.extend_from_slice(&51000u16.to_be_bytes());
        udp.extend_from_slice(&((8 + dns.len()) as u16).to_be_bytes());
        udp.extend_from_slice(&0u16.to_be_bytes());
        udp.extend_from_slice(&dns);

        let mut ip = Vec::new();
        let total = (20 + udp.len()) as u16;
        ip.extend_from_slice(&[0x45, 0x00]);
        ip.extend_from_slice(&total.to_be_bytes());
        ip.extend_from_slice(&[0, 1, 0, 0, 64, 17, 0, 0]);
        ip.extend_from_slice(&[8, 8, 8, 8, 10, 0, 0, 9]);
        ip.extend_from_slice(&udp);

        let mut sll2 = vec![0u8; 20];
        sll2[0..2].copy_from_slice(&0x0800u16.to_be_bytes());
        sll2.extend_from_slice(&ip);

        pcap.extend_from_slice(&[0u8; 8]);
        pcap.extend_from_slice(&(sll2.len() as u32).to_le_bytes());
        pcap.extend_from_slice(&(sll2.len() as u32).to_le_bytes());
        pcap.extend_from_slice(&sll2);

        let Outcome::Text(bytes) = Pcap.extract(&pcap, "sll2.pcap").unwrap() else {
            panic!("expected Outcome::Text");
        };
        let text = core::str::from_utf8(&bytes).unwrap();
        assert!(text.contains("dns: edge.corp\n"), "{text}");
        assert!(text.contains("dns rr: edge.corp A 192.0.2.55\n"), "{text}");

        // PCAPNG with NameResolutionBlock (type 4) IPv4 record
        let mut ng = Vec::new();
        // SHB (28 bytes)
        ng.extend_from_slice(&[0x0a, 0x0d, 0x0d, 0x0a]);
        ng.extend_from_slice(&28u32.to_le_bytes());
        ng.extend_from_slice(&0x1a2b_3c4du32.to_le_bytes());
        ng.extend_from_slice(&1u16.to_le_bytes());
        ng.extend_from_slice(&0u16.to_le_bytes());
        ng.extend_from_slice(&u64::MAX.to_le_bytes());
        ng.extend_from_slice(&28u32.to_le_bytes());

        // NRB: IPv4 10.9.8.7 -> "db.prod\0" (4+8=12 bytes, rec hdr 4 + end rec 4 -> total 20 body + 12 hdr = 32)
        let mut nrb_body = Vec::new();
        nrb_body.extend_from_slice(&1u16.to_le_bytes()); // nrb_record_ipv4
        nrb_body.extend_from_slice(&12u16.to_le_bytes());
        nrb_body.extend_from_slice(&[10, 9, 8, 7]);
        nrb_body.extend_from_slice(b"db.prod\0");
        nrb_body.extend_from_slice(&0u32.to_le_bytes()); // end-of-records
        let nrb_len = (12 + nrb_body.len()) as u32;
        ng.extend_from_slice(&4u32.to_le_bytes());
        ng.extend_from_slice(&nrb_len.to_le_bytes());
        ng.extend_from_slice(&nrb_body);
        ng.extend_from_slice(&nrb_len.to_le_bytes());

        let Outcome::Text(ng_bytes) = Pcap.extract(&ng, "nrb.pcapng").unwrap() else {
            panic!("expected Outcome::Text");
        };
        let ng_text = core::str::from_utf8(&ng_bytes).unwrap();
        assert!(ng_text.contains("nrb: 10.9.8.7 -> db.prod\n"), "{ng_text}");

        // HTTP/1.1 response followed immediately by binary gzip bytes still parses headers
        let mut resp_pkt = wrap_eth_ipv4(6, &{
            let mut tcp = vec![0u8; 20];
            tcp[12] = 0x50;
            tcp.extend_from_slice(
                b"HTTP/1.1 302 Found\r\nServer: edge-proxy\r\nLocation: https://login.internal/\r\n\r\n\x1f\x8b\x08\x00\xff\xfe",
            );
            tcp
        });
        let mut http_pcap = Vec::new();
        http_pcap.extend_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]);
        http_pcap.extend_from_slice(&2u16.to_le_bytes());
        http_pcap.extend_from_slice(&4u16.to_le_bytes());
        http_pcap.extend_from_slice(&[0u8; 12]);
        http_pcap.extend_from_slice(&1u32.to_le_bytes());
        http_pcap.extend_from_slice(&[0u8; 8]);
        http_pcap.extend_from_slice(&(resp_pkt.len() as u32).to_le_bytes());
        http_pcap.extend_from_slice(&(resp_pkt.len() as u32).to_le_bytes());
        http_pcap.append(&mut resp_pkt);
        let Outcome::Text(h_bytes) = Pcap.extract(&http_pcap, "http_bin.pcap").unwrap() else {
            panic!("expected Outcome::Text");
        };
        let h_text = core::str::from_utf8(&h_bytes).unwrap();
        assert!(h_text.contains("http: HTTP/1.1 302 Found\n"), "{h_text}");
        assert!(h_text.contains("http server: edge-proxy\n"), "{h_text}");
        assert!(
            h_text.contains("http location: https://login.internal/\n"),
            "{h_text}"
        );
    }

    #[test]
    fn extracts_pcapng_options_and_declines_garbage() {
        // Minimal PCAPNG SHB with comment option (code 1)
        let opt_str = b"prod-edge-capture";
        let pad = (4 - (opt_str.len() % 4)) % 4;
        let opt_len = 4 + opt_str.len() + pad + 4;
        let blk_len = (28 + opt_len) as u32;
        let mut ng = Vec::new();
        ng.extend_from_slice(&[0x0a, 0x0d, 0x0d, 0x0a]);
        ng.extend_from_slice(&blk_len.to_le_bytes());
        ng.extend_from_slice(&0x1a2b_3c4du32.to_le_bytes());
        ng.extend_from_slice(&1u16.to_le_bytes());
        ng.extend_from_slice(&0u16.to_le_bytes());
        ng.extend_from_slice(&u64::MAX.to_le_bytes());
        ng.extend_from_slice(&1u16.to_le_bytes());
        ng.extend_from_slice(&(opt_str.len() as u16).to_le_bytes());
        ng.extend_from_slice(opt_str);
        ng.extend(core::iter::repeat_n(0u8, pad));
        ng.extend_from_slice(&[0, 0, 0, 0]);
        ng.extend_from_slice(&blk_len.to_le_bytes());

        let Outcome::Text(bytes) = Pcap.extract(&ng, "cap.pcapng").unwrap() else {
            panic!("expected Outcome::Text");
        };
        let text = core::str::from_utf8(&bytes).unwrap();
        assert!(text.contains("pcap format: pcapng\n"), "{text}");
        assert!(text.contains("shb: prod-edge-capture\n"), "{text}");

        for bad in [b"".as_slice(), b"not-a-pcap-file"] {
            match Pcap.extract(bad, "bad.pcap") {
                Err(e) => assert!(e.is_decline()),
                Ok(_) => panic!("expected decline"),
            }
        }
        rgx_core::fuzzkit::assert_never_panics(
            vec![("pcap", sample_pcap()), ("pcapng", ng), ("empty", vec![])],
            1000,
            "pcap",
            |d| {
                let _ = Pcap.extract(d, "fuzz.pcap");
                let _ = Pcap.facts(d, "fuzz.pcap");
            },
        );
    }
}
