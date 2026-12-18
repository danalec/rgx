// SPDX-License-Identifier: Apache-2.0

//! Zero-DOM SIMD JSON format adapters (`SourceMap`, `Har`, `Sarif`, `GeoJson`)
//! powered by `rgx_core::tanukijson::TokenOndemand` and `rgx_core::bpath_prim`
//! (`pack_key16`, `GenPosTable`, `Heap4`, `analyze_directed_graph`).

#[allow(unused_imports)]
use alloc::format;
#[allow(unused_imports)]
use alloc::string::{String, ToString};
use alloc::vec::Vec;
#[allow(unused_imports)]
use core::fmt::Write as _;

#[allow(unused_imports)]
use rgx_core::bpath_prim::{GenPosTable, Heap4, analyze_directed_graph, pack_key16};
#[allow(unused_imports)]
use rgx_core::tanukijson::{ObjectCursor, ParserScratch, TokenOndemand, TokenValue};
use rgx_core::{Adapter, Field, Outcome, Reach, Result, decline};

#[allow(dead_code)]
const MAX_OUT_BYTES: usize = 16 << 20;

#[allow(dead_code)]
#[inline]
fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

#[allow(dead_code)]
#[inline]
fn key_sig(k: &str) -> (usize, (u64, u64)) {
    if k.len() <= 16 {
        (k.len(), pack_key16(k.as_bytes()))
    } else {
        (usize::MAX, (0, 0))
    }
}

#[allow(dead_code)]
fn intern_counted_str(
    s: &str,
    epoch_hi: u64,
    table: &mut [u64],
    items: &mut Vec<(String, u64)>,
) -> Option<usize> {
    if s.is_empty() {
        return None;
    }
    let mask = table.len() - 1;
    let mut slot = (fnv1a64(s.as_bytes()) as usize) & mask;
    for _ in 0..table.len() {
        let entry = table[slot];
        if (entry & 0xFFFF_FFFF_0000_0000) != epoch_hi {
            if items.len() * 2 >= table.len() {
                return None;
            }
            let id = items.len();
            items.push((String::from(s), 1));
            table[slot] = epoch_hi | ((id as u64) + 1);
            return Some(id);
        }
        let id = ((entry as u32) - 1) as usize;
        if items[id].0 == s {
            items[id].1 += 1;
            return Some(id);
        }
        slot = (slot + 1) & mask;
    }
    None
}

// ---------------------------------------------------------------------------
// 1. SourceMap (`.js.map`, `.mjs.map`, `.cjs.map`, `.css.map`, `.ts.map`)
// ---------------------------------------------------------------------------

#[cfg(feature = "sourcemap")]
pub struct SourceMap;

#[cfg(feature = "sourcemap")]
fn sanitize_sourcemap_path(source_root: &str, raw: &str, idx: usize) -> String {
    fn strip_scheme(s: &str) -> &str {
        if let Some((_, after)) = s.split_once(":///") {
            after
        } else if let Some((_, after)) = s.split_once("://") {
            after
        } else {
            s
        }
    }
    let mut combined = String::new();
    let r = strip_scheme(source_root.trim());
    let p = strip_scheme(raw.trim());
    if !r.is_empty() && !p.starts_with('/') {
        combined.push_str(r.trim_end_matches('/'));
        combined.push('/');
    }
    combined.push_str(p);

    let mut clean_segs: Vec<&str> = Vec::new();
    for seg in combined.split(['/', '\\']) {
        let s = seg.trim();
        if s.is_empty() || s == "." || s == ".." {
            continue;
        }
        clean_segs.push(s);
    }
    if clean_segs.is_empty() {
        format!("source-{idx}.js")
    } else {
        clean_segs.join("/")
    }
}

#[cfg(feature = "sourcemap")]
struct SourceMapParsed {
    version: Option<u64>,
    file: Option<String>,
    total_sources: usize,
    members: Vec<(String, Vec<u8>)>,
}

#[cfg(feature = "sourcemap")]
fn parse_map_object(
    obj: &mut ObjectCursor<'_, '_, '_>,
    collect_bodies: bool,
    total_sources: &mut usize,
    members: &mut Vec<(String, Vec<u8>)>,
    total_member_bytes: &mut usize,
) -> core::result::Result<(Option<u64>, Option<String>), rgx_core::tanukijson::JsonParseError> {
    let k_version = (7usize, pack_key16(b"version"));
    let k_file = (4usize, pack_key16(b"file"));
    let k_source_root = (10usize, pack_key16(b"sourceRoot"));
    let k_sources = (7usize, pack_key16(b"sources"));
    let k_contents = (14usize, pack_key16(b"sourcesContent"));
    let k_sections = (8usize, pack_key16(b"sections"));
    let k_map = (3usize, pack_key16(b"map"));

    let mut version = None;
    let mut file = None;
    let mut source_root = String::new();
    let mut sources: Vec<String> = Vec::new();
    let mut contents: Vec<Option<Vec<u8>>> = Vec::new();
    let mut embedded_count_only = 0usize;

    let mut kbuf = Vec::with_capacity(32);
    let mut skbuf = Vec::with_capacity(32);
    let mut sbuf = Vec::with_capacity(256);

    while let Some((k, v)) = obj.next_field_in(&mut kbuf)? {
        let kp = key_sig(k);
        if kp == k_version {
            version = v.as_u64()?;
        } else if kp == k_file {
            if let Some(s) = v.as_str_in(&mut sbuf)?
                && !s.is_empty()
            {
                file = Some(String::from(s));
            }
        } else if kp == k_source_root {
            if let Some(s) = v.as_str_in(&mut sbuf)? {
                source_root.clear();
                source_root.push_str(s);
            }
        } else if kp == k_sources && v.peek_byte()? == b'[' {
            let mut arr = v.array()?;
            while let Some(item) = arr.next_str_in(&mut sbuf)? {
                if sources.len() < 16_384 {
                    sources.push(item.map(String::from).unwrap_or_default());
                }
            }
        } else if kp == k_contents && v.peek_byte()? == b'[' {
            let mut arr = v.array()?;
            while let Some(elem) = arr.next_value()? {
                if elem.peek_byte()? == b'"' {
                    if collect_bodies {
                        if let Some(s) = elem.as_str_in(&mut sbuf)? {
                            if !s.is_empty()
                                && members.len() + contents.len() < 4096
                                && total_member_bytes.saturating_add(s.len()) <= MAX_OUT_BYTES
                            {
                                *total_member_bytes += s.len();
                                contents.push(Some(s.as_bytes().to_vec()));
                            } else {
                                contents.push(None);
                            }
                        } else {
                            contents.push(None);
                        }
                    } else {
                        if let Some(s) = elem.as_str_in(&mut sbuf)?
                            && !s.is_empty()
                        {
                            embedded_count_only += 1;
                        }
                    }
                } else {
                    elem.skip();
                    if collect_bodies {
                        contents.push(None);
                    }
                }
            }
        } else if kp == k_sections && v.peek_byte()? == b'[' {
            let mut sarr = v.array()?;
            while let Some(sv) = sarr.next_value()? {
                if sv.peek_byte()? != b'{' {
                    continue;
                }
                let mut sobj = sv.object()?;
                while let Some((sk, map_val)) = sobj.next_field_in(&mut skbuf)? {
                    if key_sig(sk) == k_map && map_val.peek_byte()? == b'{' {
                        let mut mobj = map_val.object()?;
                        let _ = parse_map_object(
                            &mut mobj,
                            collect_bodies,
                            total_sources,
                            members,
                            total_member_bytes,
                        )?;
                    }
                }
            }
        }
    }

    *total_sources += sources.len();
    if collect_bodies {
        for (idx, body_opt) in contents.into_iter().enumerate() {
            if let Some(body) = body_opt {
                let raw_name = sources.get(idx).map(String::as_str).unwrap_or("");
                let clean = sanitize_sourcemap_path(&source_root, raw_name, members.len());
                members.push((clean, body));
            }
        }
    } else {
        for _ in 0..embedded_count_only {
            members.push((String::new(), Vec::new()));
        }
    }
    Ok((version, file))
}

#[cfg(feature = "sourcemap")]
fn read_sourcemap(data: &[u8], collect_bodies: bool) -> Option<SourceMapParsed> {
    if rgx_core::memchr::memmem::find(data, b"\"version\"").is_none()
        && rgx_core::memchr::memmem::find(data, b"\"sources\"").is_none()
        && rgx_core::memchr::memmem::find(data, b"\"sections\"").is_none()
    {
        return None;
    }
    // Strip optional XSSI protection prefix `)]}'` defined by the Source Map v3 spec.
    let trimmed = if let Some(rest) = data.strip_prefix(b")]}'") {
        match rest.iter().position(|&b| b == b'\n') {
            Some(nl) => &rest[nl + 1..],
            None => rest,
        }
    } else {
        data
    };

    let mut scratch = ParserScratch::with_capacity(trimmed.len().clamp(256, 32 * 1024));
    let mut version = None;
    let mut file = None;
    let mut total_sources = 0usize;
    let mut members = Vec::new();
    let mut total_bytes = 0usize;

    let ok = TokenOndemand::with_bytes_scratch(trimmed, &mut scratch, |od| {
        let root = od.root()?;
        if root.peek_byte()? != b'{' {
            root.skip();
            return Ok(());
        }
        let mut obj = root.object()?;
        let (ver, f) = parse_map_object(
            &mut obj,
            collect_bodies,
            &mut total_sources,
            &mut members,
            &mut total_bytes,
        )?;
        version = ver;
        file = f;
        obj.finish()?;
        od.finish()
    })
    .is_ok();

    if !ok || (version.is_none() && total_sources == 0 && members.is_empty()) {
        return None;
    }
    Some(SourceMapParsed {
        version,
        file,
        total_sources,
        members,
    })
}

#[cfg(feature = "sourcemap")]
impl Adapter for SourceMap {
    fn name(&self) -> &'static str {
        "sourcemap"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["js.map", "mjs.map", "cjs.map", "css.map", "ts.map"]
    }

    fn reach(&self) -> Reach {
        Reach::Reveal
    }

    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        let Some(parsed) = read_sourcemap(data, true) else {
            decline!("sourcemap: not a valid Source Map v3 document");
        };
        if parsed.members.is_empty() {
            decline!("sourcemap: no embedded sourcesContent to unpack");
        }
        Ok(Outcome::Members(parsed.members))
    }

    fn extract_stream(
        &self,
        data: &[u8],
        path: &str,
        on_outcome: &mut dyn FnMut(Outcome) -> bool,
    ) -> Result<()> {
        match self.extract(data, path)? {
            Outcome::Members(members) => {
                for m in members {
                    if !on_outcome(Outcome::Members(alloc::vec![m])) {
                        break;
                    }
                }
                Ok(())
            }
            other => {
                let _ = on_outcome(other);
                Ok(())
            }
        }
    }

    fn facts(&self, data: &[u8], _path: &str) -> Vec<Field> {
        let Some(parsed) = read_sourcemap(data, false) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(4);
        if let Some(v) = parsed.version {
            out.push(Field::new("sourcemap.version", &v.to_string()));
        }
        if let Some(f) = parsed.file {
            out.push(Field::new("sourcemap.file", &f));
        }
        out.push(Field::new(
            "sourcemap.sources",
            &parsed.total_sources.to_string(),
        ));
        out.push(Field::new(
            "sourcemap.embedded",
            &parsed.members.len().to_string(),
        ));
        out
    }
}

// ---------------------------------------------------------------------------
// 2. HAR — HTTP Archive v1.2 (`.har`)
// ---------------------------------------------------------------------------

#[cfg(feature = "har")]
pub struct Har;

#[cfg(feature = "har")]
fn extract_url_host(url: &str) -> &str {
    let after_scheme = match url.split_once("://") {
        Some((_, rest)) => rest,
        None => return "",
    };
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    if let Some(bracketed) = host_port.strip_prefix('[') {
        return bracketed.split(']').next().unwrap_or("");
    }
    host_port.split(':').next().unwrap_or("")
}

#[cfg(feature = "har")]
fn decode_har_base64_text(b64: &str) -> Option<String> {
    let cleaned: String = b64.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if cleaned.is_empty() || cleaned.len() > (8 << 20) {
        return None;
    }
    let bytes = rgx_core::base64::base64_decode(&cleaned)
        .or_else(|_| {
            rgx_core::base64::base64_decode_with(&cleaned, rgx_core::base64::STANDARD_NO_PAD)
        })
        .ok()?;
    if let Ok(s) = rgx_core::tanukijson::validate_utf8_str(&bytes)
        && !s.bytes().any(|b| b == 0)
    {
        return Some(String::from(s));
    }
    // Extract printable ASCII runs >= 4 chars for binary payloads so tokens stay greppable
    // without emitting raw NUL/binary bytes.
    let mut runs = String::new();
    let mut cur_start: Option<usize> = None;
    for (i, &b) in bytes.iter().enumerate() {
        let printable = (0x20..=0x7E).contains(&b) || b == b'\t';
        if printable {
            if cur_start.is_none() {
                cur_start = Some(i);
            }
        } else if let Some(st) = cur_start.take()
            && i - st >= 4
        {
            if !runs.is_empty() {
                runs.push('\n');
            }
            runs.push_str(core::str::from_utf8(&bytes[st..i]).unwrap_or(""));
        }
    }
    if let Some(st) = cur_start
        && bytes.len() - st >= 4
    {
        if !runs.is_empty() {
            runs.push('\n');
        }
        runs.push_str(core::str::from_utf8(&bytes[st..]).unwrap_or(""));
    }
    (!runs.is_empty()).then_some(runs)
}

#[cfg(feature = "har")]
struct HarSummary {
    version: Option<String>,
    entry_count: usize,
    hosts: Vec<(String, u64)>,
    methods: Vec<(String, u64)>,
    statuses: Vec<(String, u64)>,
    text: String,
}

#[cfg(feature = "har")]
fn parse_har(data: &[u8], build_text: bool) -> Option<HarSummary> {
    if rgx_core::memchr::memmem::find(data, b"\"log\"").is_none()
        || rgx_core::memchr::memmem::find(data, b"\"entries\"").is_none()
    {
        return None;
    }

    let k_log = (3usize, pack_key16(b"log"));
    let k_version = (7usize, pack_key16(b"version"));
    let k_entries = (7usize, pack_key16(b"entries"));
    let k_request = (7usize, pack_key16(b"request"));
    let k_response = (8usize, pack_key16(b"response"));
    let k_method = (6usize, pack_key16(b"method"));
    let k_url = (3usize, pack_key16(b"url"));
    let k_status = (6usize, pack_key16(b"status"));
    let k_status_txt = (10usize, pack_key16(b"statusText"));
    let k_headers = (7usize, pack_key16(b"headers"));
    let k_name = (4usize, pack_key16(b"name"));
    let k_value = (5usize, pack_key16(b"value"));
    let k_post_data = (8usize, pack_key16(b"postData"));
    let k_content = (7usize, pack_key16(b"content"));
    let k_mime = (8usize, pack_key16(b"mimeType"));
    let k_text = (4usize, pack_key16(b"text"));
    let k_encoding = (8usize, pack_key16(b"encoding"));
    let k_size = (4usize, pack_key16(b"size"));

    let mut scratch = ParserScratch::with_capacity(data.len().clamp(256, 64 * 1024));
    let mut found_log = false;
    let mut version = None;
    let mut entry_count = 0usize;

    let mut host_tbl = GenPosTable::default();
    let (h_ep, h_slots) = host_tbl.begin(512);
    let mut hosts: Vec<(String, u64)> = Vec::new();

    let mut method_tbl = GenPosTable::default();
    let (m_ep, m_slots) = method_tbl.begin(64);
    let mut methods: Vec<(String, u64)> = Vec::new();

    let mut status_tbl = GenPosTable::default();
    let (s_ep, s_slots) = status_tbl.begin(128);
    let mut statuses: Vec<(String, u64)> = Vec::new();

    let mut top_heap: Heap4<usize> = Heap4::with_capacity(5);
    let mut endpoint_labels: Vec<String> = Vec::new();
    let mut body_out = String::new();

    let ok = TokenOndemand::with_bytes_scratch(data, &mut scratch, |od| {
        let root = od.root()?;
        if root.peek_byte()? != b'{' {
            root.skip();
            return Ok(());
        }
        let mut robj = root.object()?;
        let mut k0 = Vec::with_capacity(32);
        let mut k1 = Vec::with_capacity(32);
        let mut k2 = Vec::with_capacity(32);
        let mut k3 = Vec::with_capacity(32);
        let mut k4 = Vec::with_capacity(32);
        let mut sbuf = Vec::with_capacity(512);

        while let Some((rk, rv)) = robj.next_field_in(&mut k0)? {
            if key_sig(rk) != k_log || rv.peek_byte()? != b'{' {
                continue;
            }
            found_log = true;
            let mut lobj = rv.object()?;
            while let Some((lk, lv)) = lobj.next_field_in(&mut k1)? {
                let lkp = key_sig(lk);
                if lkp == k_version {
                    if let Some(s) = lv.as_str_in(&mut sbuf)?
                        && !s.is_empty()
                    {
                        version = Some(String::from(s));
                    }
                } else if lkp == k_entries && lv.peek_byte()? == b'[' {
                    let mut earr = lv.array()?;
                    while let Some(ev) = earr.next_value()? {
                        if ev.peek_byte()? != b'{' {
                            continue;
                        }
                        entry_count += 1;
                        let mut method = String::new();
                        let mut url = String::new();
                        let mut status: Option<u64> = None;
                        let mut status_text = String::new();
                        let mut mime = String::new();
                        let mut resp_size: u64 = 0;
                        let mut req_headers = String::new();
                        let mut resp_headers = String::new();
                        let mut post_text = String::new();
                        let mut resp_body = String::new();
                        let mut resp_enc = String::new();

                        let mut eobj = ev.object()?;
                        while let Some((ek, eval)) = eobj.next_field_in(&mut k2)? {
                            let ekp = key_sig(ek);
                            if ekp == k_request && eval.peek_byte()? == b'{' {
                                let mut rq = eval.object()?;
                                while let Some((qk, qv)) = rq.next_field_in(&mut k3)? {
                                    let qkp = key_sig(qk);
                                    if qkp == k_method {
                                        if let Some(s) = qv.as_str_in(&mut sbuf)? {
                                            method.clear();
                                            method.push_str(s);
                                        }
                                    } else if qkp == k_url {
                                        if let Some(s) = qv.as_str_in(&mut sbuf)? {
                                            url.clear();
                                            url.push_str(s);
                                        }
                                    } else if build_text
                                        && qkp == k_headers
                                        && qv.peek_byte()? == b'['
                                    {
                                        let mut harr = qv.array()?;
                                        while let Some(hv) = harr.next_value()? {
                                            if hv.peek_byte()? != b'{' {
                                                continue;
                                            }
                                            let mut hname = String::new();
                                            let mut hval = String::new();
                                            let mut hobj = hv.object()?;
                                            while let Some((hk, hvv)) =
                                                hobj.next_field_in(&mut k4)?
                                            {
                                                let hkp = key_sig(hk);
                                                if hkp == k_name {
                                                    if let Some(s) = hvv.as_str_in(&mut sbuf)? {
                                                        hname.clear();
                                                        hname.push_str(s);
                                                    }
                                                } else if hkp == k_value
                                                    && let Some(s) = hvv.as_str_in(&mut sbuf)?
                                                {
                                                    hval.clear();
                                                    hval.push_str(s);
                                                }
                                            }
                                            if !hname.is_empty() && req_headers.len() < 8192 {
                                                let _ = writeln!(req_headers, "  {hname}: {hval}");
                                            }
                                        }
                                    } else if build_text
                                        && qkp == k_post_data
                                        && qv.peek_byte()? == b'{'
                                    {
                                        let mut pobj = qv.object()?;
                                        while let Some((pk, pv)) = pobj.next_field_in(&mut k4)? {
                                            if key_sig(pk) == k_text
                                                && let Some(s) = pv.as_str_in(&mut sbuf)?
                                            {
                                                post_text.clear();
                                                post_text.push_str(s);
                                            }
                                        }
                                    }
                                }
                            } else if ekp == k_response && eval.peek_byte()? == b'{' {
                                let mut rs = eval.object()?;
                                while let Some((sk, sv)) = rs.next_field_in(&mut k3)? {
                                    let skp = key_sig(sk);
                                    if skp == k_status {
                                        status = sv.as_u64()?;
                                    } else if build_text && skp == k_status_txt {
                                        if let Some(s) = sv.as_str_in(&mut sbuf)? {
                                            status_text.clear();
                                            status_text.push_str(s);
                                        }
                                    } else if build_text
                                        && skp == k_headers
                                        && sv.peek_byte()? == b'['
                                    {
                                        let mut harr = sv.array()?;
                                        while let Some(hv) = harr.next_value()? {
                                            if hv.peek_byte()? != b'{' {
                                                continue;
                                            }
                                            let mut hname = String::new();
                                            let mut hval = String::new();
                                            let mut hobj = hv.object()?;
                                            while let Some((hk, hvv)) =
                                                hobj.next_field_in(&mut k4)?
                                            {
                                                let hkp = key_sig(hk);
                                                if hkp == k_name {
                                                    if let Some(s) = hvv.as_str_in(&mut sbuf)? {
                                                        hname.clear();
                                                        hname.push_str(s);
                                                    }
                                                } else if hkp == k_value
                                                    && let Some(s) = hvv.as_str_in(&mut sbuf)?
                                                {
                                                    hval.clear();
                                                    hval.push_str(s);
                                                }
                                            }
                                            if !hname.is_empty() && resp_headers.len() < 8192 {
                                                let _ = writeln!(resp_headers, "  {hname}: {hval}");
                                            }
                                        }
                                    } else if build_text
                                        && skp == k_content
                                        && sv.peek_byte()? == b'{'
                                    {
                                        let mut cobj = sv.object()?;
                                        while let Some((ck, cv)) = cobj.next_field_in(&mut k4)? {
                                            let ckp = key_sig(ck);
                                            if ckp == k_mime {
                                                if let Some(s) = cv.as_str_in(&mut sbuf)? {
                                                    mime.clear();
                                                    mime.push_str(s);
                                                }
                                            } else if ckp == k_encoding {
                                                if let Some(s) = cv.as_str_in(&mut sbuf)? {
                                                    resp_enc.clear();
                                                    resp_enc.push_str(s);
                                                }
                                            } else if ckp == k_size {
                                                if let Some(n) = cv.as_i64()?
                                                    && n > 0
                                                {
                                                    resp_size = n as u64;
                                                }
                                            } else if ckp == k_text
                                                && let Some(s) = cv.as_str_in(&mut sbuf)?
                                            {
                                                resp_body.clear();
                                                resp_body.push_str(s);
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        let host = extract_url_host(&url);
                        let _ = intern_counted_str(host, h_ep, h_slots, &mut hosts);
                        let _ = intern_counted_str(&method, m_ep, m_slots, &mut methods);
                        if let Some(st) = status {
                            let st_s = st.to_string();
                            let _ = intern_counted_str(&st_s, s_ep, s_slots, &mut statuses);
                        }

                        if build_text && body_out.len() < MAX_OUT_BYTES {
                            let decoded_payload = if resp_enc.eq_ignore_ascii_case("base64") {
                                decode_har_base64_text(&resp_body)
                            } else if !resp_body.is_empty() {
                                Some(resp_body.clone())
                            } else {
                                None
                            };
                            let eff_size = if resp_size > 0 {
                                resp_size
                            } else {
                                decoded_payload
                                    .as_ref()
                                    .map(|s| s.len() as u64)
                                    .unwrap_or(0)
                            };
                            if eff_size > 0 && endpoint_labels.len() < 8192 {
                                let idx = endpoint_labels.len();
                                endpoint_labels.push(format!("{method} {url}"));
                                top_heap.push_top_k_with_tie(5, eff_size, idx, |a, b| a > b);
                            }

                            let st_code = status.unwrap_or(0);
                            let _ = writeln!(
                                body_out,
                                "entry #{entry_count}: {method} {url} -> {st_code} {status_text} ({mime}, {eff_size}B)"
                            );
                            if !req_headers.is_empty() {
                                body_out.push_str(&req_headers);
                            }
                            if !post_text.is_empty() {
                                let _ = writeln!(body_out, "  request.body: {post_text}");
                            }
                            if !resp_headers.is_empty() {
                                body_out.push_str(&resp_headers);
                            }
                            if let Some(payload) = decoded_payload
                                && !payload.trim().is_empty()
                            {
                                body_out.push_str("  response.body:\n");
                                body_out.push_str(payload.trim());
                                body_out.push('\n');
                            }
                        }
                    }
                }
            }
        }
        robj.finish()?;
        od.finish()
    })
    .is_ok();

    if !ok || !found_log {
        return None;
    }

    let mut text = String::new();
    if build_text {
        let ver = version.as_deref().unwrap_or("1.2");
        let _ = writeln!(
            text,
            "har: version={ver} entries={entry_count} hosts={}",
            hosts.len()
        );
        if !top_heap.is_empty() {
            let mut ranked = Vec::with_capacity(top_heap.len());
            while let Some((sz, idx)) = top_heap.pop_with_tie(|a, b| a > b) {
                ranked.push((sz, idx));
            }
            ranked.reverse();
            text.push_str("top_endpoints: ");
            for (i, (sz, idx)) in ranked.iter().enumerate() {
                if i > 0 {
                    text.push_str(", ");
                }
                let _ = write!(text, "{} ({sz}B)", endpoint_labels[*idx]);
            }
            text.push('\n');
        }
        text.push_str(&body_out);
    }

    Some(HarSummary {
        version,
        entry_count,
        hosts,
        methods,
        statuses,
        text,
    })
}

#[cfg(feature = "har")]
impl Adapter for Har {
    fn name(&self) -> &'static str {
        "har"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["har"]
    }

    fn reach_needs_bytes(&self) -> bool {
        true
    }

    fn reach_for(&self, data: &[u8]) -> Reach {
        // Reveal Base64-encoded HTTP payloads that raw ripgrep cannot see; keep
        // plain-text HAR captures as `Reach::Render` so default `rgx` preserves raw lines.
        if rgx_core::memchr::memmem::find(data, b"\"entries\"").is_some()
            && (rgx_core::memchr::memmem::find(data, b"\"base64\"").is_some()
                || rgx_core::memchr::memmem::find(data, b"\"BASE64\"").is_some())
        {
            Reach::Reveal
        } else {
            Reach::Render
        }
    }

    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        let Some(summary) = parse_har(data, true) else {
            decline!("har: not a valid HTTP Archive document");
        };
        Ok(Outcome::Text(summary.text.into_bytes()))
    }

    fn extract_stream(
        &self,
        data: &[u8],
        path: &str,
        on_outcome: &mut dyn FnMut(Outcome) -> bool,
    ) -> Result<()> {
        if let Outcome::Text(bytes) = self.extract(data, path)? {
            let s = core::str::from_utf8(&bytes).unwrap_or("");
            crate::emit_text_chunks(s, on_outcome);
        }
        Ok(())
    }

    fn facts(&self, data: &[u8], _path: &str) -> Vec<Field> {
        let Some(summary) = parse_har(data, false) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if let Some(v) = summary.version {
            out.push(Field::new("har.version", &v));
        }
        out.push(Field::new("har.entries", &summary.entry_count.to_string()));
        for (h, _) in &summary.hosts {
            out.push(Field::new("har.host", h));
        }
        for (m, _) in &summary.methods {
            out.push(Field::new("har.method", m));
        }
        for (st, _) in &summary.statuses {
            out.push(Field::new("har.status", st));
        }
        out
    }
}

// ---------------------------------------------------------------------------
// 3. SARIF — Static Analysis Results Interchange Format v2.1.0 (`.sarif`)
// ---------------------------------------------------------------------------

#[cfg(feature = "sarif")]
pub struct Sarif;

#[cfg(feature = "sarif")]
struct SarifSummary {
    version: Option<String>,
    tools: Vec<(String, u64)>,
    rules: Vec<(String, u64)>,
    levels: Vec<(String, u64)>,
    result_count: usize,
    text: String,
}

#[cfg(feature = "sarif")]
fn parse_sarif(data: &[u8], build_text: bool) -> Option<SarifSummary> {
    rgx_core::memchr::memmem::find(data, b"\"runs\"")?;

    let k_version = (7usize, pack_key16(b"version"));
    let k_runs = (4usize, pack_key16(b"runs"));
    let k_tool = (4usize, pack_key16(b"tool"));
    let k_driver = (6usize, pack_key16(b"driver"));
    let k_name = (4usize, pack_key16(b"name"));
    let k_results = (7usize, pack_key16(b"results"));
    let k_rule_id = (6usize, pack_key16(b"ruleId"));
    let k_level = (5usize, pack_key16(b"level"));
    let k_message = (7usize, pack_key16(b"message"));
    let k_text = (4usize, pack_key16(b"text"));
    let k_locations = (9usize, pack_key16(b"locations"));
    let k_phys = (16usize, pack_key16(b"physicalLocation"));
    let k_art_loc = (16usize, pack_key16(b"artifactLocation"));
    let k_uri = (3usize, pack_key16(b"uri"));
    let k_region = (6usize, pack_key16(b"region"));
    let k_start_line = (9usize, pack_key16(b"startLine"));
    let k_start_col = (11usize, pack_key16(b"startColumn"));

    let mut scratch = ParserScratch::with_capacity(data.len().clamp(256, 64 * 1024));
    let mut found_runs = false;
    let mut version = None;
    let mut result_count = 0usize;

    let mut tool_tbl = GenPosTable::default();
    let (t_ep, t_slots) = tool_tbl.begin(64);
    let mut tools: Vec<(String, u64)> = Vec::new();

    let mut rule_tbl = GenPosTable::default();
    let (r_ep, r_slots) = rule_tbl.begin(1024);
    let mut rules: Vec<(String, u64)> = Vec::new();

    let mut lvl_tbl = GenPosTable::default();
    let (l_ep, l_slots) = lvl_tbl.begin(32);
    let mut levels: Vec<(String, u64)> = Vec::new();

    let mut findings_out = String::new();

    let ok = TokenOndemand::with_bytes_scratch(data, &mut scratch, |od| {
        let root = od.root()?;
        if root.peek_byte()? != b'{' {
            root.skip();
            return Ok(());
        }
        let mut robj = root.object()?;
        let mut k0 = Vec::with_capacity(32);
        let mut k1 = Vec::with_capacity(32);
        let mut k2 = Vec::with_capacity(32);
        let mut k3 = Vec::with_capacity(32);
        let mut k4 = Vec::with_capacity(32);
        let mut k5 = Vec::with_capacity(32);
        let mut k6 = Vec::with_capacity(32);
        let mut sbuf = Vec::with_capacity(256);

        while let Some((rk, rv)) = robj.next_field_in(&mut k0)? {
            let rkp = key_sig(rk);
            if rkp == k_version {
                if let Some(s) = rv.as_str_in(&mut sbuf)?
                    && !s.is_empty()
                {
                    version = Some(String::from(s));
                }
            } else if rkp == k_runs && rv.peek_byte()? == b'[' {
                found_runs = true;
                let mut rarr = rv.array()?;
                while let Some(run_val) = rarr.next_value()? {
                    if run_val.peek_byte()? != b'{' {
                        continue;
                    }
                    let mut run_obj = run_val.object()?;
                    while let Some((uk, uv)) = run_obj.next_field_in(&mut k1)? {
                        let ukp = key_sig(uk);
                        if ukp == k_tool && uv.peek_byte()? == b'{' {
                            let mut tobj = uv.object()?;
                            while let Some((tk, tv)) = tobj.next_field_in(&mut k2)? {
                                if key_sig(tk) == k_driver && tv.peek_byte()? == b'{' {
                                    let mut dobj = tv.object()?;
                                    while let Some((dk, dv)) = dobj.next_field_in(&mut k3)? {
                                        if key_sig(dk) == k_name
                                            && let Some(s) = dv.as_str_in(&mut sbuf)?
                                        {
                                            let _ =
                                                intern_counted_str(s, t_ep, t_slots, &mut tools);
                                        }
                                    }
                                }
                            }
                        } else if ukp == k_results && uv.peek_byte()? == b'[' {
                            let mut res_arr = uv.array()?;
                            while let Some(res_val) = res_arr.next_value()? {
                                if res_val.peek_byte()? != b'{' {
                                    continue;
                                }
                                result_count += 1;
                                let mut rule_id = String::new();
                                let mut level = String::from("warning");
                                let mut msg = String::new();
                                let mut uri = String::new();
                                let mut line: Option<u64> = None;
                                let mut col: Option<u64> = None;

                                let mut fobj = res_val.object()?;
                                while let Some((fk, fv)) = fobj.next_field_in(&mut k2)? {
                                    let fkp = key_sig(fk);
                                    if fkp == k_rule_id {
                                        if let Some(s) = fv.as_str_in(&mut sbuf)? {
                                            rule_id.clear();
                                            rule_id.push_str(s);
                                        }
                                    } else if fkp == k_level {
                                        if let Some(s) = fv.as_str_in(&mut sbuf)?
                                            && !s.is_empty()
                                        {
                                            level.clear();
                                            level.push_str(s);
                                        }
                                    } else if build_text
                                        && fkp == k_message
                                        && fv.peek_byte()? == b'{'
                                    {
                                        let mut mobj = fv.object()?;
                                        while let Some((mk, mv)) = mobj.next_field_in(&mut k3)? {
                                            if key_sig(mk) == k_text
                                                && let Some(s) = mv.as_str_in(&mut sbuf)?
                                            {
                                                msg.clear();
                                                msg.push_str(s);
                                            }
                                        }
                                    } else if build_text
                                        && fkp == k_locations
                                        && fv.peek_byte()? == b'['
                                    {
                                        let mut larr = fv.array()?;
                                        if let Some(loc0) = larr.next_value()?
                                            && loc0.peek_byte()? == b'{'
                                        {
                                            let mut loc_obj = loc0.object()?;
                                            while let Some((lk, lv)) =
                                                loc_obj.next_field_in(&mut k3)?
                                            {
                                                if key_sig(lk) == k_phys && lv.peek_byte()? == b'{'
                                                {
                                                    let mut pobj = lv.object()?;
                                                    while let Some((pk, pv)) =
                                                        pobj.next_field_in(&mut k4)?
                                                    {
                                                        let pkp = key_sig(pk);
                                                        if pkp == k_art_loc
                                                            && pv.peek_byte()? == b'{'
                                                        {
                                                            let mut aobj = pv.object()?;
                                                            while let Some((ak, av)) =
                                                                aobj.next_field_in(&mut k5)?
                                                            {
                                                                if key_sig(ak) == k_uri
                                                                    && let Some(s) =
                                                                        av.as_str_in(&mut sbuf)?
                                                                {
                                                                    uri.clear();
                                                                    uri.push_str(s);
                                                                }
                                                            }
                                                        } else if pkp == k_region
                                                            && pv.peek_byte()? == b'{'
                                                        {
                                                            let mut reg = pv.object()?;
                                                            while let Some((gk, gv)) =
                                                                reg.next_field_in(&mut k6)?
                                                            {
                                                                let gkp = key_sig(gk);
                                                                if gkp == k_start_line {
                                                                    line = gv.as_u64()?;
                                                                } else if gkp == k_start_col {
                                                                    col = gv.as_u64()?;
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }

                                let _ = intern_counted_str(&rule_id, r_ep, r_slots, &mut rules);
                                let _ = intern_counted_str(&level, l_ep, l_slots, &mut levels);

                                if build_text && findings_out.len() < MAX_OUT_BYTES {
                                    let rlabel = if rule_id.is_empty() {
                                        "finding"
                                    } else {
                                        rule_id.as_str()
                                    };
                                    let _ = write!(findings_out, "[{level}] {rlabel}");
                                    if !uri.is_empty() {
                                        let _ = write!(findings_out, " {uri}");
                                        if let Some(ln) = line {
                                            let _ = write!(findings_out, ":{ln}");
                                            if let Some(c) = col {
                                                let _ = write!(findings_out, ":{c}");
                                            }
                                        }
                                    }
                                    if !msg.is_empty() {
                                        let clean_msg = msg.trim().replace('\n', " ");
                                        let _ = write!(findings_out, ": {clean_msg}");
                                    }
                                    findings_out.push('\n');
                                }
                            }
                        }
                    }
                }
            }
        }
        robj.finish()?;
        od.finish()
    })
    .is_ok();

    if !ok || !found_runs {
        return None;
    }

    let mut text = String::new();
    if build_text {
        let ver = version.as_deref().unwrap_or("2.1.0");
        let tool_names: Vec<&str> = tools.iter().map(|(n, _)| n.as_str()).collect();
        let tool_str = if tool_names.is_empty() {
            String::from("unknown")
        } else {
            tool_names.join(",")
        };
        let _ = writeln!(
            text,
            "sarif: version={ver} tool={tool_str} results={result_count} rules={}",
            rules.len()
        );
        if !rules.is_empty() {
            let mut heap: Heap4<usize> = Heap4::with_capacity(8);
            for (i, (_, cnt)) in rules.iter().enumerate() {
                heap.push_top_k_with_tie(8, *cnt, i, |a, b| rules[a].0 > rules[b].0);
            }
            let mut ranked = Vec::with_capacity(heap.len());
            while let Some((cnt, idx)) = heap.pop_with_tie(|a, b| rules[a].0 > rules[b].0) {
                ranked.push((cnt, idx));
            }
            ranked.reverse();
            text.push_str("top_rules: ");
            for (i, (cnt, idx)) in ranked.iter().enumerate() {
                if i > 0 {
                    text.push_str(", ");
                }
                let _ = write!(text, "{} ({cnt})", rules[*idx].0);
            }
            text.push('\n');
        }
        text.push_str(&findings_out);
    }

    Some(SarifSummary {
        version,
        tools,
        rules,
        levels,
        result_count,
        text,
    })
}

#[cfg(feature = "sarif")]
impl Adapter for Sarif {
    fn name(&self) -> &'static str {
        "sarif"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["sarif"]
    }

    fn reach(&self) -> Reach {
        Reach::Render
    }

    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        let Some(summary) = parse_sarif(data, true) else {
            decline!("sarif: not a valid SARIF report");
        };
        Ok(Outcome::Text(summary.text.into_bytes()))
    }

    fn extract_stream(
        &self,
        data: &[u8],
        path: &str,
        on_outcome: &mut dyn FnMut(Outcome) -> bool,
    ) -> Result<()> {
        if let Outcome::Text(bytes) = self.extract(data, path)? {
            let s = core::str::from_utf8(&bytes).unwrap_or("");
            crate::emit_text_chunks(s, on_outcome);
        }
        Ok(())
    }

    fn facts(&self, data: &[u8], _path: &str) -> Vec<Field> {
        let Some(summary) = parse_sarif(data, false) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if let Some(v) = summary.version {
            out.push(Field::new("sarif.version", &v));
        }
        for (t, _) in &summary.tools {
            out.push(Field::new("sarif.tool", t));
        }
        out.push(Field::new(
            "sarif.results",
            &summary.result_count.to_string(),
        ));
        for (r, _) in &summary.rules {
            out.push(Field::new("sarif.rule", r));
        }
        for (l, _) in &summary.levels {
            out.push(Field::new("sarif.level", l));
        }
        out
    }
}

// ---------------------------------------------------------------------------
// 4. GeoJSON & TopoJSON (`.geojson`, `.topojson`) + `bpath` spatial graph
// ---------------------------------------------------------------------------

#[cfg(feature = "geojson")]
pub struct GeoJson;

#[cfg(feature = "geojson")]
const MAX_GEO_VERTICES: usize = 16_384;
#[cfg(feature = "geojson")]
const MAX_GEO_EDGES: usize = 32_768;

#[cfg(feature = "geojson")]
struct GeoGraphBuilder {
    bbox: [f64; 4],
    has_coords: bool,
    vertices: Vec<(i64, i64)>,
    edges: Vec<(u32, u32)>,
}

#[cfg(feature = "geojson")]
impl GeoGraphBuilder {
    fn new() -> Self {
        Self {
            bbox: [
                f64::INFINITY,
                f64::INFINITY,
                f64::NEG_INFINITY,
                f64::NEG_INFINITY,
            ],
            has_coords: false,
            vertices: Vec::new(),
            edges: Vec::new(),
        }
    }

    #[inline]
    fn record_point(
        &mut self,
        lon: f64,
        lat: f64,
        epoch_hi: u64,
        table: &mut [u64],
    ) -> Option<u32> {
        if !lon.is_finite() || !lat.is_finite() {
            return None;
        }
        self.has_coords = true;
        if lon < self.bbox[0] {
            self.bbox[0] = lon;
        }
        if lat < self.bbox[1] {
            self.bbox[1] = lat;
        }
        if lon > self.bbox[2] {
            self.bbox[2] = lon;
        }
        if lat > self.bbox[3] {
            self.bbox[3] = lat;
        }
        if self.vertices.len() >= MAX_GEO_VERTICES {
            return None;
        }
        let qx = (lon * 1_000_000.0) as i64;
        let qy = (lat * 1_000_000.0) as i64;
        let h = (qx as u64)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .rotate_left(31)
            ^ (qy as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        let mask = table.len() - 1;
        let mut slot = (h as usize) & mask;
        for _ in 0..table.len() {
            let entry = table[slot];
            if (entry & 0xFFFF_FFFF_0000_0000) != epoch_hi {
                let id = self.vertices.len() as u32;
                self.vertices.push((qx, qy));
                table[slot] = epoch_hi | (u64::from(id) + 1);
                return Some(id);
            }
            let id = (entry as u32) - 1;
            if self.vertices[id as usize] == (qx, qy) {
                return Some(id);
            }
            slot = (slot + 1) & mask;
        }
        None
    }

    #[inline]
    fn record_edge(&mut self, u: u32, v: u32) {
        if u != v && self.edges.len() < MAX_GEO_EDGES {
            self.edges.push((u, v));
        }
    }
}

#[cfg(feature = "geojson")]
fn walk_coord_value(
    val: TokenValue<'_, '_, '_>,
    connect_chain: bool,
    graph: &mut GeoGraphBuilder,
    epoch_hi: u64,
    table: &mut [u64],
) -> core::result::Result<Option<u32>, rgx_core::tanukijson::JsonParseError> {
    if val.peek_byte()? != b'[' {
        val.skip();
        return Ok(None);
    }
    let mut arr = val.array()?;
    enum Elem0 {
        Empty,
        Lon(Option<f64>),
        ChildPoint(Option<u32>),
    }
    let head = match arr.next_value()? {
        None => Elem0::Empty,
        Some(first) => {
            let fb = first.peek_byte()?;
            if fb == b'-' || fb.is_ascii_digit() {
                Elem0::Lon(first.as_f64()?)
            } else if fb == b'[' {
                Elem0::ChildPoint(walk_coord_value(
                    first,
                    connect_chain,
                    graph,
                    epoch_hi,
                    table,
                )?)
            } else {
                first.skip();
                Elem0::ChildPoint(None)
            }
        }
    };
    match head {
        Elem0::Empty => Ok(None),
        Elem0::Lon(lon_opt) => {
            let lat_opt = match arr.next_value()? {
                Some(v2) => v2.as_f64()?,
                None => None,
            };
            while arr.skip_next()? {}
            Ok(match (lon_opt, lat_opt) {
                (Some(lon), Some(lat)) => graph.record_point(lon, lat, epoch_hi, table),
                _ => None,
            })
        }
        Elem0::ChildPoint(mut prev_pt) => {
            while let Some(elem) = arr.next_value()? {
                let cur_pt = walk_coord_value(elem, connect_chain, graph, epoch_hi, table)?;
                if connect_chain && let (Some(u), Some(v)) = (prev_pt, cur_pt) {
                    graph.record_edge(u, v);
                }
                prev_pt = cur_pt;
            }
            Ok(None)
        }
    }
}

#[cfg(feature = "geojson")]
fn is_known_geojson_type(t: &str) -> bool {
    matches!(
        t,
        "FeatureCollection"
            | "Feature"
            | "Point"
            | "MultiPoint"
            | "LineString"
            | "MultiLineString"
            | "Polygon"
            | "MultiPolygon"
            | "GeometryCollection"
            | "Topology"
    )
}

#[cfg(feature = "geojson")]
fn parse_geometry_object(
    obj: &mut ObjectCursor<'_, '_, '_>,
    graph: &mut GeoGraphBuilder,
    v_ep: u64,
    v_slots: &mut [u64],
    g_ep: u64,
    g_slots: &mut [u64],
    geoms: &mut Vec<(String, u64)>,
) -> core::result::Result<String, rgx_core::tanukijson::JsonParseError> {
    let k_type = (4usize, pack_key16(b"type"));
    let k_coords = (11usize, pack_key16(b"coordinates"));
    let k_geometries = (10usize, pack_key16(b"geometries"));

    let mut gtype = String::new();
    let mut kbuf = Vec::with_capacity(32);
    let mut sbuf = Vec::with_capacity(64);
    while let Some((k, v)) = obj.next_field_in(&mut kbuf)? {
        let kp = key_sig(k);
        if kp == k_type {
            if let Some(s) = v.as_str_in(&mut sbuf)? {
                gtype.clear();
                gtype.push_str(s);
                let _ = intern_counted_str(s, g_ep, g_slots, geoms);
            }
        } else if kp == k_coords {
            let connect = !matches!(gtype.as_str(), "Point" | "MultiPoint");
            let _ = walk_coord_value(v, connect, graph, v_ep, v_slots)?;
        } else if kp == k_geometries && v.peek_byte()? == b'[' {
            let mut garr = v.array()?;
            while let Some(gv) = garr.next_value()? {
                if gv.peek_byte()? == b'{' {
                    let mut gobj = gv.object()?;
                    let _ = parse_geometry_object(
                        &mut gobj, graph, v_ep, v_slots, g_ep, g_slots, geoms,
                    )?;
                }
            }
        }
    }
    Ok(gtype)
}

#[cfg(feature = "geojson")]
fn format_properties(
    obj: &mut ObjectCursor<'_, '_, '_>,
    dst: &mut String,
) -> core::result::Result<(), rgx_core::tanukijson::JsonParseError> {
    let mut kbuf = Vec::with_capacity(32);
    let mut sbuf = Vec::with_capacity(128);
    let mut first = true;
    while let Some((k, v)) = obj.next_field_in(&mut kbuf)? {
        let key_owned = String::from(k);
        let rendered = match v.peek_byte()? {
            b'"' => v.as_str_in(&mut sbuf)?.map(String::from),
            b'{' | b'[' => {
                v.skip();
                None
            }
            _ => Some(String::from(v.raw_slice()?)),
        };
        if let Some(val_str) = rendered
            && dst.len() < 4096
        {
            if !first {
                dst.push(' ');
            }
            first = false;
            let _ = write!(dst, "{key_owned}={val_str}");
        }
    }
    Ok(())
}

#[cfg(feature = "geojson")]
struct GeoJsonSummary {
    root_type: String,
    feature_count: usize,
    geoms: Vec<(String, u64)>,
    bbox_str: Option<String>,
    components: Option<usize>,
    text: String,
}

#[cfg(feature = "geojson")]
fn parse_geojson(data: &[u8], build_text: bool) -> Option<GeoJsonSummary> {
    rgx_core::memchr::memmem::find(data, b"\"type\"")?;

    let k_type = (4usize, pack_key16(b"type"));
    let k_features = (8usize, pack_key16(b"features"));
    let k_geometry = (8usize, pack_key16(b"geometry"));
    let k_properties = (10usize, pack_key16(b"properties"));
    let k_id = (2usize, pack_key16(b"id"));
    let k_coords = (11usize, pack_key16(b"coordinates"));
    let k_geometries = (10usize, pack_key16(b"geometries"));
    let k_objects = (7usize, pack_key16(b"objects"));
    let k_arcs = (4usize, pack_key16(b"arcs"));

    let mut scratch = ParserScratch::with_capacity(data.len().clamp(256, 64 * 1024));
    let mut root_type = String::new();
    let mut feature_count = 0usize;

    let mut geom_tbl = GenPosTable::default();
    let (g_ep, g_slots) = geom_tbl.begin(32);
    let mut geoms: Vec<(String, u64)> = Vec::new();

    let mut graph = GeoGraphBuilder::new();
    let mut vtx_pos = GenPosTable::default();
    let (v_ep, v_slots) = vtx_pos.begin(MAX_GEO_VERTICES * 2);

    let mut features_out = String::new();

    let ok = TokenOndemand::with_bytes_scratch(data, &mut scratch, |od| {
        let root = od.root()?;
        if root.peek_byte()? != b'{' {
            root.skip();
            return Ok(());
        }
        let mut robj = root.object()?;
        let mut k0 = Vec::with_capacity(32);
        let mut k1 = Vec::with_capacity(32);
        let mut k2 = Vec::with_capacity(32);
        let mut sbuf = Vec::with_capacity(128);
        let mut root_props = String::new();
        let mut root_geom = String::new();

        while let Some((rk, rv)) = robj.next_field_in(&mut k0)? {
            let rkp = key_sig(rk);
            if rkp == k_type {
                if let Some(s) = rv.as_str_in(&mut sbuf)? {
                    root_type.clear();
                    root_type.push_str(s);
                }
            } else if rkp == k_features && rv.peek_byte()? == b'[' {
                let mut farr = rv.array()?;
                while let Some(fv) = farr.next_value()? {
                    if fv.peek_byte()? != b'{' {
                        continue;
                    }
                    feature_count += 1;
                    let mut fid = String::new();
                    let mut fgeom = String::new();
                    let mut fprops = String::new();

                    let mut fobj = fv.object()?;
                    while let Some((fk, fval)) = fobj.next_field_in(&mut k1)? {
                        let fkp = key_sig(fk);
                        if fkp == k_id {
                            if fval.peek_byte()? == b'"' {
                                if let Some(s) = fval.as_str_in(&mut sbuf)? {
                                    fid.clear();
                                    fid.push_str(s);
                                }
                            } else {
                                fid.clear();
                                fid.push_str(fval.raw_slice()?);
                            }
                        } else if fkp == k_geometry && fval.peek_byte()? == b'{' {
                            let mut gobj = fval.object()?;
                            fgeom = parse_geometry_object(
                                &mut gobj, &mut graph, v_ep, v_slots, g_ep, g_slots, &mut geoms,
                            )?;
                        } else if build_text && fkp == k_properties && fval.peek_byte()? == b'{' {
                            let mut pobj = fval.object()?;
                            format_properties(&mut pobj, &mut fprops)?;
                        }
                    }

                    if build_text && features_out.len() < MAX_OUT_BYTES {
                        let glabel = if fgeom.is_empty() {
                            "null"
                        } else {
                            fgeom.as_str()
                        };
                        let _ = write!(features_out, "feature #{feature_count} [{glabel}]");
                        if !fid.is_empty() {
                            let _ = write!(features_out, " id={fid}");
                        }
                        if !fprops.is_empty() {
                            let _ = write!(features_out, ": {fprops}");
                        }
                        features_out.push('\n');
                    }
                }
            } else if rkp == k_geometry && rv.peek_byte()? == b'{' {
                let mut gobj = rv.object()?;
                root_geom = parse_geometry_object(
                    &mut gobj, &mut graph, v_ep, v_slots, g_ep, g_slots, &mut geoms,
                )?;
            } else if build_text && rkp == k_properties && rv.peek_byte()? == b'{' {
                let mut pobj = rv.object()?;
                format_properties(&mut pobj, &mut root_props)?;
            } else if rkp == k_coords {
                let _ = walk_coord_value(rv, true, &mut graph, v_ep, v_slots)?;
            } else if rkp == k_geometries && rv.peek_byte()? == b'[' {
                let mut garr = rv.array()?;
                while let Some(gv) = garr.next_value()? {
                    if gv.peek_byte()? == b'{' {
                        let mut gobj = gv.object()?;
                        let _ = parse_geometry_object(
                            &mut gobj, &mut graph, v_ep, v_slots, g_ep, g_slots, &mut geoms,
                        )?;
                    }
                }
            } else if rkp == k_objects && rv.peek_byte()? == b'{' {
                // TopoJSON `objects` dictionary.
                let mut oobj = rv.object()?;
                while let Some((ok_name, ov)) = oobj.next_field_in(&mut k1)? {
                    let obj_name = String::from(ok_name);
                    feature_count += 1;
                    let mut otype = String::new();
                    let mut oprops = String::new();
                    if ov.peek_byte()? == b'{' {
                        let mut sub = ov.object()?;
                        while let Some((sk, sv)) = sub.next_field_in(&mut k2)? {
                            let skp = key_sig(sk);
                            if skp == k_type {
                                if let Some(s) = sv.as_str_in(&mut sbuf)? {
                                    otype.clear();
                                    otype.push_str(s);
                                    let _ = intern_counted_str(s, g_ep, g_slots, &mut geoms);
                                }
                            } else if build_text && skp == k_properties && sv.peek_byte()? == b'{' {
                                let mut pobj = sv.object()?;
                                format_properties(&mut pobj, &mut oprops)?;
                            }
                        }
                    }
                    if build_text && features_out.len() < MAX_OUT_BYTES {
                        let _ = write!(features_out, "object {obj_name} [{otype}]");
                        if !oprops.is_empty() {
                            let _ = write!(features_out, ": {oprops}");
                        }
                        features_out.push('\n');
                    }
                }
            } else if rkp == k_arcs {
                let _ = walk_coord_value(rv, true, &mut graph, v_ep, v_slots)?;
            }
        }

        if root_type == "Feature" && feature_count == 0 {
            feature_count = 1;
            if build_text {
                let glabel = if root_geom.is_empty() {
                    "null"
                } else {
                    root_geom.as_str()
                };
                let _ = write!(features_out, "feature #1 [{glabel}]");
                if !root_props.is_empty() {
                    let _ = write!(features_out, ": {root_props}");
                }
                features_out.push('\n');
            }
        } else if is_known_geojson_type(&root_type)
            && !matches!(
                root_type.as_str(),
                "FeatureCollection" | "Feature" | "Topology"
            )
        {
            let _ = intern_counted_str(&root_type, g_ep, g_slots, &mut geoms);
            if feature_count == 0 {
                feature_count = 1;
            }
        }
        robj.finish()?;
        od.finish()
    })
    .is_ok();

    if !ok || !is_known_geojson_type(&root_type) {
        return None;
    }

    let bbox_str = graph.has_coords.then(|| {
        format!(
            "[{:.6}, {:.6}, {:.6}, {:.6}]",
            graph.bbox[0], graph.bbox[1], graph.bbox[2], graph.bbox[3]
        )
    });

    let topo = (!graph.vertices.is_empty() && !graph.edges.is_empty())
        .then(|| analyze_directed_graph(graph.vertices.len(), &graph.edges, 3));
    let components = topo.as_ref().map(|t| t.components);

    let mut text = String::new();
    if build_text {
        let _ = write!(text, "geojson: type={root_type} features={feature_count}");
        if let Some(ref bb) = bbox_str {
            let _ = write!(text, " bbox={bb}");
        }
        text.push('\n');
        if let Some(ref t) = topo {
            let _ = writeln!(
                text,
                "topology: vertices={} segments={} components={} max_fanout={} cyclic={}",
                t.nodes,
                t.edges,
                t.components,
                t.max_fanout,
                if t.has_cycle { "yes" } else { "no" }
            );
        }
        text.push_str(&features_out);
    }

    Some(GeoJsonSummary {
        root_type,
        feature_count,
        geoms,
        bbox_str,
        components,
        text,
    })
}

#[cfg(feature = "geojson")]
impl Adapter for GeoJson {
    fn name(&self) -> &'static str {
        "geojson"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["geojson", "topojson"]
    }

    fn reach(&self) -> Reach {
        Reach::Render
    }

    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        let Some(summary) = parse_geojson(data, true) else {
            decline!("geojson: not a valid GeoJSON or TopoJSON document");
        };
        Ok(Outcome::Text(summary.text.into_bytes()))
    }

    fn extract_stream(
        &self,
        data: &[u8],
        path: &str,
        on_outcome: &mut dyn FnMut(Outcome) -> bool,
    ) -> Result<()> {
        if let Outcome::Text(bytes) = self.extract(data, path)? {
            let s = core::str::from_utf8(&bytes).unwrap_or("");
            crate::emit_text_chunks(s, on_outcome);
        }
        Ok(())
    }

    fn facts(&self, data: &[u8], _path: &str) -> Vec<Field> {
        let Some(summary) = parse_geojson(data, false) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        out.push(Field::new("geojson.type", &summary.root_type));
        out.push(Field::new(
            "geojson.features",
            &summary.feature_count.to_string(),
        ));
        for (g, _) in &summary.geoms {
            out.push(Field::new("geojson.geometry", g));
        }
        if let Some(c) = summary.components {
            out.push(Field::new("geojson.components", &c.to_string()));
        }
        if let Some(bb) = summary.bbox_str {
            out.push(Field::new("geojson.bbox", &bb));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "sourcemap")]
    #[test]
    fn sourcemap_unpacks_sources_content_members_and_reports_facts() {
        let sm = br##")]}'
{
  "version": 3,
  "file": "bundle.min.js",
  "sourceRoot": "webpack:///src",
  "sources": ["index.ts", "../node_modules/pkg/util.js", "external.js"],
  "sourcesContent": [
    "export function greet() {\n  return \"ZIRCALOY_SM\";\n}\n",
    "export const K = 42;\n",
    null
  ],
  "mappings": "AAAA"
}"##;
        match SourceMap.extract(sm, "bundle.js.map").unwrap() {
            Outcome::Members(m) => {
                assert_eq!(m.len(), 2);
                assert_eq!(m[0].0, "src/index.ts");
                assert!(
                    core::str::from_utf8(&m[0].1)
                        .unwrap()
                        .contains("ZIRCALOY_SM")
                );
                assert_eq!(m[1].0, "src/node_modules/pkg/util.js");
            }
            _ => panic!("expected Members"),
        }
        let facts = SourceMap.facts(sm, "bundle.js.map");
        assert!(
            facts
                .iter()
                .any(|f| f.name == "sourcemap.version" && f.value == "3"),
            "{facts:?}"
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "sourcemap.sources" && f.value == "3"),
            "{facts:?}"
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "sourcemap.embedded" && f.value == "2"),
            "{facts:?}"
        );

        // Without embedded sourcesContent, SourceMap declines cleanly so raw search runs.
        let no_embed = br#"{"version":3,"sources":["a.ts"],"mappings":"AAAA"}"#;
        assert!(SourceMap.extract(no_embed, "a.js.map").is_err());

        rgx_core::fuzzkit::assert_never_panics(
            vec![("sm", sm.to_vec()), ("empty", vec![])],
            400,
            "sourcemap",
            |d| {
                let _ = SourceMap.extract(d, "fuzz.js.map");
                let _ = SourceMap.facts(d, "fuzz.js.map");
            },
        );
    }

    #[cfg(feature = "har")]
    #[test]
    fn har_decodes_base64_payloads_dedups_hosts_and_switches_reach() {
        // "secret_token=ZIRCALOY_HAR_42" in Base64 is "c2VjcmV0X3Rva2VuPVpJUkNBTE9ZX0hBUl80Mg=="
        let har_b64 = br#"{
  "log": {
    "version": "1.2",
    "entries": [
      {
        "request": {
          "method": "POST",
          "url": "https://api.acme.example:8443/v1/auth",
          "headers": [{"name": "Content-Type", "value": "application/json"}],
          "postData": {"text": "{\"user\":\"alice\"}"}
        },
        "response": {
          "status": 200,
          "statusText": "OK",
          "content": {
            "size": 28,
            "mimeType": "text/plain",
            "encoding": "base64",
            "text": "c2VjcmV0X3Rva2VuPVpJUkNBTE9ZX0hBUl80Mg=="
          }
        }
      },
      {
        "request": {"method": "GET", "url": "https://api.acme.example:8443/v1/ping"},
        "response": {"status": 204, "statusText": "No Content", "content": {"size": 0, "mimeType": "text/plain"}}
      }
    ]
  }
}"#;
        assert_eq!(Har.reach_for(har_b64), Reach::Reveal);
        let plain_har = br#"{"log":{"version":"1.2","entries":[]}}"#;
        assert_eq!(Har.reach_for(plain_har), Reach::Render);

        let Outcome::Text(bytes) = Har.extract(har_b64, "capture.har").unwrap() else {
            panic!("expected Text");
        };
        let txt = String::from_utf8(bytes).unwrap();
        assert!(txt.contains("ZIRCALOY_HAR_42"), "{txt}");
        assert!(
            txt.contains("top_endpoints: POST https://api.acme.example:8443/v1/auth (28B)"),
            "{txt}"
        );

        let facts = Har.facts(har_b64, "capture.har");
        let hosts: Vec<&str> = facts
            .iter()
            .filter(|f| f.name == "har.host")
            .map(|f| f.value.as_str())
            .collect();
        assert_eq!(hosts, vec!["api.acme.example"]);

        rgx_core::fuzzkit::assert_never_panics(
            vec![("har", har_b64.to_vec()), ("empty", vec![])],
            400,
            "har",
            |d| {
                let _ = Har.reach_for(d);
                let _ = Har.extract(d, "fuzz.har");
                let _ = Har.facts(d, "fuzz.har");
            },
        );
    }

    #[cfg(feature = "sarif")]
    #[test]
    fn sarif_renders_findings_ranks_top_rules_and_reports_facts() {
        let sarif = br#"{
  "version": "2.1.0",
  "runs": [
    {
      "tool": { "driver": { "name": "clippy" } },
      "results": [
        {
          "ruleId": "SEC001",
          "level": "error",
          "message": { "text": "hardcoded credential in config" },
          "locations": [{
            "physicalLocation": {
              "artifactLocation": { "uri": "src/auth.rs" },
              "region": { "startLine": 42, "startColumn": 9 }
            }
          }]
        },
        {
          "ruleId": "SEC001",
          "level": "error",
          "message": { "text": "second credential hit" }
        },
        {
          "ruleId": "PERF02",
          "level": "note",
          "message": { "text": "unnecessary clone" }
        }
      ]
    }
  ]
}"#;
        let Outcome::Text(bytes) = Sarif.extract(sarif, "report.sarif").unwrap() else {
            panic!("expected Text");
        };
        let txt = String::from_utf8(bytes).unwrap();
        assert!(
            txt.contains("sarif: version=2.1.0 tool=clippy results=3 rules=2"),
            "{txt}"
        );
        assert!(txt.contains("top_rules: SEC001 (2), PERF02 (1)"), "{txt}");
        assert!(
            txt.contains("[error] SEC001 src/auth.rs:42:9: hardcoded credential in config"),
            "{txt}"
        );

        let facts = Sarif.facts(sarif, "report.sarif");
        assert!(
            facts
                .iter()
                .any(|f| f.name == "sarif.tool" && f.value == "clippy"),
            "{facts:?}"
        );
        assert!(
            facts
                .iter()
                .any(|f| f.name == "sarif.results" && f.value == "3"),
            "{facts:?}"
        );

        rgx_core::fuzzkit::assert_never_panics(
            vec![("sarif", sarif.to_vec()), ("empty", vec![])],
            400,
            "sarif",
            |d| {
                let _ = Sarif.extract(d, "fuzz.sarif");
                let _ = Sarif.facts(d, "fuzz.sarif");
            },
        );
    }

    #[cfg(feature = "geojson")]
    #[test]
    fn geojson_computes_bbox_and_bpath_spatial_components() {
        let gj = br#"{
  "type": "FeatureCollection",
  "features": [
    {
      "type": "Feature",
      "id": "road-1",
      "properties": { "name": "Zircaloy Way", "lanes": 4 },
      "geometry": {
        "type": "LineString",
        "coordinates": [[-46.6333, -23.5505], [-46.6300, -23.5480]]
      }
    },
    {
      "type": "Feature",
      "id": "road-2",
      "properties": { "name": "Island Loop" },
      "geometry": {
        "type": "Polygon",
        "coordinates": [[[10.0, 20.0], [11.0, 20.0], [11.0, 21.0], [10.0, 20.0]]]
      }
    }
  ]
}"#;
        let Outcome::Text(bytes) = GeoJson.extract(gj, "map.geojson").unwrap() else {
            panic!("expected Text");
        };
        let txt = String::from_utf8(bytes).unwrap();
        assert!(
            txt.contains("geojson: type=FeatureCollection features=2"),
            "{txt}"
        );
        assert!(txt.contains("components=2"), "{txt}");
        assert!(txt.contains("cyclic=yes"), "{txt}");
        assert!(txt.contains("name=Zircaloy Way lanes=4"), "{txt}");

        let facts = GeoJson.facts(gj, "map.geojson");
        assert!(
            facts
                .iter()
                .any(|f| f.name == "geojson.components" && f.value == "2"),
            "{facts:?}"
        );

        rgx_core::fuzzkit::assert_never_panics(
            vec![("gj", gj.to_vec()), ("empty", vec![])],
            400,
            "geojson",
            |d| {
                let _ = GeoJson.extract(d, "fuzz.geojson");
                let _ = GeoJson.facts(d, "fuzz.geojson");
            },
        );
    }
}
