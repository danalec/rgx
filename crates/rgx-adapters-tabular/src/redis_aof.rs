// SPDX-License-Identifier: AGPL-3.0-only

//! Redis Append-Only File (`.aof`) adapter.
//! Renders optional RDB snapshot preambles (`aof-use-rdb-preamble yes`) followed by RESP command arrays,
//! tracking `SELECT` keyspace changes and summarising non-UTF-8 arguments as `<binary N bytes>`.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use rgx_core::bail;
use rgx_core::{Adapter, Outcome, Result, decline};

use crate::databases;

/// Maximum printed character length for a single command argument.
const MAX_ARG_PRINT: usize = 4096;

/// Maximum command lines emitted per AOF.
const MAX_LINES: usize = 200_000;

/// Optional 8-byte CRC64 trailer after RDB `EOF` (`rdbchecksum yes`).
const RDB_CHECKSUM: usize = 8;

pub struct RedisAof;
impl Adapter for RedisAof {
    fn name(&self) -> &'static str {
        "redis-aof"
    }
    fn extensions(&self) -> &'static [&'static str] {
        &["aof"]
    }
    fn extract(&self, data: &[u8], _path: &str) -> Result<Outcome> {
        let mut out = String::new();
        let start;

        if data.get(..5) == Some(b"REDIS".as_slice()) {
            let w = databases::walk_rdb(data)?;
            out.push_str(&w.text);
            if !out.ends_with('\n') {
                out.push('\n');
            }
            match w.eof_at.and_then(|after| log_start(data, after)) {
                Some(at) => start = at,
                None => {
                    // Rewritten AOFs may end immediately after the RDB preamble with zero trailing commands.
                    let _ = writeln!(
                        out,
                        "[aof: rewrite preamble holds {} keys; no command log follows it]",
                        w.keys
                    );
                    return Ok(Outcome::Text(out.into_bytes()));
                }
            }
        } else if data.first() == Some(&b'*') {
            start = 0;
        } else {
            decline!("not a Redis AOF (neither a RESP array nor an RDB preamble)");
        }

        let mut a = Aof {
            d: data,
            p: start,
            out,
            cmds: 0,
            lines: 0,
            db: None,
            truncated: false,
        };
        a.run();
        if a.cmds == 0 && a.out.is_empty() {
            bail!("AOF holds no commands");
        }
        Ok(Outcome::Text(a.out.into_bytes()))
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
}

/// Locate the first `*` RESP array header after RDB `EOF` (either immediately or past the 8-byte CRC64).
fn log_start(d: &[u8], after: usize) -> Option<usize> {
    if d.get(after) == Some(&b'*') {
        return Some(after);
    }
    let past_cksum = after.checked_add(RDB_CHECKSUM)?;
    if d.get(past_cksum) == Some(&b'*') {
        return Some(past_cksum);
    }
    None
}

struct Aof<'a> {
    d: &'a [u8],
    p: usize,
    out: String,
    cmds: usize,
    lines: usize,
    /// Active Redis DB index from `SELECT`.
    db: Option<u32>,
    truncated: bool,
}

impl<'a> Aof<'a> {
    fn run(&mut self) {
        while self.p < self.d.len() {
            if self.lines >= MAX_LINES {
                self.truncated = true;
                break;
            }
            if !self.one_command() {
                break;
            }
        }
        if self.truncated {
            let _ = writeln!(
                self.out,
                "[aof: stopped at {MAX_LINES} printed lines; {} commands read]",
                self.cmds
            );
        } else if self.p < self.d.len() {
            let _ = writeln!(
                self.out,
                "[aof: stopped at offset {} of {}: {} bytes unread after {} commands]",
                self.p,
                self.d.len(),
                self.d.len() - self.p,
                self.cmds
            );
        }
    }

    /// Parse and emit one RESP command array; returns `false` on EOF or framing error.
    fn one_command(&mut self) -> bool {
        let start = self.p;
        if self.d.get(self.p) != Some(&b'*') {
            return false;
        }
        self.p += 1;
        let Some(n) = self.line() else { return false };
        let n: i64 = match n.parse() {
            Ok(n) => n,
            Err(_) => return false,
        };
        // Skip null arrays (`*-1`, `*-2`).
        if n <= 0 {
            return self.p > start;
        }
        if n as usize > self.d.len() {
            return false;
        }
        let mut args: Vec<&[u8]> = Vec::new();
        for _ in 0..n {
            if self.d.get(self.p) != Some(&b'$') {
                return false;
            }
            self.p += 1;
            let Some(len) = self.line() else { return false };
            let len: usize = match len.parse() {
                Ok(l) => l,
                Err(_) => return false,
            };
            let Some(end) = self.p.checked_add(len) else {
                return false;
            };
            let Some(arg) = self.d.get(self.p..end) else {
                return false;
            };
            self.p = end;
            // Consume trailing CRLF (tolerating missing CRLF at EOF).
            if self.d.get(self.p..self.p + 2) == Some(b"\r\n") {
                self.p += 2;
            }
            args.push(arg);
        }

        self.cmds += 1;
        self.print(&args);
        true
    }

    /// Read a `\r\n`-terminated line.
    fn line(&mut self) -> Option<&'a str> {
        let rest = self.d.get(self.p..)?;
        let end = rgx_core::memchr::memmem::find(rest, b"\r\n")?;
        let s = core::str::from_utf8(rest.get(..end)?).ok()?;
        self.p += end + 2;
        Some(s)
    }

    fn print(&mut self, args: &[&[u8]]) {
        let Some(verb) = args.first() else { return };
        let verb_up = String::from_utf8_lossy(verb).to_uppercase();

        if verb_up == "SELECT" {
            if let Some(n) = args
                .get(1)
                .and_then(|v| core::str::from_utf8(v).ok())
                .and_then(|v| v.parse::<u32>().ok())
                && self.db != Some(n)
            {
                let _ = writeln!(self.out, "db {n}");
                self.lines += 1;
                self.db = Some(n);
            }
            return;
        }

        let _ = write!(self.out, "{verb_up}");
        for a in args.get(1..).unwrap_or_default() {
            self.arg(a);
        }
        self.out.push('\n');
        self.lines += 1;
    }

    fn arg(&mut self, a: &[u8]) {
        match as_text(a) {
            Some(s) => {
                let _ = write!(self.out, " {s}");
            }
            None => {
                let _ = write!(self.out, " <binary {} bytes>", a.len());
            }
        }
    }
}

/// Format UTF-8 argument text (escaping control chars and capping on a char boundary), or `None` if non-UTF-8.
fn as_text(a: &[u8]) -> Option<String> {
    let whole = core::str::from_utf8(a).ok()?;
    let mut end = whole.len().min(MAX_ARG_PRINT);
    while !whole.is_char_boundary(end) {
        end -= 1;
    }
    let mut s = String::with_capacity(end);
    for c in whole[..end].chars() {
        match c {
            '\n' => s.push_str("\\n"),
            '\r' => s.push_str("\\r"),
            '\t' => s.push_str("\\t"),
            c if !c.is_control() => s.push(c),
            c => {
                let _ = write!(s, "\\u{{{:x}}}", c as u32);
            }
        }
    }
    if whole.len() > end {
        s.push_str("...");
    }
    Some(s)
}

#[cfg(test)]
mod tests {

    use super::*;
    use rgx_core::Outcome;

    fn resp(args: &[&[u8]]) -> Vec<u8> {
        let mut v = alloc::format!("*{}\r\n", args.len()).into_bytes();
        for a in args {
            v.extend_from_slice(alloc::format!("${}\r\n", a.len()).as_bytes());
            v.extend_from_slice(a);
            v.extend_from_slice(b"\r\n");
        }
        v
    }

    fn rdb_string(key: &[u8], val: &[u8]) -> Vec<u8> {
        assert!(key.len() < 64 && val.len() < 64, "the 6-bit length form");
        let mut v = vec![0u8]; // OP_STRING
        v.push(key.len() as u8);
        v.extend_from_slice(key);
        v.push(val.len() as u8);
        v.extend_from_slice(val);
        v
    }

    fn preamble(log: &[u8]) -> Vec<u8> {
        let mut v = b"REDIS0011".to_vec();
        v.extend_from_slice(&[254, 0]); // OP_SELECTDB, db 0
        v.extend_from_slice(&rdb_string(b"RGXSNAPKEY1", b"RGXSNAPVAL"));
        v.push(255); // OP_EOF
        v.extend_from_slice(&[0u8; 8]); // the checksum
        v.extend_from_slice(log);
        v
    }

    fn text_of(data: &[u8]) -> String {
        match RedisAof.extract(data, "appendonly.aof").expect("extracted") {
            Outcome::Text(t) => String::from_utf8(t).expect("utf-8"),
            Outcome::Members(_) => panic!("expected text, got members"),
            Outcome::Bail(_) => panic!("expected text, got a bail"),
        }
    }

    #[test]
    fn a_file_that_is_neither_resp_nor_preamble_is_declined_silently() {
        let Err(err) = RedisAof.extract(b"hello, not redis at all", "x.aof") else {
            panic!("a file that is not an AOF produced an answer");
        };
        assert!(err.is_decline(), "expected a decline, got: {err}");
    }

    #[test]
    fn select_prints_the_keyspace_and_set_prints_its_arguments() {
        let mut a = resp(&[b"SELECT", b"3"]);
        a.extend(resp(&[b"SET", b"user:1", b"payload"]));
        let out = text_of(&a);
        assert!(out.contains("db 3"), "{out}");
        assert!(out.contains("SET user:1 payload"), "{out}");
    }

    #[test]
    fn a_repeated_select_is_printed_once() {
        let mut a = resp(&[b"SELECT", b"0"]);
        a.extend(resp(&[b"SELECT", b"0"]));
        a.extend(resp(&[b"SET", b"k", b"v"]));
        let out = text_of(&a);
        assert_eq!(out.matches("db 0").count(), 1, "{out}");
    }

    #[test]
    fn a_value_that_is_not_utf8_is_summarised_with_its_length() {
        let mut a = resp(&[b"SET", b"blob", &[0xff, 0xfe, 0x00, 0x01]]);
        a.extend(resp(&[b"SET", b"after", b"reachable"]));
        let out = text_of(&a);
        assert!(out.contains("SET blob <binary 4 bytes>"), "{out}");
        assert!(out.contains("SET after reachable"), "{out}");
    }

    #[test]
    fn multibyte_utf8_is_text_and_never_binary() {
        let mut a = resp(&[b"SET", b"k", "ação ç ü".as_bytes()]);
        a.extend(resp(&[b"SET", b"emoji", "λ→🔑".as_bytes()]));
        let out = text_of(&a);
        assert!(out.contains("ação ç ü"), "{out}");
        assert!(out.contains("λ→🔑"), "{out}");
        assert!(
            !out.contains("<binary"),
            "a UTF-8 value is not binary: {out}"
        );
    }

    #[test]
    fn a_value_with_a_newline_stays_on_one_line() {
        let a = resp(&[b"SET", b"k", b"first\nsecond"]);
        let out = text_of(&a);
        assert_eq!(out.lines().count(), 1, "{out}");
        assert!(out.contains("first\\nsecond"), "{out}");
    }

    #[test]
    fn a_capped_value_keeps_its_text_and_its_boundary() {
        let big: Vec<u8> = "€".repeat(MAX_ARG_PRINT).into_bytes();
        let a = resp(&[b"SET", b"k", &big]);
        let out = text_of(&a);
        assert!(out.ends_with("...\n"), "{out}");
        assert!(
            !out.contains("<binary"),
            "a cap must not turn text into binary: {out}"
        );
        assert!(out.contains('€'), "the kept prefix is still text: {out}");
    }

    #[test]
    fn a_null_array_is_skipped_without_ending_the_walk() {
        let mut a = b"*-1\r\n".to_vec();
        a.extend(resp(&[b"SET", b"after-null", b"v"]));
        let out = text_of(&a);
        assert!(out.contains("SET after-null v"), "{out}");
    }

    #[test]
    fn a_select_with_a_non_numeric_argument_names_no_keyspace() {
        let mut a = resp(&[b"SELECT", b"nope"]);
        a.extend(resp(&[b"SET", b"k", b"v"]));
        let out = text_of(&a);
        assert!(!out.contains("db "), "invented a keyspace: {out}");
        assert!(out.contains("SET k v"), "{out}");
    }

    #[test]
    fn an_argument_length_that_would_overflow_the_cursor_stops_the_walk() {
        let mut a = resp(&[b"SET", b"k", b"v"]);
        a.extend_from_slice(b"*1\r\n$99999999999999999999\r\n");
        let out = text_of(&a);
        assert!(out.contains("SET k v"), "the sound prefix is kept: {out}");
    }

    #[test]
    fn a_truncated_final_command_keeps_what_came_before() {
        let mut a = resp(&[b"SET", b"first", b"1"]);
        a.extend(resp(&[b"SET", b"second", b"2"]));
        a.extend_from_slice(b"*3\r\n$3\r\nSET\r\n$6\r\nf");
        let out = text_of(&a);
        assert!(out.contains("SET first 1"), "{out}");
        assert!(out.contains("SET second 2"), "{out}");
    }

    #[test]
    fn an_rdb_preamble_is_rendered_next_to_the_command_log() {
        let a = preamble(&resp(&[b"SET", b"live", b"value"]));
        let out = text_of(&a);
        assert!(
            out.contains("RGXSNAPKEY1"),
            "preamble keys must be searchable: {out}"
        );
        assert!(out.contains("RGXSNAPVAL"), "{out}");
        assert!(out.contains("SET live value"), "{out}");
        assert!(out.contains("select db 0"), "{out}");
    }

    #[test]
    fn a_preamble_without_a_checksum_still_finds_the_log() {
        let mut a = preamble(&[]);
        a.truncate(a.len() - 8); // drop the checksum, keep the log's header space
        a.extend_from_slice(&resp(&[b"SET", b"nochecksum", b"v"]));
        let out = text_of(&a);
        assert!(out.contains("SET nochecksum v"), "{out}");
    }

    #[test]
    fn a_rewrite_preamble_with_no_log_says_the_log_is_absent() {
        let out = text_of(&preamble(&[]));
        assert!(out.contains("no command log follows"), "{out}");
        assert!(out.contains("RGXSNAPKEY1"), "{out}");
    }

    #[test]
    fn a_log_past_the_line_ceiling_says_it_stopped() {
        let mut a = Vec::new();
        for _ in 0..=MAX_LINES {
            a.extend(resp(&[b"SET", b"k", b"v"]));
        }
        let out = text_of(&a);
        assert!(
            out.contains(&alloc::format!("stopped at {MAX_LINES} printed lines")),
            "{out}"
        );
    }

    #[test]
    fn a_walk_that_stops_early_names_the_offset_and_the_remainder() {
        let mut a = resp(&[b"SET", b"first", b"1"]);
        // `*2` then `$3SET` with no CRLF after the length: `$3SET\r\n` reads
        // as a payload of three bytes, and the next `$` is a payload byte.
        a.extend_from_slice(b"*2\r\n$3SET\r\n$6second\r\n");
        let out = text_of(&a);
        assert!(out.contains("SET first 1"), "{out}");
        assert!(out.contains("stopped at offset"), "{out}");
        assert!(out.contains("bytes unread"), "{out}");
        assert!(
            !out.contains("SET second"),
            "nothing may be invented: {out}"
        );
    }

    #[test]
    fn a_complete_log_carries_no_stop_notice() {
        let mut a = resp(&[b"SET", b"first", b"1"]);
        a.extend(resp(&[b"SET", b"second", b"2"]));
        let out = text_of(&a);
        assert!(!out.contains("stopped at"), "{out}");
        assert!(!out.contains("unread"), "{out}");
    }

    mod fuzz {
        use super::*;

        #[test]
        fn never_panics_on_arbitrary_bytes() {
            rgx_core::fuzzkit::assert_never_panics(
                vec![
                    ("plain", resp(&[b"SET", b"k", b"v"])),
                    ("preamble", preamble(&resp(&[b"SET", b"k", b"v"]))),
                    ("no-log", preamble(&[])),
                    ("magic-only", b"REDIS0011".to_vec()),
                    ("empty", vec![]),
                ],
                2000,
                "redis-aof",
                |data| {
                    let _ = RedisAof.extract(data, "fuzz.aof");
                },
            );
        }
    }
}
